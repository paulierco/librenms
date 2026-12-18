import logging
import os
import threading
import time
from contextlib import contextmanager
from enum import Enum
from queue import Empty
from subprocess import CalledProcessError

import pymysql

import LibreNMS

logger = logging.getLogger(__name__)


class WorkResult(Enum):
    """Structured outcome returned by QueueManager.do_work() implementations."""

    SUCCESS = "success"
    LOCKED = "locked"
    LOCK_ERROR = "lock_error"
    UNREACHABLE = "unreachable"
    FAILED = "failed"


class MemoryPressureGate:
    """Optional, opt-in gate that pauses a dispatcher's intake while it is under
    memory pressure, so it backs off instead of being OOM-killed (for example
    during a thundering-herd startup of many workers).

    Kept out of QueueManager so the worker loop stays readable and the whole
    feature is easy to remove: delete this class and its two call sites. The
    gate is disabled unless a percent is configured, and fails open (never
    gates) whenever memory usage cannot be determined.
    """

    # cgroup mount + the v1 "unlimited" sentinel (PAGE_COUNTER_MAX rounded to page)
    _CG_ROOT = "/sys/fs/cgroup"
    _CG1_UNLIMITED = 9223372036854771712

    # Hysteresis band (resume below limit - margin), pause re-log throttle, and
    # the poll interval while paused.
    _RESUME_MARGIN = 0.10
    _PAUSE_LOG_INTERVAL = 60
    _PAUSE_SLEEP = 5

    def __init__(self, limit_frac, type_desc="poller"):
        self._limit_frac = limit_frac  # None => disabled
        self._type = type_desc
        self._paused = False
        self._last_pause_log = -float("inf")
        self._lock = threading.Lock()

    @classmethod
    def from_config(cls, config, type_desc="poller"):
        """Build a gate from a ServiceConfig-like object.

        Returns a disabled gate when memory_pressure_percent is unset/None/empty;
        raises ValueError on a value outside 1-99.
        """
        pct = getattr(config, "memory_pressure_percent", None)
        if pct is None or (isinstance(pct, str) and not pct.strip()):
            return cls(None, type_desc)
        if isinstance(pct, bool):
            raise ValueError(
                "DISPATCHER_MEMORY_PRESSURE_PERCENT must be an integer 1-99"
            )
        try:
            pct = int(pct)
        except (TypeError, ValueError):
            raise ValueError(
                "DISPATCHER_MEMORY_PRESSURE_PERCENT must be an integer 1-99"
            )
        if not 1 <= pct <= 99:
            raise ValueError(
                "DISPATCHER_MEMORY_PRESSURE_PERCENT must be an integer 1-99"
            )
        return cls(pct / 100.0, type_desc)

    @property
    def enabled(self):
        return self._limit_frac is not None

    def pause_if_pressured(self, stop_event=None):
        """The gate's single entry point for the worker loop.

        If enabled and under memory pressure, sleep briefly (interruptible via
        stop_event) and return True so the worker skips dequeuing this cycle.
        Returns False when disabled, healthy, or when usage cannot be
        determined (fail open).
        """
        if self._limit_frac is None:
            return False
        frac = self.memory_fraction()
        resume_limit = max(
            self._limit_frac / 2.0, self._limit_frac - self._RESUME_MARGIN
        )
        should_log_resume = False
        should_log_pause = False
        with self._lock:
            if frac is None:
                self._paused = False  # cannot tell -> fail open, never gate
                return False
            if frac >= self._limit_frac:
                self._paused = True
            elif frac < resume_limit:
                if self._paused:
                    should_log_resume = True
                self._paused = False
            paused = self._paused
            if paused:
                now = time.monotonic()
                if (now - self._last_pause_log) > self._PAUSE_LOG_INTERVAL:
                    self._last_pause_log = now
                    should_log_pause = True

        if should_log_resume:
            logger.info("Memory %.1f%%; resuming intake on %s", frac * 100, self._type)
        if not paused:
            return False
        if should_log_pause:
            logger.warning(
                "Memory %.1f%% >= %.0f%%; pausing intake on %s",
                frac * 100,
                self._limit_frac * 100,
                self._type,
            )
        if stop_event is not None:
            stop_event.wait(self._PAUSE_SLEEP)
        else:
            time.sleep(self._PAUSE_SLEEP)
        return True

    @staticmethod
    def _read_int(path):
        """Read an int from a cgroup file; None on 'max', missing or unparseable."""
        try:
            with open(path) as fh:
                v = fh.read().strip()
            return None if v == "max" else int(v)
        except (OSError, ValueError):
            return None

    @classmethod
    def _frac_cgv2(cls, cgroup_root):
        cur = cls._read_int(os.path.join(cgroup_root, "memory.current"))
        lim = cls._read_int(os.path.join(cgroup_root, "memory.max"))
        if cur is None or lim is None or lim <= 0:
            return None
        return cur / lim

    @classmethod
    def _frac_cgv1(cls, cgroup_root):
        base = os.path.join(cgroup_root, "memory")
        cur = cls._read_int(os.path.join(base, "memory.usage_in_bytes"))
        lim = cls._read_int(os.path.join(base, "memory.limit_in_bytes"))
        if cur is None or lim is None or lim <= 0 or lim >= cls._CG1_UNLIMITED:
            return None
        return cur / lim

    @staticmethod
    def _frac_meminfo(proc_meminfo):
        try:
            total = None
            avail = None
            with open(proc_meminfo) as fh:
                for line in fh:
                    if line.startswith("MemTotal:"):
                        total = int(line.split()[1])
                    elif line.startswith("MemAvailable:"):
                        avail = int(line.split()[1])
                    if total is not None and avail is not None:
                        break
            if total and avail is not None and total > 0:
                return 1.0 - (avail / total)
        except (OSError, ValueError, IndexError):
            pass
        return None

    @classmethod
    def memory_fraction(cls, cgroup_root=None, proc_meminfo="/proc/meminfo"):
        """Fraction (0.0-1.0) of the effective memory limit in use, or None.

        Order: cgroup v2 (if limited) -> cgroup v1 (if limited) -> meminfo -> None.
        None means "cannot determine" and the caller must fail open (never gate).
        """
        if cgroup_root is None:
            cgroup_root = cls._CG_ROOT
        frac = cls._frac_cgv2(cgroup_root)
        if frac is not None:
            return frac
        frac = cls._frac_cgv1(cgroup_root)
        if frac is not None:
            return frac
        return cls._frac_meminfo(proc_meminfo)


class _LeaseEntry:
    __slots__ = (
        "owner",
        "ttl",
        "started_at",
        "expires_at",
        "next_due",
        "deadline",
        "active",
        "lock",
    )

    def __init__(self, owner, ttl, started_at, next_due, deadline):
        self.owner = owner
        self.ttl = ttl
        self.started_at = started_at
        self.expires_at = started_at + float(ttl)
        self.next_due = next_due
        self.deadline = deadline
        self.active = True
        self.lock = threading.Lock()


class LockRenewer:
    """Extends active device locks on a single shared background thread while
    their subprocesses are running, preventing overlapping polls on slow devices.

    Uses strict ownership-checked renewal (renew_lock) so expired/deleted locks
    are never resurrected, per-entry locking so slow Redis I/O never stalls
    other workers, retry on transient backend errors, and a bounded maximum
    duration so wedged processes cannot hold locks indefinitely.
    """

    _TICK_DIVISOR = 3
    _RESOLUTION = 1.0
    _MIN_MAX_DURATION = 900.0
    _ERROR_RETRY_MAX = 10.0
    _CIRCUIT_BACKOFF_BASE = 1.0
    _CIRCUIT_BACKOFF_MAX = 15.0

    def __init__(self, lock_manager, enabled=True, type_desc="poller"):
        self._lm = lock_manager
        self._enabled = bool(enabled)
        self._type = type_desc
        self._held = {}  # lock_name -> _LeaseEntry
        self._mutex = threading.Lock()
        self._stop_event = threading.Event()
        self._thread = None
        self._backoff_failures = 0
        self._backoff_until = 0.0

    @classmethod
    def from_config(cls, config, lock_manager, type_desc="poller"):
        """Build a renewer from a ServiceConfig-like object.

        Enabled by default when unset/None/empty; raises ValueError on invalid
        boolean strings so configuration typos do not silently disable renewal.
        """
        raw = getattr(config, "poller_renew_locks", True)
        if raw is None or (isinstance(raw, str) and not raw.strip()):
            return cls(lock_manager, True, type_desc)
        if isinstance(raw, bool):
            return cls(lock_manager, raw, type_desc)
        if isinstance(raw, int) and raw in (0, 1):
            return cls(lock_manager, bool(raw), type_desc)
        if isinstance(raw, str):
            norm = raw.strip().lower()
            if norm in ("1", "true", "yes", "on"):
                return cls(lock_manager, True, type_desc)
            if norm in ("0", "false", "no", "off"):
                return cls(lock_manager, False, type_desc)
        raise ValueError(
            "DISPATCHER_RENEW_LOCKS must be a boolean value (1/0/true/false/yes/no/on/off)"
        )

    @property
    def enabled(self):
        return self._enabled

    def start(self):
        """Start the shared renewal thread. No-op when disabled or already running."""
        if not self._enabled:
            return
        with self._mutex:
            if self._thread is not None and self._thread.is_alive():
                return
            self._stop_event.clear()
            self._backoff_failures = 0
            self._backoff_until = 0.0
            self._thread = threading.Thread(
                target=self._loop, name="{}-lock-renewer".format(self._type)
            )
            self._thread.daemon = True
            self._thread.start()
        logger.info("Lock renewal enabled for %s", self._type)

    def stop(self, timeout=5.0):
        """Stop the renewal thread cleanly, waiting up to timeout seconds."""
        with self._mutex:
            self._stop_event.set()
            thread = self._thread
            self._thread = None
        if thread is not None and thread is not threading.current_thread():
            thread.join(timeout=timeout)
            if thread.is_alive():
                logger.warning(
                    "Lock renewer thread %s did not exit within %.1fs",
                    thread.name,
                    timeout,
                )

    @contextmanager
    def keep(self, lock_name, owner, ttl, max_duration=None):
        """Renew lock_name (held by owner) for the duration of the with-block."""
        if not self._enabled:
            yield
            return
        interval = max(float(ttl) / self._TICK_DIVISOR, self._RESOLUTION)
        now = time.monotonic()
        cap = (
            float(max_duration)
            if max_duration is not None
            else max(float(ttl) * 3.0, self._MIN_MAX_DURATION)
        )
        entry = _LeaseEntry(owner, ttl, now, now + interval, now + cap)
        with self._mutex:
            self._held[lock_name] = entry
        try:
            yield
        finally:
            # Wait for any in-flight renewal on THIS lock before returning so
            # subsequent down_retry relocks or unlocks cannot be overwritten.
            with entry.lock:
                entry.active = False
            with self._mutex:
                if self._held.get(lock_name) is entry:
                    del self._held[lock_name]

    def _retry_due(self, entry, now, base_retry_delay):
        remaining = entry.expires_at - now
        if remaining <= self._RESOLUTION:
            return now + self._RESOLUTION
        return now + min(base_retry_delay, max(self._RESOLUTION, remaining / 2.0))

    def _renew_once(self):
        now = time.monotonic()
        with self._mutex:
            if now < self._backoff_until:
                return
            due = sorted(
                (
                    (name, entry)
                    for name, entry in self._held.items()
                    if entry.active and entry.next_due <= now
                ),
                key=lambda item: item[1].expires_at,
            )

        for lock_name, entry in due:
            if self._stop_event.is_set():
                break
            with entry.lock:
                if not entry.active:
                    continue
                attempt_started = time.monotonic()
                if attempt_started >= entry.deadline:
                    entry.active = False
                    logger.warning(
                        "Lock %s for %s reached max renewal duration after %.0fs; stopping renewal",
                        lock_name,
                        entry.owner,
                        attempt_started - entry.started_at,
                    )
                    continue
                interval = max(float(entry.ttl) / self._TICK_DIVISOR, self._RESOLUTION)
                retry_delay = min(
                    max(float(entry.ttl) / 6.0, self._RESOLUTION),
                    self._ERROR_RETRY_MAX,
                )
                try:
                    result = self._lm.renew_lock(lock_name, entry.owner, entry.ttl)
                except Exception:
                    after = time.monotonic()
                    logger.exception("Lock renewal error for %s", lock_name)
                    entry.next_due = self._retry_due(entry, after, retry_delay)
                    continue

                after = time.monotonic()
                if result is LibreNMS.RenewalResult.ERROR:
                    with self._mutex:
                        self._backoff_failures += 1
                        backoff = min(
                            self._CIRCUIT_BACKOFF_BASE
                            * (2 ** (self._backoff_failures - 1)),
                            self._CIRCUIT_BACKOFF_MAX,
                        )
                        self._backoff_until = after + backoff
                    if after >= entry.expires_at:
                        logger.warning(
                            "Temporary error renewing lock %s for %s past local expiry; ownership uncertain, backing off %.1fs",
                            lock_name,
                            entry.owner,
                            backoff,
                        )
                    else:
                        logger.warning(
                            "Temporary error renewing lock %s for %s; backing off %.1fs",
                            lock_name,
                            entry.owner,
                            backoff,
                        )
                    entry.next_due = self._retry_due(entry, after, retry_delay)
                    break
                with self._mutex:
                    self._backoff_failures = 0
                    self._backoff_until = 0.0
                if result:
                    entry.expires_at = attempt_started + float(entry.ttl)
                    remaining = entry.expires_at - after
                    next_interval = min(
                        interval, max(self._RESOLUTION, remaining / 2.0)
                    )
                    entry.next_due = after + next_interval
                else:
                    entry.active = False
                    logger.warning(
                        "Failed to renew lock %s for %s; stopping renewal (a concurrent poll is now possible)",
                        lock_name,
                        entry.owner,
                    )

    def _loop(self):
        while not self._stop_event.is_set():
            self._stop_event.wait(self._RESOLUTION)
            if self._stop_event.is_set():
                break
            try:
                self._renew_once()
            except Exception:
                logger.exception("Lock renewal tick failed")


class QueueManager:
    def __init__(
        self, config, lock_manager, type_desc, uses_groups=False, auto_start=True
    ):
        """
        This class manages a queue of jobs and can be used to submit jobs to the queue with post_work()
        and process jobs in that queue in worker threads using the work_function
        This will attempt to use redis to create a queue, but fall back to an internal queue.
        If you are using redis, you can have multiple QueueManagers working on the same queue

        You can start or stop the worker threads with start(), stop(), and stop_and_wait()

        :param config: LibreNMS.ServiceConfig reference to the service config object
        :param lock_manager: A LibreNMS.Lock instance to help with locks
        :param type_desc: description for this queue manager type
        :param work_function: function that will be called to perform the task
        :param auto_start: automatically start worker threads
        """
        self.type = type_desc
        self.uses_groups = uses_groups
        self.config = config
        self.performance = LibreNMS.PerformanceCounter()

        self._threads = []
        self._queues = {}
        self._queue_create_lock = threading.Lock()
        self._lm = lock_manager

        self._stop_event = threading.Event()

        logger.debug("Groups: {}".format(self.config.group))
        logger.debug(
            "{} QueueManager created: {} workers, {}s frequency".format(
                self.type.title(),
                self.get_poller_config().workers,
                self.get_poller_config().frequency,
            )
        )

        # Optional, opt-in memory-pressure gate (disabled unless configured).
        self._memory_gate = MemoryPressureGate.from_config(self.config, self.type)

        if auto_start:
            self.start()

    def _service_worker(self, queue_id):
        logger.debug("Worker started %s", threading.current_thread().name)
        while not self._stop_event.is_set():
            # Back off instead of dequeuing new work while under memory pressure.
            if self._memory_gate.pause_if_pressured(self._stop_event):
                continue
            if logger.isEnabledFor(logging.DEBUG):
                try:
                    logger.debug(
                        "Worker %s checking queue %s (%s) for work",
                        threading.current_thread().name,
                        queue_id,
                        self.get_queue(queue_id).qsize(),
                    )
                except Exception as e:
                    logger.debug(
                        "Worker %s could not read debug queue size for %s: %s",
                        threading.current_thread().name,
                        queue_id,
                        e,
                    )
            try:
                # cannot break blocking request with redis-py, so timeout :(
                device_id = self.get_queue(queue_id).get(True, 10)
            except Empty:
                continue  # ignore empty queue exception from subprocess.Queue
            except Exception as e:
                logger.exception("%s poller exception! %s", self.type.title(), e)
                self._stop_event.wait(0.5)
                continue

            if device_id is None:  # None returned by redis after timeout when empty
                continue

            if self._stop_event.is_set():
                try:
                    requeued = self.post_work(device_id, queue_id)
                except Exception:
                    logger.warning(
                        "Worker %s stopping; failed to re-queue %s to %s:%s",
                        threading.current_thread().name,
                        device_id,
                        self.type,
                        queue_id,
                        exc_info=True,
                    )
                else:
                    if requeued:
                        logger.debug(
                            "Worker %s stopping; re-queued %s to %s:%s",
                            threading.current_thread().name,
                            device_id,
                            self.type,
                            queue_id,
                        )
                    else:
                        logger.warning(
                            "Worker %s stopping; uncertain/failed re-queue of %s to %s:%s",
                            threading.current_thread().name,
                            device_id,
                            self.type,
                            queue_id,
                        )
                break

            logger.debug(
                "Worker %s (%s) got work %s ",
                threading.current_thread().name,
                queue_id,
                device_id,
            )
            with LibreNMS.TimeitContext.start() as t:
                logger.debug("Queues: {}".format(self._queues))
                target_desc = (
                    "{} ({})".format(device_id if device_id else "", queue_id)
                    if queue_id
                    else device_id
                )
                try:
                    result = self.do_work(device_id, queue_id)
                except CalledProcessError as e:
                    self.performance.add(t.delta(), outcome=WorkResult.FAILED.value)
                    logger.error(
                        "{} poller script error! {} returned {}: {}".format(
                            self.type.title(), e.cmd, e.returncode, e.output
                        )
                    )
                    continue
                except Exception as e:
                    self.performance.add(t.delta(), outcome=WorkResult.FAILED.value)
                    logger.exception("%s poller exception! %s", self.type.title(), e)
                    continue

                if result is False or result is WorkResult.LOCKED:
                    self.performance.add_skip()
                elif result is WorkResult.LOCK_ERROR:
                    self.performance.add_lock_error()
                else:
                    runtime = t.delta()
                    outcome = (
                        result.value
                        if isinstance(result, WorkResult)
                        else WorkResult.SUCCESS.value
                    )
                    if result is WorkResult.FAILED:
                        logger.warning(
                            "Failed %s run for %s in %.2fs",
                            self.type,
                            target_desc,
                            runtime,
                        )
                    elif result is WorkResult.UNREACHABLE:
                        logger.info(
                            "Unreachable %s run for %s in %.2fs",
                            self.type,
                            target_desc,
                            runtime,
                        )
                    else:
                        logger.info(
                            "Finished %s run for %s in %.2fs",
                            self.type,
                            target_desc,
                            runtime,
                        )
                    self.performance.add(runtime, outcome=outcome)

    def post_work(self, payload, queue_id):
        """
        Post work to the the queue group.
        :param payload: string payload to deliver to the worker
        :param queue_id: which queue to post to, 0 is the default
        """
        queue = self.get_queue(queue_id)
        ok = queue.put(payload) is not False
        if ok and logger.isEnabledFor(logging.DEBUG):
            try:
                logger.debug(
                    "Posted work for %s to %s:%s queue size: %s",
                    payload,
                    self.type,
                    queue_id,
                    queue.qsize(),
                )
            except Exception as e:
                logger.debug(
                    "Could not read debug queue size after posting to %s:%s: %s",
                    self.type,
                    queue_id,
                    e,
                )
        return ok

    def post_work_batch(self, payloads, queue_id, base_time=None, start_offset=0):
        """
        Post multiple work items to the queue group in batches.
        :param payloads: iterable of payloads to deliver to workers
        :param queue_id: which queue to post to, 0 is the default
        :param base_time: optional shared base timestamp across multi-chunk callers
        :param start_offset: optional global offset index for monotonic scoring
        """
        payloads = list(payloads)
        if not payloads:
            return True
        queue = self.get_queue(queue_id)
        if hasattr(queue, "put_many"):
            if base_time is not None or start_offset != 0:
                res = queue.put_many(
                    payloads, base_time=base_time, start_offset=start_offset
                )
            else:
                res = queue.put_many(payloads)
            ok = res is not False
        else:
            ok = True
            for payload in payloads:
                if queue.put(payload) is False:
                    ok = False
        if ok and logger.isEnabledFor(logging.DEBUG):
            try:
                logger.debug(
                    "Posted %d jobs to %s:%s queue size: %s",
                    len(payloads),
                    self.type,
                    queue_id,
                    queue.qsize(),
                )
            except Exception as e:
                logger.debug(
                    "Could not read debug queue size after batch post to %s:%s: %s",
                    self.type,
                    queue_id,
                    e,
                )
        return ok

    def start(self):
        """
        Start worker threads
        """
        self._stop_event.clear()
        workers = self.get_poller_config().workers
        groups = (
            self.config.group
            if hasattr(self.config.group, "__iter__")
            else [self.config.group]
        )
        logger.debug("Starting {} workers for {}".format(workers, self.type))
        if self.uses_groups:
            for group in groups:
                group_workers = max(int(workers / len(groups)), 1)
                for i in range(group_workers):
                    thread_name = "{}_{}-{}".format(self.type.title(), group, i + 1)
                    self.spawn_worker(thread_name, group)

                logger.debug(
                    "Started {} {} threads for group {}".format(
                        group_workers, self.type, group
                    )
                )
        else:
            self.spawn_worker(self.type.title(), 0)

    def do_work(self, device_id, group):
        pass

    def spawn_worker(self, thread_name, group):
        pt = threading.Thread(
            target=self._service_worker, name=thread_name, args=(group,)
        )
        pt.daemon = True
        self._threads.append(pt)
        pt.start()

    def restart(self):
        """
        Stop the worker threads and wait for them to finish. Then start them again.
        """
        self.stop_and_wait()
        self.start()

    def stop(self):
        """
        Stop the worker threads, does not wait for them to finish.
        """
        self._stop_event.set()

    def stop_and_wait(self):
        """
        Stop the worker threads and wait for them to finish.
        """
        if not self._stop_event.is_set():
            self.stop()  # make sure this has been called so we don't block forever
        for t in self._threads:
            t.join()
        del self._threads[:]

    def get_poller_config(self):
        """
        Returns the LibreNMS.PollerConfig for this QueueManager
        :return: LibreNMS.PollerConfig
        """
        return getattr(self.config, self.type)

    def get_queue(self, group):
        name = self.queue_name(self.type, group)

        if name not in self._queues:
            with self._queue_create_lock:
                if name not in self._queues:
                    self._queues[name] = self._create_queue(self.type, group)

        return self._queues[name]

    def _create_queue(self, queue_type, group):
        """
        Create a queue (not thread safe)
        :param queue_type:
        :param group:
        :return:
        """
        logger.debug("Creating queue {}".format(self.queue_name(queue_type, group)))
        redis_scheme = LibreNMS.normalize_redis_scheme(
            getattr(self.config, "redis_scheme", None), "REDIS_SCHEME"
        )
        sentinel_scheme = LibreNMS.normalize_redis_scheme(
            getattr(self.config, "redis_sentinel_scheme", None),
            "REDIS_SENTINEL_SCHEME",
        )
        sentinel_ssl = sentinel_scheme in ("tls", "rediss")
        redis_ssl = redis_scheme in ("tls", "rediss")
        try:
            sentinel_kwargs = {
                "username": self.config.redis_sentinel_user,
                "password": self.config.redis_sentinel_pass,
                "socket_timeout": self.config.redis_timeout,
            }
            if sentinel_scheme is not None:
                sentinel_kwargs["ssl"] = sentinel_ssl
            if self.config.redis_socket and not sentinel_ssl:
                sentinel_kwargs["unix_socket_path"] = self.config.redis_socket
            return LibreNMS.RedisUniqueQueue(
                self.queue_name(queue_type, group),
                sentinel_kwargs=sentinel_kwargs,
                namespace="librenms.queue",
                host=self.config.redis_host,
                port=self.config.redis_port,
                db=self.config.redis_db,
                username=self.config.redis_user,
                password=self.config.redis_pass,
                unix_socket_path=self.config.redis_socket,
                sentinel=self.config.redis_sentinel,
                sentinel_service=self.config.redis_sentinel_service,
                socket_timeout=self.config.redis_timeout,
                ssl=redis_ssl,
            )

        except ImportError:
            if self.config.distributed:
                logger.critical(
                    "ERROR: Redis connection required for distributed polling"
                )
                logger.critical(
                    "Please install redis-py, either through your os software repository or from PyPI"
                )
                exit(2)
        except Exception as e:
            if self.config.distributed:
                logger.critical(
                    "ERROR: Redis connection required for distributed polling"
                )
                logger.critical(
                    "Queue manager could not connect to Redis. {}: {}".format(
                        type(e).__name__, e
                    )
                )
                err_msg = str(e).lower()
                if "eval" in err_msg and (
                    "noperm" in err_msg
                    or "permission" in err_msg
                    or "unknown command" in err_msg
                ):
                    logger.critical(
                        "Redis ACL must allow the EVAL command (e.g. +@scripting or +eval) for atomic distributed locks and queue initialization"
                    )
                exit(2)

        return LibreNMS.UniqueQueue()

    @staticmethod
    def queue_name(queue_type, group):
        if queue_type and isinstance(group, int) and not isinstance(group, bool):
            return "{}:{}".format(queue_type, group)
        else:
            raise ValueError(
                "Refusing to create improperly scoped queue - parameters were invalid or not set"
            )

    def record_runtime(self, duration):
        self.performance.add(duration)

    # ------ Locking Helpers ------
    def lock(self, context, context_name="device", allow_relock=False, timeout=0):
        return self._lm.lock(
            self._gen_lock_name(context, context_name),
            self._gen_lock_owner(),
            timeout,
            allow_relock,
        )

    def unlock(self, context, context_name="device"):
        return self._lm.unlock(
            self._gen_lock_name(context, context_name), self._gen_lock_owner()
        )

    def renew_lock(self, context, context_name="device", timeout=0):
        return self._lm.renew_lock(
            self._gen_lock_name(context, context_name),
            self._gen_lock_owner(),
            timeout,
        )

    def is_locked(self, context, context_name="device"):
        return self._lm.check_lock(self._gen_lock_name(context, context_name))

    def get_unlocked(self, contexts, context_name="device"):
        """Return the subset of contexts that are not currently locked, preserving order."""
        contexts = list(contexts)
        if not contexts:
            return []
        lock_names = [self._gen_lock_name(ctx, context_name) for ctx in contexts]
        locked = self._lm.check_locks(lock_names)
        return [
            ctx
            for ctx, lock_name in zip(contexts, lock_names)
            if not locked.get(lock_name, True)
        ]

    def _gen_lock_name(self, context, context_name):
        return "{}.{}.{}".format(self.type, context_name, context)

    def _gen_lock_owner(self):
        return "{}-{}".format(self.config.unique_name, threading.current_thread().name)


class TimedQueueManager(QueueManager):
    def __init__(
        self, config, lock_manager, type_desc, uses_groups=False, auto_start=True
    ):
        """
        A queue manager that periodically dispatches work to the queue
        The times are normalized like they started at 0:00
        :param config: LibreNMS.ServiceConfig reference to the service config object
        :param type_desc: description for this queue manager type
        :param uses_groups: If this queue respects assigned groups or there is only one group
        :param auto_start: automatically start worker threads
        """
        QueueManager.__init__(
            self, config, lock_manager, type_desc, uses_groups, auto_start
        )
        self.timer = LibreNMS.RecurringTimer(
            self.get_poller_config().frequency, self.do_dispatch
        )

    def start_dispatch(self):
        """
        Start the dispatch timer, this is not called automatically on init
        """
        self.timer.start()

    def stop_dispatch(self):
        """
        Stop the dispatch timer
        """
        self.timer.stop()

    def stop(self, stop_dispatch=True):
        """
        Stop the worker threads and dispatcher thread, does not wait for them to finish.
        """
        if stop_dispatch:
            self.stop_dispatch()
        QueueManager.stop(self)

    def do_dispatch(self):
        pass


class BillingQueueManager(TimedQueueManager):
    def __init__(self, config, lock_manager):
        """
        A TimedQueueManager with two timers dispatching poll billing and calculate billing to the same work queue

        :param config: LibreNMS.ServiceConfig reference to the service config object
        :param lock_manager: the single instance of lock manager
        """
        TimedQueueManager.__init__(
            self, config, lock_manager, "billing", False, config.billing.enabled
        )
        self.calculate_timer = LibreNMS.RecurringTimer(
            self.get_poller_config().calculate,
            self.dispatch_calculate_billing,
            "calculate_billing_timer",
        )

    def start_dispatch(self):
        """
        Start the dispatch timer, this is not called automatically on init
        """
        self.calculate_timer.start()
        TimedQueueManager.start_dispatch(self)

    def stop_dispatch(self):
        """
        Stop the dispatch timer
        """
        self.calculate_timer.stop()
        TimedQueueManager.stop_dispatch(self)

    def dispatch_calculate_billing(self):
        self.post_work("calculate", 0)

    def do_dispatch(self):
        self.post_work("poll", 0)

    def do_work(self, run_type, group):
        if run_type == "poll":
            logger.info("Polling billing")
            args = ("-d", "-f") if self.config.debug else ("-f",)
            exit_code, output = LibreNMS.call_script("poll-billing.php", args)
        else:  # run_type == 'calculate'
            logger.info("Calculating billing")
            args = ("-d", "-f") if self.config.debug else ("-f",)
            exit_code, output = LibreNMS.call_script("billing-calculate.php", args)

        if exit_code != 0:
            logger.warning("Error %s in %s billing:\n%s", exit_code, run_type, output)
            return WorkResult.FAILED
        return WorkResult.SUCCESS


class PingQueueManager(TimedQueueManager):
    def __init__(self, config, lock_manager):
        """
        A TimedQueueManager to manage dispatch and workers for Ping

        :param config: LibreNMS.ServiceConfig reference to the service config object
        :param lock_manager: the single instance of lock manager
        """
        TimedQueueManager.__init__(
            self, config, lock_manager, "ping", True, config.ping.enabled
        )
        self._db = LibreNMS.DB(self.config, auto_connect=False)

    def do_dispatch(self):
        try:
            groups = self._db.query("SELECT DISTINCT (`poller_group`) FROM `devices`")
            for group in groups:
                self.post_work("", group[0])
        except pymysql.err.Error as e:
            logger.critical("DB Exception ({})".format(e))

    def do_work(self, context, group):
        lock_status = self.lock(group, "group", timeout=self.config.ping.frequency)
        if lock_status:
            try:
                logger.info("Running fast ping")

                args = (
                    ("device:ping", "fast", "-vv", "-g", group)
                    if self.config.debug
                    else ("device:ping", "fast", "-q", "-g", group)
                )
                exit_code, output = LibreNMS.call_script("lnms", args)

                if exit_code != 0:
                    logger.warning(
                        "Running fast ping for {} failed with error code {}: {}".format(
                            group, exit_code, output
                        )
                    )
                    return WorkResult.FAILED
            finally:
                self.unlock(group, "group")
            return WorkResult.SUCCESS
        if lock_status is LibreNMS.LockResult.ERROR:
            return WorkResult.LOCK_ERROR
        return WorkResult.LOCKED


class ServicesQueueManager(TimedQueueManager):
    def __init__(self, config, lock_manager):
        """
        A TimedQueueManager to manage dispatch and workers for Services

        :param config: LibreNMS.ServiceConfig reference to the service config object
        :param lock_manager: the single instance of lock manager
        """
        self._lock_renewer = LockRenewer.from_config(config, lock_manager, "services")
        TimedQueueManager.__init__(
            self, config, lock_manager, "services", True, config.services.enabled
        )
        self._db = LibreNMS.DB(self.config, auto_connect=False)

    def start(self):
        self._lock_renewer.start()
        TimedQueueManager.start(self)

    def stop_and_wait(self):
        TimedQueueManager.stop_and_wait(self)
        self._lock_renewer.stop()

    def do_dispatch(self):
        try:
            devices = self._db.query(
                "SELECT DISTINCT(`device_id`), `poller_group` FROM `services`"
                " LEFT JOIN `devices` USING (`device_id`) WHERE `disabled`=0"
            )
            by_group = {}
            for device in devices:
                by_group.setdefault(device[1], []).append(device[0])
            for group, device_ids in by_group.items():
                self.post_work_batch(device_ids, group)
        except pymysql.err.Error as e:
            logger.critical("DB Exception (%s)", e)

    def do_work(self, device_id, group):
        lock_status = self.lock(device_id, timeout=self.config.services.frequency)
        if lock_status:
            keep_lock = False
            result = WorkResult.SUCCESS
            try:
                logger.info("Checking services on device %s", device_id)

                output = (
                    "{}/dispatch_device_{}_services.log".format(
                        self.config.logdir, device_id
                    )
                    if self.config.log_output == LibreNMS.LogOutput.FILE
                    else self.config.log_output
                )

                args = (
                    ("-d", "-h", device_id) if self.config.debug else ("-h", device_id)
                )
                with self._lock_renewer.keep(
                    self._gen_lock_name(device_id, "device"),
                    self._gen_lock_owner(),
                    self.config.services.frequency,
                ):
                    exit_code, output = LibreNMS.call_script(
                        "check-services.php", args, output
                    )

                if exit_code == 5:
                    result = WorkResult.UNREACHABLE
                    logger.info(
                        "Device %s is down, cannot poll service, waiting %ss for retry",
                        device_id,
                        self.config.down_retry,
                    )
                    if self.renew_lock(device_id, timeout=self.config.down_retry):
                        keep_lock = True
                    else:
                        logger.warning(
                            "Unable to update retry lock for device %s", device_id
                        )
                elif exit_code != 0:
                    result = WorkResult.FAILED
                    logger.warning(
                        "Unknown error while checking services on device %s with exit code %s: %s",
                        device_id,
                        exit_code,
                        output,
                    )
            finally:
                if not keep_lock:
                    self.unlock(device_id)
            return result
        if lock_status is LibreNMS.LockResult.ERROR:
            return WorkResult.LOCK_ERROR
        logger.debug("Tried to check services on %s, but it is locked", device_id)
        return WorkResult.LOCKED


class AlertQueueManager(TimedQueueManager):
    def __init__(self, config, lock_manager):
        """
        A TimedQueueManager to manage dispatch and workers for Alerts

        :param config: LibreNMS.ServiceConfig reference to the service config object
        :param lock_manager: the single instance of lock manager
        """
        TimedQueueManager.__init__(
            self, config, lock_manager, "alerting", False, config.alerting.enabled
        )

    def do_dispatch(self):
        self.post_work("alerts", 0)

    def do_work(self, device_id, group):
        logger.info("Checking alerts")

        output = (
            "{}/dispatch_alerts.log".format(self.config.logdir)
            if self.config.log_output == LibreNMS.LogOutput.FILE
            else self.config.log_output
        )

        args = ("-d", "-f") if self.config.debug else ("-f",)
        exit_code, output = LibreNMS.call_script("alerts.php", args, output)

        if exit_code != 0:
            if exit_code == 1:
                logger.warning("There was an error issuing alerts: %s", output)
                return WorkResult.FAILED
            raise CalledProcessError(exit_code, "alerts.php", output=output)
        return WorkResult.SUCCESS


class PollerQueueManager(QueueManager):
    def __init__(self, config, lock_manager):
        """
        A QueueManager to manage workers for Polling

        :param config: LibreNMS.ServiceConfig reference to the service config object
        :param lock_manager: the single instance of lock manager
        """
        # Built before QueueManager.__init__, which may auto-start workers.
        self._lock_renewer = LockRenewer.from_config(config, lock_manager, "poller")
        QueueManager.__init__(
            self, config, lock_manager, "poller", True, config.poller.enabled
        )

    def start(self):
        self._lock_renewer.start()
        QueueManager.start(self)

    def stop_and_wait(self):
        QueueManager.stop_and_wait(self)
        self._lock_renewer.stop()

    def do_work(self, device_id, group):
        lock_status = self.lock(device_id, timeout=self.config.poller.frequency)
        if lock_status:
            keep_lock = False
            result = WorkResult.SUCCESS
            try:
                logger.info("Polling device %s", device_id)

                output = (
                    "{}/dispatch_device_{}_poller.log".format(
                        self.config.logdir, device_id
                    )
                    if self.config.log_output == LibreNMS.LogOutput.FILE
                    else self.config.log_output
                )

                args_list = ["device:poll", device_id]
                if self.config.debug:
                    args_list.append("-vv")
                elif self.config.log_output is LibreNMS.LogOutput.NONE:
                    args_list.append("-q")
                args = tuple(args_list)

                with self._lock_renewer.keep(
                    self._gen_lock_name(device_id, "device"),
                    self._gen_lock_owner(),
                    self.config.poller.frequency,
                ):
                    exit_code, output = LibreNMS.call_script("lnms", args, output)

                if exit_code == 6:
                    result = WorkResult.UNREACHABLE
                    logger.warning(
                        "Polling device %s unreachable, waiting %ss for retry",
                        device_id,
                        self.config.down_retry,
                    )
                    # strictly update owned lock to set retry timer
                    if self.renew_lock(device_id, timeout=self.config.down_retry):
                        keep_lock = True
                    else:
                        logger.warning(
                            "Unable to update retry lock for device %s", device_id
                        )
                elif exit_code != 0:
                    result = WorkResult.FAILED
                    logger.error(
                        "Polling device %s failed with exit code %s: %s",
                        device_id,
                        exit_code,
                        output,
                    )
            finally:
                if not keep_lock:
                    self.unlock(device_id)
            return result
        if lock_status is LibreNMS.LockResult.ERROR:
            return WorkResult.LOCK_ERROR
        logger.debug("Tried to poll %s, but it is locked", device_id)
        return WorkResult.LOCKED


class DiscoveryQueueManager(TimedQueueManager):
    def __init__(self, config, lock_manager):
        """
        A TimedQueueManager to manage dispatch and workers for Discovery

        :param config: LibreNMS.ServiceConfig reference to the service config object
        :param lock_manager: the single instance of lock manager
        """
        TimedQueueManager.__init__(
            self, config, lock_manager, "discovery", True, config.discovery.enabled
        )
        self._db = LibreNMS.DB(self.config, auto_connect=False)

    def do_dispatch(self):
        try:
            devices = self._db.query(
                "SELECT `device_id`, `poller_group` FROM `devices` WHERE `disabled`=0 ORDER BY `last_discovered` IS NULL DESC"
            )
            by_group = {}
            for device in devices:
                by_group.setdefault(device[1], []).append(device[0])
            for group, device_ids in by_group.items():
                self.post_work_batch(device_ids, group)
        except pymysql.err.Error as e:
            logger.critical("DB Exception (%s)", e)

    def do_work(self, device_id, group):
        lock_status = self.lock(device_id, timeout=self.config.discovery.frequency)
        if lock_status:
            keep_lock = False
            result = WorkResult.SUCCESS
            try:
                logger.info("Discovering device %s", device_id)

                output = (
                    "{}/dispatch_device_{}_discovery.log".format(
                        self.config.logdir, device_id
                    )
                    if self.config.log_output == LibreNMS.LogOutput.FILE
                    else self.config.log_output
                )

                args_list = ["device:discover", device_id]
                if self.config.debug:
                    args_list.append("-vv")
                elif self.config.log_output is LibreNMS.LogOutput.NONE:
                    args_list.append("-q")
                args = tuple(args_list)

                exit_code, output = LibreNMS.call_script("lnms", args, output)

                if exit_code == 6:
                    result = WorkResult.UNREACHABLE
                    logger.info(
                        "Device %s is down, cannot discover, waiting %ss for retry",
                        device_id,
                        self.config.down_retry,
                    )
                    if self.renew_lock(device_id, timeout=self.config.down_retry):
                        keep_lock = True
                    else:
                        logger.warning(
                            "Unable to update retry lock for device %s", device_id
                        )
                elif exit_code != 0:
                    result = WorkResult.FAILED
                    logger.error(
                        "Discovering device %s failed with exit code %s: %s",
                        device_id,
                        exit_code,
                        output,
                    )
            finally:
                if not keep_lock:
                    self.unlock(device_id)
            return result
        if lock_status is LibreNMS.LockResult.ERROR:
            return WorkResult.LOCK_ERROR
        logger.debug("Tried to discover %s, but it is locked", device_id)
        return WorkResult.LOCKED
