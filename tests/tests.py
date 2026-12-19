import gc
import logging
import os
import shutil
import tempfile
import threading
import unittest
from os import path
from unittest import mock

import sys
from time import sleep

try:
    import redis
except ImportError:
    print("Redis tests won't be run")
    pass

sys.path.append(path.dirname(path.dirname(path.abspath(__file__))))
import LibreNMS

smoke_logger = logging.getLogger("memory_pressure_smoke")


class TestLocks(unittest.TestCase):
    def setUp(self):
        pass

    @staticmethod
    def lock_thread(manager, lock_name, expiration, unlock_sleep=0):
        manager.lock(lock_name, "lock_thread", expiration)

        if unlock_sleep:
            sleep(unlock_sleep)
            manager.unlock(lock_name, "lock_thread")

    def test_threading_lock(self):
        lm = LibreNMS.ThreadingLock()

        thread = threading.Thread(
            target=self.lock_thread, args=(lm, "first.lock", 2, 1)
        )
        thread.daemon = True
        thread.start()

        sleep(0.05)
        self.assertFalse(
            lm.lock("first.lock", "main_thread", 0),
            "Acquired lock when it is held by thread",
        )
        self.assertFalse(
            lm.unlock("first.lock", "main_thread"), "Unlocked lock main doesn't own"
        )

        sleep(1.1)
        self.assertTrue(
            lm.lock("first.lock", "main_thread", 1),
            "Could not acquire lock previously held by thread",
        )
        self.assertFalse(
            lm.lock("first.lock", "main_thread", 1, False),
            "Was able to re-lock a lock main owns",
        )
        self.assertTrue(
            lm.lock("first.lock", "main_thread", 1, True),
            "Could not re-lock a lock main owns",
        )
        self.assertTrue(lm.check_lock("first.lock"))
        self.assertTrue(
            lm.unlock("first.lock", "main_thread"), "Could not unlock lock main holds"
        )
        self.assertFalse(
            lm.unlock("first.lock", "main_thread"), "Unlocked an unlocked lock?"
        )
        self.assertFalse(lm.check_lock("first.lock"))

    def test_redis_lock(self):
        if "redis" not in sys.modules:
            self.assertTrue(True, "Skipped Redis tests")
        else:
            rc = redis.Redis()
            rc.delete("lock:redis.lock")  # make sure no previous data exists

            lm = LibreNMS.RedisLock(namespace="lock")
            thread = threading.Thread(
                target=self.lock_thread, args=(lm, "redis.lock", 2, 1)
            )
            thread.daemon = True
            thread.start()

            sleep(0.05)
            self.assertFalse(
                lm.lock("redis.lock", "main_thread", 1),
                "Acquired lock when it is held by thread",
            )
            self.assertFalse(
                lm.unlock("redis.lock", "main_thread"), "Unlocked lock main doesn't own"
            )

            sleep(1.1)
            self.assertTrue(
                lm.lock("redis.lock", "main_thread", 1),
                "Could not acquire lock previously held by thread",
            )
            self.assertFalse(
                lm.lock("redis.lock", "main_thread", 1), "Relocked an existing lock"
            )
            self.assertTrue(
                lm.lock("redis.lock", "main_thread", 1, True),
                "Could not re-lock a lock main owns",
            )
            self.assertTrue(
                lm.unlock("redis.lock", "main_thread"),
                "Could not unlock lock main holds",
            )
            self.assertFalse(
                lm.unlock("redis.lock", "main_thread"), "Unlocked an unlocked lock?"
            )

    def queue_thread(self, manager, expect, wait=True):
        self.assertEqual(expect, manager.get(wait), "Got unexpected data in thread")

    def test_redis_queue(self):
        if "redis" not in sys.modules:
            self.assertTrue(True, "Skipped Redis tests")
        else:
            rc = redis.Redis()
            rc.delete("queue:testing")  # make sure no previous data exists
            qm = LibreNMS.RedisUniqueQueue("testing", namespace="queue")

            thread = threading.Thread(target=self.queue_thread, args=(qm, None, False))
            thread.daemon = True
            thread.start()

            thread = threading.Thread(target=self.queue_thread, args=(qm, "2"))
            thread.daemon = True
            thread.start()
            qm.put(2)

            qm.put(3)
            qm.put(4)
            sleep(0.05)
            self.assertEqual(2, qm.qsize())
            self.assertEqual("3", qm.get())
            self.assertEqual("4", qm.get(), "Did not get second item in queue")
            self.assertEqual(
                None, qm.get_nowait(), "Did not get None when queue should be empty"
            )
            self.assertTrue(qm.empty(), "Queue should be empty")


class TestTimer(unittest.TestCase):
    def setUp(self):
        self.counter = 0
        self.tick_event = threading.Event()

    def count(self):
        self.counter += 1
        self.tick_event.set()

    def test_recurring_timer(self):
        self.assertEqual(0, self.counter)
        timer = LibreNMS.RecurringTimer(0.05, self.count, "test-recurring")
        with mock.patch("LibreNMS.normalize_wait", return_value=0.05):
            timer.start()
            self.addCleanup(timer.stop)
            self.assertTrue(self.tick_event.wait(1.0), "Timer did not fire first tick")
            self.tick_event.clear()
            self.assertTrue(self.tick_event.wait(1.0), "Timer did not fire second tick")
            timer.stop()
            self.assertTrue(timer._event.is_set())
            stopped_count = self.counter
            self.tick_event.clear()
            self.assertFalse(self.tick_event.wait(0.2), "Timer fired after stop()")
            self.assertEqual(stopped_count, self.counter)
            timer.start()
            self.assertTrue(
                self.tick_event.wait(1.0), "Timer did not fire after restart"
            )
            self.assertGreater(self.counter, stopped_count)
            timer.stop()

    def test_recurring_timer_double_start_refuses_duplicate_if_stuck(self):
        entered = threading.Event()
        release = threading.Event()
        calls = []

        def blocking_target():
            calls.append(1)
            entered.set()
            release.wait(3.0)

        timer = LibreNMS.RecurringTimer(0.05, blocking_target, "stuck-timer")
        with mock.patch("LibreNMS.normalize_wait", return_value=0.02):
            timer.start()
            self.assertTrue(entered.wait(1.0))
            first_thread = timer._timer_thread
            with mock.patch.object(LibreNMS.logger, "warning") as warn_mock:
                timer.start()
            self.assertIs(timer._timer_thread, first_thread)
            self.assertTrue(
                any("still alive" in c.args[0] for c in warn_mock.call_args_list)
            )
            release.set()
            timer.stop()
            self.assertFalse(first_thread.is_alive())
            self.assertEqual(1, len(calls))

    def test_recurring_timer_zero_duration_survives(self):
        timer = LibreNMS.RecurringTimer(0, self.count, "zero-timer")
        timer.start()
        self.addCleanup(timer.stop)
        sleep(0.1)
        self.assertTrue(timer._timer_thread.is_alive())
        timer.stop()
        self.assertFalse(timer._timer_thread.is_alive())


class TestMemoryFraction(unittest.TestCase):
    """Deterministic fixtures for MemoryPressureGate.memory_fraction (no real cgroups)."""

    from LibreNMS.queuemanager import MemoryPressureGate as Gate

    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.tmp, True)

    def _cg(self):
        return path.join(self.tmp, "cg")

    def _write(self, rel, content):
        p = path.join(self._cg(), rel)
        os.makedirs(path.dirname(p), exist_ok=True)
        with open(p, "w") as fh:
            fh.write(content)

    def _meminfo(self, total, avail):
        p = path.join(self.tmp, "meminfo")
        with open(p, "w") as fh:
            fh.write("MemTotal:       %d kB\nMemAvailable:   %d kB\n" % (total, avail))
        return p

    def test_cgroup_v2_stressed(self):
        self._write("memory.current", "920000\n")
        self._write("memory.max", "1000000\n")
        self.assertAlmostEqual(self.Gate._frac_cgv2(self._cg()), 0.92)

    def test_cgroup_v2_unlimited_is_none(self):
        self._write("memory.current", "500\n")
        self._write("memory.max", "max\n")
        self.assertIsNone(self.Gate._frac_cgv2(self._cg()))

    def test_cgroup_v1_stressed(self):
        self._write("memory/memory.usage_in_bytes", "900\n")
        self._write("memory/memory.limit_in_bytes", "1000\n")
        self.assertAlmostEqual(self.Gate._frac_cgv1(self._cg()), 0.9)

    def test_cgroup_v1_unlimited_is_none(self):
        self._write("memory/memory.usage_in_bytes", "900\n")
        self._write("memory/memory.limit_in_bytes", "9223372036854771712\n")
        self.assertIsNone(self.Gate._frac_cgv1(self._cg()))

    def test_bare_metal_meminfo(self):
        self.assertAlmostEqual(self.Gate._frac_meminfo(self._meminfo(2000, 500)), 0.75)

    def test_full_fallback_to_meminfo_when_no_cgroup(self):
        # empty cgroup dir -> v2/v1 None -> meminfo used
        self.assertAlmostEqual(
            self.Gate.memory_fraction(self._cg(), self._meminfo(1000, 250)), 0.75
        )

    def test_nothing_readable_returns_none(self):
        self.assertIsNone(
            self.Gate.memory_fraction(self._cg(), path.join(self.tmp, "nope"))
        )

    def test_zero_limit_no_div_by_zero(self):
        self._write("memory.current", "5\n")
        self._write("memory.max", "0\n")
        self.assertIsNone(self.Gate._frac_cgv2(self._cg()))


class TestMemoryPressureGate(unittest.TestCase):
    """Gate behaviour (config parsing + hysteresis), independent of real memory."""

    from LibreNMS.queuemanager import MemoryPressureGate as Gate

    class _Cfg:
        def __init__(self, pct):
            self.memory_pressure_percent = pct

    def _gate(self, limit_frac, fracs):
        """A gate whose memory_fraction() yields the given sequence in turn."""
        gate = self.Gate(limit_frac)
        seq = iter(fracs)
        gate.memory_fraction = lambda *a, **k: next(seq)
        return gate

    def test_disabled_when_unset(self):
        for unset in (None, "", "   "):
            gate = self.Gate.from_config(self._Cfg(unset))
            self.assertFalse(gate.enabled)
            self.assertFalse(gate.pause_if_pressured())

    def test_from_config_enabled(self):
        gate = self.Gate.from_config(self._Cfg(85))
        self.assertTrue(gate.enabled)

    def test_from_config_rejects_out_of_range(self):
        for bad in (0, 100, -1, True):
            with self.assertRaises(ValueError):
                self.Gate.from_config(self._Cfg(bad))

    def test_from_config_rejects_non_int(self):
        with self.assertRaises(ValueError):
            self.Gate.from_config(self._Cfg("high"))

    def test_pause_when_at_or_above_limit(self):
        # 90% usage against an 85% limit -> pause (stub sleep so it is instant)
        gate = self._gate(0.85, [0.90])
        with mock.patch("LibreNMS.queuemanager.time.sleep"):
            self.assertTrue(gate.pause_if_pressured())

    def test_hysteresis_holds_between_bands(self):
        # limit 85%: pause at >=85, stay paused through the 75-85 band, resume <75
        with mock.patch("LibreNMS.queuemanager.time.sleep"):
            gate = self._gate(0.85, [0.90, 0.80, 0.74])
            self.assertTrue(gate.pause_if_pressured())  # 90% -> pause
            self.assertTrue(gate.pause_if_pressured())  # 80% -> still paused
            self.assertFalse(gate.pause_if_pressured())  # 74% -> resume

    def test_low_limit_can_still_resume(self):
        # limit 10%: resume threshold should stay positive (5%) instead of deadlocking at 0%
        with mock.patch("LibreNMS.queuemanager.time.sleep"):
            gate = self._gate(0.10, [0.12, 0.07, 0.04])
            self.assertTrue(gate.pause_if_pressured())
            self.assertTrue(gate.pause_if_pressured())
            self.assertFalse(gate.pause_if_pressured())

    def test_stop_event_interrupts_pause_sleep(self):
        gate = self._gate(0.85, [0.90])
        stop_event = threading.Event()
        stop_event.set()
        with mock.patch("LibreNMS.queuemanager.time.sleep") as sleep_mock:
            self.assertTrue(gate.pause_if_pressured(stop_event))
        sleep_mock.assert_not_called()

    def test_fails_open_when_undeterminable(self):
        gate = self._gate(0.85, [None])
        self.assertFalse(gate.pause_if_pressured())


def _current_cgroup_v2_dir():
    """Resolve this process's cgroup v2 directory, or None if not cgroup v2."""
    try:
        with open("/proc/self/cgroup") as fh:
            for line in fh:
                parts = line.strip().split(":", 2)
                if parts[0] == "0" and parts[1] == "":  # "0::/path" == cgroup v2
                    return "/sys/fs/cgroup" + parts[2]
    except OSError:
        pass
    return None


@unittest.skipUnless(
    os.getenv("LIBRENMS_MEM_SMOKE"),
    "memory-pressure smoke: set LIBRENMS_MEM_SMOKE=1 and run inside "
    "`systemd-run --scope -p MemoryMax=256M -p MemorySwapMax=0` to execute",
)
class TestMemoryPressureSmoke(unittest.TestCase):
    """End-to-end: memory_fraction() tracks a REAL cgroup v2 limit and the
    pause/resume thresholds are crossed under genuine allocation.

    Skipped by default (allocates real memory, needs a memory-limited cgroup);
    this is the harness that produced the manual confidence, kept in-tree so it
    is reviewable and reproducible rather than living only in a paste.
    """

    def test_pause_and_resume_under_real_pressure(self):
        from LibreNMS.queuemanager import MemoryPressureGate as Gate

        # Make the trajectory visible under a plain `python3 -m unittest` run
        # (unittest does not configure logging). Opt-in test only; scoped to our
        # own logger so normal/CI runs and root logging are untouched.
        smoke_logger.setLevel(logging.INFO)
        if not smoke_logger.handlers:
            _h = logging.StreamHandler(sys.stderr)
            _h.setFormatter(logging.Formatter("%(message)s"))
            smoke_logger.addHandler(_h)
            smoke_logger.propagate = False

        cg = _current_cgroup_v2_dir()
        self.assertIsNotNone(cg, "not running under cgroup v2")
        self.assertIsNotNone(
            Gate._read_int(path.join(cg, "memory.max")),
            "no real memory.max; run inside a memory-limited scope",
        )

        pause_frac = 0.85
        resume_frac = pause_frac - 0.10
        chunk = 16 * 1024 * 1024
        blocks = []
        paused = False

        for _ in range(64):
            buf = bytearray(chunk)
            for j in range(0, chunk, 4096):
                buf[j] = 1  # touch pages so they are actually resident
            blocks.append(buf)
            frac = Gate.memory_fraction(cgroup_root=cg)
            self.assertIsNotNone(frac, "probe returned None inside a limited scope")
            if frac >= pause_frac:
                paused = True
                smoke_logger.info(
                    "PAUSE at %.1f%% (%d MiB allocated, limit %d MiB)",
                    frac * 100,
                    len(blocks) * (chunk // (1024 * 1024)),
                    Gate._read_int(path.join(cg, "memory.max")) // (1024 * 1024),
                )
                break
            smoke_logger.info("allocating: %.1f%%", frac * 100)
        self.assertTrue(paused, "allocation never reached the pause threshold")

        frac = Gate.memory_fraction(cgroup_root=cg)
        while blocks:
            del blocks[len(blocks) // 2 :]
            gc.collect()
            frac = Gate.memory_fraction(cgroup_root=cg)
            smoke_logger.info("freeing: %.1f%%", frac * 100)
            if frac < resume_frac:
                smoke_logger.info("RESUME crossed at %.1f%%", frac * 100)
                break
        self.assertLess(frac, resume_frac, "freeing memory never crossed resume")


class TestDebugLoggingAndQsize(unittest.TestCase):
    """Verify qsize() is skipped when DEBUG logging is off and uses O(1) ZCARD."""

    def test_post_work_skips_qsize_when_debug_disabled(self):
        import LibreNMS.queuemanager as qm

        cfg = LibreNMS.ServiceConfig()
        manager = qm.QueueManager(
            cfg, LibreNMS.ThreadingLock(), "poller", auto_start=False
        )
        fake_queue = mock.MagicMock()
        manager._queues["poller:0"] = fake_queue

        orig_level = qm.logger.level
        try:
            qm.logger.setLevel(logging.INFO)
            manager.post_work(42, 0)
            fake_queue.put.assert_called_once_with(42)
            fake_queue.qsize.assert_not_called()

            qm.logger.setLevel(logging.DEBUG)
            manager.post_work(43, 0)
            fake_queue.qsize.assert_called_once()
        finally:
            qm.logger.setLevel(orig_level)

    def test_service_worker_skips_qsize_when_debug_disabled(self):
        import LibreNMS.queuemanager as qm

        cfg = LibreNMS.ServiceConfig()
        manager = qm.QueueManager(
            cfg, LibreNMS.ThreadingLock(), "poller", auto_start=False
        )
        fake_queue = mock.MagicMock()

        def stop_after_get(*_args, **_kwargs):
            manager.stop()
            return None

        fake_queue.get.side_effect = stop_after_get
        manager._queues["poller:0"] = fake_queue

        orig_level = qm.logger.level
        try:
            qm.logger.setLevel(logging.INFO)
            manager._service_worker(0)
            fake_queue.qsize.assert_not_called()
        finally:
            qm.logger.setLevel(orig_level)

    def test_redis_queue_qsize_uses_zcard(self):
        rq = LibreNMS.RedisUniqueQueue.__new__(LibreNMS.RedisUniqueQueue)
        rq.key = "librenms.queue:poller:0"
        rq._redis = mock.MagicMock()
        rq._redis.zcard.return_value = 7

        self.assertEqual(7, rq.qsize())
        rq._redis.zcard.assert_called_once_with("librenms.queue:poller:0")
        rq._redis.zcount.assert_not_called()

    def test_service_worker_survives_debug_qsize_exception(self):
        import LibreNMS.queuemanager as qm

        cfg = _DummyQueueConfig(enabled=False)
        lm = LibreNMS.ThreadingLock()
        processed = []

        class _TestManager(qm.QueueManager):
            def do_work(self, device_id, group):
                processed.append(device_id)
                return qm.WorkResult.SUCCESS

        manager = _TestManager(cfg, lm, "poller", uses_groups=True, auto_start=False)
        fake_queue = mock.MagicMock()

        # Persistent qsize() exception must neither kill the worker nor starve get()
        def denied_size():
            if fake_queue.qsize.call_count >= 4:
                manager.stop()
            raise RuntimeError("redis zcard denied")

        fake_queue.qsize.side_effect = denied_size
        items = iter([42])

        def next_item(*_args, **_kwargs):
            try:
                return next(items)
            except StopIteration:
                manager.stop()
                return None

        fake_queue.get.side_effect = next_item
        manager._queues["poller:0"] = fake_queue

        orig_level = qm.logger.level
        try:
            qm.logger.setLevel(logging.DEBUG)
            manager._service_worker(0)
        finally:
            qm.logger.setLevel(orig_level)

        self.assertEqual([42], processed)


class TestRedisQueueFixes(unittest.TestCase):
    """Verify Redis queue init race fix, zpopmin parsing, and Sentinel TLS forwarding."""

    def test_init_uses_atomic_cleanup_script_instead_of_type_then_delete(self):
        fake_client = mock.MagicMock()
        with mock.patch("redis.Redis", return_value=fake_client):
            rq = LibreNMS.RedisUniqueQueue("poller:0", namespace="librenms.queue")

        fake_client.ping.assert_called_once()
        fake_client.type.assert_not_called()
        fake_client.delete.assert_not_called()
        fake_client.eval.assert_called_once_with(
            LibreNMS._REDIS_QUEUE_CLEANUP_SCRIPT, 1, rq.key
        )

    def test_get_blocking_and_nonblocking_parsing(self):
        rq = LibreNMS.RedisUniqueQueue.__new__(LibreNMS.RedisUniqueQueue)
        rq.key = "librenms.queue:poller:0"
        rq._redis = mock.MagicMock()

        # bzpopmin returns (key, member, score) or None
        rq._redis.bzpopmin.return_value = (rq.key, "42", 1700000000.0)
        self.assertEqual("42", rq.get(block=True, timeout=1))

        rq._redis.bzpopmin.return_value = None
        self.assertIsNone(rq.get(block=True, timeout=1))

        # zpopmin returns [(member, score)] or []
        rq._redis.zpopmin.return_value = [("99", 1700000001.0)]
        self.assertEqual("99", rq.get_nowait())

        rq._redis.zpopmin.return_value = []
        self.assertIsNone(rq.get_nowait())

    def test_sentinel_forwards_ssl_option(self):
        fake_master = mock.MagicMock()
        fake_sentinel = mock.MagicMock()
        fake_sentinel.master_for.return_value = fake_master

        with mock.patch(
            "redis.sentinel.Sentinel", return_value=fake_sentinel
        ) as sentinel_cls:
            LibreNMS.RedisLock(
                sentinel="127.0.0.1:26379",
                sentinel_service="mymaster",
                ssl=True,
                socket_timeout=10,
            )
            self.assertTrue(sentinel_cls.call_args.kwargs.get("ssl"))

        with mock.patch(
            "redis.sentinel.Sentinel", return_value=fake_sentinel
        ) as sentinel_cls:
            LibreNMS.RedisUniqueQueue(
                "poller:0",
                sentinel="127.0.0.1:26379",
                sentinel_service="mymaster",
                ssl=True,
                socket_timeout=10,
            )
            self.assertTrue(sentinel_cls.call_args.kwargs.get("ssl"))


class _DummyQueueConfig:
    """Isolated ServiceConfig stub for deterministic QueueManager tests."""

    def __init__(self, enabled=False):
        self.unique_name = "test-poller"
        self.group = [0]
        self.distributed = False
        self.debug = False
        self.logdir = "/tmp"
        self.log_output = LibreNMS.LogOutput.NONE
        self.down_retry = 60
        self.master_timeout = 10
        self.memory_pressure_percent = None
        self.poller_renew_locks = True

        self.poller = LibreNMS.ServiceConfig.PollerConfig(1, 300)
        self.poller.enabled = enabled
        self.discovery = LibreNMS.ServiceConfig.PollerConfig(1, 21600)
        self.discovery.enabled = enabled
        self.services = LibreNMS.ServiceConfig.PollerConfig(1, 300)
        self.services.enabled = enabled
        self.alerting = LibreNMS.ServiceConfig.PollerConfig(1, 60)
        self.alerting.enabled = enabled
        self.billing = LibreNMS.ServiceConfig.PollerConfig(2, 300, 60)
        self.billing.enabled = enabled
        self.ping = LibreNMS.ServiceConfig.PollerConfig(1, 60)
        self.ping.enabled = enabled


class TestAtomicRedisLockAndQueueManagerBugs(unittest.TestCase):
    """Verify atomic Redis locks and QueueManager lock/lifecycle bug fixes."""

    def test_redis_lock_atomic_relock_and_unlock(self):
        import redis as redis_mod

        rl = LibreNMS.RedisLock.__new__(LibreNMS.RedisLock)
        rl._namespace = "librenms.lock"
        rl._redis = mock.MagicMock()

        rl._redis.set.return_value = True
        res = rl.lock("poller.device.1", "owner-a", 300, False)
        self.assertIs(res, LibreNMS.LockResult.ACQUIRED)
        self.assertTrue(res)
        rl._redis.set.assert_called_once_with(
            "librenms.lock:poller.device.1", "owner-a", ex=300, nx=True
        )
        rl._redis.get.assert_not_called()

        rl._redis.set.return_value = None
        res = rl.lock("poller.device.1", "owner-b", 300, False)
        self.assertIs(res, LibreNMS.LockResult.HELD)
        self.assertFalse(res)

        rl._redis.eval.return_value = 1
        res = rl.lock("poller.device.1", "owner-a", 60, True)
        self.assertIs(res, LibreNMS.LockResult.ACQUIRED)
        rl._redis.eval.assert_called_with(
            LibreNMS._REDIS_LOCK_RELOCK_SCRIPT,
            1,
            "librenms.lock:poller.device.1",
            "owner-a",
            60,
        )

        rl._redis.eval.return_value = 1
        self.assertTrue(rl.unlock("poller.device.1", "owner-a"))
        rl._redis.eval.assert_called_with(
            LibreNMS._REDIS_LOCK_UNLOCK_SCRIPT,
            1,
            "librenms.lock:poller.device.1",
            "owner-a",
        )
        rl._redis.delete.assert_not_called()

        rl._redis.set.side_effect = redis_mod.exceptions.ConnectionError("down")
        res = rl.lock("poller.device.2", "owner-a", 300, False)
        self.assertIs(res, LibreNMS.LockResult.ERROR)
        self.assertFalse(res)

    def test_services_unlocks_on_error_and_exception_but_keeps_down_retry(self):
        cfg = _DummyQueueConfig(enabled=False)
        lm = LibreNMS.ThreadingLock()
        with mock.patch("LibreNMS.DB"):
            mgr = LibreNMS.ServicesQueueManager(cfg, lm)

        with mock.patch("LibreNMS.call_script", return_value=(1, "boom")):
            mgr.do_work(10, 0)
        self.assertFalse(mgr.is_locked(10))

        with mock.patch("LibreNMS.call_script", side_effect=RuntimeError("crash")):
            with self.assertRaises(RuntimeError):
                mgr.do_work(11, 0)
        self.assertFalse(mgr.is_locked(11))

        with mock.patch("LibreNMS.call_script", return_value=(5, "down")):
            mgr.do_work(12, 0)
        self.assertTrue(mgr.is_locked(12))

    def test_poller_unlocks_on_exception_and_keeps_down_retry(self):
        cfg = _DummyQueueConfig(enabled=False)
        lm = LibreNMS.ThreadingLock()
        mgr = LibreNMS.PollerQueueManager(cfg, lm)

        with mock.patch("LibreNMS.call_script", side_effect=RuntimeError("crash")):
            with self.assertRaises(RuntimeError):
                mgr.do_work(20, 0)
        self.assertFalse(mgr.is_locked(20))

        with mock.patch("LibreNMS.call_script", return_value=(6, "unreachable")):
            mgr.do_work(21, 0)
        self.assertTrue(mgr.is_locked(21))

    def test_discovery_uses_full_frequency_timeout_and_unlocks_on_exception(self):
        cfg = _DummyQueueConfig(enabled=False)
        lm = LibreNMS.ThreadingLock()
        with mock.patch("LibreNMS.DB"):
            mgr = LibreNMS.DiscoveryQueueManager(cfg, lm)

        with mock.patch.object(mgr, "lock", wraps=mgr.lock) as lock_spy, mock.patch(
            "LibreNMS.call_script", return_value=(0, "ok")
        ):
            mgr.do_work(30, 0)
        lock_spy.assert_called_once_with(30, timeout=cfg.discovery.frequency)
        self.assertFalse(mgr.is_locked(30))

        with mock.patch("LibreNMS.call_script", side_effect=RuntimeError("crash")):
            with self.assertRaises(RuntimeError):
                mgr.do_work(31, 0)
        self.assertFalse(mgr.is_locked(31))

    def test_alert_raises_valid_called_process_error(self):
        from subprocess import CalledProcessError

        cfg = _DummyQueueConfig(enabled=False)
        lm = LibreNMS.ThreadingLock()
        with mock.patch("LibreNMS.DB"):
            mgr = LibreNMS.AlertQueueManager(cfg, lm)

        with mock.patch("LibreNMS.call_script", return_value=(2, "fatal")):
            with self.assertRaises(CalledProcessError) as ctx:
                mgr.do_work("alerts", 0)
        self.assertEqual(2, ctx.exception.returncode)
        self.assertEqual("alerts.php", ctx.exception.cmd)
        self.assertEqual("fatal", ctx.exception.output)

    def test_queue_manager_restart_clears_stop_event_and_processes_work(self):
        import LibreNMS.queuemanager as qm

        cfg = _DummyQueueConfig(enabled=False)
        lm = LibreNMS.ThreadingLock()
        processed = []
        done = threading.Event()

        class _TestManager(qm.QueueManager):
            def do_work(self, device_id, group):
                processed.append(device_id)
                done.set()

        mgr = _TestManager(cfg, lm, "poller", uses_groups=True, auto_start=False)
        fake_q = LibreNMS.UniqueQueue()
        mgr._queues["poller:0"] = fake_q
        orig_get = fake_q.get
        fake_q.get = lambda block=True, timeout=None: orig_get(block, 0.05)

        mgr.start()
        mgr.restart()
        mgr.post_work(77, 0)
        self.assertTrue(done.wait(2.0), "restarted worker did not process queued work")
        self.assertEqual([77], processed)
        mgr.stop_and_wait()

    def test_queue_name_rejects_bool_group(self):
        import LibreNMS.queuemanager as qm

        self.assertEqual("poller:0", qm.QueueManager.queue_name("poller", 0))
        with self.assertRaises(ValueError):
            qm.QueueManager.queue_name("poller", True)

    def test_service_worker_requeues_popped_item_when_stopping(self):
        import redis as redis_mod
        import LibreNMS.queuemanager as qm

        cfg = _DummyQueueConfig(enabled=False)
        lm = LibreNMS.ThreadingLock()
        mgr = LibreNMS.PollerQueueManager(cfg, lm)
        fake_queue = mock.MagicMock()

        def stop_while_blocked(*_args, **_kwargs):
            mgr.stop()
            return 65

        fake_queue.get.side_effect = stop_while_blocked
        mgr._queues["poller:0"] = fake_queue

        with mock.patch("LibreNMS.call_script") as call_mock:
            mgr._service_worker(0)

        call_mock.assert_not_called()
        fake_queue.put.assert_called_once_with(65)

        # Redis timeout on re-queue must return False and warn instead of claiming success
        rq = LibreNMS.RedisUniqueQueue.__new__(LibreNMS.RedisUniqueQueue)
        rq.key = "librenms.queue:poller:0"
        rq._redis = mock.MagicMock()
        rq._redis.zadd.side_effect = redis_mod.exceptions.TimeoutError("timed out")
        self.assertFalse(rq.put(65))
        self.assertFalse(rq.put_many([65, 66]))

        mgr2 = LibreNMS.PollerQueueManager(cfg, lm)
        rq.get = mock.MagicMock(side_effect=lambda *_a, **_k: (mgr2.stop(), 65)[1])
        mgr2._queues["poller:0"] = rq

        with mock.patch("LibreNMS.call_script") as call_mock:
            with mock.patch.object(qm.logger, "warning") as warn_mock:
                with mock.patch.object(qm.logger, "debug") as debug_mock:
                    mgr2._service_worker(0)

        call_mock.assert_not_called()
        warn_msgs = [c.args[0] for c in warn_mock.call_args_list]
        debug_msgs = [c.args[0] for c in debug_mock.call_args_list]
        self.assertTrue(any("uncertain/failed re-queue" in m for m in warn_msgs))
        self.assertFalse(any("stopping; re-queued" in m for m in debug_msgs))


class TestLazyQueueManagerDB(unittest.TestCase):
    """Verify queue managers do not open eager/unused MySQL connections on init."""

    def test_alert_has_no_db_and_timed_managers_connect_lazily(self):
        cfg = _DummyQueueConfig(enabled=False)
        lm = LibreNMS.ThreadingLock()

        with mock.patch("LibreNMS.DB") as db_cls:
            alert_mgr = LibreNMS.AlertQueueManager(cfg, lm)
            self.assertFalse(hasattr(alert_mgr, "_db"))
            db_cls.assert_not_called()

        for manager_cls in (
            LibreNMS.PingQueueManager,
            LibreNMS.ServicesQueueManager,
            LibreNMS.DiscoveryQueueManager,
        ):
            with mock.patch("LibreNMS.DB") as db_cls:
                manager_cls(cfg, lm)
                db_cls.assert_called_once_with(cfg, auto_connect=False)


class TestPerformanceCounterSkipsLocked(unittest.TestCase):
    """Verify locked/skipped jobs are not counted as completed device runs."""

    def test_service_worker_does_not_count_locked_devices(self):
        cfg = _DummyQueueConfig(enabled=False)
        lm = LibreNMS.ThreadingLock()
        mgr = LibreNMS.PollerQueueManager(cfg, lm)

        # Pre-lock device 50 as another owner so PollerQueueManager skips it
        self.assertTrue(lm.lock("poller.device.50", "other-poller", 300))

        fake_queue = mock.MagicMock()
        items = iter([50, 51])

        def next_item(*_args, **_kwargs):
            try:
                return next(items)
            except StopIteration:
                mgr.stop()
                return None

        fake_queue.get.side_effect = next_item
        mgr._queues["poller:0"] = fake_queue

        with mock.patch("LibreNMS.call_script", return_value=(0, "ok")) as call_mock:
            mgr._service_worker(0)

        call_mock.assert_called_once()
        _runtime, devices = mgr.performance.reset()
        self.assertEqual(1, devices)


class TestBatchedMasterDispatch(unittest.TestCase):
    """Verify chunked MGET lock checks, ZADD batching, and master dispatch batching."""

    def test_redis_lock_check_locks_uses_chunked_mget_and_fails_closed(self):
        import redis as redis_mod

        rl = LibreNMS.RedisLock.__new__(LibreNMS.RedisLock)
        rl._namespace = "librenms.lock"
        rl._redis = mock.MagicMock()

        rl._redis.mget.side_effect = [["owner-1", None], [None]]
        res = rl.check_locks(["d1", "d2", "d3"], batch_size=2)
        self.assertEqual({"d1": True, "d2": False, "d3": False}, res)
        self.assertEqual(2, rl._redis.mget.call_count)
        rl._redis.mget.assert_any_call(["librenms.lock:d1", "librenms.lock:d2"])
        rl._redis.mget.assert_any_call(["librenms.lock:d3"])

        rl._redis.mget.side_effect = redis_mod.exceptions.ConnectionError("lost")
        self.assertEqual({"d1": True, "d2": True}, rl.check_locks(["d1", "d2"]))

    def test_redis_queue_put_many_chunks_and_preserves_order(self):
        rq = LibreNMS.RedisUniqueQueue.__new__(LibreNMS.RedisUniqueQueue)
        rq.key = "librenms.queue:poller:0"
        rq._redis = mock.MagicMock()

        rq.put_many([101, 102, 101, 103], batch_size=3)
        self.assertEqual(2, rq._redis.zadd.call_count)

        first_call = rq._redis.zadd.call_args_list[0]
        self.assertEqual(rq.key, first_call.args[0])
        self.assertTrue(first_call.kwargs.get("nx"))
        mapping = first_call.args[1]
        self.assertEqual({101, 102}, set(mapping.keys()))
        self.assertLess(mapping[101], mapping[102])

        second_call = rq._redis.zadd.call_args_list[1]
        self.assertEqual({103}, set(second_call.args[1].keys()))

    def test_unique_queue_put_many_deduplicates(self):
        uq = LibreNMS.UniqueQueue()
        uq.put_many([1, 2, 1, 3])
        self.assertEqual(3, uq.qsize())
        self.assertEqual([1, 2, 3], [uq.get_nowait(), uq.get_nowait(), uq.get_nowait()])

    def test_service_dispatch_immediate_devices_batches_locks_and_posts(self):
        svc = LibreNMS.Service.__new__(LibreNMS.Service)
        svc.config = _DummyQueueConfig(enabled=False)
        svc.last_poll = {}

        lm = LibreNMS.ThreadingLock()
        lm.lock("poller.device.2", "other-node", 300)
        lm.lock("discovery.device.3", "other-node", 300)

        svc.poller_manager = LibreNMS.PollerQueueManager(svc.config, lm)
        with mock.patch("LibreNMS.DB"):
            svc.discovery_manager = LibreNMS.DiscoveryQueueManager(svc.config, lm)

        poller_q0 = mock.MagicMock()
        poller_q1 = mock.MagicMock()
        disc_q0 = mock.MagicMock()
        svc.poller_manager._queues["poller:0"] = poller_q0
        svc.poller_manager._queues["poller:1"] = poller_q1
        svc.discovery_manager._queues["discovery:0"] = disc_q0

        # rows: (device_id, poller_group, poll, discover)
        rows = [
            (1, 0, 1, 0),
            (2, 0, 1, 1),  # poller locked, discovery unlocked
            (3, 0, 1, 1),  # poller unlocked, discovery locked
            (4, 1, 1, 0),
        ]
        self.assertTrue(svc.dispatch_immediate_devices(rows))

        poller_q0.put_many.assert_called_once_with([1, 3])
        poller_q1.put_many.assert_called_once_with([4])
        disc_q0.put_many.assert_called_once_with([2])

    def test_put_many_preserves_monotonic_order_across_multiple_batches(self):
        rq = LibreNMS.RedisUniqueQueue.__new__(LibreNMS.RedisUniqueQueue)
        rq.key = "librenms.queue:poller:0"
        rq._redis = mock.MagicMock()

        items = list(range(1, 501))
        rq.put_many(items, batch_size=250)
        self.assertEqual(2, rq._redis.zadd.call_count)

        batch0 = rq._redis.zadd.call_args_list[0].args[1]
        batch1 = rq._redis.zadd.call_args_list[1].args[1]
        self.assertLess(max(batch0.values()), min(batch1.values()))

        all_scores = [batch0[i] for i in range(1, 251)] + [
            batch1[i] for i in range(251, 501)
        ]
        self.assertEqual(all_scores, sorted(all_scores))
        self.assertEqual(500, len(set(all_scores)))

    def test_master_dispatch_aborts_when_master_lease_is_lost_mid_dispatch(self):
        svc = LibreNMS.Service.__new__(LibreNMS.Service)
        svc.config = _DummyQueueConfig(enabled=False)
        svc.config.master_timeout = 10
        svc.last_poll = {}
        svc._renew_master = mock.MagicMock(return_value=False)

        lm = LibreNMS.ThreadingLock()
        svc.poller_manager = LibreNMS.PollerQueueManager(svc.config, lm)
        with mock.patch("LibreNMS.DB"):
            svc.discovery_manager = LibreNMS.DiscoveryQueueManager(svc.config, lm)

        poller_q0 = mock.MagicMock()
        poller_q1 = mock.MagicMock()
        svc.poller_manager._queues["poller:0"] = poller_q0
        svc.poller_manager._queues["poller:1"] = poller_q1

        # Simulate elapsed monotonic time > master_timeout / 2 before group 1 batch
        clock = iter([100.0, 100.1, 100.2, 106.0])
        with mock.patch("LibreNMS.service.time.monotonic", side_effect=clock):
            still_master = svc.dispatch_immediate_devices([(1, 0, 1, 0), (2, 1, 1, 0)])

        self.assertFalse(still_master)
        poller_q0.put_many.assert_called_once_with([1])
        poller_q1.put_many.assert_not_called()
        svc._renew_master.assert_called_once()

    def test_master_dispatch_aborts_before_first_batch_after_slow_db_query(self):
        svc = LibreNMS.Service.__new__(LibreNMS.Service)
        svc.config = _DummyQueueConfig(enabled=False)
        svc.config.master_timeout = 10
        svc.last_poll = {}
        svc._renew_master = mock.MagicMock(return_value=False)

        lm = LibreNMS.ThreadingLock()
        svc.poller_manager = LibreNMS.PollerQueueManager(svc.config, lm)
        with mock.patch("LibreNMS.DB"):
            svc.discovery_manager = LibreNMS.DiscoveryQueueManager(svc.config, lm)

        poller_q0 = mock.MagicMock()
        svc.poller_manager._queues["poller:0"] = poller_q0

        # Lease acquired at t=100.0; DB query finished at t=112.0 (> master_timeout/2)
        with mock.patch("LibreNMS.service.time.monotonic", return_value=112.0):
            still_master = svc.dispatch_immediate_devices(
                [(1, 0, 1, 0)], lease_checked_at=100.0
            )

        self.assertFalse(still_master)
        poller_q0.put_many.assert_not_called()
        svc._renew_master.assert_called_once()

    def test_master_dispatch_checks_lease_between_single_group_chunks_and_orders(self):
        svc = LibreNMS.Service.__new__(LibreNMS.Service)
        svc.config = _DummyQueueConfig(enabled=False)
        svc.config.master_timeout = 10
        svc.last_poll = {}
        svc._renew_master = mock.MagicMock(return_value=False)

        lm = LibreNMS.ThreadingLock()
        svc.poller_manager = LibreNMS.PollerQueueManager(svc.config, lm)
        with mock.patch("LibreNMS.DB"):
            svc.discovery_manager = LibreNMS.DiscoveryQueueManager(svc.config, lm)

        rq = LibreNMS.RedisUniqueQueue.__new__(LibreNMS.RedisUniqueQueue)
        rq.key = "librenms.queue:poller:0"
        rq._redis = mock.MagicMock()
        svc.poller_manager._queues["poller:0"] = rq

        rows = [(i, 0, 1, 0) for i in range(1, 5)]
        # batch_size=2 -> 2 chunks in group 0; lose mastership before chunk 2
        clock = iter([100.1, 100.2, 106.0])
        with mock.patch("LibreNMS.service.time.monotonic", side_effect=clock):
            still_master = svc.dispatch_immediate_devices(
                rows, lease_checked_at=100.0, batch_size=2
            )

        self.assertFalse(still_master)
        self.assertEqual(1, rq._redis.zadd.call_count)
        self.assertEqual({1, 2}, set(rq._redis.zadd.call_args_list[0].args[1].keys()))

        # When mastership holds across both chunks, scores remain strictly monotonic
        rq._redis.zadd.reset_mock()
        with mock.patch("LibreNMS.service.time.monotonic", return_value=100.1):
            still_master = svc.dispatch_immediate_devices(
                rows, lease_checked_at=100.0, batch_size=2
            )

        self.assertTrue(still_master)
        self.assertEqual(2, rq._redis.zadd.call_count)
        b0 = rq._redis.zadd.call_args_list[0].args[1]
        b1 = rq._redis.zadd.call_args_list[1].args[1]
        self.assertLess(max(b0.values()), min(b1.values()))

    def test_db_failures_demote_master_before_releasing_lock(self):
        import pymysql

        svc = LibreNMS.Service.__new__(LibreNMS.Service)
        svc.config = _DummyQueueConfig(enabled=False)
        svc.config.name = "poller-1"
        svc.config.max_db_failures = 1
        svc.config.master_resolution = 0
        svc.db_failures = 1
        svc.is_master = True
        svc._db = mock.MagicMock()
        svc._db.query.side_effect = pymysql.err.OperationalError("gone away")

        events = []
        svc.stop_dispatch_timers = lambda: events.append("stop_timers")
        svc._release_master = lambda: events.append("release_master")

        with mock.patch("LibreNMS.service.sleep"):
            result = svc.fetch_immediate_device_list()

        self.assertEqual([], result)
        self.assertFalse(svc.is_master)
        self.assertEqual(["stop_timers", "release_master"], events)

    def test_dispatch_batches_tracks_only_confirmed_publishes(self):
        import redis as redis_mod

        rq = LibreNMS.RedisUniqueQueue.__new__(LibreNMS.RedisUniqueQueue)
        rq.key = "librenms.queue:poller:0"
        rq._redis = mock.MagicMock()
        rq._redis.zcard.side_effect = redis_mod.exceptions.ResponseError("NOPERM")
        rq._redis.zadd.side_effect = redis_mod.exceptions.ResponseError("NOPERM")
        self.assertEqual(0, rq.qsize())
        self.assertFalse(rq.put(1))
        self.assertFalse(rq.put_many([1, 2]))

        svc = LibreNMS.Service.__new__(LibreNMS.Service)
        svc.config = _DummyQueueConfig(enabled=False)
        svc.config.debug = True
        svc.config.master_timeout = 10
        svc.config.master_resolution = 1
        svc.last_poll = {}

        poller_mgr = mock.MagicMock()
        poller_mgr.type = "poller"
        poller_mgr.get_unlocked.side_effect = lambda ids: list(ids)
        poller_mgr.post_work_batch.side_effect = [False, True]
        svc.poller_manager = poller_mgr
        svc.discovery_manager = mock.MagicMock()

        rows = [(device_id, 0, 1, 0) for device_id in range(1, 252)]
        with mock.patch("LibreNMS.service.time.monotonic", return_value=100.1):
            still_master = svc.dispatch_immediate_devices(
                rows, lease_checked_at=100.0, batch_size=250
            )

        self.assertTrue(still_master)
        self.assertEqual([251], list(svc.last_poll.keys()))


class TestRedisAclRetryLockAndWorkResult(unittest.TestCase):
    """Verify EVAL ACL check, failed down_retry handling, WorkResult, and Sentinel TLS."""

    def test_redis_lock_init_fails_fast_when_eval_denied_by_acl(self):
        import redis as redis_mod

        fake_client = mock.MagicMock()
        fake_client.eval.side_effect = redis_mod.exceptions.ResponseError(
            "NOPERM this user has no permissions to run the 'eval' command"
        )
        with mock.patch("redis.Redis", return_value=fake_client):
            with self.assertRaises(redis_mod.exceptions.ResponseError):
                LibreNMS.RedisLock(namespace="librenms.lock")

    def test_failed_down_retry_relock_logs_warning_and_unlocks(self):
        cfg = _DummyQueueConfig(enabled=False)
        lm = LibreNMS.ThreadingLock()
        mgr = LibreNMS.PollerQueueManager(cfg, lm)

        with mock.patch.object(mgr, "renew_lock", return_value=False), mock.patch(
            "LibreNMS.call_script", return_value=(6, "unreachable")
        ):
            result = mgr.do_work(90, 0)

        from LibreNMS.queuemanager import WorkResult

        self.assertEqual(WorkResult.UNREACHABLE, result)
        self.assertFalse(mgr.is_locked(90))

        # Stale worker with expired/unlocked lease must not resurrect a cooldown
        def expire_during_poll(*_args, **_kwargs):
            mgr.unlock(91)
            return (6, "unreachable")

        with mock.patch("LibreNMS.call_script", side_effect=expire_during_poll):
            result = mgr.do_work(91, 0)

        self.assertEqual(WorkResult.UNREACHABLE, result)
        self.assertFalse(mgr.is_locked(91))

    def test_work_result_outcomes_recorded_on_performance_counter(self):
        from LibreNMS.queuemanager import WorkResult

        cfg = _DummyQueueConfig(enabled=False)
        lm = LibreNMS.ThreadingLock()
        mgr = LibreNMS.PollerQueueManager(cfg, lm)
        lm.lock("poller.device.10", "other", 300)

        fake_queue = mock.MagicMock()
        items = iter([10, 11, 12, 13])

        def next_item(*_args, **_kwargs):
            try:
                return next(items)
            except StopIteration:
                mgr.stop()
                return None

        fake_queue.get.side_effect = next_item
        mgr._queues["poller:0"] = fake_queue

        outcomes = iter([(0, "ok"), (6, "down"), (1, "err")])
        with mock.patch(
            "LibreNMS.call_script", side_effect=lambda *a, **k: next(outcomes)
        ):
            mgr._service_worker(0)

        _runtime, devices, recorded, skipped = mgr.performance.reset_with_outcomes()
        self.assertEqual(3, devices)
        self.assertEqual(1, skipped)
        self.assertEqual(
            {
                WorkResult.SUCCESS.value: 1,
                WorkResult.UNREACHABLE.value: 1,
                WorkResult.FAILED.value: 1,
            },
            recorded,
        )
        self.assertEqual({}, mgr.performance.outcomes())

    def test_sentinel_scheme_controls_sentinel_kwargs_ssl(self):
        cfg = _DummyQueueConfig(enabled=False)
        cfg.redis_host = "localhost"
        cfg.redis_port = 6379
        cfg.redis_db = 0
        cfg.redis_user = None
        cfg.redis_pass = None
        cfg.redis_socket = None
        cfg.redis_scheme = "tls"
        cfg.redis_timeout = 10
        cfg.redis_sentinel = "127.0.0.1:26379"
        cfg.redis_sentinel_user = None
        cfg.redis_sentinel_pass = None
        cfg.redis_sentinel_service = "mymaster"
        cfg.redis_sentinel_scheme = "tls"

        svc = LibreNMS.Service.__new__(LibreNMS.Service)
        svc.config = cfg
        with mock.patch("LibreNMS.RedisLock") as rl_cls:
            svc.create_lock_manager()
            self.assertTrue(rl_cls.call_args.kwargs["ssl"])
            self.assertTrue(rl_cls.call_args.kwargs["sentinel_kwargs"]["ssl"])

        cfg.redis_sentinel_scheme = None
        with mock.patch("LibreNMS.RedisLock") as rl_cls:
            svc.create_lock_manager()
            self.assertTrue(rl_cls.call_args.kwargs["ssl"])
            self.assertNotIn("ssl", rl_cls.call_args.kwargs["sentinel_kwargs"])

    def test_log_performance_stats_emits_structured_outcomes_summary(self):
        import LibreNMS.service as svc_mod

        svc = LibreNMS.Service.__new__(LibreNMS.Service)
        svc.config = _DummyQueueConfig(enabled=False)
        svc.config.node_id = "node-1"
        svc.config.name = "poller-1"
        svc.is_master = False
        svc._poller_details_time = 9999999999.0
        svc._db = mock.MagicMock()

        lm = LibreNMS.ThreadingLock()
        poller_mgr = LibreNMS.PollerQueueManager(svc.config, lm)
        poller_mgr._queues["poller:0"] = mock.MagicMock()
        poller_mgr._queues["poller:0"].qsize.return_value = 0
        poller_mgr.performance.add(5.0, outcome="success")
        poller_mgr.performance.add(2.0, outcome="unreachable")
        poller_mgr.performance.add(1.0, outcome="failed")
        poller_mgr.performance.add_skip()
        poller_mgr.performance.add_lock_error()
        svc.queue_managers = {"poller": poller_mgr}

        with mock.patch.object(svc_mod.logger, "info") as info_mock:
            svc.log_performance_stats()

        summary_calls = [
            c.args for c in info_mock.call_args_list if "stats: completed=" in c.args[0]
        ]
        self.assertEqual(1, len(summary_calls))
        self.assertEqual(("poller", 3, 8, 1, 1, 1, 1, 1), summary_calls[0][1:])

    def test_log_performance_stats_survives_qsize_error_and_timer_stays_alive(self):
        svc = LibreNMS.Service.__new__(LibreNMS.Service)
        svc.config = _DummyQueueConfig(enabled=False)
        svc.config.node_id = "node-1"
        svc.config.name = "poller-1"
        svc.is_master = False
        svc._poller_details_time = 9999999999.0
        svc._db = mock.MagicMock()

        lm = LibreNMS.ThreadingLock()
        poller_mgr = LibreNMS.PollerQueueManager(svc.config, lm)
        bad_q = mock.MagicMock()
        bad_q.qsize.side_effect = RuntimeError("NOPERM ZCARD")
        poller_mgr._queues["poller:0"] = bad_q
        poller_mgr.performance.add(4.0, outcome="success")

        alert_mgr = LibreNMS.AlertQueueManager(svc.config, lm)
        good_q = mock.MagicMock()
        good_q.qsize.return_value = 3
        alert_mgr._queues["alerting:0"] = good_q
        alert_mgr.performance.add(1.0, outcome="success")

        svc.queue_managers = {"poller": poller_mgr, "alerting": alert_mgr}
        svc.log_performance_stats()

        inserts = [
            c.args[0]
            for c in svc._db.query.call_args_list
            if "INSERT INTO poller_cluster_stats" in c.args[0]
        ]
        self.assertEqual(2, len(inserts))
        self.assertIn('"poller", 0, 1, 4', inserts[0])
        self.assertIn('"alerting", 3, 1, 1', inserts[1])

        # RecurringTimer must survive an unhandled callback exception
        calls = []
        done = threading.Event()

        def flaky():
            calls.append(1)
            if len(calls) == 1:
                raise RuntimeError("transient callback boom")
            done.set()

        timer = LibreNMS.RecurringTimer(0.05, flaky, "test-timer")
        with mock.patch("LibreNMS.normalize_wait", return_value=0.02):
            timer.start()
            self.addCleanup(timer.stop)
            self.assertTrue(done.wait(1.0), "RecurringTimer died after exception")
        self.assertGreaterEqual(len(calls), 2)

    def test_alert_and_billing_return_work_result(self):
        from LibreNMS.queuemanager import WorkResult

        cfg = _DummyQueueConfig(enabled=False)
        lm = LibreNMS.ThreadingLock()
        alert_mgr = LibreNMS.AlertQueueManager(cfg, lm)
        billing_mgr = LibreNMS.BillingQueueManager(cfg, lm)

        with mock.patch("LibreNMS.call_script", return_value=(0, "ok")):
            self.assertEqual(WorkResult.SUCCESS, alert_mgr.do_work("alerts", 0))
            self.assertEqual(WorkResult.SUCCESS, billing_mgr.do_work("calculate", 0))

        with mock.patch("LibreNMS.call_script", return_value=(1, "err")):
            self.assertEqual(WorkResult.FAILED, alert_mgr.do_work("alerts", 0))
            self.assertEqual(WorkResult.FAILED, billing_mgr.do_work("poll", 0))

    def test_service_worker_records_failed_on_do_work_exception_not_dequeue_error(self):
        cfg = _DummyQueueConfig(enabled=False)
        lm = LibreNMS.ThreadingLock()
        alert_mgr = LibreNMS.AlertQueueManager(cfg, lm)

        fake_queue = mock.MagicMock()
        steps = iter([RuntimeError("queue blip"), "alerts", "alerts", "alerts"])

        def next_step(*_args, **_kwargs):
            try:
                item = next(steps)
            except StopIteration:
                alert_mgr.stop()
                return None
            if isinstance(item, Exception):
                raise item
            return item

        fake_queue.get.side_effect = next_step
        alert_mgr._queues["alerting:0"] = fake_queue

        with mock.patch(
            "LibreNMS.call_script",
            side_effect=[(0, "ok"), (1, "warning"), (2, "fatal")],
        ):
            alert_mgr._service_worker(0)

        _, jobs_count, outcomes, skips = alert_mgr.performance.reset_with_outcomes()
        self.assertEqual(
            (3, {"success": 1, "failed": 2}, 0), (jobs_count, outcomes, skips)
        )

    def test_lock_error_tracked_separately_from_locked_skips(self):
        cfg = _DummyQueueConfig(enabled=False)

        class _PartialErrorLock(LibreNMS.ThreadingLock):
            def lock(self, name, owner, expiration, allow_owner_relock=False):
                if name.endswith(".11"):
                    return LibreNMS.LockResult.ERROR
                return super().lock(name, owner, expiration, allow_owner_relock)

        lm = _PartialErrorLock()
        mgr = LibreNMS.PollerQueueManager(cfg, lm)
        self.assertTrue(lm.lock("poller.device.10", "other-node", 300))

        fake_queue = mock.MagicMock()
        items = iter([10, 11, 12])

        def next_item(*_args, **_kwargs):
            try:
                return next(items)
            except StopIteration:
                mgr.stop()
                return None

        fake_queue.get.side_effect = next_item
        mgr._queues["poller:0"] = fake_queue

        with mock.patch("LibreNMS.call_script", return_value=(0, "ok")) as call_mock:
            mgr._service_worker(0)

        call_mock.assert_called_once()
        _, jobs_count, outcomes, skips = mgr.performance.reset_with_outcomes()
        self.assertEqual(1, jobs_count)
        self.assertEqual(1, skips)
        self.assertEqual({"success": 1, "lock_error": 1}, outcomes)


class TestLockRenewal(unittest.TestCase):
    """Verify strict atomic renew_lock() and bounded single-thread LockRenewer."""

    def test_threading_lock_renew_only_extends_active_owned_lock(self):
        lm = LibreNMS.ThreadingLock()
        self.assertFalse(lm.renew_lock("poller.device.1", "owner-a", 10))

        self.assertTrue(lm.lock("poller.device.1", "owner-a", 1))
        self.assertFalse(lm.renew_lock("poller.device.1", "owner-b", 10))
        self.assertTrue(lm.renew_lock("poller.device.1", "owner-a", 10))

        self.assertTrue(lm.unlock("poller.device.1", "owner-a"))
        # Must never resurrect an unlocked/expired key
        self.assertFalse(lm.renew_lock("poller.device.1", "owner-a", 10))
        self.assertFalse(lm.check_lock("poller.device.1"))

    def test_redis_lock_renew_uses_strict_compare_and_expire_lua(self):
        import redis as redis_mod

        rl = LibreNMS.RedisLock.__new__(LibreNMS.RedisLock)
        rl._namespace = "librenms.lock"
        rl._redis = mock.MagicMock()

        rl._redis.eval.return_value = 1
        res = rl.renew_lock("poller.device.5", "owner-a", 300)
        self.assertIs(res, LibreNMS.RenewalResult.RENEWED)
        self.assertTrue(res)
        rl._redis.eval.assert_called_with(
            LibreNMS._REDIS_LOCK_RENEW_SCRIPT,
            1,
            "librenms.lock:poller.device.5",
            "owner-a",
            300,
        )

        rl._redis.eval.return_value = 0
        res = rl.renew_lock("poller.device.5", "owner-a", 300)
        self.assertIs(res, LibreNMS.RenewalResult.OWNERSHIP_LOST)
        self.assertFalse(res)

        rl._redis.eval.side_effect = redis_mod.exceptions.ConnectionError("down")
        res = rl.renew_lock("poller.device.5", "owner-a", 300)
        self.assertIs(res, LibreNMS.RenewalResult.ERROR)
        self.assertFalse(res)

    def test_lock_renewer_from_config_parsing(self):
        from LibreNMS.queuemanager import LockRenewer

        lm = LibreNMS.ThreadingLock()
        for raw, expected in [
            (None, True),
            ("", True),
            ("   ", True),
            (True, True),
            (False, False),
            (1, True),
            (0, False),
            ("1", True),
            ("  1  ", True),
            ("true", True),
            ("yes", True),
            ("on", True),
            ("0", False),
            ("  false  ", False),
            ("false", False),
            ("no", False),
            ("off", False),
        ]:
            cfg = _DummyQueueConfig(enabled=False)
            cfg.poller_renew_locks = raw
            renewer = LockRenewer.from_config(cfg, lm)
            self.assertEqual(expected, renewer.enabled)

        for bad in ("maybe", "tru", 123):
            cfg = _DummyQueueConfig(enabled=False)
            cfg.poller_renew_locks = bad
            with self.assertRaises(ValueError):
                LockRenewer.from_config(cfg, lm)

    def test_lock_renewer_retries_after_transient_redis_error(self):
        from LibreNMS.queuemanager import LockRenewer

        results = iter(
            [
                LibreNMS.RenewalResult.ERROR,
                LibreNMS.RenewalResult.RENEWED,
                LibreNMS.RenewalResult.RENEWED,
            ]
        )
        attempts = []
        retried = threading.Event()

        class _FlakyRedisLock(LibreNMS.ThreadingLock):
            def renew_lock(self, name, owner, expiration):
                res = next(results, LibreNMS.RenewalResult.RENEWED)
                attempts.append(res)
                if len(attempts) >= 2:
                    retried.set()
                return res

        renewer = LockRenewer(_FlakyRedisLock(), enabled=True, type_desc="poller")
        renewer._RESOLUTION = 0.02
        renewer._CIRCUIT_BACKOFF_BASE = 0.05
        renewer.start()
        self.addCleanup(renewer.stop)

        with renewer.keep("poller.device.flaky", "owner-1", 1.0, max_duration=5.0):
            self.assertTrue(retried.wait(2.0), "LockRenewer did not retry after ERROR")

        self.assertGreaterEqual(len(attempts), 2)
        self.assertIs(attempts[0], LibreNMS.RenewalResult.ERROR)
        self.assertIs(attempts[1], LibreNMS.RenewalResult.RENEWED)

    def test_lock_renewer_circuit_breaker_backoff_and_reset(self):
        from LibreNMS.queuemanager import LockRenewer, _LeaseEntry

        clock = {"now": 100.0}
        calls = []
        response = {"result": LibreNMS.RenewalResult.ERROR}

        class _BackoffLock(LibreNMS.ThreadingLock):
            def renew_lock(self, name, owner, expiration):
                calls.append((name, clock["now"]))
                return response["result"]

        renewer = LockRenewer(_BackoffLock(), enabled=True, type_desc="poller")
        entry_a = _LeaseEntry("owner-1", 300, 0.0, 100.0, 1000.0)
        entry_b = _LeaseEntry("owner-1", 300, 0.0, 100.0, 1000.0)
        renewer._held["poller.device.a"] = entry_a
        renewer._held["poller.device.b"] = entry_b

        expected_backoffs = [1.0, 2.0, 4.0, 8.0, 15.0, 15.0]
        with mock.patch(
            "LibreNMS.queuemanager.time.monotonic", side_effect=lambda: clock["now"]
        ):
            for idx, expected_delay in enumerate(expected_backoffs):
                before_count = len(calls)
                entry_a.next_due = clock["now"]
                entry_b.next_due = clock["now"]
                renewer._renew_once()
                # Only one entry probed per outage tick (remaining entry skipped)
                self.assertEqual(before_count + 1, len(calls))
                self.assertEqual(clock["now"] + expected_delay, renewer._backoff_until)
                self.assertEqual(idx + 1, renewer._backoff_failures)
                # Calls inside backoff window are suppressed
                clock["now"] += expected_delay - 0.1
                renewer._renew_once()
                self.assertEqual(before_count + 1, len(calls))
                clock["now"] += 0.1

            # Clean response resets circuit breaker immediately
            response["result"] = LibreNMS.RenewalResult.RENEWED
            entry_a.next_due = clock["now"]
            entry_b.next_due = clock["now"]
            renewer._renew_once()
            self.assertEqual(0, renewer._backoff_failures)
            self.assertEqual(0.0, renewer._backoff_until)
            self.assertEqual(len(expected_backoffs) + 2, len(calls))

    def test_lock_renewer_stop_bounded_timeout(self):
        from LibreNMS.queuemanager import LockRenewer
        import time as time_mod

        entered = threading.Event()
        release = threading.Event()

        class _HangingLock(LibreNMS.ThreadingLock):
            def renew_lock(self, name, owner, expiration):
                entered.set()
                release.wait(2.0)
                return LibreNMS.RenewalResult.RENEWED

        renewer = LockRenewer(_HangingLock(), enabled=True, type_desc="poller")
        renewer._RESOLUTION = 0.02
        renewer.start()
        with renewer.keep("poller.device.hang", "owner-1", 1.0, max_duration=5.0):
            self.assertTrue(entered.wait(1.0))
            started = time_mod.monotonic()
            renewer.stop(timeout=0.05)
            elapsed = time_mod.monotonic() - started
            self.assertLess(elapsed, 0.5)
        release.set()

    def test_lock_renewer_caps_retry_delay_by_remaining_lease_time(self):
        from LibreNMS.queuemanager import LockRenewer, _LeaseEntry

        clock = {"now": 20.0}

        class _SlowRedisLock(LibreNMS.ThreadingLock):
            def __init__(self, delay, result):
                super().__init__()
                self._delay = delay
                self._result = result

            def renew_lock(self, name, owner, expiration):
                clock["now"] += self._delay
                return self._result

        # 60s TTL acquired at t=0 -> expires_at=60, first due at t=20.
        # Renewal blocks 31s and fails at t=51 (remaining=9s).
        # Retry must be scheduled before t=60 (at t=55.5), not t=61.
        slow_err = LockRenewer(
            _SlowRedisLock(31.0, LibreNMS.RenewalResult.ERROR),
            enabled=True,
            type_desc="poller",
        )
        entry = _LeaseEntry("owner-1", 60, 0.0, 20.0, 900.0)
        slow_err._held["poller.device.slow"] = entry
        with mock.patch(
            "LibreNMS.queuemanager.time.monotonic", side_effect=lambda: clock["now"]
        ):
            slow_err._renew_once()

        self.assertTrue(entry.active)
        self.assertEqual(55.5, entry.next_due)
        self.assertLess(entry.next_due, entry.expires_at)

        # Slow successful renewal starting at t=20 and returning at t=45 sets
        # conservative expires_at=80 (attempt_started + ttl) and schedules before 80.
        clock["now"] = 20.0
        slow_ok = LockRenewer(
            _SlowRedisLock(25.0, LibreNMS.RenewalResult.RENEWED),
            enabled=True,
            type_desc="poller",
        )
        ok_entry = _LeaseEntry("owner-1", 60, 0.0, 20.0, 900.0)
        slow_ok._held["poller.device.ok"] = ok_entry
        with mock.patch(
            "LibreNMS.queuemanager.time.monotonic", side_effect=lambda: clock["now"]
        ):
            slow_ok._renew_once()

        self.assertEqual(80.0, ok_entry.expires_at)
        self.assertEqual(62.5, ok_entry.next_due)
        self.assertLess(ok_entry.next_due, ok_entry.expires_at)

    def test_lock_renewer_extends_active_lock_and_stops_before_down_retry(self):
        from LibreNMS.queuemanager import LockRenewer

        lm = LibreNMS.ThreadingLock()
        renewer = LockRenewer(lm, enabled=True, type_desc="poller")
        renewer._RESOLUTION = 0.02
        renewer.start()
        self.addCleanup(renewer.stop)

        self.assertTrue(lm.lock("poller.device.42", "owner-1", 1.0))
        initial_expiry = lm._locks["poller.device.42"][1]
        twice_renewed = threading.Event()
        orig_renew = lm.renew_lock

        def tracking_renew(*args, **kwargs):
            res = orig_renew(*args, **kwargs)
            if tracking_renew.count + 1 >= 2:
                twice_renewed.set()
            tracking_renew.count += 1
            return res

        tracking_renew.count = 0
        with mock.patch.object(lm, "renew_lock", side_effect=tracking_renew):
            with renewer.keep("poller.device.42", "owner-1", 1.0, max_duration=5.0):
                self.assertTrue(
                    twice_renewed.wait(2.0), "Lock was not renewed at least twice"
                )
            extended_expiry = lm._locks["poller.device.42"][1]
            self.assertGreater(extended_expiry, initial_expiry)
            calls_at_exit = tracking_renew.count
            self.assertGreaterEqual(calls_at_exit, 2)
            # Re-lock for short down_retry after keep() exits: renewer must not touch it
            self.assertTrue(lm.lock("poller.device.42", "owner-1", 0.25, True))
            sleep(0.45)
            self.assertEqual(calls_at_exit, tracking_renew.count)
            self.assertFalse(lm.check_lock("poller.device.42"))

    def test_lock_renewer_stops_on_lost_ownership_and_max_duration(self):
        from LibreNMS.queuemanager import LockRenewer

        lm = LibreNMS.ThreadingLock()
        renewer = LockRenewer(lm, enabled=True, type_desc="poller")
        renewer._RESOLUTION = 0.02
        renewer.start()
        self.addCleanup(renewer.stop)

        # Lost ownership: lock not held by owner-1 -> stops renewing after first failed tick
        lost_called = threading.Event()
        orig_renew = lm.renew_lock

        def spy_lost(*args, **kwargs):
            res = orig_renew(*args, **kwargs)
            lost_called.set()
            return res

        with mock.patch.object(lm, "renew_lock", side_effect=spy_lost) as renew_spy:
            with renewer.keep("poller.device.lost", "owner-1", 0.5, max_duration=5.0):
                self.assertTrue(lost_called.wait(2.0))
                sleep(0.25)
            self.assertEqual(1, renew_spy.call_count)

        # Max renewal duration reached -> stops renewing bounded lease
        self.assertTrue(lm.lock("poller.device.slow", "owner-1", 10))
        cap_called = threading.Event()

        def spy_cap(*args, **kwargs):
            res = orig_renew(*args, **kwargs)
            cap_called.set()
            return res

        with mock.patch.object(lm, "renew_lock", side_effect=spy_cap) as renew_spy:
            with renewer.keep("poller.device.slow", "owner-1", 0.5, max_duration=0.45):
                self.assertTrue(cap_called.wait(2.0))
                sleep(0.55)
                count_after_cap = renew_spy.call_count
                sleep(0.25)
                self.assertEqual(count_after_cap, renew_spy.call_count)
            self.assertGreaterEqual(count_after_cap, 1)

    def test_lock_renewer_isolates_failing_lock_from_healthy_locks(self):
        from LibreNMS.queuemanager import LockRenewer

        calls = {"bad": 0, "good": 0}
        done = threading.Event()

        class _ExplodingLock(LibreNMS.ThreadingLock):
            def renew_lock(self, name, owner, expiration):
                if name.endswith("bad"):
                    calls["bad"] += 1
                    if calls["good"] >= 2 and calls["bad"] >= 2:
                        done.set()
                    raise RuntimeError("transient error")
                calls["good"] += 1
                if calls["good"] >= 2 and calls["bad"] >= 2:
                    done.set()
                return True

        renewer = LockRenewer(_ExplodingLock(), enabled=True, type_desc="poller")
        renewer._RESOLUTION = 0.02
        renewer.start()
        self.addCleanup(renewer.stop)

        with renewer.keep("poller.device.bad", "owner-1", 1.0, max_duration=5.0):
            with renewer.keep("poller.device.good", "owner-1", 1.0, max_duration=5.0):
                self.assertTrue(done.wait(2.0), "Expected both locks to be attempted")

        self.assertGreaterEqual(calls["good"], 2)
        self.assertGreaterEqual(calls["bad"], 2)

    def test_lock_renewer_restarts_cleanly(self):
        from LibreNMS.queuemanager import LockRenewer

        renewer = LockRenewer(LibreNMS.ThreadingLock(), enabled=True)
        renewer._RESOLUTION = 0.05
        renewer.start()
        first = renewer._thread
        self.assertTrue(first.is_alive())
        renewer.stop()
        self.assertFalse(first.is_alive())

        renewer.start()
        self.addCleanup(renewer.stop)
        self.assertIsNot(first, renewer._thread)
        self.assertTrue(renewer._thread.is_alive())

    def test_redis_check_locks_handles_response_error(self):
        import redis

        lock = LibreNMS.RedisLock.__new__(LibreNMS.RedisLock)
        lock._namespace = "librenms"

        class _FailRedis:
            def mget(self, keys):
                raise redis.exceptions.ResponseError("READONLY replica")

            def get(self, key):
                raise redis.exceptions.ResponseError("READONLY replica")

        lock._redis = _FailRedis()
        self.assertTrue(lock.check_lock("poller.1"))
        self.assertEqual(
            lock.check_locks(["poller.1", "poller.2"]),
            {"poller.1": True, "poller.2": True},
        )

    def test_dispatch_immediate_devices_empty_confirms_master_lease(self):
        import time
        from types import SimpleNamespace

        svc = LibreNMS.Service.__new__(LibreNMS.Service)
        svc.config = SimpleNamespace(master_timeout=10, debug=False)
        renew_calls = []
        svc._renew_master = lambda: renew_calls.append(1) or False

        stale_ts = time.monotonic() - 6.0
        still_master = svc.dispatch_immediate_devices([], lease_checked_at=stale_ts)
        self.assertFalse(still_master)
        self.assertEqual(len(renew_calls), 1)

    def test_put_many_and_check_locks_abort_remaining_chunks_on_redis_error(self):
        import redis as redis_mod

        rq = LibreNMS.RedisUniqueQueue.__new__(LibreNMS.RedisUniqueQueue)
        rq.key = "librenms.queue:poller:0"
        rq._redis = mock.MagicMock()
        rq._redis.zadd.side_effect = [
            1,
            redis_mod.exceptions.ConnectionError("lost"),
            1,
        ]
        self.assertFalse(rq.put_many([1, 2, 3, 4, 5, 6], batch_size=2))
        self.assertEqual(2, rq._redis.zadd.call_count)

        rl = LibreNMS.RedisLock.__new__(LibreNMS.RedisLock)
        rl._namespace = "librenms.lock"
        rl._redis = mock.MagicMock()
        rl._redis.mget.side_effect = [
            ["owner-1", None],
            redis_mod.exceptions.TimeoutError("timed out"),
            [None, None],
        ]
        res = rl.check_locks(["d0", "d1", "d2", "d3", "d4", "d5"], batch_size=2)
        self.assertEqual(2, rl._redis.mget.call_count)
        self.assertEqual(
            {
                "d0": True,
                "d1": False,
                "d2": True,
                "d3": True,
                "d4": True,
                "d5": True,
            },
            res,
        )

    def test_service_config_populate_normalizes_schemes_and_renew_locks_env(self):
        base_config = {
            "schedule_type": {},
            "rrd": {},
        }
        with mock.patch("LibreNMS.get_config_data", return_value=base_config):
            # Whitespace-only DISPATCHER_RENEW_LOCKS must fall back to legacy alias
            with mock.patch.dict(
                os.environ,
                {
                    "DISPATCHER_RENEW_LOCKS": "   ",
                    "LIBRENMS_POLLER_RENEW_LOCKS": "0",
                    "REDIS_SENTINEL_SCHEME": "TLS",
                    "REDIS_SCHEME": "  REDISS  ",
                },
                clear=True,
            ):
                cfg = LibreNMS.ServiceConfig()
                cfg.populate()
                self.assertEqual("0", cfg.poller_renew_locks)
                self.assertEqual("tls", cfg.redis_sentinel_scheme)
                self.assertEqual("rediss", cfg.redis_scheme)

            # Empty string REDIS_SENTINEL_SCHEME normalizes to None
            with mock.patch.dict(
                os.environ,
                {"REDIS_SENTINEL_SCHEME": "   ", "REDIS_SCHEME": ""},
                clear=True,
            ):
                cfg = LibreNMS.ServiceConfig()
                cfg.populate()
                self.assertIsNone(cfg.redis_sentinel_scheme)
                self.assertIsNone(cfg.redis_scheme)

            # Invalid REDIS_SENTINEL_SCHEME raises ValueError loudly
            with mock.patch.dict(
                os.environ,
                {"REDIS_SENTINEL_SCHEME": "http"},
                clear=True,
            ):
                cfg = LibreNMS.ServiceConfig()
                with self.assertRaises(ValueError):
                    cfg.populate()

    def test_sentinel_tls_omits_unix_socket_path_in_lock_and_queue_managers(self):
        cfg = _DummyQueueConfig(enabled=False)
        cfg.redis_host = "redis-host"
        cfg.redis_port = 6379
        cfg.redis_db = 0
        cfg.redis_user = None
        cfg.redis_pass = None
        cfg.redis_socket = "/var/run/redis/redis.sock"
        cfg.redis_scheme = "rediss"
        cfg.redis_timeout = 10
        cfg.redis_sentinel = "127.0.0.1:26379"
        cfg.redis_sentinel_user = None
        cfg.redis_sentinel_pass = None
        cfg.redis_sentinel_service = "mymaster"
        cfg.redis_sentinel_scheme = " TLS "

        svc = LibreNMS.Service.__new__(LibreNMS.Service)
        svc.config = cfg
        with mock.patch("LibreNMS.RedisLock") as rl_cls:
            svc.create_lock_manager()
            self.assertTrue(rl_cls.call_args.kwargs["ssl"])
            self.assertTrue(rl_cls.call_args.kwargs["sentinel_kwargs"]["ssl"])
            self.assertNotIn(
                "unix_socket_path", rl_cls.call_args.kwargs["sentinel_kwargs"]
            )

        qm = LibreNMS.PollerQueueManager(cfg, LibreNMS.ThreadingLock())
        with mock.patch("LibreNMS.RedisUniqueQueue") as rq_cls:
            qm._create_queue("poller", 0)
            self.assertTrue(rq_cls.call_args.kwargs["ssl"])
            self.assertTrue(rq_cls.call_args.kwargs["sentinel_kwargs"]["ssl"])
            self.assertNotIn(
                "unix_socket_path", rq_cls.call_args.kwargs["sentinel_kwargs"]
            )

        # Invalid scheme propagates ValueError instead of falling back silently
        cfg.redis_sentinel_scheme = "bogus"
        with self.assertRaises(ValueError):
            svc.create_lock_manager()
        with self.assertRaises(ValueError):
            qm._create_queue("poller", 0)

    def test_post_work_batch_forwards_start_offset_without_base_time(self):
        cfg = _DummyQueueConfig(enabled=False)
        mgr = LibreNMS.PollerQueueManager(cfg, LibreNMS.ThreadingLock())
        fake_q = mock.MagicMock()
        fake_q.put_many.return_value = True
        mgr._queues["poller:0"] = fake_q

        self.assertTrue(mgr.post_work_batch([10, 11], 0, start_offset=250))
        fake_q.put_many.assert_called_once_with(
            [10, 11], base_time=None, start_offset=250
        )

    def test_service_worker_logs_accurate_status_per_work_result(self):
        import LibreNMS.queuemanager as qm_mod

        cfg = _DummyQueueConfig(enabled=False)
        mgr = LibreNMS.PollerQueueManager(cfg, LibreNMS.ThreadingLock())
        fake_queue = mock.MagicMock()
        items = iter([1, 2, 3])

        def next_item(*_args, **_kwargs):
            try:
                return next(items)
            except StopIteration:
                mgr.stop()
                return None

        fake_queue.get.side_effect = next_item
        mgr._queues["poller:0"] = fake_queue

        with mock.patch(
            "LibreNMS.call_script", side_effect=[(0, "ok"), (6, "down"), (1, "err")]
        ), mock.patch.object(qm_mod.logger, "info") as info_mock, mock.patch.object(
            qm_mod.logger, "warning"
        ) as warn_mock:
            mgr._service_worker(0)

        info_msgs = [c.args[0] for c in info_mock.call_args_list]
        warn_msgs = [c.args[0] for c in warn_mock.call_args_list]
        self.assertTrue(any(m.startswith("Finished ") for m in info_msgs))
        self.assertTrue(any(m.startswith("Unreachable ") for m in info_msgs))
        self.assertTrue(any(m.startswith("Failed ") for m in warn_msgs))
        self.assertFalse(any(m.startswith("Completed ") for m in info_msgs + warn_msgs))

    def test_service_shutdown_stops_dispatch_once_per_manager(self):
        cfg = _DummyQueueConfig(enabled=False)
        cfg.watchdog_enabled = False
        lm = LibreNMS.ThreadingLock()
        alert_mgr = LibreNMS.AlertQueueManager(cfg, lm)
        svc = LibreNMS.Service.__new__(LibreNMS.Service)
        svc.config = cfg
        svc.queue_managers = {"alerting": alert_mgr}
        svc._release_master = mock.MagicMock()
        svc.daily_timer = mock.MagicMock()
        svc.stats_timer = mock.MagicMock()
        svc.systemd_watchdog_timer = mock.MagicMock()
        svc.exit = mock.MagicMock()

        with mock.patch.object(
            alert_mgr, "stop_dispatch", wraps=alert_mgr.stop_dispatch
        ) as stop_disp:
            svc.shutdown()
            self.assertEqual(1, stop_disp.call_count)


if __name__ == "__main__":
    unittest.main()
