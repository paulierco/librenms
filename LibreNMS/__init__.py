import json
import logging
import os
import re
import signal
import subprocess
import sys
import tempfile
import threading
import timeit
from collections import deque
from enum import Enum
from logging.handlers import RotatingFileHandler
from queue import Queue
from time import time

from math import ceil

from .command_runner import command_runner
from .queuemanager import (
    AlertQueueManager,
    BillingQueueManager,
    DiscoveryQueueManager,
    PingQueueManager,
    PollerQueueManager,
    ServicesQueueManager,
)
from .service import Service, ServiceConfig, LogOutput

# Hard limit script execution time so we don't get to "hang"
DEFAULT_SCRIPT_TIMEOUT = 3600
MAX_LOGFILE_SIZE = (1024**2) * 10  # 10 Megabytes max log files

logger = logging.getLogger(__name__)

# Logging functions ########################################################
# Original logger functions from ofunctions.logger_utils package

FORMATTER = logging.Formatter("%(asctime)s :: %(levelname)s :: %(message)s")


def logger_get_console_handler():
    try:
        console_handler = logging.StreamHandler(sys.stdout)
    except OSError as exc:
        print("Cannot log to stdout, trying stderr. Message %s" % exc)
        try:
            console_handler = logging.StreamHandler(sys.stderr)
            console_handler.setFormatter(FORMATTER)
            return console_handler
        except OSError as exc:
            print("Cannot log to stderr neither. Message %s" % exc)
            return False
    else:
        console_handler.setFormatter(FORMATTER)
        return console_handler


def logger_get_file_handler(log_file):
    err_output = None
    try:
        file_handler = RotatingFileHandler(
            log_file,
            mode="a",
            encoding="utf-8",
            maxBytes=MAX_LOGFILE_SIZE,
            backupCount=3,
        )
    except OSError as exc:
        try:
            print(
                "Cannot create logfile. Trying to obtain temporary log file.\nMessage: %s"
                % exc
            )
            err_output = str(exc)
            temp_log_file = tempfile.gettempdir() + os.sep + __name__ + ".log"
            print("Trying temporary log file in " + temp_log_file)
            file_handler = RotatingFileHandler(
                temp_log_file,
                mode="a",
                encoding="utf-8",
                maxBytes=MAX_LOGFILE_SIZE,
                backupCount=1,
            )
            file_handler.setFormatter(FORMATTER)
            err_output += "\nUsing [%s]" % temp_log_file
            return file_handler, err_output
        except OSError as exc:
            print(
                "Cannot create temporary log file either. Will not log to file. Message: %s"
                % exc
            )
            return False
    else:
        file_handler.setFormatter(FORMATTER)
        return file_handler, err_output


def logger_get_logger(log_file=None, temp_log_file=None, debug=False):
    # If a name is given to getLogger, than modules can't log to the root logger
    _logger = logging.getLogger()
    if debug is True:
        _logger.setLevel(logging.DEBUG)
    else:
        _logger.setLevel(logging.INFO)
    console_handler = logger_get_console_handler()
    if console_handler:
        _logger.addHandler(console_handler)
    if log_file is not None:
        file_handler, err_output = logger_get_file_handler(log_file)
        if file_handler:
            _logger.addHandler(file_handler)
            _logger.propagate = False
            if err_output is not None:
                print(err_output)
                _logger.warning(
                    "Failed to use log file [%s], %s.", log_file, err_output
                )
    if temp_log_file is not None:
        if os.path.isfile(temp_log_file):
            try:
                os.remove(temp_log_file)
            except OSError:
                logger.warning("Cannot remove temp log file [%s]." % temp_log_file)
        file_handler, err_output = logger_get_file_handler(temp_log_file)
        if file_handler:
            _logger.addHandler(file_handler)
            _logger.propagate = False
            if err_output is not None:
                print(err_output)
                _logger.warning(
                    "Failed to use log file [%s], %s.", log_file, err_output
                )
    return _logger


# Generic functions ########################################################


def check_for_file(file):
    try:
        with open(file) as file:
            pass
    except IOError as exc:
        logger.error("File '%s' is not readable" % file)
        logger.debug("Traceback:", exc_info=True)
        sys.exit(2)


# Config functions #########################################################


def get_config_data(base_dir):
    env_path = os.path.join(base_dir, ".env")
    check_for_file(env_path)

    try:
        import dotenv

        logger.info("Attempting to load .env from '%s'", env_path)
        dotenv.load_dotenv(dotenv_path=env_path, verbose=True)

        if not os.getenv("NODE_ID"):
            logger.critical(".env does not contain a valid NODE_ID setting.")

    except (ImportError, ModuleNotFoundError) as exc:
        logger.critical(
            'Could not import "%s" - Please check that the poller user can read the file, and python-dotenv/python3-dotenv is installed\nAdditional info: %s'
            % (env_path, exc)
        )
        logger.debug("Traceback:", exc_info=True)

    config_cmd = ["/usr/bin/env", "php", "%s/lnms" % base_dir, "config:get", "--dump"]
    try:
        exit_code, output = command_runner(config_cmd, timeout=300, stderr=False)
        if exit_code != 0:
            logger.critical("Error in config fetching process: %s" % exit_code)
        return json.loads(output)
    except Exception as exc:
        logger.critical("ERROR: Could not execute command [%s]: %s" % (config_cmd, exc))
        logger.debug("Traceback:", exc_info=True)
        return None


# Poller detail functions ##################################################
# Collect some information about the host this poller runs on.  This must never
# interrupt a poller/discovery run, so anything that cannot be determined is
# simply left out.

# section/entry of `lnms about` holding each detail.  About sections are snake
# cased in the json output, which turns "LibreNMS" into "libre_n_m_s".
POLLER_DETAILS = (
    ("os_version", "environment", "os"),
    ("php_version", "environment", "php_version"),
    ("librenms_version", "libre_n_m_s", "version"),
)


def get_poller_details():
    """
    Collect details about the environment this poller runs in.

    Uses `lnms about` so the values come from the same code the web ui uses instead
    of being reimplemented here.  Never raises.
    :returns dict
    """
    details = {}

    try:
        base_dir = os.path.realpath(os.path.dirname(__file__) + "/..")
        about_cmd = ["/usr/bin/env", "php", "%s/lnms" % base_dir, "about", "--json"]
        exit_code, output = command_runner(about_cmd, timeout=300, stderr=False)
        if exit_code != 0:
            logger.debug("Command [%s] returned %s", about_cmd, exit_code)
            return details

        about = json.loads(output)

        for key, section, entry in POLLER_DETAILS:
            value = about.get(section, {}).get(entry)
            if value:
                details[key] = value
    except Exception:
        logger.debug("Could not collect poller details", exc_info=True)

    return details


def get_poller_details_json():
    """
    get_poller_details() encoded as json, or None if nothing could be collected.
    :returns str | None
    """
    try:
        details = get_poller_details()
        if details:
            return json.dumps(details)
    except Exception:
        logger.debug("Could not encode poller details", exc_info=True)

    return None


def normalize_wait(seconds):
    wait = seconds - (time() % seconds)
    return wait if seconds < 1 else ceil(wait)


_ALLOWED_REDIS_SCHEMES = {"tcp", "tls", "rediss"}


def normalize_redis_scheme(scheme, setting_name="REDIS_SCHEME"):
    """Normalize and validate a Redis or Sentinel scheme.

    Strips and lowercases string values, treats empty/whitespace strings as None,
    and raises ValueError for unsupported schemes instead of downgrading to tcp.
    """
    if scheme is None:
        return None
    if isinstance(scheme, str):
        norm = scheme.strip().lower()
        if not norm:
            return None
        if norm in _ALLOWED_REDIS_SCHEMES:
            return norm
    raise ValueError(
        "Invalid {} value {!r}; expected one of: tcp, tls, rediss".format(
            setting_name, scheme
        )
    )


def reset_signals():
    # https://bugs.python.org/issue38435
    # https://bugs.python.org/issue32985
    signal.signal(signal.SIGCHLD, signal.SIG_DFL)


def call_script(script, args=(), log_dest=None):
    """
    Run a LibreNMS script.  Captures all output returns exit code.
    Blocks parent signals (like SIGINT and SIGTERM).
    Kills script if it takes too long
    :param script: the name of the executable relative to the base directory
    :param args: a tuple of arguments to send to the command
    :param log_dest: LogOutput enum or file path
    :type log_dest: str | LogOutput | None
    :returns the output of the command
    """
    if script.endswith(".php"):
        # save calling the sh process
        base = ("/usr/bin/env", "php")
    else:
        base = ()

    # preexec_fn=reset_signals ensures we don't receive signals from children (close_fds=True is default, but may become false in a future release)
    kwargs = {
        "preexec_fn": reset_signals,
        "close_fds": True,
        "start_new_session": True,
        "timeout": DEFAULT_SCRIPT_TIMEOUT,
    }

    if isinstance(log_dest, str):
        kwargs["stdout"] = log_dest
        kwargs["stderr"] = log_dest
    elif isinstance(log_dest, LogOutput):
        if log_dest is LogOutput.FILE:
            raise ValueError(
                "For FILE mode, pass a file path string instead of LogOutput.FILE"
            )

        elif log_dest is LogOutput.NONE:
            kwargs["stdout"] = subprocess.DEVNULL
            kwargs["stderr"] = subprocess.DEVNULL

        elif log_dest is LogOutput.PASSTHROUGH:
            kwargs["stdout"] = sys.stdout
            kwargs["stderr"] = sys.stderr

    base_dir = os.path.realpath(os.path.dirname(__file__) + "/..")
    cmd = base + ("{}/{}".format(base_dir, script),) + tuple(map(str, args))
    logger.debug("Running {}".format(cmd))
    exit_code, output = command_runner(cmd, **kwargs)

    if log_dest is LogOutput.LOGGER:
        if output:
            for line in output.splitlines():
                level = infer_log_level(line)
                logger.log(level, line)

    return exit_code, output


def infer_log_level(line):
    """Infer log level from a log line."""
    upper_line = line.upper()

    if re.match(r"^\s*(\[)?(CRITICAL|FATAL)(]|:|\s|-)", upper_line):
        return logging.CRITICAL
    elif re.match(r"^\s*(\[)?(ERROR|ERR)(]|:|\s|-)", upper_line):
        return logging.ERROR
    elif re.match(r"^\s*(\[)?(WARN|WARNING)(]|:|\s|-)", upper_line):
        return logging.WARNING
    elif re.match(r"^\s*(\[)?(INFO|INFORMATION)(]|:|\s|-)", upper_line):
        return logging.INFO
    elif re.match(r"^\s*(\[)?(DEBUG|TRACE)(]|:|\s|-)", upper_line):
        return logging.DEBUG

    return logging.INFO


class DB:
    def __init__(self, config, auto_connect=True):
        """
        Simple DB wrapper
        :param config: The poller config object
        """
        self.config = config
        self._db = {}

        if auto_connect:
            self.connect()

    def connect(self):
        try:
            import pymysql

            pymysql.install_as_MySQLdb()
            logger.debug("Using pure python SQL client")
        except ImportError:
            logger.debug("Using other SQL client")

        try:
            import MySQLdb
        except ImportError:
            logger.critical("ERROR: missing a mysql python module")
            logger.critical(
                "Install either 'PyMySQL' or 'mysqlclient' from your OS software repository or from PyPI"
            )
            raise

        try:
            args = {
                "host": self.config.db_host,
                "port": self.config.db_port,
                "user": self.config.db_user,
                "passwd": self.config.db_pass,
                "db": self.config.db_name,
            }
            if self.config.db_socket:
                args["unix_socket"] = self.config.db_socket

            sslmode = self.config.db_sslmode.lower()
            if sslmode == "disabled":
                logger.debug("Using cleartext MySQL connection")
            elif sslmode == "verify_ca":
                logger.info(
                    "Using TLS MySQL connection without CN/SAN check (CA validation only)"
                )
                args["ssl"] = {"ca": self.config.db_ssl_ca, "check_hostname": False}
            elif sslmode == "verify_identity":
                logger.info("Using TLS MySQL connection with full validation")
                args["ssl"] = {"ca": self.config.db_ssl_ca}
            else:
                logger.critical(
                    "Unsupported MySQL sslmode %s, dispatcher supports DISABLED, VERIFY_CA, and VERIFY_IDENTITY only",
                    self.config.db_sslmode,
                )
                raise SystemExit(2)

            conn = MySQLdb.connect(**args)
            conn.autocommit(True)
            conn.ping(True)
            self._db[threading.get_ident()] = conn
        except Exception as e:
            logger.critical("ERROR: Could not connect to MySQL database! {}".format(e))
            raise

    def db_conn(self):
        """
        Refers to a database connection via thread identifier
        :return: database connection handle
        """

        # Does a connection exist for this thread
        if threading.get_ident() not in self._db.keys():
            self.connect()

        return self._db[threading.get_ident()]

    def query(self, query, args=None):
        """
        Open a cursor, fetch the query with args, close the cursor and return it.
        :rtype: MySQLdb.Cursor
        :param query:
        :param args:
        :return: the cursor with results
        """
        try:
            cursor = self.db_conn().cursor()
            cursor.execute(query, args)
            cursor.close()
            return cursor
        except Exception as e:
            logger.critical("DB Connection exception {}".format(e))
            self.close()
            raise

    def close(self):
        """
        Close the connection owned by this thread.
        """
        conn = self._db.pop(threading.get_ident(), None)
        if conn:
            conn.close()


class RecurringTimer:
    def __init__(self, duration, target, thread_name=None):
        self.duration = duration
        self.target = target
        self._timer_thread = None
        self._thread_name = thread_name
        self._event = threading.Event()
        self._lock = threading.Lock()

    def _timer_label(self):
        return self._thread_name or getattr(self.target, "__name__", self.target)

    def _loop(self, stop_event):
        warned_invalid_duration = False
        while not stop_event.is_set():
            try:
                if self.duration <= 0:
                    if not warned_invalid_duration:
                        logger.warning(
                            "Recurring timer %s received non-positive duration %r; defaulting wait to 1.0s",
                            self._timer_label(),
                            self.duration,
                        )
                        warned_invalid_duration = True
                    wait_time = 1.0
                else:
                    warned_invalid_duration = False
                    wait_time = normalize_wait(self.duration)
            except Exception:
                logger.exception(
                    "Recurring timer %s failed to compute wait interval for duration=%r",
                    self._timer_label(),
                    self.duration,
                )
                wait_time = 1.0
            stop_event.wait(wait_time)
            if not stop_event.is_set():
                try:
                    self.target()
                except Exception:
                    logger.exception(
                        "Recurring timer %s callback failed",
                        self._timer_label(),
                    )

    def start(self):
        with self._lock:
            old_event = self._event
            old_thread = self._timer_thread
            if old_thread is not None and old_thread.is_alive():
                old_event.set()
                if old_thread is not threading.current_thread():
                    old_thread.join(timeout=1.0)
                if old_thread.is_alive():
                    logger.warning(
                        "Recurring timer %s previous thread is still alive; refusing to start duplicate thread",
                        self._timer_label(),
                    )
                    return
            stop_event = threading.Event()
            self._event = stop_event
            self._timer_thread = threading.Thread(
                target=self._loop, args=(stop_event,), daemon=True
            )
            if self._thread_name:
                self._timer_thread.name = self._thread_name
            self._timer_thread.start()

    def stop(self):
        with self._lock:
            event = self._event
            thread = self._timer_thread
            event.set()
        if (
            thread is not None
            and thread.is_alive()
            and thread is not threading.current_thread()
        ):
            thread.join(timeout=1.0)


class LockResult(Enum):
    """Three-state outcome for Lock.lock().

    Evaluates truthy only for ACQUIRED so callers treating lock() as a boolean
    remain backwards-compatible while workers can distinguish backend errors
    from genuine lock contention.

    Callers MUST use truthiness (``if res:``) or enum identity
    (``res is LockResult.ACQUIRED``), never ``== True`` or ``is False``.
    """

    ACQUIRED = "acquired"
    HELD = "held"
    ERROR = "error"

    def __bool__(self):
        return self is LockResult.ACQUIRED


class RenewalResult(Enum):
    """Three-state outcome for Lock.renew_lock().

    Evaluates truthy only for RENEWED so callers treating renew_lock() as a
    boolean remain backwards-compatible while LockRenewer can distinguish
    transient backend errors (retryable) from genuine ownership loss (stop).

    Callers MUST use truthiness (``if res:``) or enum identity
    (``res is RenewalResult.RENEWED``), never ``== True`` or ``is False``.
    """

    RENEWED = "renewed"
    OWNERSHIP_LOST = "ownership_lost"
    ERROR = "error"

    def __bool__(self):
        return self is RenewalResult.RENEWED


class Lock:
    """Base lock class this is not thread safe.

    ``lock()`` returns :class:`LockResult` and ``renew_lock()`` returns
    :class:`RenewalResult`. Callers MUST test truthiness or enum identity,
    not ``== True`` or ``is False``.
    """

    def __init__(self):
        self._locks = {}  # store a tuple (owner, expiration)

    def lock(self, name, owner, expiration, allow_owner_relock=False):
        """
        Obtain the named lock.
        :param allow_owner_relock:
        :param name: str the name of the lock
        :param owner: str a unique name for the locking node
        :param expiration: int in seconds (values <= 0 expire immediately in Lock/ThreadingLock)
        """
        if (
            (name not in self._locks)
            or (  # lock doesn't exist
                allow_owner_relock and self._locks.get(name, [None])[0] == owner
            )
            or time() > self._locks[name][1]  # owner has permission  # lock has expired
        ):
            self._locks[name] = (owner, expiration + time())
            if self._locks[name][0] == owner:
                return LockResult.ACQUIRED

        return LockResult.HELD

    def unlock(self, name, owner):
        """
        Release the named lock.
        :param name: str the name of the lock
        :param owner: str a unique name for the locking node
        """
        if (name in self._locks) and self._locks[name][0] == owner:
            self._locks.pop(name, None)
            return True
        return False

    def renew_lock(self, name, owner, expiration):
        """
        Extend the named lock ONLY if it is currently active and owned by owner.
        Never recreates an expired or deleted lock.
        """
        lock = self._locks.get(name)
        if lock and lock[0] == owner and lock[1] > time():
            self._locks[name] = (owner, expiration + time())
            return RenewalResult.RENEWED
        return RenewalResult.OWNERSHIP_LOST

    def check_lock(self, name):
        lock = self._locks.get(name, None)
        if lock:
            return lock[1] > time()
        return False

    def check_locks(self, names):
        return {name: self.check_lock(name) for name in names}

    def print_locks(self):
        logger.debug(self._locks)


class ThreadingLock(Lock):
    """A subclass of Lock that uses thread-safe locking"""

    def __init__(self):
        Lock.__init__(self)
        self._lock = threading.Lock()

    def lock(self, name, owner, expiration, allow_owner_relock=False):
        """
        Obtain the named lock.
        :param allow_owner_relock:
        :param name: str the name of the lock
        :param owner: str a unique name for the locking node
        :param expiration: int in seconds
        """
        with self._lock:
            return Lock.lock(self, name, owner, expiration, allow_owner_relock)

    def unlock(self, name, owner):
        """
        Release the named lock.
        :param name: str the name of the lock
        :param owner: str a unique name for the locking node
        """
        with self._lock:
            return Lock.unlock(self, name, owner)

    def renew_lock(self, name, owner, expiration):
        with self._lock:
            return Lock.renew_lock(self, name, owner, expiration)

    def check_lock(self, name):
        return Lock.check_lock(self, name)

    def check_locks(self, names):
        with self._lock:
            return Lock.check_locks(self, names)

    def print_locks(self):
        Lock.print_locks(self)


_REDIS_LOCK_RELOCK_SCRIPT = """
local cur = redis.call('GET', KEYS[1])
if not cur or cur == ARGV[1] then
    redis.call('SET', KEYS[1], ARGV[1], 'EX', tonumber(ARGV[2]))
    return 1
end
return 0
"""

_REDIS_LOCK_RENEW_SCRIPT = """
if redis.call('GET', KEYS[1]) == ARGV[1] then
    return redis.call('EXPIRE', KEYS[1], tonumber(ARGV[2]))
end
return 0
"""

_REDIS_LOCK_UNLOCK_SCRIPT = """
if redis.call('GET', KEYS[1]) == ARGV[1] then
    return redis.call('DEL', KEYS[1])
end
return 0
"""

_REDIS_QUEUE_CLEANUP_SCRIPT = """
local t = redis.call('TYPE', KEYS[1])
if type(t) == 'table' then
    t = t['ok']
end
if t ~= 'none' and t ~= 'zset' then
    return redis.call('DEL', KEYS[1])
end
return 0
"""


class RedisLock(Lock):
    """Redis-backed distributed lock using atomic Lua scripts.

    ``lock()`` returns :class:`LockResult` and ``renew_lock()`` returns
    :class:`RenewalResult`. Callers MUST test truthiness or enum identity,
    not ``== True`` or ``is False``.

    TTL values below 1 second are clamped to 1 second (unlike
    :class:`Lock`/:class:`ThreadingLock`, where ``expiration <= 0`` expires
    immediately).
    """

    def __init__(self, namespace="lock", sentinel_kwargs=None, **redis_kwargs):
        import redis  # pylint: disable=import-error
        from redis.sentinel import Sentinel  # pylint: disable=import-error
        from redis.retry import Retry
        from redis.exceptions import TimeoutError, ConnectionError
        from redis.backoff import ConstantBackoff

        redis_kwargs["decode_responses"] = True
        redis_kwargs["retry"] = Retry(ConstantBackoff(backoff=2), 5)
        redis_kwargs["retry_on_error"] = [
            ConnectionError,
            ConnectionRefusedError,
            TimeoutError,
        ]
        if redis_kwargs.get("sentinel") and redis_kwargs.get("sentinel_service"):
            sentinels = [
                tuple(l.split(":")) for l in redis_kwargs.pop("sentinel").split(",")
            ]
            sentinel_service = redis_kwargs.pop("sentinel_service")
            kwargs = {
                k: v
                for k, v in redis_kwargs.items()
                if k
                in [
                    "decode_responses",
                    "username",
                    "password",
                    "db",
                    "socket_timeout",
                    "retry",
                    "retry_on_error",
                    "ssl",
                ]
            }
            self._redis = Sentinel(
                sentinels, sentinel_kwargs=sentinel_kwargs, **kwargs
            ).master_for(sentinel_service)
        else:
            kwargs = {k: v for k, v in redis_kwargs.items() if "sentinel" not in k}
            self._redis = redis.Redis(**kwargs)
        self._redis.ping()
        try:
            self._redis.eval("return 1", 0)
        except redis.exceptions.ResponseError as e:
            logger.critical(
                "Redis EVAL permission (@scripting) is required for atomic distributed locks: %s",
                repr(e),
            )
            raise
        self._namespace = namespace
        socket_timeout = redis_kwargs.get("socket_timeout")
        logger.debug(
            "Created redis lock manager with socket_timeout of {}s".format(
                socket_timeout if socket_timeout is not None else "default"
            )
        )

    def __key(self, name):
        return "{}:{}".format(self._namespace, name)

    def lock(self, name, owner, expiration=1, allow_owner_relock=False):
        """
        Obtain the named lock.
        :param allow_owner_relock: bool
        :param name: str the name of the lock
        :param owner: str a unique name for the locking node
        :param expiration: int in seconds (values < 1 are clamped to 1s; unlike Lock/ThreadingLock where <= 0 expires immediately)
        """
        import redis  # pylint: disable=import-error

        try:
            if int(expiration) < 1:
                expiration = 1

            key = self.__key(name)
            if allow_owner_relock:
                acquired = self._redis.eval(
                    _REDIS_LOCK_RELOCK_SCRIPT, 1, key, owner, int(expiration)
                )
                return LockResult.ACQUIRED if acquired else LockResult.HELD
            acquired = self._redis.set(key, owner, ex=int(expiration), nx=True)
            return LockResult.ACQUIRED if acquired else LockResult.HELD
        except (
            redis.exceptions.ResponseError,
            redis.exceptions.TimeoutError,
            redis.exceptions.ConnectionError,
        ) as e:
            logger.critical(
                "Unable to obtain lock, local state: name: %s, owner: %s, expiration: %s, allow_owner_relock: %s. %s",
                name,
                owner,
                expiration,
                allow_owner_relock,
                repr(e),
            )
            return LockResult.ERROR

    def unlock(self, name, owner):
        """
        Release the named lock.
        :param name: str the name of the lock
        :param owner: str a unique name for the locking node
        """
        import redis  # pylint: disable=import-error

        try:
            key = self.__key(name)
            return bool(self._redis.eval(_REDIS_LOCK_UNLOCK_SCRIPT, 1, key, owner))
        except (
            redis.exceptions.ResponseError,
            redis.exceptions.TimeoutError,
            redis.exceptions.ConnectionError,
        ) as e:
            logger.critical(
                "Unable to release lock because of a redis timeout/connection error, local state: name: %s, owner: %s. %s",
                name,
                owner,
                repr(e),
            )
        return False

    def renew_lock(self, name, owner, expiration=1):
        """
        Atomically extend the TTL of an existing lock held by owner.
        Refuses to recreate expired or missing locks.
        Values < 1 are clamped to 1 second.
        """
        import redis  # pylint: disable=import-error

        try:
            if int(expiration) < 1:
                expiration = 1

            key = self.__key(name)
            if self._redis.eval(
                _REDIS_LOCK_RENEW_SCRIPT, 1, key, owner, int(expiration)
            ):
                return RenewalResult.RENEWED
            return RenewalResult.OWNERSHIP_LOST
        except (
            redis.exceptions.ResponseError,
            redis.exceptions.TimeoutError,
            redis.exceptions.ConnectionError,
        ) as e:
            logger.critical(
                "Unable to renew lock because of a redis timeout/connection error, local state: name: %s, owner: %s, expiration: %s. %s",
                name,
                owner,
                expiration,
                repr(e),
            )
        return RenewalResult.ERROR

    def check_lock(self, name):
        import redis  # pylint: disable=import-error

        try:
            return self._redis.get(self.__key(name)) is not None
        except (
            redis.exceptions.TimeoutError,
            redis.exceptions.ConnectionError,
            redis.exceptions.ResponseError,
        ) as e:
            logger.critical(
                "Unable check the status of lock %s because of a redis error: %s",
                name,
                repr(e),
            )
            return True

    def check_locks(self, names, batch_size=250):
        import redis  # pylint: disable=import-error

        names = list(names)
        if not names:
            return {}

        results = {}
        for i in range(0, len(names), batch_size):
            chunk = names[i : i + batch_size]
            keys = [self.__key(name) for name in chunk]
            try:
                values = self._redis.mget(keys)
                for name, value in zip(chunk, values):
                    results[name] = value is not None
            except (
                redis.exceptions.TimeoutError,
                redis.exceptions.ConnectionError,
                redis.exceptions.ResponseError,
            ) as e:
                remaining = names[i:]
                logger.critical(
                    "Unable to check status of %d locks because of a redis error (aborting remaining %d): %s",
                    len(chunk),
                    len(remaining),
                    repr(e),
                )
                for name in remaining:
                    results[name] = True
                break
        return results

    def print_locks(self):
        keys = self._redis.keys(self.__key("*"))
        for key in keys:
            print(
                "{} locked by {}, expires in {} seconds".format(
                    key, self._redis.get(key), self._redis.ttl(key)
                )
            )


class RedisUniqueQueue(object):
    def __init__(self, name, namespace="queue", sentinel_kwargs=None, **redis_kwargs):
        import redis  # pylint: disable=import-error
        from redis.sentinel import Sentinel  # pylint: disable=import-error
        from redis.retry import Retry
        from redis.exceptions import TimeoutError, ConnectionError
        from redis.backoff import ConstantBackoff

        redis_kwargs["decode_responses"] = True
        redis_kwargs["retry"] = Retry(ConstantBackoff(backoff=2), 5)
        redis_kwargs["retry_on_error"] = [
            ConnectionError,
            ConnectionRefusedError,
            TimeoutError,
        ]
        if redis_kwargs.get("sentinel") and redis_kwargs.get("sentinel_service"):
            sentinels = [
                tuple(l.split(":")) for l in redis_kwargs.pop("sentinel").split(",")
            ]
            sentinel_service = redis_kwargs.pop("sentinel_service")
            kwargs = {
                k: v
                for k, v in redis_kwargs.items()
                if k
                in [
                    "decode_responses",
                    "username",
                    "password",
                    "db",
                    "socket_timeout",
                    "retry",
                    "retry_on_error",
                    "ssl",
                ]
            }
            self._redis = Sentinel(
                sentinels, sentinel_kwargs=sentinel_kwargs, **kwargs
            ).master_for(sentinel_service)
        else:
            kwargs = {k: v for k, v in redis_kwargs.items() if "sentinel" not in k}
            self._redis = redis.Redis(**kwargs)
        self._redis.ping()
        self.key = "{}:{}".format(namespace, name)
        socket_timeout = redis_kwargs.get("socket_timeout")
        logger.debug(
            "Created redis queue with socket_timeout of %ss",
            socket_timeout if socket_timeout is not None else "default",
        )

        # Atomically clean up legacy non-zset keys without deleting missing/concurrently created queues
        try:
            self._redis.eval(_REDIS_QUEUE_CLEANUP_SCRIPT, 1, self.key)
        except redis.exceptions.ResponseError as e:
            logger.critical(
                "Redis EVAL permission (@scripting) is required for distributed queue initialization (%s): %s",
                self.key,
                repr(e),
            )
            raise

    def qsize(self):
        import redis  # pylint: disable=import-error

        try:
            return self._redis.zcard(self.key)
        except (
            redis.exceptions.TimeoutError,
            redis.exceptions.ConnectionError,
            redis.exceptions.ResponseError,
        ) as e:
            logger.critical(
                "Failed to retrieve the size of the queue because of a redis error: %s",
                repr(e),
            )
            return 0

    def empty(self):
        return self.qsize() == 0

    def put(self, item):
        import redis  # pylint: disable=import-error

        try:
            self._redis.zadd(self.key, {item: time()}, nx=True)
            return True
        except (
            redis.exceptions.TimeoutError,
            redis.exceptions.ConnectionError,
            redis.exceptions.ResponseError,
        ) as e:
            logger.critical(
                "Failed to put item %s in queue because of a redis error: %s",
                str(item),
                repr(e),
            )
            return False

    def put_many(self, items, batch_size=250, base_time=None, start_offset=0):
        import redis  # pylint: disable=import-error

        items = list(items)
        if not items:
            return True

        if base_time is None:
            base_time = time()
        for i in range(0, len(items), batch_size):
            chunk = items[i : i + batch_size]
            # Preserve global input priority order across all chunks under BZPOPMIN
            mapping = {}
            for offset, item in enumerate(chunk):
                mapping.setdefault(item, base_time + (start_offset + i + offset) * 1e-6)
            try:
                self._redis.zadd(self.key, mapping, nx=True)
            except (
                redis.exceptions.TimeoutError,
                redis.exceptions.ConnectionError,
                redis.exceptions.ResponseError,
            ) as e:
                logger.critical(
                    "Failed to put %d items in queue %s because of a redis error (aborting remaining %d): %s",
                    len(mapping),
                    self.key,
                    len(items) - i,
                    repr(e),
                )
                return False
        return True

    def get(self, block=True, timeout=None):
        import redis  # pylint: disable=import-error

        try:
            if block:
                item = self._redis.bzpopmin(self.key, timeout=timeout)
            else:
                item = self._redis.zpopmin(self.key)
        except (redis.exceptions.TimeoutError, redis.exceptions.ConnectionError) as e:
            logger.critical(
                "Failed to get item %s from queue because of a redis timeout/connection error: %s",
                self.key,
                repr(e),
            )
            item = None
        # Unfortunately we cannot use _redis.exceptions.ResponseError Exception here
        # Since it would trigger another exception in queuemanager
        except Exception as e:
            logger.critical(
                "BZPOPMIN/ZPOPMIN command failed: {}\nNote that redis >= 5.0 is required.".format(
                    e
                )
            )
            raise

        if not item:
            return None
        if block:
            # bzpopmin returns (key, member, score)
            return item[1]
        # zpopmin returns [(member, score)]
        return item[0][0]

    def get_nowait(self):
        return self.get(False)


class UniqueQueue(Queue):
    def _init(self, maxsize):
        self.queue = deque()
        self.setqueue = set()

    def _put(self, item):
        if item not in self.setqueue:
            self.setqueue.add(item)
            self.queue.append(item)

    def _get(self):
        item = self.queue.popleft()
        self.setqueue.remove(item)
        return item

    def put_many(self, items, **_kwargs):
        for item in items:
            self.put(item)


class PerformanceCounter(object):
    """
    This is a simple counter to record execution time and number of jobs. It's unique to each
    poller instance, so does not need to be globally syncronised, just locally.
    """

    def __init__(self):
        self._count = 0
        self._jobs = 0
        self._skipped = 0
        self._outcomes = {}
        self._lock = threading.Lock()

    def add(self, n, outcome=None):
        """
        Add n to the counter and increment the number of jobs by 1
        :param n: Number to increment by
        :param outcome: Optional outcome label (e.g. 'success', 'unreachable', 'failed')
        """
        with self._lock:
            self._count += n
            self._jobs += 1
            if outcome is not None:
                self._outcomes[outcome] = self._outcomes.get(outcome, 0) + 1

    def add_skip(self):
        """Record a dequeued job that was skipped because its lock was already held."""
        with self._lock:
            self._skipped += 1

    def add_lock_error(self):
        """Record a dequeued job skipped because lock acquisition hit a backend error."""
        with self._lock:
            self._outcomes["lock_error"] = self._outcomes.get("lock_error", 0) + 1

    def outcomes(self):
        """Return a snapshot of per-outcome job counts since the last reset."""
        with self._lock:
            return dict(self._outcomes)

    def split(self, precise=False):
        """
        Return the current counter value and keep going
        :param precise: Whether floating point precision is desired
        :return: ((INT or FLOAT), INT)
        """
        with self._lock:
            return (self._count if precise else int(self._count)), self._jobs

    def reset_with_outcomes(self, precise=False):
        """Atomically snapshot and zero runtime, job count, outcomes, and locked skips."""
        with self._lock:
            c = self._count
            j = self._jobs
            outcomes = dict(self._outcomes)
            skipped = self._skipped
            self._count = 0
            self._jobs = 0
            self._skipped = 0
            self._outcomes.clear()

            return (c if precise else int(c)), j, outcomes, skipped

    def reset(self, precise=False):
        """
        Return the current counter value and then zero it.
        :param precise: Whether floating point precision is desired
        :return: ((INT or FLOAT), INT)
        """
        c, j, _, _ = self.reset_with_outcomes(precise=precise)
        return c, j


class TimeitContext(object):
    """
    Wrapper around timeit to allow the timing of larger blocks of code by wrapping them in "with"
    """

    def __init__(self):
        self._t = timeit.default_timer()

    def __enter__(self):
        return self

    def __exit__(self, *args):
        del self._t

    def delta(self):
        """
        Calculate the elapsed time since the context was initialised
        :return: FLOAT
        """
        if not self._t:
            raise ArithmeticError("Timer has not been started, cannot return delta")

        return timeit.default_timer() - self._t

    @classmethod
    def start(cls):
        """
        Factory method for TimeitContext
        :param cls:
        :return: TimeitContext
        """
        return cls()
