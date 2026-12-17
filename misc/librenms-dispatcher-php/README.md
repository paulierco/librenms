# LibreNMS Pure-PHP 8.4/8.5+ Async Dispatcher Service

Opt-in pure-PHP dispatcher service designed as a lightweight, zero-Python alternative to `librenms-service.py` for single-language PHP deployments.

## Features
- **Single-language PHP stack**: No Python virtualenv or `pip` dependencies required.
- **Non-blocking `WorkerPool`**: Manages concurrent `lnms device:poll` worker processes via `proc_open()`, draining stdout/stderr non-blockingly and enforcing per-worker timeouts (`SIGTERM` -> `SIGKILL`).
- **Atomic Redis distributed locking (`RedisLock`)**: Uses atomic `SET NX EX` + Lua `renew`/`unlock` scripts when Redis is configured, with automatic fallback to local locking for single-node installs.
- **Memory-pressure gating (`MemoryPressureGate`)**: Reads Linux cgroup v2 (`memory.current`/`memory.max`) or `/proc/meminfo` and pauses spawning new workers when memory utilization exceeds `--memory-limit-pct` (default `85%`).
- **OPcache JIT ready**: Ships with a systemd unit (`misc/librenms-dispatcher-php.service`) enabling `opcache.enable_cli=1` and `opcache.jit=tracing`.

## Usage

```bash
php -d opcache.enable_cli=1 -d opcache.jit=tracing \
  misc/librenms-dispatcher-php/librenms-dispatcher.php \
  --base-dir=/opt/librenms \
  --workers=16 \
  --poller-group=0 \
  --interval=300
```

Run a single dry-run cycle:
```bash
php misc/librenms-dispatcher-php/librenms-dispatcher.php --base-dir=/opt/librenms --once --dry-run
```

## Smoke Tests

```bash
php -d zend.assertions=1 misc/librenms-dispatcher-php/tests/dispatcher_smoke_test.php
```
