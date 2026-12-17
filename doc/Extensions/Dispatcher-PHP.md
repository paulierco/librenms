# Pure-PHP Async Dispatcher Service (`lnms dispatcher:run`)

`./lnms dispatcher:run` is an opt-in Pure-PHP 8.4/8.5+ distributed poller dispatcher built on Laravel Eloquent (`Device::isNotDisabled()`), `LibrenmsConfig`, and Laravel's `Redis` facade. It provides single-threaded event-loop scheduling with drastically lower Redis command volume and dispatcher CPU overhead compared to multi-threaded polling loops.

## CLI Options & Configuration Settings

| CLI Option | LibreNMS Config Fallback | Default | Description |
| :--- | :--- | :--- | :--- |
| `-w, --workers` | `service_poller_workers` | `16` | Maximum concurrent `lnms device:poll` worker subprocesses on this node. |
| `-g, --poller-group` | `distributed_poller_group` | `""` (all) | Comma-separated list of `poller_group` IDs assigned to this poller node. |
| `-i, --interval` | `service_poller_frequency` | `300` | Polling cycle interval in seconds. |
| `-t, --timeout` | `max(30, interval - 10)` | `290` | Per-device poll subprocess timeout in seconds before termination. |
| `--memory-limit-pct` | — | `85` | Pause spawning new workers when host memory usage exceeds this percentage (`MemoryPressureGate`). |
| `--once` | — | `false` | Execute a single polling dispatch cycle and exit cleanly. |
| `--dry-run` | — | `false` | Log due devices and verify Redis locks without spawning poller subprocesses. |

## Redis Distributed Locking

`LibreNMS\Dispatcher\RedisLock` uses atomic `SET key owner EX ttl NX` with Lua-based owner-checked `renew()` and `release()`. Both **Predis** (LibreNMS default `REDIS_CLIENT=predis`) and **PhpRedis** (`REDIS_CLIENT=phpredis`) are supported. If Redis is unavailable, the dispatcher automatically falls back to local in-process locking.

## Running Manually or via Systemd

```bash
# Single dry-run cycle for poller group 1
su - librenms -c "/opt/librenms/lnms dispatcher:run --once --dry-run -g 1"

# Continuous service (16 workers, poller group 1)
su - librenms -c "/opt/librenms/lnms dispatcher:run -w 16 -g 1 -i 300"
```

A ready-to-use systemd unit is included at `misc/librenms-dispatcher-php.service`.

## Prerequisites & Required Packages
- **PHP 8.4 / 8.5+ CLI** with `proc_open` enabled (not in `disable_functions`) and `ext-pcntl` (graceful `SIGTERM`/`SIGINT` worker drain).
- **Redis (optional, recommended for distributed pollers):** Works with both `php-redis` (`php8.5-redis`, recommended for lowest latency) and LibreNMS's default Predis client; automatically falls back to local in-memory locks on single-node installs without Redis.
- **No Python or Rust packages required.**
