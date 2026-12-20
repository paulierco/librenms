# Pure-PHP Async Dispatcher Service (`lnms dispatcher:run`)

`./lnms dispatcher:run` is an opt-in Pure-PHP 8.4/8.5+ distributed poller dispatcher built on Laravel Eloquent (`Device::isNotDisabled()`), `LibrenmsConfig`, and Laravel's `Redis` facade. It provides single-threaded event-loop scheduling with drastically lower Redis command volume and dispatcher CPU overhead compared to multi-threaded polling loops.

## CLI Options & Configuration Settings

| CLI Option | LibreNMS Config Fallback | Default | Description |
| :--- | :--- | :--- | :--- |
| `-w, --workers` | `service_poller_workers` | `24` | Maximum concurrent poller workers (`lnms poller:worker` persistent OPcache+JIT workers by default, or one-shot `lnms device:poll` with `--no-persistent-workers`). |
| `--discovery-workers` | `service_discovery_workers` | `4` | Maximum concurrent `lnms device:discover` worker subprocesses on this node. |
| `--services-workers` | `service_services_workers` | `4` | Maximum concurrent `check-services.php` worker subprocesses on this node. |
| `-g, --poller-group` | `distributed_poller_group` | `""` (all) | Comma-separated list of `poller_group` IDs assigned to this poller node. |
| `-i, --interval` | `service_poller_frequency` | `300` | Polling cycle interval in seconds. |
| `-t, --timeout` | `max(30, interval - 10)` | `290` | Per-device poll subprocess timeout in seconds before termination. |
| `--memory-limit-pct` | — | `85` | Pause spawning new workers when host memory usage exceeds this percentage (`MemoryPressureGate`). |
| `--no-persistent-workers` | — | `false` | Spawn a fresh PHP process per device instead of reusing persistent warm OPcache+JIT `lnms poller:worker` processes. |
| `--once` | — | `false` | Execute a single polling dispatch cycle and exit cleanly (or exit nonzero if stalled past `--once-stall-timeout`). |
| `--once-stall-timeout` | — | `60` | Maximum seconds `--once` will wait with zero progress (e.g. Redis unavailable or sustained memory pressure) before exiting nonzero. |
| `--dry-run` | — | `false` | Validate config/DB queries and print due jobs without acquiring Redis locks, updating cluster health, or spawning subprocesses. |

## Redis Distributed Locking

`LibreNMS\Dispatcher\RedisLock` uses atomic single-slot Lua acquisition (`{hash_tag}` claim + execution key pairs) with owner-checked `renew()` and `release()`. Both **Predis** (LibreNMS default `REDIS_CLIENT=predis`) and **PhpRedis** (`REDIS_CLIENT=phpredis`) are supported.

- **Distributed mode (`distributed_poller = true`):** Requires Redis coordination (`redis=enabled`). If Redis is unavailable at startup or mid-cycle, locking reports `unavailable`, work is withheld (never split-brained onto local locks), and the main loop reconnects with bounded backoff (including on alert-only or billing-only nodes). Unacknowledged, never-launched reservations reconcile idempotently after reconnect — including across interval rollovers, where an expired unserved interval is counted explicitly and the next due interval launches once without touching peer leases.
- **Standalone single-node mode (`distributed_poller = false`):** Uses Redis when reachable and automatically falls back to local in-process locking (`redis=local`) with periodic expiry pruning.
- **Upgrading from pre-hash-tag lock keys:** Revisions prior to `{poll:dev:<id>}:exec` used `poll:exec:device:<id>`. Do not mix both key formats on nodes sharing devices or scheduled tasks: stop old dispatchers, wait for active child workers to exit, and start the new revision at a clean interval boundary (the same applies to rollback). Unrelated Redis keys do not need to be flushed.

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

## Full Service Parity with `librenms-service.py`
`./lnms dispatcher:run` schedules all core LibreNMS dispatcher workloads inside a single event-driven PHP 8.4/8.5 process, reading standard `service_*` LibreNMS settings:
- **Polling** (`lnms device:poll`, `service_poller_enabled`, `service_poller_workers`, `service_poller_frequency`)
- **Discovery** (`lnms device:discover`, `service_discovery_enabled`, `service_discovery_workers`, `service_discovery_frequency`)
- **Services** (`check-services.php`, `service_services_enabled`, `service_services_workers`, `service_services_frequency`)
- **Alerting** (`alerts.php`, `service_alerting_enabled`, `service_alerting_frequency`, cluster-singleton Redis lock)
- **Billing** (`poll-billing.php` + `billing-calculate.php`, `service_billing_enabled`, `service_billing_frequency`, `service_billing_calculate_frequency`, cluster-singleton Redis lock)
- **Ping** (`ping.php`, `service_ping_enabled`, `service_ping_frequency`, cluster-singleton Redis lock)
- **Daily Maintenance** (`daily.sh`, `service_update_enabled`, `service_update_frequency`, cluster-singleton Redis lock)
