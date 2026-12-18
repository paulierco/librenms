# Adaptive SNMP Profiling

LibreNMS supports optional per-device **adaptive SNMP profiling** (`snmp.adaptive.*`) that automatically tunes `max_repeaters` and `timeout` from observed poll metrics—across all SNMP versions (`v1`/`v2c`/`v3`) and all poller modules—without requiring any database schema changes.

## How It Works

1. **Precedence:** Explicit per-device SNMP settings always win over adaptive values:
   `Explicit per-device setting > Adaptive profile > OS / Global defaults`.
2. **RTT Measurement (Single-PDU Only):** During each poll cycle, `SnmpPollingMethod::probe()` (`recordProbe()`) and `RecordAdaptiveSnmpMetrics` (listening to `SnmpQueryExecuted`) record durations **only from successful single-PDU `snmpget`/`snmpgetnext` queries** (never multi-PDU walks). For the `NetSnmp` CLI backend, recorded durations include process-spawn and MIB-parse overhead. At `DevicePolled`, `PersistAdaptiveSnmpProfile` drops obvious retry-inflated outlier samples (when `>= 3` samples exist), updates the device’s EWMA RTT (`alpha = 0.25`) from the remaining cycle median, and computes:
   `timeout_ms = clamp(ceil_100ms(rtt_multiplier * avg_rtt_ms), min_timeout_ms, max_timeout_ms)`
   (if global `snmp.timeout` is raised above `1s`, it acts as the effective minimum floor).
3. **Automatic `max_repeaters` Backoff & Recovery:**
   - Fast bulk-capable devices start at `initial_max_repeaters` (default `25`). `max_repeaters` tuning is skipped for SNMPv1 (and when `bulk = false`).
   - On a bulk-walk `tooBig` response, a bulk-walk timeout on a reachable device, or a slow bulk walk on a low-RTT device (`avg_rtt_ms <= 250 ms`, duration `>= max(2500 ms, avg_rtt_ms * 15)`, and exit 0 with no valid output or `< 10` returned values), `optimal_max_rep` is **halved once per poll cycle in memory** (`>= min_max_repeaters`) so subsequent walks in the same poll cycle recover right away.
   - After 5 consecutive clean poll cycles with low RTT (`<= 250 ms`), `optimal_max_rep` steps back up by `+5` toward `max_max_repeaters`.
   - **Offline protection:** If a device is down or produces zero successful SNMP responses during a poll cycle, its stored profile is left untouched.
4. **Lightweight Storage:**
   - `cache` (default): stores profiles in Laravel Cache (Redis in distributed setups) with a 7-day TTL and zero MariaDB writes.
   - `attribs`: stores a single JSON row (`snmp_adaptive_profile`) in `devices_attribs` (guarded with a fail-open cache lock and deduplicating multiple rows), writing only when values change significantly.

## Enabling

Disabled by default. Enable via CLI or **Settings → Poller → SNMP**:

```bash
./lnms config:set snmp.adaptive.enable true
# Optional: store profiles in devices_attribs instead of Redis/Cache
./lnms config:set snmp.adaptive.storage attribs
# Important on existing installs with cached Laravel events:
php artisan event:clear && php artisan config:clear
```

> **Note:** On existing LibreNMS installations that have a cached `bootstrap/cache/events.php` file, you must run `php artisan event:clear` (or `php artisan event:cache`) after upgrading so Laravel registers the `RecordAdaptiveSnmpMetrics` and `PersistAdaptiveSnmpProfile` listeners.
