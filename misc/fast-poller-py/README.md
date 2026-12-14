# LibreNMS Fast Poller Sidecar (Python `asyncio`)

Standalone asynchronous Python 3.11+ (`asyncio`) SNMPv3/v2c/v1 + ICMP sidecar poller for LibreNMS with zero compilation step.

## Capabilities

- **Zero-MIB pure-numeric BER ASN.1 SNMP engine** over shared multiplexed non-blocking UDP sockets (IPv4 + IPv6):
  - SNMPv1 (`GetNext`), SNMPv2c (`GetBulk` / `Get`), and **SNMPv3 USM** (MD5, SHA-1, SHA-224, SHA-256, SHA-384, SHA-512 + DES, AES-128/192/256 & `-C` key extension, RFC 3414 downgrade protection, engine discovery & time-window sync).
  - Polls `ifTable`/`ifXTable` ports, numeric `processors` (CPU), and numeric `mempools` (Memory, including Linux available-memory adjustment).
  - Per-device EWMA RTT timeout + adaptive `max_repeaters` halving/recovery.
- **Dual-stack 15-second async ICMPv4/ICMPv6 sweeper** with shared-IP fan-out (`SOCK_RAW` with `SOCK_DGRAM` fallback) that feeds an in-memory down set so SNMP skips dead hosts immediately.
- **Dual-schema MariaDB support & ghost-safe SQL batching:**
  - Auto-detects legacy `devices.snmpver` vs modern `device_polling_methods` + Laravel `APP_KEY` AES-CBC encrypted `secrets`.
  - Sorted `UPDATE ports p INNER JOIN (...) v ... WHERE p.deleted = 0` (metadata-only diff mode + optional periodic `rate_flush_interval_secs` + ghost-safe batched `eventlog`).
  - Sorted strict-mode-safe batched `CASE` updates for `processors` and `mempools`.
- **Compatible sinks & PHP fail-safe coordination:**
  - Pipelined Redis module heartbeats (`ports`, `processors`, `mempools`, `icmp`) using the exact same contract as `LibreNMS\Util\FastPoller`.
  - Batched `rrdcached` UNIX/TCP `BATCH` writer and gzip HTTP VictoriaMetrics / InfluxDB v2 Line Protocol sink.

## Quick Benchmark

```bash
python3 misc/fast-poller-py/librenms-fast-poller.py bench-mock --devices 50 --ports-per-device 48 --concurrency 64 --rounds 2
```

See `doc/Extensions/Fast-Poller-Python.md` for full deployment and systemd instructions.
