# Async Python Fast Poller Sidecar (`librenms-fast-poller-py`)

`misc/fast-poller-py/` provides an optional, standalone Python 3.11+ (`asyncio`) poller sidecar for high-frequency **ports (`ifTable`/`ifXTable`)**, **processors (CPU)**, **mempools (Memory)**, and **15-second dual-stack ICMP** monitoring without subprocess forks or MIB parsing.

It reuses LibreNMS's existing Python dependencies (`PyMySQL`, `redis>=4.2`) plus `cryptography` (for SNMPv3 `authPriv` and encrypted `secrets` decryption) and publishes the exact same Redis heartbeats consumed by `LibreNMS\Util\FastPoller`.

## Key Features

1. **Zero-MIB Numeric SNMPv1/v2c/v3:** Shared multiplexed non-blocking UDP sockets, RFC 3414/3826/7860 USM authentication (MD5/SHA-1/SHA-224/256/384/512) and privacy (DES/AES-128/192/256 & `-C`), plus per-device EWMA RTT timeout & adaptive `max_repeaters`.
2. **Ghost-Safe Batched MariaDB Write-Back:** Uses sorted `UPDATE ports p INNER JOIN (...) v ... WHERE p.deleted = 0` so deleted ports are never resurrected, emits ghost-safe batched `eventlog` entries on metadata changes, and supports periodic SQL rate flushes (`rate_flush_interval_secs`).
3. **Fail-Safe PHP Coordination:** All PHP skip hooks (`fast_poller.enable`, `fast_poller.skip_php_ports`, `fast_poller.skip_php_processors`, `fast_poller.skip_php_mempools`) are disabled by default and automatically fall back to standard PHP polling if Redis heartbeats go stale (`fast_poller.stale_seconds`, default `180s`).

## Quick Setup

```bash
python3 misc/fast-poller-py/librenms-fast-poller.py bench-mock --devices 50 --ports-per-device 48 --concurrency 64 --rounds 2
sudo mkdir -p /etc/librenms-fast-poller
sudo cp misc/fast-poller-py/config.example.toml /etc/librenms-fast-poller/config.toml
sudo cp misc/librenms-fast-poller-py.service /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable --now librenms-fast-poller-py
```

Optional: install `uvloop` in your LibreNMS Python environment for lower event-loop overhead (auto-detected on startup).

Once Redis heartbeats are verified, enable LibreNMS PHP skip hooks selectively:

```bash
./lnms config:set fast_poller.enable true
./lnms config:set fast_poller.skip_php_ports true
./lnms config:set fast_poller.skip_php_processors true
./lnms config:set fast_poller.skip_php_mempools true
```
