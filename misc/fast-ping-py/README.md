# LibreNMS Fast Ping Daemon (Python `asyncio`)

Lightweight standalone asynchronous Python ICMPv4/ICMPv6 ping daemon for LibreNMS.

- Sweeps all enabled LibreNMS devices every **15 seconds** (configurable) using a single non-blocking `SOCK_RAW` (or unprivileged `SOCK_DGRAM`) ICMP socket per address family—zero `fping` subprocess forks.
- Deduplicates shared management IPs and fans out RTT to every device sharing an IP.
- Publishes fresh reachability and RTT hashes into Redis (`{prefix}:device:{id}:icmp`) using the exact same contract consumed by `LibreNMS\Polling\FastPingGate`.
- Optionally writes batched `icmp-perf.rrd` updates to `rrdcached` (`unix:` or `tcp:`) and/or gzip-compressed Line Protocol to VictoriaMetrics / InfluxDB v2.
- Requires only Python 3.11+ and LibreNMS's existing Python dependencies (`PyMySQL`, `redis>=4.2`)—no compilation step.

## Quick Start

```bash
python3 misc/fast-ping-py/librenms-fast-ping.py bench-sim --devices 10000
cp misc/fast-ping-py/config.example.toml /etc/librenms-fast-ping/config.toml
python3 misc/fast-ping-py/librenms-fast-ping.py ping-once --config /etc/librenms-fast-ping/config.toml
```

See `doc/Extensions/Fast-Ping-Daemon-Python.md` for full setup and systemd instructions.
