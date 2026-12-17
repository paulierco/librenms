# High-Frequency Python ICMP Ping Daemon (`librenms-fast-ping-py`)

`misc/fast-ping-py/` provides a lightweight, standalone asynchronous Python 3.11+ (`asyncio`) ICMPv4/ICMPv6 ping daemon that sweeps all enabled devices every **15 seconds** over single non-blocking sockets (no `fping` forks), records RTT to **VictoriaMetrics / InfluxDB v2** or **`rrdcached`**, and publishes live reachability to **Redis**.

It uses only LibreNMS's existing Python dependencies (`PyMySQL` and `redis>=4.2`) with zero compilation step, and shares the exact same Redis hash schema consumed by `LibreNMS\Polling\FastPingGate`.

## Why Decouple ICMP from SNMP Polling

When a site or uplink drops in standard LibreNMS, PHP poller workers still execute `fping` and then wait through SNMP probe retries/timeouts on every unreachable host. With `librenms-fast-ping-py` + `fast_ping.enable = true`:

1. `IcmpPollingMethod::probe()` reads the fresh 15-second RTT/loss directly from Redis (`{prefix}:device:{id}:icmp`), skipping the `fping` fork.
2. `SnmpPollingMethod::probe()` checks `FastPingGate::shouldSkipSnmpProbe($device)`—if the device has ICMP availability enabled and Redis reports a fresh `up = 0`, LibreNMS immediately skips SNMP probing and walks in under 1 ms.
3. **Safety guards:**
   - Disabled by default (`fast_ping.enable = false`).
   - Devices that intentionally disable ICMP availability checks are **never** skipped.
   - If the daemon stops or Redis is unreachable, records expire after `fast_ping.stale_seconds` (default `45s`) and LibreNMS automatically falls back to standard `fping` + SNMP probing.

## Quick Setup

```bash
python3 misc/fast-ping-py/librenms-fast-ping.py bench-sim --devices 10000
sudo mkdir -p /etc/librenms-fast-ping
sudo cp misc/fast-ping-py/config.example.toml /etc/librenms-fast-ping/config.toml
sudo cp misc/librenms-fast-ping-py.service /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable --now librenms-fast-ping-py
```

Optional: install `uvloop` in your LibreNMS Python environment for lower event-loop overhead (auto-detected on startup).

Enable LibreNMS integration once Redis keys are confirmed:

```bash
./lnms config:set fast_ping.enable true
```
