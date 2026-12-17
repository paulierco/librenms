# High-Frequency Rust ICMP Ping Daemon (`librenms-fast-ping`)

`misc/fast-ping/` provides a lightweight, standalone asynchronous Rust ICMPv4/ICMPv6 ping daemon that sweeps all enabled devices every **15 seconds** over single non-blocking sockets (no `fping` forks), records RTT to **VictoriaMetrics / InfluxDB v2** or **`rrdcached`**, and publishes live reachability to **Redis**.

## Why Decouple ICMP from SNMP Polling

When a site or uplink drops in standard LibreNMS, PHP poller workers still execute `fping` and then wait through SNMP probe retries/timeouts on every unreachable host. With `librenms-fast-ping` + `fast_ping.enable = true`:

1. `IcmpPollingMethod::probe()` reads the fresh 15-second RTT/loss directly from Redis (`{prefix}:device:{id}:icmp`), skipping the `fping` fork.
2. `SnmpPollingMethod::probe()` checks `FastPingGate::shouldSkipSnmpProbe($device)`—if the device has ICMP availability enabled and Redis reports a fresh `up = 0`, LibreNMS immediately skips SNMP probing and walks in under 1 ms.
3. **Safety guards:**
   - Disabled by default (`fast_ping.enable = false`).
   - Devices that intentionally disable ICMP availability checks are **never** skipped.
   - If the daemon stops or Redis is unreachable, records expire after `fast_ping.stale_seconds` (default `45s`) and LibreNMS automatically falls back to standard `fping` + SNMP probing.

## Quick Setup

```bash
cd misc/fast-ping
cargo test
cargo build --release
sudo install -m 0755 target/release/librenms-fast-ping /usr/local/bin/librenms-fast-ping
sudo mkdir -p /etc/librenms-fast-ping
sudo cp config.example.toml /etc/librenms-fast-ping/config.toml
sudo cp ../librenms-fast-ping.service /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable --now librenms-fast-ping
```

Enable LibreNMS integration once Redis keys are confirmed:

```bash
./lnms config:set fast_ping.enable true
```

### Burst Pacing for WAN Poller Groups (`[general]`)

| Setting | Default | Description |
| :--- | :--- | :--- |
| `general.concurrency` | `512` | ICMP probes sent per burst before yielding to drain replies (clamped to `64..=512` to prevent Linux `ENOBUFS`). |
| `general.burst_pace_ms` | `0` | Optional sleep (in milliseconds) after each send burst. Leave at `0` for LAN sweeps; set `1`–`2` ms on high-scale WAN poller groups (10,000+ devices) to avoid router/qdisc tail-drops. |
| `general.poller_groups` | `[]` | Optional list of LibreNMS `poller_group` IDs to restrict which devices this daemon sweeps (empty = all enabled devices). |
