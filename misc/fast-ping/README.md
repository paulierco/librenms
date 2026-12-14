# `librenms-fast-ping`

A lightweight, standalone async **Rust** ICMPv4/ICMPv6 ping daemon for **LibreNMS**.

It sweeps all enabled devices every **15 seconds** over single non-blocking ICMP sockets (zero `fping` forks), publishes fast reachability & RTT flags into **Redis**, and optionally streams `icmp-perf` metrics to **VictoriaMetrics / InfluxDB v2** or **`rrdcached`**.

When paired with LibreNMS’s opt-in `fast_ping.enable` setting, LibreNMS reads the fresh Redis reachability state directly in `IcmpPollingMethod` and `SnmpPollingMethod`—immediately skipping SNMP probes and walks on dead devices without blocking PHP workers on SNMP timeouts.

## Build & Test

```bash
cd misc/fast-ping
cargo test
cargo build --release
```

## Safe Dry-Run

```bash
cp config.example.toml config.toml
# Set [database].url and general.dry_run = true
./target/release/librenms-fast-ping ping-once --config config.toml
```
