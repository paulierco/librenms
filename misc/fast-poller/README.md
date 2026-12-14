# `librenms-fast-poller` (Rust Sidecar v0.2)

A lightweight **Rust** sidecar poller for **LibreNMS** that offloads high-frequency telemetry (**SNMPv3/v2c/v1 interface counters, CPU processors, memory pools + ICMP ping**) from PHP workers, external `snmpbulkwalk`/`snmpget`/`fping` subprocesses, and MariaDB row-lock contention.

## Architecture Overview

| Component | Implementation in `librenms-fast-poller` |
| :--- | :--- |
| Native async UDP poller (zero forks) | `src/snmp/ber.rs`, `src/snmp/v3.rs`, `src/snmp/mod.rs`: pure-Rust ASN.1 BER **SNMPv3 (USM) / v2c / v1** over non-blocking Tokio UDP sockets |
| Full SNMPv3 USM security | RFC 3414 engine discovery + localized-key cache; `MD5`/`SHA`/`SHA-224`/`SHA-256`/`SHA-384`/`SHA-512` auth; `DES`/`AES-128`/`AES-192`/`AES-256` (+ Cisco `-C`) privacy |
| Ports + CPU + Memory numeric polling | Static numeric IF-MIB / `ifXTable` column walks + batched numeric `GET` for `processors` & `mempools` (with precision scaling & Linux available-RAM math) |
| Per-device adaptive `max-repetitions` & RTT | `src/snmp/adaptive.rs`: EWMA RTT tracker, dynamic timeout, automatic `tooBig`/timeout backoff & ramp-up |
| High-frequency raw ICMP sweep (15s) | `src/icmp/mod.rs`: single shared non-blocking ICMP socket (`SOCK_RAW` / `SOCK_DGRAM`) sweeping all devices concurrently |
| Dual-schema MariaDB inventory & batched writes | `src/db/mod.rs`: supports both classic `devices` SNMP columns and modern `device_polling_methods` + Laravel `APP_KEY` encrypted `secrets`; ghost-safe sorted `UPDATE ... INNER JOIN` batches, batched `eventlog`, and configurable `rate_flush_interval_secs` |
| Block-compressed TSDB / batched RRD writes | `src/sink/influx.rs` (gzipped VictoriaMetrics / InfluxDB v2 batches) + `src/sink/rrdcached.rs` (pipelined `BATCH` writer for `port-id{id}.rrd`, `processor-*.rrd`, `mempool-*.rrd`, `icmp-perf.rrd`) |
| Fail-safe LibreNMS PHP skip coordination | `src/sink/redis_state.rs` + `LibreNMS/Util/FastPoller.php`: per-module heartbeats (`:ports`, `:processors`, `:mempools`, `:icmp`) with automatic fallback on expiry |

## Quick Start

### 1. Build & Test
```bash
export PATH="$HOME/.cargo/bin:$PATH"
cargo test
cargo build --release
```

### 2. Run Built-in Local Scale Benchmark (Zero External Setup)
Spins up local simulated UDP switches (ports + CPUs + mempools) and measures end-to-end async polling + dirty-update detection + RRD/TSDB payload encoding:
```bash
./target/release/librenms-fast-poller bench-mock --devices 100 --ports-per-device 48 --concurrency 128 --rounds 3
```

### 3. Configure Against LibreNMS (Safe Dry-Run First)
```bash
cp config.example.toml config.toml
# Edit config.toml (keep dry_run = true initially!)
./target/release/librenms-fast-poller poll-once --config config.toml
```

For native raw ICMP sweeps without running as root, grant `CAP_NET_RAW`:
```bash
sudo setcap cap_net_raw+ep /usr/local/bin/librenms-fast-poller
```
Or use the provided `misc/librenms-fast-poller.service` unit (which sets `AmbientCapabilities=CAP_NET_RAW`).
