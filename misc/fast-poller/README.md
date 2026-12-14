# `librenms-fast-poller` (Rust Draft v0.1)

A lightweight **Rust** sidecar poller for **LibreNMS** that offloads high-frequency telemetry (**interface counters + ICMP ping**) from PHP workers, external `snmpbulkwalk`/`fping` subprocesses, and MariaDB row-lock contention.

## Architecture Overview

| Component | Implementation in `librenms-fast-poller` |
| :--- | :--- |
| Native async UDP poller (zero forks) | `src/snmp/ber.rs` + `src/snmp/mod.rs`: pure-Rust ASN.1 BER SNMPv2c/v1 codec over non-blocking Tokio UDP sockets with multi-column parallel `GETBULK` |
| Static numeric OID table (no MIB parsing) | `src/snmp/oids.rs`: static numeric IF-MIB / `ifXTable` constants & O(1) OID classifier |
| Per-device adaptive `max-repetitions` & RTT | `src/snmp/adaptive.rs`: EWMA RTT tracker, dynamic timeout, automatic `tooBig`/timeout backoff & ramp-up |
| High-frequency raw ICMP sweep (15s) | `src/icmp/mod.rs`: single shared non-blocking ICMP socket (`SOCK_RAW` / `SOCK_DGRAM`) sweeping all devices concurrently |
| Decoupled SQL & dirty-only state updates | `src/db/mod.rs`: periodic bulk inventory load into RAM; dirty-only batched multi-row `INSERT ... ON DUPLICATE KEY UPDATE` with cached schema checks |
| Block-compressed TSDB / batched writes | `src/sink/influx.rs` (gzipped batches for VictoriaMetrics / InfluxDB v2) + `src/sink/rrdcached.rs` (pipelined `BATCH` UNIX/TCP writer matching LibreNMS's 15-DS `port-id{id}.rrd` & 5-DS `icmp-perf.rrd`) |
| Fast host-down signaling | `src/sink/redis_state.rs`: pipelined Redis ICMP status cache so SNMP skips dead devices immediately |

## Quick Start

### 1. Build & Test
```bash
export PATH="$HOME/.cargo/bin:$PATH"
cargo test
cargo build --release
```

### 2. Run Built-in Local Scale Benchmark (Zero External Setup)
Spins up local simulated UDP SNMPv2c switches and measures end-to-end async BER `GETBULK` polling + dirty-update detection + RRD/TSDB payload encoding:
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
Or use the provided `systemd/librenms-fast-poller.service` unit (which sets `AmbientCapabilities=CAP_NET_RAW`).

## Roadmap (Next Steps Beyond Draft v0.1)
- [ ] SNMPv3 (`USM` SHA-256/AES-128/256) support in `src/snmp/ber.rs`
- [ ] Optional `processors` & `mempools` fast-path numeric OID polling
- [ ] Native Prometheus `/metrics` self-observability endpoint (poller RTT histograms, packets/sec, retries, adaptive `maxrep` distribution)
- [ ] Optional LibreNMS PHP poller hook to skip `ports` module on devices handled by `librenms-fast-poller`
