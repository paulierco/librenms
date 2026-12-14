# Rust Fast Poller Sidecar (`librenms-fast-poller`)

`misc/fast-poller/` contains an optional Rust sidecar daemon that offloads high-frequency **SNMP interface polling** (`IF-MIB` / `ifXTable`) and **ICMP ping sweeps** from PHP workers and `snmpbulkwalk`/`fping` subprocesses.

## Why Use It

- **Zero subprocess forks / zero MIB parsing:** Pure-Rust ASN.1 BER SNMPv2c/v1 encoder/decoder with static numeric OIDs over non-blocking Tokio UDP sockets.
- **Adaptive per-device `GETBULK`:** Tracks live EWMA RTT and automatically adjusts `max-repetitions` and timeouts per device (backing off on `tooBig` or timeout, ramping up on fast clean responses).
- **Single-socket async ICMP sweep:** Sweeps thousands of IPv4 devices concurrently on a 15-second cadence over one non-blocking socket (`CAP_NET_RAW` or unprivileged `ping_group_range`) and marks dead devices so SNMP skips them immediately.
- **Decoupled storage:** Batches pipelined `UPDATE` calls to `rrdcached` (`port-id{id}.rrd` 15-DS + `icmp-perf.rrd` 5-DS), pushes gzip-compressed Line Protocol batches to VictoriaMetrics / InfluxDB v2, and optionally writes dirty-only multi-row SQL upserts to MariaDB.
- **Fail-safe LibreNMS integration:** Off by default. When enabled, LibreNMS skips `includes/polling/ports.inc.php` only if the sidecar has published a fresh heartbeat within `fast_poller.stale_seconds`; if the sidecar stops, LibreNMS automatically falls back to standard PHP ports polling.

## Build & Verify

```bash
cd misc/fast-poller
cargo test
cargo build --release
```

Run the built-in local UDP benchmark (spawns local mock SNMPv2c switches):

```bash
./target/release/librenms-fast-poller bench-mock --devices 100 --ports-per-device 48 --concurrency 128 --rounds 3
```

## Safe Rollout (Dry-Run First)

1. Install the binary and example config:
   ```bash
   sudo install -m 0755 misc/fast-poller/target/release/librenms-fast-poller /usr/local/bin/librenms-fast-poller
   sudo mkdir -p /etc/librenms-fast-poller
   sudo cp misc/fast-poller/config.example.toml /etc/librenms-fast-poller/config.toml
   ```
2. Edit `/etc/librenms-fast-poller/config.toml` (keep `general.dry_run = true` initially) and run a single test cycle:
   ```bash
   /usr/local/bin/librenms-fast-poller poll-once --config /etc/librenms-fast-poller/config.toml
   ```
3. Enable the desired sinks (`rrdcached`, `tsdb`, `redis`, and optionally `database.write_back_enabled`), set `dry_run = false`, and start the systemd unit:
   ```bash
   sudo cp misc/librenms-fast-poller.service /etc/systemd/system/
   sudo systemctl daemon-reload
   sudo systemctl enable --now librenms-fast-poller
   ```
4. Once heartbeats are confirmed in Redis, optionally let LibreNMS skip duplicate PHP `ports` polling:
   ```bash
   ./lnms config:set fast_poller.enable true
   ./lnms config:set fast_poller.skip_php_ports true
   ```
