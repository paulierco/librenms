# Rust Fast Poller Sidecar (`librenms-fast-poller`)

`misc/fast-poller/` contains an optional Rust sidecar daemon that offloads high-frequency **SNMP interface polling** (`IF-MIB` / `ifXTable`), **CPU (`processors`)**, **Memory (`mempools`)**, and **ICMP ping sweeps** from PHP workers and `snmpbulkwalk`/`snmpget`/`fping` subprocesses.

## Why Use It

- **Zero subprocess forks / zero MIB parsing:** Pure-Rust ASN.1 BER **SNMPv3 (USM) / SNMPv2c / SNMPv1** encoder/decoder over non-blocking Tokio UDP sockets.
- **Full SNMPv3 USM support:** RFC 3414 engine discovery & localized-key caching (`noAuthNoPriv`, `authNoPriv`, `authPriv` with `MD5`/`SHA`/`SHA-224`/`SHA-256`/`SHA-384`/`SHA-512` and `DES`/`AES-128`/`AES-192`/`AES-256`/`AES-192-C`/`AES-256-C`). Supports both classic `devices` credential columns and modern `device_polling_methods` + Laravel-encrypted `secrets` (via `database.app_key` or `LIBRENMS_APP_KEY`).
- **Ports + CPU + Memory in one async sweep:** Walks interface tables with adaptive multi-column `GETBULK`, then batches discovered numeric `processors` and `mempools` OIDs over the same socket (including LibreNMS `processor_precision` scaling and Linux `system - buffers - cached` available-memory calculation).
- **Adaptive per-device `GETBULK`:** Tracks live EWMA RTT and automatically adjusts `max-repetitions` and timeouts per device (backing off on `tooBig` or timeout, ramping up on fast clean responses).
- **Single-socket async ICMP sweep:** Sweeps thousands of IPv4 devices concurrently on a 15-second cadence over one non-blocking socket (`CAP_NET_RAW` or unprivileged `ping_group_range`) and marks dead devices so SNMP skips them immediately.
- **Decoupled storage:** Batches pipelined `UPDATE` calls to `rrdcached` (`port-id{id}.rrd`, `processor-{type}-{index}.rrd`, `mempool-{type}-{class}-{index}.rrd`, `icmp-perf.rrd`), pushes gzip-compressed Line Protocol batches to VictoriaMetrics / InfluxDB v2, and optionally writes ghost-safe sorted `UPDATE ... INNER JOIN` batches + batched `eventlog` entries back to MariaDB (with optional periodic `database.rate_flush_interval_secs` so LibreNMS UI traffic tables and SQL bandwidth alerts stay current without writing counters every 60 seconds).
- **Fail-safe LibreNMS integration:** Off by default. When enabled, LibreNMS skips PHP polling for `ports`, `processors`, and/or `mempools` only if the sidecar published a fresh heartbeat within `fast_poller.stale_seconds`; if the sidecar stops or a device has custom non-numeric OS pollers, LibreNMS automatically falls back to standard PHP polling.

## Build & Verify

```bash
cd misc/fast-poller
cargo test
cargo build --release
```

Run the built-in local UDP benchmark (spawns local mock switches with ports, CPUs, and mempools):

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
2. Edit `/etc/librenms-fast-poller/config.toml` (keep `general.dry_run = true` initially; set `database.app_key` or `LIBRENMS_APP_KEY` if your LibreNMS uses the encrypted `secrets` table) and run a single test cycle:
   ```bash
   /usr/local/bin/librenms-fast-poller poll-once --config /etc/librenms-fast-poller/config.toml
   ```
3. Enable the desired sinks (`rrdcached`, `tsdb`, `redis`, and optionally `database.write_back_enabled`), set `dry_run = false`, and start the systemd unit:
   ```bash
   sudo cp misc/librenms-fast-poller.service /etc/systemd/system/
   sudo systemctl daemon-reload
   sudo systemctl enable --now librenms-fast-poller
   ```
4. Once heartbeats are confirmed in Redis, optionally let LibreNMS skip duplicate PHP polling per module:
   ```bash
   ./lnms config:set fast_poller.enable true
   ./lnms config:set fast_poller.skip_php_ports true
   ./lnms config:set fast_poller.skip_php_processors true
   ./lnms config:set fast_poller.skip_php_mempools true
   ```

### High-Scale TSDB & Retry Settings (`[tsdb]`)

| Setting | Default | Description |
| :--- | :--- | :--- |
| `tsdb.enabled` | `false` | Enable batched InfluxDB Line Protocol ingestion (VictoriaMetrics / InfluxDB v2). |
| `tsdb.write_url` | `http://127.0.0.1:8428/api/v2/write?bucket=librenms` | TSDB HTTP write endpoint (append `&precision=s` for Unix-second timestamps). |
| `tsdb.batch_lines` | `2000` | Maximum lines formatted and gzip-compressed per HTTP batch (clamped `1..=20000`). Formatting is streamed per chunk to keep peak RSS low. |
| `tsdb.timeout_ms` | `30000` | Per-batch HTTP timeout in milliseconds. Transient timeouts, HTTP `429`, and `5xx` responses are automatically retried up to 3 times with exponential backoff. |
| `tsdb.gzip` | `true` | Gzip-compress Line Protocol batches before sending. |
