# VictoriaMetrics DataStore & Native PromQL SVG Graphs

LibreNMS supports **VictoriaMetrics** as both a high-compression time-series `DataStore` and an opt-in native PromQL SVG graph backend (`graph.backend`). This eliminates RRDtool per-metric random disk I/O at large scale (e.g. 100,000+ devices / 4.8M+ ports).

## Configuration Settings

Configure via `./lnms config:set` or `config.php`:

| Setting | Default | Description |
| :--- | :--- | :--- |
| `victoriametrics.enable` | `false` | Enable writing polled metrics to VictoriaMetrics via InfluxDB Line Protocol (`/api/v2/write`). |
| `victoriametrics.url` | `http://127.0.0.1:8428` | Base URL of your VictoriaMetrics single-node or `vminsert`/`vmselect` endpoint. |
| `victoriametrics.token` | `""` | Optional bearer token header (`Authorization: Bearer <token>`). Leave empty if unauthenticated. |
| `victoriametrics.timeout` | `5` | HTTP timeout in seconds for both Influx Line Protocol writes (`/api/v2/write`) and PromQL queries (`/api/v1/query`, `/api/v1/query_range`). |
| `victoriametrics.batch_size` | `2000` | Maximum number of buffered Influx Line Protocol lines flushed per HTTP batch. |
| `victoriametrics.gzip` | `true` | Gzip-compress HTTP write batches (`Content-Encoding: gzip`) when `zlib` is available. |
| `graph.backend` | `rrd` | Graph rendering backend: `rrd` (default RRDtool), `auto` (query VictoriaMetrics first, fall back to RRD for unsupported graph types), or `victoriametrics` (VictoriaMetrics-first for core graph families). |
| `rrd.enable` | `true` | Keep `true` during canary rollout alongside VictoriaMetrics (`graph.backend = auto`), or set `false` when fully migrated to VictoriaMetrics. |

### Example Rollout (Canary Co-Existence)

```bash
lnms config:set victoriametrics.enable true
lnms config:set victoriametrics.url http://your-vm-host:8428
lnms config:set graph.backend auto
```

## Supported Graph Families & Metric Names

`LibreNMS\Util\VictoriaMetricsGraph` natively renders SVGs from VictoriaMetrics for:

- **Ports (`port_bits`, `port_errors`, `device_bits`)** — resolves `port_id` from `graph.php?id=<port_id>&type=port_bits` and queries `ports_INOCTETS` / `ports_OUTOCTETS` / `ports_INERRORS` / `ports_OUTERRORS` (with automatic fallback to `ports_ifInOctets` / `ports_ifOutOctets` and RRD-backfilled `ports_if*_rate`).
- **Processors (`device_processor`, `processor_usage`)** — queries `processors_usage` / `processor_usage`.
- **Mempools (`device_mempool`, `mempool_usage`)** — queries `mempool_perc` / `mempools_perc` (or `mempool_used / (mempool_used + mempool_free) * 100`).
- **Storage (`device_storage`, `storage_usage`)** — queries `storage_perc` (or `storage_used / (storage_used + storage_free) * 100`).
- **ICMP Latency (`device_icmp_perf`, `device_ping_perf`)** — queries `icmp-perf_avg` / `icmp_perf_avg` / `icmp_sla_rtt_avg`, and for `device_icmp_perf` also queries `icmp-perf_loss` / `icmp_perf_loss` / `icmp_sla_loss_pct` (falling back to `vector(0)`; standard LibreNMS ICMP polling emits `xmt`/`rcv` counts, so loss requires deriving from `xmt`/`rcv` or ingesting `icmp_sla_loss_pct`).
- **Sensors (`sensor_*`)** — queries `sensor_sensor` and `ipmi_sensor` (by `sensor_class`/`sensor_type`/`sensor_index`, `sensor_descr`, canonical `{class,type,index|descr}`, or `sensor_id`).
- **Uptime & Poller Performance (`device_uptime`, `device_poller_perf`, `device_poller_modules_perf`)** — queries `uptime_uptime` and `poller-perf_poller` / `poller_perf_poller`.

Relative negative timestamps (e.g. `from=-3600`, `from=-86400`) are automatically normalized to Unix epoch seconds before querying VictoriaMetrics.

## Deployment & Tuning Notes

- **Architecture (`amd64` & `arm64`):** Official single-binary VictoriaMetrics releases are available for both `linux-amd64` and `linux-arm64` (e.g. Oracle Ampere / AWS Graviton).
- **Small VMs (4–8 GB RAM):** Pass `-memory.allowedPercent=25` to `victoria-metrics-prod` so VictoriaMetrics shares memory cleanly with MariaDB and PHP-FPM on co-located hosts.
- **Distributed Pollers:** Bind `-httpListenAddr=:8428` (restricted to your private poller subnet via firewall) and set `victoriametrics.url` to the private IP of the VictoriaMetrics host so all remote pollers write to the same TSDB.
- **Warm-up Behavior (`graph.backend = auto`):** Rate-based queries (`rate(ports_INOCTETS[5m])`) require at least two poll samples before returning data. With `graph.backend = auto` and `rrd.enable = true`, graphs automatically fall back to RRD during the initial 2–5 minute warm-up window and seamlessly switch to VictoriaMetrics SVGs once samples accumulate.

## Prerequisites & Required Packages
- **PHP extensions (included in standard LibreNMS):** `curl`, `zlib` (`gzencode` for gzip-compressed writes), `json`.
- **VictoriaMetrics binary (`amd64` or `arm64`):** Single static Go binary with zero OS library dependencies:
  ```bash
  ARCH=$(dpkg --print-architecture) # amd64 or arm64
  VM_TAG=$(curl -fsSL https://api.github.com/repos/VictoriaMetrics/VictoriaMetrics/releases/latest | grep -oP '"tag_name":\s*"\K[^"]+')
  curl -fsSL "https://github.com/VictoriaMetrics/VictoriaMetrics/releases/download/${VM_TAG}/victoria-metrics-linux-${ARCH}-${VM_TAG}.tar.gz" | tar -xz -C /usr/local/bin victoria-metrics-prod
  ```
