# VictoriaMetrics DataStore & Native PromQL SVG Graphs

LibreNMS supports **VictoriaMetrics** as both a high-compression time-series `DataStore` and an opt-in native PromQL SVG graph backend (`graph.backend`). This eliminates RRDtool per-metric random disk I/O at large scale (e.g. 100,000+ devices / 4.8M+ ports).

## Configuration Settings

Configure via `./lnms config:set` or `config.php`:

| Setting | Default | Description |
| :--- | :--- | :--- |
| `victoriametrics.enable` | `false` | Enable writing polled metrics to VictoriaMetrics via InfluxDB Line Protocol (`/api/v2/write`). |
| `victoriametrics.url` | `http://127.0.0.1:8428` | Base URL of your VictoriaMetrics single-node or `vminsert`/`vmselect` endpoint. |
| `victoriametrics.token` | `""` | Optional bearer/token header (`Authorization: Token <token>`). Leave empty if unauthenticated. |
| `victoriametrics.timeout` | `5` | HTTP timeout in seconds for PromQL `/api/v1/query_range` graph queries. |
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

- **Ports (`port_bits`, `port_errors`)** — resolves `port_id` from `graph.php?id=<port_id>&type=port_bits` and queries `ports_INOCTETS` / `ports_OUTOCTETS` / `ports_INERRORS` / `ports_OUTERRORS` (with automatic fallback to `ports_ifInOctets` / `ports_ifOutOctets`).
- **Processors (`device_processor`, `processor_usage`)** — queries `avg(processors_usage{hostname="..."})`.
- **Mempools (`device_mempool`, `mempool_usage`)** — queries `avg(mempools_perc{hostname="..."})`.
- **ICMP Latency (`device_icmp_perf`, `device_ping_perf`)** — queries `icmp_perf_avg` and `icmp_perf_max`.
- **Sensors (`sensor_*`)** — queries `sensors_value{hostname="..."}`.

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
