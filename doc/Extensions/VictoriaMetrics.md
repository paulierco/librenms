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
