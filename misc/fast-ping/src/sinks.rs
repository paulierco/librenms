//! Output sinks for `librenms-fast-ping`:
//! - Pipelined Redis reachability & RTT state publisher (consumed by LibreNMS `FastPingGate`)
//! - Pipelined `rrdcached` `BATCH` UNIX/TCP writer (`<safe_hostname>/icmp-perf.rrd`)
//! - Gzip-batched HTTP InfluxDB Line Protocol writer (VictoriaMetrics / InfluxDB v2)

use crate::config::{RedisConfig, RrdcachedConfig, TsdbConfig};
use crate::models::{icmp_rrd_relative_path, PingResult};
use anyhow::{anyhow, Context, Result};
use flate2::write::GzEncoder;
use flate2::Compression;
use redis::aio::ConnectionManager;
use reqwest::Client;
use std::io::Write as _;
use std::path::Path;
use std::time::Duration;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::{TcpStream, UnixStream};
use tracing::{debug, warn};

pub struct RedisPingSink {
    cfg: RedisConfig,
    conn: ConnectionManager,
}

impl RedisPingSink {
    pub async fn connect(cfg: RedisConfig) -> Result<Self> {
        let client = redis::Client::open(cfg.url.as_str())
            .with_context(|| format!("invalid Redis URL {}", cfg.url))?;
        let conn = ConnectionManager::new(client)
            .await
            .context("failed to connect to Redis")?;
        Ok(Self { cfg, conn })
    }

    pub async fn publish(&self, results: &[PingResult]) -> Result<usize> {
        if results.is_empty() {
            return Ok(0);
        }
        let mut conn = self.conn.clone();
        let mut pipe = redis::pipe();
        let prefix = self.cfg.key_prefix.trim_end_matches(':');

        for p in results {
            let key = format!("{prefix}:device:{}:icmp", p.device_id);
            let up = if p.is_up() { "1" } else { "0" };
            let min_s = p
                .min_ms
                .map(|v| format!("{v:.3}"))
                .unwrap_or_else(|| "0".to_string());
            let avg_s = p
                .avg_ms
                .map(|v| format!("{v:.3}"))
                .unwrap_or_else(|| "0".to_string());
            let max_s = p
                .max_ms
                .map(|v| format!("{v:.3}"))
                .unwrap_or_else(|| "0".to_string());

            // Never round a live host's loss up to 100% (which PHP FpingResponse treats as dead)
            let loss_rounded: u32 = if p.is_up() {
                (p.loss_pct.round() as u32).min(99)
            } else {
                100
            };

            pipe.cmd("HSET")
                .arg(&key)
                .arg("up")
                .arg(up)
                .arg("xmt")
                .arg(p.xmt)
                .arg("rcv")
                .arg(p.rcv)
                .arg("loss_pct")
                .arg(loss_rounded)
                .arg("target")
                .arg(p.target_ip.to_string())
                .arg("min_ms")
                .arg(min_s)
                .arg("avg_ms")
                .arg(avg_s)
                .arg("max_ms")
                .arg(max_s)
                .arg("ts")
                .arg(p.timestamp)
                .ignore()
                .cmd("EXPIRE")
                .arg(&key)
                .arg(self.cfg.ttl_secs.max(10))
                .ignore();
        }

        pipe.query_async::<()>(&mut conn)
            .await
            .context("Redis fast-ping pipeline failed")?;
        debug!(
            devices = results.len(),
            "published fast-ping status to Redis"
        );
        Ok(results.len())
    }
}

pub struct RrdcachedPingSink {
    cfg: RrdcachedConfig,
}

impl RrdcachedPingSink {
    pub fn new(cfg: RrdcachedConfig) -> Self {
        Self { cfg }
    }

    pub async fn write(&self, results: &[PingResult]) -> Result<usize> {
        let mut candidates: Vec<(String, String)> = Vec::with_capacity(results.len());
        for p in results {
            candidates.push((icmp_rrd_relative_path(&p.hostname), p.to_rrd_values()));
        }

        let cmds: Vec<String> = if self.cfg.only_existing_files {
            let rrd_dir = self.cfg.rrd_dir.clone();
            tokio::task::spawn_blocking(move || {
                let root = Path::new(&rrd_dir);
                candidates
                    .into_iter()
                    .filter(|(rel, _)| root.join(rel).exists())
                    .map(|(rel, vals)| format!("UPDATE {rel} {vals}"))
                    .collect()
            })
            .await
            .context("rrdcached exists check task panicked")?
        } else {
            candidates
                .into_iter()
                .map(|(rel, vals)| format!("UPDATE {rel} {vals}"))
                .collect()
        };
        if cmds.is_empty() {
            return Ok(0);
        }

        let batch_size = self.cfg.batch_size.clamp(1, 4096);
        let mut sent = 0usize;

        if let Some(path) = self.cfg.address.strip_prefix("unix:") {
            let stream = UnixStream::connect(path)
                .await
                .with_context(|| format!("failed to connect to rrdcached UNIX socket {path}"))?;
            let (rd, mut wr) = stream.into_split();
            let mut reader = BufReader::new(rd);
            for chunk in cmds.chunks(batch_size) {
                sent += exec_batch(&mut reader, &mut wr, chunk).await?;
            }
        } else if let Some(addr) = self.cfg.address.strip_prefix("tcp:") {
            let stream = TcpStream::connect(addr)
                .await
                .with_context(|| format!("failed to connect to rrdcached TCP {addr}"))?;
            let (rd, mut wr) = stream.into_split();
            let mut reader = BufReader::new(rd);
            for chunk in cmds.chunks(batch_size) {
                sent += exec_batch(&mut reader, &mut wr, chunk).await?;
            }
        } else {
            return Err(anyhow!(
                "unsupported rrdcached address '{}' (expected unix:<path> or tcp:<host:port>)",
                self.cfg.address
            ));
        }

        Ok(sent)
    }
}

async fn exec_batch<R, W>(
    reader: &mut BufReader<R>,
    writer: &mut W,
    cmds: &[String],
) -> Result<usize>
where
    R: tokio::io::AsyncRead + Unpin,
    W: tokio::io::AsyncWrite + Unpin,
{
    let mut payload = String::with_capacity(cmds.len() * 64 + 16);
    payload.push_str("BATCH\n");
    for c in cmds {
        payload.push_str(c);
        payload.push('\n');
    }
    payload.push_str(".\n");

    writer.write_all(payload.as_bytes()).await?;
    writer.flush().await?;

    let mut line = String::new();
    reader.read_line(&mut line).await?;
    if !line.starts_with('0') {
        return Err(anyhow!("rrdcached rejected BATCH: {}", line.trim()));
    }

    line.clear();
    reader.read_line(&mut line).await?;
    let status: i64 = line
        .split_whitespace()
        .next()
        .and_then(|n| n.parse::<i64>().ok())
        .ok_or_else(|| anyhow!("unexpected rrdcached BATCH summary: '{}'", line.trim()))?;
    if status < 0 {
        return Err(anyhow!("rrdcached BATCH failed: {}", line.trim()));
    }
    let err_count = status as usize;
    for _ in 0..err_count {
        line.clear();
        reader.read_line(&mut line).await?;
        warn!("rrdcached BATCH item error: {}", line.trim());
    }
    Ok(cmds.len().saturating_sub(err_count))
}

pub struct TsdbPingSink {
    cfg: TsdbConfig,
    client: Client,
}

impl TsdbPingSink {
    pub fn new(cfg: TsdbConfig) -> Result<Self> {
        let client = Client::builder()
            .timeout(Duration::from_millis(cfg.timeout_ms.max(500)))
            .pool_max_idle_per_host(4)
            .build()
            .context("failed to build TSDB HTTP client")?;
        Ok(Self { cfg, client })
    }

    pub async fn write(&self, results: &[PingResult]) -> Result<usize> {
        if results.is_empty() {
            return Ok(0);
        }
        let lines: Vec<String> = results.iter().map(PingResult::to_line_protocol).collect();
        let batch_size = self.cfg.batch_lines.clamp(1, 20_000);
        let mut total = 0usize;

        for chunk in lines.chunks(batch_size) {
            let body_text = chunk.join("\n");
            let mut req = self
                .client
                .post(&self.cfg.write_url)
                .header("Content-Type", "text/plain; charset=utf-8");

            req = if self.cfg.gzip {
                let mut enc = GzEncoder::new(Vec::new(), Compression::fast());
                enc.write_all(body_text.as_bytes())?;
                req.header("Content-Encoding", "gzip").body(enc.finish()?)
            } else {
                req.body(body_text)
            };

            if !self.cfg.token.is_empty() {
                req = req.header("Authorization", format!("Token {}", self.cfg.token));
            }
            let resp = req
                .send()
                .await
                .with_context(|| format!("TSDB POST failed to {}", self.cfg.write_url))?;
            if !resp.status().is_success() {
                let status = resp.status();
                let text = resp.text().await.unwrap_or_default();
                return Err(anyhow!("TSDB returned HTTP {status}: {text}"));
            }
            total += chunk.len();
        }

        Ok(total)
    }
}
