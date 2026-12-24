//! Batched HTTP InfluxDB Line Protocol sink (compatible with VictoriaMetrics & InfluxDB v2).
//! Enables sequential block-compressed time-series ingestion without per-metric RRD random I/O.

use crate::config::TsdbConfig;
use crate::models::{MempoolSample, PingResult, PortSample, ProcessorSample};
use anyhow::{anyhow, Context, Result};
use flate2::write::GzEncoder;
use flate2::Compression;
use reqwest::Client;
use std::fmt::Write as _;
use std::io::Write as _;
use std::time::Duration;
use tracing::{debug, warn};

pub fn escape_tag(val: &str) -> String {
    if val.is_empty() {
        return "_blank_".to_string();
    }
    let mut out = String::with_capacity(val.len());
    for c in val.chars() {
        match c {
            '\\' | ',' | '=' | ' ' => {
                out.push('\\');
                out.push(c);
            }
            '\n' | '\r' => out.push('_'),
            _ => out.push(c),
        }
    }
    out
}

/// Format a `PortSample` as a LibreNMS-compatible InfluxDB Line Protocol record (float fields).
pub fn format_port_line(s: &PortSample) -> Option<String> {
    let mut fields = String::with_capacity(256);
    let mut push_u64 = |k: &str, v: Option<u64>| {
        if let Some(n) = v {
            if !fields.is_empty() {
                fields.push(',');
            }
            let _ = write!(fields, "{k}={n}");
        }
    };

    push_u64("INOCTETS", s.in_octets);
    push_u64("OUTOCTETS", s.out_octets);
    push_u64("INERRORS", s.in_errors);
    push_u64("OUTERRORS", s.out_errors);
    push_u64("INUCASTPKTS", s.in_ucast_pkts);
    push_u64("OUTUCASTPKTS", s.out_ucast_pkts);
    push_u64("INNUCASTPKTS", s.in_nucast_pkts);
    push_u64("OUTNUCASTPKTS", s.out_nucast_pkts);
    push_u64("INDISCARDS", s.in_discards);
    push_u64("OUTDISCARDS", s.out_discards);
    push_u64("INUNKNOWNPROTOS", s.in_unknown_protos);
    push_u64("INBROADCASTPKTS", s.in_broadcast_pkts);
    push_u64("OUTBROADCASTPKTS", s.out_broadcast_pkts);
    push_u64("INMULTICASTPKTS", s.in_multicast_pkts);
    push_u64("OUTMULTICASTPKTS", s.out_multicast_pkts);
    push_u64("ifSpeed", s.if_speed);

    if fields.is_empty() {
        return None;
    }

    Some(format!(
        "ports,hostname={},ifName={},port_id={},ifIndex={} {} {}",
        escape_tag(&s.hostname),
        escape_tag(&s.if_name),
        s.port_id,
        s.if_index,
        fields,
        s.timestamp
    ))
}

/// Format a `ProcessorSample` as a LibreNMS-compatible `processors` Line Protocol record.
pub fn format_processor_line(s: &ProcessorSample) -> Option<String> {
    let usage = s.usage?;
    if !usage.is_finite() {
        return None;
    }
    Some(format!(
        "processors,hostname={},processor_type={},processor_index={},processor_id={} usage={usage:.2} {}",
        escape_tag(&s.hostname),
        escape_tag(&s.processor_type),
        escape_tag(&s.processor_index),
        s.processor_id,
        s.timestamp
    ))
}

/// Format a `MempoolSample` as a LibreNMS-compatible `mempool` Line Protocol record (float fields).
pub fn format_mempool_line(s: &MempoolSample) -> String {
    format!(
        "mempool,hostname={},mempool_type={},mempool_class={},mempool_index={},mempool_id={} used={},free={},total={},perc={} {}",
        escape_tag(&s.hostname),
        escape_tag(&s.mempool_type),
        escape_tag(&s.mempool_class),
        escape_tag(&s.mempool_index),
        s.mempool_id,
        s.used,
        s.free,
        s.total,
        s.perc,
        s.timestamp
    )
}

/// Format a `PingResult` as a LibreNMS-compatible `icmp-perf` Line Protocol record (float fields).
pub fn format_ping_line(p: &PingResult) -> String {
    let mut fields = format!("xmt={},rcv={},loss={:.2}", p.xmt, p.rcv, p.loss_pct);
    if let Some(avg) = p.avg_ms {
        let _ = write!(fields, ",avg={avg:.3}");
    }
    if let Some(min) = p.min_ms {
        let _ = write!(fields, ",min={min:.3}");
    }
    if let Some(max) = p.max_ms {
        let _ = write!(fields, ",max={max:.3}");
    }
    format!(
        "icmp-perf,hostname={},device_id={} {} {}",
        escape_tag(&p.hostname),
        p.device_id,
        fields,
        p.timestamp
    )
}

pub struct TsdbSink {
    cfg: TsdbConfig,
    client: Client,
}

impl TsdbSink {
    pub fn new(cfg: TsdbConfig) -> Result<Self> {
        let client = Client::builder()
            .timeout(Duration::from_millis(cfg.timeout_ms.max(500)))
            .pool_max_idle_per_host(4)
            .build()
            .context("failed to build TSDB HTTP client")?;
        Ok(Self { cfg, client })
    }

    pub async fn write_ports(&self, samples: &[PortSample]) -> Result<usize> {
        let batch_size = self.cfg.batch_lines.clamp(1, 20_000);
        let mut total = 0usize;
        for chunk in samples.chunks(batch_size) {
            let lines: Vec<String> = chunk.iter().filter_map(format_port_line).collect();
            total += self.push_lines(&lines).await?;
        }
        Ok(total)
    }

    pub async fn write_processors(&self, samples: &[ProcessorSample]) -> Result<usize> {
        let batch_size = self.cfg.batch_lines.clamp(1, 20_000);
        let mut total = 0usize;
        for chunk in samples.chunks(batch_size) {
            let lines: Vec<String> = chunk.iter().filter_map(format_processor_line).collect();
            total += self.push_lines(&lines).await?;
        }
        Ok(total)
    }

    pub async fn write_mempools(&self, samples: &[MempoolSample]) -> Result<usize> {
        let batch_size = self.cfg.batch_lines.clamp(1, 20_000);
        let mut total = 0usize;
        for chunk in samples.chunks(batch_size) {
            let lines: Vec<String> = chunk.iter().map(format_mempool_line).collect();
            total += self.push_lines(&lines).await?;
        }
        Ok(total)
    }

    pub async fn write_pings(&self, pings: &[PingResult]) -> Result<usize> {
        let batch_size = self.cfg.batch_lines.clamp(1, 20_000);
        let mut total = 0usize;
        for chunk in pings.chunks(batch_size) {
            let lines: Vec<String> = chunk.iter().map(format_ping_line).collect();
            total += self.push_lines(&lines).await?;
        }
        Ok(total)
    }

    async fn push_lines(&self, lines: &[String]) -> Result<usize> {
        if lines.is_empty() {
            return Ok(0);
        }
        let batch_size = self.cfg.batch_lines.clamp(1, 20_000);
        let mut total = 0usize;

        for chunk in lines.chunks(batch_size) {
            let body_text = chunk.join("\n");
            let payload: Vec<u8> = if self.cfg.gzip {
                let mut enc = GzEncoder::new(Vec::new(), Compression::fast());
                enc.write_all(body_text.as_bytes())?;
                enc.finish()?
            } else {
                body_text.into_bytes()
            };

            let max_attempts = 3usize;
            let mut last_err: Option<anyhow::Error> = None;
            for attempt in 1..=max_attempts {
                let mut req = self
                    .client
                    .post(&self.cfg.write_url)
                    .header("Content-Type", "text/plain; charset=utf-8");
                if self.cfg.gzip {
                    req = req.header("Content-Encoding", "gzip");
                }
                if !self.cfg.token.is_empty() {
                    req = req.header("Authorization", format!("Token {}", self.cfg.token));
                }
                match req.body(payload.clone()).send().await {
                    Ok(resp) if resp.status().is_success() => {
                        last_err = None;
                        break;
                    }
                    Ok(resp) => {
                        let status = resp.status();
                        let text = resp.text().await.unwrap_or_default();
                        let err = anyhow!("TSDB write returned HTTP {status}: {text}");
                        if !(status.is_server_error() || status.as_u16() == 429)
                            || attempt == max_attempts
                        {
                            return Err(err);
                        }
                        warn!(attempt, %status, "TSDB transient HTTP error; retrying");
                        last_err = Some(err);
                    }
                    Err(e) => {
                        let err = anyhow::Error::from(e)
                            .context(format!("TSDB POST failed to {}", self.cfg.write_url));
                        if attempt == max_attempts {
                            return Err(err);
                        }
                        warn!(attempt, error = %err, "TSDB POST error; retrying");
                        last_err = Some(err);
                    }
                }
                tokio::time::sleep(Duration::from_millis(500 * (1u64 << (attempt - 1)))).await;
            }
            if let Some(err) = last_err {
                return Err(err);
            }
            total += chunk.len();
        }

        debug!(lines = total, "pushed batched line protocol points to TSDB");
        Ok(total)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn line_protocol_formatting_and_escaping() {
        let s = PortSample {
            device_id: 1,
            port_id: 105,
            hostname: "sw01.lab".into(),
            if_index: 10101,
            if_name: "Gi1/0/1, uplink".into(),
            timestamp: 1700000000,
            in_octets: Some(123456),
            out_octets: Some(654321),
            ..Default::default()
        };
        let line = format_port_line(&s).unwrap();
        assert_eq!(
            line,
            "ports,hostname=sw01.lab,ifName=Gi1/0/1\\,\\ uplink,port_id=105,ifIndex=10101 INOCTETS=123456,OUTOCTETS=654321 1700000000"
        );
        assert_eq!(escape_tag(""), "_blank_");
        assert_eq!(escape_tag(r"a\b,c=d e"), r"a\\b\,c\=d\ e");
    }
}
