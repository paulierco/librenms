//! Pipelined `rrdcached` UNIX/TCP socket batch writer matching LibreNMS's exact
//! `Rrd::safeName`, `port-id{id}.rrd` (15-DS), `processor-{type}-{index}.rrd` (1-DS),
//! `mempool-{type}-{class}-{index}.rrd` (2-DS), and `icmp-perf.rrd` (5-DS) conventions.

use crate::config::RrdcachedConfig;
use crate::models::{MempoolSample, PingResult, PortSample, ProcessorSample};
use anyhow::{anyhow, Context, Result};
use std::path::Path;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::{TcpStream, UnixStream};
use tracing::{debug, warn};

/// Matches LibreNMS `Rrd::safeName()`: replaces any char outside `[a-zA-Z0-9,._-]` with `_`.
pub fn rrd_safe_name(name: &str) -> String {
    name.trim_matches(|c| c == '[' || c == ']')
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, ',' | '.' | '_' | '-') {
                c
            } else {
                '_'
            }
        })
        .collect()
}

pub fn port_rrd_relative_path(hostname: &str, port_id: u32) -> String {
    format!("{}/port-id{}.rrd", rrd_safe_name(hostname), port_id)
}

pub fn icmp_rrd_relative_path(hostname: &str) -> String {
    format!("{}/icmp-perf.rrd", rrd_safe_name(hostname))
}

pub fn processor_rrd_relative_path(hostname: &str, proc_type: &str, proc_index: &str) -> String {
    format!(
        "{}/{}.rrd",
        rrd_safe_name(hostname),
        rrd_safe_name(&format!("processor-{proc_type}-{proc_index}"))
    )
}

pub fn mempool_rrd_relative_path(
    hostname: &str,
    mem_type: &str,
    mem_class: &str,
    mem_index: &str,
) -> String {
    format!(
        "{}/{}.rrd",
        rrd_safe_name(hostname),
        rrd_safe_name(&format!("mempool-{mem_type}-{mem_class}-{mem_index}"))
    )
}

pub struct RrdcachedSink {
    cfg: RrdcachedConfig,
}

impl RrdcachedSink {
    pub fn new(cfg: RrdcachedConfig) -> Self {
        Self { cfg }
    }

    pub fn build_port_commands(&self, samples: &[PortSample]) -> Vec<String> {
        let mut cmds = Vec::with_capacity(samples.len());
        for s in samples {
            let rel = port_rrd_relative_path(&s.hostname, s.port_id);
            if self.cfg.only_existing_files {
                let full = Path::new(&self.cfg.rrd_dir).join(&rel);
                if !full.exists() {
                    continue;
                }
            }
            cmds.push(format!("UPDATE {} {}", rel, s.to_rrd_values()));
        }
        cmds
    }

    pub fn build_ping_commands(&self, pings: &[PingResult]) -> Vec<String> {
        let mut cmds = Vec::with_capacity(pings.len());
        for p in pings {
            let rel = icmp_rrd_relative_path(&p.hostname);
            if self.cfg.only_existing_files {
                let full = Path::new(&self.cfg.rrd_dir).join(&rel);
                if !full.exists() {
                    continue;
                }
            }
            cmds.push(format!("UPDATE {} {}", rel, p.to_rrd_values()));
        }
        cmds
    }

    pub fn build_processor_commands(&self, samples: &[ProcessorSample]) -> Vec<String> {
        let mut cmds = Vec::with_capacity(samples.len());
        for s in samples {
            let rel =
                processor_rrd_relative_path(&s.hostname, &s.processor_type, &s.processor_index);
            if self.cfg.only_existing_files {
                let full = Path::new(&self.cfg.rrd_dir).join(&rel);
                if !full.exists() {
                    continue;
                }
            }
            cmds.push(format!("UPDATE {} {}", rel, s.to_rrd_values()));
        }
        cmds
    }

    pub fn build_mempool_commands(&self, samples: &[MempoolSample]) -> Vec<String> {
        let mut cmds = Vec::with_capacity(samples.len());
        for s in samples {
            let rel = mempool_rrd_relative_path(
                &s.hostname,
                &s.mempool_type,
                &s.mempool_class,
                &s.mempool_index,
            );
            if self.cfg.only_existing_files {
                let full = Path::new(&self.cfg.rrd_dir).join(&rel);
                if !full.exists() {
                    continue;
                }
            }
            cmds.push(format!("UPDATE {} {}", rel, s.to_rrd_values()));
        }
        cmds
    }

    pub async fn write_ports(&self, samples: &[PortSample]) -> Result<usize> {
        let cmds = self
            .filter_existing_async(
                samples
                    .iter()
                    .map(|s| {
                        (
                            port_rrd_relative_path(&s.hostname, s.port_id),
                            s.to_rrd_values(),
                        )
                    })
                    .collect(),
            )
            .await?;
        self.send_batches(&cmds).await
    }

    pub async fn write_processors(&self, samples: &[ProcessorSample]) -> Result<usize> {
        let cmds = self
            .filter_existing_async(
                samples
                    .iter()
                    .map(|s| {
                        (
                            processor_rrd_relative_path(
                                &s.hostname,
                                &s.processor_type,
                                &s.processor_index,
                            ),
                            s.to_rrd_values(),
                        )
                    })
                    .collect(),
            )
            .await?;
        self.send_batches(&cmds).await
    }

    pub async fn write_mempools(&self, samples: &[MempoolSample]) -> Result<usize> {
        let cmds = self
            .filter_existing_async(
                samples
                    .iter()
                    .map(|s| {
                        (
                            mempool_rrd_relative_path(
                                &s.hostname,
                                &s.mempool_type,
                                &s.mempool_class,
                                &s.mempool_index,
                            ),
                            s.to_rrd_values(),
                        )
                    })
                    .collect(),
            )
            .await?;
        self.send_batches(&cmds).await
    }

    pub async fn write_pings(&self, pings: &[PingResult]) -> Result<usize> {
        let cmds = self
            .filter_existing_async(
                pings
                    .iter()
                    .map(|p| (icmp_rrd_relative_path(&p.hostname), p.to_rrd_values()))
                    .collect(),
            )
            .await?;
        self.send_batches(&cmds).await
    }

    async fn filter_existing_async(
        &self,
        candidates: Vec<(String, String)>,
    ) -> Result<Vec<String>> {
        if self.cfg.only_existing_files {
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
            .context("rrdcached exists check task panicked")
        } else {
            Ok(candidates
                .into_iter()
                .map(|(rel, vals)| format!("UPDATE {rel} {vals}"))
                .collect())
        }
    }

    async fn send_batches(&self, cmds: &[String]) -> Result<usize> {
        if cmds.is_empty() {
            return Ok(0);
        }
        let batch_size = self.cfg.batch_size.clamp(1, 4096);
        let mut sent = 0usize;

        if let Some(sock_path) = self.cfg.address.strip_prefix("unix:") {
            let stream = UnixStream::connect(sock_path).await.with_context(|| {
                format!("failed to connect to rrdcached UNIX socket {sock_path}")
            })?;
            let (rd, mut wr) = stream.into_split();
            let mut reader = BufReader::new(rd);
            for chunk in cmds.chunks(batch_size) {
                sent += exec_rrdcached_batch(&mut reader, &mut wr, chunk).await?;
            }
        } else if let Some(tcp_addr) = self.cfg.address.strip_prefix("tcp:") {
            let stream = TcpStream::connect(tcp_addr)
                .await
                .with_context(|| format!("failed to connect to rrdcached TCP {tcp_addr}"))?;
            let (rd, mut wr) = stream.into_split();
            let mut reader = BufReader::new(rd);
            for chunk in cmds.chunks(batch_size) {
                sent += exec_rrdcached_batch(&mut reader, &mut wr, chunk).await?;
            }
        } else {
            return Err(anyhow!(
                "unsupported rrdcached address '{}' (expected unix:<path> or tcp:<host:port>)",
                self.cfg.address
            ));
        }

        debug!(sent, "pushed pipelined UPDATE batch to rrdcached");
        Ok(sent)
    }
}

async fn exec_rrdcached_batch<R, W>(
    reader: &mut BufReader<R>,
    writer: &mut W,
    cmds: &[String],
) -> Result<usize>
where
    R: tokio::io::AsyncRead + Unpin,
    W: tokio::io::AsyncWrite + Unpin,
{
    let mut payload = String::with_capacity(cmds.len() * 96 + 16);
    payload.push_str("BATCH\n");
    for c in cmds {
        payload.push_str(c);
        payload.push('\n');
    }
    payload.push_str(".\n");

    writer.write_all(payload.as_bytes()).await?;
    writer.flush().await?;

    // 1. Read "0 Go ahead.  End with dot '.' on its own line."
    let mut line = String::new();
    reader.read_line(&mut line).await?;
    if !line.starts_with('0') {
        return Err(anyhow!("rrdcached rejected BATCH: {}", line.trim()));
    }

    // 2. Read summary line "<err_count> errors" (negative status indicates daemon failure)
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

    // Drain per-command error lines if any
    for _ in 0..err_count {
        line.clear();
        reader.read_line(&mut line).await?;
        warn!("rrdcached BATCH item error: {}", line.trim());
    }

    Ok(cmds.len().saturating_sub(err_count))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn safe_name_and_paths_match_librenms() {
        assert_eq!(
            rrd_safe_name("core-sw01.example.net"),
            "core-sw01.example.net"
        );
        assert_eq!(rrd_safe_name("[2001:db8::1]"), "2001_db8__1");
        assert_eq!(
            port_rrd_relative_path("sw 01/rack2", 4219),
            "sw_01_rack2/port-id4219.rrd"
        );
        assert_eq!(
            icmp_rrd_relative_path("edge-rtr01"),
            "edge-rtr01/icmp-perf.rrd"
        );
        assert_eq!(
            processor_rrd_relative_path("edge-rtr01", "hr", "196608"),
            "edge-rtr01/processor-hr-196608.rrd"
        );
        assert_eq!(
            mempool_rrd_relative_path("edge-rtr01", "hrstorage", "system", "1"),
            "edge-rtr01/mempool-hrstorage-system-1.rrd"
        );
    }
}
