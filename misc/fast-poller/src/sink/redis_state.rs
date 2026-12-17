//! Optional Redis fast-status publisher.
//! Publishes 15s ICMP reachability & RTT via pipelined Redis HSET/EXPIRE so LibreNMS
//! or companion tooling can skip unreachable devices without waiting on SNMP timeouts.

use crate::config::RedisConfig;
use crate::models::PingResult;
use anyhow::{Context, Result};
use redis::aio::ConnectionManager;
use std::time::{SystemTime, UNIX_EPOCH};
use tracing::debug;

pub struct RedisStateSink {
    cfg: RedisConfig,
    conn: ConnectionManager,
}

impl RedisStateSink {
    pub async fn connect(cfg: RedisConfig) -> Result<Self> {
        let client = redis::Client::open(cfg.url.as_str())
            .with_context(|| format!("invalid Redis URL {}", cfg.url))?;
        let conn = ConnectionManager::new(client)
            .await
            .context("failed to connect to Redis")?;
        Ok(Self { cfg, conn })
    }

    /// Publish per-device successful SNMP module heartbeats so LibreNMS's PHP modules
    /// (`ports`, `processors`, `mempools`) can safely skip duplicate walks while auto-failing
    /// back if keys expire.
    pub async fn publish_ports_heartbeats(&self, polled: &[(u32, usize)]) -> Result<usize> {
        self.publish_module_heartbeats("ports", "ports", polled)
            .await
    }

    pub async fn publish_processors_heartbeats(&self, polled: &[(u32, usize)]) -> Result<usize> {
        self.publish_module_heartbeats("processors", "processors", polled)
            .await
    }

    pub async fn publish_mempools_heartbeats(&self, polled: &[(u32, usize)]) -> Result<usize> {
        self.publish_module_heartbeats("mempools", "mempools", polled)
            .await
    }

    async fn publish_module_heartbeats(
        &self,
        suffix: &str,
        count_field: &str,
        polled: &[(u32, usize)],
    ) -> Result<usize> {
        if polled.is_empty() {
            return Ok(0);
        }
        let now_ts = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs() as i64)
            .unwrap_or(0);
        let mut conn = self.conn.clone();
        let mut pipe = redis::pipe();

        for &(device_id, count) in polled {
            let key = format!("{}:device:{}:{}", self.cfg.key_prefix, device_id, suffix);
            pipe.cmd("HSET")
                .arg(&key)
                .arg("ts")
                .arg(now_ts)
                .arg(count_field)
                .arg(count)
                .ignore()
                .cmd("EXPIRE")
                .arg(&key)
                .arg(self.cfg.ttl_secs)
                .ignore();
        }

        pipe.query_async::<()>(&mut conn)
            .await
            .with_context(|| format!("Redis pipeline {suffix} heartbeat publish failed"))?;
        debug!(
            module = suffix,
            devices = polled.len(),
            "published SNMP module heartbeats to Redis"
        );
        Ok(polled.len())
    }

    pub async fn publish_pings(&self, pings: &[PingResult]) -> Result<usize> {
        if pings.is_empty() {
            return Ok(0);
        }
        let mut conn = self.conn.clone();
        let mut pipe = redis::pipe();

        for p in pings {
            let key = format!("{}:device:{}:icmp", self.cfg.key_prefix, p.device_id);
            let up = if p.is_up() { "1" } else { "0" };
            let loss_pct = if p.is_up() {
                p.loss_pct.min(99.0)
            } else {
                100.0
            };
            let avg = p
                .avg_ms
                .map(|v| format!("{v:.3}"))
                .unwrap_or_else(|| "NaN".to_string());
            pipe.cmd("HSET")
                .arg(&key)
                .arg("up")
                .arg(up)
                .arg("loss_pct")
                .arg(format!("{loss_pct:.2}"))
                .arg("target")
                .arg(p.target_ip.to_string())
                .arg("avg_ms")
                .arg(avg)
                .arg("ts")
                .arg(p.timestamp)
                .ignore()
                .cmd("EXPIRE")
                .arg(&key)
                .arg(self.cfg.ttl_secs)
                .ignore();
        }

        pipe.query_async::<()>(&mut conn)
            .await
            .context("Redis pipeline publish failed")?;
        debug!(devices = pings.len(), "published ICMP fast status to Redis");
        Ok(pings.len())
    }
}
