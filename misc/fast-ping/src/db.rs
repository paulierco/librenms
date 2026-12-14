//! Periodic MariaDB reader for enabled LibreNMS ping targets.
//! Automatically detects whether `device_polling_methods` exists and excludes devices
//! whose ICMP polling method is explicitly disabled.

use crate::config::DatabaseConfig;
use crate::models::PingTarget;
use anyhow::{Context, Result};
use sqlx::mysql::{MySqlPool, MySqlPoolOptions};
use sqlx::{QueryBuilder, Row};
use tracing::info;

pub struct InventoryDb {
    pool: MySqlPool,
    has_polling_methods_table: bool,
}

impl InventoryDb {
    pub async fn connect(cfg: &DatabaseConfig) -> Result<Self> {
        let pool = MySqlPoolOptions::new()
            .max_connections(cfg.max_connections.max(1))
            .connect(&cfg.url)
            .await
            .context("failed to connect to LibreNMS MariaDB")?;

        let has_polling_methods_table: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM INFORMATION_SCHEMA.TABLES \
             WHERE TABLE_SCHEMA = DATABASE() AND TABLE_NAME = 'device_polling_methods'",
        )
        .fetch_one(&pool)
        .await
        .unwrap_or(0);

        Ok(Self {
            pool,
            has_polling_methods_table: has_polling_methods_table > 0,
        })
    }

    pub async fn load_targets(&self, poller_groups: &[i32]) -> Result<Vec<PingTarget>> {
        let mut qb = QueryBuilder::new(
            "SELECT d.device_id, d.hostname, d.overwrite_ip, d.ip FROM devices d ",
        );
        if self.has_polling_methods_table {
            qb.push(
                "LEFT JOIN device_polling_methods m \
                 ON m.device_id = d.device_id AND m.method_type = 'icmp' \
                 WHERE d.disabled = 0 AND (m.enabled IS NULL OR m.enabled = 1)",
            );
        } else {
            qb.push("WHERE d.disabled = 0");
        }

        if !poller_groups.is_empty() {
            qb.push(" AND d.poller_group IN (");
            let mut sep = qb.separated(", ");
            for g in poller_groups {
                sep.push_bind(*g);
            }
            qb.push(")");
        }
        qb.push(" ORDER BY d.device_id ASC");

        let rows = qb
            .build()
            .fetch_all(&self.pool)
            .await
            .context("failed to query LibreNMS devices table")?;

        let mut targets = Vec::with_capacity(rows.len());
        for r in rows {
            let device_id: u32 = r.try_get("device_id")?;
            let hostname: String = r.try_get("hostname")?;
            let overwrite_ip: Option<String> = r.try_get("overwrite_ip").ok().flatten();
            let raw_ip: Option<Vec<u8>> = r.try_get("ip").ok().flatten();
            let target_ip =
                PingTarget::resolve_ip(overwrite_ip.as_deref(), raw_ip.as_deref(), &hostname);

            targets.push(PingTarget {
                device_id,
                hostname,
                target_ip,
            });
        }

        info!(
            devices = targets.len(),
            has_polling_methods_table = self.has_polling_methods_table,
            "loaded LibreNMS fast-ping target inventory"
        );
        Ok(targets)
    }
}
