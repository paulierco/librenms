//! Periodic MariaDB reader for enabled LibreNMS ping targets.
//! Automatically detects whether `device_polling_methods` exists and mirrors
//! `Device::scopeCanPing()` and per-method `ip_version` / SNMP transport family rules.

use crate::config::DatabaseConfig;
use crate::models::{AddressFamilyPref, PingTarget};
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
        let mut qb = if self.has_polling_methods_table {
            QueryBuilder::new(
                "SELECT d.device_id, d.hostname, d.overwrite_ip, d.ip, \
                 CAST(m.settings AS CHAR) AS icmp_settings, CAST(sm.settings AS CHAR) AS snmp_settings \
                 FROM devices d \
                 INNER JOIN device_polling_methods m \
                 ON m.device_id = d.device_id AND m.method_type = 'icmp' AND m.enabled = 1 \
                 LEFT JOIN device_polling_methods sm \
                 ON sm.device_id = d.device_id AND sm.method_type = 'snmp' \
                 WHERE d.disabled = 0",
            )
        } else {
            QueryBuilder::new(
                "SELECT d.device_id, d.hostname, d.overwrite_ip, d.ip, \
                 NULL AS icmp_settings, NULL AS snmp_settings \
                 FROM devices d WHERE d.disabled = 0",
            )
        };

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
            let icmp_settings: Option<String> = r.try_get("icmp_settings").ok().flatten();
            let snmp_settings: Option<String> = r.try_get("snmp_settings").ok().flatten();
            let ip_family =
                parse_address_family(icmp_settings.as_deref(), snmp_settings.as_deref());
            let target_ip = PingTarget::resolve_ip_for_family(
                overwrite_ip.as_deref(),
                raw_ip.as_deref(),
                &hostname,
                ip_family,
            );

            targets.push(PingTarget {
                device_id,
                hostname,
                target_ip,
                ip_family,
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

pub fn parse_address_family(
    icmp_settings_json: Option<&str>,
    snmp_settings_json: Option<&str>,
) -> AddressFamilyPref {
    let ip_version = icmp_settings_json
        .and_then(|s| serde_json::from_str::<serde_json::Value>(s).ok())
        .and_then(|v| {
            v.get("ip_version")
                .and_then(|x| x.as_str())
                .map(str::to_string)
        });

    match ip_version.as_deref() {
        Some("ipv4") => AddressFamilyPref::V4,
        Some("ipv6") => AddressFamilyPref::V6,
        Some("match_snmp_transport") => {
            let transport = snmp_settings_json
                .and_then(|s| serde_json::from_str::<serde_json::Value>(s).ok())
                .and_then(|v| {
                    v.get("transport")
                        .and_then(|x| x.as_str())
                        .map(str::to_string)
                })
                .unwrap_or_else(|| "udp".to_string());
            if transport.ends_with('6') {
                AddressFamilyPref::V6
            } else {
                AddressFamilyPref::V4
            }
        }
        _ => AddressFamilyPref::Any,
    }
}
