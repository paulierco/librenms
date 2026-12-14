//! LibreNMS MariaDB / MySQL integration:
//! - Periodic read of enabled devices & ports inventory into RAM (zero SQL reads during SNMP hot loop)
//! - Cached schema column checks for optional/version-dependent LibreNMS columns (e.g. ifInDiscards)
//! - Dirty-only batched multi-row SQL upserts to eliminate per-port row lock contention

use crate::config::DatabaseConfig;
use crate::models::{DeviceInventory, DirtyPortUpdate, PortInventory, SnmpVersion};
use anyhow::{Context, Result};
use sqlx::mysql::{MySqlPool, MySqlPoolOptions};
use sqlx::{QueryBuilder, Row};
use std::collections::{HashMap, HashSet};
use std::sync::Arc;
use tracing::{debug, info};

#[derive(Debug, Clone, Default)]
pub struct PortsSchemaCapabilities {
    pub has_in_discards: bool,
    pub has_out_discards: bool,
}

pub struct LibreNmsDb {
    pool: MySqlPool,
    cfg: DatabaseConfig,
    schema_caps: PortsSchemaCapabilities,
}

impl LibreNmsDb {
    pub async fn connect(cfg: DatabaseConfig) -> Result<Self> {
        let pool = MySqlPoolOptions::new()
            .max_connections(cfg.max_connections.max(1))
            .connect(&cfg.url)
            .await
            .context("failed to connect to LibreNMS MariaDB/MySQL")?;

        let schema_caps = Self::detect_ports_schema(&pool).await?;
        info!(
            has_in_discards = schema_caps.has_in_discards,
            has_out_discards = schema_caps.has_out_discards,
            "connected to LibreNMS database and cached ports schema capabilities"
        );

        Ok(Self {
            pool,
            cfg,
            schema_caps,
        })
    }

    /// Guard optional/version-dependent LibreNMS columns via INFORMATION_SCHEMA once at startup.
    async fn detect_ports_schema(pool: &MySqlPool) -> Result<PortsSchemaCapabilities> {
        let rows = sqlx::query(
            "SELECT COLUMN_NAME FROM INFORMATION_SCHEMA.COLUMNS \
             WHERE TABLE_SCHEMA = DATABASE() AND TABLE_NAME = 'ports'",
        )
        .fetch_all(pool)
        .await
        .context("failed to inspect INFORMATION_SCHEMA.COLUMNS for ports")?;

        let cols: HashSet<String> = rows
            .into_iter()
            .filter_map(|r| r.try_get::<String, _>("COLUMN_NAME").ok())
            .collect();

        Ok(PortsSchemaCapabilities {
            has_in_discards: cols.contains("ifInDiscards"),
            has_out_discards: cols.contains("ifOutDiscards"),
        })
    }

    /// Load enabled devices and their ports in two bulk queries (runs every `inventory_refresh_secs`).
    pub async fn load_inventory(
        &self,
        poller_groups: &[i32],
        only_active_ports: bool,
    ) -> Result<Vec<Arc<DeviceInventory>>> {
        let mut dev_qb = QueryBuilder::new(
            "SELECT device_id, hostname, overwrite_ip, ip, snmpver, community, port, \
             timeout, retries, poller_group \
             FROM devices \
             WHERE disabled = 0 AND snmp_disable = 0",
        );
        if !poller_groups.is_empty() {
            dev_qb.push(" AND poller_group IN (");
            let mut sep = dev_qb.separated(", ");
            for g in poller_groups {
                sep.push_bind(*g);
            }
            dev_qb.push(")");
        }
        dev_qb.push(" ORDER BY device_id ASC");

        let dev_rows = dev_qb
            .build()
            .fetch_all(&self.pool)
            .await
            .context("failed to query LibreNMS devices table")?;

        let mut devices_by_id: HashMap<u32, DeviceInventory> =
            HashMap::with_capacity(dev_rows.len());

        for r in dev_rows {
            let device_id: u32 = r.try_get("device_id")?;
            let hostname: String = r.try_get("hostname")?;
            let overwrite_ip: Option<String> = r.try_get("overwrite_ip").ok().flatten();
            let raw_ip: Option<Vec<u8>> = r.try_get("ip").ok().flatten();
            let snmpver: String = r.try_get("snmpver").unwrap_or_else(|_| "v2c".to_string());
            let community: String = r
                .try_get::<Option<String>, _>("community")
                .ok()
                .flatten()
                .unwrap_or_default();
            let port: u16 = r.try_get::<u16, _>("port").unwrap_or(161);
            let timeout_secs: Option<i32> = r.try_get("timeout").ok().flatten();
            let retries: Option<i32> = r.try_get("retries").ok().flatten();
            let poller_group: i32 = r.try_get("poller_group").unwrap_or(0);

            let target_ip =
                DeviceInventory::resolve_ip(overwrite_ip.as_deref(), raw_ip.as_deref(), &hostname);

            devices_by_id.insert(
                device_id,
                DeviceInventory {
                    device_id,
                    hostname,
                    target_ip,
                    snmp_version: SnmpVersion::from_librenms(&snmpver),
                    community,
                    snmp_port: port,
                    timeout_ms: timeout_secs.filter(|&s| s > 0).map(|s| (s as u64) * 1000),
                    retries: retries.filter(|&v| v >= 0).map(|v| v.min(10) as u8),
                    poller_group,
                    ports_by_index: HashMap::new(),
                },
            );
        }

        if devices_by_id.is_empty() {
            return Ok(Vec::new());
        }

        let port_sql = if only_active_ports {
            "SELECT port_id, device_id, ifIndex, ifName, ifDescr, ifAlias, \
             ifOperStatus, ifAdminStatus, ifSpeed \
             FROM ports \
             WHERE deleted = 0 AND disabled = 0 AND `ignore` = 0"
        } else {
            "SELECT port_id, device_id, ifIndex, ifName, ifDescr, ifAlias, \
             ifOperStatus, ifAdminStatus, ifSpeed \
             FROM ports \
             WHERE deleted = 0"
        };

        let port_rows = sqlx::query(port_sql)
            .fetch_all(&self.pool)
            .await
            .context("failed to query LibreNMS ports table")?;

        let mut total_ports = 0usize;
        for r in port_rows {
            let device_id: u32 = r.try_get("device_id")?;
            let Some(dev) = devices_by_id.get_mut(&device_id) else {
                continue;
            };
            let port_id: u32 = r.try_get("port_id")?;
            let if_index_raw: i64 = r.try_get("ifIndex").unwrap_or(0);
            if if_index_raw <= 0 {
                continue;
            }
            let if_index = if_index_raw as u64;
            let if_speed_raw: Option<i64> = r.try_get("ifSpeed").ok().flatten();

            dev.ports_by_index.insert(
                if_index,
                PortInventory {
                    port_id,
                    device_id,
                    if_index,
                    if_name: r.try_get("ifName").ok().flatten(),
                    if_descr: r.try_get("ifDescr").ok().flatten(),
                    if_alias: r.try_get("ifAlias").ok().flatten(),
                    if_oper_status: r.try_get("ifOperStatus").ok().flatten(),
                    if_admin_status: r.try_get("ifAdminStatus").ok().flatten(),
                    if_speed: if_speed_raw.filter(|&s| s >= 0).map(|s| s as u64),
                },
            );
            total_ports += 1;
        }

        let mut list: Vec<Arc<DeviceInventory>> =
            devices_by_id.into_values().map(Arc::new).collect();
        list.sort_by_key(|d| d.device_id);

        info!(
            devices = list.len(),
            ports = total_ports,
            "loaded LibreNMS inventory snapshot"
        );
        Ok(list)
    }

    /// Flush dirty port updates using batched multi-row `INSERT ... ON DUPLICATE KEY UPDATE`.
    /// When `metadata_changes_only = true`, raw counters are not written to MariaDB.
    pub async fn flush_port_updates(&self, updates: &[DirtyPortUpdate]) -> Result<usize> {
        if !self.cfg.write_back_enabled || updates.is_empty() {
            return Ok(0);
        }

        let filtered: Vec<&DirtyPortUpdate> = if self.cfg.metadata_changes_only {
            updates.iter().filter(|u| u.metadata_changed).collect()
        } else {
            updates.iter().collect()
        };

        if filtered.is_empty() {
            return Ok(0);
        }

        let chunk_size = self.cfg.write_batch_size.clamp(1, 2000);
        let mut written = 0usize;

        for chunk in filtered.chunks(chunk_size) {
            if self.cfg.metadata_changes_only {
                let mut qb = QueryBuilder::new(
                    "INSERT INTO ports (port_id, ifOperStatus, ifOperStatus_prev, \
                     ifAdminStatus, ifAdminStatus_prev, ifSpeed, ifSpeed_prev, ifAlias, \
                     poll_time, poll_prev, poll_period) ",
                );
                qb.push_values(chunk, |mut b, u| {
                    b.push_bind(u.port_id)
                        .push_bind(&u.if_oper_status)
                        .push_bind(&u.if_oper_status_prev)
                        .push_bind(&u.if_admin_status)
                        .push_bind(&u.if_admin_status_prev)
                        .push_bind(u.if_speed.map(|v| v as i64))
                        .push_bind(u.if_speed_prev.map(|v| v as i64))
                        .push_bind(&u.if_alias)
                        .push_bind(u.timestamp)
                        .push_bind(u.prev_timestamp)
                        .push_bind(u.poll_period);
                });
                qb.push(
                    " ON DUPLICATE KEY UPDATE \
                     ifOperStatus = COALESCE(VALUES(ifOperStatus), ifOperStatus), \
                     ifOperStatus_prev = COALESCE(VALUES(ifOperStatus_prev), ifOperStatus_prev), \
                     ifAdminStatus = COALESCE(VALUES(ifAdminStatus), ifAdminStatus), \
                     ifAdminStatus_prev = COALESCE(VALUES(ifAdminStatus_prev), ifAdminStatus_prev), \
                     ifSpeed = COALESCE(VALUES(ifSpeed), ifSpeed), \
                     ifSpeed_prev = COALESCE(VALUES(ifSpeed_prev), ifSpeed_prev), \
                     ifAlias = COALESCE(VALUES(ifAlias), ifAlias), \
                     poll_time = VALUES(poll_time), \
                     poll_prev = VALUES(poll_prev), \
                     poll_period = VALUES(poll_period)",
                );
                qb.build().execute(&self.pool).await?;
            } else {
                let include_discards =
                    self.schema_caps.has_in_discards && self.schema_caps.has_out_discards;

                let mut qb = QueryBuilder::new(if include_discards {
                    "INSERT INTO ports (port_id, ifOperStatus, ifAdminStatus, ifSpeed, ifAlias, \
                     ifInOctets, ifInOctets_prev, ifInOctets_delta, ifInOctets_rate, \
                     ifOutOctets, ifOutOctets_prev, ifOutOctets_delta, ifOutOctets_rate, \
                     ifInErrors, ifInErrors_prev, ifInErrors_delta, ifInErrors_rate, \
                     ifOutErrors, ifOutErrors_prev, ifOutErrors_delta, ifOutErrors_rate, \
                     ifInUcastPkts, ifInUcastPkts_prev, ifInUcastPkts_delta, ifInUcastPkts_rate, \
                     ifOutUcastPkts, ifOutUcastPkts_prev, ifOutUcastPkts_delta, ifOutUcastPkts_rate, \
                     ifInDiscards, ifOutDiscards, poll_time, poll_prev, poll_period) "
                } else {
                    "INSERT INTO ports (port_id, ifOperStatus, ifAdminStatus, ifSpeed, ifAlias, \
                     ifInOctets, ifInOctets_prev, ifInOctets_delta, ifInOctets_rate, \
                     ifOutOctets, ifOutOctets_prev, ifOutOctets_delta, ifOutOctets_rate, \
                     ifInErrors, ifInErrors_prev, ifInErrors_delta, ifInErrors_rate, \
                     ifOutErrors, ifOutErrors_prev, ifOutErrors_delta, ifOutErrors_rate, \
                     ifInUcastPkts, ifInUcastPkts_prev, ifInUcastPkts_delta, ifInUcastPkts_rate, \
                     ifOutUcastPkts, ifOutUcastPkts_prev, ifOutUcastPkts_delta, ifOutUcastPkts_rate, \
                     poll_time, poll_prev, poll_period) "
                });

                qb.push_values(chunk, |mut b, u| {
                    b.push_bind(u.port_id)
                        .push_bind(&u.if_oper_status)
                        .push_bind(&u.if_admin_status)
                        .push_bind(u.if_speed.map(|v| v as i64))
                        .push_bind(&u.if_alias)
                        .push_bind(u.in_octets)
                        .push_bind(u.in_octets_prev)
                        .push_bind(u.in_octets_delta)
                        .push_bind(u.in_octets_rate)
                        .push_bind(u.out_octets)
                        .push_bind(u.out_octets_prev)
                        .push_bind(u.out_octets_delta)
                        .push_bind(u.out_octets_rate)
                        .push_bind(u.in_errors)
                        .push_bind(u.in_errors_prev)
                        .push_bind(u.in_errors_delta)
                        .push_bind(u.in_errors_rate)
                        .push_bind(u.out_errors)
                        .push_bind(u.out_errors_prev)
                        .push_bind(u.out_errors_delta)
                        .push_bind(u.out_errors_rate)
                        .push_bind(u.in_ucast_pkts)
                        .push_bind(u.in_ucast_pkts_prev)
                        .push_bind(u.in_ucast_pkts_delta)
                        .push_bind(u.in_ucast_pkts_rate)
                        .push_bind(u.out_ucast_pkts)
                        .push_bind(u.out_ucast_pkts_prev)
                        .push_bind(u.out_ucast_pkts_delta)
                        .push_bind(u.out_ucast_pkts_rate);
                    if include_discards {
                        b.push_bind(u.in_discards).push_bind(u.out_discards);
                    }
                    b.push_bind(u.timestamp)
                        .push_bind(u.prev_timestamp)
                        .push_bind(u.poll_period);
                });

                qb.push(
                    " ON DUPLICATE KEY UPDATE \
                     ifOperStatus = COALESCE(VALUES(ifOperStatus), ifOperStatus), \
                     ifAdminStatus = COALESCE(VALUES(ifAdminStatus), ifAdminStatus), \
                     ifSpeed = COALESCE(VALUES(ifSpeed), ifSpeed), \
                     ifAlias = COALESCE(VALUES(ifAlias), ifAlias), \
                     ifInOctets = VALUES(ifInOctets), ifInOctets_prev = VALUES(ifInOctets_prev), \
                     ifInOctets_delta = VALUES(ifInOctets_delta), ifInOctets_rate = VALUES(ifInOctets_rate), \
                     ifOutOctets = VALUES(ifOutOctets), ifOutOctets_prev = VALUES(ifOutOctets_prev), \
                     ifOutOctets_delta = VALUES(ifOutOctets_delta), ifOutOctets_rate = VALUES(ifOutOctets_rate), \
                     ifInErrors = VALUES(ifInErrors), ifInErrors_prev = VALUES(ifInErrors_prev), \
                     ifInErrors_delta = VALUES(ifInErrors_delta), ifInErrors_rate = VALUES(ifInErrors_rate), \
                     ifOutErrors = VALUES(ifOutErrors), ifOutErrors_prev = VALUES(ifOutErrors_prev), \
                     ifOutErrors_delta = VALUES(ifOutErrors_delta), ifOutErrors_rate = VALUES(ifOutErrors_rate), \
                     ifInUcastPkts = VALUES(ifInUcastPkts), ifInUcastPkts_prev = VALUES(ifInUcastPkts_prev), \
                     ifInUcastPkts_delta = VALUES(ifInUcastPkts_delta), ifInUcastPkts_rate = VALUES(ifInUcastPkts_rate), \
                     ifOutUcastPkts = VALUES(ifOutUcastPkts), ifOutUcastPkts_prev = VALUES(ifOutUcastPkts_prev), \
                     ifOutUcastPkts_delta = VALUES(ifOutUcastPkts_delta), ifOutUcastPkts_rate = VALUES(ifOutUcastPkts_rate), ",
                );
                if include_discards {
                    qb.push(
                        "ifInDiscards = VALUES(ifInDiscards), ifOutDiscards = VALUES(ifOutDiscards), ",
                    );
                }
                qb.push(
                    "poll_time = VALUES(poll_time), poll_prev = VALUES(poll_prev), \
                     poll_period = VALUES(poll_period)",
                );
                qb.build().execute(&self.pool).await?;
            }
            written += chunk.len();
        }

        debug!(
            written,
            total = updates.len(),
            "flushed batched port updates to MariaDB"
        );
        Ok(written)
    }
}
