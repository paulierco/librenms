//! LibreNMS MariaDB / MySQL integration:
//! - Periodic read of enabled devices (SNMPv1/v2c/v3), ports, processors, and mempools into RAM
//! - Supports both classic `devices` SNMP columns and modern `device_polling_methods` + encrypted `secrets`
//! - Cached schema column/table checks via INFORMATION_SCHEMA at startup
//! - Dirty-only batched multi-row SQL upserts & CASE-batched CPU/memory updates

use crate::config::DatabaseConfig;
use crate::models::{
    parse_numeric_oid, DeviceInventory, DirtyPortUpdate, MempoolInventory, MempoolSample,
    PortInventory, ProcessorInventory, ProcessorSample, SnmpV3AuthAlgo, SnmpV3AuthLevel,
    SnmpV3Credentials, SnmpV3PrivAlgo, SnmpVersion,
};
use aes::{Aes128, Aes256};
use anyhow::{anyhow, Context, Result};
use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine as _;
use cbc::cipher::block_padding::Pkcs7;
use cbc::cipher::{BlockDecryptMut, KeyIvInit};
use hmac::{Hmac, Mac};
use sha2::Sha256;
use sqlx::mysql::{MySqlPool, MySqlPoolOptions};
use sqlx::{QueryBuilder, Row};
use std::collections::{HashMap, HashSet};
use std::sync::Arc;
use subtle::ConstantTimeEq;
use tracing::{debug, info, warn};

#[derive(Debug, Clone, Default)]
pub struct SchemaCapabilities {
    pub ports_has_in_discards: bool,
    pub ports_has_out_discards: bool,
    pub devices_has_legacy_snmp: bool,
    pub has_polling_methods_and_secrets: bool,
    pub has_processors_table: bool,
    pub has_mempools_table: bool,
    pub mempools_has_polling_method: bool,
}

pub struct LibreNmsDb {
    pool: MySqlPool,
    cfg: DatabaseConfig,
    schema_caps: SchemaCapabilities,
}

impl LibreNmsDb {
    pub async fn connect(cfg: DatabaseConfig) -> Result<Self> {
        let pool = MySqlPoolOptions::new()
            .max_connections(cfg.max_connections.max(1))
            .connect(&cfg.url)
            .await
            .context("failed to connect to LibreNMS MariaDB/MySQL")?;

        let schema_caps = Self::detect_schema(&pool).await?;
        info!(
            ports_in_discards = schema_caps.ports_has_in_discards,
            ports_out_discards = schema_caps.ports_has_out_discards,
            legacy_snmp_cols = schema_caps.devices_has_legacy_snmp,
            polling_methods_secrets = schema_caps.has_polling_methods_and_secrets,
            processors = schema_caps.has_processors_table,
            mempools = schema_caps.has_mempools_table,
            "connected to LibreNMS database and cached schema capabilities"
        );

        Ok(Self {
            pool,
            cfg,
            schema_caps,
        })
    }

    /// Inspect INFORMATION_SCHEMA once at startup to handle optional/version-dependent LibreNMS schema.
    async fn detect_schema(pool: &MySqlPool) -> Result<SchemaCapabilities> {
        let rows = sqlx::query(
            "SELECT TABLE_NAME, COLUMN_NAME FROM INFORMATION_SCHEMA.COLUMNS \
             WHERE TABLE_SCHEMA = DATABASE() \
             AND TABLE_NAME IN ('devices', 'ports', 'processors', 'mempools', 'device_polling_methods', 'secrets')",
        )
        .fetch_all(pool)
        .await
        .context("failed to inspect INFORMATION_SCHEMA.COLUMNS")?;

        let mut by_table: HashMap<String, HashSet<String>> = HashMap::new();
        for r in rows {
            if let (Ok(tbl), Ok(col)) = (
                r.try_get::<String, _>("TABLE_NAME"),
                r.try_get::<String, _>("COLUMN_NAME"),
            ) {
                by_table
                    .entry(tbl.to_ascii_lowercase())
                    .or_default()
                    .insert(col);
            }
        }

        let ports_cols = by_table.get("ports");
        let dev_cols = by_table.get("devices");
        let mem_cols = by_table.get("mempools");

        Ok(SchemaCapabilities {
            ports_has_in_discards: ports_cols.is_some_and(|c| c.contains("ifInDiscards")),
            ports_has_out_discards: ports_cols.is_some_and(|c| c.contains("ifOutDiscards")),
            devices_has_legacy_snmp: dev_cols
                .is_some_and(|c| c.contains("snmpver") && c.contains("community")),
            has_polling_methods_and_secrets: by_table.contains_key("device_polling_methods")
                && by_table.contains_key("secrets"),
            has_processors_table: by_table.contains_key("processors"),
            has_mempools_table: by_table.contains_key("mempools"),
            mempools_has_polling_method: mem_cols.is_some_and(|c| c.contains("polling_method")),
        })
    }

    /// Load enabled devices (v1/v2c/v3), ports, processors, and mempools in bulk queries.
    pub async fn load_inventory(
        &self,
        poller_groups: &[i32],
        only_active_ports: bool,
    ) -> Result<Vec<Arc<DeviceInventory>>> {
        let mut devices_by_id = if self.schema_caps.devices_has_legacy_snmp {
            self.load_devices_legacy(poller_groups).await?
        } else if self.schema_caps.has_polling_methods_and_secrets {
            self.load_devices_modern_secrets(poller_groups).await?
        } else {
            return Err(anyhow!(
                "unsupported LibreNMS schema: neither devices.snmpver nor device_polling_methods+secrets found"
            ));
        };

        if devices_by_id.is_empty() {
            return Ok(Vec::new());
        }

        // 2. Ports inventory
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

        // 3. Processors inventory
        let mut total_processors = 0usize;
        if self.schema_caps.has_processors_table {
            let proc_rows = sqlx::query(
                "SELECT processor_id, device_id, processor_oid, processor_index, \
                 processor_type, processor_descr, processor_precision \
                 FROM processors",
            )
            .fetch_all(&self.pool)
            .await
            .context("failed to query LibreNMS processors table")?;

            for r in proc_rows {
                let device_id: u32 = r.try_get("device_id")?;
                let Some(dev) = devices_by_id.get_mut(&device_id) else {
                    continue;
                };
                let oid_str: String = r.try_get("processor_oid").unwrap_or_default();
                let Some(oid) = parse_numeric_oid(&oid_str) else {
                    dev.all_processors_numeric = false;
                    continue;
                };
                dev.processors.push(ProcessorInventory {
                    processor_id: r.try_get("processor_id")?,
                    device_id,
                    oid,
                    processor_index: r.try_get("processor_index").unwrap_or_default(),
                    processor_type: r.try_get("processor_type").unwrap_or_default(),
                    processor_descr: r.try_get("processor_descr").unwrap_or_default(),
                    precision: r.try_get("processor_precision").unwrap_or(1),
                });
                total_processors += 1;
            }
        }

        // 4. Mempools inventory
        let mut total_mempools = 0usize;
        if self.schema_caps.has_mempools_table {
            let mem_sql = if self.schema_caps.mempools_has_polling_method {
                "SELECT mempool_id, device_id, mempool_index, mempool_type, mempool_class, \
                 mempool_precision, mempool_descr, mempool_total, mempool_perc_oid, \
                 mempool_used_oid, mempool_free_oid, mempool_total_oid, polling_method \
                 FROM mempools WHERE mempool_deleted = 0"
            } else {
                "SELECT mempool_id, device_id, mempool_index, mempool_type, mempool_class, \
                 mempool_precision, mempool_descr, mempool_total, mempool_perc_oid, \
                 mempool_used_oid, mempool_free_oid, mempool_total_oid \
                 FROM mempools WHERE mempool_deleted = 0"
            };

            let mem_rows = sqlx::query(mem_sql)
                .fetch_all(&self.pool)
                .await
                .context("failed to query LibreNMS mempools table")?;

            for r in mem_rows {
                let device_id: u32 = r.try_get("device_id")?;
                let Some(dev) = devices_by_id.get_mut(&device_id) else {
                    continue;
                };
                if self.schema_caps.mempools_has_polling_method {
                    let pm: String = r
                        .try_get::<Option<String>, _>("polling_method")
                        .ok()
                        .flatten()
                        .unwrap_or_else(|| "snmp".to_string());
                    if !pm.eq_ignore_ascii_case("snmp") {
                        dev.all_mempools_numeric = false;
                        continue;
                    }
                }

                let perc_raw: Option<String> = r.try_get("mempool_perc_oid").ok().flatten();
                let used_raw: Option<String> = r.try_get("mempool_used_oid").ok().flatten();
                let free_raw: Option<String> = r.try_get("mempool_free_oid").ok().flatten();
                let total_raw: Option<String> = r.try_get("mempool_total_oid").ok().flatten();

                let mut any_non_numeric = false;
                let mut parse_opt = |opt: Option<String>| -> Option<Vec<u64>> {
                    let s = opt?;
                    let trimmed = s.trim();
                    if trimmed.is_empty() {
                        return None;
                    }
                    match parse_numeric_oid(trimmed) {
                        Some(o) => Some(o),
                        None => {
                            any_non_numeric = true;
                            None
                        }
                    }
                };

                let inv = MempoolInventory {
                    mempool_id: r.try_get("mempool_id")?,
                    device_id,
                    mempool_index: r.try_get("mempool_index").unwrap_or_default(),
                    mempool_type: r.try_get("mempool_type").unwrap_or_default(),
                    mempool_class: r
                        .try_get("mempool_class")
                        .unwrap_or_else(|_| "system".to_string()),
                    precision: r.try_get("mempool_precision").unwrap_or(1),
                    mempool_descr: r.try_get("mempool_descr").unwrap_or_default(),
                    prev_total: r.try_get("mempool_total").unwrap_or(0),
                    perc_oid: parse_opt(perc_raw),
                    used_oid: parse_opt(used_raw),
                    free_oid: parse_opt(free_raw),
                    total_oid: parse_opt(total_raw),
                };

                if any_non_numeric || !inv.has_any_oid() {
                    dev.all_mempools_numeric = false;
                    continue;
                }
                dev.mempools.push(inv);
                total_mempools += 1;
            }
        }

        let mut list: Vec<Arc<DeviceInventory>> =
            devices_by_id.into_values().map(Arc::new).collect();
        list.sort_by_key(|d| d.device_id);

        info!(
            devices = list.len(),
            ports = total_ports,
            processors = total_processors,
            mempools = total_mempools,
            "loaded LibreNMS inventory snapshot"
        );
        Ok(list)
    }

    async fn load_devices_legacy(
        &self,
        poller_groups: &[i32],
    ) -> Result<HashMap<u32, DeviceInventory>> {
        let mut dev_qb = QueryBuilder::new(
            "SELECT device_id, hostname, overwrite_ip, ip, snmpver, community, \
             authlevel, authname, authpass, authalgo, cryptopass, cryptoalgo, \
             port, timeout, retries, poller_group \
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
            let snmpver_str: String = r.try_get("snmpver").unwrap_or_else(|_| "v2c".to_string());
            let snmp_version = SnmpVersion::from_librenms(&snmpver_str);
            let community: String = r
                .try_get::<Option<String>, _>("community")
                .ok()
                .flatten()
                .unwrap_or_default();
            let port: u16 = r.try_get::<u16, _>("port").unwrap_or(161);
            let timeout_secs: Option<i32> = r.try_get("timeout").ok().flatten();
            let retries: Option<i32> = r.try_get("retries").ok().flatten();
            let poller_group: i32 = r.try_get("poller_group").unwrap_or(0);

            let snmp_v3 = if snmp_version == SnmpVersion::V3 {
                let authlevel_s: String = r
                    .try_get::<Option<String>, _>("authlevel")
                    .ok()
                    .flatten()
                    .unwrap_or_else(|| "noAuthNoPriv".to_string());
                let authname: String = r
                    .try_get::<Option<String>, _>("authname")
                    .ok()
                    .flatten()
                    .unwrap_or_default();
                let authpass: String = r
                    .try_get::<Option<String>, _>("authpass")
                    .ok()
                    .flatten()
                    .unwrap_or_default();
                let authalgo_s: String = r
                    .try_get::<Option<String>, _>("authalgo")
                    .ok()
                    .flatten()
                    .unwrap_or_else(|| "MD5".to_string());
                let cryptopass: String = r
                    .try_get::<Option<String>, _>("cryptopass")
                    .ok()
                    .flatten()
                    .unwrap_or_default();
                let cryptoalgo_s: String = r
                    .try_get::<Option<String>, _>("cryptoalgo")
                    .ok()
                    .flatten()
                    .unwrap_or_else(|| "AES".to_string());

                Some(SnmpV3Credentials {
                    username: authname,
                    auth_level: SnmpV3AuthLevel::from_librenms(&authlevel_s),
                    auth_algo: SnmpV3AuthAlgo::from_librenms(&authalgo_s),
                    auth_pass: authpass,
                    priv_algo: SnmpV3PrivAlgo::from_librenms(&cryptoalgo_s),
                    priv_pass: cryptopass,
                    context_name: String::new(),
                })
            } else {
                None
            };

            let target_ip =
                DeviceInventory::resolve_ip(overwrite_ip.as_deref(), raw_ip.as_deref(), &hostname);

            devices_by_id.insert(
                device_id,
                DeviceInventory {
                    device_id,
                    hostname,
                    target_ip,
                    snmp_version,
                    community,
                    snmp_v3,
                    snmp_port: port,
                    timeout_ms: timeout_secs.filter(|&s| s > 0).map(|s| (s as u64) * 1000),
                    retries: retries.filter(|&v| v >= 0).map(|v| v.min(10) as u8),
                    poller_group,
                    ports_by_index: HashMap::new(),
                    processors: Vec::new(),
                    all_processors_numeric: true,
                    mempools: Vec::new(),
                    all_mempools_numeric: true,
                },
            );
        }

        Ok(devices_by_id)
    }

    async fn load_devices_modern_secrets(
        &self,
        poller_groups: &[i32],
    ) -> Result<HashMap<u32, DeviceInventory>> {
        let mut dev_qb = QueryBuilder::new(
            "SELECT d.device_id, d.hostname, d.overwrite_ip, d.ip, d.poller_group, \
             dpm.settings AS snmp_settings, s.id AS secret_id, s.secret_type, s.data AS secret_data \
             FROM devices d \
             INNER JOIN device_polling_methods dpm \
               ON dpm.device_id = d.device_id AND dpm.method_type = 'snmp' AND dpm.enabled = 1 \
             LEFT JOIN secrets s ON s.id = dpm.secret_id \
             WHERE d.disabled = 0",
        );
        if !poller_groups.is_empty() {
            dev_qb.push(" AND d.poller_group IN (");
            let mut sep = dev_qb.separated(", ");
            for g in poller_groups {
                sep.push_bind(*g);
            }
            dev_qb.push(")");
        }
        dev_qb.push(" ORDER BY d.device_id ASC");

        let rows = dev_qb
            .build()
            .fetch_all(&self.pool)
            .await
            .context("failed to query devices + device_polling_methods + secrets")?;

        let app_key = if self.cfg.app_key.trim().is_empty() {
            None
        } else {
            Some(parse_laravel_app_key(&self.cfg.app_key)?)
        };

        let mut decrypted_cache: HashMap<i64, serde_json::Value> = HashMap::new();
        let mut devices_by_id: HashMap<u32, DeviceInventory> = HashMap::with_capacity(rows.len());

        for r in rows {
            let device_id: u32 = r.try_get("device_id")?;
            let hostname: String = r.try_get("hostname")?;
            let overwrite_ip: Option<String> = r.try_get("overwrite_ip").ok().flatten();
            let raw_ip: Option<Vec<u8>> = r.try_get("ip").ok().flatten();
            let poller_group: i32 = r.try_get("poller_group").unwrap_or(0);
            let settings_raw: Option<String> = r.try_get("snmp_settings").ok().flatten();
            let settings: serde_json::Value = settings_raw
                .as_deref()
                .and_then(|s| serde_json::from_str(s).ok())
                .unwrap_or(serde_json::Value::Null);

            let port = settings
                .get("port")
                .and_then(|v| v.as_u64())
                .map(|p| p as u16)
                .unwrap_or(161);
            let timeout_ms = settings
                .get("timeout")
                .and_then(|v| v.as_f64())
                .filter(|&s| s > 0.0)
                .map(|s| (s * 1000.0) as u64);
            let retries = settings
                .get("retries")
                .and_then(|v| v.as_i64())
                .filter(|&v| v >= 0)
                .map(|v| v.min(10) as u8);
            let context_name = settings
                .get("context")
                .and_then(|v| v.as_str())
                .unwrap_or_default()
                .to_string();

            let secret_id: Option<i64> = r.try_get("secret_id").ok().flatten();
            let secret_type: Option<String> = r.try_get("secret_type").ok().flatten();
            let secret_data: Option<String> = r.try_get("secret_data").ok().flatten();

            let secret_json: Option<serde_json::Value> = match (secret_id, secret_data, &app_key) {
                (Some(sid), Some(enc), Some(key)) => {
                    if let Some(cached) = decrypted_cache.get(&sid) {
                        Some(cached.clone())
                    } else {
                        match decrypt_laravel_secret_json(&enc, key) {
                            Ok(val) => {
                                decrypted_cache.insert(sid, val.clone());
                                Some(val)
                            }
                            Err(e) => {
                                warn!(secret_id = sid, error = %e, "failed to decrypt LibreNMS secret");
                                None
                            }
                        }
                    }
                }
                _ => None,
            };

            let is_v3 = secret_type.as_deref() == Some("snmp-v3")
                || settings.get("version").and_then(|v| v.as_str()) == Some("v3");
            let snmp_version = if is_v3 {
                SnmpVersion::V3
            } else if settings.get("version").and_then(|v| v.as_str()) == Some("v1") {
                SnmpVersion::V1
            } else {
                SnmpVersion::V2c
            };

            let mut community = String::new();
            let mut snmp_v3 = None;

            if let Some(sj) = secret_json {
                if snmp_version == SnmpVersion::V3 {
                    let s = |k: &str, default: &str| -> String {
                        sj.get(k)
                            .and_then(|v| v.as_str())
                            .unwrap_or(default)
                            .to_string()
                    };
                    snmp_v3 = Some(SnmpV3Credentials {
                        username: s("authname", ""),
                        auth_level: SnmpV3AuthLevel::from_librenms(&s("authlevel", "noAuthNoPriv")),
                        auth_algo: SnmpV3AuthAlgo::from_librenms(&s("authalgo", "MD5")),
                        auth_pass: s("authpass", ""),
                        priv_algo: SnmpV3PrivAlgo::from_librenms(&s("cryptoalgo", "AES")),
                        priv_pass: s("cryptopass", ""),
                        context_name,
                    });
                } else if let Some(c) = sj.get("community").and_then(|v| v.as_str()) {
                    community = c.to_string();
                }
            }

            let target_ip =
                DeviceInventory::resolve_ip(overwrite_ip.as_deref(), raw_ip.as_deref(), &hostname);

            devices_by_id.insert(
                device_id,
                DeviceInventory {
                    device_id,
                    hostname,
                    target_ip,
                    snmp_version,
                    community,
                    snmp_v3,
                    snmp_port: port,
                    timeout_ms,
                    retries,
                    poller_group,
                    ports_by_index: HashMap::new(),
                    processors: Vec::new(),
                    all_processors_numeric: true,
                    mempools: Vec::new(),
                    all_mempools_numeric: true,
                },
            );
        }

        Ok(devices_by_id)
    }

    /// Flush dirty port updates using batched multi-row `INSERT ... ON DUPLICATE KEY UPDATE`.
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
                let include_discards = self.schema_caps.ports_has_in_discards
                    && self.schema_caps.ports_has_out_discards;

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

    /// Flush polled CPU usage to LibreNMS `processors` via strict-mode-safe batched `CASE` updates.
    pub async fn flush_processor_updates(&self, samples: &[ProcessorSample]) -> Result<usize> {
        if !self.cfg.write_back_enabled || !self.schema_caps.has_processors_table {
            return Ok(0);
        }
        let valid: Vec<&ProcessorSample> = samples.iter().filter(|s| s.usage.is_some()).collect();
        if valid.is_empty() {
            return Ok(0);
        }

        let chunk_size = self.cfg.write_batch_size.clamp(1, 1000);
        let mut written = 0usize;

        for chunk in valid.chunks(chunk_size) {
            let mut qb =
                QueryBuilder::new("UPDATE processors SET processor_usage = CASE processor_id ");
            for s in chunk {
                qb.push("WHEN ")
                    .push_bind(s.processor_id)
                    .push(" THEN ")
                    .push_bind(s.usage.unwrap().round() as i32)
                    .push(" ");
            }
            qb.push("END WHERE processor_id IN (");
            let mut sep = qb.separated(", ");
            for s in chunk {
                sep.push_bind(s.processor_id);
            }
            qb.push(")");
            qb.build().execute(&self.pool).await?;
            written += chunk.len();
        }

        debug!(written, "flushed batched processor updates to MariaDB");
        Ok(written)
    }

    /// Flush polled memory usage to LibreNMS `mempools` via strict-mode-safe batched `CASE` updates.
    pub async fn flush_mempool_updates(&self, samples: &[MempoolSample]) -> Result<usize> {
        if !self.cfg.write_back_enabled
            || !self.schema_caps.has_mempools_table
            || samples.is_empty()
        {
            return Ok(0);
        }

        let chunk_size = self.cfg.write_batch_size.clamp(1, 500);
        let mut written = 0usize;

        for chunk in samples.chunks(chunk_size) {
            let mut qb = QueryBuilder::new("UPDATE mempools SET mempool_perc = CASE mempool_id ");
            for s in chunk {
                qb.push("WHEN ")
                    .push_bind(s.mempool_id)
                    .push(" THEN ")
                    .push_bind(s.perc)
                    .push(" ");
            }
            qb.push("END, mempool_used = CASE mempool_id ");
            for s in chunk {
                qb.push("WHEN ")
                    .push_bind(s.mempool_id)
                    .push(" THEN ")
                    .push_bind(s.used)
                    .push(" ");
            }
            qb.push("END, mempool_free = CASE mempool_id ");
            for s in chunk {
                qb.push("WHEN ")
                    .push_bind(s.mempool_id)
                    .push(" THEN ")
                    .push_bind(s.free)
                    .push(" ");
            }
            qb.push("END, mempool_total = CASE mempool_id ");
            for s in chunk {
                qb.push("WHEN ")
                    .push_bind(s.mempool_id)
                    .push(" THEN ")
                    .push_bind(s.total)
                    .push(" ");
            }
            qb.push("END WHERE mempool_id IN (");
            let mut sep = qb.separated(", ");
            for s in chunk {
                sep.push_bind(s.mempool_id);
            }
            qb.push(")");
            qb.build().execute(&self.pool).await?;
            written += chunk.len();
        }

        debug!(written, "flushed batched mempool updates to MariaDB");
        Ok(written)
    }
}

/// Parse Laravel `APP_KEY` (`base64:...` or raw 16/32-byte key).
pub fn parse_laravel_app_key(raw: &str) -> Result<Vec<u8>> {
    let trimmed = raw.trim();
    let key = if let Some(b64) = trimmed.strip_prefix("base64:") {
        B64.decode(b64.trim())
            .context("invalid base64 in database.app_key")?
    } else {
        trimmed.as_bytes().to_vec()
    };
    if key.len() != 32 && key.len() != 16 {
        return Err(anyhow!(
            "Laravel APP_KEY must decode to 16 or 32 bytes (got {})",
            key.len()
        ));
    }
    Ok(key)
}

/// Decrypt a Laravel `encrypt(json_encode(...))` payload from LibreNMS `secrets.data`.
pub fn decrypt_laravel_secret_json(encoded: &str, key: &[u8]) -> Result<serde_json::Value> {
    let envelope_bytes = B64
        .decode(encoded.trim())
        .context("secret payload is not valid base64")?;
    let envelope: serde_json::Value =
        serde_json::from_slice(&envelope_bytes).context("secret envelope is not valid JSON")?;

    let iv_b64 = envelope
        .get("iv")
        .and_then(|v| v.as_str())
        .ok_or_else(|| anyhow!("missing iv in Laravel payload"))?;
    let val_b64 = envelope
        .get("value")
        .and_then(|v| v.as_str())
        .ok_or_else(|| anyhow!("missing value in Laravel payload"))?;
    let mac_hex = envelope
        .get("mac")
        .and_then(|v| v.as_str())
        .ok_or_else(|| anyhow!("missing mac in Laravel payload"))?;

    // Verify HMAC-SHA256(key, iv_b64 || value_b64) in constant time
    let mut mac =
        Hmac::<Sha256>::new_from_slice(key).map_err(|e| anyhow!("HMAC key error: {e}"))?;
    mac.update(iv_b64.as_bytes());
    mac.update(val_b64.as_bytes());
    let computed_bytes = mac.finalize().into_bytes();
    let computed_hex: String = computed_bytes.iter().map(|b| format!("{b:02x}")).collect();
    if !bool::from(
        computed_hex
            .as_bytes()
            .ct_eq(mac_hex.to_ascii_lowercase().as_bytes()),
    ) {
        return Err(anyhow!("Laravel payload MAC verification failed"));
    }

    let iv = B64.decode(iv_b64).context("invalid iv base64")?;
    let mut ct_buf = B64.decode(val_b64).context("invalid value base64")?;

    let plaintext = match key.len() {
        32 => cbc::Decryptor::<Aes256>::new_from_slices(key, &iv)
            .map_err(|e| anyhow!("AES-256-CBC init error: {e}"))?
            .decrypt_padded_mut::<Pkcs7>(&mut ct_buf)
            .map_err(|e| anyhow!("AES-256-CBC decrypt error: {e}"))?
            .to_vec(),
        16 => cbc::Decryptor::<Aes128>::new_from_slices(key, &iv)
            .map_err(|e| anyhow!("AES-128-CBC init error: {e}"))?
            .decrypt_padded_mut::<Pkcs7>(&mut ct_buf)
            .map_err(|e| anyhow!("AES-128-CBC decrypt error: {e}"))?
            .to_vec(),
        n => return Err(anyhow!("unsupported AES key length {n}")),
    };

    let raw_str = String::from_utf8(plaintext).context("decrypted secret is not UTF-8")?;
    let json_str = unwrap_php_serialized_string(&raw_str).unwrap_or(raw_str.as_str());
    let parsed: serde_json::Value =
        serde_json::from_str(json_str).context("decrypted secret payload is not valid JSON")?;
    Ok(parsed)
}

/// Unwrap PHP `serialize($str)` format: `s:<byte_len>:"<payload>";`.
fn unwrap_php_serialized_string(input: &str) -> Option<&str> {
    let rest = input.strip_prefix("s:")?;
    let colon = rest.find(':')?;
    let declared_len: usize = rest[..colon].parse().ok()?;
    let after_colon = &rest[colon + 1..];
    let inner = after_colon.strip_prefix('"')?;
    if inner.len() < declared_len + 2 {
        return None;
    }
    let payload = &inner[..declared_len];
    if &inner[declared_len..] == "\";" {
        Some(payload)
    } else {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use cbc::cipher::BlockEncryptMut;

    #[test]
    fn laravel_encrypted_secret_roundtrip_and_tamper_rejection() {
        let raw_key = [0x42u8; 32];
        let app_key_str = format!("base64:{}", B64.encode(raw_key));
        let parsed_key = parse_laravel_app_key(&app_key_str).unwrap();
        assert_eq!(parsed_key, raw_key);

        let json_body = r#"{"authlevel":"authPriv","authname":"netops","authalgo":"SHA-256","authpass":"a1234567","cryptoalgo":"AES","cryptopass":"p1234567"}"#;
        // PHP serialize() format produced by Laravel encrypt(json_encode(...))
        let serialized = format!("s:{}:\"{}\";", json_body.len(), json_body);
        let iv = [0x11u8; 16];
        let pt_bytes = serialized.as_bytes();
        let pad_len = pt_bytes.len() + (16 - (pt_bytes.len() % 16));
        let mut enc_buf = vec![0u8; pad_len];
        enc_buf[..pt_bytes.len()].copy_from_slice(pt_bytes);
        let ct = cbc::Encryptor::<Aes256>::new_from_slices(&raw_key, &iv)
            .unwrap()
            .encrypt_padded_mut::<Pkcs7>(&mut enc_buf, pt_bytes.len())
            .unwrap()
            .to_vec();
        let iv_b64 = B64.encode(iv);
        let val_b64 = B64.encode(&ct);

        let mut mac = Hmac::<Sha256>::new_from_slice(&raw_key).unwrap();
        mac.update(iv_b64.as_bytes());
        mac.update(val_b64.as_bytes());
        let mac_hex: String = mac
            .finalize()
            .into_bytes()
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();

        let env_json = serde_json::json!({
            "iv": iv_b64,
            "value": val_b64,
            "mac": mac_hex,
            "tag": ""
        });
        let encoded = B64.encode(env_json.to_string());

        let decoded = decrypt_laravel_secret_json(&encoded, &parsed_key).unwrap();
        assert_eq!(decoded["authname"], "netops");
        assert_eq!(decoded["authalgo"], "SHA-256");
        assert_eq!(decoded["cryptoalgo"], "AES");

        // Wrong key must fail MAC verification
        let wrong_key = [0x99u8; 32];
        assert!(decrypt_laravel_secret_json(&encoded, &wrong_key).is_err());
    }
}
