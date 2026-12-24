use anyhow::{Context, Result};
use serde::Deserialize;
use std::path::Path;

#[derive(Debug, Clone, Deserialize)]
pub struct Config {
    #[serde(default)]
    pub general: GeneralConfig,
    #[serde(default)]
    pub polling: PollingConfig,
    #[serde(default)]
    pub database: DatabaseConfig,
    #[serde(default)]
    pub redis: RedisConfig,
    #[serde(default)]
    pub rrdcached: RrdcachedConfig,
    #[serde(default)]
    pub tsdb: TsdbConfig,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(default)]
pub struct GeneralConfig {
    pub poller_groups: Vec<i32>,
    pub inventory_refresh_secs: u64,
    pub snmp_concurrency: usize,
    pub icmp_concurrency: usize,
    pub socket_buffer_bytes: usize,
    pub skip_snmp_when_icmp_down: bool,
    pub dry_run: bool,
}

impl Default for GeneralConfig {
    fn default() -> Self {
        Self {
            poller_groups: Vec::new(),
            inventory_refresh_secs: 300,
            snmp_concurrency: 256,
            icmp_concurrency: 512,
            socket_buffer_bytes: 8 * 1024 * 1024,
            skip_snmp_when_icmp_down: true,
            dry_run: false,
        }
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(default)]
pub struct PollingConfig {
    pub snmp_interval_secs: u64,
    pub icmp_interval_secs: u64,
    pub icmp_count: u16,
    pub icmp_timeout_ms: u64,
    pub poll_ports: bool,
    pub poll_processors: bool,
    pub poll_mempools: bool,
    pub max_oids_per_get: usize,
    pub only_active_ports: bool,
    pub initial_max_repeaters: u16,
    pub min_max_repeaters: u16,
    pub max_max_repeaters: u16,
    pub min_timeout_ms: u64,
    pub max_timeout_ms: u64,
    pub max_retries: u8,
}

impl Default for PollingConfig {
    fn default() -> Self {
        Self {
            snmp_interval_secs: 60,
            icmp_interval_secs: 15,
            icmp_count: 3,
            icmp_timeout_ms: 1000,
            poll_ports: true,
            poll_processors: true,
            poll_mempools: true,
            max_oids_per_get: 20,
            only_active_ports: false,
            initial_max_repeaters: 40,
            min_max_repeaters: 5,
            max_max_repeaters: 64,
            min_timeout_ms: 500,
            max_timeout_ms: 5000,
            max_retries: 2,
        }
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(default)]
pub struct DatabaseConfig {
    pub url: String,
    pub max_connections: u32,
    pub write_back_enabled: bool,
    pub write_batch_size: usize,
    pub metadata_changes_only: bool,
    /// Optional periodic SQL counter/rate flush interval (seconds) when `metadata_changes_only = true`.
    /// Set to `0` to keep counters/rates strictly out of MariaDB (TSDB/RRD only).
    /// Setting e.g. `300` keeps LibreNMS UI traffic tables & SQL bandwidth alerts fresh with 5x fewer writes.
    pub rate_flush_interval_secs: u64,
    /// Emit batched LibreNMS `eventlog` entries for port status/speed/alias changes.
    pub emit_eventlog: bool,
    /// Optional Laravel `APP_KEY` (e.g. `base64:...`) used to decrypt `secrets.data` on
    /// LibreNMS installations using `device_polling_methods` + `secrets`.
    pub app_key: String,
}

impl Default for DatabaseConfig {
    fn default() -> Self {
        Self {
            url: "mysql://librenms:librenms@127.0.0.1:3306/librenms".to_string(),
            max_connections: 8,
            write_back_enabled: false,
            write_batch_size: 500,
            metadata_changes_only: true,
            rate_flush_interval_secs: 0,
            emit_eventlog: true,
            app_key: String::new(),
        }
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(default)]
pub struct RedisConfig {
    pub enabled: bool,
    pub url: String,
    pub key_prefix: String,
    pub ttl_secs: u64,
}

impl Default for RedisConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            url: "redis://127.0.0.1:6379/0".to_string(),
            key_prefix: "librenms:fastpoller".to_string(),
            ttl_secs: 120,
        }
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(default)]
pub struct RrdcachedConfig {
    pub enabled: bool,
    pub address: String,
    pub batch_size: usize,
    pub only_existing_files: bool,
    pub rrd_dir: String,
}

impl Default for RrdcachedConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            address: "unix:/run/rrdcached.sock".to_string(),
            batch_size: 500,
            only_existing_files: true,
            rrd_dir: "/opt/librenms/rrd".to_string(),
        }
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(default)]
pub struct TsdbConfig {
    pub enabled: bool,
    pub write_url: String,
    pub token: String,
    pub batch_lines: usize,
    pub timeout_ms: u64,
    pub gzip: bool,
}

impl Default for TsdbConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            write_url: "http://127.0.0.1:8428/api/v2/write?bucket=librenms".to_string(),
            token: String::new(),
            batch_lines: 2000,
            timeout_ms: 30_000,
            gzip: true,
        }
    }
}

impl Config {
    pub fn load(path: &Path) -> Result<Self> {
        let raw = std::fs::read_to_string(path)
            .with_context(|| format!("failed to read config file {}", path.display()))?;
        let mut cfg: Config = toml::from_str(&raw)
            .with_context(|| format!("failed to parse TOML config {}", path.display()))?;

        // Allow environment overrides for sensitive credentials
        if let Ok(db_url) = std::env::var("LIBRENMS_DB_URL") {
            if !db_url.is_empty() {
                cfg.database.url = db_url;
            }
        }
        if let Ok(redis_url) = std::env::var("LIBRENMS_REDIS_URL") {
            if !redis_url.is_empty() {
                cfg.redis.url = redis_url;
            }
        }
        if let Ok(token) = std::env::var("LIBRENMS_TSDB_TOKEN") {
            if !token.is_empty() {
                cfg.tsdb.token = token;
            }
        }
        if let Ok(app_key) = std::env::var("LIBRENMS_APP_KEY").or_else(|_| std::env::var("APP_KEY"))
        {
            if !app_key.is_empty() {
                cfg.database.app_key = app_key;
            }
        }

        cfg.validate()?;
        Ok(cfg)
    }

    pub fn validate(&self) -> Result<()> {
        anyhow::ensure!(
            self.general.snmp_concurrency > 0,
            "general.snmp_concurrency must be > 0"
        );
        anyhow::ensure!(
            self.general.icmp_concurrency > 0,
            "general.icmp_concurrency must be > 0"
        );
        anyhow::ensure!(
            self.polling.min_max_repeaters > 0
                && self.polling.min_max_repeaters <= self.polling.initial_max_repeaters
                && self.polling.initial_max_repeaters <= self.polling.max_max_repeaters,
            "invalid adaptive max_repeaters bounds"
        );
        anyhow::ensure!(
            self.polling.min_timeout_ms > 0
                && self.polling.min_timeout_ms <= self.polling.max_timeout_ms,
            "invalid adaptive timeout bounds"
        );
        Ok(())
    }
}
