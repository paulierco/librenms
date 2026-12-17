use anyhow::{Context, Result};
use serde::Deserialize;
use std::path::Path;

#[derive(Debug, Clone, Deserialize)]
pub struct Config {
    #[serde(default)]
    pub general: GeneralConfig,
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
    pub interval_secs: u64,
    pub count: u16,
    pub timeout_ms: u64,
    pub inter_round_delay_ms: u64,
    pub burst_pace_ms: u64,
    pub concurrency: usize,
    pub socket_buffer_bytes: usize,
    pub dry_run: bool,
}

impl Default for GeneralConfig {
    fn default() -> Self {
        Self {
            poller_groups: Vec::new(),
            inventory_refresh_secs: 300,
            interval_secs: 15,
            count: 3,
            timeout_ms: 1000,
            inter_round_delay_ms: 50,
            burst_pace_ms: 0,
            concurrency: 512,
            socket_buffer_bytes: 8 * 1024 * 1024,
            dry_run: false,
        }
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(default)]
pub struct DatabaseConfig {
    pub url: String,
    pub max_connections: u32,
}

impl Default for DatabaseConfig {
    fn default() -> Self {
        Self {
            url: "mysql://librenms:librenms@127.0.0.1:3306/librenms".to_string(),
            max_connections: 4,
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
            enabled: true,
            url: "redis://127.0.0.1:6379/0".to_string(),
            key_prefix: "librenms:fastping".to_string(),
            ttl_secs: 45,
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
            timeout_ms: 5000,
            gzip: true,
        }
    }
}

impl Config {
    pub fn load(path: &Path) -> Result<Self> {
        let raw = std::fs::read_to_string(path)
            .with_context(|| format!("failed to read config {}", path.display()))?;
        let mut cfg: Config = toml::from_str(&raw)
            .with_context(|| format!("failed to parse TOML config {}", path.display()))?;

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

        cfg.validate()?;
        Ok(cfg)
    }

    pub fn validate(&self) -> Result<()> {
        anyhow::ensure!(
            self.general.interval_secs > 0,
            "general.interval_secs must be > 0"
        );
        anyhow::ensure!(self.general.count > 0, "general.count must be > 0");
        anyhow::ensure!(
            self.general.concurrency > 0,
            "general.concurrency must be > 0"
        );
        Ok(())
    }
}
