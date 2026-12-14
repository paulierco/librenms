//! Daemon coordinator:
//! - Periodic MariaDB inventory sync (every 5 minutes by default, decoupled from polling)
//! - Independent 15-second ICMP sweep loop (marks dead devices in RAM + Redis)
//! - Independent 60-second SNMPv3/v2c/v1 loop for ports, processors, and mempools
//! - Dirty-only batched MariaDB updates + pipelined rrdcached + gzipped TSDB fan-out

use crate::config::Config;
use crate::db::LibreNmsDb;
use crate::icmp::IcmpPinger;
use crate::models::{
    compute_dirty_update, CachedPortState, DeviceInventory, DirtyPortUpdate, MempoolSample,
    PortSample, ProcessorSample,
};
use crate::sink::influx::TsdbSink;
use crate::sink::redis_state::RedisStateSink;
use crate::sink::rrdcached::RrdcachedSink;
use crate::snmp::adaptive::{AdaptiveBounds, AdaptiveRegistry};
use crate::snmp::{SnmpPollFeatures, SnmpPoller};
use anyhow::Result;
use dashmap::DashMap;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::sync::RwLock;
use tokio::time::MissedTickBehavior;
use tracing::{error, info, warn};

/// Decides per SNMP cycle whether MariaDB should receive full counter/rate columns
/// (either because `metadata_changes_only = false` or because `rate_flush_interval_secs` elapsed).
#[derive(Debug)]
pub struct RateFlushGate {
    metadata_changes_only: bool,
    interval: Option<Duration>,
    last_flush: Option<Instant>,
}

impl RateFlushGate {
    pub fn new(metadata_changes_only: bool, rate_flush_interval_secs: u64) -> Self {
        Self {
            metadata_changes_only,
            interval: (rate_flush_interval_secs > 0)
                .then(|| Duration::from_secs(rate_flush_interval_secs)),
            last_flush: None,
        }
    }

    pub fn should_flush_rates(&mut self, now: Instant) -> bool {
        if !self.metadata_changes_only {
            return true;
        }
        let Some(interval) = self.interval else {
            return false;
        };
        match self.last_flush {
            None => {
                self.last_flush = Some(now);
                false
            }
            Some(prev) if now.saturating_duration_since(prev) >= interval => {
                self.last_flush = Some(now);
                true
            }
            Some(_) => false,
        }
    }
}

pub struct FastPollerEngine {
    cfg: Config,
    db: Arc<LibreNmsDb>,
    snmp: Arc<SnmpPoller>,
    icmp: Arc<IcmpPinger>,
    rrdcached: Option<Arc<RrdcachedSink>>,
    tsdb: Option<Arc<TsdbSink>>,
    redis: Option<Arc<RedisStateSink>>,

    /// Latest device + port inventory refreshed from MariaDB every `inventory_refresh_secs`.
    inventory: Arc<RwLock<Vec<Arc<DeviceInventory>>>>,
    /// Fast in-memory reachability map updated by the 15s ICMP engine: device_id -> is_up.
    icmp_up_state: Arc<DashMap<u32, bool>>,
    /// Previous per-port state in RAM for wrap-safe deltas & dirty-only SQL detection.
    port_state_cache: Arc<DashMap<u32, CachedPortState>>,
    /// Tracks periodic SQL rate-flush cadence when `metadata_changes_only = true`.
    rate_flush_gate: Mutex<RateFlushGate>,
}

impl FastPollerEngine {
    pub async fn init(cfg: Config) -> Result<Self> {
        let db = Arc::new(LibreNmsDb::connect(cfg.database.clone()).await?);

        let adaptive = Arc::new(AdaptiveRegistry::new(AdaptiveBounds {
            initial_max_repeaters: cfg.polling.initial_max_repeaters,
            min_max_repeaters: cfg.polling.min_max_repeaters,
            max_max_repeaters: cfg.polling.max_max_repeaters,
            min_timeout_ms: cfg.polling.min_timeout_ms,
            max_timeout_ms: cfg.polling.max_timeout_ms,
        }));

        let snmp = Arc::new(SnmpPoller::with_features(
            adaptive,
            cfg.general.snmp_concurrency,
            cfg.general.socket_buffer_bytes,
            cfg.polling.max_retries,
            SnmpPollFeatures {
                poll_ports: cfg.polling.poll_ports,
                poll_processors: cfg.polling.poll_processors,
                poll_mempools: cfg.polling.poll_mempools,
                max_oids_per_get: cfg.polling.max_oids_per_get,
            },
        ));

        let icmp = Arc::new(IcmpPinger::new(
            cfg.general.icmp_concurrency,
            cfg.general.socket_buffer_bytes,
            cfg.polling.icmp_count,
            cfg.polling.icmp_timeout_ms,
        ));

        let rrdcached = if cfg.rrdcached.enabled && !cfg.general.dry_run {
            Some(Arc::new(RrdcachedSink::new(cfg.rrdcached.clone())))
        } else {
            None
        };

        let tsdb = if cfg.tsdb.enabled && !cfg.general.dry_run {
            Some(Arc::new(TsdbSink::new(cfg.tsdb.clone())?))
        } else {
            None
        };

        let redis = if cfg.redis.enabled && !cfg.general.dry_run {
            Some(Arc::new(RedisStateSink::connect(cfg.redis.clone()).await?))
        } else {
            None
        };

        let rate_flush_gate = Mutex::new(RateFlushGate::new(
            cfg.database.metadata_changes_only,
            cfg.database.rate_flush_interval_secs,
        ));

        let engine = Self {
            cfg,
            db,
            snmp,
            icmp,
            rrdcached,
            tsdb,
            redis,
            inventory: Arc::new(RwLock::new(Vec::new())),
            icmp_up_state: Arc::new(DashMap::new()),
            port_state_cache: Arc::new(DashMap::new()),
            rate_flush_gate,
        };

        engine.refresh_inventory().await?;
        Ok(engine)
    }

    pub async fn refresh_inventory(&self) -> Result<()> {
        let devices = self
            .db
            .load_inventory(
                &self.cfg.general.poller_groups,
                self.cfg.polling.only_active_ports,
            )
            .await?;

        // Seed port metadata cache from DB on first observation so cycle 1 can detect real changes
        for dev in &devices {
            for p in dev.ports_by_index.values() {
                self.port_state_cache
                    .entry(p.port_id)
                    .or_insert_with(|| CachedPortState {
                        timestamp: 0,
                        if_oper_status: p.if_oper_status.clone(),
                        if_admin_status: p.if_admin_status.clone(),
                        if_speed: p.if_speed,
                        if_alias: p.if_alias.clone(),
                        in_octets: None,
                        out_octets: None,
                        in_errors: None,
                        out_errors: None,
                        in_ucast_pkts: None,
                        out_ucast_pkts: None,
                        in_discards: None,
                        out_discards: None,
                    });
            }
        }

        let mut guard = self.inventory.write().await;
        *guard = devices;
        Ok(())
    }

    /// Execute one ICMP sweep across all loaded devices and fan out results to Redis/rrdcached/TSDB.
    pub async fn run_icmp_cycle(&self) -> Result<()> {
        let started = Instant::now();
        let devices: Vec<Arc<DeviceInventory>> = self
            .inventory
            .read()
            .await
            .iter()
            .filter(|d| d.icmp_enabled)
            .cloned()
            .collect();
        if devices.is_empty() {
            return Ok(());
        }

        let results = self.icmp.ping_devices(&devices).await?;
        let mut up_count = 0usize;
        let mut down_count = 0usize;
        for r in &results {
            let up = r.is_up();
            self.icmp_up_state.insert(r.device_id, up);
            if up {
                up_count += 1;
            } else {
                down_count += 1;
            }
        }

        let mut redis_written = 0usize;
        let mut rrd_written = 0usize;
        let mut tsdb_written = 0usize;

        if !self.cfg.general.dry_run {
            if let Some(redis) = &self.redis {
                match redis.publish_pings(&results).await {
                    Ok(n) => redis_written = n,
                    Err(e) => error!("Redis ICMP publish failed: {e:#}"),
                }
            }
            if let Some(rrd) = &self.rrdcached {
                match rrd.write_pings(&results).await {
                    Ok(n) => rrd_written = n,
                    Err(e) => error!("rrdcached ICMP batch write failed: {e:#}"),
                }
            }
            if let Some(tsdb) = &self.tsdb {
                match tsdb.write_pings(&results).await {
                    Ok(n) => tsdb_written = n,
                    Err(e) => error!("TSDB ICMP write failed: {e:#}"),
                }
            }
        }

        info!(
            devices = results.len(),
            up = up_count,
            down = down_count,
            elapsed_ms = started.elapsed().as_millis() as u64,
            redis_written,
            rrd_written,
            tsdb_written,
            dry_run = self.cfg.general.dry_run,
            "completed ICMP sweep cycle"
        );
        Ok(())
    }

    /// Execute one async SNMP poll cycle across all reachable devices and flush dirty/TSDB/RRD batches.
    pub async fn run_snmp_cycle(&self) -> Result<()> {
        let started = Instant::now();
        let all_devices = self.inventory.read().await.clone();
        if all_devices.is_empty() {
            return Ok(());
        }

        let mut skipped_down = 0usize;
        let target_devices: Vec<Arc<DeviceInventory>> = all_devices
            .into_iter()
            .filter(|d| {
                if self.cfg.general.skip_snmp_when_icmp_down && d.icmp_affects_availability {
                    if let Some(up) = self.icmp_up_state.get(&d.device_id) {
                        if !*up {
                            skipped_down += 1;
                            return false;
                        }
                    }
                }
                true
            })
            .collect();

        let outcomes = self.snmp.poll_devices(&target_devices).await;

        let mut ok_devices = 0usize;
        let mut err_devices = 0usize;
        let mut total_packets = 0u64;
        let mut total_retries = 0u64;
        let mut all_samples: Vec<PortSample> = Vec::new();
        let mut all_processors: Vec<ProcessorSample> = Vec::new();
        let mut all_mempools: Vec<MempoolSample> = Vec::new();
        let mut ports_heartbeats: Vec<(u32, usize)> = Vec::new();
        let mut processors_heartbeats: Vec<(u32, usize)> = Vec::new();
        let mut mempools_heartbeats: Vec<(u32, usize)> = Vec::new();

        for o in outcomes {
            total_packets += o.packets_sent as u64;
            total_retries += o.retries as u64;
            if let Some(err) = o.error {
                err_devices += 1;
                warn!(device = %o.hostname, device_id = o.device_id, error = %err, "SNMP device poll failed");
            } else {
                ok_devices += 1;
                if o.ports_complete && !o.samples.is_empty() {
                    ports_heartbeats.push((o.device_id, o.samples.len()));
                }
                if !o.samples.is_empty() {
                    all_samples.extend(o.samples);
                }
                if o.processors_complete {
                    processors_heartbeats.push((o.device_id, o.processor_samples.len()));
                    all_processors.extend(o.processor_samples);
                }
                if o.mempools_complete {
                    mempools_heartbeats.push((o.device_id, o.mempool_samples.len()));
                    all_mempools.extend(o.mempool_samples);
                }
            }
        }

        // Compute wrap-safe deltas and identify metadata-dirty rows in RAM
        let mut dirty_updates: Vec<DirtyPortUpdate> = Vec::with_capacity(all_samples.len());
        let mut metadata_dirty_count = 0usize;
        for sample in &all_samples {
            let prev = self
                .port_state_cache
                .get(&sample.port_id)
                .map(|v| v.clone());
            let (upd, next_state) = compute_dirty_update(prev.as_ref(), sample);
            if upd.metadata_changed {
                metadata_dirty_count += 1;
            }
            self.port_state_cache.insert(sample.port_id, next_state);
            dirty_updates.push(upd);
        }

        let mut db_written = 0usize;
        let mut events_written = 0usize;
        let mut rrd_written = 0usize;
        let mut tsdb_written = 0usize;
        let include_rates = self
            .rate_flush_gate
            .lock()
            .expect("rate_flush_gate lock")
            .should_flush_rates(Instant::now());

        if !self.cfg.general.dry_run {
            let db_fut = async {
                let mut total = 0usize;
                let mut ev_total = 0usize;
                match self
                    .db
                    .flush_port_updates_with_mode(&dirty_updates, include_rates)
                    .await
                {
                    Ok(report) => {
                        total += report.ports_updated;
                        ev_total += report.events_written;
                    }
                    Err(e) => error!("MariaDB batched port flush failed: {e:#}"),
                }
                match self.db.flush_processor_updates(&all_processors).await {
                    Ok(n) => total += n,
                    Err(e) => error!("MariaDB batched processor flush failed: {e:#}"),
                }
                match self.db.flush_mempool_updates(&all_mempools).await {
                    Ok(n) => total += n,
                    Err(e) => error!("MariaDB batched mempool flush failed: {e:#}"),
                }
                (total, ev_total)
            };
            let rrd_fut = async {
                if let Some(rrd) = &self.rrdcached {
                    let mut total = 0usize;
                    match rrd.write_ports(&all_samples).await {
                        Ok(n) => total += n,
                        Err(e) => error!("rrdcached port batch write failed: {e:#}"),
                    }
                    match rrd.write_processors(&all_processors).await {
                        Ok(n) => total += n,
                        Err(e) => error!("rrdcached processor batch write failed: {e:#}"),
                    }
                    match rrd.write_mempools(&all_mempools).await {
                        Ok(n) => total += n,
                        Err(e) => error!("rrdcached mempool batch write failed: {e:#}"),
                    }
                    total
                } else {
                    0
                }
            };
            let tsdb_fut = async {
                if let Some(tsdb) = &self.tsdb {
                    let mut total = 0usize;
                    match tsdb.write_ports(&all_samples).await {
                        Ok(n) => total += n,
                        Err(e) => error!("TSDB port batch write failed: {e:#}"),
                    }
                    match tsdb.write_processors(&all_processors).await {
                        Ok(n) => total += n,
                        Err(e) => error!("TSDB processor batch write failed: {e:#}"),
                    }
                    match tsdb.write_mempools(&all_mempools).await {
                        Ok(n) => total += n,
                        Err(e) => error!("TSDB mempool batch write failed: {e:#}"),
                    }
                    total
                } else {
                    0
                }
            };

            let redis_fut = async {
                if let Some(redis) = &self.redis {
                    let mut total = 0usize;
                    match redis.publish_ports_heartbeats(&ports_heartbeats).await {
                        Ok(n) => total += n,
                        Err(e) => error!("Redis SNMP ports heartbeat publish failed: {e:#}"),
                    }
                    match redis
                        .publish_processors_heartbeats(&processors_heartbeats)
                        .await
                    {
                        Ok(n) => total += n,
                        Err(e) => error!("Redis SNMP processors heartbeat publish failed: {e:#}"),
                    }
                    match redis
                        .publish_mempools_heartbeats(&mempools_heartbeats)
                        .await
                    {
                        Ok(n) => total += n,
                        Err(e) => error!("Redis SNMP mempools heartbeat publish failed: {e:#}"),
                    }
                    total
                } else {
                    0
                }
            };

            let ((db_n, ev_n), rrd_n, tsdb_n, _redis_n) =
                tokio::join!(db_fut, rrd_fut, tsdb_fut, redis_fut);
            db_written = db_n;
            events_written = ev_n;
            rrd_written = rrd_n;
            tsdb_written = tsdb_n;
        }

        info!(
            ok_devices,
            err_devices,
            skipped_down,
            ports_polled = all_samples.len(),
            processors_polled = all_processors.len(),
            mempools_polled = all_mempools.len(),
            metadata_dirty = metadata_dirty_count,
            rate_flush = include_rates,
            snmp_packets = total_packets,
            snmp_retries = total_retries,
            db_written,
            events_written,
            rrd_written,
            tsdb_written,
            elapsed_ms = started.elapsed().as_millis() as u64,
            dry_run = self.cfg.general.dry_run,
            "completed SNMP poll cycle"
        );
        Ok(())
    }

    /// Run continuous daemon loops (inventory refresh + ICMP sweep + SNMP poll) until shutdown signal.
    pub async fn run_forever(self: Arc<Self>) -> Result<()> {
        let mut inv_tick = tokio::time::interval(Duration::from_secs(
            self.cfg.general.inventory_refresh_secs.max(10),
        ));
        inv_tick.set_missed_tick_behavior(MissedTickBehavior::Skip);
        inv_tick.tick().await; // initial refresh already ran during init()

        let mut icmp_tick = tokio::time::interval(Duration::from_secs(
            self.cfg.polling.icmp_interval_secs.max(1),
        ));
        icmp_tick.set_missed_tick_behavior(MissedTickBehavior::Skip);

        let mut snmp_tick = tokio::time::interval(Duration::from_secs(
            self.cfg.polling.snmp_interval_secs.max(5),
        ));
        snmp_tick.set_missed_tick_behavior(MissedTickBehavior::Skip);

        info!(
            snmp_interval_secs = self.cfg.polling.snmp_interval_secs,
            icmp_interval_secs = self.cfg.polling.icmp_interval_secs,
            inventory_refresh_secs = self.cfg.general.inventory_refresh_secs,
            snmp_concurrency = self.cfg.general.snmp_concurrency,
            dry_run = self.cfg.general.dry_run,
            "librenms-fast-poller daemon started"
        );

        let shutdown = shutdown_signal();
        tokio::pin!(shutdown);

        loop {
            tokio::select! {
                _ = &mut shutdown => {
                    info!("received shutdown signal, exiting cleanly");
                    break;
                }
                _ = inv_tick.tick() => {
                    if let Err(e) = self.refresh_inventory().await {
                        error!("inventory refresh failed (keeping previous snapshot): {e:#}");
                    }
                }
                _ = icmp_tick.tick() => {
                    if let Err(e) = self.run_icmp_cycle().await {
                        warn!("ICMP cycle error: {e:#}");
                    }
                }
                _ = snmp_tick.tick() => {
                    if let Err(e) = self.run_snmp_cycle().await {
                        error!("SNMP cycle error: {e:#}");
                    }
                }
            }
        }
        Ok(())
    }
}

async fn shutdown_signal() {
    let ctrl_c = async {
        let _ = tokio::signal::ctrl_c().await;
    };

    #[cfg(unix)]
    let terminate = async {
        if let Ok(mut sigterm) =
            tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
        {
            sigterm.recv().await;
        } else {
            std::future::pending::<()>().await;
        }
    };

    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();

    tokio::select! {
        _ = ctrl_c => {},
        _ = terminate => {},
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rate_flush_gate_respects_interval_and_mode() {
        let t0 = Instant::now();

        // Full mode: always flushes rates
        let mut full = RateFlushGate::new(false, 0);
        assert!(full.should_flush_rates(t0));
        assert!(full.should_flush_rates(t0 + Duration::from_secs(60)));

        // Metadata-only mode with interval=0: never flushes rates
        let mut meta_only = RateFlushGate::new(true, 0);
        assert!(!meta_only.should_flush_rates(t0));
        assert!(!meta_only.should_flush_rates(t0 + Duration::from_secs(600)));

        // Hybrid mode (metadata_changes_only=true, interval=300s): flushes once every 300s
        let mut hybrid = RateFlushGate::new(true, 300);
        assert!(!hybrid.should_flush_rates(t0));
        assert!(!hybrid.should_flush_rates(t0 + Duration::from_secs(60)));
        assert!(!hybrid.should_flush_rates(t0 + Duration::from_secs(240)));
        assert!(hybrid.should_flush_rates(t0 + Duration::from_secs(300)));
        assert!(!hybrid.should_flush_rates(t0 + Duration::from_secs(360)));
        assert!(hybrid.should_flush_rates(t0 + Duration::from_secs(600)));
    }
}
