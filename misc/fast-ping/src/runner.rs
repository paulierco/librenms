use crate::config::Config;
use crate::db::InventoryDb;
use crate::icmp::DualStackPinger;
use crate::models::PingTarget;
use crate::sinks::{RedisPingSink, RrdcachedPingSink, TsdbPingSink};
use anyhow::Result;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::sync::RwLock;
use tokio::time::MissedTickBehavior;
use tracing::{error, info};

pub struct FastPingDaemon {
    cfg: Config,
    db: InventoryDb,
    pinger: DualStackPinger,
    redis: Option<RedisPingSink>,
    rrdcached: Option<RrdcachedPingSink>,
    tsdb: Option<TsdbPingSink>,
    targets: RwLock<Vec<PingTarget>>,
}

impl FastPingDaemon {
    pub async fn init(cfg: Config) -> Result<Self> {
        let db = InventoryDb::connect(&cfg.database).await?;
        let pinger = DualStackPinger::new(
            cfg.general.concurrency,
            cfg.general.socket_buffer_bytes,
            cfg.general.count,
            cfg.general.timeout_ms,
            cfg.general.inter_round_delay_ms,
        )
        .with_burst_pace_ms(cfg.general.burst_pace_ms);

        let redis = if cfg.redis.enabled && !cfg.general.dry_run {
            Some(RedisPingSink::connect(cfg.redis.clone()).await?)
        } else {
            None
        };
        let rrdcached = if cfg.rrdcached.enabled && !cfg.general.dry_run {
            Some(RrdcachedPingSink::new(cfg.rrdcached.clone()))
        } else {
            None
        };
        let tsdb = if cfg.tsdb.enabled && !cfg.general.dry_run {
            Some(TsdbPingSink::new(cfg.tsdb.clone())?)
        } else {
            None
        };

        let daemon = Self {
            cfg,
            db,
            pinger,
            redis,
            rrdcached,
            tsdb,
            targets: RwLock::new(Vec::new()),
        };
        daemon.refresh_inventory().await?;
        Ok(daemon)
    }

    pub async fn refresh_inventory(&self) -> Result<()> {
        let list = self
            .db
            .load_targets(&self.cfg.general.poller_groups)
            .await?;
        *self.targets.write().await = list;
        Ok(())
    }

    pub async fn run_sweep(&self) -> Result<()> {
        let started = Instant::now();
        let targets = self.targets.read().await.clone();
        if targets.is_empty() {
            return Ok(());
        }

        let results = self.pinger.sweep(&targets).await?;
        let up = results.iter().filter(|r| r.is_up()).count();
        let down = results.len().saturating_sub(up);

        let (mut redis_n, mut rrd_n, mut tsdb_n) = (0usize, 0usize, 0usize);
        if !self.cfg.general.dry_run {
            let (r_res, rrd_res, t_res) = tokio::join!(
                async {
                    match &self.redis {
                        Some(s) => s.publish(&results).await,
                        None => Ok(0),
                    }
                },
                async {
                    match &self.rrdcached {
                        Some(s) => s.write(&results).await,
                        None => Ok(0),
                    }
                },
                async {
                    match &self.tsdb {
                        Some(s) => s.write(&results).await,
                        None => Ok(0),
                    }
                }
            );
            match r_res {
                Ok(n) => redis_n = n,
                Err(e) => error!("Redis publish failed: {e:#}"),
            }
            match rrd_res {
                Ok(n) => rrd_n = n,
                Err(e) => error!("rrdcached batch write failed: {e:#}"),
            }
            match t_res {
                Ok(n) => tsdb_n = n,
                Err(e) => error!("TSDB batch write failed: {e:#}"),
            }
        }

        info!(
            devices = results.len(),
            up,
            down,
            redis_n,
            rrd_n,
            tsdb_n,
            elapsed_ms = started.elapsed().as_millis() as u64,
            dry_run = self.cfg.general.dry_run,
            "completed fast-ping sweep"
        );
        Ok(())
    }

    pub async fn run_forever(self: Arc<Self>) -> Result<()> {
        let mut inv_tick = tokio::time::interval(Duration::from_secs(
            self.cfg.general.inventory_refresh_secs.max(10),
        ));
        inv_tick.set_missed_tick_behavior(MissedTickBehavior::Skip);
        inv_tick.tick().await;

        let mut sweep_tick =
            tokio::time::interval(Duration::from_secs(self.cfg.general.interval_secs.max(1)));
        sweep_tick.set_missed_tick_behavior(MissedTickBehavior::Skip);

        info!(
            interval_secs = self.cfg.general.interval_secs,
            count = self.cfg.general.count,
            timeout_ms = self.cfg.general.timeout_ms,
            dry_run = self.cfg.general.dry_run,
            "librenms-fast-ping daemon started"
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
                        error!("inventory refresh failed (keeping previous list): {e:#}");
                    }
                }
                _ = sweep_tick.tick() => {
                    if let Err(e) = self.run_sweep().await {
                        error!("fast-ping sweep failed: {e:#}");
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
