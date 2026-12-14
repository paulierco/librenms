use anyhow::Result;
use clap::{Parser, Subcommand};
use librenms_fast_ping::config::Config;
use librenms_fast_ping::icmp::{build_icmpv4_echo_request, parse_icmpv4_echo_reply};
use librenms_fast_ping::models::PingResult;
use librenms_fast_ping::runner::FastPingDaemon;
use std::net::{IpAddr, Ipv4Addr};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Instant;
use tracing_subscriber::EnvFilter;

#[derive(Parser)]
#[command(
    name = "librenms-fast-ping",
    version,
    about = "Lightweight async Rust ICMPv4/ICMPv6 ping daemon for LibreNMS"
)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    /// Run continuous 15-second ICMP sweep loop with periodic MariaDB inventory sync
    Run {
        #[arg(short, long, default_value = "config.toml")]
        config: PathBuf,
    },
    /// Load inventory from MariaDB and execute a single ICMP sweep
    PingOnce {
        #[arg(short, long, default_value = "config.toml")]
        config: PathBuf,
    },
    /// Benchmark ICMP packet build/parse + RRD/TSDB batch encoding for N simulated devices
    BenchSim {
        #[arg(long, default_value_t = 10000)]
        devices: usize,
    },
}

#[tokio::main]
async fn main() -> Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info")),
        )
        .with_target(false)
        .init();

    match Cli::parse().command {
        Commands::Run { config } => {
            let cfg = Config::load(&config)?;
            let daemon = Arc::new(FastPingDaemon::init(cfg).await?);
            daemon.run_forever().await?;
        }
        Commands::PingOnce { config } => {
            let cfg = Config::load(&config)?;
            let daemon = FastPingDaemon::init(cfg).await?;
            daemon.run_sweep().await?;
        }
        Commands::BenchSim { devices } => {
            let t0 = Instant::now();
            let mut rrd_bytes = 0usize;
            let mut lp_bytes = 0usize;
            for i in 0..devices {
                let mut pkt = build_icmpv4_echo_request(0x4242, (i & 0xFFFF) as u16);
                pkt[0] = 0; // simulate reply
                let _ = parse_icmpv4_echo_reply(&pkt, false);
                let res = PingResult {
                    device_id: (i + 1) as u32,
                    hostname: format!("sw-{:05}.lab", i + 1),
                    target_ip: IpAddr::V4(Ipv4Addr::new(
                        10,
                        ((i >> 16) & 0xFF) as u8,
                        ((i >> 8) & 0xFF) as u8,
                        (i & 0xFF) as u8,
                    )),
                    timestamp: 1_750_000_000,
                    xmt: 3,
                    rcv: 3,
                    loss_pct: 0.0,
                    min_ms: Some(1.2),
                    avg_ms: Some(1.8),
                    max_ms: Some(2.4),
                };
                rrd_bytes += res.to_rrd_values().len();
                lp_bytes += res.to_line_protocol().len();
            }
            let elapsed = t0.elapsed();
            println!(
                "Simulated {devices} devices in {:.2}ms ({:.0} devices/sec) | rrd={:.1} KiB | tsdb={:.1} KiB",
                elapsed.as_secs_f64() * 1000.0,
                devices as f64 / elapsed.as_secs_f64().max(1e-6),
                rrd_bytes as f64 / 1024.0,
                lp_bytes as f64 / 1024.0
            );
        }
    }

    Ok(())
}
