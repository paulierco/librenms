use anyhow::Result;
use clap::{Parser, Subcommand};
use librenms_fast_poller::config::Config;
use librenms_fast_poller::models::{
    compute_dirty_update, CachedPortState, DeviceInventory, MempoolInventory, PortInventory,
    ProcessorInventory, SnmpVersion,
};
use librenms_fast_poller::poller::FastPollerEngine;
use librenms_fast_poller::sink::influx::format_port_line;
use librenms_fast_poller::snmp::adaptive::{AdaptiveBounds, AdaptiveRegistry};
use librenms_fast_poller::snmp::mock::spawn_mock_agent;
use librenms_fast_poller::snmp::SnmpPoller;
use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Instant;
use tracing_subscriber::EnvFilter;

#[derive(Parser)]
#[command(
    name = "librenms-fast-poller",
    version,
    about = "Fast Rust sidecar poller (SNMPv3/v2c/v1 ports, processors, mempools + ICMP) for LibreNMS"
)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    /// Run the continuous sidecar daemon (inventory sync + 15s ICMP + 60s SNMP)
    Run {
        #[arg(short, long, default_value = "config.toml")]
        config: PathBuf,
    },
    /// Load inventory from MariaDB and execute a single SNMP poll cycle
    PollOnce {
        #[arg(short, long, default_value = "config.toml")]
        config: PathBuf,
    },
    /// Load inventory from MariaDB and execute a single ICMP ping sweep
    PingOnce {
        #[arg(short, long, default_value = "config.toml")]
        config: PathBuf,
    },
    /// Spin up local simulated SNMPv2c UDP agents and benchmark end-to-end async polling
    BenchMock {
        #[arg(long, default_value_t = 50)]
        devices: usize,
        #[arg(long, default_value_t = 48)]
        ports_per_device: u64,
        #[arg(long, default_value_t = 64)]
        concurrency: usize,
        #[arg(long, default_value_t = 2)]
        rounds: usize,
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

    let cli = Cli::parse();

    match cli.command {
        Commands::Run { config } => {
            let cfg = Config::load(&config)?;
            let engine = Arc::new(FastPollerEngine::init(cfg).await?);
            engine.run_forever().await?;
        }
        Commands::PollOnce { config } => {
            let cfg = Config::load(&config)?;
            let engine = FastPollerEngine::init(cfg).await?;
            engine.run_snmp_cycle().await?;
        }
        Commands::PingOnce { config } => {
            let cfg = Config::load(&config)?;
            let engine = FastPollerEngine::init(cfg).await?;
            engine.run_icmp_cycle().await?;
        }
        Commands::BenchMock {
            devices,
            ports_per_device,
            concurrency,
            rounds,
        } => {
            run_bench_mock(devices, ports_per_device, concurrency, rounds).await?;
        }
    }

    Ok(())
}

async fn run_bench_mock(
    device_count: usize,
    ports_per_device: u64,
    concurrency: usize,
    rounds: usize,
) -> Result<()> {
    println!(
        "Spawning {device_count} local UDP SNMPv2c mock agents ({ports_per_device} interfaces each = {} total interfaces)...",
        device_count as u64 * ports_per_device
    );

    let mut handles = Vec::with_capacity(device_count);
    let mut devices = Vec::with_capacity(device_count);
    let mut next_port_id = 1u32;

    for idx in 0..device_count {
        let (udp_port, h) = spawn_mock_agent(ports_per_device, "public").await;
        handles.push(h);

        let mut ports_by_index = HashMap::with_capacity(ports_per_device as usize);
        for if_idx in 1..=ports_per_device {
            ports_by_index.insert(
                if_idx,
                PortInventory {
                    port_id: next_port_id,
                    device_id: (idx + 1) as u32,
                    if_index: if_idx,
                    if_name: Some(format!("Gi1/0/{if_idx}")),
                    if_descr: Some(format!("GigabitEthernet1/0/{if_idx}")),
                    if_alias: Some(format!("Core-Link-{if_idx:03}")),
                    if_oper_status: Some(if if_idx % 10 == 0 { "down" } else { "up" }.to_string()),
                    if_admin_status: Some("up".to_string()),
                    if_speed: Some(10_000_000_000),
                },
            );
            next_port_id += 1;
        }

        let dev_id = (idx + 1) as u32;
        devices.push(Arc::new(DeviceInventory {
            device_id: dev_id,
            hostname: format!("mock-sw-{:04}.lab", idx + 1),
            target_ip: Some(IpAddr::V4(Ipv4Addr::LOCALHOST)),
            snmp_version: SnmpVersion::V2c,
            community: "public".to_string(),
            snmp_v3: None,
            snmp_port: udp_port,
            timeout_ms: None,
            retries: Some(1),
            poller_group: 0,
            icmp_enabled: true,
            icmp_affects_availability: true,
            ports_by_index,
            processors: vec![
                ProcessorInventory {
                    processor_id: dev_id * 10 + 1,
                    device_id: dev_id,
                    oid: vec![1, 3, 6, 1, 2, 1, 25, 3, 3, 1, 2, 1],
                    processor_index: "1".into(),
                    processor_type: "hr".into(),
                    processor_descr: "CPU 0".into(),
                    precision: 1,
                },
                ProcessorInventory {
                    processor_id: dev_id * 10 + 2,
                    device_id: dev_id,
                    oid: vec![1, 3, 6, 1, 2, 1, 25, 3, 3, 1, 2, 2],
                    processor_index: "2".into(),
                    processor_type: "hr".into(),
                    processor_descr: "CPU 1".into(),
                    precision: 1,
                },
            ],
            all_processors_numeric: true,
            mempools: vec![MempoolInventory {
                mempool_id: dev_id * 10 + 1,
                device_id: dev_id,
                mempool_index: "1".into(),
                mempool_type: "hrstorage".into(),
                mempool_class: "system".into(),
                precision: 1024,
                mempool_descr: "Physical memory".into(),
                prev_total: 8_589_934_592,
                perc_oid: None,
                used_oid: Some(vec![1, 3, 6, 1, 2, 1, 25, 2, 3, 1, 6, 1]),
                free_oid: None,
                total_oid: Some(vec![1, 3, 6, 1, 2, 1, 25, 2, 3, 1, 5, 1]),
            }],
            all_mempools_numeric: true,
        }));
    }

    let adaptive = Arc::new(AdaptiveRegistry::new(AdaptiveBounds {
        initial_max_repeaters: 40,
        min_max_repeaters: 5,
        max_max_repeaters: 64,
        min_timeout_ms: 500,
        max_timeout_ms: 3000,
    }));
    let poller = Arc::new(SnmpPoller::new(adaptive, concurrency, 8 * 1024 * 1024, 1));
    let mut cache: HashMap<u32, CachedPortState> = HashMap::new();

    for r in 1..=rounds {
        let t0 = Instant::now();
        let outcomes = poller.poll_devices(&devices).await;
        let poll_elapsed = t0.elapsed();

        let mut total_ports = 0usize;
        let mut total_procs = 0usize;
        let mut total_mems = 0usize;
        let mut total_pkts = 0u64;
        let mut errors = 0usize;
        let mut dirty_meta = 0usize;
        let mut rrd_bytes = 0usize;
        let mut tsdb_bytes = 0usize;

        for o in &outcomes {
            total_pkts += o.packets_sent as u64;
            if o.error.is_some() {
                errors += 1;
            }
            total_procs += o.processor_samples.len();
            total_mems += o.mempool_samples.len();
            for s in &o.samples {
                total_ports += 1;
                let (upd, next) = compute_dirty_update(cache.get(&s.port_id), s);
                if upd.metadata_changed {
                    dirty_meta += 1;
                }
                cache.insert(s.port_id, next);
                rrd_bytes += s.to_rrd_values().len();
                if let Some(lp) = format_port_line(s) {
                    tsdb_bytes += lp.len();
                }
            }
        }

        let total_elapsed = t0.elapsed();
        let ports_per_sec = total_ports as f64 / total_elapsed.as_secs_f64().max(1e-6);

        println!(
            "Round {r}/{rounds}: devices={device_count} (err={errors}) | ports={total_ports} | \
             cpus={total_procs} | mems={total_mems} | snmp_pkts={total_pkts} | poll={:.1}ms | \
             total={:.1}ms | throughput={:.0} ports/sec | dirty_meta_rows={dirty_meta} | \
             rrd_payload={:.1} KiB | tsdb_payload={:.1} KiB",
            poll_elapsed.as_secs_f64() * 1000.0,
            total_elapsed.as_secs_f64() * 1000.0,
            ports_per_sec,
            rrd_bytes as f64 / 1024.0,
            tsdb_bytes as f64 / 1024.0,
        );
    }

    for h in handles {
        h.abort();
    }
    Ok(())
}
