//! Live MariaDB + Redis end-to-end integration tests.
//! Automatically activated in CI when `TEST_LIBRENMS_DB_URL` and `TEST_REDIS_URL` are set,
//! and cleanly skipped on developer machines without local test containers.

use librenms_fast_poller::config::{DatabaseConfig, RedisConfig};
use librenms_fast_poller::db::LibreNmsDb;
use librenms_fast_poller::models::{compute_dirty_update, PingResult};
use librenms_fast_poller::sink::redis_state::RedisStateSink;
use librenms_fast_poller::snmp::adaptive::{AdaptiveBounds, AdaptiveRegistry};
use librenms_fast_poller::snmp::mock::spawn_mock_agent;
use librenms_fast_poller::snmp::SnmpPoller;
use sqlx::mysql::MySqlPoolOptions;
use sqlx::Row;
use std::net::{IpAddr, Ipv4Addr};
use std::sync::Arc;

#[tokio::test]
async fn live_mariadb_inventory_poll_and_batched_dirty_writeback() {
    let Ok(db_url) = std::env::var("TEST_LIBRENMS_DB_URL") else {
        eprintln!("skipping live MariaDB test (TEST_LIBRENMS_DB_URL not set)");
        return;
    };

    // 1. Spawn a real UDP SNMPv2c mock switch with 12 interfaces
    let (snmp_port, agent_handle) = spawn_mock_agent(12, "ci_community").await;

    // 2. Seed LibreNMS `devices` and `ports` tables directly in live MariaDB
    let pool = MySqlPoolOptions::new()
        .max_connections(2)
        .connect(&db_url)
        .await
        .expect("connect test MariaDB");

    sqlx::query("DELETE FROM ports WHERE device_id = 9001")
        .execute(&pool)
        .await
        .unwrap();
    sqlx::query("DELETE FROM devices WHERE device_id = 9001")
        .execute(&pool)
        .await
        .unwrap();

    sqlx::query(
        "INSERT INTO devices (device_id, hostname, overwrite_ip, ip, community, snmpver, port, \
         transport, snmp_disable, disabled, status, status_reason, poller_group, type) \
         VALUES (9001, 'ci-sw01.lab', '127.0.0.1', INET6_ATON('127.0.0.1'), 'ci_community', \
         'v2c', ?, 'udp', 0, 0, 1, '', 0, 'network')",
    )
    .bind(snmp_port)
    .execute(&pool)
    .await
    .expect("seed device row");

    for if_idx in 1..=12i64 {
        sqlx::query(
            "INSERT INTO ports (port_id, device_id, ifIndex, ifName, ifDescr, ifAlias, \
             ifOperStatus, ifAdminStatus, ifSpeed, deleted, disabled, `ignore`) \
             VALUES (?, 9001, ?, ?, ?, 'Old-Alias', 'down', 'up', 1000000000, 0, 0, 0)",
        )
        .bind(90000 + if_idx)
        .bind(if_idx)
        .bind(format!("Gi1/0/{if_idx}"))
        .bind(format!("GigabitEthernet1/0/{if_idx}"))
        .execute(&pool)
        .await
        .expect("seed port row");
    }

    // 3. Load inventory via LibreNmsDb and poll live UDP mock switch
    let db = LibreNmsDb::connect(DatabaseConfig {
        url: db_url.clone(),
        max_connections: 4,
        write_back_enabled: true,
        write_batch_size: 5,
        metadata_changes_only: true,
    })
    .await
    .expect("LibreNmsDb connect");

    let devices = db.load_inventory(&[], false).await.expect("load_inventory");
    let dev = devices
        .iter()
        .find(|d| d.device_id == 9001)
        .expect("seeded device 9001 must be loaded");
    assert_eq!(dev.ports_by_index.len(), 12);
    assert_eq!(dev.snmp_port, snmp_port);

    let adaptive = Arc::new(AdaptiveRegistry::new(AdaptiveBounds {
        initial_max_repeaters: 20,
        min_max_repeaters: 5,
        max_max_repeaters: 64,
        min_timeout_ms: 500,
        max_timeout_ms: 3000,
    }));
    let poller = Arc::new(SnmpPoller::new(adaptive, 4, 1024 * 1024, 1));
    let outcome = poller.poll_device(dev).await;
    assert!(outcome.error.is_none(), "poll failed: {:?}", outcome.error);
    assert_eq!(outcome.samples.len(), 12);

    // 4. Flush metadata-only batched updates into MariaDB and verify updated values
    let updates: Vec<_> = outcome
        .samples
        .iter()
        .map(|s| compute_dirty_update(None, s).0)
        .collect();
    let written = db
        .flush_port_updates(&updates)
        .await
        .expect("metadata-only batched flush");
    assert_eq!(written, 12);

    let row = sqlx::query(
        "SELECT ifOperStatus, ifSpeed, ifAlias, poll_time FROM ports WHERE port_id = 90001",
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    let oper: String = row.try_get("ifOperStatus").unwrap();
    let speed: i64 = row.try_get("ifSpeed").unwrap();
    let alias: String = row.try_get("ifAlias").unwrap();
    let poll_time: u32 = row.try_get("poll_time").unwrap();
    assert_eq!(oper, "up");
    assert_eq!(speed, 10_000_000_000);
    assert_eq!(alias, "Core-Link-001");
    assert!(poll_time > 1_700_000_000);

    // 5. Also verify full counter write-back mode (with cached schema capabilities)
    let db_full = LibreNmsDb::connect(DatabaseConfig {
        url: db_url,
        max_connections: 4,
        write_back_enabled: true,
        write_batch_size: 5,
        metadata_changes_only: false,
    })
    .await
    .expect("LibreNmsDb full mode connect");
    let full_written = db_full
        .flush_port_updates(&updates)
        .await
        .expect("full counter batched flush");
    assert_eq!(full_written, 12);

    let c_row = sqlx::query("SELECT ifInOctets, ifOutOctets FROM ports WHERE port_id = 90001")
        .fetch_one(&pool)
        .await
        .unwrap();
    let in_oct: u64 = c_row.try_get("ifInOctets").unwrap();
    let out_oct: u64 = c_row.try_get("ifOutOctets").unwrap();
    assert_eq!(in_oct, 1_000_000_000);
    assert_eq!(out_oct, 2_000_000_000);

    agent_handle.abort();
}

#[tokio::test]
async fn live_redis_heartbeat_and_icmp_publish() {
    let Ok(redis_url) = std::env::var("TEST_REDIS_URL") else {
        eprintln!("skipping live Redis test (TEST_REDIS_URL not set)");
        return;
    };

    let prefix =
        std::env::var("TEST_REDIS_PREFIX").unwrap_or_else(|_| "librenms:fastpoller".to_string());

    let sink = RedisStateSink::connect(RedisConfig {
        enabled: true,
        url: redis_url.clone(),
        key_prefix: prefix.clone(),
        ttl_secs: 180,
    })
    .await
    .expect("connect Redis");

    let published = sink
        .publish_ports_heartbeats(&[(9001, 12)])
        .await
        .expect("publish_ports_heartbeats");
    assert_eq!(published, 1);

    let now_ts = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64;
    let ping_published = sink
        .publish_pings(&[PingResult {
            device_id: 9002,
            hostname: "down-rtr.lab".into(),
            target_ip: IpAddr::V4(Ipv4Addr::new(192, 0, 2, 99)),
            timestamp: now_ts,
            xmt: 3,
            rcv: 0,
            loss_pct: 100.0,
            min_ms: None,
            avg_ms: None,
            max_ms: None,
        }])
        .await
        .expect("publish_pings");
    assert_eq!(ping_published, 1);

    // Read raw keys directly to verify exact format and TTL
    let client = redis::Client::open(redis_url).unwrap();
    let mut conn = client.get_multiplexed_async_connection().await.unwrap();
    let ports_key = format!("{prefix}:device:9001:ports");
    let ts: i64 = redis::cmd("HGET")
        .arg(&ports_key)
        .arg("ts")
        .query_async(&mut conn)
        .await
        .unwrap();
    let ttl: i64 = redis::cmd("TTL")
        .arg(&ports_key)
        .query_async(&mut conn)
        .await
        .unwrap();
    assert!(ts >= now_ts - 5);
    assert!(ttl > 0 && ttl <= 180);
}
