//! Live MariaDB + Redis end-to-end integration tests.
//! Automatically activated in CI when `TEST_LIBRENMS_DB_URL` and `TEST_REDIS_URL` are set,
//! and cleanly skipped on developer machines without local test containers.

use librenms_fast_poller::config::{DatabaseConfig, RedisConfig};
use librenms_fast_poller::db::LibreNmsDb;
use librenms_fast_poller::models::{
    compute_dirty_update, PingResult, SnmpV3AuthAlgo, SnmpV3AuthLevel, SnmpV3Credentials,
    SnmpV3PrivAlgo,
};
use librenms_fast_poller::sink::redis_state::RedisStateSink;
use librenms_fast_poller::snmp::adaptive::{AdaptiveBounds, AdaptiveRegistry};
use librenms_fast_poller::snmp::mock::{spawn_mock_agent, spawn_mock_v3_agent};
use librenms_fast_poller::snmp::SnmpPoller;
use sqlx::mysql::MySqlPoolOptions;
use sqlx::Row;
use std::net::{IpAddr, Ipv4Addr};
use std::sync::Arc;

#[tokio::test]
async fn live_mariadb_inventory_poll_v2c_v3_ports_processors_mempools() {
    let Ok(db_url) = std::env::var("TEST_LIBRENMS_DB_URL") else {
        eprintln!("skipping live MariaDB test (TEST_LIBRENMS_DB_URL not set)");
        return;
    };

    // 1. Spawn a real UDP SNMPv2c mock switch (12 ports + 2 CPUs + 3 mempools)
    let (snmp_port, agent_handle) = spawn_mock_agent(12, "ci_community").await;

    // 2. Spawn a real UDP SNMPv3 authPriv (SHA-256 + AES-128) mock switch
    let v3_creds = SnmpV3Credentials {
        username: "ci_v3_user".to_string(),
        auth_level: SnmpV3AuthLevel::AuthPriv,
        auth_algo: SnmpV3AuthAlgo::Sha256,
        auth_pass: "CiV3AuthPass123!".to_string(),
        priv_algo: SnmpV3PrivAlgo::Aes128,
        priv_pass: "CiV3PrivPass456!".to_string(),
        context_name: String::new(),
    };
    let (v3_port, v3_handle) = spawn_mock_v3_agent(
        6,
        v3_creds,
        vec![0x80, 0x00, 0x1f, 0x88, 0x01, 0x02, 0x03, 0x04],
    )
    .await;

    // 3. Seed LibreNMS `devices`, `ports`, `processors`, and `mempools` tables in live MariaDB
    let pool = MySqlPoolOptions::new()
        .max_connections(2)
        .connect(&db_url)
        .await
        .expect("connect test MariaDB");

    for tbl in ["ports", "processors", "mempools", "devices"] {
        sqlx::query(&format!(
            "DELETE FROM {tbl} WHERE device_id IN (9001, 9003)"
        ))
        .execute(&pool)
        .await
        .unwrap();
    }

    // Device 9001: SNMPv2c
    sqlx::query(
        "INSERT INTO devices (device_id, hostname, overwrite_ip, ip, community, snmpver, port, \
         transport, snmp_disable, disabled, status, status_reason, poller_group, type) \
         VALUES (9001, 'ci-sw01.lab', '127.0.0.1', INET6_ATON('127.0.0.1'), 'ci_community', \
         'v2c', ?, 'udp', 0, 0, 1, '', 0, 'network')",
    )
    .bind(snmp_port)
    .execute(&pool)
    .await
    .expect("seed v2c device row");

    // Device 9003: SNMPv3 authPriv (SHA-256 + AES)
    sqlx::query(
        "INSERT INTO devices (device_id, hostname, overwrite_ip, ip, snmpver, authlevel, \
         authname, authpass, authalgo, cryptopass, cryptoalgo, port, transport, \
         snmp_disable, disabled, status, status_reason, poller_group, type) \
         VALUES (9003, 'ci-v3-rtr01.lab', '127.0.0.1', INET6_ATON('127.0.0.1'), 'v3', \
         'authPriv', 'ci_v3_user', 'CiV3AuthPass123!', 'SHA-256', 'CiV3PrivPass456!', 'AES', \
         ?, 'udp', 0, 0, 1, '', 0, 'network')",
    )
    .bind(v3_port)
    .execute(&pool)
    .await
    .expect("seed v3 device row");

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
        .expect("seed v2c port row");
    }

    for if_idx in 1..=6i64 {
        sqlx::query(
            "INSERT INTO ports (port_id, device_id, ifIndex, ifName, ifDescr, ifAlias, \
             ifOperStatus, ifAdminStatus, ifSpeed, deleted, disabled, `ignore`) \
             VALUES (?, 9003, ?, ?, ?, 'Old-V3', 'down', 'up', 1000000000, 0, 0, 0)",
        )
        .bind(90300 + if_idx)
        .bind(if_idx)
        .bind(format!("xe-0/0/{if_idx}"))
        .bind(format!("xe-0/0/{if_idx}"))
        .execute(&pool)
        .await
        .expect("seed v3 port row");
    }

    // Seed processors on both devices
    for (proc_id, dev_id, oid, idx) in [
        (91001u32, 9001u32, ".1.3.6.1.2.1.25.3.3.1.2.1", "1"),
        (91002u32, 9001u32, ".1.3.6.1.2.1.25.3.3.1.2.2", "2"),
        (91003u32, 9003u32, ".1.3.6.1.2.1.25.3.3.1.2.1", "1"),
    ] {
        sqlx::query(
            "INSERT INTO processors (processor_id, device_id, processor_oid, processor_index, \
             processor_type, processor_usage, processor_descr, processor_precision) \
             VALUES (?, ?, ?, ?, 'hr', 0, 'CPU Core', 1)",
        )
        .bind(proc_id)
        .bind(dev_id)
        .bind(oid)
        .bind(idx)
        .execute(&pool)
        .await
        .expect("seed processor row");
    }

    // Seed mempools on device 9001 (system + buffers + cached -> Linux availability math)
    for (mem_id, idx, class, used_oid, total_oid) in [
        (
            92001u32,
            "1",
            "system",
            ".1.3.6.1.2.1.25.2.3.1.6.1",
            ".1.3.6.1.2.1.25.2.3.1.5.1",
        ),
        (
            92002u32,
            "2",
            "buffers",
            ".1.3.6.1.2.1.25.2.3.1.6.2",
            ".1.3.6.1.2.1.25.2.3.1.5.2",
        ),
        (
            92003u32,
            "3",
            "cached",
            ".1.3.6.1.2.1.25.2.3.1.6.3",
            ".1.3.6.1.2.1.25.2.3.1.5.3",
        ),
    ] {
        sqlx::query(
            "INSERT INTO mempools (mempool_id, device_id, mempool_index, mempool_type, \
             mempool_class, mempool_precision, mempool_descr, mempool_perc, mempool_used, \
             mempool_free, mempool_total, mempool_used_oid, mempool_total_oid, mempool_deleted) \
             VALUES (?, 9001, ?, 'hrstorage', ?, 1024, 'RAM', 0, 0, 0, 0, ?, ?, 0)",
        )
        .bind(mem_id)
        .bind(idx)
        .bind(class)
        .bind(used_oid)
        .bind(total_oid)
        .execute(&pool)
        .await
        .expect("seed mempool row");
    }

    // 4. Load inventory via LibreNmsDb and poll both live mock switches
    let db = LibreNmsDb::connect(DatabaseConfig {
        url: db_url.clone(),
        max_connections: 4,
        write_back_enabled: true,
        write_batch_size: 5,
        metadata_changes_only: true,
        app_key: String::new(),
    })
    .await
    .expect("LibreNmsDb connect");

    let devices = db.load_inventory(&[], false).await.expect("load_inventory");
    let dev_v2 = devices
        .iter()
        .find(|d| d.device_id == 9001)
        .expect("seeded v2c device 9001 must be loaded");
    assert_eq!(dev_v2.ports_by_index.len(), 12);
    assert_eq!(dev_v2.processors.len(), 2);
    assert_eq!(dev_v2.mempools.len(), 3);

    let dev_v3 = devices
        .iter()
        .find(|d| d.device_id == 9003)
        .expect("seeded v3 device 9003 must be loaded");
    assert_eq!(dev_v3.ports_by_index.len(), 6);
    assert_eq!(dev_v3.processors.len(), 1);
    assert!(dev_v3.snmp_v3.is_some());

    let adaptive = Arc::new(AdaptiveRegistry::new(AdaptiveBounds {
        initial_max_repeaters: 20,
        min_max_repeaters: 5,
        max_max_repeaters: 64,
        min_timeout_ms: 500,
        max_timeout_ms: 3000,
    }));
    let poller = Arc::new(SnmpPoller::new(adaptive, 4, 1024 * 1024, 1));
    let out_v2 = poller.poll_device(dev_v2).await;
    assert!(
        out_v2.error.is_none(),
        "v2c poll failed: {:?}",
        out_v2.error
    );
    assert_eq!(out_v2.samples.len(), 12);
    assert_eq!(out_v2.processor_samples.len(), 2);
    assert!(out_v2.processors_complete);
    assert_eq!(out_v2.mempool_samples.len(), 3);
    assert!(out_v2.mempools_complete);

    let out_v3 = poller.poll_device(dev_v3).await;
    assert!(out_v3.error.is_none(), "v3 poll failed: {:?}", out_v3.error);
    assert_eq!(out_v3.samples.len(), 6);
    assert_eq!(out_v3.processor_samples.len(), 1);
    assert_eq!(out_v3.processor_samples[0].usage, Some(37.0));

    // 5. Flush ports, processors, and mempools into MariaDB and verify updated values
    let mut all_port_updates: Vec<_> = out_v2
        .samples
        .iter()
        .chain(out_v3.samples.iter())
        .map(|s| compute_dirty_update(None, s).0)
        .collect();
    let written = db
        .flush_port_updates(&all_port_updates)
        .await
        .expect("metadata-only batched flush");
    assert_eq!(written, 18);

    let mut all_procs = out_v2.processor_samples.clone();
    all_procs.extend(out_v3.processor_samples.clone());
    let procs_written = db
        .flush_processor_updates(&all_procs)
        .await
        .expect("batched processor flush");
    assert_eq!(procs_written, 3);

    let mems_written = db
        .flush_mempool_updates(&out_v2.mempool_samples)
        .await
        .expect("batched mempool flush");
    assert_eq!(mems_written, 3);

    let row = sqlx::query(
        "SELECT ifOperStatus, ifSpeed, ifAlias, poll_time FROM ports WHERE port_id = 90001",
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(row.try_get::<String, _>("ifOperStatus").unwrap(), "up");
    assert_eq!(row.try_get::<i64, _>("ifSpeed").unwrap(), 10_000_000_000);
    assert_eq!(
        row.try_get::<String, _>("ifAlias").unwrap(),
        "Core-Link-001"
    );
    assert!(row.try_get::<u32, _>("poll_time").unwrap() > 1_700_000_000);

    let v3_proc = sqlx::query("SELECT processor_usage FROM processors WHERE processor_id = 91003")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(v3_proc.try_get::<i32, _>("processor_usage").unwrap(), 37);

    let sys_mem = sqlx::query(
        "SELECT mempool_perc, mempool_used, mempool_free, mempool_total FROM mempools WHERE mempool_id = 92001",
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(sys_mem.try_get::<i32, _>("mempool_perc").unwrap(), 38);
    assert_eq!(
        sys_mem.try_get::<i64, _>("mempool_used").unwrap(),
        3_221_225_472
    );
    assert_eq!(
        sys_mem.try_get::<i64, _>("mempool_free").unwrap(),
        5_368_709_120
    );
    assert_eq!(
        sys_mem.try_get::<i64, _>("mempool_total").unwrap(),
        8_589_934_592
    );

    // 6. Also verify full counter write-back mode (with cached schema capabilities)
    all_port_updates.truncate(12);
    let db_full = LibreNmsDb::connect(DatabaseConfig {
        url: db_url,
        max_connections: 4,
        write_back_enabled: true,
        write_batch_size: 5,
        metadata_changes_only: false,
        app_key: String::new(),
    })
    .await
    .expect("LibreNmsDb full mode connect");
    let full_written = db_full
        .flush_port_updates(&all_port_updates)
        .await
        .expect("full counter batched flush");
    assert_eq!(full_written, 12);

    let c_row = sqlx::query("SELECT ifInOctets, ifOutOctets FROM ports WHERE port_id = 90001")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(
        c_row.try_get::<u64, _>("ifInOctets").unwrap(),
        1_000_000_000
    );
    assert_eq!(
        c_row.try_get::<u64, _>("ifOutOctets").unwrap(),
        2_000_000_000
    );

    agent_handle.abort();
    v3_handle.abort();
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

    assert_eq!(
        sink.publish_ports_heartbeats(&[(9001, 12)]).await.unwrap(),
        1
    );
    assert_eq!(
        sink.publish_processors_heartbeats(&[(9001, 2)])
            .await
            .unwrap(),
        1
    );
    assert_eq!(
        sink.publish_mempools_heartbeats(&[(9001, 3)])
            .await
            .unwrap(),
        1
    );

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
    for suffix in ["ports", "processors", "mempools"] {
        let key = format!("{prefix}:device:9001:{suffix}");
        let ts: i64 = redis::cmd("HGET")
            .arg(&key)
            .arg("ts")
            .query_async(&mut conn)
            .await
            .unwrap();
        let ttl: i64 = redis::cmd("TTL")
            .arg(&key)
            .query_async(&mut conn)
            .await
            .unwrap();
        assert!(ts >= now_ts - 5, "stale ts for {key}");
        assert!(ttl > 0 && ttl <= 180, "bad ttl for {key}");
    }
}
