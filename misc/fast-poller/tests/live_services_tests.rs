//! Live MariaDB + Redis end-to-end integration tests.
//! Automatically activated in CI when `TEST_LIBRENMS_DB_URL` and `TEST_REDIS_URL` are set,
//! and cleanly skipped on developer machines without local test containers.

use librenms_fast_poller::config::{DatabaseConfig, RedisConfig};
use librenms_fast_poller::db::LibreNmsDb;
use librenms_fast_poller::models::{
    compute_dirty_update, CachedPortState, PingResult, PortSample, SnmpV3AuthAlgo, SnmpV3AuthLevel,
    SnmpV3Credentials, SnmpV3PrivAlgo,
};
use librenms_fast_poller::sink::redis_state::RedisStateSink;
use librenms_fast_poller::snmp::adaptive::{AdaptiveBounds, AdaptiveRegistry};
use librenms_fast_poller::snmp::mock::{spawn_mock_agent, spawn_mock_v3_agent};
use librenms_fast_poller::snmp::SnmpPoller;
use sqlx::mysql::MySqlPoolOptions;
use sqlx::Row;
use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr};
use std::sync::Arc;

#[tokio::test]
async fn live_mariadb_inventory_poll_v2c_v3_ghost_safe_update_eventlog_and_rates() {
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

    // 3. Seed LibreNMS `devices`, `ports`, `processors`, `mempools`, and clean `eventlog`
    let pool = MySqlPoolOptions::new()
        .max_connections(2)
        .connect(&db_url)
        .await
        .expect("connect test MariaDB");

    for tbl in ["eventlog", "ports", "processors", "mempools", "devices"] {
        sqlx::query(&format!(
            "DELETE FROM {tbl} WHERE device_id IN (9001, 9003)"
        ))
        .execute(&pool)
        .await
        .unwrap();
    }
    sqlx::query("DELETE FROM ports WHERE port_id = 999999")
        .execute(&pool)
        .await
        .unwrap();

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

    // Soft-deleted port row: ghost-safe UPDATE ... INNER JOIN ... WHERE p.deleted = 0 MUST NOT touch it!
    sqlx::query(
        "INSERT INTO ports (port_id, device_id, ifIndex, ifName, ifDescr, ifAlias, \
         ifOperStatus, ifAdminStatus, ifSpeed, deleted, disabled, `ignore`) \
         VALUES (90099, 9001, 99, 'Gi1/0/99', 'Deleted', 'Deleted-Port', 'down', 'down', 1000000000, 1, 0, 0)",
    )
    .execute(&pool)
    .await
    .expect("seed soft-deleted port row");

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
        rate_flush_interval_secs: 300,
        emit_eventlog: true,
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

    // Seed previous metadata cache just like FastPollerEngine::refresh_inventory() does
    let mut cache: HashMap<u32, CachedPortState> = HashMap::new();
    for dev in [dev_v2, dev_v3] {
        for p in dev.ports_by_index.values() {
            cache.insert(
                p.port_id,
                CachedPortState {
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
                },
            );
        }
    }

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

    // Build unsorted batch containing valid ports + a non-existent port (999999) + soft-deleted port (90099)
    let mut all_port_updates = Vec::new();
    for s in out_v3.samples.iter().chain(out_v2.samples.iter()) {
        let (upd, next) = compute_dirty_update(cache.get(&s.port_id), s);
        cache.insert(s.port_id, next);
        all_port_updates.push(upd);
    }

    let ghost_prev = CachedPortState {
        timestamp: 0,
        if_oper_status: Some("down".into()),
        if_admin_status: Some("up".into()),
        if_speed: Some(1_000_000_000),
        if_alias: Some("Old-Ghost".into()),
        in_octets: None,
        out_octets: None,
        in_errors: None,
        out_errors: None,
        in_ucast_pkts: None,
        out_ucast_pkts: None,
        in_discards: None,
        out_discards: None,
    };
    for bad_port_id in [999_999u32, 90099u32] {
        let bad_sample = PortSample {
            device_id: 9001,
            port_id: bad_port_id,
            hostname: "ci-sw01.lab".into(),
            if_index: 99,
            if_name: "Gi1/0/99".into(),
            timestamp: 1_750_000_100,
            if_oper_status: Some("up".into()),
            if_admin_status: Some("up".into()),
            if_speed: Some(10_000_000_000),
            if_alias: Some("Should-Never-Apply".into()),
            in_octets: Some(555),
            out_octets: Some(666),
            is_hc_octets: true,
            ..Default::default()
        };
        all_port_updates.push(compute_dirty_update(Some(&ghost_prev), &bad_sample).0);
    }

    // 5. Metadata-only sorted UPDATE ... INNER JOIN + batched ghost-safe eventlog
    let report = db
        .flush_port_updates_with_mode(&all_port_updates, false)
        .await
        .expect("ghost-safe metadata UPDATE JOIN flush");
    assert_eq!(
        report.ports_updated, 18,
        "only the 18 live ports should be updated (ghost & deleted skipped)"
    );
    assert!(
        report.events_written > 0,
        "port status/speed/alias changes must emit batched eventlog rows"
    );

    // Assert NO ghost row was inserted for non-existent port_id 999999
    let ghost_count: i64 = sqlx::query("SELECT COUNT(*) AS c FROM ports WHERE port_id = 999999")
        .fetch_one(&pool)
        .await
        .unwrap()
        .try_get("c")
        .unwrap();
    assert_eq!(ghost_count, 0, "ghost port row must never be created");

    // Assert soft-deleted port 90099 was NOT modified
    let del_row = sqlx::query("SELECT ifOperStatus, ifAlias FROM ports WHERE port_id = 90099")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(
        del_row.try_get::<String, _>("ifOperStatus").unwrap(),
        "down"
    );
    assert_eq!(
        del_row.try_get::<String, _>("ifAlias").unwrap(),
        "Deleted-Port"
    );

    // Assert NO orphan eventlog rows were written for ghost 999999 or soft-deleted 90099
    let orphan_events: i64 =
        sqlx::query("SELECT COUNT(*) AS c FROM eventlog WHERE reference IN ('999999', '90099')")
            .fetch_one(&pool)
            .await
            .unwrap()
            .try_get("c")
            .unwrap();
    assert_eq!(orphan_events, 0, "deleted/ghost ports must not emit events");

    // Assert real eventlog rows exist for port 90001
    let ev_rows = sqlx::query(
        "SELECT message, type, severity FROM eventlog WHERE device_id = 9001 AND reference = '90001'",
    )
    .fetch_all(&pool)
    .await
    .unwrap();
    let messages: Vec<String> = ev_rows
        .iter()
        .map(|r| r.try_get::<String, _>("message").unwrap())
        .collect();
    assert!(
        messages.iter().any(|m| m == "ifOperStatus: down -> up"),
        "missing ifOperStatus event: {messages:?}"
    );
    assert!(
        messages.iter().any(|m| m == "ifSpeed: 1 Gbps -> 10 Gbps"),
        "missing ifSpeed event: {messages:?}"
    );
    assert!(
        messages
            .iter()
            .any(|m| m == "ifAlias: Old-Alias -> Core-Link-001"),
        "missing ifAlias event: {messages:?}"
    );
    assert_eq!(
        ev_rows[0].try_get::<String, _>("type").unwrap(),
        "interface"
    );
    assert_eq!(ev_rows[0].try_get::<i8, _>("severity").unwrap(), 3);

    // Assert port 90001 metadata updated while counters remained NULL in metadata-only mode
    let row = sqlx::query(
        "SELECT ifOperStatus, ifOperStatus_prev, ifSpeed, ifSpeed_prev, ifAlias, poll_time, ifInOctets \
         FROM ports WHERE port_id = 90001",
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(row.try_get::<String, _>("ifOperStatus").unwrap(), "up");
    assert_eq!(
        row.try_get::<Option<String>, _>("ifOperStatus_prev")
            .unwrap()
            .as_deref(),
        Some("down")
    );
    assert_eq!(row.try_get::<i64, _>("ifSpeed").unwrap(), 10_000_000_000);
    assert_eq!(
        row.try_get::<Option<i64>, _>("ifSpeed_prev").unwrap(),
        Some(1_000_000_000)
    );
    assert_eq!(
        row.try_get::<String, _>("ifAlias").unwrap(),
        "Core-Link-001"
    );
    assert!(row.try_get::<u32, _>("poll_time").unwrap() > 1_700_000_000);
    assert!(
        row.try_get::<Option<u64>, _>("ifInOctets")
            .unwrap()
            .is_none(),
        "metadata-only mode must not write raw counters"
    );

    // 6. Second poll cycle with unchanged metadata + new counters:
    //    - metadata-only flush must do 0 SQL updates & 0 eventlog writes
    //    - scheduled rate flush (`include_rates = true`) must write counters + rates via UPDATE JOIN
    let mut round2_updates = Vec::new();
    for s in &out_v2.samples {
        let mut s2 = s.clone();
        s2.timestamp += 60;
        s2.in_octets = s.in_octets.map(|v| v + 60_000);
        s2.out_octets = s.out_octets.map(|v| v + 120_000);
        let (upd, next) = compute_dirty_update(cache.get(&s.port_id), &s2);
        cache.insert(s.port_id, next);
        assert!(!upd.metadata_changed);
        assert!(upd.events.is_empty());
        round2_updates.push(upd);
    }

    let noop_report = db
        .flush_port_updates_with_mode(&round2_updates, false)
        .await
        .expect("unchanged metadata-only flush");
    assert_eq!(noop_report.ports_updated, 0);
    assert_eq!(noop_report.events_written, 0);

    let rate_report = db
        .flush_port_updates_with_mode(&round2_updates, true)
        .await
        .expect("scheduled rate-flush UPDATE JOIN");
    assert_eq!(rate_report.ports_updated, 12);
    assert_eq!(rate_report.events_written, 0);

    let c_row = sqlx::query(
        "SELECT ifInOctets, ifInOctets_delta, ifInOctets_rate, ifOutOctets, ifOutOctets_rate \
         FROM ports WHERE port_id = 90001",
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(
        c_row.try_get::<u64, _>("ifInOctets").unwrap(),
        1_000_060_000
    );
    assert_eq!(c_row.try_get::<u64, _>("ifInOctets_delta").unwrap(), 60_000);
    assert_eq!(c_row.try_get::<u64, _>("ifInOctets_rate").unwrap(), 1_000);
    assert_eq!(
        c_row.try_get::<u64, _>("ifOutOctets").unwrap(),
        2_000_120_000
    );
    assert_eq!(c_row.try_get::<u64, _>("ifOutOctets_rate").unwrap(), 2_000);

    // 7. Flush processors and mempools into MariaDB and verify updated values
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
        let key_ttl: i64 = redis::cmd("TTL")
            .arg(&key)
            .query_async(&mut conn)
            .await
            .unwrap();
        assert!(ts >= now_ts - 5, "stale ts for {key}");
        assert!(key_ttl > 0 && key_ttl <= 180, "bad ttl for {key}");
    }
}
