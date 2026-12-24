//! Live MariaDB + Redis E2E tests for `librenms-fast-ping`.
//! Activated in CI via `TEST_LIBRENMS_DB_URL` and `TEST_REDIS_URL`; cleanly skipped locally.

use librenms_fast_ping::config::{DatabaseConfig, RedisConfig};
use librenms_fast_ping::db::InventoryDb;
use librenms_fast_ping::models::PingResult;
use librenms_fast_ping::sinks::RedisPingSink;
use sqlx::mysql::MySqlPoolOptions;
use std::net::{IpAddr, Ipv4Addr};
use std::time::{SystemTime, UNIX_EPOCH};

#[tokio::test]
async fn live_mariadb_inventory_and_redis_fast_ping_publish() {
    let Ok(db_url) = std::env::var("TEST_LIBRENMS_DB_URL") else {
        eprintln!("skipping live MariaDB/Redis test (TEST_LIBRENMS_DB_URL not set)");
        return;
    };
    let Ok(redis_url) = std::env::var("TEST_REDIS_URL") else {
        eprintln!("skipping live Redis test (TEST_REDIS_URL not set)");
        return;
    };

    let pool = MySqlPoolOptions::new()
        .max_connections(2)
        .connect(&db_url)
        .await
        .expect("connect MariaDB");

    sqlx::query("DELETE FROM devices WHERE device_id IN (8101, 8102)")
        .execute(&pool)
        .await
        .unwrap();

    sqlx::query(
        "INSERT INTO devices (device_id, hostname, overwrite_ip, ip, community, snmpver, port, \
         transport, snmp_disable, disabled, status, status_reason, poller_group, type) \
         VALUES (8101, 'fp-up.lab', '127.0.0.1', INET6_ATON('127.0.0.1'), 'public', 'v2c', 161, 'udp', 0, 0, 1, '', 0, 'network'), \
                (8102, 'fp-down.lab', '192.0.2.99', INET6_ATON('192.0.2.99'), 'public', 'v2c', 161, 'udp', 0, 0, 1, '', 0, 'network')",
    )
    .execute(&pool)
    .await
    .expect("seed test devices");

    let inv_db = InventoryDb::connect(&DatabaseConfig {
        url: db_url,
        max_connections: 2,
    })
    .await
    .expect("InventoryDb connect");

    let targets = inv_db.load_targets(&[]).await.expect("load_targets");
    assert!(targets.iter().any(|t| t.device_id == 8101));
    assert!(targets.iter().any(|t| t.device_id == 8102));

    let prefix =
        std::env::var("TEST_REDIS_PREFIX").unwrap_or_else(|_| "librenms:fastping".to_string());
    let now_ts = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64;

    let redis_sink = RedisPingSink::connect(RedisConfig {
        enabled: true,
        url: redis_url.clone(),
        key_prefix: prefix.clone(),
        ttl_secs: 60,
    })
    .await
    .expect("Redis connect");

    let published = redis_sink
        .publish(&[
            PingResult {
                device_id: 8101,
                hostname: "fp-up.lab".into(),
                target_ip: IpAddr::V4(Ipv4Addr::LOCALHOST),
                timestamp: now_ts,
                xmt: 3,
                rcv: 3,
                loss_pct: 0.0,
                min_ms: Some(0.5),
                avg_ms: Some(0.8),
                max_ms: Some(1.2),
            },
            PingResult {
                device_id: 8102,
                hostname: "fp-down.lab".into(),
                target_ip: IpAddr::V4(Ipv4Addr::new(192, 0, 2, 99)),
                timestamp: now_ts,
                xmt: 3,
                rcv: 0,
                loss_pct: 100.0,
                min_ms: None,
                avg_ms: None,
                max_ms: None,
            },
        ])
        .await
        .expect("Redis publish");
    assert_eq!(published, 2);

    let client = redis::Client::open(redis_url).unwrap();
    let mut conn = client.get_multiplexed_async_connection().await.unwrap();
    let up_flag: String = redis::cmd("HGET")
        .arg(format!("{prefix}:device:8101:icmp"))
        .arg("up")
        .query_async(&mut conn)
        .await
        .unwrap();
    let down_flag: String = redis::cmd("HGET")
        .arg(format!("{prefix}:device:8102:icmp"))
        .arg("up")
        .query_async(&mut conn)
        .await
        .unwrap();
    assert_eq!(up_flag, "1");
    assert_eq!(down_flag, "0");
}
