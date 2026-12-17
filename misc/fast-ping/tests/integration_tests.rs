use flate2::read::GzDecoder;
use librenms_fast_ping::config::{Config, RrdcachedConfig, TsdbConfig};
use librenms_fast_ping::db::parse_address_family;
use librenms_fast_ping::models::{
    escape_tag, icmp_rrd_relative_path, AddressFamilyPref, PingResult, PingTarget,
};
use librenms_fast_ping::sinks::{RrdcachedPingSink, TsdbPingSink};
use std::io::Read;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::path::Path;
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpListener;

#[test]
fn target_ip_resolution_and_rrd_safe_paths() {
    assert_eq!(
        PingTarget::resolve_ip(Some("10.1.2.3"), None, "sw1"),
        Some(IpAddr::V4(Ipv4Addr::new(10, 1, 2, 3)))
    );
    let mapped_v4 = Ipv4Addr::new(192, 0, 2, 55).to_ipv6_mapped().octets();
    assert_eq!(
        PingTarget::resolve_ip(None, Some(&mapped_v4), "sw2"),
        Some(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 55)))
    );
    let v6 = "2001:db8::42".parse::<Ipv6Addr>().unwrap().octets();
    assert_eq!(
        PingTarget::resolve_ip(None, Some(&v6), "sw3"),
        Some(IpAddr::V6("2001:db8::42".parse().unwrap()))
    );
    assert_eq!(
        PingTarget::resolve_ip(None, None, "[2001:db8::42]"),
        Some(IpAddr::V6("2001:db8::42".parse().unwrap()))
    );
    assert_eq!(
        PingTarget::resolve_ip_for_family(
            None,
            Some(&mapped_v4),
            "dualstack.lab",
            AddressFamilyPref::V6
        ),
        None
    );
    assert_eq!(
        parse_address_family(Some(r#"{"ip_version":"ipv6"}"#), None),
        AddressFamilyPref::V6
    );
    assert_eq!(
        parse_address_family(
            Some(r#"{"ip_version":"match_snmp_transport"}"#),
            Some(r#"{"transport":"udp6"}"#)
        ),
        AddressFamilyPref::V6
    );
    assert_eq!(escape_tag(""), "_blank_");
    assert_eq!(escape_tag(r"a\b,c=d e"), r"a\\b\,c\=d\ e");
    assert_eq!(
        icmp_rrd_relative_path("[2001:db8::42]"),
        "2001_db8__42/icmp-perf.rrd"
    );
}

#[test]
fn example_config_parses_and_validates() {
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("config.example.toml");
    let cfg = Config::load(&path).expect("config.example.toml must parse");
    assert_eq!(cfg.general.interval_secs, 15);
    assert_eq!(cfg.redis.key_prefix, "librenms:fastping");
    assert_eq!(cfg.redis.ttl_secs, 45);
}

#[tokio::test]
async fn rrdcached_and_gzip_tsdb_sinks_push_icmp_perf() {
    let sample_up = PingResult {
        device_id: 1,
        hostname: "core-rtr01.lab".into(),
        target_ip: IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)),
        timestamp: 1_750_000_000,
        xmt: 3,
        rcv: 3,
        loss_pct: 0.0,
        min_ms: Some(1.1),
        avg_ms: Some(1.5),
        max_ms: Some(2.0),
    };
    let sample_down = PingResult {
        device_id: 2,
        hostname: "dead-sw02.lab".into(),
        target_ip: IpAddr::V4(Ipv4Addr::new(192, 0, 2, 2)),
        timestamp: 1_750_000_000,
        xmt: 3,
        rcv: 0,
        loss_pct: 100.0,
        min_ms: None,
        avg_ms: None,
        max_ms: None,
    };
    let results = vec![sample_up, sample_down];

    // 1. Mock TCP rrdcached
    let rrd_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let rrd_addr = rrd_listener.local_addr().unwrap();
    let rrd_srv = tokio::spawn(async move {
        let (sock, _) = rrd_listener.accept().await.unwrap();
        let (rd, mut wr) = sock.into_split();
        let mut reader = BufReader::new(rd);
        let mut line = String::new();
        reader.read_line(&mut line).await.unwrap();
        assert_eq!(line.trim(), "BATCH");
        wr.write_all(b"0 Go ahead.\n").await.unwrap();
        let mut lines = Vec::new();
        loop {
            line.clear();
            reader.read_line(&mut line).await.unwrap();
            if line.trim() == "." {
                break;
            }
            lines.push(line.trim().to_string());
        }
        wr.write_all(b"0 errors\n").await.unwrap();
        lines
    });

    let rrd_sink = RrdcachedPingSink::new(RrdcachedConfig {
        enabled: true,
        address: format!("tcp:{rrd_addr}"),
        batch_size: 100,
        only_existing_files: false,
        rrd_dir: "/tmp".into(),
    });
    assert_eq!(rrd_sink.write(&results).await.unwrap(), 2);
    let rrd_lines = rrd_srv.await.unwrap();
    assert_eq!(
        rrd_lines[0],
        "UPDATE core-rtr01.lab/icmp-perf.rrd 1750000000:1.500:3:3:1.100:2.000"
    );
    assert_eq!(
        rrd_lines[1],
        "UPDATE dead-sw02.lab/icmp-perf.rrd 1750000000:U:3:0:U:U"
    );

    // 2. Mock HTTP VictoriaMetrics/InfluxDB v2 endpoint verifying gzip + auth header
    let http_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let http_addr = http_listener.local_addr().unwrap();
    let http_srv = tokio::spawn(async move {
        let (mut sock, _) = http_listener.accept().await.unwrap();
        let mut raw = Vec::new();
        let mut buf = [0u8; 4096];
        let (hdr_end, cl) = loop {
            let n = sock.read(&mut buf).await.unwrap();
            raw.extend_from_slice(&buf[..n]);
            if let Some(pos) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
                let hdr = String::from_utf8_lossy(&raw[..pos]).to_ascii_lowercase();
                let cl = hdr
                    .lines()
                    .find_map(|l| l.strip_prefix("content-length:"))
                    .and_then(|v| v.trim().parse::<usize>().ok())
                    .unwrap_or(0);
                if raw.len() >= pos + 4 + cl {
                    break (pos + 4, cl);
                }
            }
        };
        sock.write_all(
            b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
        )
        .await
        .unwrap();
        (
            String::from_utf8_lossy(&raw[..hdr_end]).into_owned(),
            raw[hdr_end..hdr_end + cl].to_vec(),
        )
    });

    let tsdb_sink = TsdbPingSink::new(TsdbConfig {
        enabled: true,
        write_url: format!("http://{http_addr}/api/v2/write?bucket=librenms"),
        token: "ping-token".into(),
        batch_lines: 100,
        timeout_ms: 3000,
        gzip: true,
    })
    .unwrap();
    assert_eq!(tsdb_sink.write(&results).await.unwrap(), 2);

    let (headers, gz_body) = http_srv.await.unwrap();
    assert!(headers
        .to_ascii_lowercase()
        .contains("content-encoding: gzip"));
    assert!(headers
        .to_ascii_lowercase()
        .contains("authorization: token ping-token"));

    let mut dec = GzDecoder::new(&gz_body[..]);
    let mut text = String::new();
    dec.read_to_string(&mut text).unwrap();
    assert!(text.contains(
        "icmp-perf,hostname=core-rtr01.lab,device_id=1 xmt=3,rcv=3,loss=0.00,avg=1.500,min=1.100,max=2.000 1750000000"
    ));
    assert!(text.contains(
        "icmp-perf,hostname=dead-sw02.lab,device_id=2 xmt=3,rcv=0,loss=100.00 1750000000"
    ));
}

#[tokio::test]
async fn rrdcached_negative_batch_summary_returns_error() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let srv = tokio::spawn(async move {
        let (sock, _) = listener.accept().await.unwrap();
        let (rd, mut wr) = sock.into_split();
        let mut reader = BufReader::new(rd);
        let mut line = String::new();
        reader.read_line(&mut line).await.unwrap();
        wr.write_all(b"0 Go ahead.\n").await.unwrap();
        loop {
            line.clear();
            reader.read_line(&mut line).await.unwrap();
            if line.trim() == "." {
                break;
            }
        }
        wr.write_all(b"-1 Permission denied\n").await.unwrap();
    });

    let sink = RrdcachedPingSink::new(RrdcachedConfig {
        enabled: true,
        address: format!("tcp:{addr}"),
        batch_size: 100,
        only_existing_files: false,
        rrd_dir: "/tmp".into(),
    });
    let sample = vec![PingResult {
        device_id: 1,
        hostname: "core-rtr01.lab".into(),
        target_ip: IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)),
        timestamp: 1_750_000_000,
        xmt: 3,
        rcv: 3,
        loss_pct: 0.0,
        min_ms: Some(1.0),
        avg_ms: Some(1.0),
        max_ms: Some(1.0),
    }];
    let err = sink
        .write(&sample)
        .await
        .expect_err("negative status must error");
    assert!(err.to_string().contains("Permission denied"));
    srv.await.unwrap();
}
