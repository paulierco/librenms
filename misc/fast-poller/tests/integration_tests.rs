use flate2::read::GzDecoder;
use librenms_fast_poller::config::{Config, RrdcachedConfig, TsdbConfig};
use librenms_fast_poller::models::{
    compute_dirty_update, counter_delta, DeviceInventory, PingResult, PortInventory, PortSample,
    SnmpVersion,
};
use librenms_fast_poller::sink::influx::TsdbSink;
use librenms_fast_poller::sink::rrdcached::RrdcachedSink;
use librenms_fast_poller::snmp::adaptive::{AdaptiveBounds, AdaptiveRegistry};
use librenms_fast_poller::snmp::ber::{
    decode_message, encode_message, SnmpMessage, SnmpValue, VarBind, PDU_GET_BULK_REQUEST,
    PDU_GET_RESPONSE,
};
use librenms_fast_poller::snmp::mock::spawn_mock_agent;
use librenms_fast_poller::snmp::oids;
use librenms_fast_poller::snmp::SnmpPoller;
use std::collections::{BTreeMap, HashMap};
use std::io::Read;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::Path;
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::Arc;
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, UdpSocket};

fn make_device(
    device_id: u32,
    hostname: &str,
    version: SnmpVersion,
    community: &str,
    snmp_port: u16,
    port_count: u64,
) -> Arc<DeviceInventory> {
    let mut ports_by_index = HashMap::new();
    for if_idx in 1..=port_count {
        ports_by_index.insert(
            if_idx,
            PortInventory {
                port_id: 1000 + if_idx as u32,
                device_id,
                if_index: if_idx,
                if_name: Some(format!("Et1/{if_idx}")),
                if_descr: Some(format!("Ethernet1/{if_idx}")),
                if_alias: Some(format!("Core-Link-{if_idx:03}")),
                if_oper_status: Some(if if_idx % 10 == 0 { "down" } else { "up" }.into()),
                if_admin_status: Some("up".into()),
                if_speed: Some(10_000_000_000),
            },
        );
    }

    Arc::new(DeviceInventory {
        device_id,
        hostname: hostname.to_string(),
        target_ip: Some(IpAddr::V4(Ipv4Addr::LOCALHOST)),
        snmp_version: version,
        community: community.to_string(),
        snmp_port,
        timeout_ms: None,
        retries: Some(3),
        poller_group: 0,
        ports_by_index,
    })
}

#[tokio::test]
async fn end_to_end_udp_snmp_poll_dirty_detection_and_rrdcached_batch() {
    let (snmp_port, agent_handle) = spawn_mock_agent(24, "secret_comm").await;
    let dev = make_device(
        7,
        "core-sw01.example.net",
        SnmpVersion::V2c,
        "secret_comm",
        snmp_port,
        24,
    );

    let adaptive = Arc::new(AdaptiveRegistry::new(AdaptiveBounds {
        initial_max_repeaters: 25,
        min_max_repeaters: 5,
        max_max_repeaters: 64,
        min_timeout_ms: 500,
        max_timeout_ms: 3000,
    }));
    let poller = Arc::new(SnmpPoller::new(adaptive, 16, 4 * 1024 * 1024, 1));

    let outcome = poller.poll_device(&dev).await;
    assert!(
        outcome.error.is_none(),
        "unexpected error: {:?}",
        outcome.error
    );
    assert_eq!(outcome.samples.len(), 24);
    assert!(outcome.packets_sent > 0);

    let port1 = outcome.samples.iter().find(|s| s.if_index == 1).unwrap();
    assert!(port1.is_hc_octets);
    assert_eq!(port1.in_octets, Some(1_000_000_000));
    assert_eq!(port1.out_octets, Some(2_000_000_000));
    assert_eq!(port1.if_speed, Some(10_000_000_000));
    assert_eq!(port1.if_oper_status.as_deref(), Some("up"));
    assert_eq!(port1.if_alias.as_deref(), Some("Core-Link-001"));

    let (upd1, state1) = compute_dirty_update(None, port1);
    assert!(upd1.metadata_changed);
    let mut port1_round2 = port1.clone();
    port1_round2.timestamp += 60;
    port1_round2.in_octets = Some(1_000_060_000);
    let (upd2, _) = compute_dirty_update(Some(&state1), &port1_round2);
    assert!(
        !upd2.metadata_changed,
        "unchanged metadata must not trigger SQL write"
    );
    assert_eq!(upd2.in_octets_delta, Some(60_000));
    assert_eq!(upd2.in_octets_rate, Some(1_000));

    assert_eq!(
        counter_delta(Some(u32::MAX as u64 - 10), Some(20), false),
        Some(31)
    );
    assert_eq!(counter_delta(Some(1_000_000), Some(500), true), None);

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let rrd_addr = listener.local_addr().unwrap();
    let server = tokio::spawn(async move {
        let (sock, _) = listener.accept().await.unwrap();
        let (rd, mut wr) = sock.into_split();
        let mut reader = BufReader::new(rd);
        let mut line = String::new();
        reader.read_line(&mut line).await.unwrap();
        assert_eq!(line.trim(), "BATCH");
        wr.write_all(b"0 Go ahead.  End with dot '.' on its own line.\n")
            .await
            .unwrap();
        let mut update_lines = Vec::new();
        loop {
            line.clear();
            reader.read_line(&mut line).await.unwrap();
            let trimmed = line.trim();
            if trimmed == "." {
                break;
            }
            update_lines.push(trimmed.to_string());
        }
        wr.write_all(b"0 errors\n").await.unwrap();
        update_lines
    });

    let rrd_sink = RrdcachedSink::new(RrdcachedConfig {
        enabled: true,
        address: format!("tcp:{rrd_addr}"),
        batch_size: 100,
        only_existing_files: false,
        rrd_dir: "/tmp".into(),
    });
    let written = rrd_sink.write_ports(&outcome.samples).await.unwrap();
    assert_eq!(written, 24);

    let received = server.await.unwrap();
    assert_eq!(received.len(), 24);
    assert!(received[0].starts_with("UPDATE core-sw01.example.net/port-id10"));
    let value_part = received[0].split_whitespace().nth(2).unwrap();
    assert_eq!(value_part.split(':').count(), 16);

    agent_handle.abort();
}

#[tokio::test]
async fn snmp_v1_getnext_walk_uses_32bit_counters() {
    let (snmp_port, agent_handle) = spawn_mock_agent(8, "v1public").await;
    let dev = make_device(
        11,
        "legacy-sw01.lab",
        SnmpVersion::V1,
        "v1public",
        snmp_port,
        8,
    );

    let adaptive = Arc::new(AdaptiveRegistry::new(AdaptiveBounds {
        initial_max_repeaters: 20,
        min_max_repeaters: 5,
        max_max_repeaters: 64,
        min_timeout_ms: 500,
        max_timeout_ms: 3000,
    }));
    let poller = Arc::new(SnmpPoller::new(adaptive, 4, 1024 * 1024, 1));

    let outcome = poller.poll_device(&dev).await;
    assert!(outcome.error.is_none(), "v1 error: {:?}", outcome.error);
    assert_eq!(outcome.samples.len(), 8);
    let p2 = outcome.samples.iter().find(|s| s.if_index == 2).unwrap();
    assert!(!p2.is_hc_octets, "SNMPv1 must use 32-bit ifTable counters");
    assert_eq!(p2.in_octets, Some(200_000));
    assert_eq!(p2.out_octets, Some(400_000));
    assert_eq!(p2.if_speed, Some(1_000_000_000));

    agent_handle.abort();
}

#[tokio::test]
async fn snmp_too_big_triggers_adaptive_backoff_and_succeeds() {
    let mut table: BTreeMap<Vec<u64>, SnmpValue> = BTreeMap::new();
    for if_idx in 1..=6u64 {
        for (base, val) in [
            (oids::IF_HC_IN_OCTETS, SnmpValue::Counter64(if_idx * 10_000)),
            (
                oids::IF_HC_OUT_OCTETS,
                SnmpValue::Counter64(if_idx * 20_000),
            ),
            (oids::IF_OPER_STATUS, SnmpValue::Integer(1)),
            (oids::IF_ADMIN_STATUS, SnmpValue::Integer(1)),
            (oids::IF_HIGH_SPEED, SnmpValue::Gauge32(1000)),
        ] {
            let mut oid = base.to_vec();
            oid.push(if_idx);
            table.insert(oid, val);
        }
    }

    let sock = UdpSocket::bind(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0))
        .await
        .unwrap();
    let snmp_port = sock.local_addr().unwrap().port();
    let too_big_count = Arc::new(AtomicU32::new(0));
    let too_big_counter = Arc::clone(&too_big_count);

    let agent = tokio::spawn(async move {
        let mut buf = vec![0u8; 65535];
        loop {
            let Ok((n, peer)) = sock.recv_from(&mut buf).await else {
                break;
            };
            let Ok(req) = decode_message(&buf[..n]) else {
                continue;
            };
            // Reject large GETBULK max_repetitions with SNMP tooBig (error_status = 1)
            if req.pdu_type == PDU_GET_BULK_REQUEST && req.error_index_or_max_repetitions > 3 {
                too_big_counter.fetch_add(1, Ordering::Relaxed);
                let resp = SnmpMessage {
                    version: req.version,
                    community: req.community,
                    pdu_type: PDU_GET_RESPONSE,
                    request_id: req.request_id,
                    error_status_or_non_repeaters: 1, // tooBig
                    error_index_or_max_repetitions: 0,
                    varbinds: Vec::new(),
                };
                let _ = sock.send_to(&encode_message(&resp).unwrap(), peer).await;
                continue;
            }

            let max_rep = req.error_index_or_max_repetitions.clamp(1, 3) as usize;
            let mut cursors: Vec<Vec<u64>> = req.varbinds.iter().map(|v| v.oid.clone()).collect();
            let mut reply_vbs = Vec::new();
            for _ in 0..max_rep {
                for cur in &mut cursors {
                    let next = table
                        .range::<[u64], _>((
                            std::ops::Bound::Excluded(cur.as_slice()),
                            std::ops::Bound::Unbounded,
                        ))
                        .next();
                    match next {
                        Some((next_oid, val)) => {
                            reply_vbs.push(VarBind {
                                oid: next_oid.clone(),
                                value: val.clone(),
                            });
                            *cur = next_oid.clone();
                        }
                        None => reply_vbs.push(VarBind {
                            oid: cur.clone(),
                            value: SnmpValue::EndOfMibView,
                        }),
                    }
                }
            }
            let resp = SnmpMessage {
                version: req.version,
                community: req.community,
                pdu_type: PDU_GET_RESPONSE,
                request_id: req.request_id,
                error_status_or_non_repeaters: 0,
                error_index_or_max_repetitions: 0,
                varbinds: reply_vbs,
            };
            let _ = sock.send_to(&encode_message(&resp).unwrap(), peer).await;
        }
    });

    let dev = make_device(
        22,
        "toobig-sw01.lab",
        SnmpVersion::V2c,
        "public",
        snmp_port,
        6,
    );
    let adaptive = Arc::new(AdaptiveRegistry::new(AdaptiveBounds {
        initial_max_repeaters: 40,
        min_max_repeaters: 5,
        max_max_repeaters: 64,
        min_timeout_ms: 500,
        max_timeout_ms: 3000,
    }));
    let poller = Arc::new(SnmpPoller::new(Arc::clone(&adaptive), 4, 1024 * 1024, 3));

    let outcome = poller.poll_device(&dev).await;
    assert!(outcome.error.is_none(), "expected recovery after tooBig");
    assert_eq!(outcome.samples.len(), 6);
    assert!(
        too_big_count.load(Ordering::Relaxed) > 0,
        "mock agent should have triggered at least one tooBig"
    );
    assert!(
        outcome.retries > 0,
        "retries should record adaptive backoff retries"
    );
    assert!(
        adaptive.snapshot(22).max_repeaters < 40,
        "adaptive max_repeaters should have backed off"
    );

    agent.abort();
}

#[tokio::test]
async fn snmp_non_increasing_oid_terminates_cleanly() {
    let sock = UdpSocket::bind(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0))
        .await
        .unwrap();
    let snmp_port = sock.local_addr().unwrap().port();

    // Buggy agent that always echoes the queried OID unchanged (classic SNMP infinite loop trap)
    let agent = tokio::spawn(async move {
        let mut buf = vec![0u8; 4096];
        loop {
            let Ok((n, peer)) = sock.recv_from(&mut buf).await else {
                break;
            };
            let Ok(req) = decode_message(&buf[..n]) else {
                continue;
            };
            let reply_vbs: Vec<VarBind> = req
                .varbinds
                .into_iter()
                .map(|vb| VarBind {
                    oid: vb.oid,
                    value: SnmpValue::Counter64(1),
                })
                .collect();
            let resp = SnmpMessage {
                version: req.version,
                community: req.community,
                pdu_type: PDU_GET_RESPONSE,
                request_id: req.request_id,
                error_status_or_non_repeaters: 0,
                error_index_or_max_repetitions: 0,
                varbinds: reply_vbs,
            };
            let _ = sock.send_to(&encode_message(&resp).unwrap(), peer).await;
        }
    });

    let dev = make_device(
        33,
        "buggy-agent.lab",
        SnmpVersion::V2c,
        "public",
        snmp_port,
        2,
    );
    let adaptive = Arc::new(AdaptiveRegistry::new(AdaptiveBounds {
        initial_max_repeaters: 10,
        min_max_repeaters: 5,
        max_max_repeaters: 64,
        min_timeout_ms: 200,
        max_timeout_ms: 1000,
    }));
    let poller = Arc::new(SnmpPoller::new(adaptive, 4, 1024 * 1024, 1));

    let outcome = tokio::time::timeout(std::time::Duration::from_secs(2), poller.poll_device(&dev))
        .await
        .expect("poller must not hang on non-increasing OIDs");
    assert!(outcome.error.is_none());
    assert!(outcome.samples.is_empty());

    agent.abort();
}

#[tokio::test]
async fn snmp_v3_skipped_and_malformed_ber_never_panics() {
    let dev = make_device(44, "v3-rtr.lab", SnmpVersion::V3, "", 161, 2);
    let adaptive = Arc::new(AdaptiveRegistry::new(AdaptiveBounds {
        initial_max_repeaters: 20,
        min_max_repeaters: 5,
        max_max_repeaters: 64,
        min_timeout_ms: 200,
        max_timeout_ms: 1000,
    }));
    let poller = Arc::new(SnmpPoller::new(adaptive, 2, 1024 * 1024, 1));
    let outcome = poller.poll_device(&dev).await;
    assert!(outcome
        .error
        .as_deref()
        .unwrap_or_default()
        .contains("SNMPv3"));

    // Fuzz/malformed BER inputs must return Err, never panic
    for bad in [
        &[][..],
        &[0x30][..],
        &[0x30, 0x80][..],                   // indefinite length
        &[0x30, 0x85, 1, 2, 3, 4, 5][..],    // length > 4 bytes
        &[0x30, 0x05, 0x02, 0x01, 0x01][..], // truncated
        &[0x31, 0x00][..],                   // wrong outer tag
    ] {
        assert!(decode_message(bad).is_err());
    }
}

#[tokio::test]
async fn tsdb_sink_sends_gzip_line_protocol_and_auth_header() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();

    let server = tokio::spawn(async move {
        let (mut sock, _) = listener.accept().await.unwrap();
        let mut raw = Vec::new();
        let mut buf = [0u8; 4096];
        // Read until full HTTP headers + Content-Length body arrived
        let (header_end, content_len) = loop {
            let n = sock.read(&mut buf).await.unwrap();
            assert!(n > 0);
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
        let headers = String::from_utf8_lossy(&raw[..header_end]).into_owned();
        let body = raw[header_end..header_end + content_len].to_vec();
        (headers, body)
    });

    let sink = TsdbSink::new(TsdbConfig {
        enabled: true,
        write_url: format!("http://{addr}/api/v2/write?bucket=librenms"),
        token: "test-secret-token".to_string(),
        batch_lines: 100,
        timeout_ms: 3000,
        gzip: true,
    })
    .unwrap();

    let samples = vec![PortSample {
        device_id: 1,
        port_id: 501,
        hostname: "edge-rtr01.lab".into(),
        if_index: 10,
        if_name: "xe-0/0/0".into(),
        timestamp: 1_750_000_000,
        in_octets: Some(9_000_000),
        out_octets: Some(4_500_000),
        if_speed: Some(10_000_000_000),
        ..Default::default()
    }];
    let count = sink.write_ports(&samples).await.unwrap();
    assert_eq!(count, 1);

    let (headers, gz_body) = server.await.unwrap();
    let hdr_lower = headers.to_ascii_lowercase();
    assert!(hdr_lower.contains("content-encoding: gzip"));
    assert!(hdr_lower.contains("authorization: token test-secret-token"));

    let mut dec = GzDecoder::new(&gz_body[..]);
    let mut decoded = String::new();
    dec.read_to_string(&mut decoded).unwrap();
    assert!(decoded.contains(
        "ports,hostname=edge-rtr01.lab,ifName=xe-0/0/0,port_id=501,ifIndex=10 INOCTETS=9000000u,OUTOCTETS=4500000u,ifSpeed=10000000000u 1750000000"
    ));

    // Also verify PingResult line formatting doesn't panic with missing RTT (100% loss)
    let ping = PingResult {
        device_id: 1,
        hostname: "edge-rtr01.lab".into(),
        target_ip: IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)),
        timestamp: 1_750_000_000,
        xmt: 3,
        rcv: 0,
        loss_pct: 100.0,
        min_ms: None,
        avg_ms: None,
        max_ms: None,
    };
    assert_eq!(ping.to_rrd_values(), "1750000000:U:3:0:U:U");
}

#[tokio::test]
async fn rrdcached_sink_drains_item_errors_cleanly() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let rrd_addr = listener.local_addr().unwrap();

    let server = tokio::spawn(async move {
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
        wr.write_all(b"1 errors\n1 No such file: bad.rrd\n")
            .await
            .unwrap();
    });

    let sink = RrdcachedSink::new(RrdcachedConfig {
        enabled: true,
        address: format!("tcp:{rrd_addr}"),
        batch_size: 10,
        only_existing_files: false,
        rrd_dir: "/tmp".into(),
    });
    let samples = vec![
        PortSample {
            port_id: 1,
            hostname: "sw1".into(),
            timestamp: 1_750_000_000,
            ..Default::default()
        },
        PortSample {
            port_id: 2,
            hostname: "sw1".into(),
            timestamp: 1_750_000_000,
            ..Default::default()
        },
    ];
    let ok_written = sink.write_ports(&samples).await.unwrap();
    assert_eq!(ok_written, 1);
    server.await.unwrap();
}

#[test]
fn example_config_parses_and_validates() {
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("config.example.toml");
    let cfg = Config::load(&path).expect("config.example.toml must parse and validate");
    assert_eq!(cfg.polling.snmp_interval_secs, 60);
    assert_eq!(cfg.polling.icmp_interval_secs, 15);
    assert!(cfg.database.metadata_changes_only);
}
