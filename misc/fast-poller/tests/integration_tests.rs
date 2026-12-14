use flate2::read::GzDecoder;
use librenms_fast_poller::config::{Config, RrdcachedConfig, TsdbConfig};
use librenms_fast_poller::models::{
    compute_dirty_update, compute_mempool_usage, compute_processor_usage, counter_delta,
    format_si_bps, CachedPortState, DeviceInventory, MempoolInventory, PingResult, PortInventory,
    PortSample, ProcessorInventory, SnmpV3AuthAlgo, SnmpV3AuthLevel, SnmpV3Credentials,
    SnmpV3PrivAlgo, SnmpVersion,
};
use librenms_fast_poller::sink::influx::{format_mempool_line, format_processor_line, TsdbSink};
use librenms_fast_poller::sink::rrdcached::RrdcachedSink;
use librenms_fast_poller::snmp::adaptive::{AdaptiveBounds, AdaptiveRegistry};
use librenms_fast_poller::snmp::ber::{
    decode_message, encode_message, SnmpMessage, SnmpValue, VarBind, PDU_GET_BULK_REQUEST,
    PDU_GET_RESPONSE,
};
use librenms_fast_poller::snmp::mock::{spawn_mock_agent, spawn_mock_v3_agent};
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
        snmp_v3: None,
        snmp_port,
        timeout_ms: None,
        retries: Some(3),
        poller_group: 0,
        icmp_enabled: true,
        icmp_affects_availability: true,
        ports_by_index,
        processors: Vec::new(),
        all_processors_numeric: true,
        mempools: Vec::new(),
        all_mempools_numeric: true,
    })
}

fn make_processors_and_mempools(
    device_id: u32,
) -> (Vec<ProcessorInventory>, Vec<MempoolInventory>) {
    let procs = vec![
        ProcessorInventory {
            processor_id: device_id * 100 + 1,
            device_id,
            oid: vec![1, 3, 6, 1, 2, 1, 25, 3, 3, 1, 2, 1],
            processor_index: "1".into(),
            processor_type: "hr".into(),
            processor_descr: "CPU 0".into(),
            precision: 1,
        },
        ProcessorInventory {
            processor_id: device_id * 100 + 2,
            device_id,
            oid: vec![1, 3, 6, 1, 2, 1, 25, 3, 3, 1, 2, 2],
            processor_index: "2".into(),
            processor_type: "hr".into(),
            processor_descr: "CPU 1".into(),
            precision: -1, // idle-to-busy: 100 - 63 = 37%
        },
    ];
    let mems = vec![
        MempoolInventory {
            mempool_id: device_id * 100 + 1,
            device_id,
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
        },
        MempoolInventory {
            mempool_id: device_id * 100 + 2,
            device_id,
            mempool_index: "2".into(),
            mempool_type: "hrstorage".into(),
            mempool_class: "buffers".into(),
            precision: 1024,
            mempool_descr: "Memory buffers".into(),
            prev_total: 8_589_934_592,
            perc_oid: None,
            used_oid: Some(vec![1, 3, 6, 1, 2, 1, 25, 2, 3, 1, 6, 2]),
            free_oid: None,
            total_oid: Some(vec![1, 3, 6, 1, 2, 1, 25, 2, 3, 1, 5, 2]),
        },
        MempoolInventory {
            mempool_id: device_id * 100 + 3,
            device_id,
            mempool_index: "3".into(),
            mempool_type: "hrstorage".into(),
            mempool_class: "cached".into(),
            precision: 1024,
            mempool_descr: "Cached memory".into(),
            prev_total: 8_589_934_592,
            perc_oid: None,
            used_oid: Some(vec![1, 3, 6, 1, 2, 1, 25, 2, 3, 1, 6, 3]),
            free_oid: None,
            total_oid: Some(vec![1, 3, 6, 1, 2, 1, 25, 2, 3, 1, 5, 3]),
        },
    ];
    (procs, mems)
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
async fn snmp_v3_auth_priv_end_to_end_ports_processors_and_mempools() {
    let creds = SnmpV3Credentials {
        username: "librenms_v3".to_string(),
        auth_level: SnmpV3AuthLevel::AuthPriv,
        auth_algo: SnmpV3AuthAlgo::Sha256,
        auth_pass: "AuthSecretPass123!".to_string(),
        priv_algo: SnmpV3PrivAlgo::Aes128,
        priv_pass: "PrivSecretPass456!".to_string(),
        context_name: String::new(),
    };
    let engine_id = vec![0x80, 0x00, 0x1f, 0x88, 0x80, 0x11, 0x22, 0x33, 0x44];
    let (snmp_port, agent_handle) = spawn_mock_v3_agent(10, creds.clone(), engine_id).await;

    let base = make_device(
        55,
        "core-v3.example.net",
        SnmpVersion::V3,
        "",
        snmp_port,
        10,
    );
    let (procs, mems) = make_processors_and_mempools(55);
    let mut dev = (*base).clone();
    dev.snmp_v3 = Some(creds);
    dev.processors = procs;
    dev.mempools = mems;
    let dev = Arc::new(dev);

    let adaptive = Arc::new(AdaptiveRegistry::new(AdaptiveBounds {
        initial_max_repeaters: 20,
        min_max_repeaters: 5,
        max_max_repeaters: 64,
        min_timeout_ms: 500,
        max_timeout_ms: 3000,
    }));
    let poller = Arc::new(SnmpPoller::new(adaptive, 4, 2 * 1024 * 1024, 2));

    // Round 1: performs RFC 3414 engine discovery + authPriv polls for ports, CPUs, mempools
    let out1 = poller.poll_device(&dev).await;
    assert!(out1.error.is_none(), "SNMPv3 poll failed: {:?}", out1.error);
    assert_eq!(out1.samples.len(), 10);
    assert_eq!(out1.processor_samples.len(), 2);
    assert!(out1.processors_complete);
    assert_eq!(out1.processor_samples[0].usage, Some(37.0));
    assert_eq!(out1.processor_samples[1].usage, Some(37.0)); // 100 - 63 (negative precision)

    assert_eq!(out1.mempool_samples.len(), 3);
    assert!(out1.mempools_complete);
    let sys = out1
        .mempool_samples
        .iter()
        .find(|m| m.mempool_class == "system")
        .unwrap();
    // 5 GiB raw used - 1 GiB buffers - 1 GiB cached = 3 GiB adjusted used out of 8 GiB = 38%
    assert_eq!(sys.total, 8_589_934_592);
    assert_eq!(sys.used, 3_221_225_472);
    assert_eq!(sys.free, 5_368_709_120);
    assert_eq!(sys.perc, 38);

    // Verify line protocol & RRD formatting for CPU and mempool
    let proc_lp = format_processor_line(&out1.processor_samples[0]).unwrap();
    assert!(proc_lp.starts_with(
        "processors,hostname=core-v3.example.net,processor_type=hr,processor_index=1,processor_id=5501 usage=37.00 "
    ));
    let mem_lp = format_mempool_line(sys);
    assert!(mem_lp.contains("mempool,hostname=core-v3.example.net,mempool_type=hrstorage,mempool_class=system,mempool_index=1"));
    assert!(mem_lp.contains("used=3221225472,free=5368709120,total=8589934592,perc=38"));

    // Round 2: reuses cached engineID + localized Kul (fewer packets than round 1)
    let out2 = poller.poll_device(&dev).await;
    assert!(out2.error.is_none());
    assert_eq!(out2.samples.len(), 10);
    assert!(
        out2.packets_sent < out1.packets_sent,
        "cached SNMPv3 engine state must skip discovery on round 2"
    );

    agent_handle.abort();
}

#[test]
fn processor_and_mempool_math_matches_librenms() {
    assert_eq!(compute_processor_usage(42.0, 1), 42.0);
    assert_eq!(compute_processor_usage(425.0, 10), 42.5);
    assert_eq!(compute_processor_usage(25.0, -1), 75.0);

    // Mempool with total + used only (KiB precision = 1024)
    let (total, used, free, perc) =
        compute_mempool_usage(Some(2048.0), Some(8192.0), None, None, 0, 1024).unwrap();
    assert_eq!(total, 8_388_608);
    assert_eq!(used, 2_097_152);
    assert_eq!(free, 6_291_456);
    assert_eq!(perc, 25);

    // Percent-only mempool (no total OID, no previous total -> total = 100)
    let (t2, u2, f2, p2) = compute_mempool_usage(None, None, None, Some(64.0), 0, 1).unwrap();
    assert_eq!((t2, u2, f2, p2), (100, 64, 36, 64));
}

#[tokio::test]
async fn snmp_v3_missing_creds_and_malformed_ber_never_panic() {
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
        "ports,hostname=edge-rtr01.lab,ifName=xe-0/0/0,port_id=501,ifIndex=10 INOCTETS=9000000,OUTOCTETS=4500000,ifSpeed=10000000000 1750000000"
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
fn port_event_generation_and_si_speed_formatting() {
    assert_eq!(format_si_bps(100_000_000), "100 Mbps");
    assert_eq!(format_si_bps(1_000_000_000), "1 Gbps");
    assert_eq!(format_si_bps(10_000_000_000), "10 Gbps");
    assert_eq!(format_si_bps(2_500_000_000), "2.50 Gbps");

    let prev = CachedPortState {
        timestamp: 1_750_000_000,
        if_oper_status: Some("down".into()),
        if_admin_status: Some("up".into()),
        if_speed: Some(1_000_000_000),
        if_alias: Some("Old-Link".into()),
        in_octets: Some(1000),
        out_octets: Some(2000),
        in_errors: Some(0),
        out_errors: Some(0),
        in_ucast_pkts: Some(10),
        out_ucast_pkts: Some(20),
        in_discards: Some(0),
        out_discards: Some(0),
    };

    let changed = PortSample {
        device_id: 7,
        port_id: 1001,
        hostname: "sw01.lab".into(),
        if_index: 1,
        if_name: "Et1/1".into(),
        timestamp: 1_750_000_060,
        if_oper_status: Some("up".into()),
        if_admin_status: Some("up".into()),
        if_speed: Some(10_000_000_000),
        if_alias: Some("Core-Uplink".into()),
        in_octets: Some(61_000),
        out_octets: Some(122_000),
        is_hc_octets: true,
        ..Default::default()
    };

    let (upd, state_after) = compute_dirty_update(Some(&prev), &changed);
    assert!(upd.metadata_changed);
    assert_eq!(upd.events.len(), 3);
    assert_eq!(upd.events[0].message, "ifOperStatus: down -> up");
    assert_eq!(upd.events[1].message, "ifSpeed: 1 Gbps -> 10 Gbps");
    assert_eq!(upd.events[2].message, "ifAlias: Old-Link -> Core-Uplink");
    assert_eq!(upd.in_octets_rate, Some(1_000));
    assert_eq!(upd.out_octets_rate, Some(2_000));

    // Subsequent cycle with identical metadata emits 0 events, metadata_changed = false,
    // and leaves *_prev = None so DB historical previous states are not clobbered.
    let mut unchanged = changed.clone();
    unchanged.timestamp += 60;
    unchanged.in_octets = Some(121_000);
    let (upd2, state_after2) = compute_dirty_update(Some(&state_after), &unchanged);
    assert!(!upd2.metadata_changed);
    assert!(upd2.events.is_empty());
    assert!(upd2.if_oper_status_prev.is_none());
    assert!(upd2.if_admin_status_prev.is_none());
    assert!(upd2.if_speed_prev.is_none());

    // DB-seeded Cycle 1 (`timestamp == 0`) must NOT compute a bogus poll_period
    let seeded_prev = CachedPortState {
        timestamp: 0,
        if_oper_status: Some("up".into()),
        if_admin_status: Some("up".into()),
        if_speed: Some(10_000_000_000),
        if_alias: Some("Core-Uplink".into()),
        in_octets: None,
        out_octets: None,
        in_errors: None,
        out_errors: None,
        in_ucast_pkts: None,
        out_ucast_pkts: None,
        in_discards: None,
        out_discards: None,
    };
    let (upd_cycle1, _) = compute_dirty_update(Some(&seeded_prev), &changed);
    assert_eq!(upd_cycle1.prev_timestamp, None);
    assert_eq!(upd_cycle1.poll_period, None);
    assert!(!upd_cycle1.metadata_changed);

    // SNMPv1 walk omitting `ifAlias` (None) must NOT trigger metadata churn against cached alias
    let mut v1_sample = unchanged.clone();
    v1_sample.timestamp += 60;
    v1_sample.if_alias = None;
    let (upd_v1, state_v1) = compute_dirty_update(Some(&state_after2), &v1_sample);
    assert!(!upd_v1.metadata_changed);
    assert_eq!(state_v1.if_alias.as_deref(), Some("Core-Uplink"));

    // 32-bit unicast packet counters wrap properly even when octets are 64-bit HC
    let mut pkt_prev = state_after2.clone();
    pkt_prev.in_ucast_pkts = Some(u32::MAX as u64 - 5);
    let mut pkt_curr = unchanged.clone();
    pkt_curr.timestamp += 120;
    pkt_curr.is_hc_octets = true;
    pkt_curr.is_hc_ucast_pkts = false;
    pkt_curr.in_ucast_pkts = Some(10);
    let (upd_pkt, _) = compute_dirty_update(Some(&pkt_prev), &pkt_curr);
    assert_eq!(upd_pkt.in_ucast_pkts_delta, Some(16));

    // Bracketed IPv6 literal resolution
    assert_eq!(
        DeviceInventory::resolve_ip(None, None, "[2001:db8::99]"),
        Some(IpAddr::V6("2001:db8::99".parse().unwrap()))
    );
}

#[test]
fn ber_rejects_9byte_nonzero_unsigned_and_oid_vlq_overflow() {
    // Craft a minimal SNMPv2c GET-RESPONSE containing an overflowing 9-byte Counter64 (first byte != 0)
    // and verify decode_message rejects it cleanly rather than truncating MSB.
    let bad_c64_pkt: Vec<u8> = vec![
        0x30, 0x26, // SEQUENCE
        0x02, 0x01, 0x01, // version = v2c
        0x04, 0x01, b'p', // community = "p"
        0xA2, 0x1E, // GetResponse
        0x02, 0x01, 0x01, // req_id = 1
        0x02, 0x01, 0x00, // err_status = 0
        0x02, 0x01, 0x00, // err_index = 0
        0x30, 0x13, // VarBindList
        0x30, 0x11, // VarBind
        0x06, 0x04, 0x2B, 0x06, 0x01, 0x02, // OID 1.3.6.1.2
        0x46, 0x09, 0x01, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
        0xFF, // invalid 9-byte Counter64
    ];
    assert!(decode_message(&bad_c64_pkt).is_err());

    // Overflowing OID VLQ (11 continuation bytes > u64::MAX) must error instead of silently wrapping
    let bad_oid_pkt: Vec<u8> = vec![
        0x30, 0x28, 0x02, 0x01, 0x01, 0x04, 0x01, b'p', 0xA2, 0x20, 0x02, 0x01, 0x01, 0x02, 0x01,
        0x00, 0x02, 0x01, 0x00, 0x30, 0x15, 0x30, 0x13, 0x06, 0x0D, 0x2B, 0x81, 0x80, 0x80, 0x80,
        0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x01, 0x05, 0x00,
    ];
    assert!(decode_message(&bad_oid_pkt).is_err());
}

#[test]
fn example_config_parses_and_validates() {
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("config.example.toml");
    let cfg = Config::load(&path).expect("config.example.toml must parse and validate");
    assert_eq!(cfg.polling.snmp_interval_secs, 60);
    assert_eq!(cfg.polling.icmp_interval_secs, 15);
    assert!(cfg.database.metadata_changes_only);
    assert_eq!(cfg.database.rate_flush_interval_secs, 0);
    assert!(cfg.database.emit_eventlog);
}
