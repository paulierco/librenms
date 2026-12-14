pub mod adaptive;
pub mod ber;
pub mod oids;

use crate::models::{DeviceInventory, DevicePollOutcome, PortSample, SnmpVersion};
use adaptive::AdaptiveRegistry;
use anyhow::{anyhow, Result};
use ber::{
    build_get_bulk, build_get_next, decode_message, SnmpMessage, SnmpValue, PDU_GET_RESPONSE,
};
use oids::{classify_port_oid, PortOidKind, WALK_GROUPS_V1, WALK_GROUPS_V2C};
use socket2::{Domain, Protocol, Socket, Type};
use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::atomic::{AtomicI32, Ordering};
use std::sync::Arc;
use std::time::{Instant, SystemTime, UNIX_EPOCH};
use tokio::net::UdpSocket;
use tokio::sync::Semaphore;
use tokio::time::timeout;
use tracing::{debug, warn};

const MAX_WALK_ITERATIONS: usize = 4096;
const SNMP_ERR_TOO_BIG: i32 = 1;

pub struct SnmpPoller {
    adaptive: Arc<AdaptiveRegistry>,
    concurrency: usize,
    socket_buffer_bytes: usize,
    default_max_retries: u8,
    req_id_gen: AtomicI32,
}

impl SnmpPoller {
    pub fn new(
        adaptive: Arc<AdaptiveRegistry>,
        concurrency: usize,
        socket_buffer_bytes: usize,
        default_max_retries: u8,
    ) -> Self {
        Self {
            adaptive,
            concurrency,
            socket_buffer_bytes,
            default_max_retries,
            req_id_gen: AtomicI32::new(1000),
        }
    }

    fn next_req_id(&self) -> i32 {
        let id = self.req_id_gen.fetch_add(1, Ordering::Relaxed);
        if id <= 0 {
            self.req_id_gen.store(1000, Ordering::Relaxed);
            1000
        } else {
            id
        }
    }

    fn bind_udp(&self, target_ip: IpAddr) -> Result<UdpSocket> {
        let domain = match target_ip {
            IpAddr::V4(_) => Domain::IPV4,
            IpAddr::V6(_) => Domain::IPV6,
        };
        let sock = Socket::new(domain, Type::DGRAM, Some(Protocol::UDP))?;
        let _ = sock.set_recv_buffer_size(self.socket_buffer_bytes);
        let _ = sock.set_send_buffer_size(self.socket_buffer_bytes);
        sock.set_nonblocking(true)?;
        let bind_addr = match target_ip {
            IpAddr::V4(_) => SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0),
            IpAddr::V6(_) => SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 0),
        };
        sock.bind(&bind_addr.into())?;
        let std_sock: std::net::UdpSocket = sock.into();
        Ok(UdpSocket::from_std(std_sock)?)
    }

    /// Poll a batch of devices concurrently up to `self.concurrency`.
    pub async fn poll_devices(
        self: &Arc<Self>,
        devices: &[Arc<DeviceInventory>],
    ) -> Vec<DevicePollOutcome> {
        let sem = Arc::new(Semaphore::new(self.concurrency));
        let mut handles = Vec::with_capacity(devices.len());

        for dev in devices {
            let permit = sem.clone().acquire_owned().await.expect("semaphore open");
            let poller = Arc::clone(self);
            let device = Arc::clone(dev);
            handles.push(tokio::spawn(async move {
                let _permit = permit;
                poller.poll_device(&device).await
            }));
        }

        let mut results = Vec::with_capacity(handles.len());
        for h in handles {
            match h.await {
                Ok(outcome) => results.push(outcome),
                Err(e) => warn!("SNMP worker task join error: {e}"),
            }
        }
        results
    }

    /// Poll all interface columns on a single device using multi-column GETBULK (v2c) or GETNEXT (v1).
    pub async fn poll_device(&self, device: &DeviceInventory) -> DevicePollOutcome {
        let started = Instant::now();
        let mut outcome = DevicePollOutcome {
            device_id: device.device_id,
            hostname: device.hostname.clone(),
            ..Default::default()
        };

        if device.snmp_version == SnmpVersion::V3 {
            outcome.error =
                Some("SNMPv3 skipped (not yet enabled in v0.1 fast poller)".to_string());
            return outcome;
        }

        let target_ip = match device.target_ip {
            Some(ip) => ip,
            None => {
                // Attempt async DNS resolution fallback if IP wasn't stored in devices.ip
                match tokio::net::lookup_host((device.hostname.as_str(), device.snmp_port)).await {
                    Ok(mut addrs) => match addrs.next() {
                        Some(sa) => sa.ip(),
                        None => {
                            outcome.error =
                                Some(format!("DNS returned no IP for {}", device.hostname));
                            return outcome;
                        }
                    },
                    Err(e) => {
                        outcome.error =
                            Some(format!("DNS resolve failed for {}: {e}", device.hostname));
                        return outcome;
                    }
                }
            }
        };

        let sock = match self.bind_udp(target_ip) {
            Ok(s) => s,
            Err(e) => {
                outcome.error = Some(format!("UDP bind failed: {e}"));
                return outcome;
            }
        };
        let target = SocketAddr::new(target_ip, device.snmp_port);
        if let Err(e) = sock.connect(target).await {
            outcome.error = Some(format!("UDP connect failed: {e}"));
            return outcome;
        }

        let ts = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs() as i64)
            .unwrap_or(0);

        let mut raw_by_ifindex: HashMap<u64, RawIfCounters> =
            HashMap::with_capacity(device.ports_by_index.len().max(16));

        let groups = match device.snmp_version {
            SnmpVersion::V1 => WALK_GROUPS_V1,
            _ => WALK_GROUPS_V2C,
        };

        for group in groups {
            if let Err(e) = self
                .walk_column_group(device, &sock, group, &mut raw_by_ifindex, &mut outcome)
                .await
            {
                debug!(
                    device = %device.hostname,
                    error = %e,
                    "column group walk ended with error"
                );
                // If the very first group failed completely with zero data, abort remaining groups
                if raw_by_ifindex.is_empty() {
                    outcome.error = Some(e.to_string());
                    outcome.elapsed_ms = started.elapsed().as_millis() as u64;
                    outcome.max_repeaters_used =
                        self.adaptive.snapshot(device.device_id).max_repeaters;
                    return outcome;
                }
            }
        }

        // Join polled SNMP rows with known LibreNMS port_id inventory in O(N)
        let mut samples = Vec::with_capacity(device.ports_by_index.len());
        for (&if_index, port_inv) in &device.ports_by_index {
            let Some(raw) = raw_by_ifindex.remove(&if_index) else {
                continue;
            };
            let (in_octets, out_octets, is_hc) = match (raw.hc_in_octets, raw.hc_out_octets) {
                (Some(i), Some(o)) => (Some(i), Some(o), true),
                _ => (raw.in_octets, raw.out_octets, false),
            };
            let in_ucast = raw.hc_in_ucast_pkts.or(raw.in_ucast_pkts);
            let out_ucast = raw.hc_out_ucast_pkts.or(raw.out_ucast_pkts);
            let in_mcast = raw.hc_in_multicast_pkts.or(raw.in_multicast_pkts);
            let out_mcast = raw.hc_out_multicast_pkts.or(raw.out_multicast_pkts);
            let in_bcast = raw.hc_in_broadcast_pkts.or(raw.in_broadcast_pkts);
            let out_bcast = raw.hc_out_broadcast_pkts.or(raw.out_broadcast_pkts);

            // Prefer ifHighSpeed (Mbps -> bps) when available and non-zero, matching LibreNMS
            let speed = match raw.high_speed {
                Some(mbps) if mbps > 0 => Some(mbps.saturating_mul(1_000_000)),
                _ => raw.speed,
            };

            samples.push(PortSample {
                device_id: device.device_id,
                port_id: port_inv.port_id,
                hostname: device.hostname.clone(),
                if_index,
                if_name: port_inv
                    .if_name
                    .clone()
                    .or_else(|| port_inv.if_descr.clone())
                    .unwrap_or_else(|| format!("if{}", if_index)),
                timestamp: ts,
                if_oper_status: raw
                    .oper_status
                    .map(|c| PortSample::if_status_str(c).to_string()),
                if_admin_status: raw
                    .admin_status
                    .map(|c| PortSample::if_status_str(c).to_string()),
                if_speed: speed,
                if_alias: raw.alias,
                in_octets,
                out_octets,
                in_errors: raw.in_errors,
                out_errors: raw.out_errors,
                in_ucast_pkts: in_ucast,
                out_ucast_pkts: out_ucast,
                in_nucast_pkts: raw.in_nucast_pkts,
                out_nucast_pkts: raw.out_nucast_pkts,
                in_discards: raw.in_discards,
                out_discards: raw.out_discards,
                in_unknown_protos: raw.in_unknown_protos,
                in_broadcast_pkts: in_bcast,
                out_broadcast_pkts: out_bcast,
                in_multicast_pkts: in_mcast,
                out_multicast_pkts: out_mcast,
                is_hc_octets: is_hc,
            });
        }

        outcome.samples = samples;
        outcome.elapsed_ms = started.elapsed().as_millis() as u64;
        outcome.max_repeaters_used = self.adaptive.snapshot(device.device_id).max_repeaters;
        outcome
    }

    /// Multi-column parallel GETBULK / GETNEXT walker with cycle protection & adaptive max-repetitions.
    async fn walk_column_group(
        &self,
        device: &DeviceInventory,
        sock: &UdpSocket,
        roots: &[&[u64]],
        out: &mut HashMap<u64, RawIfCounters>,
        outcome: &mut DevicePollOutcome,
    ) -> Result<()> {
        let mut active: Vec<(usize, Vec<u64>)> = roots
            .iter()
            .enumerate()
            .map(|(i, r)| (i, r.to_vec()))
            .collect();

        let retries_limit = device.retries.unwrap_or(self.default_max_retries);
        let mut recv_buf = vec![0u8; 65535];

        for _iter in 0..MAX_WALK_ITERATIONS {
            if active.is_empty() {
                break;
            }
            let col_count = active.len();
            let oids_to_query: Vec<Vec<u64>> = active.iter().map(|(_, oid)| oid.clone()).collect();

            let resp = self
                .exchange_pdu(
                    device,
                    sock,
                    &oids_to_query,
                    retries_limit,
                    &mut recv_buf,
                    outcome,
                )
                .await?;

            if resp.varbinds.is_empty() {
                break;
            }

            // Track the furthest valid OID reached for each active column
            let mut next_active: Vec<(usize, Vec<u64>)> = Vec::with_capacity(col_count);
            let mut last_oid_per_slot: Vec<Option<Vec<u64>>> = vec![None; col_count];
            let mut slot_done: Vec<bool> = vec![false; col_count];

            for (idx, vb) in resp.varbinds.into_iter().enumerate() {
                let slot = idx % col_count;
                if slot_done[slot] {
                    continue;
                }
                let root = roots[active[slot].0];

                // Stop this column if EndOfMibView, left subtree, or non-increasing OID (agent bug guard)
                if vb.value.is_end_or_missing() || !vb.oid.starts_with(root) {
                    slot_done[slot] = true;
                    continue;
                }
                let prev_oid = last_oid_per_slot[slot]
                    .as_deref()
                    .unwrap_or(active[slot].1.as_slice());
                if vb.oid.as_slice() <= prev_oid {
                    slot_done[slot] = true;
                    continue;
                }

                if let Some((kind, if_index)) = classify_port_oid(&vb.oid) {
                    out.entry(if_index).or_default().apply(kind, &vb.value);
                }
                last_oid_per_slot[slot] = Some(vb.oid);
            }

            for (slot, (root_idx, _)) in active.into_iter().enumerate() {
                if !slot_done[slot] {
                    if let Some(last) = last_oid_per_slot[slot].take() {
                        next_active.push((root_idx, last));
                    }
                }
            }
            active = next_active;
        }

        Ok(())
    }

    async fn exchange_pdu(
        &self,
        device: &DeviceInventory,
        sock: &UdpSocket,
        oids: &[Vec<u64>],
        retries_limit: u8,
        recv_buf: &mut [u8],
        outcome: &mut DevicePollOutcome,
    ) -> Result<SnmpMessage> {
        let mut attempt = 0u8;

        loop {
            let profile = self.adaptive.snapshot(device.device_id);
            // Divide total max_repeaters across columns in this PDU so reply stays within MTU
            let per_col_rep =
                (profile.max_repeaters as usize / oids.len().max(1)).clamp(1, 32) as u16;
            let req_id = self.next_req_id();

            let pkt = match device.snmp_version {
                SnmpVersion::V1 => build_get_next(0, device.community.as_bytes(), req_id, oids)?,
                _ => build_get_bulk(device.community.as_bytes(), req_id, 0, per_col_rep, oids)?,
            };

            let pkt_timeout = profile.timeout(self.adaptive.bounds(), device.timeout_ms);
            let t0 = Instant::now();
            sock.send(&pkt).await?;
            outcome.packets_sent += 1;

            // Drain any stale/mismatched replies until matching request_id arrives or timeout expires
            let deadline = tokio::time::Instant::now() + pkt_timeout;
            let reply = loop {
                let now = tokio::time::Instant::now();
                if now >= deadline {
                    break None;
                }
                match timeout(deadline - now, sock.recv(recv_buf)).await {
                    Ok(Ok(n)) => {
                        if let Ok(msg) = decode_message(&recv_buf[..n]) {
                            if msg.pdu_type == PDU_GET_RESPONSE && msg.request_id == req_id {
                                break Some(msg);
                            }
                        }
                    }
                    Ok(Err(e)) => return Err(e.into()),
                    Err(_) => break None,
                }
            };

            match reply {
                Some(msg) => {
                    if msg.error_status_or_non_repeaters == SNMP_ERR_TOO_BIG && per_col_rep > 1 {
                        self.adaptive.on_too_big(device.device_id);
                        outcome.retries += 1;
                        if attempt < retries_limit {
                            attempt += 1;
                            continue;
                        }
                        return Err(anyhow!("SNMP tooBig even after adaptive backoff"));
                    }
                    let rtt_ms = t0.elapsed().as_secs_f64() * 1000.0;
                    self.adaptive.on_success(device.device_id, rtt_ms);
                    return Ok(msg);
                }
                None => {
                    self.adaptive.on_timeout(device.device_id);
                    if attempt < retries_limit {
                        attempt += 1;
                        outcome.retries += 1;
                        continue;
                    }
                    return Err(anyhow!(
                        "SNMP timeout after {} attempts (last timeout {}ms)",
                        attempt + 1,
                        pkt_timeout.as_millis()
                    ));
                }
            }
        }
    }
}

#[derive(Debug, Default)]
struct RawIfCounters {
    speed: Option<u64>,
    high_speed: Option<u64>,
    admin_status: Option<u64>,
    oper_status: Option<u64>,
    alias: Option<String>,
    in_octets: Option<u64>,
    out_octets: Option<u64>,
    hc_in_octets: Option<u64>,
    hc_out_octets: Option<u64>,
    in_errors: Option<u64>,
    out_errors: Option<u64>,
    in_ucast_pkts: Option<u64>,
    out_ucast_pkts: Option<u64>,
    hc_in_ucast_pkts: Option<u64>,
    hc_out_ucast_pkts: Option<u64>,
    in_nucast_pkts: Option<u64>,
    out_nucast_pkts: Option<u64>,
    in_discards: Option<u64>,
    out_discards: Option<u64>,
    in_unknown_protos: Option<u64>,
    in_multicast_pkts: Option<u64>,
    out_multicast_pkts: Option<u64>,
    hc_in_multicast_pkts: Option<u64>,
    hc_out_multicast_pkts: Option<u64>,
    in_broadcast_pkts: Option<u64>,
    out_broadcast_pkts: Option<u64>,
    hc_in_broadcast_pkts: Option<u64>,
    hc_out_broadcast_pkts: Option<u64>,
}

impl RawIfCounters {
    fn apply(&mut self, kind: PortOidKind, val: &SnmpValue) {
        match kind {
            PortOidKind::IfSpeed => self.speed = val.as_u64(),
            PortOidKind::IfHighSpeed => self.high_speed = val.as_u64(),
            PortOidKind::IfAdminStatus => self.admin_status = val.as_u64(),
            PortOidKind::IfOperStatus => self.oper_status = val.as_u64(),
            PortOidKind::IfAlias => self.alias = val.as_lossy_string(),
            PortOidKind::IfInOctets => self.in_octets = val.as_u64(),
            PortOidKind::IfOutOctets => self.out_octets = val.as_u64(),
            PortOidKind::IfHcInOctets => self.hc_in_octets = val.as_u64(),
            PortOidKind::IfHcOutOctets => self.hc_out_octets = val.as_u64(),
            PortOidKind::IfInErrors => self.in_errors = val.as_u64(),
            PortOidKind::IfOutErrors => self.out_errors = val.as_u64(),
            PortOidKind::IfInUcastPkts => self.in_ucast_pkts = val.as_u64(),
            PortOidKind::IfOutUcastPkts => self.out_ucast_pkts = val.as_u64(),
            PortOidKind::IfHcInUcastPkts => self.hc_in_ucast_pkts = val.as_u64(),
            PortOidKind::IfHcOutUcastPkts => self.hc_out_ucast_pkts = val.as_u64(),
            PortOidKind::IfInNUcastPkts => self.in_nucast_pkts = val.as_u64(),
            PortOidKind::IfOutNUcastPkts => self.out_nucast_pkts = val.as_u64(),
            PortOidKind::IfInDiscards => self.in_discards = val.as_u64(),
            PortOidKind::IfOutDiscards => self.out_discards = val.as_u64(),
            PortOidKind::IfInUnknownProtos => self.in_unknown_protos = val.as_u64(),
            PortOidKind::IfInMulticastPkts => self.in_multicast_pkts = val.as_u64(),
            PortOidKind::IfOutMulticastPkts => self.out_multicast_pkts = val.as_u64(),
            PortOidKind::IfHcInMulticastPkts => self.hc_in_multicast_pkts = val.as_u64(),
            PortOidKind::IfHcOutMulticastPkts => self.hc_out_multicast_pkts = val.as_u64(),
            PortOidKind::IfInBroadcastPkts => self.in_broadcast_pkts = val.as_u64(),
            PortOidKind::IfOutBroadcastPkts => self.out_broadcast_pkts = val.as_u64(),
            PortOidKind::IfHcInBroadcastPkts => self.hc_in_broadcast_pkts = val.as_u64(),
            PortOidKind::IfHcOutBroadcastPkts => self.hc_out_broadcast_pkts = val.as_u64(),
        }
    }
}

/// Lightweight in-process mock SNMPv2c UDP responder for integration tests and `bench-mock`.
pub mod mock {
    use super::ber::*;
    use super::oids::*;
    use std::collections::BTreeMap;
    use std::net::{IpAddr, Ipv4Addr, SocketAddr};
    use std::sync::Arc;
    use tokio::net::UdpSocket;
    use tokio::task::JoinHandle;

    pub async fn spawn_mock_agent(port_count: u64, community: &str) -> (u16, JoinHandle<()>) {
        let mut table: BTreeMap<Vec<u64>, SnmpValue> = BTreeMap::new();
        for if_idx in 1..=port_count {
            let mut ins = |base: &[u64], v: SnmpValue| {
                let mut oid = base.to_vec();
                oid.push(if_idx);
                table.insert(oid, v);
            };
            ins(IF_SPEED, SnmpValue::Gauge32(1_000_000_000));
            ins(IF_ADMIN_STATUS, SnmpValue::Integer(1));
            ins(
                IF_OPER_STATUS,
                SnmpValue::Integer(if if_idx % 10 == 0 { 2 } else { 1 }),
            );
            ins(
                IF_IN_OCTETS,
                SnmpValue::Counter32((if_idx * 100_000) as u32),
            );
            ins(
                IF_OUT_OCTETS,
                SnmpValue::Counter32((if_idx * 200_000) as u32),
            );
            ins(
                IF_IN_UCAST_PKTS,
                SnmpValue::Counter32((if_idx * 500) as u32),
            );
            ins(
                IF_OUT_UCAST_PKTS,
                SnmpValue::Counter32((if_idx * 600) as u32),
            );
            ins(
                IF_IN_NUCAST_PKTS,
                SnmpValue::Counter32((if_idx * 10) as u32),
            );
            ins(
                IF_OUT_NUCAST_PKTS,
                SnmpValue::Counter32((if_idx * 12) as u32),
            );
            ins(IF_IN_DISCARDS, SnmpValue::Counter32(0));
            ins(IF_OUT_DISCARDS, SnmpValue::Counter32(0));
            ins(IF_IN_ERRORS, SnmpValue::Counter32(if_idx as u32 % 3));
            ins(IF_OUT_ERRORS, SnmpValue::Counter32(0));
            ins(IF_IN_UNKNOWN_PROTOS, SnmpValue::Counter32(0));
            ins(
                IF_HC_IN_OCTETS,
                SnmpValue::Counter64(if_idx * 1_000_000_000),
            );
            ins(
                IF_HC_OUT_OCTETS,
                SnmpValue::Counter64(if_idx * 2_000_000_000),
            );
            ins(IF_HC_IN_UCAST_PKTS, SnmpValue::Counter64(if_idx * 50_000));
            ins(IF_HC_OUT_UCAST_PKTS, SnmpValue::Counter64(if_idx * 60_000));
            ins(IF_HC_IN_MULTICAST_PKTS, SnmpValue::Counter64(if_idx * 50));
            ins(IF_HC_IN_BROADCAST_PKTS, SnmpValue::Counter64(if_idx * 20));
            ins(IF_HC_OUT_MULTICAST_PKTS, SnmpValue::Counter64(if_idx * 40));
            ins(IF_HC_OUT_BROADCAST_PKTS, SnmpValue::Counter64(if_idx * 15));
            ins(IF_HIGH_SPEED, SnmpValue::Gauge32(10_000));
            ins(
                IF_ALIAS,
                SnmpValue::OctetString(format!("Core-Link-{if_idx:03}").into_bytes()),
            );
        }

        let table = Arc::new(table);
        let comm = community.as_bytes().to_vec();
        let sock = UdpSocket::bind(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0))
            .await
            .expect("bind mock agent");
        let port = sock.local_addr().unwrap().port();

        let handle = tokio::spawn(async move {
            let mut buf = vec![0u8; 65535];
            loop {
                let Ok((n, peer)) = sock.recv_from(&mut buf).await else {
                    break;
                };
                let Ok(req) = decode_message(&buf[..n]) else {
                    continue;
                };
                if req.community != comm {
                    continue;
                }
                let max_rep = match req.pdu_type {
                    PDU_GET_BULK_REQUEST => {
                        req.error_index_or_max_repetitions.clamp(1, 64) as usize
                    }
                    _ => 1,
                };
                let mut cursors: Vec<Vec<u64>> =
                    req.varbinds.iter().map(|v| v.oid.clone()).collect();
                let mut reply_vbs = Vec::with_capacity(cursors.len() * max_rep);

                for _rep in 0..max_rep {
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
                            None => {
                                reply_vbs.push(VarBind {
                                    oid: cur.clone(),
                                    value: SnmpValue::EndOfMibView,
                                });
                            }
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
                if let Ok(encoded) = encode_message(&resp) {
                    let _ = sock.send_to(&encoded, peer).await;
                }
            }
        });

        (port, handle)
    }
}
