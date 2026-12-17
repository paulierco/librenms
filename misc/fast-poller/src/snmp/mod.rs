pub mod adaptive;
pub mod ber;
pub mod oids;
pub mod v3;

use crate::models::{
    adjust_available_mempools, compute_mempool_usage, compute_processor_usage, DeviceInventory,
    DevicePollOutcome, MempoolSample, PortSample, ProcessorSample, SnmpV3Credentials, SnmpVersion,
};
use adaptive::AdaptiveRegistry;
use anyhow::{anyhow, Result};
use ber::{
    build_get, build_get_bulk, build_get_next, decode_message, SnmpPdu, SnmpValue, VarBind,
    PDU_GET_BULK_REQUEST, PDU_GET_REQUEST, PDU_GET_RESPONSE, PDU_REPORT,
};
use oids::{classify_port_oid, PortOidKind, WALK_GROUPS_V1, WALK_GROUPS_V2C};
use socket2::{Domain, Protocol, Socket, Type};
use std::collections::{HashMap, HashSet};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::atomic::{AtomicI32, Ordering};
use std::sync::Arc;
use std::time::{Instant, SystemTime, UNIX_EPOCH};
use tokio::net::UdpSocket;
use tokio::sync::Semaphore;
use tokio::time::timeout;
use tracing::{debug, warn};
use v3::{
    build_v3_discovery, decode_v3_message, encode_v3_message, CachedV3Engine, V3EngineCache,
    V3EngineParams, MSG_FLAG_AUTH, USM_STATS_NOT_IN_TIME_WINDOWS, USM_STATS_UNKNOWN_ENGINE_IDS,
};

const MAX_WALK_ITERATIONS: usize = 4096;
const SNMP_ERR_TOO_BIG: i32 = 1;
const SNMP_ERR_NO_SUCH_NAME: i32 = 2;

#[derive(Debug, Clone, Copy)]
pub struct SnmpPollFeatures {
    pub poll_ports: bool,
    pub poll_processors: bool,
    pub poll_mempools: bool,
    pub max_oids_per_get: usize,
}

impl Default for SnmpPollFeatures {
    fn default() -> Self {
        Self {
            poll_ports: true,
            poll_processors: true,
            poll_mempools: true,
            max_oids_per_get: 20,
        }
    }
}

pub struct SnmpPoller {
    adaptive: Arc<AdaptiveRegistry>,
    v3_cache: Arc<V3EngineCache>,
    concurrency: usize,
    socket_buffer_bytes: usize,
    default_max_retries: u8,
    features: SnmpPollFeatures,
    req_id_gen: AtomicI32,
}

impl SnmpPoller {
    pub fn new(
        adaptive: Arc<AdaptiveRegistry>,
        concurrency: usize,
        socket_buffer_bytes: usize,
        default_max_retries: u8,
    ) -> Self {
        Self::with_features(
            adaptive,
            concurrency,
            socket_buffer_bytes,
            default_max_retries,
            SnmpPollFeatures::default(),
        )
    }

    pub fn with_features(
        adaptive: Arc<AdaptiveRegistry>,
        concurrency: usize,
        socket_buffer_bytes: usize,
        default_max_retries: u8,
        features: SnmpPollFeatures,
    ) -> Self {
        Self {
            adaptive,
            v3_cache: Arc::new(V3EngineCache::new()),
            concurrency,
            socket_buffer_bytes,
            default_max_retries,
            features,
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

    /// Poll ports (`GETBULK`/`GETNEXT`), processors (`GET`), and mempools (`GET`) on a device
    /// over SNMPv1, SNMPv2c, or SNMPv3 (USM).
    pub async fn poll_device(&self, device: &DeviceInventory) -> DevicePollOutcome {
        let started = Instant::now();
        let mut outcome = DevicePollOutcome {
            device_id: device.device_id,
            hostname: device.hostname.clone(),
            ..Default::default()
        };

        if device.snmp_version == SnmpVersion::V3 && device.snmp_v3.is_none() {
            outcome.error = Some(
                "SNMPv3 credentials unavailable (configure database.app_key if using encrypted secrets table)"
                    .to_string(),
            );
            return outcome;
        }

        let target_ip = match device.target_ip {
            Some(ip) => ip,
            None => match tokio::net::lookup_host((device.hostname.as_str(), device.snmp_port))
                .await
            {
                Ok(mut addrs) => match addrs.next() {
                    Some(sa) => sa.ip(),
                    None => {
                        outcome.error = Some(format!("DNS returned no IP for {}", device.hostname));
                        return outcome;
                    }
                },
                Err(e) => {
                    outcome.error =
                        Some(format!("DNS resolve failed for {}: {e}", device.hostname));
                    return outcome;
                }
            },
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

        let retries_limit = device.retries.unwrap_or(self.default_max_retries);
        let mut recv_buf = vec![0u8; 65535];

        // Perform RFC 3414 engine discovery once per device (cached across poll cycles)
        if let (SnmpVersion::V3, Some(creds)) = (device.snmp_version, device.snmp_v3.as_ref()) {
            if self.v3_cache.get(device.device_id, creds).is_none() {
                if let Err(e) = self
                    .discover_v3_engine(
                        device,
                        creds,
                        &sock,
                        retries_limit,
                        &mut recv_buf,
                        &mut outcome,
                    )
                    .await
                {
                    outcome.error = Some(format!("SNMPv3 engine discovery failed: {e}"));
                    outcome.elapsed_ms = started.elapsed().as_millis() as u64;
                    return outcome;
                }
            }
        }

        let ts = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs() as i64)
            .unwrap_or(0);

        // 1. Ports polling
        if self.features.poll_ports && !device.ports_by_index.is_empty() {
            let mut raw_by_ifindex: HashMap<u64, RawIfCounters> =
                HashMap::with_capacity(device.ports_by_index.len().max(16));

            let groups = match device.snmp_version {
                SnmpVersion::V1 => WALK_GROUPS_V1,
                _ => WALK_GROUPS_V2C,
            };

            let mut ports_had_error = false;
            for group in groups {
                if let Err(e) = self
                    .walk_column_group(
                        device,
                        &sock,
                        group,
                        &mut raw_by_ifindex,
                        &mut recv_buf,
                        &mut outcome,
                    )
                    .await
                {
                    ports_had_error = true;
                    debug!(
                        device = %device.hostname,
                        error = %e,
                        "column group walk ended with error"
                    );
                    if raw_by_ifindex.is_empty() {
                        outcome.error = Some(e.to_string());
                        outcome.elapsed_ms = started.elapsed().as_millis() as u64;
                        outcome.max_repeaters_used =
                            self.adaptive.snapshot(device.device_id).max_repeaters;
                        return outcome;
                    }
                }
            }

            let mut samples = Vec::with_capacity(device.ports_by_index.len());
            for (&if_index, port_inv) in &device.ports_by_index {
                let Some(raw) = raw_by_ifindex.remove(&if_index) else {
                    continue;
                };
                let (in_octets, out_octets, is_hc) = match (raw.hc_in_octets, raw.hc_out_octets) {
                    (Some(i), Some(o)) => (Some(i), Some(o), true),
                    _ => (raw.in_octets, raw.out_octets, false),
                };
                let is_hc_ucast = raw.hc_in_ucast_pkts.is_some() && raw.hc_out_ucast_pkts.is_some();
                let in_ucast = raw.hc_in_ucast_pkts.or(raw.in_ucast_pkts);
                let out_ucast = raw.hc_out_ucast_pkts.or(raw.out_ucast_pkts);
                let in_mcast = raw.hc_in_multicast_pkts.or(raw.in_multicast_pkts);
                let out_mcast = raw.hc_out_multicast_pkts.or(raw.out_multicast_pkts);
                let in_bcast = raw.hc_in_broadcast_pkts.or(raw.in_broadcast_pkts);
                let out_bcast = raw.hc_out_broadcast_pkts.or(raw.out_broadcast_pkts);

                // When ifHighSpeed == 0, only fall back to ifSpeed for valid sub-Mbps links
                let speed = match raw.high_speed {
                    Some(0) => raw.speed.filter(|&bps| bps < 1_000_000).or(Some(0)),
                    Some(mbps) => Some(mbps.saturating_mul(1_000_000)),
                    None => raw.speed,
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
                    is_hc_ucast_pkts: is_hc_ucast,
                });
            }
            outcome.ports_complete = !ports_had_error && !samples.is_empty();
            outcome.samples = samples;
        }

        // 2. Processors polling (batched numeric GET)
        if self.features.poll_processors && !device.processors.is_empty() {
            let mut unique_oids: Vec<Vec<u64>> = Vec::with_capacity(device.processors.len());
            let mut seen: HashSet<Vec<u64>> = HashSet::with_capacity(device.processors.len());
            for p in &device.processors {
                if seen.insert(p.oid.clone()) {
                    unique_oids.push(p.oid.clone());
                }
            }

            match self
                .fetch_oids_map(
                    device,
                    &sock,
                    &unique_oids,
                    retries_limit,
                    &mut recv_buf,
                    &mut outcome,
                )
                .await
            {
                Ok(values) => {
                    let mut proc_samples = Vec::with_capacity(device.processors.len());
                    for p in &device.processors {
                        let usage = values
                            .get(&p.oid)
                            .and_then(SnmpValue::as_f64)
                            .map(|raw| compute_processor_usage(raw, p.precision));
                        proc_samples.push(ProcessorSample {
                            device_id: device.device_id,
                            processor_id: p.processor_id,
                            hostname: device.hostname.clone(),
                            processor_type: p.processor_type.clone(),
                            processor_index: p.processor_index.clone(),
                            timestamp: ts,
                            usage,
                        });
                    }
                    let all_polled =
                        !proc_samples.is_empty() && proc_samples.iter().all(|s| s.usage.is_some());
                    outcome.processors_complete = device.all_processors_numeric && all_polled;
                    outcome.processor_samples = proc_samples;
                }
                Err(e) => {
                    debug!(device = %device.hostname, error = %e, "processors GET failed");
                    if outcome.samples.is_empty() && device.ports_by_index.is_empty() {
                        outcome.error = Some(e.to_string());
                        outcome.elapsed_ms = started.elapsed().as_millis() as u64;
                        return outcome;
                    }
                }
            }
        }

        // 3. Mempools polling (batched numeric GET + Linux available-memory adjustment)
        if self.features.poll_mempools && !device.mempools.is_empty() {
            let mut unique_oids: Vec<Vec<u64>> = Vec::with_capacity(device.mempools.len() * 2);
            let mut seen: HashSet<Vec<u64>> = HashSet::with_capacity(device.mempools.len() * 2);
            for m in &device.mempools {
                for oid in [&m.perc_oid, &m.used_oid, &m.free_oid, &m.total_oid]
                    .into_iter()
                    .flatten()
                {
                    if seen.insert(oid.clone()) {
                        unique_oids.push(oid.clone());
                    }
                }
            }

            if !unique_oids.is_empty() {
                match self
                    .fetch_oids_map(
                        device,
                        &sock,
                        &unique_oids,
                        retries_limit,
                        &mut recv_buf,
                        &mut outcome,
                    )
                    .await
                {
                    Ok(values) => {
                        let mut mem_samples = Vec::with_capacity(device.mempools.len());
                        for m in &device.mempools {
                            let used_raw = m
                                .used_oid
                                .as_ref()
                                .and_then(|o| values.get(o))
                                .and_then(SnmpValue::as_f64);
                            let total_raw = m
                                .total_oid
                                .as_ref()
                                .and_then(|o| values.get(o))
                                .and_then(SnmpValue::as_f64);
                            let free_raw = m
                                .free_oid
                                .as_ref()
                                .and_then(|o| values.get(o))
                                .and_then(SnmpValue::as_f64);
                            let perc_raw = m
                                .perc_oid
                                .as_ref()
                                .and_then(|o| values.get(o))
                                .and_then(SnmpValue::as_f64);

                            if let Some((total, used, free, perc)) = compute_mempool_usage(
                                used_raw,
                                total_raw,
                                free_raw,
                                perc_raw,
                                m.prev_total,
                                m.precision,
                            ) {
                                mem_samples.push(MempoolSample {
                                    device_id: device.device_id,
                                    mempool_id: m.mempool_id,
                                    hostname: device.hostname.clone(),
                                    mempool_type: m.mempool_type.clone(),
                                    mempool_class: m.mempool_class.clone(),
                                    mempool_index: m.mempool_index.clone(),
                                    timestamp: ts,
                                    used,
                                    free,
                                    total,
                                    perc,
                                });
                            }
                        }
                        adjust_available_mempools(&mut mem_samples);
                        outcome.mempools_complete = device.all_mempools_numeric
                            && mem_samples.len() == device.mempools.len();
                        outcome.mempool_samples = mem_samples;
                    }
                    Err(e) => {
                        debug!(device = %device.hostname, error = %e, "mempools GET failed");
                        if outcome.samples.is_empty()
                            && outcome.processor_samples.is_empty()
                            && device.ports_by_index.is_empty()
                            && device.processors.is_empty()
                        {
                            outcome.error = Some(e.to_string());
                            outcome.elapsed_ms = started.elapsed().as_millis() as u64;
                            return outcome;
                        }
                    }
                }
            }
        }

        outcome.elapsed_ms = started.elapsed().as_millis() as u64;
        outcome.max_repeaters_used = self.adaptive.snapshot(device.device_id).max_repeaters;
        outcome
    }

    async fn discover_v3_engine(
        &self,
        device: &DeviceInventory,
        creds: &SnmpV3Credentials,
        sock: &UdpSocket,
        retries_limit: u8,
        recv_buf: &mut [u8],
        outcome: &mut DevicePollOutcome,
    ) -> Result<CachedV3Engine> {
        let mut attempt = 0u8;
        loop {
            let profile = self.adaptive.snapshot(device.device_id);
            let pkt_timeout = profile.timeout(self.adaptive.bounds(), device.timeout_ms);
            let msg_id = self.next_req_id();
            let req_id = self.next_req_id();
            let pkt = build_v3_discovery(msg_id, req_id)?;

            let t0 = Instant::now();
            sock.send(&pkt).await?;
            outcome.packets_sent += 1;

            let deadline = tokio::time::Instant::now() + pkt_timeout;
            let discovered = loop {
                let now = tokio::time::Instant::now();
                if now >= deadline {
                    break None;
                }
                match timeout(deadline - now, sock.recv(recv_buf)).await {
                    Ok(Ok(n)) => {
                        if let Ok(dec) = decode_v3_message(&recv_buf[..n], None, &[], &[]) {
                            let is_unknown_eng = dec
                                .pdu
                                .varbinds
                                .iter()
                                .any(|vb| vb.oid.as_slice() == USM_STATS_UNKNOWN_ENGINE_IDS);
                            if dec.pdu.pdu_type == PDU_REPORT
                                && !dec.engine_id.is_empty()
                                && is_unknown_eng
                                && (dec.msg_id == msg_id || dec.pdu.request_id == req_id)
                            {
                                break Some(dec);
                            }
                        }
                    }
                    Ok(Err(e)) => return Err(e.into()),
                    Err(_) => break None,
                }
            };

            if let Some(dec) = discovered {
                let rtt_ms = t0.elapsed().as_secs_f64() * 1000.0;
                self.adaptive.on_success(device.device_id, rtt_ms);
                return Ok(self.v3_cache.upsert(
                    device.device_id,
                    dec.engine_id,
                    dec.engine_boots,
                    dec.engine_time,
                    creds,
                ));
            }

            self.adaptive.on_timeout(device.device_id);
            if attempt < retries_limit {
                attempt += 1;
                outcome.retries += 1;
                continue;
            }
            return Err(anyhow!(
                "SNMPv3 discovery timeout after {} attempts",
                attempt + 1
            ));
        }
    }

    async fn fetch_oids_map(
        &self,
        device: &DeviceInventory,
        sock: &UdpSocket,
        oids: &[Vec<u64>],
        retries_limit: u8,
        recv_buf: &mut [u8],
        outcome: &mut DevicePollOutcome,
    ) -> Result<HashMap<Vec<u64>, SnmpValue>> {
        let mut results = HashMap::with_capacity(oids.len());
        let chunk_size = self.features.max_oids_per_get.clamp(1, 64);

        for chunk in oids.chunks(chunk_size) {
            let pdu = self
                .exchange_get(device, sock, chunk, retries_limit, recv_buf, outcome)
                .await?;

            // SNMPv1 returns noSuchName (2) or tooBig (1) for the whole packet; retry per-OID
            if (pdu.error_status_or_non_repeaters == SNMP_ERR_NO_SUCH_NAME
                || pdu.error_status_or_non_repeaters == SNMP_ERR_TOO_BIG)
                && chunk.len() > 1
            {
                for single in chunk {
                    if let Ok(single_pdu) = self
                        .exchange_get(
                            device,
                            sock,
                            std::slice::from_ref(single),
                            retries_limit,
                            recv_buf,
                            outcome,
                        )
                        .await
                    {
                        if single_pdu.error_status_or_non_repeaters == 0 {
                            for vb in single_pdu.varbinds {
                                if !vb.value.is_end_or_missing() {
                                    results.insert(vb.oid, vb.value);
                                }
                            }
                        }
                    }
                }
                continue;
            }

            if pdu.error_status_or_non_repeaters == 0 {
                for vb in pdu.varbinds {
                    if !vb.value.is_end_or_missing() {
                        results.insert(vb.oid, vb.value);
                    }
                }
            }
        }

        Ok(results)
    }

    /// Multi-column parallel GETBULK / GETNEXT walker with cycle protection, SNMPv1 `noSuchName`
    /// column skipping, `tooBig` column splitting, and adaptive max-repetitions.
    async fn walk_column_group(
        &self,
        device: &DeviceInventory,
        sock: &UdpSocket,
        roots: &[&[u64]],
        out: &mut HashMap<u64, RawIfCounters>,
        recv_buf: &mut [u8],
        outcome: &mut DevicePollOutcome,
    ) -> Result<()> {
        let mut active: Vec<(usize, Vec<u64>)> = roots
            .iter()
            .enumerate()
            .map(|(i, r)| (i, r.to_vec()))
            .collect();
        let mut deferred: Vec<(usize, Vec<u64>)> = Vec::new();
        let mut local_per_col_cap: u16 = 32;

        let retries_limit = device.retries.unwrap_or(self.default_max_retries);

        for _iter in 0..MAX_WALK_ITERATIONS {
            if active.is_empty() {
                if let Some(next_col) = deferred.pop() {
                    active.push(next_col);
                } else {
                    break;
                }
            }
            let col_count = active.len();
            let oids_to_query: Vec<Vec<u64>> = active.iter().map(|(_, oid)| oid.clone()).collect();

            let resp = self
                .exchange_walk_pdu(
                    device,
                    sock,
                    &oids_to_query,
                    retries_limit,
                    &mut local_per_col_cap,
                    recv_buf,
                    outcome,
                )
                .await?;

            if resp.error_status_or_non_repeaters == SNMP_ERR_TOO_BIG {
                if active.len() > 1 {
                    // Split column batch in half when tooBig persists even at per_col_rep == 1
                    let mid = active.len() / 2;
                    let tail = active.split_off(mid);
                    deferred.extend(tail);
                    outcome.retries += 1;
                    continue;
                }
                return Err(anyhow!(
                    "SNMP tooBig even with single column and 1 repetition"
                ));
            }

            if resp.error_status_or_non_repeaters == SNMP_ERR_NO_SUCH_NAME {
                let err_idx = resp.error_index_or_max_repetitions;
                if err_idx >= 1 && (err_idx as usize) <= active.len() {
                    active.remove((err_idx as usize) - 1);
                    continue;
                }
                active.clear();
                continue;
            }

            if resp.error_status_or_non_repeaters != 0 {
                return Err(anyhow!(
                    "SNMP walk failed with error_status={} error_index={}",
                    resp.error_status_or_non_repeaters,
                    resp.error_index_or_max_repetitions
                ));
            }

            if resp.varbinds.is_empty() {
                active.clear();
                continue;
            }

            let mut next_active: Vec<(usize, Vec<u64>)> = Vec::with_capacity(col_count);
            let mut last_oid_per_slot: Vec<Option<Vec<u64>>> = vec![None; col_count];
            let mut slot_done: Vec<bool> = vec![false; col_count];

            for (idx, vb) in resp.varbinds.into_iter().enumerate() {
                let slot = idx % col_count;
                if slot_done[slot] {
                    continue;
                }
                let root = roots[active[slot].0];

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

    #[allow(clippy::too_many_arguments)]
    async fn exchange_walk_pdu(
        &self,
        device: &DeviceInventory,
        sock: &UdpSocket,
        oids: &[Vec<u64>],
        retries_limit: u8,
        local_per_col_cap: &mut u16,
        recv_buf: &mut [u8],
        outcome: &mut DevicePollOutcome,
    ) -> Result<SnmpPdu> {
        let mut attempt = 0u8;

        loop {
            let profile = self.adaptive.snapshot(device.device_id);
            let per_col_rep = ((profile.max_repeaters as usize / oids.len().max(1)).clamp(1, 32)
                as u16)
                .min((*local_per_col_cap).max(1));
            let req_id = self.next_req_id();

            let pdu = SnmpPdu {
                pdu_type: match device.snmp_version {
                    SnmpVersion::V1 => ber::PDU_GET_NEXT_REQUEST,
                    _ => PDU_GET_BULK_REQUEST,
                },
                request_id: req_id,
                error_status_or_non_repeaters: 0,
                error_index_or_max_repetitions: match device.snmp_version {
                    SnmpVersion::V1 => 0,
                    _ => per_col_rep as i32,
                },
                varbinds: oids
                    .iter()
                    .map(|o| VarBind {
                        oid: o.clone(),
                        value: SnmpValue::Null,
                    })
                    .collect(),
            };

            let resp = self
                .send_and_recv_pdu(device, sock, &pdu, retries_limit, recv_buf, outcome)
                .await?;

            if resp.error_status_or_non_repeaters == SNMP_ERR_TOO_BIG && per_col_rep > 1 {
                self.adaptive.on_too_big(device.device_id);
                *local_per_col_cap = (per_col_rep / 2).max(1);
                outcome.retries += 1;
                if attempt < retries_limit.max(4) {
                    attempt += 1;
                    continue;
                }
            }
            return Ok(resp);
        }
    }

    async fn exchange_get(
        &self,
        device: &DeviceInventory,
        sock: &UdpSocket,
        oids: &[Vec<u64>],
        retries_limit: u8,
        recv_buf: &mut [u8],
        outcome: &mut DevicePollOutcome,
    ) -> Result<SnmpPdu> {
        let req_id = self.next_req_id();
        let pdu = SnmpPdu {
            pdu_type: PDU_GET_REQUEST,
            request_id: req_id,
            error_status_or_non_repeaters: 0,
            error_index_or_max_repetitions: 0,
            varbinds: oids
                .iter()
                .map(|o| VarBind {
                    oid: o.clone(),
                    value: SnmpValue::Null,
                })
                .collect(),
        };
        self.send_and_recv_pdu(device, sock, &pdu, retries_limit, recv_buf, outcome)
            .await
    }

    async fn send_and_recv_pdu(
        &self,
        device: &DeviceInventory,
        sock: &UdpSocket,
        pdu: &SnmpPdu,
        retries_limit: u8,
        recv_buf: &mut [u8],
        outcome: &mut DevicePollOutcome,
    ) -> Result<SnmpPdu> {
        let mut attempt = 0u8;
        let mut time_resynced = false;

        loop {
            let profile = self.adaptive.snapshot(device.device_id);
            let pkt_timeout = profile.timeout(self.adaptive.bounds(), device.timeout_ms);
            let msg_id = self.next_req_id();

            let pkt = match device.snmp_version {
                SnmpVersion::V1 => match pdu.pdu_type {
                    PDU_GET_REQUEST => {
                        let oids: Vec<Vec<u64>> =
                            pdu.varbinds.iter().map(|v| v.oid.clone()).collect();
                        build_get(0, device.community.as_bytes(), pdu.request_id, &oids)?
                    }
                    _ => {
                        let oids: Vec<Vec<u64>> =
                            pdu.varbinds.iter().map(|v| v.oid.clone()).collect();
                        build_get_next(0, device.community.as_bytes(), pdu.request_id, &oids)?
                    }
                },
                SnmpVersion::V2c => match pdu.pdu_type {
                    PDU_GET_REQUEST => {
                        let oids: Vec<Vec<u64>> =
                            pdu.varbinds.iter().map(|v| v.oid.clone()).collect();
                        build_get(1, device.community.as_bytes(), pdu.request_id, &oids)?
                    }
                    _ => {
                        let oids: Vec<Vec<u64>> =
                            pdu.varbinds.iter().map(|v| v.oid.clone()).collect();
                        build_get_bulk(
                            device.community.as_bytes(),
                            pdu.request_id,
                            pdu.error_status_or_non_repeaters as u16,
                            pdu.error_index_or_max_repetitions as u16,
                            &oids,
                        )?
                    }
                },
                SnmpVersion::V3 => {
                    let creds = device
                        .snmp_v3
                        .as_ref()
                        .ok_or_else(|| anyhow!("missing SNMPv3 credentials"))?;
                    let eng = match self.v3_cache.get(device.device_id, creds) {
                        Some(e) => e,
                        None => {
                            self.discover_v3_engine(
                                device,
                                creds,
                                sock,
                                retries_limit,
                                recv_buf,
                                outcome,
                            )
                            .await?
                        }
                    };
                    let params = V3EngineParams {
                        engine_id: eng.engine_id.clone(),
                        engine_boots: eng.engine_boots,
                        engine_time: eng.current_engine_time(),
                    };
                    encode_v3_message(
                        msg_id,
                        true,
                        &params,
                        creds,
                        &eng.auth_kul,
                        &eng.priv_kul,
                        self.v3_cache.next_salt(),
                        pdu,
                    )?
                }
            };

            let t0 = Instant::now();
            sock.send(&pkt).await?;
            outcome.packets_sent += 1;

            let deadline = tokio::time::Instant::now() + pkt_timeout;
            let mut got_report_resync = false;

            let reply: Option<SnmpPdu> = loop {
                let now = tokio::time::Instant::now();
                if now >= deadline {
                    break None;
                }
                match timeout(deadline - now, sock.recv(recv_buf)).await {
                    Ok(Ok(n)) => match device.snmp_version {
                        SnmpVersion::V1 | SnmpVersion::V2c => {
                            if let Ok(msg) = decode_message(&recv_buf[..n]) {
                                if msg.pdu_type == PDU_GET_RESPONSE
                                    && msg.request_id == pdu.request_id
                                {
                                    break Some(SnmpPdu {
                                        pdu_type: msg.pdu_type,
                                        request_id: msg.request_id,
                                        error_status_or_non_repeaters: msg
                                            .error_status_or_non_repeaters,
                                        error_index_or_max_repetitions: msg
                                            .error_index_or_max_repetitions,
                                        varbinds: msg.varbinds,
                                    });
                                }
                            }
                        }
                        SnmpVersion::V3 => {
                            let creds = device.snmp_v3.as_ref().unwrap();
                            let Some(eng) = self.v3_cache.get(device.device_id, creds) else {
                                break None;
                            };
                            match decode_v3_message(
                                &recv_buf[..n],
                                Some(creds),
                                &eng.auth_kul,
                                &eng.priv_kul,
                            ) {
                                Ok(dec) => {
                                    if dec.msg_id != msg_id && dec.pdu.request_id != pdu.request_id
                                    {
                                        continue;
                                    }
                                    if dec.pdu.pdu_type == PDU_GET_RESPONSE {
                                        // Authenticated/verified response: safe to refresh cached boots/time
                                        if !dec.engine_id.is_empty() {
                                            self.v3_cache.upsert(
                                                device.device_id,
                                                dec.engine_id.clone(),
                                                dec.engine_boots,
                                                dec.engine_time,
                                                creds,
                                            );
                                        }
                                        break Some(dec.pdu);
                                    }
                                    if dec.pdu.pdu_type == PDU_REPORT {
                                        let has_auth = (dec.msg_flags & MSG_FLAG_AUTH) != 0;
                                        let is_not_in_time = dec.pdu.varbinds.iter().any(|vb| {
                                            vb.oid.as_slice() == USM_STATS_NOT_IN_TIME_WINDOWS
                                        });
                                        let is_unknown_eng = dec.pdu.varbinds.iter().any(|vb| {
                                            vb.oid.as_slice() == USM_STATS_UNKNOWN_ENGINE_IDS
                                        });

                                        // RFC 3414: NotInTimeWindows MUST be authenticated when auth is configured;
                                        // UnknownEngineIDs is only accepted unauthenticated when engine_id actually changed.
                                        let allow_resync = if is_not_in_time {
                                            has_auth || !creds.auth_level.requires_auth()
                                        } else if is_unknown_eng {
                                            !dec.engine_id.is_empty()
                                                && dec.engine_id != eng.engine_id
                                        } else {
                                            false
                                        };

                                        if !allow_resync {
                                            if creds.auth_level.requires_auth() && !has_auth {
                                                debug!(
                                                    device = %device.hostname,
                                                    "ignoring unauthenticated SNMPv3 Report PDU"
                                                );
                                                continue;
                                            }
                                            return Err(anyhow!(
                                                "SNMPv3 agent returned USM Report PDU (check credentials/engine time)"
                                            ));
                                        }

                                        if !time_resynced && !dec.engine_id.is_empty() {
                                            self.v3_cache.upsert(
                                                device.device_id,
                                                dec.engine_id.clone(),
                                                dec.engine_boots,
                                                dec.engine_time,
                                                creds,
                                            );
                                            time_resynced = true;
                                            got_report_resync = true;
                                            break None;
                                        }
                                        return Err(anyhow!(
                                            "SNMPv3 agent returned USM Report PDU after resync"
                                        ));
                                    }
                                }
                                Err(e) => {
                                    debug!(device = %device.hostname, error = %e, "ignoring invalid/unauthenticated SNMPv3 reply");
                                }
                            }
                        }
                    },
                    Ok(Err(e)) => return Err(e.into()),
                    Err(_) => break None,
                }
            };

            if got_report_resync {
                outcome.retries += 1;
                continue;
            }

            match reply {
                Some(resp) => {
                    let rtt_ms = t0.elapsed().as_secs_f64() * 1000.0;
                    self.adaptive.on_success(device.device_id, rtt_ms);
                    return Ok(resp);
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

/// Lightweight in-process mock SNMPv2c & SNMPv3 UDP responders for integration tests and `bench-mock`.
pub mod mock {
    use super::ber::*;
    use super::oids::*;
    use super::v3::*;
    use crate::models::SnmpV3Credentials;
    use std::collections::BTreeMap;
    use std::net::{IpAddr, Ipv4Addr, SocketAddr};
    use std::sync::Arc;
    use tokio::net::UdpSocket;
    use tokio::task::JoinHandle;

    fn build_mock_mib(port_count: u64) -> BTreeMap<Vec<u64>, SnmpValue> {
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

        // Standard HOST-RESOURCES-MIB hrProcessorLoad (1.3.6.1.2.1.25.3.3.1.2.*)
        table.insert(
            vec![1, 3, 6, 1, 2, 1, 25, 3, 3, 1, 2, 1],
            SnmpValue::Integer(37),
        );
        table.insert(
            vec![1, 3, 6, 1, 2, 1, 25, 3, 3, 1, 2, 2],
            SnmpValue::Integer(63),
        );

        // Standard HOST-RESOURCES-MIB hrStorageSize/Used (1.3.6.1.2.1.25.2.3.1.{5,6}.*)
        // Index 1 = system (8 GiB total, 5 GiB raw used), 2 = buffers (1 GiB), 3 = cached (1 GiB)
        table.insert(
            vec![1, 3, 6, 1, 2, 1, 25, 2, 3, 1, 5, 1],
            SnmpValue::Integer(8_388_608),
        );
        table.insert(
            vec![1, 3, 6, 1, 2, 1, 25, 2, 3, 1, 6, 1],
            SnmpValue::Integer(5_242_880),
        );
        table.insert(
            vec![1, 3, 6, 1, 2, 1, 25, 2, 3, 1, 5, 2],
            SnmpValue::Integer(8_388_608),
        );
        table.insert(
            vec![1, 3, 6, 1, 2, 1, 25, 2, 3, 1, 6, 2],
            SnmpValue::Integer(1_048_576),
        );
        table.insert(
            vec![1, 3, 6, 1, 2, 1, 25, 2, 3, 1, 5, 3],
            SnmpValue::Integer(8_388_608),
        );
        table.insert(
            vec![1, 3, 6, 1, 2, 1, 25, 2, 3, 1, 6, 3],
            SnmpValue::Integer(1_048_576),
        );

        table
    }

    fn answer_pdu(table: &BTreeMap<Vec<u64>, SnmpValue>, req: &SnmpPdu) -> SnmpPdu {
        if req.pdu_type == PDU_GET_REQUEST {
            let reply_vbs = req
                .varbinds
                .iter()
                .map(|vb| match table.get(&vb.oid) {
                    Some(v) => VarBind {
                        oid: vb.oid.clone(),
                        value: v.clone(),
                    },
                    None => VarBind {
                        oid: vb.oid.clone(),
                        value: SnmpValue::NoSuchInstance,
                    },
                })
                .collect();
            return SnmpPdu {
                pdu_type: PDU_GET_RESPONSE,
                request_id: req.request_id,
                error_status_or_non_repeaters: 0,
                error_index_or_max_repetitions: 0,
                varbinds: reply_vbs,
            };
        }

        let max_rep = match req.pdu_type {
            PDU_GET_BULK_REQUEST => req.error_index_or_max_repetitions.clamp(1, 64) as usize,
            _ => 1,
        };
        let mut cursors: Vec<Vec<u64>> = req.varbinds.iter().map(|v| v.oid.clone()).collect();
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

        SnmpPdu {
            pdu_type: PDU_GET_RESPONSE,
            request_id: req.request_id,
            error_status_or_non_repeaters: 0,
            error_index_or_max_repetitions: 0,
            varbinds: reply_vbs,
        }
    }

    pub async fn spawn_mock_agent(port_count: u64, community: &str) -> (u16, JoinHandle<()>) {
        let table = Arc::new(build_mock_mib(port_count));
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
                let pdu = SnmpPdu {
                    pdu_type: req.pdu_type,
                    request_id: req.request_id,
                    error_status_or_non_repeaters: req.error_status_or_non_repeaters,
                    error_index_or_max_repetitions: req.error_index_or_max_repetitions,
                    varbinds: req.varbinds,
                };
                let resp_pdu = answer_pdu(&table, &pdu);
                let resp = SnmpMessage {
                    version: req.version,
                    community: req.community,
                    pdu_type: resp_pdu.pdu_type,
                    request_id: resp_pdu.request_id,
                    error_status_or_non_repeaters: resp_pdu.error_status_or_non_repeaters,
                    error_index_or_max_repetitions: resp_pdu.error_index_or_max_repetitions,
                    varbinds: resp_pdu.varbinds,
                };
                if let Ok(encoded) = encode_message(&resp) {
                    let _ = sock.send_to(&encoded, peer).await;
                }
            }
        });

        (port, handle)
    }

    /// Spawn a real in-process SNMPv3 USM UDP responder (supports engine discovery + authPriv).
    pub async fn spawn_mock_v3_agent(
        port_count: u64,
        creds: SnmpV3Credentials,
        engine_id: Vec<u8>,
    ) -> (u16, JoinHandle<()>) {
        let table = Arc::new(build_mock_mib(port_count));
        let auth_kul = if creds.auth_level.requires_auth() {
            localize_key(creds.auth_algo, creds.auth_pass.as_bytes(), &engine_id)
        } else {
            Vec::new()
        };
        let priv_kul = if creds.auth_level.requires_priv() {
            derive_priv_key(
                creds.auth_algo,
                creds.priv_algo,
                creds.priv_pass.as_bytes(),
                &engine_id,
            )
        } else {
            Vec::new()
        };

        let sock = UdpSocket::bind(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0))
            .await
            .expect("bind mock v3 agent");
        let port = sock.local_addr().unwrap().port();

        let handle = tokio::spawn(async move {
            let mut buf = vec![0u8; 65535];
            let mut salt = 1u64;
            let engine_boots = 3i32;
            let engine_time = 42_000i32;

            loop {
                let Ok((n, peer)) = sock.recv_from(&mut buf).await else {
                    break;
                };
                // Unauthenticated engine discovery probe
                if let Ok(probe) = decode_v3_message(&buf[..n], None, &[], &[]) {
                    if probe.engine_id.is_empty() {
                        let report_pdu = SnmpPdu {
                            pdu_type: PDU_REPORT,
                            request_id: probe.pdu.request_id,
                            error_status_or_non_repeaters: 0,
                            error_index_or_max_repetitions: 0,
                            varbinds: vec![VarBind {
                                oid: USM_STATS_UNKNOWN_ENGINE_IDS.to_vec(),
                                value: SnmpValue::Counter32(1),
                            }],
                        };
                        let no_auth = SnmpV3Credentials {
                            username: String::new(),
                            auth_level: crate::models::SnmpV3AuthLevel::NoAuthNoPriv,
                            auth_algo: creds.auth_algo,
                            auth_pass: String::new(),
                            priv_algo: creds.priv_algo,
                            priv_pass: String::new(),
                            context_name: String::new(),
                        };
                        if let Ok(encoded) = encode_v3_message(
                            probe.msg_id,
                            false,
                            &V3EngineParams {
                                engine_id: engine_id.clone(),
                                engine_boots,
                                engine_time,
                            },
                            &no_auth,
                            &[],
                            &[],
                            0,
                            &report_pdu,
                        ) {
                            let _ = sock.send_to(&encoded, peer).await;
                        }
                        continue;
                    }
                }

                // Authenticated / encrypted SNMPv3 request
                let Ok(req) = decode_v3_message(&buf[..n], Some(&creds), &auth_kul, &priv_kul)
                else {
                    continue;
                };
                if req.username != creds.username || req.engine_id != engine_id {
                    continue;
                }
                let resp_pdu = answer_pdu(&table, &req.pdu);
                salt = salt.wrapping_add(1);
                if let Ok(encoded) = encode_v3_message(
                    req.msg_id,
                    false,
                    &V3EngineParams {
                        engine_id: engine_id.clone(),
                        engine_boots,
                        engine_time,
                    },
                    &creds,
                    &auth_kul,
                    &priv_kul,
                    salt,
                    &resp_pdu,
                ) {
                    let _ = sock.send_to(&encoded, peer).await;
                }
            }
        });

        (port, handle)
    }
}
