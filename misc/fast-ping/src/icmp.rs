//! High-speed dual-stack async ICMPv4 / ICMPv6 Echo sweep engine.
//! Uses a single non-blocking ICMP socket per address family (`SOCK_RAW` with `CAP_NET_RAW`,
//! falling back to unprivileged `SOCK_DGRAM` ICMP when permitted by `net.ipv4.ping_group_range`).

use crate::models::{strip_ip_brackets, PingResult, PingTarget};
use anyhow::{anyhow, Result};
use dashmap::DashMap;
use socket2::{Domain, Protocol, Socket, Type};
use std::collections::HashMap;
use std::hash::Hash;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4, SocketAddrV6};
use std::sync::atomic::{AtomicU16, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tokio::io::unix::AsyncFd;
use tokio::sync::Semaphore;
use tokio::task::JoinSet;
use tracing::{debug, warn};

pub const ICMPV4_ECHO_REQUEST: u8 = 8;
pub const ICMPV4_ECHO_REPLY: u8 = 0;
pub const ICMPV6_ECHO_REQUEST: u8 = 128;
pub const ICMPV6_ECHO_REPLY: u8 = 129;

struct InflightProbe {
    dev_indices: Vec<usize>,
    sent_at: Instant,
}

type InflightMap<Ip> = Arc<DashMap<(Ip, u16), InflightProbe>>;

/// RFC 1071 16-bit one's-complement Internet Checksum.
pub fn icmp_checksum(data: &[u8]) -> u16 {
    let mut sum: u32 = 0;
    let (chunks, remainder) = data.as_chunks::<2>();
    for &[hi, lo] in chunks {
        sum += u16::from_be_bytes([hi, lo]) as u32;
    }
    if let Some(&last) = remainder.first() {
        sum += (last as u32) << 8;
    }
    while (sum >> 16) != 0 {
        sum = (sum & 0xFFFF) + (sum >> 16);
    }
    !(sum as u16)
}

/// Build an ICMPv4 Echo Request (8-byte header + 8-byte payload).
pub fn build_icmpv4_echo_request(ident: u16, seq: u16) -> [u8; 16] {
    let mut pkt = [0u8; 16];
    pkt[0] = ICMPV4_ECHO_REQUEST;
    pkt[1] = 0;
    pkt[4..6].copy_from_slice(&ident.to_be_bytes());
    pkt[6..8].copy_from_slice(&seq.to_be_bytes());
    pkt[8..16].copy_from_slice(b"LNMSPING");
    let csum = icmp_checksum(&pkt);
    pkt[2..4].copy_from_slice(&csum.to_be_bytes());
    pkt
}

/// Build an ICMPv6 Echo Request (kernel fills checksum for IPPROTO_ICMPV6).
pub fn build_icmpv6_echo_request(ident: u16, seq: u16) -> [u8; 16] {
    let mut pkt = [0u8; 16];
    pkt[0] = ICMPV6_ECHO_REQUEST;
    pkt[1] = 0;
    pkt[4..6].copy_from_slice(&ident.to_be_bytes());
    pkt[6..8].copy_from_slice(&seq.to_be_bytes());
    pkt[8..16].copy_from_slice(b"LNMSPING");
    pkt
}

/// Parse an ICMPv4 Echo Reply (`includes_ip_header = true` for `SOCK_RAW`, `false` for `SOCK_DGRAM`).
pub fn parse_icmpv4_echo_reply(buf: &[u8], includes_ip_header: bool) -> Option<(u16, u16)> {
    let icmp = if includes_ip_header {
        if buf.len() < 28 {
            return None;
        }
        let ihl = ((buf[0] & 0x0F) as usize) * 4;
        if ihl < 20 || buf.len() < ihl + 8 {
            return None;
        }
        &buf[ihl..]
    } else {
        if buf.len() < 8 {
            return None;
        }
        buf
    };

    if icmp[0] != ICMPV4_ECHO_REPLY || icmp[1] != 0 {
        return None;
    }
    let ident = u16::from_be_bytes([icmp[4], icmp[5]]);
    let seq = u16::from_be_bytes([icmp[6], icmp[7]]);
    Some((ident, seq))
}

/// Parse an ICMPv6 Echo Reply (Linux delivers ICMPv6 header directly without the IPv6 header).
pub fn parse_icmpv6_echo_reply(buf: &[u8]) -> Option<(u16, u16)> {
    if buf.len() < 8 || buf[0] != ICMPV6_ECHO_REPLY || buf[1] != 0 {
        return None;
    }
    let ident = u16::from_be_bytes([buf[4], buf[5]]);
    let seq = u16::from_be_bytes([buf[6], buf[7]]);
    Some((ident, seq))
}

/// Group target indices by unique IP so devices sharing a NAT/overwrite IP receive fan-out RTT
/// without overwriting each other in the inflight map.
pub fn group_indices_by_ip<T: Copy + Eq + Hash>(ips: &[T]) -> Vec<(T, Vec<usize>)> {
    let mut index_by_ip: HashMap<T, usize> = HashMap::with_capacity(ips.len());
    let mut groups: Vec<(T, Vec<usize>)> = Vec::with_capacity(ips.len());
    for (idx, &ip) in ips.iter().enumerate() {
        if let Some(&g_idx) = index_by_ip.get(&ip) {
            groups[g_idx].1.push(idx);
        } else {
            index_by_ip.insert(ip, groups.len());
            groups.push((ip, vec![idx]));
        }
    }
    groups
}

#[derive(Debug, Clone, Copy)]
enum SocketMode {
    Raw,
    Dgram,
}

pub struct DualStackPinger {
    concurrency: usize,
    socket_buffer_bytes: usize,
    count: u16,
    timeout: Duration,
    inter_round_delay: Duration,
    burst_pace: Duration,
    sweep_counter: AtomicU16,
}

impl DualStackPinger {
    pub fn new(
        concurrency: usize,
        socket_buffer_bytes: usize,
        count: u16,
        timeout_ms: u64,
        inter_round_delay_ms: u64,
    ) -> Self {
        Self {
            concurrency: concurrency.max(1),
            socket_buffer_bytes,
            count: count.max(1),
            timeout: Duration::from_millis(timeout_ms.max(100)),
            inter_round_delay: Duration::from_millis(inter_round_delay_ms),
            burst_pace: Duration::ZERO,
            sweep_counter: AtomicU16::new(0),
        }
    }

    pub fn with_burst_pace_ms(mut self, burst_pace_ms: u64) -> Self {
        self.burst_pace = Duration::from_millis(burst_pace_ms);
        self
    }

    fn next_ident(&self, salt: u16) -> u16 {
        let seq = self.sweep_counter.fetch_add(1, Ordering::Relaxed);
        (std::process::id() as u16) ^ salt ^ seq.wrapping_mul(0x9E37)
    }

    fn open_socket(&self, domain: Domain, proto: Protocol) -> Result<(Socket, SocketMode)> {
        let try_open = |ty: Type, mode: SocketMode| -> Result<(Socket, SocketMode)> {
            let sock = Socket::new(domain, ty, Some(proto))?;
            let _ = sock.set_recv_buffer_size(self.socket_buffer_bytes);
            let _ = sock.set_send_buffer_size(self.socket_buffer_bytes);
            sock.set_nonblocking(true)?;
            Ok((sock, mode))
        };

        match try_open(Type::RAW, SocketMode::Raw) {
            Ok(pair) => Ok(pair),
            Err(raw_err) => match try_open(Type::DGRAM, SocketMode::Dgram) {
                Ok(pair) => Ok(pair),
                Err(dgram_err) => Err(anyhow!(
                    "unable to open ICMP socket (RAW: {raw_err}; DGRAM: {dgram_err}). \
                     Grant CAP_NET_RAW (`setcap cap_net_raw+ep`) or configure `net.ipv4.ping_group_range`."
                )),
            },
        }
    }

    /// Sweep both IPv4 and IPv6 targets concurrently.
    pub async fn sweep(&self, targets: &[PingTarget]) -> Result<Vec<PingResult>> {
        let mut v4_targets: Vec<(PingTarget, Ipv4Addr)> = Vec::new();
        let mut v6_targets: Vec<(PingTarget, Ipv6Addr)> = Vec::new();
        let mut unresolved: Vec<PingTarget> = Vec::new();

        for t in targets {
            match t.target_ip {
                Some(IpAddr::V4(v4)) if t.ip_family.matches(IpAddr::V4(v4)) => {
                    v4_targets.push((t.clone(), v4))
                }
                Some(IpAddr::V6(v6)) if t.ip_family.matches(IpAddr::V6(v6)) => {
                    v6_targets.push((t.clone(), v6))
                }
                _ => unresolved.push(t.clone()),
            }
        }

        if !unresolved.is_empty() {
            let dns_sem = Arc::new(Semaphore::new(64));
            let mut set = JoinSet::new();
            for t in unresolved {
                let sem = Arc::clone(&dns_sem);
                set.spawn(async move {
                    let _permit = sem.acquire_owned().await.ok();
                    let host = strip_ip_brackets(&t.hostname).to_string();
                    let resolved = tokio::net::lookup_host((host.as_str(), 0))
                        .await
                        .ok()
                        .and_then(|it| it.map(|sa| sa.ip()).find(|ip| t.ip_family.matches(*ip)));
                    (t, resolved)
                });
            }
            let mut failed_dns = 0usize;
            while let Some(res) = set.join_next().await {
                if let Ok((t, ip)) = res {
                    match ip {
                        Some(IpAddr::V4(v4)) => v4_targets.push((t, v4)),
                        Some(IpAddr::V6(v6)) => v6_targets.push((t, v6)),
                        None => {
                            failed_dns += 1;
                            debug!(device = %t.hostname, family = ?t.ip_family, "skipping target with unresolved IP");
                        }
                    }
                }
            }
            if failed_dns > 0 {
                warn!(
                    unresolved = failed_dns,
                    "skipped targets whose hostname could not be resolved for requested IP family"
                );
            }
        }

        let (v4_res, v6_res) = tokio::join!(
            async {
                if v4_targets.is_empty() {
                    Ok(Vec::new())
                } else {
                    self.sweep_v4(v4_targets).await
                }
            },
            async {
                if v6_targets.is_empty() {
                    Ok(Vec::new())
                } else {
                    self.sweep_v6(v6_targets).await
                }
            }
        );

        let mut all = v4_res?;
        match v6_res {
            Ok(v6) => all.extend(v6),
            Err(e) => warn!("IPv6 ICMP sweep failed (IPv4 results preserved): {e:#}"),
        }
        Ok(all)
    }

    async fn sweep_v4(&self, targets: Vec<(PingTarget, Ipv4Addr)>) -> Result<Vec<PingResult>> {
        let (sock, mode) = self.open_socket(Domain::IPV4, Protocol::ICMPV4)?;
        let includes_ip_header = matches!(mode, SocketMode::Raw);
        // SAFETY: `sock` is exclusively owned by `AsyncFd`, non-blocking, and lives as long as `async_fd`.
        let async_fd = Arc::new(unsafe { AsyncFd::register(sock)? });

        let base_ident: u16 = self.next_ident(0x5049);
        let ips: Vec<Ipv4Addr> = targets.iter().map(|(_, ip)| *ip).collect();
        let grouped = group_indices_by_ip(&ips);
        let inflight: InflightMap<Ipv4Addr> = Arc::new(DashMap::new());
        let rtts: Arc<DashMap<usize, Vec<f64>>> = Arc::new(DashMap::new());

        let rx_fd = Arc::clone(&async_fd);
        let rx_inflight = Arc::clone(&inflight);
        let rx_rtts = Arc::clone(&rtts);
        let rx_handle = tokio::spawn(async move {
            let mut raw_buf = [std::mem::MaybeUninit::<u8>::uninit(); 1500];
            loop {
                let Ok(mut guard) = rx_fd.readable().await else {
                    break;
                };
                let mut consecutive_errs = 0u32;
                loop {
                    match rx_fd.get_ref().recv_from(&mut raw_buf) {
                        Ok((n, peer)) => {
                            consecutive_errs = 0;
                            let bytes: &[u8] = unsafe {
                                std::slice::from_raw_parts(raw_buf.as_ptr() as *const u8, n)
                            };
                            if let Some(sa) = peer.as_socket_ipv4() {
                                let src_ip = *sa.ip();
                                if let Some((ident, seq)) =
                                    parse_icmpv4_echo_reply(bytes, includes_ip_header)
                                {
                                    let ident_ok = !includes_ip_header || ident == base_ident;
                                    if ident_ok {
                                        if let Some((_, probe)) = rx_inflight.remove(&(src_ip, seq))
                                        {
                                            let rtt_ms =
                                                probe.sent_at.elapsed().as_secs_f64() * 1000.0;
                                            for idx in probe.dev_indices {
                                                rx_rtts.entry(idx).or_default().push(rtt_ms);
                                            }
                                        }
                                    }
                                }
                            }
                        }
                        Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                            guard.clear_ready();
                            break;
                        }
                        Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                        Err(e) => {
                            debug!("ICMPv4 recv error: {e}");
                            consecutive_errs += 1;
                            if consecutive_errs >= 8 {
                                tokio::task::yield_now().await;
                                break;
                            }
                        }
                    }
                }
            }
        });

        // Cap burst size to <= 512 to avoid overflowing Linux qdisc buffers (ENOBUFS / os error 105)
        let batch_yield = self.concurrency.clamp(64, 512);
        for round in 0..self.count {
            let seq = round + 1;
            let pkt = build_icmpv4_echo_request(base_ident, seq);
            let mut sent_in_batch = 0usize;
            for (ip, dev_indices) in &grouped {
                let dest = SocketAddr::V4(SocketAddrV4::new(*ip, 0));
                if let Err(e) = send_probe_nonblocking(
                    &async_fd,
                    &pkt,
                    &dest,
                    &inflight,
                    (*ip, seq),
                    dev_indices,
                )
                .await
                {
                    inflight.remove(&(*ip, seq));
                    warn!("ICMPv4 send to {ip} failed: {e}");
                }
                sent_in_batch += 1;
                if sent_in_batch >= batch_yield {
                    sent_in_batch = 0;
                    if !self.burst_pace.is_zero() {
                        tokio::time::sleep(self.burst_pace).await;
                    } else {
                        tokio::task::yield_now().await;
                    }
                }
            }
            if round + 1 < self.count && !self.inter_round_delay.is_zero() {
                tokio::time::sleep(self.inter_round_delay).await;
            }
        }

        let deadline = tokio::time::Instant::now() + self.timeout;
        while !inflight.is_empty() && tokio::time::Instant::now() < deadline {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        rx_handle.abort();

        Ok(build_results(
            targets
                .into_iter()
                .map(|(t, ip)| (t, IpAddr::V4(ip)))
                .collect(),
            rtts,
            self.count,
        ))
    }

    async fn sweep_v6(&self, targets: Vec<(PingTarget, Ipv6Addr)>) -> Result<Vec<PingResult>> {
        let (sock, mode) = self.open_socket(Domain::IPV6, Protocol::ICMPV6)?;
        let check_ident = matches!(mode, SocketMode::Raw);
        // SAFETY: `sock` is exclusively owned by `AsyncFd`, non-blocking, and lives as long as `async_fd`.
        let async_fd = Arc::new(unsafe { AsyncFd::register(sock)? });

        let base_ident: u16 = self.next_ident(0x5036);
        let ips: Vec<Ipv6Addr> = targets.iter().map(|(_, ip)| *ip).collect();
        let grouped = group_indices_by_ip(&ips);
        let inflight: InflightMap<Ipv6Addr> = Arc::new(DashMap::new());
        let rtts: Arc<DashMap<usize, Vec<f64>>> = Arc::new(DashMap::new());

        let rx_fd = Arc::clone(&async_fd);
        let rx_inflight = Arc::clone(&inflight);
        let rx_rtts = Arc::clone(&rtts);
        let rx_handle = tokio::spawn(async move {
            let mut raw_buf = [std::mem::MaybeUninit::<u8>::uninit(); 1500];
            loop {
                let Ok(mut guard) = rx_fd.readable().await else {
                    break;
                };
                let mut consecutive_errs = 0u32;
                loop {
                    match rx_fd.get_ref().recv_from(&mut raw_buf) {
                        Ok((n, peer)) => {
                            consecutive_errs = 0;
                            let bytes: &[u8] = unsafe {
                                std::slice::from_raw_parts(raw_buf.as_ptr() as *const u8, n)
                            };
                            if let Some(sa) = peer.as_socket_ipv6() {
                                let src_ip = *sa.ip();
                                if let Some((ident, seq)) = parse_icmpv6_echo_reply(bytes) {
                                    let ident_ok = !check_ident || ident == base_ident;
                                    if ident_ok {
                                        if let Some((_, probe)) = rx_inflight.remove(&(src_ip, seq))
                                        {
                                            let rtt_ms =
                                                probe.sent_at.elapsed().as_secs_f64() * 1000.0;
                                            for idx in probe.dev_indices {
                                                rx_rtts.entry(idx).or_default().push(rtt_ms);
                                            }
                                        }
                                    }
                                }
                            }
                        }
                        Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                            guard.clear_ready();
                            break;
                        }
                        Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                        Err(e) => {
                            debug!("ICMPv6 recv error: {e}");
                            consecutive_errs += 1;
                            if consecutive_errs >= 8 {
                                tokio::task::yield_now().await;
                                break;
                            }
                        }
                    }
                }
            }
        });

        // Cap burst size to <= 512 to avoid overflowing Linux qdisc buffers (ENOBUFS / os error 105)
        let batch_yield = self.concurrency.clamp(64, 512);
        for round in 0..self.count {
            let seq = round + 1;
            let pkt = build_icmpv6_echo_request(base_ident, seq);
            let mut sent_in_batch = 0usize;
            for (ip, dev_indices) in &grouped {
                let dest = SocketAddr::V6(SocketAddrV6::new(*ip, 0, 0, 0));
                if let Err(e) = send_probe_nonblocking(
                    &async_fd,
                    &pkt,
                    &dest,
                    &inflight,
                    (*ip, seq),
                    dev_indices,
                )
                .await
                {
                    inflight.remove(&(*ip, seq));
                    warn!("ICMPv6 send to {ip} failed: {e}");
                }
                sent_in_batch += 1;
                if sent_in_batch >= batch_yield {
                    sent_in_batch = 0;
                    if !self.burst_pace.is_zero() {
                        tokio::time::sleep(self.burst_pace).await;
                    } else {
                        tokio::task::yield_now().await;
                    }
                }
            }
            if round + 1 < self.count && !self.inter_round_delay.is_zero() {
                tokio::time::sleep(self.inter_round_delay).await;
            }
        }

        let deadline = tokio::time::Instant::now() + self.timeout;
        while !inflight.is_empty() && tokio::time::Instant::now() < deadline {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        rx_handle.abort();

        Ok(build_results(
            targets
                .into_iter()
                .map(|(t, ip)| (t, IpAddr::V6(ip)))
                .collect(),
            rtts,
            self.count,
        ))
    }
}

fn build_results(
    targets: Vec<(PingTarget, IpAddr)>,
    rtts: Arc<DashMap<usize, Vec<f64>>>,
    count: u16,
) -> Vec<PingResult> {
    let ts = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0);

    let mut rtt_map: HashMap<usize, Vec<f64>> = HashMap::with_capacity(targets.len());
    for entry in rtts.iter() {
        rtt_map.insert(*entry.key(), entry.value().clone());
    }

    targets
        .into_iter()
        .enumerate()
        .map(|(idx, (t, ip))| {
            let samples = rtt_map.remove(&idx).unwrap_or_default();
            let rcv = samples.len().min(count as usize) as u16;
            let loss_pct = ((count - rcv) as f64 / count as f64) * 100.0;
            let (min_ms, avg_ms, max_ms) = if samples.is_empty() {
                (None, None, None)
            } else {
                let min = samples.iter().cloned().fold(f64::INFINITY, f64::min);
                let max = samples.iter().cloned().fold(f64::NEG_INFINITY, f64::max);
                let avg = samples.iter().sum::<f64>() / samples.len() as f64;
                (Some(min), Some(avg), Some(max))
            };
            PingResult {
                device_id: t.device_id,
                hostname: t.hostname,
                target_ip: ip,
                timestamp: ts,
                xmt: count,
                rcv,
                loss_pct,
                min_ms,
                avg_ms,
                max_ms,
            }
        })
        .collect()
}

/// Wait until the socket is writable, record `sent_at` immediately before `send_to`,
/// and retry on `WouldBlock` without inflating RTT measurements with socket backpressure.
async fn send_probe_nonblocking<Ip: Copy + Eq + Hash>(
    fd: &AsyncFd<Socket>,
    pkt: &[u8],
    dest: &SocketAddr,
    inflight: &InflightMap<Ip>,
    key: (Ip, u16),
    dev_indices: &[usize],
) -> Result<()> {
    const ENOBUFS_LINUX: i32 = 105;
    const MAX_ENOBUFS_RETRIES: u8 = 6;
    let addr = socket2::SockAddr::from(*dest);
    let mut enobufs_retries: u8 = 0;
    loop {
        let mut guard = fd.writable().await?;
        inflight.insert(
            key,
            InflightProbe {
                dev_indices: dev_indices.to_vec(),
                sent_at: Instant::now(),
            },
        );
        match fd.get_ref().send_to(pkt, &addr) {
            Ok(_) => return Ok(()),
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                inflight.remove(&key);
                guard.clear_ready();
            }
            Err(e)
                if e.raw_os_error() == Some(ENOBUFS_LINUX)
                    && enobufs_retries < MAX_ENOBUFS_RETRIES =>
            {
                inflight.remove(&key);
                enobufs_retries += 1;
                tokio::time::sleep(Duration::from_millis(2 * u64::from(enobufs_retries))).await;
            }
            Err(e) => {
                inflight.remove(&key);
                return Err(e.into());
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn icmpv4_and_icmpv6_packet_roundtrip() {
        let v4 = build_icmpv4_echo_request(0x1234, 5);
        assert_eq!(icmp_checksum(&v4), 0);

        let mut raw_v4 = vec![0u8; 20 + 16];
        raw_v4[0] = 0x45;
        raw_v4[20] = ICMPV4_ECHO_REPLY;
        raw_v4[24..26].copy_from_slice(&0x1234u16.to_be_bytes());
        raw_v4[26..28].copy_from_slice(&5u16.to_be_bytes());
        assert_eq!(parse_icmpv4_echo_reply(&raw_v4, true), Some((0x1234, 5)));
        assert_eq!(
            parse_icmpv4_echo_reply(&raw_v4[20..], false),
            Some((0x1234, 5))
        );

        let v6_req = build_icmpv6_echo_request(0xABCD, 9);
        assert_eq!(v6_req[0], ICMPV6_ECHO_REQUEST);
        let mut v6_rep = v6_req;
        v6_rep[0] = ICMPV6_ECHO_REPLY;
        assert_eq!(parse_icmpv6_echo_reply(&v6_rep), Some((0xABCD, 9)));
    }

    #[test]
    fn shared_ip_grouping_preserves_all_devices() {
        let ip1 = Ipv4Addr::new(192, 0, 2, 10);
        let ip2 = Ipv4Addr::new(192, 0, 2, 20);
        let grouped = group_indices_by_ip(&[ip1, ip2, ip1]);
        assert_eq!(grouped.len(), 2);
        assert_eq!(grouped[0], (ip1, vec![0, 2]));
        assert_eq!(grouped[1], (ip2, vec![1]));
    }
}
