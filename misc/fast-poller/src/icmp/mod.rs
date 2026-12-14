//! High-speed async ICMPv4 Echo sweep engine.
//! Uses a single shared non-blocking ICMP socket (`SOCK_RAW` with CAP_NET_RAW, or
//! `SOCK_DGRAM` fallback when Linux `ping_group_range` permits) to sweep thousands
//! of devices concurrently with zero `fping` subprocess forks.

use crate::models::{DeviceInventory, PingResult};
use anyhow::{anyhow, Result};
use dashmap::DashMap;
use socket2::{Domain, Protocol, Socket, Type};
use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, SocketAddr, SocketAddrV4};
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tokio::io::unix::AsyncFd;
use tokio::sync::Semaphore;
use tracing::{debug, warn};

const ICMP_ECHO_REQUEST: u8 = 8;
const ICMP_ECHO_REPLY: u8 = 0;

/// Compute RFC 1071 16-bit one's-complement Internet Checksum.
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

/// Build an ICMPv4 Echo Request packet (8-byte header + 8-byte payload).
pub fn build_echo_request(ident: u16, seq: u16) -> [u8; 16] {
    let mut pkt = [0u8; 16];
    pkt[0] = ICMP_ECHO_REQUEST;
    pkt[1] = 0; // code
    pkt[4..6].copy_from_slice(&ident.to_be_bytes());
    pkt[6..8].copy_from_slice(&seq.to_be_bytes());
    // Magic payload marker "LNMSFAST"
    pkt[8..16].copy_from_slice(b"LNMSFAST");
    let csum = icmp_checksum(&pkt);
    pkt[2..4].copy_from_slice(&csum.to_be_bytes());
    pkt
}

/// Parse an ICMPv4 Echo Reply (handles both raw IPv4-prefixed frames and DGRAM ICMP-only frames).
pub fn parse_echo_reply(buf: &[u8], includes_ip_header: bool) -> Option<(u16, u16)> {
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

    if icmp[0] != ICMP_ECHO_REPLY || icmp[1] != 0 {
        return None;
    }
    let ident = u16::from_be_bytes([icmp[4], icmp[5]]);
    let seq = u16::from_be_bytes([icmp[6], icmp[7]]);
    Some((ident, seq))
}

#[derive(Debug, Clone, Copy)]
enum SocketMode {
    Raw,
    Dgram,
}

pub struct IcmpPinger {
    concurrency: usize,
    socket_buffer_bytes: usize,
    count: u16,
    timeout: Duration,
}

impl IcmpPinger {
    pub fn new(
        concurrency: usize,
        socket_buffer_bytes: usize,
        count: u16,
        timeout_ms: u64,
    ) -> Self {
        Self {
            concurrency,
            socket_buffer_bytes,
            count: count.max(1),
            timeout: Duration::from_millis(timeout_ms.max(100)),
        }
    }

    fn open_socket(&self) -> Result<(Socket, SocketMode)> {
        // Prefer SOCK_RAW (requires CAP_NET_RAW); fall back to unprivileged SOCK_DGRAM ICMP
        let attempt = |ty: Type, mode: SocketMode| -> Result<(Socket, SocketMode)> {
            let sock = Socket::new(Domain::IPV4, ty, Some(Protocol::ICMPV4))?;
            let _ = sock.set_recv_buffer_size(self.socket_buffer_bytes);
            let _ = sock.set_send_buffer_size(self.socket_buffer_bytes);
            sock.set_nonblocking(true)?;
            Ok((sock, mode))
        };

        match attempt(Type::RAW, SocketMode::Raw) {
            Ok(pair) => Ok(pair),
            Err(raw_err) => match attempt(Type::DGRAM, SocketMode::Dgram) {
                Ok(pair) => Ok(pair),
                Err(dgram_err) => Err(anyhow!(
                    "unable to open ICMP socket (RAW: {raw_err}; DGRAM: {dgram_err}). \
                     Grant CAP_NET_RAW (e.g., `setcap cap_net_raw+ep`) or set `net.ipv4.ping_group_range`."
                )),
            },
        }
    }

    /// Sweep all IPv4 devices concurrently over a single non-blocking ICMP socket.
    pub async fn ping_devices(&self, devices: &[Arc<DeviceInventory>]) -> Result<Vec<PingResult>> {
        let targets: Vec<(Arc<DeviceInventory>, Ipv4Addr)> = devices
            .iter()
            .filter_map(|d| match d.target_ip {
                Some(IpAddr::V4(v4)) => Some((Arc::clone(d), v4)),
                _ => None,
            })
            .collect();

        if targets.is_empty() {
            return Ok(Vec::new());
        }

        let (sock, mode) = self.open_socket()?;
        let includes_ip_header = matches!(mode, SocketMode::Raw);
        // SAFETY: `sock` is exclusively owned by `AsyncFd`, non-blocking, and lives as long as `async_fd`.
        let async_fd = Arc::new(unsafe { AsyncFd::register(sock)? });

        let base_ident: u16 = (std::process::id() as u16) ^ 0x4C4E;
        // Map (ip, seq) -> (device_index, sent_instant)
        let inflight: Arc<DashMap<(Ipv4Addr, u16), (usize, Instant)>> = Arc::new(DashMap::new());
        let rtts: Arc<DashMap<usize, Vec<f64>>> = Arc::new(DashMap::new());

        // Spawn single high-speed receiver task draining replies until cancelled
        let rx_fd = Arc::clone(&async_fd);
        let rx_inflight = Arc::clone(&inflight);
        let rx_rtts = Arc::clone(&rtts);
        let rx_handle = tokio::spawn(async move {
            let mut raw_buf = [std::mem::MaybeUninit::<u8>::uninit(); 1500];
            loop {
                let Ok(mut guard) = rx_fd.readable().await else {
                    break;
                };
                loop {
                    match rx_fd.get_ref().recv_from(&mut raw_buf) {
                        Ok((n, peer)) => {
                            let bytes: &[u8] = unsafe {
                                std::slice::from_raw_parts(raw_buf.as_ptr() as *const u8, n)
                            };
                            if let Some(sa) = peer.as_socket_ipv4() {
                                let src_ip = *sa.ip();
                                if let Some((ident, seq)) =
                                    parse_echo_reply(bytes, includes_ip_header)
                                {
                                    // In DGRAM mode kernel overwrites ident with ephemeral port; match by (src_ip, seq)
                                    let ident_ok = !includes_ip_header || ident == base_ident;
                                    if ident_ok {
                                        if let Some((_, (dev_idx, sent_at))) =
                                            rx_inflight.remove(&(src_ip, seq))
                                        {
                                            let rtt_ms = sent_at.elapsed().as_secs_f64() * 1000.0;
                                            rx_rtts.entry(dev_idx).or_default().push(rtt_ms);
                                        }
                                    }
                                }
                            }
                        }
                        Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                            guard.clear_ready();
                            break;
                        }
                        Err(e) => {
                            debug!("ICMP recv error: {e}");
                            guard.clear_ready();
                            break;
                        }
                    }
                }
            }
        });

        // Send `count` rounds paced across targets using concurrency limiter
        let sem = Arc::new(Semaphore::new(self.concurrency));
        for round in 0..self.count {
            let seq = round + 1;
            let pkt = build_echo_request(base_ident, seq);
            for (idx, (_, ip)) in targets.iter().enumerate() {
                let _permit = sem.acquire().await?;
                inflight.insert((*ip, seq), (idx, Instant::now()));
                let dest = SocketAddr::V4(SocketAddrV4::new(*ip, 0));
                if let Err(e) = send_nonblocking(&async_fd, &pkt, &dest).await {
                    warn!("ICMP send to {ip} failed: {e}");
                }
            }
            if round + 1 < self.count {
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
        }

        // Wait for stragglers up to `self.timeout` (exit early if all probes answered!)
        let deadline = tokio::time::Instant::now() + self.timeout;
        while !inflight.is_empty() && tokio::time::Instant::now() < deadline {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        rx_handle.abort();

        let ts = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs() as i64)
            .unwrap_or(0);

        let mut results = Vec::with_capacity(targets.len());
        let mut rtt_map: HashMap<usize, Vec<f64>> = HashMap::with_capacity(targets.len());
        for entry in rtts.iter() {
            rtt_map.insert(*entry.key(), entry.value().clone());
        }

        for (idx, (dev, ip)) in targets.into_iter().enumerate() {
            let samples = rtt_map.remove(&idx).unwrap_or_default();
            let rcv = samples.len().min(self.count as usize) as u16;
            let loss_pct = ((self.count - rcv) as f64 / self.count as f64) * 100.0;
            let (min_ms, avg_ms, max_ms) = if samples.is_empty() {
                (None, None, None)
            } else {
                let min = samples.iter().cloned().fold(f64::INFINITY, f64::min);
                let max = samples.iter().cloned().fold(f64::NEG_INFINITY, f64::max);
                let avg = samples.iter().sum::<f64>() / samples.len() as f64;
                (Some(min), Some(avg), Some(max))
            };
            results.push(PingResult {
                device_id: dev.device_id,
                hostname: dev.hostname.clone(),
                target_ip: IpAddr::V4(ip),
                timestamp: ts,
                xmt: self.count,
                rcv,
                loss_pct,
                min_ms,
                avg_ms,
                max_ms,
            });
        }

        Ok(results)
    }
}

async fn send_nonblocking(fd: &AsyncFd<Socket>, pkt: &[u8], dest: &SocketAddr) -> Result<()> {
    let addr = socket2::SockAddr::from(*dest);
    loop {
        let mut guard = fd.writable().await?;
        match fd.get_ref().send_to(pkt, &addr) {
            Ok(_) => return Ok(()),
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                guard.clear_ready();
            }
            Err(e) => return Err(e.into()),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn echo_request_checksum_and_reply_parse() {
        let pkt = build_echo_request(0x1234, 7);
        assert_eq!(icmp_checksum(&pkt), 0);

        // Simulate raw IPv4 header (20 bytes) + ICMP Echo Reply
        let mut frame = vec![0u8; 20 + 16];
        frame[0] = 0x45; // IPv4, IHL=5 (20 bytes)
        frame[20] = ICMP_ECHO_REPLY;
        frame[24..26].copy_from_slice(&0x1234u16.to_be_bytes());
        frame[26..28].copy_from_slice(&7u16.to_be_bytes());
        assert_eq!(parse_echo_reply(&frame, true), Some((0x1234, 7)));
        assert_eq!(parse_echo_reply(&frame[20..], false), Some((0x1234, 7)));
    }
}
