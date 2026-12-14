use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SnmpVersion {
    V1,
    V2c,
    V3,
}

impl SnmpVersion {
    pub fn from_librenms(ver: &str) -> Self {
        match ver.trim().to_ascii_lowercase().as_str() {
            "v1" | "1" => Self::V1,
            "v3" | "3" => Self::V3,
            _ => Self::V2c,
        }
    }
}

#[derive(Debug, Clone)]
pub struct DeviceInventory {
    pub device_id: u32,
    pub hostname: String,
    pub target_ip: Option<IpAddr>,
    pub snmp_version: SnmpVersion,
    pub community: String,
    pub snmp_port: u16,
    pub timeout_ms: Option<u64>,
    pub retries: Option<u8>,
    pub poller_group: i32,
    /// Map of ifIndex -> PortInventory for O(1) join with SNMP walk results
    pub ports_by_index: HashMap<u64, PortInventory>,
}

impl DeviceInventory {
    /// Decode LibreNMS `devices.ip` (VARBINARY(16)) or `overwrite_ip` string into an `IpAddr`.
    pub fn resolve_ip(
        overwrite_ip: Option<&str>,
        raw_ip: Option<&[u8]>,
        hostname: &str,
    ) -> Option<IpAddr> {
        if let Some(ov) = overwrite_ip {
            let trimmed = ov.trim();
            if !trimmed.is_empty() {
                if let Ok(ip) = trimmed.parse::<IpAddr>() {
                    return Some(ip);
                }
            }
        }
        if let Some(bytes) = raw_ip {
            match bytes.len() {
                4 => {
                    let octets: [u8; 4] = bytes.try_into().ok()?;
                    return Some(IpAddr::V4(Ipv4Addr::from(octets)));
                }
                16 => {
                    let octets: [u8; 16] = bytes.try_into().ok()?;
                    let v6 = Ipv6Addr::from(octets);
                    if let Some(v4) = v6.to_ipv4_mapped() {
                        return Some(IpAddr::V4(v4));
                    }
                    return Some(IpAddr::V6(v6));
                }
                _ => {}
            }
        }
        hostname.trim().parse::<IpAddr>().ok()
    }
}

#[derive(Debug, Clone)]
pub struct PortInventory {
    pub port_id: u32,
    pub device_id: u32,
    pub if_index: u64,
    pub if_name: Option<String>,
    pub if_descr: Option<String>,
    pub if_alias: Option<String>,
    pub if_oper_status: Option<String>,
    pub if_admin_status: Option<String>,
    pub if_speed: Option<u64>,
}

/// Raw polled counters & status for a single interface (maps directly to LibreNMS 15-DS port RRD).
#[derive(Debug, Clone, Default)]
pub struct PortSample {
    pub device_id: u32,
    pub port_id: u32,
    pub hostname: String,
    pub if_index: u64,
    pub if_name: String,
    pub timestamp: i64,

    // Metadata / status
    pub if_oper_status: Option<String>,
    pub if_admin_status: Option<String>,
    pub if_speed: Option<u64>,
    pub if_alias: Option<String>,

    // 15 RRD datasets (prefers 64-bit HC counters when present, falls back to 32-bit)
    pub in_octets: Option<u64>,
    pub out_octets: Option<u64>,
    pub in_errors: Option<u64>,
    pub out_errors: Option<u64>,
    pub in_ucast_pkts: Option<u64>,
    pub out_ucast_pkts: Option<u64>,
    pub in_nucast_pkts: Option<u64>,
    pub out_nucast_pkts: Option<u64>,
    pub in_discards: Option<u64>,
    pub out_discards: Option<u64>,
    pub in_unknown_protos: Option<u64>,
    pub in_broadcast_pkts: Option<u64>,
    pub out_broadcast_pkts: Option<u64>,
    pub in_multicast_pkts: Option<u64>,
    pub out_multicast_pkts: Option<u64>,

    // Track whether 64-bit HC counters were used (for wrap-safe delta math)
    pub is_hc_octets: bool,
}

impl PortSample {
    /// Convert IF-MIB integer status enum into LibreNMS's canonical string value.
    pub fn if_status_str(code: u64) -> &'static str {
        match code {
            1 => "up",
            2 => "down",
            3 => "testing",
            4 => "unknown",
            5 => "dormant",
            6 => "notPresent",
            7 => "lowerLayerDown",
            _ => "unknown",
        }
    }

    /// Format the 15-field RRD update tuple matching LibreNMS's `port-id{id}.rrd` DS order.
    pub fn to_rrd_values(&self) -> String {
        fn fmt(v: Option<u64>) -> String {
            match v {
                Some(n) => n.to_string(),
                None => "U".to_string(),
            }
        }
        format!(
            "{}:{}:{}:{}:{}:{}:{}:{}:{}:{}:{}:{}:{}:{}:{}:{}",
            self.timestamp,
            fmt(self.in_octets),
            fmt(self.out_octets),
            fmt(self.in_errors),
            fmt(self.out_errors),
            fmt(self.in_ucast_pkts),
            fmt(self.out_ucast_pkts),
            fmt(self.in_nucast_pkts),
            fmt(self.out_nucast_pkts),
            fmt(self.in_discards),
            fmt(self.out_discards),
            fmt(self.in_unknown_protos),
            fmt(self.in_broadcast_pkts),
            fmt(self.out_broadcast_pkts),
            fmt(self.in_multicast_pkts),
            fmt(self.out_multicast_pkts),
        )
    }
}

/// Previous port sample cached in RAM to compute deltas and detect dirty metadata.
#[derive(Debug, Clone)]
pub struct CachedPortState {
    pub timestamp: i64,
    pub if_oper_status: Option<String>,
    pub if_admin_status: Option<String>,
    pub if_speed: Option<u64>,
    pub if_alias: Option<String>,
    pub in_octets: Option<u64>,
    pub out_octets: Option<u64>,
    pub in_errors: Option<u64>,
    pub out_errors: Option<u64>,
    pub in_ucast_pkts: Option<u64>,
    pub out_ucast_pkts: Option<u64>,
    pub in_discards: Option<u64>,
    pub out_discards: Option<u64>,
}

/// Dirty row ready for batched multi-row SQL upsert into LibreNMS `ports`.
#[derive(Debug, Clone)]
pub struct DirtyPortUpdate {
    pub port_id: u32,
    pub timestamp: u32,
    pub prev_timestamp: Option<u32>,
    pub poll_period: Option<u32>,
    pub metadata_changed: bool,
    pub if_oper_status: Option<String>,
    pub if_oper_status_prev: Option<String>,
    pub if_admin_status: Option<String>,
    pub if_admin_status_prev: Option<String>,
    pub if_speed: Option<u64>,
    pub if_speed_prev: Option<u64>,
    pub if_alias: Option<String>,
    pub in_octets: Option<u64>,
    pub in_octets_prev: Option<u64>,
    pub in_octets_delta: Option<u64>,
    pub in_octets_rate: Option<u64>,
    pub out_octets: Option<u64>,
    pub out_octets_prev: Option<u64>,
    pub out_octets_delta: Option<u64>,
    pub out_octets_rate: Option<u64>,
    pub in_errors: Option<u64>,
    pub in_errors_prev: Option<u64>,
    pub in_errors_delta: Option<u64>,
    pub in_errors_rate: Option<u64>,
    pub out_errors: Option<u64>,
    pub out_errors_prev: Option<u64>,
    pub out_errors_delta: Option<u64>,
    pub out_errors_rate: Option<u64>,
    pub in_ucast_pkts: Option<u64>,
    pub in_ucast_pkts_prev: Option<u64>,
    pub in_ucast_pkts_delta: Option<u64>,
    pub in_ucast_pkts_rate: Option<u64>,
    pub out_ucast_pkts: Option<u64>,
    pub out_ucast_pkts_prev: Option<u64>,
    pub out_ucast_pkts_delta: Option<u64>,
    pub out_ucast_pkts_rate: Option<u64>,
    pub in_discards: Option<u64>,
    pub out_discards: Option<u64>,
}

/// Compute counter delta safely across 32-bit or 64-bit wraps (returns None on likely reboot/reset).
pub fn counter_delta(prev: Option<u64>, curr: Option<u64>, is_64bit: bool) -> Option<u64> {
    let (p, c) = (prev?, curr?);
    if c >= p {
        Some(c - p)
    } else if !is_64bit && p <= u32::MAX as u64 && c <= u32::MAX as u64 {
        // 32-bit counter wrap
        let wrapped = (u32::MAX as u64 - p) + 1 + c;
        // Sanity guard against counter reset appearing as huge wrap (> 50% of 32-bit space in 1 cycle)
        if wrapped < (u32::MAX as u64 / 2) {
            Some(wrapped)
        } else {
            None
        }
    } else {
        // 64-bit counter drop => device/counter reset
        None
    }
}

pub fn compute_dirty_update(
    prev: Option<&CachedPortState>,
    sample: &PortSample,
) -> (DirtyPortUpdate, CachedPortState) {
    let curr_ts = sample.timestamp.max(0) as u32;
    let prev_ts = prev.map(|p| p.timestamp.max(0) as u32);
    let period = prev_ts
        .and_then(|pt| curr_ts.checked_sub(pt))
        .filter(|&d| d > 0);

    let metadata_changed = match prev {
        None => true,
        Some(p) => {
            p.if_oper_status != sample.if_oper_status
                || p.if_admin_status != sample.if_admin_status
                || p.if_speed != sample.if_speed
                || p.if_alias != sample.if_alias
        }
    };

    let rate = |delta: Option<u64>| -> Option<u64> {
        let d = delta?;
        let secs = period? as u64;
        Some(d / secs)
    };

    let in_oct_d = counter_delta(
        prev.and_then(|p| p.in_octets),
        sample.in_octets,
        sample.is_hc_octets,
    );
    let out_oct_d = counter_delta(
        prev.and_then(|p| p.out_octets),
        sample.out_octets,
        sample.is_hc_octets,
    );
    let in_err_d = counter_delta(prev.and_then(|p| p.in_errors), sample.in_errors, false);
    let out_err_d = counter_delta(prev.and_then(|p| p.out_errors), sample.out_errors, false);
    let in_uc_d = counter_delta(
        prev.and_then(|p| p.in_ucast_pkts),
        sample.in_ucast_pkts,
        sample.is_hc_octets,
    );
    let out_uc_d = counter_delta(
        prev.and_then(|p| p.out_ucast_pkts),
        sample.out_ucast_pkts,
        sample.is_hc_octets,
    );

    let update = DirtyPortUpdate {
        port_id: sample.port_id,
        timestamp: curr_ts,
        prev_timestamp: prev_ts,
        poll_period: period,
        metadata_changed,
        if_oper_status: sample.if_oper_status.clone(),
        if_oper_status_prev: prev.and_then(|p| p.if_oper_status.clone()),
        if_admin_status: sample.if_admin_status.clone(),
        if_admin_status_prev: prev.and_then(|p| p.if_admin_status.clone()),
        if_speed: sample.if_speed,
        if_speed_prev: prev.and_then(|p| p.if_speed),
        if_alias: sample.if_alias.clone(),
        in_octets: sample.in_octets,
        in_octets_prev: prev.and_then(|p| p.in_octets),
        in_octets_delta: in_oct_d,
        in_octets_rate: rate(in_oct_d),
        out_octets: sample.out_octets,
        out_octets_prev: prev.and_then(|p| p.out_octets),
        out_octets_delta: out_oct_d,
        out_octets_rate: rate(out_oct_d),
        in_errors: sample.in_errors,
        in_errors_prev: prev.and_then(|p| p.in_errors),
        in_errors_delta: in_err_d,
        in_errors_rate: rate(in_err_d),
        out_errors: sample.out_errors,
        out_errors_prev: prev.and_then(|p| p.out_errors),
        out_errors_delta: out_err_d,
        out_errors_rate: rate(out_err_d),
        in_ucast_pkts: sample.in_ucast_pkts,
        in_ucast_pkts_prev: prev.and_then(|p| p.in_ucast_pkts),
        in_ucast_pkts_delta: in_uc_d,
        in_ucast_pkts_rate: rate(in_uc_d),
        out_ucast_pkts: sample.out_ucast_pkts,
        out_ucast_pkts_prev: prev.and_then(|p| p.out_ucast_pkts),
        out_ucast_pkts_delta: out_uc_d,
        out_ucast_pkts_rate: rate(out_uc_d),
        in_discards: sample.in_discards,
        out_discards: sample.out_discards,
    };

    let next_state = CachedPortState {
        timestamp: sample.timestamp,
        if_oper_status: sample.if_oper_status.clone(),
        if_admin_status: sample.if_admin_status.clone(),
        if_speed: sample.if_speed,
        if_alias: sample.if_alias.clone(),
        in_octets: sample.in_octets,
        out_octets: sample.out_octets,
        in_errors: sample.in_errors,
        out_errors: sample.out_errors,
        in_ucast_pkts: sample.in_ucast_pkts,
        out_ucast_pkts: sample.out_ucast_pkts,
        in_discards: sample.in_discards,
        out_discards: sample.out_discards,
    };

    (update, next_state)
}

#[derive(Debug, Clone)]
pub struct PingResult {
    pub device_id: u32,
    pub hostname: String,
    pub target_ip: IpAddr,
    pub timestamp: i64,
    pub xmt: u16,
    pub rcv: u16,
    pub loss_pct: f64,
    pub min_ms: Option<f64>,
    pub avg_ms: Option<f64>,
    pub max_ms: Option<f64>,
}

impl PingResult {
    pub fn is_up(&self) -> bool {
        self.rcv > 0
    }

    /// Format LibreNMS `icmp-perf.rrd` values: `ts:avg:xmt:rcv:min:max`
    pub fn to_rrd_values(&self) -> String {
        fn opt_f(v: Option<f64>) -> String {
            match v {
                Some(n) => format!("{:.3}", n),
                None => "U".to_string(),
            }
        }
        format!(
            "{}:{}:{}:{}:{}:{}",
            self.timestamp,
            opt_f(self.avg_ms),
            self.xmt,
            self.rcv,
            opt_f(self.min_ms),
            opt_f(self.max_ms)
        )
    }
}

#[derive(Debug, Clone, Default)]
pub struct DevicePollOutcome {
    pub device_id: u32,
    pub hostname: String,
    pub samples: Vec<PortSample>,
    pub packets_sent: u32,
    pub retries: u32,
    pub elapsed_ms: u64,
    pub max_repeaters_used: u16,
    pub error: Option<String>,
}
