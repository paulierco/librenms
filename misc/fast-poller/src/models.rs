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

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SnmpV3AuthLevel {
    NoAuthNoPriv,
    AuthNoPriv,
    AuthPriv,
}

impl SnmpV3AuthLevel {
    pub fn from_librenms(level: &str) -> Self {
        match level.trim().to_ascii_lowercase().as_str() {
            "authpriv" | "ap" => Self::AuthPriv,
            "authnopriv" | "anp" => Self::AuthNoPriv,
            _ => Self::NoAuthNoPriv,
        }
    }

    pub fn requires_auth(self) -> bool {
        matches!(self, Self::AuthNoPriv | Self::AuthPriv)
    }

    pub fn requires_priv(self) -> bool {
        matches!(self, Self::AuthPriv)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SnmpV3AuthAlgo {
    Md5,
    Sha1,
    Sha224,
    Sha256,
    Sha384,
    Sha512,
}

impl SnmpV3AuthAlgo {
    pub fn from_librenms(algo: &str) -> Self {
        match algo.trim().to_ascii_uppercase().replace('-', "").as_str() {
            "SHA" | "SHA1" => Self::Sha1,
            "SHA224" => Self::Sha224,
            "SHA256" => Self::Sha256,
            "SHA384" => Self::Sha384,
            "SHA512" => Self::Sha512,
            _ => Self::Md5,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SnmpV3PrivAlgo {
    Des,
    Aes128,
    Aes192,
    Aes256,
    Aes192C,
    Aes256C,
}

impl SnmpV3PrivAlgo {
    pub fn from_librenms(algo: &str) -> Self {
        match algo.trim().to_ascii_uppercase().replace('_', "-").as_str() {
            "DES" => Self::Des,
            "AES-192" | "AES192" => Self::Aes192,
            "AES-256" | "AES256" => Self::Aes256,
            "AES-192-C" | "AES192C" => Self::Aes192C,
            "AES-256-C" | "AES256C" => Self::Aes256C,
            _ => Self::Aes128,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SnmpV3Credentials {
    pub username: String,
    pub auth_level: SnmpV3AuthLevel,
    pub auth_algo: SnmpV3AuthAlgo,
    pub auth_pass: String,
    pub priv_algo: SnmpV3PrivAlgo,
    pub priv_pass: String,
    pub context_name: String,
}

/// Parse a dotted numeric OID string (e.g. `.1.3.6.1.2.1.25.3.3.1.2.1` or `1.3.6.1...`) into arcs.
/// Returns `None` for empty, textual, or malformed OIDs.
pub fn parse_numeric_oid(raw: &str) -> Option<Vec<u64>> {
    let trimmed = raw.trim().trim_start_matches('.');
    if trimmed.is_empty() {
        return None;
    }
    let mut arcs = Vec::new();
    for part in trimmed.split('.') {
        if part.is_empty() || !part.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        arcs.push(part.parse::<u64>().ok()?);
    }
    if arcs.len() < 2 || arcs[0] > 2 || (arcs[0] < 2 && arcs[1] >= 40) {
        return None;
    }
    Some(arcs)
}

#[derive(Debug, Clone)]
pub struct ProcessorInventory {
    pub processor_id: u32,
    pub device_id: u32,
    pub oid: Vec<u64>,
    pub processor_index: String,
    pub processor_type: String,
    pub processor_descr: String,
    pub precision: i32,
}

#[derive(Debug, Clone)]
pub struct ProcessorSample {
    pub device_id: u32,
    pub processor_id: u32,
    pub hostname: String,
    pub processor_type: String,
    pub processor_index: String,
    pub timestamp: i64,
    pub usage: Option<f64>,
}

impl ProcessorSample {
    /// Format LibreNMS `processor-{type}-{index}.rrd` value tuple (`ts:usage`).
    pub fn to_rrd_values(&self) -> String {
        match self.usage {
            Some(v) if v.is_finite() => format!("{}:{:.2}", self.timestamp, v),
            _ => format!("{}:U", self.timestamp),
        }
    }
}

/// Exact port of `App\Models\Processor::processorUsage()` mutator + `round($usage, 2)`.
pub fn compute_processor_usage(raw_value: f64, precision: i32) -> f64 {
    let prec = if precision == 0 {
        1.0
    } else {
        precision as f64
    };
    let base = if prec < 0.0 { 100.0 } else { 0.0 };
    let usage = base + (raw_value / prec);
    (usage * 100.0).round() / 100.0
}

#[derive(Debug, Clone)]
pub struct MempoolInventory {
    pub mempool_id: u32,
    pub device_id: u32,
    pub mempool_index: String,
    pub mempool_type: String,
    pub mempool_class: String,
    pub precision: i32,
    pub mempool_descr: String,
    pub prev_total: i64,
    pub perc_oid: Option<Vec<u64>>,
    pub used_oid: Option<Vec<u64>>,
    pub free_oid: Option<Vec<u64>>,
    pub total_oid: Option<Vec<u64>>,
}

impl MempoolInventory {
    pub fn has_any_oid(&self) -> bool {
        self.perc_oid.is_some()
            || self.used_oid.is_some()
            || self.free_oid.is_some()
            || self.total_oid.is_some()
    }
}

#[derive(Debug, Clone)]
pub struct MempoolSample {
    pub device_id: u32,
    pub mempool_id: u32,
    pub hostname: String,
    pub mempool_type: String,
    pub mempool_class: String,
    pub mempool_index: String,
    pub timestamp: i64,
    pub used: i64,
    pub free: i64,
    pub total: i64,
    pub perc: i32,
}

impl MempoolSample {
    /// Format LibreNMS `mempool-{type}-{class}-{index}.rrd` value tuple (`ts:used:free`).
    pub fn to_rrd_values(&self) -> String {
        format!("{}:{}:{}", self.timestamp, self.used, self.free)
    }
}

fn correct_integer_overflow(value: Option<f64>, max: Option<f64>) -> Result<Option<f64>, ()> {
    let Some(mut v) = value else {
        return Ok(None);
    };
    const INT_MAX: f64 = 4_294_967_296.0;
    if v < 0.0 {
        v += INT_MAX;
        if max.is_some_and(|m| v > m) || v > INT_MAX {
            return Err(());
        }
    }
    Ok(Some(v))
}

fn normalize_percent(mut p: f64) -> f64 {
    while p > 100.0 {
        p /= 10.0;
    }
    p
}

/// Exact port of `App\Models\Mempool::fillUsage()` + `LibreNMS\Util\Number::fillMissingRatio()`.
/// Returns `(total, used, free, perc)` scaled by `precision` (bytes).
pub fn compute_mempool_usage(
    used_raw: Option<f64>,
    total_raw: Option<f64>,
    free_raw: Option<f64>,
    perc_raw: Option<f64>,
    prev_total: i64,
    precision: i32,
) -> Option<(i64, i64, i64, i32)> {
    let multiplier = if precision == 0 {
        1.0
    } else {
        precision as f64
    };
    let mut total = correct_integer_overflow(total_raw, None).ok()?;
    if total.is_none() && prev_total > 0 {
        total = Some(prev_total as f64 / multiplier);
    }
    let used = correct_integer_overflow(used_raw, total).ok()?;
    let free = correct_integer_overflow(free_raw, total).ok()?;
    let perc = perc_raw.map(|p| if p != 0.0 { normalize_percent(p) } else { p });

    if total.is_none() {
        total = match (used, free, perc) {
            (Some(u), Some(f), _) => Some(u + f),
            (Some(u), None, Some(p)) if u != 0.0 && p != 0.0 => Some(u / (p / 100.0)),
            (None, Some(f), Some(p))
                if f != 0.0 && p != 0.0 && (100.0 - p).abs() > f64::EPSILON =>
            {
                Some(f / (1.0 - (p / 100.0)))
            }
            (_, _, Some(_)) => Some(100.0),
            _ => None,
        };
    }

    let total_val = total?;
    if used.is_none() && free.is_none() && perc.is_none() {
        return None;
    }

    let used_was_none = used.is_none();
    let used_val = match used {
        Some(u) => u,
        None => match free {
            Some(f) => total_val - f,
            None => total_val * (perc.unwrap_or(0.0) / 100.0),
        },
    };

    let perc_val = match perc {
        Some(p) if p != 0.0 => p,
        _ => {
            if total_val <= 0.0 || used_val < 0.0 {
                0.0
            } else {
                (used_val / total_val * 100.0).round()
            }
        }
    };

    let free_val = match free {
        Some(f) => f,
        None => {
            if used_was_none {
                total_val * (1.0 - (perc_val / 100.0))
            } else {
                total_val - used_val
            }
        }
    };

    Some((
        (total_val * multiplier).round() as i64,
        (used_val * multiplier).round() as i64,
        (free_val * multiplier).round() as i64,
        perc_val.round() as i32,
    ))
}

/// Exact port of `LibreNMS\Modules\Mempools::calculateAvailable()`:
/// on Linux-like hosts with 1 `system`, 1 `buffers`, and/or 1 `cached` mempool,
/// adjusts `system` used/free/perc to treat buffers + cached as available memory.
pub fn adjust_available_mempools(samples: &mut [MempoolSample]) {
    if samples.len() <= 2 {
        return;
    }

    let mut system_idx: Option<usize> = None;
    let mut buffers_used: Option<i64> = None;
    let mut cached_used: Option<i64> = None;

    for (i, m) in samples.iter().enumerate() {
        match m.mempool_class.as_str() {
            "system" => {
                if system_idx.is_some() {
                    return;
                }
                system_idx = Some(i);
            }
            "buffers" => {
                if buffers_used.is_some() {
                    return;
                }
                buffers_used = Some(m.used);
            }
            "cached" => {
                if cached_used.is_some() {
                    return;
                }
                cached_used = Some(m.used);
            }
            _ => {}
        }
    }

    if let Some(idx) = system_idx {
        let sys = &mut samples[idx];
        let available_used = sys.used - buffers_used.unwrap_or(0) - cached_used.unwrap_or(0);
        if available_used >= 0 && sys.total > 0 {
            if let Some((total, used, free, perc)) = compute_mempool_usage(
                Some(available_used as f64),
                Some(sys.total as f64),
                None,
                None,
                sys.total,
                1,
            ) {
                sys.total = total;
                sys.used = used;
                sys.free = free;
                sys.perc = perc;
            }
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
    pub snmp_v3: Option<SnmpV3Credentials>,
    pub snmp_port: u16,
    pub timeout_ms: Option<u64>,
    pub retries: Option<u8>,
    pub poller_group: i32,
    /// True when ICMP polling is enabled for this device
    pub icmp_enabled: bool,
    /// True only when ICMP polling is enabled AND configured to affect availability
    pub icmp_affects_availability: bool,
    /// Map of ifIndex -> PortInventory for O(1) join with SNMP walk results
    pub ports_by_index: HashMap<u64, PortInventory>,
    /// Numeric-OID CPU processors to poll via batched SNMP GET
    pub processors: Vec<ProcessorInventory>,
    /// True only when all DB processors for this device are pollable via numeric OID
    pub all_processors_numeric: bool,
    /// Numeric-OID SNMP mempools to poll via batched SNMP GET
    pub mempools: Vec<MempoolInventory>,
    /// True only when all DB mempools for this device are SNMP and pollable via numeric OIDs
    pub all_mempools_numeric: bool,
}

pub fn strip_ip_brackets(s: &str) -> &str {
    let trimmed = s.trim();
    trimmed
        .strip_prefix('[')
        .and_then(|v| v.strip_suffix(']'))
        .unwrap_or(trimmed)
}

impl DeviceInventory {
    /// Decode LibreNMS `devices.ip` (VARBINARY(16)) or `overwrite_ip` string into an `IpAddr`.
    pub fn resolve_ip(
        overwrite_ip: Option<&str>,
        raw_ip: Option<&[u8]>,
        hostname: &str,
    ) -> Option<IpAddr> {
        if let Some(ov) = overwrite_ip {
            let trimmed = strip_ip_brackets(ov);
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
        strip_ip_brackets(hostname).parse::<IpAddr>().ok()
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
    pub is_hc_ucast_pkts: bool,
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

/// LibreNMS `eventlog` row generated when a port's status, speed, or alias changes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PortEvent {
    pub device_id: u32,
    pub port_id: u32,
    pub message: String,
    /// Matches `LibreNMS\Enum\Severity` (`3` = Notice, `4` = Warning).
    pub severity: i8,
}

/// Format an interface speed in bps using SI units (matching `LibreNMS\Util\Number::formatSi`).
pub fn format_si_bps(bps: u64) -> String {
    const UNITS: &[(u64, &str)] = &[
        (1_000_000_000_000, "Tbps"),
        (1_000_000_000, "Gbps"),
        (1_000_000, "Mbps"),
        (1_000, "kbps"),
    ];
    for &(divisor, suffix) in UNITS {
        if bps >= divisor {
            let val = bps as f64 / divisor as f64;
            if (val - val.round()).abs() < 1e-6 {
                return format!("{} {suffix}", val.round() as u64);
            }
            return format!("{val:.2} {suffix}");
        }
    }
    format!("{bps} bps")
}

/// Dirty row ready for ghost-safe sorted batched SQL `UPDATE ... INNER JOIN` on LibreNMS `ports`.
#[derive(Debug, Clone)]
pub struct DirtyPortUpdate {
    pub device_id: u32,
    pub port_id: u32,
    pub timestamp: u32,
    pub prev_timestamp: Option<u32>,
    pub poll_period: Option<u32>,
    pub metadata_changed: bool,
    pub events: Vec<PortEvent>,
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
    // Ignore DB-seeded initial cache entries (`timestamp == 0`) so Cycle 1 never records a bogus period
    let prev_ts = prev.and_then(|p| (p.timestamp > 0).then_some(p.timestamp as u32));
    let period = prev_ts
        .and_then(|pt| curr_ts.checked_sub(pt))
        .filter(|&d| d > 0);

    // Only treat a metadata field as changed when the poll actually returned a value (`Some`)
    // that differs from the cached state (prevents SNMPv1 missing `ifAlias` from churning every poll).
    let oper_changed = prev.is_some_and(|p| {
        sample.if_oper_status.is_some() && p.if_oper_status != sample.if_oper_status
    });
    let admin_changed = prev.is_some_and(|p| {
        sample.if_admin_status.is_some() && p.if_admin_status != sample.if_admin_status
    });
    let speed_changed =
        prev.is_some_and(|p| sample.if_speed.is_some() && p.if_speed != sample.if_speed);
    let alias_changed =
        prev.is_some_and(|p| sample.if_alias.is_some() && p.if_alias != sample.if_alias);

    let metadata_changed = match prev {
        None => true,
        Some(_) => oper_changed || admin_changed || speed_changed || alias_changed,
    };

    let mut events = Vec::new();
    if let Some(p) = prev {
        if let (Some(old), Some(new)) = (&p.if_oper_status, &sample.if_oper_status) {
            if old != new {
                events.push(PortEvent {
                    device_id: sample.device_id,
                    port_id: sample.port_id,
                    message: format!("ifOperStatus: {old} -> {new}"),
                    severity: 3, // Severity::Notice
                });
            }
        }
        if let (Some(old), Some(new)) = (&p.if_admin_status, &sample.if_admin_status) {
            if old != new {
                events.push(PortEvent {
                    device_id: sample.device_id,
                    port_id: sample.port_id,
                    message: format!("ifAdminStatus: {old} -> {new}"),
                    severity: 3,
                });
            }
        }
        if let (Some(old), Some(new)) = (p.if_speed, sample.if_speed) {
            if old != new {
                events.push(PortEvent {
                    device_id: sample.device_id,
                    port_id: sample.port_id,
                    message: format!("ifSpeed: {} -> {}", format_si_bps(old), format_si_bps(new)),
                    severity: 3,
                });
            }
        }
        if let (Some(old), Some(new)) = (&p.if_alias, &sample.if_alias) {
            if old != new {
                events.push(PortEvent {
                    device_id: sample.device_id,
                    port_id: sample.port_id,
                    message: format!("ifAlias: {old} -> {new}"),
                    severity: 3,
                });
            }
        }
    }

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
        sample.is_hc_ucast_pkts,
    );
    let out_uc_d = counter_delta(
        prev.and_then(|p| p.out_ucast_pkts),
        sample.out_ucast_pkts,
        sample.is_hc_ucast_pkts,
    );

    // Populate `*_prev` metadata fields ONLY when the field actually transitioned so steady polls
    // never clobber historical `ifOperStatus_prev` / `ifAdminStatus_prev` / `ifSpeed_prev`.
    let update = DirtyPortUpdate {
        device_id: sample.device_id,
        port_id: sample.port_id,
        timestamp: curr_ts,
        prev_timestamp: prev_ts,
        poll_period: period,
        metadata_changed,
        events,
        if_oper_status: sample.if_oper_status.clone(),
        if_oper_status_prev: if oper_changed {
            prev.and_then(|p| p.if_oper_status.clone())
        } else {
            None
        },
        if_admin_status: sample.if_admin_status.clone(),
        if_admin_status_prev: if admin_changed {
            prev.and_then(|p| p.if_admin_status.clone())
        } else {
            None
        },
        if_speed: sample.if_speed,
        if_speed_prev: if speed_changed {
            prev.and_then(|p| p.if_speed)
        } else {
            None
        },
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
        if_oper_status: sample
            .if_oper_status
            .clone()
            .or_else(|| prev.and_then(|p| p.if_oper_status.clone())),
        if_admin_status: sample
            .if_admin_status
            .clone()
            .or_else(|| prev.and_then(|p| p.if_admin_status.clone())),
        if_speed: sample.if_speed.or_else(|| prev.and_then(|p| p.if_speed)),
        if_alias: sample
            .if_alias
            .clone()
            .or_else(|| prev.and_then(|p| p.if_alias.clone())),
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
    pub ports_complete: bool,
    pub processor_samples: Vec<ProcessorSample>,
    pub processors_complete: bool,
    pub mempool_samples: Vec<MempoolSample>,
    pub mempools_complete: bool,
    pub packets_sent: u32,
    pub retries: u32,
    pub elapsed_ms: u64,
    pub max_repeaters_used: u16,
    pub error: Option<String>,
}
