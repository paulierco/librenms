use std::fmt::Write as _;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum AddressFamilyPref {
    #[default]
    Any,
    V4,
    V6,
}

impl AddressFamilyPref {
    pub fn matches(self, ip: IpAddr) -> bool {
        match self {
            Self::Any => true,
            Self::V4 => ip.is_ipv4(),
            Self::V6 => ip.is_ipv6(),
        }
    }
}

#[derive(Debug, Clone)]
pub struct PingTarget {
    pub device_id: u32,
    pub hostname: String,
    pub target_ip: Option<IpAddr>,
    pub ip_family: AddressFamilyPref,
}

impl PingTarget {
    /// Resolve target IP from LibreNMS `overwrite_ip`, `devices.ip` (VARBINARY(16)), or literal hostname,
    /// stripping optional IPv6 brackets and honoring any explicit address-family preference.
    pub fn resolve_ip(
        overwrite_ip: Option<&str>,
        raw_ip: Option<&[u8]>,
        hostname: &str,
    ) -> Option<IpAddr> {
        Self::resolve_ip_for_family(overwrite_ip, raw_ip, hostname, AddressFamilyPref::Any)
    }

    pub fn resolve_ip_for_family(
        overwrite_ip: Option<&str>,
        raw_ip: Option<&[u8]>,
        hostname: &str,
        family: AddressFamilyPref,
    ) -> Option<IpAddr> {
        if let Some(ov) = overwrite_ip {
            let trimmed = strip_ip_brackets(ov);
            if !trimmed.is_empty() {
                if let Ok(ip) = trimmed.parse::<IpAddr>() {
                    if family.matches(ip) {
                        return Some(ip);
                    }
                }
            }
        }
        if let Some(bytes) = raw_ip {
            let parsed = match bytes.len() {
                4 => {
                    let octets: [u8; 4] = bytes.try_into().ok()?;
                    Some(IpAddr::V4(Ipv4Addr::from(octets)))
                }
                16 => {
                    let octets: [u8; 16] = bytes.try_into().ok()?;
                    let v6 = Ipv6Addr::from(octets);
                    if let Some(v4) = v6.to_ipv4_mapped() {
                        Some(IpAddr::V4(v4))
                    } else {
                        Some(IpAddr::V6(v6))
                    }
                }
                _ => None,
            };
            if let Some(ip) = parsed {
                if family.matches(ip) {
                    return Some(ip);
                }
            }
        }
        strip_ip_brackets(hostname)
            .parse::<IpAddr>()
            .ok()
            .filter(|ip| family.matches(*ip))
    }
}

pub fn strip_ip_brackets(s: &str) -> &str {
    let trimmed = s.trim();
    trimmed
        .strip_prefix('[')
        .and_then(|v| v.strip_suffix(']'))
        .unwrap_or(trimmed)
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

    /// Format LibreNMS `icmp-perf.rrd` tuple (`ts:avg:xmt:rcv:min:max`).
    pub fn to_rrd_values(&self) -> String {
        fn opt(v: Option<f64>) -> String {
            match v {
                Some(n) => format!("{n:.3}"),
                None => "U".to_string(),
            }
        }
        format!(
            "{}:{}:{}:{}:{}:{}",
            self.timestamp,
            opt(self.avg_ms),
            self.xmt,
            self.rcv,
            opt(self.min_ms),
            opt(self.max_ms)
        )
    }

    /// Format LibreNMS-compatible `icmp-perf` InfluxDB Line Protocol record.
    /// Uses float field values (no `u`/`i` suffixes) to match LibreNMS `InfluxDBv2.php`.
    pub fn to_line_protocol(&self) -> String {
        let mut fields = format!(
            "xmt={},rcv={},loss={:.2}",
            self.xmt, self.rcv, self.loss_pct
        );
        if let Some(avg) = self.avg_ms {
            let _ = write!(fields, ",avg={avg:.3}");
        }
        if let Some(min) = self.min_ms {
            let _ = write!(fields, ",min={min:.3}");
        }
        if let Some(max) = self.max_ms {
            let _ = write!(fields, ",max={max:.3}");
        }
        format!(
            "icmp-perf,hostname={},device_id={} {} {}",
            escape_tag(&self.hostname),
            self.device_id,
            fields,
            self.timestamp
        )
    }
}

pub fn escape_tag(val: &str) -> String {
    if val.is_empty() {
        return "_blank_".to_string();
    }
    let mut out = String::with_capacity(val.len());
    for c in val.chars() {
        match c {
            '\\' | ',' | '=' | ' ' => {
                out.push('\\');
                out.push(c);
            }
            '\n' | '\r' => out.push('_'),
            _ => out.push(c),
        }
    }
    out
}

/// Matches LibreNMS `Rrd::safeName()`.
pub fn rrd_safe_name(name: &str) -> String {
    name.trim_matches(|c| c == '[' || c == ']')
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, ',' | '.' | '_' | '-') {
                c
            } else {
                '_'
            }
        })
        .collect()
}

pub fn icmp_rrd_relative_path(hostname: &str) -> String {
    format!("{}/icmp-perf.rrd", rrd_safe_name(hostname))
}
