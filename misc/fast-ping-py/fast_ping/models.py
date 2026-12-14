"""Data models and formatting helpers compatible with LibreNMS RRD/TSDB schemas."""

from __future__ import annotations

from dataclasses import dataclass
import ipaddress
import re

IpAddr = ipaddress.IPv4Address | ipaddress.IPv6Address
_RRD_UNSAFE_RE = re.compile(r"[^A-Za-z0-9,._-]")


@dataclass(slots=True)
class PingTarget:
    device_id: int
    hostname: str
    target_ip: IpAddr | None

    @staticmethod
    def resolve_ip(
        overwrite_ip: str | None,
        raw_ip: bytes | None,
        hostname: str,
    ) -> IpAddr | None:
        """Resolve IP from LibreNMS overwrite_ip, devices.ip (VARBINARY(16)), or literal hostname."""
        if overwrite_ip:
            trimmed = overwrite_ip.strip()
            if trimmed:
                try:
                    return ipaddress.ip_address(trimmed)
                except ValueError:
                    pass

        if raw_ip:
            if len(raw_ip) == 4:
                return ipaddress.IPv4Address(raw_ip)
            if len(raw_ip) == 16:
                v6 = ipaddress.IPv6Address(raw_ip)
                if v6.ipv4_mapped is not None:
                    return v6.ipv4_mapped
                return v6

        trimmed_host = hostname.strip()
        if trimmed_host:
            try:
                return ipaddress.ip_address(trimmed_host)
            except ValueError:
                pass
        return None


@dataclass(slots=True)
class PingResult:
    device_id: int
    hostname: str
    target_ip: IpAddr
    timestamp: int
    xmt: int
    rcv: int
    loss_pct: float
    min_ms: float | None
    avg_ms: float | None
    max_ms: float | None

    def is_up(self) -> bool:
        return self.rcv > 0

    def to_rrd_values(self) -> str:
        """Format LibreNMS icmp-perf.rrd tuple (ts:avg:xmt:rcv:min:max)."""
        avg = f"{self.avg_ms:.3f}" if self.avg_ms is not None else "U"
        mn = f"{self.min_ms:.3f}" if self.min_ms is not None else "U"
        mx = f"{self.max_ms:.3f}" if self.max_ms is not None else "U"
        return f"{self.timestamp}:{avg}:{self.xmt}:{self.rcv}:{mn}:{mx}"

    def to_line_protocol(self) -> str:
        """Format LibreNMS-compatible icmp-perf InfluxDB Line Protocol record."""
        parts = [f"xmt={self.xmt}u", f"rcv={self.rcv}u", f"loss={self.loss_pct:.2f}"]
        if self.avg_ms is not None:
            parts.append(f"avg={self.avg_ms:.3f}")
        if self.min_ms is not None:
            parts.append(f"min={self.min_ms:.3f}")
        if self.max_ms is not None:
            parts.append(f"max={self.max_ms:.3f}")
        fields = ",".join(parts)
        return (
            f"icmp-perf,hostname={escape_tag(self.hostname)},"
            f"device_id={self.device_id} {fields} {self.timestamp}"
        )


def escape_tag(val: str) -> str:
    return (
        val.replace("\r", "_")
        .replace("\n", "_")
        .replace(",", r"\,")
        .replace("=", r"\=")
        .replace(" ", r"\ ")
    )


def rrd_safe_name(name: str) -> str:
    """Matches LibreNMS Rrd::safeName()."""
    stripped = name.strip("[]")
    return _RRD_UNSAFE_RE.sub("_", stripped)


def icmp_rrd_relative_path(hostname: str) -> str:
    return f"{rrd_safe_name(hostname)}/icmp-perf.rrd"
