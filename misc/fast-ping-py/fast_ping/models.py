"""Data models and formatting helpers compatible with LibreNMS RRD/TSDB schemas."""

from __future__ import annotations

from dataclasses import dataclass
from enum import Enum
import ipaddress
import re

IpAddr = ipaddress.IPv4Address | ipaddress.IPv6Address
_RRD_UNSAFE_RE = re.compile(r"[^A-Za-z0-9,._-]")


class AddressFamilyPref(Enum):
    ANY = "any"
    V4 = "v4"
    V6 = "v6"

    def matches(self, ip: IpAddr) -> bool:
        if self is AddressFamilyPref.ANY:
            return True
        if self is AddressFamilyPref.V4:
            return isinstance(ip, ipaddress.IPv4Address)
        return isinstance(ip, ipaddress.IPv6Address)


def strip_ip_brackets(value: str) -> str:
    trimmed = value.strip()
    if trimmed.startswith("[") and trimmed.endswith("]"):
        return trimmed[1:-1]
    return trimmed


@dataclass(slots=True)
class PingTarget:
    device_id: int
    hostname: str
    target_ip: IpAddr | None
    ip_family: AddressFamilyPref = AddressFamilyPref.ANY

    @staticmethod
    def resolve_ip(
        overwrite_ip: str | None,
        raw_ip: bytes | None,
        hostname: str,
        family: AddressFamilyPref = AddressFamilyPref.ANY,
    ) -> IpAddr | None:
        """Resolve IP from LibreNMS overwrite_ip, devices.ip (VARBINARY(16)), or literal hostname."""
        if overwrite_ip:
            trimmed = strip_ip_brackets(overwrite_ip)
            if trimmed:
                try:
                    ip = ipaddress.ip_address(trimmed)
                    if family.matches(ip):
                        return ip
                except ValueError:
                    pass

        if raw_ip:
            parsed: IpAddr | None = None
            if len(raw_ip) == 4:
                parsed = ipaddress.IPv4Address(raw_ip)
            elif len(raw_ip) == 16:
                v6 = ipaddress.IPv6Address(raw_ip)
                parsed = v6.ipv4_mapped if v6.ipv4_mapped is not None else v6
            if parsed is not None and family.matches(parsed):
                return parsed

        trimmed_host = strip_ip_brackets(hostname)
        if trimmed_host:
            try:
                ip = ipaddress.ip_address(trimmed_host)
                if family.matches(ip):
                    return ip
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
        """Format LibreNMS-compatible icmp-perf InfluxDB Line Protocol record (float fields)."""
        parts = [f"xmt={self.xmt}", f"rcv={self.rcv}", f"loss={self.loss_pct:.2f}"]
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
    if not val:
        return "_blank_"
    return (
        val.replace("\\", r"\\")
        .replace("\r", "_")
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
