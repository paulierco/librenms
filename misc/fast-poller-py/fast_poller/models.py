"""Data models, LibreNMS-compatible CPU/memory/counter math, and dirty-diff helpers."""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum
import ipaddress
import math

IpAddr = ipaddress.IPv4Address | ipaddress.IPv6Address
Oid = tuple[int, ...]


class SnmpVersion(str, Enum):
    V1 = "v1"
    V2C = "v2c"
    V3 = "v3"

    @classmethod
    def from_librenms(cls, raw: str) -> SnmpVersion:
        low = raw.strip().lower()
        if low in ("v1", "1"):
            return cls.V1
        if low in ("v3", "3"):
            return cls.V3
        return cls.V2C


class SnmpV3AuthLevel(str, Enum):
    NO_AUTH_NO_PRIV = "noAuthNoPriv"
    AUTH_NO_PRIV = "authNoPriv"
    AUTH_PRIV = "authPriv"

    @classmethod
    def from_librenms(cls, raw: str) -> SnmpV3AuthLevel:
        low = raw.strip().lower()
        if low == "authpriv":
            return cls.AUTH_PRIV
        if low == "authnopriv":
            return cls.AUTH_NO_PRIV
        return cls.NO_AUTH_NO_PRIV

    def requires_auth(self) -> bool:
        return self in (self.AUTH_NO_PRIV, self.AUTH_PRIV)

    def requires_priv(self) -> bool:
        return self == self.AUTH_PRIV


class SnmpV3AuthAlgo(str, Enum):
    MD5 = "MD5"
    SHA = "SHA"
    SHA224 = "SHA-224"
    SHA256 = "SHA-256"
    SHA384 = "SHA-384"
    SHA512 = "SHA-512"

    @classmethod
    def from_librenms(cls, raw: str) -> SnmpV3AuthAlgo:
        norm = raw.strip().upper().replace("_", "-")
        mapping = {
            "MD5": cls.MD5,
            "SHA": cls.SHA,
            "SHA1": cls.SHA,
            "SHA-1": cls.SHA,
            "SHA224": cls.SHA224,
            "SHA-224": cls.SHA224,
            "SHA256": cls.SHA256,
            "SHA-256": cls.SHA256,
            "SHA384": cls.SHA384,
            "SHA-384": cls.SHA384,
            "SHA512": cls.SHA512,
            "SHA-512": cls.SHA512,
        }
        return mapping.get(norm, cls.SHA)


class SnmpV3PrivAlgo(str, Enum):
    DES = "DES"
    AES = "AES"
    AES192 = "AES-192"
    AES256 = "AES-256"
    AES192C = "AES-192-C"
    AES256C = "AES-256-C"

    @classmethod
    def from_librenms(cls, raw: str) -> SnmpV3PrivAlgo:
        norm = raw.strip().upper().replace("_", "-")
        if norm in ("DES", "CBC-DES"):
            return cls.DES
        if norm in ("AES-192-C", "AES192C"):
            return cls.AES192C
        if norm in ("AES-256-C", "AES256C"):
            return cls.AES256C
        if norm in ("AES-192", "AES192"):
            return cls.AES192
        if norm in ("AES-256", "AES256"):
            return cls.AES256
        return cls.AES


@dataclass(slots=True)
class SnmpV3Credentials:
    username: str
    auth_level: SnmpV3AuthLevel = SnmpV3AuthLevel.NO_AUTH_NO_PRIV
    auth_algo: SnmpV3AuthAlgo = SnmpV3AuthAlgo.SHA
    auth_pass: str = ""
    priv_algo: SnmpV3PrivAlgo = SnmpV3PrivAlgo.AES
    priv_pass: str = ""
    context_name: str = ""


def parse_numeric_oid(raw: str) -> Oid | None:
    """Parse a strictly numeric OID string (with optional leading dot) into a tuple of ints."""
    trimmed = raw.strip()
    if not trimmed:
        return None
    if trimmed.startswith("."):
        trimmed = trimmed[1:]
    if not trimmed:
        return None
    parts: list[int] = []
    for seg in trimmed.split("."):
        if not seg.isdigit():
            return None
        parts.append(int(seg))
    return tuple(parts) if len(parts) >= 2 else None


def map_if_status(code: int) -> str:
    """Map RFC 2863 ifOperStatus / ifAdminStatus integer to LibreNMS string."""
    return {
        1: "up",
        2: "down",
        3: "testing",
        4: "unknown",
        5: "dormant",
        6: "notPresent",
        7: "lowerLayerDown",
    }.get(code, "unknown")


def format_si_bps(bps: int) -> str:
    if bps >= 1_000_000_000 and bps % 1_000_000_000 == 0:
        return f"{bps // 1_000_000_000} Gbps"
    if bps >= 1_000_000 and bps % 1_000_000 == 0:
        return f"{bps // 1_000_000} Mbps"
    if bps >= 1_000 and bps % 1_000 == 0:
        return f"{bps // 1_000} Kbps"
    return f"{bps} bps"


@dataclass(slots=True)
class ProcessorInventory:
    processor_id: int
    device_id: int
    oid: Oid
    processor_index: str
    processor_type: str
    processor_descr: str
    precision: int = 1


@dataclass(slots=True)
class ProcessorSample:
    processor_id: int
    device_id: int
    hostname: str
    processor_index: str
    processor_type: str
    timestamp: int
    usage: float | None

    def to_rrd_values(self) -> str:
        if self.usage is not None and math.isfinite(self.usage):
            return f"{self.timestamp}:{self.usage:.2f}"
        return f"{self.timestamp}:U"


def compute_processor_usage(raw_value: float, precision: int) -> float:
    """Exact port of App\\Models\\Processor::processorUsage() mutator + round(usage, 2)."""
    prec = 1.0 if precision == 0 else float(precision)
    base = 100.0 if prec < 0.0 else 0.0
    usage = base + (raw_value / prec)
    return round(usage, 2)


@dataclass(slots=True)
class MempoolInventory:
    mempool_id: int
    device_id: int
    mempool_index: str
    mempool_type: str
    mempool_class: str
    precision: int
    mempool_descr: str
    prev_total: int = 0
    perc_oid: Oid | None = None
    used_oid: Oid | None = None
    free_oid: Oid | None = None
    total_oid: Oid | None = None

    def has_any_oid(self) -> bool:
        return any(
            x is not None
            for x in (self.perc_oid, self.used_oid, self.free_oid, self.total_oid)
        )


@dataclass(slots=True)
class MempoolSample:
    mempool_id: int
    device_id: int
    hostname: str
    mempool_index: str
    mempool_type: str
    mempool_class: str
    timestamp: int
    total: int
    used: int
    free: int
    perc: int

    def to_rrd_values(self) -> str:
        return f"{self.timestamp}:{self.used}:{self.free}"


def _correct_integer_overflow(
    value: float | None, max_val: float | None
) -> tuple[bool, float | None]:
    if value is None:
        return True, None
    int_max = 4_294_967_296.0
    v = value
    if v < 0.0:
        v += int_max
        if (max_val is not None and v > max_val) or v > int_max:
            return False, None
    return True, v


def _normalize_percent(p: float) -> float:
    while p > 100.0:
        p /= 10.0
    return p


def compute_mempool_usage(
    used_raw: float | None,
    total_raw: float | None,
    free_raw: float | None,
    perc_raw: float | None,
    prev_total: int,
    precision: int,
) -> tuple[int, int, int, int] | None:
    """Exact port of App\\Models\\Mempool::fillUsage() + Number::fillMissingRatio()."""
    multiplier = 1.0 if precision == 0 else float(precision)
    ok_t, total = _correct_integer_overflow(total_raw, None)
    if not ok_t:
        return None
    if total is None and prev_total > 0:
        total = float(prev_total) / multiplier
    ok_u, used = _correct_integer_overflow(used_raw, total)
    ok_f, free = _correct_integer_overflow(free_raw, total)
    if not ok_u or not ok_f:
        return None

    perc = (
        _normalize_percent(perc_raw)
        if perc_raw is not None and perc_raw != 0.0
        else perc_raw
    )

    if total is None:
        if used is not None and free is not None:
            total = used + free
        elif used is not None and perc is not None and used != 0.0 and perc != 0.0:
            total = used / (perc / 100.0)
        elif (
            free is not None
            and perc is not None
            and free != 0.0
            and perc != 0.0
            and abs(100.0 - perc) > 1e-12
        ):
            total = free / (1.0 - (perc / 100.0))
        elif perc is not None:
            total = 100.0

    if total is None:
        return None
    if used is None and free is None and perc is None:
        return None

    used_was_none = used is None
    if used is not None:
        used_val = used
    elif free is not None:
        used_val = total - free
    else:
        used_val = total * ((perc or 0.0) / 100.0)

    if perc is not None and perc != 0.0:
        perc_val = perc
    elif total <= 0.0 or used_val < 0.0:
        perc_val = 0.0
    else:
        perc_val = float(round(used_val / total * 100.0))

    if free is not None:
        free_val = free
    elif used_was_none:
        free_val = total * (1.0 - (perc_val / 100.0))
    else:
        free_val = total - used_val

    return (
        int(round(total * multiplier)),
        int(round(used_val * multiplier)),
        int(round(free_val * multiplier)),
        int(round(perc_val)),
    )


def adjust_available_mempools(samples: list[MempoolSample]) -> None:
    """Exact port of LibreNMS\\Modules\\Mempools::calculateAvailable()."""
    if len(samples) <= 2:
        return
    system_idx: int | None = None
    buffers_used: int | None = None
    cached_used: int | None = None

    for i, m in enumerate(samples):
        if m.mempool_class == "system":
            if system_idx is not None:
                return
            system_idx = i
        elif m.mempool_class == "buffers":
            if buffers_used is not None:
                return
            buffers_used = m.used
        elif m.mempool_class == "cached":
            if cached_used is not None:
                return
            cached_used = m.used

    if system_idx is not None:
        sys_m = samples[system_idx]
        avail_used = sys_m.used - (buffers_used or 0) - (cached_used or 0)
        if avail_used >= 0 and sys_m.total > 0:
            recalc = compute_mempool_usage(
                float(avail_used), float(sys_m.total), None, None, sys_m.total, 1
            )
            if recalc is not None:
                sys_m.total, sys_m.used, sys_m.free, sys_m.perc = recalc


@dataclass(slots=True)
class PortInventory:
    port_id: int
    device_id: int
    if_index: int
    if_name: str | None = None
    if_descr: str | None = None
    if_alias: str | None = None
    if_oper_status: str | None = None
    if_admin_status: str | None = None
    if_speed: int | None = None


def strip_ip_brackets(value: str) -> str:
    trimmed = value.strip()
    if trimmed.startswith("[") and trimmed.endswith("]"):
        return trimmed[1:-1]
    return trimmed


@dataclass(slots=True)
class DeviceInventory:
    device_id: int
    hostname: str
    target_ip: IpAddr | None
    snmp_version: SnmpVersion
    community: str = ""
    snmp_v3: SnmpV3Credentials | None = None
    snmp_port: int = 161
    timeout_ms: int | None = None
    retries: int | None = None
    poller_group: int = 0
    icmp_enabled: bool = True
    icmp_affects_availability: bool = True
    ports_by_index: dict[int, PortInventory] = field(default_factory=dict)
    processors: list[ProcessorInventory] = field(default_factory=list)
    all_processors_numeric: bool = True
    mempools: list[MempoolInventory] = field(default_factory=list)
    all_mempools_numeric: bool = True

    @staticmethod
    def resolve_ip(
        overwrite_ip: str | None, raw_ip: bytes | None, hostname: str
    ) -> IpAddr | None:
        if overwrite_ip:
            trimmed = strip_ip_brackets(overwrite_ip)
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
                return v6.ipv4_mapped if v6.ipv4_mapped is not None else v6
        trimmed_host = strip_ip_brackets(hostname)
        if trimmed_host:
            try:
                return ipaddress.ip_address(trimmed_host)
            except ValueError:
                pass
        return None


@dataclass(slots=True)
class PortSample:
    device_id: int
    port_id: int
    hostname: str
    if_index: int
    if_name: str
    timestamp: int
    if_oper_status: str | None = None
    if_admin_status: str | None = None
    if_speed: int | None = None
    if_alias: str | None = None
    in_octets: int | None = None
    out_octets: int | None = None
    in_errors: int | None = None
    out_errors: int | None = None
    in_ucast_pkts: int | None = None
    out_ucast_pkts: int | None = None
    in_nucast_pkts: int | None = None
    out_nucast_pkts: int | None = None
    in_discards: int | None = None
    out_discards: int | None = None
    in_unknown_protos: int | None = None
    in_broadcast_pkts: int | None = None
    out_broadcast_pkts: int | None = None
    in_multicast_pkts: int | None = None
    out_multicast_pkts: int | None = None
    is_hc_octets: bool = False
    is_hc_ucast_pkts: bool = False

    def to_rrd_values(self) -> str:
        vals = (
            self.in_octets,
            self.out_octets,
            self.in_errors,
            self.out_errors,
            self.in_ucast_pkts,
            self.out_ucast_pkts,
            self.in_nucast_pkts,
            self.out_nucast_pkts,
            self.in_discards,
            self.out_discards,
            self.in_unknown_protos,
            self.in_broadcast_pkts,
            self.out_broadcast_pkts,
            self.in_multicast_pkts,
            self.out_multicast_pkts,
        )
        encoded = ":".join("U" if v is None else str(v) for v in vals)
        return f"{self.timestamp}:{encoded}"


@dataclass(slots=True)
class CachedPortState:
    timestamp: int
    if_oper_status: str | None
    if_admin_status: str | None
    if_speed: int | None
    if_alias: str | None
    in_octets: int | None
    out_octets: int | None
    in_errors: int | None
    out_errors: int | None
    in_ucast_pkts: int | None
    out_ucast_pkts: int | None


@dataclass(slots=True)
class PortEvent:
    device_id: int
    port_id: int
    message: str
    severity: int = 3


@dataclass(slots=True)
class DirtyPortUpdate:
    device_id: int
    port_id: int
    timestamp: int
    prev_timestamp: int | None
    poll_period: int | None
    metadata_changed: bool
    events: list[PortEvent]
    if_oper_status: str | None
    if_oper_status_prev: str | None
    if_admin_status: str | None
    if_admin_status_prev: str | None
    if_speed: int | None
    if_speed_prev: int | None
    if_alias: str | None
    in_octets: int | None
    in_octets_prev: int | None
    in_octets_delta: int | None
    in_octets_rate: int | None
    out_octets: int | None
    out_octets_prev: int | None
    out_octets_delta: int | None
    out_octets_rate: int | None
    in_errors: int | None
    in_errors_prev: int | None
    in_errors_delta: int | None
    in_errors_rate: int | None
    out_errors: int | None
    out_errors_prev: int | None
    out_errors_delta: int | None
    out_errors_rate: int | None
    in_ucast_pkts: int | None
    in_ucast_pkts_prev: int | None
    in_ucast_pkts_delta: int | None
    in_ucast_pkts_rate: int | None
    out_ucast_pkts: int | None
    out_ucast_pkts_prev: int | None
    out_ucast_pkts_delta: int | None
    out_ucast_pkts_rate: int | None
    in_discards: int | None
    out_discards: int | None


class RateFlushGate:
    """Controls periodic SQL traffic-rate flushing when metadata_changes_only = True."""

    def __init__(self, interval_secs: int) -> None:
        self.interval_secs = max(0, int(interval_secs))
        self._last_flush_ts: int | None = None

    def should_flush_rates(self, now_ts: int) -> bool:
        if self.interval_secs == 0:
            return False
        if self._last_flush_ts is None:
            return True
        return (now_ts - self._last_flush_ts) >= self.interval_secs

    def mark_flushed(self, now_ts: int) -> None:
        self._last_flush_ts = now_ts


def counter_delta(prev: int | None, curr: int | None, is_64bit: bool) -> int | None:
    if prev is None or curr is None:
        return None
    if curr >= prev:
        return curr - prev
    u32_max = 0xFFFFFFFF
    if not is_64bit and prev <= u32_max and curr <= u32_max:
        wrapped = (u32_max - prev) + 1 + curr
        if wrapped < (u32_max // 2):
            return wrapped
    return None


def compute_dirty_update(
    prev: CachedPortState | None, sample: PortSample
) -> tuple[DirtyPortUpdate, CachedPortState]:
    curr_ts = max(0, sample.timestamp)
    # Ignore DB-seeded initial cache entries (timestamp == 0) so Cycle 1 never computes a bogus period
    prev_ts = prev.timestamp if (prev is not None and prev.timestamp > 0) else None
    period = curr_ts - prev_ts if prev_ts is not None and curr_ts > prev_ts else None

    oper_changed = (
        prev is not None
        and sample.if_oper_status is not None
        and prev.if_oper_status != sample.if_oper_status
    )
    admin_changed = (
        prev is not None
        and sample.if_admin_status is not None
        and prev.if_admin_status != sample.if_admin_status
    )
    speed_changed = (
        prev is not None
        and sample.if_speed is not None
        and prev.if_speed != sample.if_speed
    )
    alias_changed = (
        prev is not None
        and sample.if_alias is not None
        and prev.if_alias != sample.if_alias
    )

    if prev is None:
        metadata_changed = True
    else:
        metadata_changed = (
            oper_changed or admin_changed or speed_changed or alias_changed
        )

    events: list[PortEvent] = []
    if prev is not None:
        if (
            prev.if_oper_status is not None
            and sample.if_oper_status is not None
            and prev.if_oper_status != sample.if_oper_status
        ):
            events.append(
                PortEvent(
                    device_id=sample.device_id,
                    port_id=sample.port_id,
                    message=f"ifOperStatus: {prev.if_oper_status} -> {sample.if_oper_status}",
                )
            )
        if (
            prev.if_admin_status is not None
            and sample.if_admin_status is not None
            and prev.if_admin_status != sample.if_admin_status
        ):
            events.append(
                PortEvent(
                    device_id=sample.device_id,
                    port_id=sample.port_id,
                    message=f"ifAdminStatus: {prev.if_admin_status} -> {sample.if_admin_status}",
                )
            )
        if (
            prev.if_speed is not None
            and sample.if_speed is not None
            and prev.if_speed != sample.if_speed
        ):
            events.append(
                PortEvent(
                    device_id=sample.device_id,
                    port_id=sample.port_id,
                    message=(
                        f"ifSpeed: {format_si_bps(prev.if_speed)} "
                        f"-> {format_si_bps(sample.if_speed)}"
                    ),
                )
            )
        if (
            prev.if_alias is not None
            and sample.if_alias is not None
            and prev.if_alias != sample.if_alias
        ):
            events.append(
                PortEvent(
                    device_id=sample.device_id,
                    port_id=sample.port_id,
                    message=f"ifAlias: {prev.if_alias} -> {sample.if_alias}",
                )
            )

    def _rate(delta: int | None) -> int | None:
        if delta is None or period is None or period <= 0:
            return None
        return delta // period

    in_oct_d = counter_delta(
        prev.in_octets if prev else None, sample.in_octets, sample.is_hc_octets
    )
    out_oct_d = counter_delta(
        prev.out_octets if prev else None, sample.out_octets, sample.is_hc_octets
    )
    in_err_d = counter_delta(prev.in_errors if prev else None, sample.in_errors, False)
    out_err_d = counter_delta(
        prev.out_errors if prev else None, sample.out_errors, False
    )
    in_uc_d = counter_delta(
        prev.in_ucast_pkts if prev else None,
        sample.in_ucast_pkts,
        sample.is_hc_ucast_pkts,
    )
    out_uc_d = counter_delta(
        prev.out_ucast_pkts if prev else None,
        sample.out_ucast_pkts,
        sample.is_hc_ucast_pkts,
    )

    update = DirtyPortUpdate(
        device_id=sample.device_id,
        port_id=sample.port_id,
        timestamp=curr_ts,
        prev_timestamp=prev_ts,
        poll_period=period,
        metadata_changed=metadata_changed,
        events=events,
        if_oper_status=sample.if_oper_status,
        if_oper_status_prev=prev.if_oper_status if (prev and oper_changed) else None,
        if_admin_status=sample.if_admin_status,
        if_admin_status_prev=prev.if_admin_status if (prev and admin_changed) else None,
        if_speed=sample.if_speed,
        if_speed_prev=prev.if_speed if (prev and speed_changed) else None,
        if_alias=sample.if_alias,
        in_octets=sample.in_octets,
        in_octets_prev=prev.in_octets if prev else None,
        in_octets_delta=in_oct_d,
        in_octets_rate=_rate(in_oct_d),
        out_octets=sample.out_octets,
        out_octets_prev=prev.out_octets if prev else None,
        out_octets_delta=out_oct_d,
        out_octets_rate=_rate(out_oct_d),
        in_errors=sample.in_errors,
        in_errors_prev=prev.in_errors if prev else None,
        in_errors_delta=in_err_d,
        in_errors_rate=_rate(in_err_d),
        out_errors=sample.out_errors,
        out_errors_prev=prev.out_errors if prev else None,
        out_errors_delta=out_err_d,
        out_errors_rate=_rate(out_err_d),
        in_ucast_pkts=sample.in_ucast_pkts,
        in_ucast_pkts_prev=prev.in_ucast_pkts if prev else None,
        in_ucast_pkts_delta=in_uc_d,
        in_ucast_pkts_rate=_rate(in_uc_d),
        out_ucast_pkts=sample.out_ucast_pkts,
        out_ucast_pkts_prev=prev.out_ucast_pkts if prev else None,
        out_ucast_pkts_delta=out_uc_d,
        out_ucast_pkts_rate=_rate(out_uc_d),
        in_discards=sample.in_discards,
        out_discards=sample.out_discards,
    )

    next_state = CachedPortState(
        timestamp=sample.timestamp,
        if_oper_status=(
            sample.if_oper_status
            if sample.if_oper_status is not None
            else (prev.if_oper_status if prev else None)
        ),
        if_admin_status=(
            sample.if_admin_status
            if sample.if_admin_status is not None
            else (prev.if_admin_status if prev else None)
        ),
        if_speed=(
            sample.if_speed
            if sample.if_speed is not None
            else (prev.if_speed if prev else None)
        ),
        if_alias=(
            sample.if_alias
            if sample.if_alias is not None
            else (prev.if_alias if prev else None)
        ),
        in_octets=sample.in_octets,
        out_octets=sample.out_octets,
        in_errors=sample.in_errors,
        out_errors=sample.out_errors,
        in_ucast_pkts=sample.in_ucast_pkts,
        out_ucast_pkts=sample.out_ucast_pkts,
    )
    return update, next_state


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
        avg = f"{self.avg_ms:.3f}" if self.avg_ms is not None else "U"
        mn = f"{self.min_ms:.3f}" if self.min_ms is not None else "U"
        mx = f"{self.max_ms:.3f}" if self.max_ms is not None else "U"
        return f"{self.timestamp}:{avg}:{self.xmt}:{self.rcv}:{mn}:{mx}"


@dataclass(slots=True)
class DevicePollOutcome:
    device_id: int
    hostname: str
    samples: list[PortSample] = field(default_factory=list)
    ports_complete: bool = False
    processor_samples: list[ProcessorSample] = field(default_factory=list)
    processors_complete: bool = False
    mempool_samples: list[MempoolSample] = field(default_factory=list)
    mempools_complete: bool = False
    packets_sent: int = 0
    retries: int = 0
    elapsed_ms: int = 0
    max_repeaters_used: int = 0
    error: str | None = None
