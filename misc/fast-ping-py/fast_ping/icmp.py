"""High-speed dual-stack async ICMPv4 / ICMPv6 Echo sweep engine.

Uses a single non-blocking ICMP socket per address family (SOCK_RAW with CAP_NET_RAW,
falling back to unprivileged SOCK_DGRAM ICMP when permitted by net.ipv4.ping_group_range),
with shared-IP deduplication and RTT fan-out.
"""

from __future__ import annotations

import asyncio
from collections import defaultdict
from dataclasses import dataclass
import errno
import ipaddress
import logging
import os
import socket
import struct
import time
from typing import TypeVar

from .models import IpAddr, PingResult, PingTarget, strip_ip_brackets

logger = logging.getLogger(__name__)

ICMPV4_ECHO_REQUEST = 8
ICMPV4_ECHO_REPLY = 0
ICMPV6_ECHO_REQUEST = 128
ICMPV6_ECHO_REPLY = 129

_ECHO_PAYLOAD = b"LNMSPING"
_ECHO_HEADER_STRUCT = struct.Struct("!BBHHH")
_T = TypeVar("_T")


@dataclass(slots=True)
class _InflightProbe:
    dev_indices: list[int]
    sent_at: float


def icmp_checksum(data: bytes) -> int:
    """Compute RFC 1071 16-bit one's-complement Internet Checksum."""
    length = len(data)
    if length == 16:
        words = struct.unpack("!8H", data)
        total = sum(words)
    else:
        even_len = length & ~1
        total = sum(struct.unpack(f"!{even_len // 2}H", data[:even_len]))
        if length & 1:
            total += data[-1] << 8
    while total >> 16:
        total = (total & 0xFFFF) + (total >> 16)
    return (~total) & 0xFFFF


def build_icmpv4_echo_request(ident: int, seq: int) -> bytes:
    """Build an ICMPv4 Echo Request (8-byte header + 8-byte payload)."""
    ident &= 0xFFFF
    seq &= 0xFFFF
    header_zero = _ECHO_HEADER_STRUCT.pack(ICMPV4_ECHO_REQUEST, 0, 0, ident, seq)
    pkt_zero = header_zero + _ECHO_PAYLOAD
    cksum = icmp_checksum(pkt_zero)
    return (
        _ECHO_HEADER_STRUCT.pack(ICMPV4_ECHO_REQUEST, 0, cksum, ident, seq)
        + _ECHO_PAYLOAD
    )


def parse_icmpv4_echo_reply(
    data: bytes, includes_ip_header: bool
) -> tuple[int, int] | None:
    """Parse an ICMPv4 Echo Reply and return (ident, seq) if valid."""
    offset = 0
    if includes_ip_header:
        if len(data) < 20:
            return None
        ihl = (data[0] & 0x0F) * 4
        if ihl < 20 or len(data) < ihl + 8:
            return None
        offset = ihl
    elif len(data) < 8:
        return None

    icmp_type, code, _cksum, ident, seq = _ECHO_HEADER_STRUCT.unpack_from(data, offset)
    if icmp_type != ICMPV4_ECHO_REPLY or code != 0:
        return None
    return ident, seq


def build_icmpv6_echo_request(ident: int, seq: int) -> bytes:
    """Build an ICMPv6 Echo Request (kernel fills RFC 4443 pseudo-header checksum)."""
    return (
        _ECHO_HEADER_STRUCT.pack(
            ICMPV6_ECHO_REQUEST, 0, 0, ident & 0xFFFF, seq & 0xFFFF
        )
        + _ECHO_PAYLOAD
    )


def parse_icmpv6_echo_reply(data: bytes) -> tuple[int, int] | None:
    """Parse an ICMPv6 Echo Reply (kernel strips IPv6 header on both RAW and DGRAM)."""
    if len(data) < 8:
        return None
    icmp_type, code, _cksum, ident, seq = _ECHO_HEADER_STRUCT.unpack_from(data, 0)
    if icmp_type != ICMPV6_ECHO_REPLY or code != 0:
        return None
    return ident, seq


def group_indices_by_ip(ips: list[_T]) -> list[tuple[_T, list[int]]]:
    """Deduplicate probes for devices sharing an IP while keeping every index for RTT fan-out."""
    groups: list[tuple[_T, list[int]]] = []
    pos: dict[_T, int] = {}
    for idx, ip in enumerate(ips):
        existing = pos.get(ip)
        if existing is not None:
            groups[existing][1].append(idx)
        else:
            pos[ip] = len(groups)
            groups.append((ip, [idx]))
    return groups


class DualStackPinger:
    def __init__(
        self,
        concurrency: int = 512,
        socket_buffer_bytes: int = 8 * 1024 * 1024,
        count: int = 3,
        timeout_ms: int = 1000,
        inter_round_delay_ms: int = 50,
    ) -> None:
        self.concurrency = max(concurrency, 1)
        self.socket_buffer_bytes = max(socket_buffer_bytes, 262_144)
        self.count = max(count, 1)
        self.timeout_secs = max(timeout_ms, 50) / 1000.0
        self.inter_round_delay_secs = max(inter_round_delay_ms, 0) / 1000.0
        self._sweep_counter = 0

    def _next_ident(self, salt: int) -> int:
        seq = self._sweep_counter & 0xFFFF
        self._sweep_counter = (self._sweep_counter + 1) & 0xFFFF
        return ((os.getpid() & 0xFFFF) ^ salt ^ ((seq * 0x9E37) & 0xFFFF)) & 0xFFFF

    def _open_socket(self, family: int, proto: int) -> tuple[socket.socket, bool]:
        """Open a non-blocking ICMP socket. Returns (socket, is_raw)."""
        raw_err: OSError | None = None
        for sock_type, is_raw in ((socket.SOCK_RAW, True), (socket.SOCK_DGRAM, False)):
            try:
                sock = socket.socket(family, sock_type, proto)
                sock.setblocking(False)
                for opt in (socket.SO_RCVBUF, socket.SO_SNDBUF):
                    try:
                        sock.setsockopt(
                            socket.SOL_SOCKET, opt, self.socket_buffer_bytes
                        )
                    except OSError:
                        pass
                return sock, is_raw
            except OSError as exc:
                if is_raw:
                    raw_err = exc
                else:
                    raise OSError(
                        f"failed to open ICMP socket (SOCK_RAW: {raw_err}; SOCK_DGRAM: {exc}); "
                        "grant CAP_NET_RAW or configure net.ipv4.ping_group_range"
                    ) from exc
        raise RuntimeError("unreachable")

    async def sweep(self, targets: list[PingTarget]) -> list[PingResult]:
        if not targets:
            return []

        loop = asyncio.get_running_loop()
        v4_targets: list[tuple[PingTarget, ipaddress.IPv4Address]] = []
        v6_targets: list[tuple[PingTarget, ipaddress.IPv6Address]] = []
        unresolved: list[PingTarget] = []

        for target in targets:
            ip = target.target_ip
            if isinstance(ip, ipaddress.IPv4Address) and target.ip_family.matches(ip):
                v4_targets.append((target, ip))
            elif isinstance(ip, ipaddress.IPv6Address) and target.ip_family.matches(ip):
                v6_targets.append((target, ip))
            else:
                unresolved.append(target)

        if unresolved:
            dns_sem = asyncio.Semaphore(64)

            async def _resolve_one(t: PingTarget) -> tuple[PingTarget, IpAddr | None]:
                async with dns_sem:
                    try:
                        host = strip_ip_brackets(t.hostname)
                        infos = await loop.getaddrinfo(
                            host, None, type=socket.SOCK_DGRAM
                        )
                        for info in infos:
                            addr_str = str(info[4][0]).split("%", 1)[0]
                            candidate = ipaddress.ip_address(addr_str)
                            if t.ip_family.matches(candidate):
                                return t, candidate
                    except (OSError, ValueError):
                        pass
                return t, None

            resolved = await asyncio.gather(*(_resolve_one(t) for t in unresolved))
            failed_dns = 0
            for t, ip in resolved:
                if isinstance(ip, ipaddress.IPv4Address):
                    v4_targets.append((t, ip))
                elif isinstance(ip, ipaddress.IPv6Address):
                    v6_targets.append((t, ip))
                else:
                    failed_dns += 1
                    logger.debug(
                        "skipping target with unresolved IP device=%s family=%s",
                        t.hostname,
                        t.ip_family.value,
                    )
            if failed_dns:
                logger.warning(
                    "skipped %d target(s) whose hostname could not be resolved for requested IP family",
                    failed_dns,
                )

        tasks = []
        if v4_targets:
            tasks.append(self._sweep_v4(v4_targets))
        if v6_targets:
            tasks.append(self._sweep_v6(v6_targets))

        results: list[PingResult] = []
        if not tasks:
            return results

        gathered = await asyncio.gather(*tasks, return_exceptions=True)
        for idx, outcome in enumerate(gathered):
            if isinstance(outcome, BaseException):
                if len(tasks) == 2 and idx == 1:
                    logger.warning(
                        "IPv6 ICMP sweep failed (IPv4 results preserved): %s", outcome
                    )
                else:
                    raise outcome
            else:
                results.extend(outcome)
        return results

    async def _sweep_v4(
        self, targets: list[tuple[PingTarget, ipaddress.IPv4Address]]
    ) -> list[PingResult]:
        loop = asyncio.get_running_loop()
        sock, is_raw = self._open_socket(socket.AF_INET, socket.IPPROTO_ICMP)
        base_ident = self._next_ident(0x5049)
        grouped = group_indices_by_ip([str(ip) for _, ip in targets])

        inflight: dict[tuple[str, int], _InflightProbe] = {}
        rtts: dict[int, list[float]] = defaultdict(list)

        def _on_readable() -> None:
            while True:
                try:
                    data, addr = sock.recvfrom(1500)
                except BlockingIOError:
                    break
                except OSError as exc:
                    logger.debug("ICMPv4 recv error: %s", exc)
                    break
                parsed = parse_icmpv4_echo_reply(data, is_raw)
                if parsed is None:
                    continue
                ident, seq = parsed
                if is_raw and ident != base_ident:
                    continue
                probe = inflight.pop((addr[0], seq), None)
                if probe is not None:
                    rtt_ms = (time.monotonic() - probe.sent_at) * 1000.0
                    for dev_idx in probe.dev_indices:
                        rtts[dev_idx].append(rtt_ms)

        loop.add_reader(sock.fileno(), _on_readable)
        try:
            await self._send_rounds(
                sock=sock,
                grouped=grouped,
                inflight=inflight,
                build_pkt=lambda seq: build_icmpv4_echo_request(base_ident, seq),
                make_dest=lambda ip: (ip, 0),
                family_label="ICMPv4",
            )
            deadline = time.monotonic() + self.timeout_secs
            while inflight and time.monotonic() < deadline:
                await asyncio.sleep(0.01)
        finally:
            loop.remove_reader(sock.fileno())
            sock.close()

        return _build_results(
            [(t, ip) for t, ip in targets],
            rtts,
            self.count,
        )

    async def _sweep_v6(
        self, targets: list[tuple[PingTarget, ipaddress.IPv6Address]]
    ) -> list[PingResult]:
        loop = asyncio.get_running_loop()
        sock, is_raw = self._open_socket(socket.AF_INET6, socket.IPPROTO_ICMPV6)
        base_ident = self._next_ident(0x5036)
        grouped = group_indices_by_ip([str(ip) for _, ip in targets])

        inflight: dict[tuple[str, int], _InflightProbe] = {}
        rtts: dict[int, list[float]] = defaultdict(list)

        def _on_readable() -> None:
            while True:
                try:
                    data, addr = sock.recvfrom(1500)
                except BlockingIOError:
                    break
                except OSError as exc:
                    logger.debug("ICMPv6 recv error: %s", exc)
                    break
                parsed = parse_icmpv6_echo_reply(data)
                if parsed is None:
                    continue
                ident, seq = parsed
                if is_raw and ident != base_ident:
                    continue
                src_ip = str(ipaddress.IPv6Address(addr[0].split("%", 1)[0]))
                probe = inflight.pop((src_ip, seq), None)
                if probe is not None:
                    rtt_ms = (time.monotonic() - probe.sent_at) * 1000.0
                    for dev_idx in probe.dev_indices:
                        rtts[dev_idx].append(rtt_ms)

        loop.add_reader(sock.fileno(), _on_readable)
        try:
            await self._send_rounds(
                sock=sock,
                grouped=grouped,
                inflight=inflight,
                build_pkt=lambda seq: build_icmpv6_echo_request(base_ident, seq),
                make_dest=lambda ip: (ip, 0, 0, 0),
                family_label="ICMPv6",
            )
            deadline = time.monotonic() + self.timeout_secs
            while inflight and time.monotonic() < deadline:
                await asyncio.sleep(0.01)
        finally:
            loop.remove_reader(sock.fileno())
            sock.close()

        return _build_results(
            [(t, ip) for t, ip in targets],
            rtts,
            self.count,
        )

    async def _send_rounds(
        self,
        sock: socket.socket,
        grouped: list[tuple[str, list[int]]],
        inflight: dict[tuple[str, int], _InflightProbe],
        build_pkt,
        make_dest,
        family_label: str,
    ) -> None:
        # Cap burst size to <= 512 to avoid overflowing Linux qdisc buffers (ENOBUFS)
        batch_yield = min(max(self.concurrency, 64), 512)
        for round_idx in range(self.count):
            seq = round_idx + 1
            pkt = build_pkt(seq)
            sent_in_batch = 0
            for ip, dev_indices in grouped:
                inflight[(ip, seq)] = _InflightProbe(
                    dev_indices=dev_indices,
                    sent_at=time.monotonic(),
                )
                dest = make_dest(ip)
                try:
                    await _send_nonblocking(sock, pkt, dest)
                except OSError as exc:
                    inflight.pop((ip, seq), None)
                    logger.warning("%s send to %s failed: %s", family_label, ip, exc)
                sent_in_batch += 1
                if sent_in_batch >= batch_yield:
                    sent_in_batch = 0
                    await asyncio.sleep(0)
            if round_idx + 1 < self.count and self.inter_round_delay_secs > 0:
                await asyncio.sleep(self.inter_round_delay_secs)


async def _send_nonblocking(sock: socket.socket, pkt: bytes, dest: tuple) -> None:
    enobufs_retries = 0
    for _ in range(16):
        try:
            sock.sendto(pkt, dest)
            return
        except BlockingIOError:
            await asyncio.sleep(0.001)
        except OSError as exc:
            if exc.errno == errno.ENOBUFS and enobufs_retries < 6:
                enobufs_retries += 1
                await asyncio.sleep(0.002 * enobufs_retries)
                continue
            raise
    sock.sendto(pkt, dest)


def _build_results(
    targets: list[tuple[PingTarget, IpAddr]],
    rtts: dict[int, list[float]],
    count: int,
) -> list[PingResult]:
    now_ts = int(time.time())
    results: list[PingResult] = []
    for idx, (target, ip) in enumerate(targets):
        samples = rtts.get(idx)
        if samples:
            rcv = min(len(samples), count)
            loss_pct = (count - rcv) / count * 100.0
            min_ms = min(samples)
            max_ms = max(samples)
            avg_ms = sum(samples) / len(samples)
        else:
            rcv = 0
            loss_pct = 100.0
            min_ms = None
            avg_ms = None
            max_ms = None
        results.append(
            PingResult(
                device_id=target.device_id,
                hostname=target.hostname,
                target_ip=ip,
                timestamp=now_ts,
                xmt=count,
                rcv=rcv,
                loss_pct=loss_pct,
                min_ms=min_ms,
                avg_ms=avg_ms,
                max_ms=max_ms,
            )
        )
    return results
