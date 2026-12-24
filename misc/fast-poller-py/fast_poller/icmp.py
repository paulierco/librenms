"""High-speed dual-stack async ICMPv4 / ICMPv6 Echo sweep engine with shared-IP fan-out."""

from __future__ import annotations

import asyncio
from collections import defaultdict
from dataclasses import dataclass
import ipaddress
import logging
import os
import socket
import struct
import time
from typing import TypeVar

from .models import DeviceInventory, IpAddr, PingResult, strip_ip_brackets

logger = logging.getLogger(__name__)

ICMP_ECHO_REQUEST = 8
ICMP_ECHO_REPLY = 0
ICMPV6_ECHO_REQUEST = 128
ICMPV6_ECHO_REPLY = 129

_ECHO_PAYLOAD = b"LNMSFAST"
_HDR = struct.Struct("!BBHHH")
_T = TypeVar("_T")


@dataclass(slots=True)
class _InflightProbe:
    dev_indices: list[int]
    sent_at: float


def icmp_checksum(data: bytes) -> int:
    length = len(data)
    if length == 16:
        total = sum(struct.unpack("!8H", data))
    else:
        even_len = length & ~1
        total = sum(struct.unpack(f"!{even_len // 2}H", data[:even_len]))
        if length & 1:
            total += data[-1] << 8
    while total >> 16:
        total = (total & 0xFFFF) + (total >> 16)
    return (~total) & 0xFFFF


def build_echo_request(ident: int, seq: int) -> bytes:
    pkt_zero = (
        _HDR.pack(ICMP_ECHO_REQUEST, 0, 0, ident & 0xFFFF, seq & 0xFFFF) + _ECHO_PAYLOAD
    )
    ck = icmp_checksum(pkt_zero)
    return (
        _HDR.pack(ICMP_ECHO_REQUEST, 0, ck, ident & 0xFFFF, seq & 0xFFFF)
        + _ECHO_PAYLOAD
    )


def parse_echo_reply(data: bytes, includes_ip_header: bool) -> tuple[int, int] | None:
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
    t, c, _ck, ident, seq = _HDR.unpack_from(data, offset)
    return (ident, seq) if t == ICMP_ECHO_REPLY and c == 0 else None


def build_icmpv6_echo_request(ident: int, seq: int) -> bytes:
    return (
        _HDR.pack(ICMPV6_ECHO_REQUEST, 0, 0, ident & 0xFFFF, seq & 0xFFFF)
        + _ECHO_PAYLOAD
    )


def parse_icmpv6_echo_reply(data: bytes) -> tuple[int, int] | None:
    if len(data) < 8:
        return None
    t, c, _ck, ident, seq = _HDR.unpack_from(data, 0)
    return (ident, seq) if t == ICMPV6_ECHO_REPLY and c == 0 else None


def group_indices_by_ip(ips: list[_T]) -> list[tuple[_T, list[int]]]:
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


class IcmpSweeper:
    def __init__(
        self,
        concurrency: int = 512,
        socket_buffer_bytes: int = 8 * 1024 * 1024,
        count: int = 3,
        timeout_ms: int = 1000,
    ) -> None:
        self.concurrency = max(1, concurrency)
        self.socket_buffer_bytes = max(262_144, socket_buffer_bytes)
        self.count = max(1, count)
        self.timeout_secs = max(50, timeout_ms) / 1000.0
        self._sweep_counter = 0

    def _next_ident(self, salt: int) -> int:
        seq = self._sweep_counter & 0xFFFF
        self._sweep_counter = (self._sweep_counter + 1) & 0xFFFF
        return ((os.getpid() & 0xFFFF) ^ salt ^ ((seq * 0x9E37) & 0xFFFF)) & 0xFFFF

    def _open_socket(self, family: int, proto: int) -> tuple[socket.socket, bool]:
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
                        f"failed to open ICMP socket (SOCK_RAW: {raw_err}; SOCK_DGRAM: {exc})"
                    ) from exc
        raise RuntimeError("unreachable")

    async def sweep(self, devices: list[DeviceInventory]) -> list[PingResult]:
        if not devices:
            return []

        loop = asyncio.get_running_loop()
        v4: list[tuple[DeviceInventory, ipaddress.IPv4Address]] = []
        v6: list[tuple[DeviceInventory, ipaddress.IPv6Address]] = []
        unresolved: list[DeviceInventory] = []

        for d in devices:
            if isinstance(d.target_ip, ipaddress.IPv4Address):
                v4.append((d, d.target_ip))
            elif isinstance(d.target_ip, ipaddress.IPv6Address):
                v6.append((d, d.target_ip))
            else:
                unresolved.append(d)

        if unresolved:
            dns_sem = asyncio.Semaphore(64)

            async def _res(d: DeviceInventory) -> tuple[DeviceInventory, IpAddr | None]:
                async with dns_sem:
                    try:
                        infos = await loop.getaddrinfo(
                            strip_ip_brackets(d.hostname), None, type=socket.SOCK_DGRAM
                        )
                        if infos:
                            return d, ipaddress.ip_address(
                                str(infos[0][4][0]).split("%", 1)[0]
                            )
                    except (OSError, ValueError):
                        pass
                return d, None

            failed_dns = 0
            for d, ip in await asyncio.gather(*(_res(x) for x in unresolved)):
                if isinstance(ip, ipaddress.IPv4Address):
                    v4.append((d, ip))
                elif isinstance(ip, ipaddress.IPv6Address):
                    v6.append((d, ip))
                else:
                    failed_dns += 1
            if failed_dns:
                logger.warning(
                    "skipped %d ICMP target(s) whose hostname could not be resolved",
                    failed_dns,
                )

        tasks = []
        if v4:
            tasks.append(self._sweep_family(v4, is_v6=False))
        if v6:
            tasks.append(self._sweep_family(v6, is_v6=True))
        if not tasks:
            return []

        out: list[PingResult] = []
        outcomes = await asyncio.gather(*tasks, return_exceptions=True)
        for idx, res in enumerate(outcomes):
            if isinstance(res, BaseException):
                if len(tasks) == 2 and idx == 1:
                    logger.warning("IPv6 ICMP sweep failed (IPv4 preserved): %s", res)
                else:
                    raise res
            else:
                out.extend(res)
        return out

    async def _sweep_family(
        self, targets: list[tuple[DeviceInventory, IpAddr]], is_v6: bool
    ) -> list[PingResult]:
        loop = asyncio.get_running_loop()
        if is_v6:
            sock, is_raw = self._open_socket(socket.AF_INET6, socket.IPPROTO_ICMPV6)
            base_ident = self._next_ident(0x4C36)
        else:
            sock, is_raw = self._open_socket(socket.AF_INET, socket.IPPROTO_ICMP)
            base_ident = self._next_ident(0x4C4E)

        grouped = group_indices_by_ip([str(ip) for _, ip in targets])
        inflight: dict[tuple[str, int], _InflightProbe] = {}
        rtts: dict[int, list[float]] = defaultdict(list)

        def _on_readable() -> None:
            while True:
                try:
                    data, addr = sock.recvfrom(1500)
                except BlockingIOError:
                    break
                except OSError:
                    break
                parsed = (
                    parse_icmpv6_echo_reply(data)
                    if is_v6
                    else parse_echo_reply(data, is_raw)
                )
                if parsed is None:
                    continue
                ident, seq = parsed
                if is_raw and ident != base_ident:
                    continue
                src = (
                    str(ipaddress.IPv6Address(addr[0].split("%", 1)[0]))
                    if is_v6
                    else addr[0]
                )
                probe = inflight.pop((src, seq), None)
                if probe is not None:
                    rtt_ms = (time.monotonic() - probe.sent_at) * 1000.0
                    for idx in probe.dev_indices:
                        rtts[idx].append(rtt_ms)

        loop.add_reader(sock.fileno(), _on_readable)
        try:
            batch_yield = max(self.concurrency, 64)
            for round_i in range(self.count):
                seq = round_i + 1
                pkt = (
                    build_icmpv6_echo_request(base_ident, seq)
                    if is_v6
                    else build_echo_request(base_ident, seq)
                )
                sent = 0
                for ip_str, dev_indices in grouped:
                    inflight[(ip_str, seq)] = _InflightProbe(
                        dev_indices=dev_indices, sent_at=time.monotonic()
                    )
                    dest = (ip_str, 0, 0, 0) if is_v6 else (ip_str, 0)
                    try:
                        sock.sendto(pkt, dest)
                    except BlockingIOError:
                        await asyncio.sleep(0.001)
                        try:
                            sock.sendto(pkt, dest)
                        except OSError:
                            inflight.pop((ip_str, seq), None)
                    except OSError:
                        inflight.pop((ip_str, seq), None)
                    sent += 1
                    if sent >= batch_yield:
                        sent = 0
                        await asyncio.sleep(0)
                if round_i + 1 < self.count:
                    await asyncio.sleep(0.05)

            deadline = time.monotonic() + self.timeout_secs
            while inflight and time.monotonic() < deadline:
                await asyncio.sleep(0.01)
        finally:
            loop.remove_reader(sock.fileno())
            sock.close()

        now_ts = int(time.time())
        results: list[PingResult] = []
        for idx, (dev, ip) in enumerate(targets):
            samples = rtts.get(idx)
            if samples:
                rcv = min(len(samples), self.count)
                loss = (self.count - rcv) / self.count * 100.0
                mn, mx, avg = min(samples), max(samples), sum(samples) / len(samples)
            else:
                rcv, loss, mn, mx, avg = 0, 100.0, None, None, None
            results.append(
                PingResult(
                    device_id=dev.device_id,
                    hostname=dev.hostname,
                    target_ip=ip,
                    timestamp=now_ts,
                    xmt=self.count,
                    rcv=rcv,
                    loss_pct=loss,
                    min_ms=mn,
                    avg_ms=avg,
                    max_ms=mx,
                )
            )
        return results
