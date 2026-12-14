"""High-throughput async UDP SNMPv1/v2c/v3 poller using multiplexed asyncio sockets."""

from __future__ import annotations

import asyncio
from dataclasses import dataclass
import ipaddress
import logging
import socket
import time

from ..models import (
    DeviceInventory,
    DevicePollOutcome,
    MempoolSample,
    Oid,
    PortSample,
    ProcessorSample,
    SnmpVersion,
    adjust_available_mempools,
    compute_mempool_usage,
    compute_processor_usage,
    map_if_status,
)
from .adaptive import AdaptiveRegistry
from .ber import (
    PDU_GET_BULK_REQUEST,
    PDU_GET_REQUEST,
    PDU_REPORT,
    TAG_NULL,
    BerError,
    SnmpPdu,
    SnmpValue,
    VarBind,
    decode_v1_v2c_message,
    encode_get_bulk_request,
    encode_get_next_request,
    encode_get_request,
)
from .oids import (
    WALK_GROUPS_V1,
    WALK_GROUPS_V2C,
    PortOidKind,
    classify_port_oid,
    oid_starts_with,
)
from .v3 import (
    MSG_FLAG_AUTH,
    OID_USM_NOT_IN_TIME_WINDOWS,
    OID_USM_UNKNOWN_ENGINE_IDS,
    EngineState,
    decode_v3_message,
    encode_v3_discovery,
    encode_v3_message,
)

logger = logging.getLogger(__name__)

SNMP_ERR_TOO_BIG = 1
SNMP_ERR_NO_SUCH_NAME = 2


@dataclass(slots=True)
class SnmpPollOptions:
    poll_ports: bool = True
    poll_processors: bool = True
    poll_mempools: bool = True
    max_oids_per_get: int = 20


class _UdpMuxProtocol(asyncio.DatagramProtocol):
    """Single shared non-blocking UDP socket multiplexed across thousands of devices."""

    def __init__(
        self, pending: dict[tuple[str, int, int], asyncio.Future[bytes]]
    ) -> None:
        self.pending = pending
        self.transport: asyncio.DatagramTransport | None = None

    def connection_made(self, transport: asyncio.BaseTransport) -> None:
        self.transport = transport  # type: ignore[assignment]

    def datagram_received(self, data: bytes, addr: tuple) -> None:
        # Fast-extract request_id (v1/v2c) or msg_id (v3) to wake the right Future
        raw_ip = str(addr[0]).split("%", 1)[0]
        if ":" in raw_ip:
            try:
                peer_ip = str(ipaddress.IPv6Address(raw_ip))
            except ValueError:
                peer_ip = raw_ip
        else:
            peer_ip = raw_ip
        peer_port = int(addr[1])
        key_id = _peek_correlation_id(data)
        if key_id is None:
            return
        fut = self.pending.pop((peer_ip, peer_port, key_id), None)
        if fut is not None and not fut.done():
            fut.set_result(data)

    def error_received(self, exc: Exception) -> None:
        logger.debug("SNMP UDP socket error: %s", exc)


def _peek_correlation_id(packet: bytes) -> int | None:
    """Fast O(1) peek of SNMPv1/v2c request-id or SNMPv3 msgID without decoding varbinds."""
    try:
        from .ber import TAG_INTEGER, TAG_SEQUENCE, decode_integer_body, read_tlv

        mv = memoryview(packet)
        tag, s, _e, _ = read_tlv(mv, 0)
        if tag != TAG_SEQUENCE:
            return None
        t_v, vs, ve, cur = read_tlv(mv, s)
        if t_v != TAG_INTEGER:
            return None
        ver = decode_integer_body(mv, vs, ve)
        if ver == 3:
            # msgGlobalData SEQUENCE -> first element is msgID INTEGER
            t_gd, gds, _gde, _ = read_tlv(mv, cur)
            if t_gd != TAG_SEQUENCE:
                return None
            t_mid, ms, me, _ = read_tlv(mv, gds)
            if t_mid != TAG_INTEGER:
                return None
            return decode_integer_body(mv, ms, me)
        # v1/v2c -> skip community -> PDU -> first element is request-id INTEGER
        _, _cs, _ce, cur = read_tlv(mv, cur)
        _, pdu_s, _pdu_e, _ = read_tlv(mv, cur)
        t_rid, rs, re_, _ = read_tlv(mv, pdu_s)
        if t_rid != TAG_INTEGER:
            return None
        return decode_integer_body(mv, rs, re_)
    except BerError:
        return None


class SnmpPoller:
    def __init__(
        self,
        adaptive: AdaptiveRegistry,
        concurrency: int = 256,
        socket_buffer_bytes: int = 8 * 1024 * 1024,
        max_retries: int = 2,
        options: SnmpPollOptions | None = None,
    ) -> None:
        self.adaptive = adaptive
        self.concurrency = max(1, concurrency)
        self.socket_buffer_bytes = max(262_144, socket_buffer_bytes)
        self.max_retries = max(0, max_retries)
        self.options = options or SnmpPollOptions()
        self._next_id = 1
        self._v3_engines: dict[int, EngineState] = {}

    def _alloc_id(self) -> int:
        val = self._next_id
        self._next_id = 1 if val >= 0x7FFF_FF00 else val + 1
        return val

    async def _open_udp_mux(
        self, family: int
    ) -> tuple[
        asyncio.DatagramTransport, dict[tuple[str, int, int], asyncio.Future[bytes]]
    ]:
        loop = asyncio.get_running_loop()
        pending: dict[tuple[str, int, int], asyncio.Future[bytes]] = {}
        sock = socket.socket(family, socket.SOCK_DGRAM)
        sock.setblocking(False)
        for opt in (socket.SO_RCVBUF, socket.SO_SNDBUF):
            try:
                sock.setsockopt(socket.SOL_SOCKET, opt, self.socket_buffer_bytes)
            except OSError:
                pass
        bind_addr = ("::", 0) if family == socket.AF_INET6 else ("0.0.0.0", 0)
        sock.bind(bind_addr)
        transport, _ = await loop.create_datagram_endpoint(
            lambda: _UdpMuxProtocol(pending), sock=sock
        )
        return transport, pending

    async def poll_devices(
        self, devices: list[DeviceInventory]
    ) -> list[DevicePollOutcome]:
        if not devices:
            return []

        transport_v4, pending_v4 = await self._open_udp_mux(socket.AF_INET)
        transport_v6: asyncio.DatagramTransport | None = None
        pending_v6: dict[tuple[str, int, int], asyncio.Future[bytes]] = {}

        has_v6 = any(isinstance(d.target_ip, ipaddress.IPv6Address) for d in devices)
        if has_v6:
            try:
                transport_v6, pending_v6 = await self._open_udp_mux(socket.AF_INET6)
            except OSError as exc:
                logger.warning("IPv6 UDP socket unavailable: %s", exc)

        sem = asyncio.Semaphore(self.concurrency)

        async def _poll_one(dev: DeviceInventory) -> DevicePollOutcome:
            async with sem:
                return await self._poll_device(
                    dev, transport_v4, pending_v4, transport_v6, pending_v6
                )

        try:
            return list(await asyncio.gather(*(_poll_one(d) for d in devices)))
        finally:
            transport_v4.close()
            if transport_v6 is not None:
                transport_v6.close()

    async def _send_recv(
        self,
        transport: asyncio.DatagramTransport,
        pending: dict[tuple[str, int, int], asyncio.Future[bytes]],
        peer_ip: str,
        peer_port: int,
        corr_id: int,
        payload: bytes,
        timeout_secs: float,
    ) -> tuple[bytes, float]:
        loop = asyncio.get_running_loop()
        key = (peer_ip, peer_port, corr_id)
        fut: asyncio.Future[bytes] = loop.create_future()
        pending[key] = fut
        t0 = time.monotonic()
        try:
            transport.sendto(payload, (peer_ip, peer_port))
            data = await asyncio.wait_for(fut, timeout=timeout_secs)
            return data, (time.monotonic() - t0) * 1000.0
        finally:
            pending.pop(key, None)

    async def _exchange_pdu(
        self,
        dev: DeviceInventory,
        transport: asyncio.DatagramTransport,
        pending: dict[tuple[str, int, int], asyncio.Future[bytes]],
        peer_ip: str,
        pdu: SnmpPdu,
        counters: list[int],  # [packets_sent, retries]
    ) -> SnmpPdu:
        max_retries = dev.retries if dev.retries is not None else self.max_retries
        prof = self.adaptive.get(dev.device_id)
        timeout_secs = prof.timeout_ms(self.adaptive.bounds, dev.timeout_ms) / 1000.0

        if dev.snmp_version == SnmpVersion.V3:
            return await self._exchange_v3(
                dev,
                transport,
                pending,
                peer_ip,
                pdu,
                timeout_secs,
                max_retries,
                counters,
            )

        comm = dev.community.encode("utf-8")
        ver_int = 0 if dev.snmp_version == SnmpVersion.V1 else 1
        last_err: Exception | None = None

        for attempt in range(max_retries + 1):
            req_id = self._alloc_id()
            pdu.request_id = req_id
            if pdu.pdu_type == PDU_GET_BULK_REQUEST:
                pkt = encode_get_bulk_request(
                    comm,
                    req_id,
                    pdu.error_status,
                    pdu.error_index,
                    [vb.oid for vb in pdu.varbinds],
                )
            elif pdu.pdu_type == PDU_GET_REQUEST:
                pkt = encode_get_request(
                    ver_int, comm, req_id, [vb.oid for vb in pdu.varbinds]
                )
            else:
                pkt = encode_get_next_request(
                    ver_int, comm, req_id, [vb.oid for vb in pdu.varbinds]
                )

            counters[0] += 1
            if attempt > 0:
                counters[1] += 1
            try:
                raw, rtt_ms = await self._send_recv(
                    transport,
                    pending,
                    peer_ip,
                    dev.snmp_port,
                    req_id,
                    pkt,
                    timeout_secs,
                )
                msg = decode_v1_v2c_message(raw)
                self.adaptive.record_success(dev.device_id, rtt_ms)
                return msg.pdu
            except (asyncio.TimeoutError, BerError) as exc:
                last_err = exc
                if isinstance(exc, asyncio.TimeoutError):
                    self.adaptive.record_timeout(dev.device_id)
                    prof = self.adaptive.get(dev.device_id)
                    timeout_secs = (
                        prof.timeout_ms(self.adaptive.bounds, dev.timeout_ms) / 1000.0
                    )

        raise TimeoutError(f"SNMP timeout/error on {dev.hostname}: {last_err}")

    async def _ensure_v3_engine(
        self,
        dev: DeviceInventory,
        transport: asyncio.DatagramTransport,
        pending: dict[tuple[str, int, int], asyncio.Future[bytes]],
        peer_ip: str,
        timeout_secs: float,
        max_retries: int,
        counters: list[int],
    ) -> EngineState:
        cached = self._v3_engines.get(dev.device_id)
        if cached is not None:
            return cached

        last_err: Exception | None = None
        for attempt in range(max_retries + 1):
            msg_id = self._alloc_id()
            req_id = self._alloc_id()
            pkt = encode_v3_discovery(msg_id, req_id)
            counters[0] += 1
            if attempt > 0:
                counters[1] += 1
            try:
                raw, rtt_ms = await self._send_recv(
                    transport,
                    pending,
                    peer_ip,
                    dev.snmp_port,
                    msg_id,
                    pkt,
                    timeout_secs,
                )
                decoded = decode_v3_message(raw, None)
                is_unknown_eng = any(
                    vb.oid == OID_USM_UNKNOWN_ENGINE_IDS for vb in decoded.pdu.varbinds
                )
                if (
                    decoded.pdu.pdu_type == PDU_REPORT
                    and decoded.engine_id
                    and is_unknown_eng
                ):
                    st = EngineState(
                        engine_id=decoded.engine_id,
                        engine_boots=decoded.engine_boots,
                        engine_time=decoded.engine_time,
                        synced_at=time.monotonic(),
                    )
                    self._v3_engines[dev.device_id] = st
                    self.adaptive.record_success(dev.device_id, rtt_ms)
                    return st
            except (asyncio.TimeoutError, BerError) as exc:
                last_err = exc
                if isinstance(exc, asyncio.TimeoutError):
                    self.adaptive.record_timeout(dev.device_id)

        raise TimeoutError(
            f"SNMPv3 engine discovery failed on {dev.hostname}: {last_err}"
        )

    async def _exchange_v3(
        self,
        dev: DeviceInventory,
        transport: asyncio.DatagramTransport,
        pending: dict[tuple[str, int, int], asyncio.Future[bytes]],
        peer_ip: str,
        pdu: SnmpPdu,
        timeout_secs: float,
        max_retries: int,
        counters: list[int],
    ) -> SnmpPdu:
        creds = dev.snmp_v3
        if creds is None:
            raise ValueError(f"device {dev.hostname} has v3 without credentials")

        engine = await self._ensure_v3_engine(
            dev, transport, pending, peer_ip, timeout_secs, max_retries, counters
        )
        last_err: Exception | None = None

        for attempt in range(max_retries + 2):
            msg_id = self._alloc_id()
            pdu.request_id = self._alloc_id()
            pkt = encode_v3_message(msg_id, creds, engine, pdu)
            counters[0] += 1
            if attempt > 0:
                counters[1] += 1
            try:
                raw, rtt_ms = await self._send_recv(
                    transport,
                    pending,
                    peer_ip,
                    dev.snmp_port,
                    msg_id,
                    pkt,
                    timeout_secs,
                )
                decoded = decode_v3_message(raw, creds)
                if decoded.pdu.pdu_type == PDU_REPORT:
                    has_auth = bool(decoded.msg_flags & MSG_FLAG_AUTH)
                    is_not_in_time = any(
                        vb.oid == OID_USM_NOT_IN_TIME_WINDOWS
                        for vb in decoded.pdu.varbinds
                    )
                    is_unknown_eng = any(
                        vb.oid == OID_USM_UNKNOWN_ENGINE_IDS
                        for vb in decoded.pdu.varbinds
                    )
                    # RFC 3414: NotInTimeWindows MUST be authenticated when auth is configured;
                    # UnknownEngineIDs is only accepted unauthenticated when engine_id genuinely changed.
                    allow_resync = False
                    if is_not_in_time:
                        allow_resync = has_auth or not creds.auth_level.requires_auth()
                    elif is_unknown_eng:
                        allow_resync = bool(
                            decoded.engine_id and decoded.engine_id != engine.engine_id
                        )

                    if allow_resync and decoded.engine_id and attempt < max_retries + 1:
                        engine = EngineState(
                            engine_id=decoded.engine_id,
                            engine_boots=decoded.engine_boots,
                            engine_time=decoded.engine_time,
                            synced_at=time.monotonic(),
                        )
                        self._v3_engines[dev.device_id] = engine
                        continue
                    raise BerError(
                        f"SNMPv3 USM Report PDU rejected/unrecoverable: {decoded.pdu.varbinds}"
                    )

                if decoded.engine_id:
                    self._v3_engines[dev.device_id] = EngineState(
                        engine_id=decoded.engine_id,
                        engine_boots=decoded.engine_boots,
                        engine_time=decoded.engine_time,
                        synced_at=time.monotonic(),
                    )
                self.adaptive.record_success(dev.device_id, rtt_ms)
                return decoded.pdu
            except (asyncio.TimeoutError, BerError) as exc:
                last_err = exc
                if isinstance(exc, asyncio.TimeoutError):
                    self.adaptive.record_timeout(dev.device_id)

        raise TimeoutError(f"SNMPv3 exchange failed on {dev.hostname}: {last_err}")

    async def _poll_device(
        self,
        dev: DeviceInventory,
        transport_v4: asyncio.DatagramTransport,
        pending_v4: dict[tuple[str, int, int], asyncio.Future[bytes]],
        transport_v6: asyncio.DatagramTransport | None,
        pending_v6: dict[tuple[str, int, int], asyncio.Future[bytes]],
    ) -> DevicePollOutcome:
        started = time.monotonic()
        outcome = DevicePollOutcome(device_id=dev.device_id, hostname=dev.hostname)
        counters = [0, 0]

        ip = dev.target_ip
        if ip is None:
            try:
                loop = asyncio.get_running_loop()
                infos = await loop.getaddrinfo(
                    dev.hostname, None, type=socket.SOCK_DGRAM
                )
                if infos:
                    ip = ipaddress.ip_address(str(infos[0][4][0]).split("%", 1)[0])
            except (OSError, ValueError):
                ip = None

        if ip is None:
            outcome.error = f"unresolved target IP for {dev.hostname}"
            return outcome

        if isinstance(ip, ipaddress.IPv6Address):
            if transport_v6 is None:
                outcome.error = "IPv6 UDP socket unavailable"
                return outcome
            transport = transport_v6
            pending = pending_v6
        else:
            transport = transport_v4
            pending = pending_v4

        peer_ip = str(ip)
        now_ts = int(time.time())

        try:
            if self.options.poll_ports and dev.ports_by_index:
                samples, ports_ok = await self._poll_ports(
                    dev, transport, pending, peer_ip, now_ts, counters
                )
                outcome.samples = samples
                outcome.ports_complete = ports_ok and bool(samples)
            if self.options.poll_processors and dev.processors:
                procs, complete = await self._poll_processors(
                    dev, transport, pending, peer_ip, now_ts, counters
                )
                outcome.processor_samples = procs
                outcome.processors_complete = complete and dev.all_processors_numeric
            if self.options.poll_mempools and dev.mempools:
                mems, complete = await self._poll_mempools(
                    dev, transport, pending, peer_ip, now_ts, counters
                )
                outcome.mempool_samples = mems
                outcome.mempools_complete = complete and dev.all_mempools_numeric
        except Exception as exc:
            outcome.error = str(exc)

        outcome.packets_sent = counters[0]
        outcome.retries = counters[1]
        outcome.elapsed_ms = int((time.monotonic() - started) * 1000)
        outcome.max_repeaters_used = self.adaptive.get(dev.device_id).max_repeaters
        return outcome

    async def _poll_ports(
        self,
        dev: DeviceInventory,
        transport: asyncio.DatagramTransport,
        pending: dict[tuple[str, int, int], asyncio.Future[bytes]],
        peer_ip: str,
        now_ts: int,
        counters: list[int],
    ) -> tuple[list[PortSample], bool]:
        groups = (
            WALK_GROUPS_V1 if dev.snmp_version == SnmpVersion.V1 else WALK_GROUPS_V2C
        )
        samples_by_idx: dict[int, PortSample] = {}
        high_speed_seen: set[int] = set()
        ports_complete = True

        for base_cols in groups:
            active_bases = list(base_cols)
            cursors = list(base_cols)
            deferred: list[tuple[Oid, Oid]] = []
            max_iters = 512

            for _ in range(max_iters):
                if not active_bases:
                    if deferred:
                        b, c = deferred.pop()
                        active_bases = [b]
                        cursors = [c]
                    else:
                        break
                max_tb_attempts = 7
                local_per_col_cap: int | None = None
                resp: SnmpPdu | None = None
                for tb_attempt in range(max_tb_attempts):
                    prof = self.adaptive.get(dev.device_id)
                    if dev.snmp_version == SnmpVersion.V1:
                        per_col_rep = 1
                        req_pdu = SnmpPdu(
                            pdu_type=0xA1,
                            request_id=0,
                            error_status=0,
                            error_index=0,
                            varbinds=[VarBind(c, SnmpValue(TAG_NULL)) for c in cursors],
                        )
                    else:
                        cols = len(cursors)
                        per_col_rep = max(1, prof.max_repeaters // max(1, cols))
                        if local_per_col_cap is not None:
                            per_col_rep = min(per_col_rep, local_per_col_cap)
                        req_pdu = SnmpPdu(
                            pdu_type=PDU_GET_BULK_REQUEST,
                            request_id=0,
                            error_status=0,
                            error_index=per_col_rep,
                            varbinds=[VarBind(c, SnmpValue(TAG_NULL)) for c in cursors],
                        )

                    resp = await self._exchange_pdu(
                        dev, transport, pending, peer_ip, req_pdu, counters
                    )
                    if resp.error_status == SNMP_ERR_TOO_BIG:
                        if (
                            dev.snmp_version != SnmpVersion.V1
                            and per_col_rep > 1
                            and tb_attempt + 1 < max_tb_attempts
                        ):
                            self.adaptive.record_timeout(dev.device_id)
                            local_per_col_cap = max(1, per_col_rep // 2)
                            counters[1] += 1
                            continue
                        break
                    break

                if resp is None:
                    ports_complete = False
                    break

                if resp.error_status == SNMP_ERR_TOO_BIG:
                    if len(active_bases) > 1:
                        mid = len(active_bases) // 2
                        for b, c in zip(active_bases[mid:], cursors[mid:]):
                            deferred.append((b, c))
                        active_bases = active_bases[:mid]
                        cursors = cursors[:mid]
                        counters[1] += 1
                        continue
                    raise RuntimeError(
                        f"SNMP tooBig on {dev.hostname} even with single column and 1 repetition"
                    )

                if resp.error_status == SNMP_ERR_NO_SUCH_NAME:
                    err_idx = resp.error_index
                    if 1 <= err_idx <= len(active_bases):
                        del active_bases[err_idx - 1]
                        del cursors[err_idx - 1]
                        continue
                    active_bases = []
                    cursors = []
                    continue

                if resp.error_status != 0:
                    raise RuntimeError(
                        f"SNMP walk failed on {dev.hostname} error_status={resp.error_status} "
                        f"error_index={resp.error_index}"
                    )

                if not resp.varbinds:
                    active_bases = []
                    cursors = []
                    continue

                num_cols = len(active_bases)
                next_bases: list[Oid] = []
                next_cursors: list[Oid] = []

                for col_i in range(num_cols):
                    base = active_bases[col_i]
                    last_cursor = cursors[col_i]
                    still_in_subtree = False
                    newest_oid = last_cursor

                    for vb_idx in range(col_i, len(resp.varbinds), num_cols):
                        vb = resp.varbinds[vb_idx]
                        if vb.value.is_end_of_mib():
                            still_in_subtree = False
                            break
                        if not oid_starts_with(vb.oid, base):
                            still_in_subtree = False
                            break
                        if vb.oid <= newest_oid:
                            still_in_subtree = False
                            break
                        newest_oid = vb.oid
                        still_in_subtree = True
                        _apply_port_varbind(
                            dev, samples_by_idx, high_speed_seen, vb, now_ts
                        )

                    if still_in_subtree:
                        next_bases.append(base)
                        next_cursors.append(newest_oid)

                active_bases = next_bases
                cursors = next_cursors

        return list(samples_by_idx.values()), ports_complete

    async def _get_oids_batched(
        self,
        dev: DeviceInventory,
        transport: asyncio.DatagramTransport,
        pending: dict[tuple[str, int, int], asyncio.Future[bytes]],
        peer_ip: str,
        oids: list[Oid],
        counters: list[int],
    ) -> dict[Oid, SnmpValue]:
        chunk_size = max(1, self.options.max_oids_per_get)
        values_by_oid: dict[Oid, SnmpValue] = {}
        for i in range(0, len(oids), chunk_size):
            batch = oids[i : i + chunk_size]
            req = SnmpPdu(
                pdu_type=PDU_GET_REQUEST,
                request_id=0,
                error_status=0,
                error_index=0,
                varbinds=[VarBind(o, SnmpValue(TAG_NULL)) for o in batch],
            )
            resp = await self._exchange_pdu(
                dev, transport, pending, peer_ip, req, counters
            )
            # SNMPv1 returns noSuchName (2) or tooBig (1) for the entire batch; fall back per-OID
            if (
                resp.error_status in (SNMP_ERR_NO_SUCH_NAME, SNMP_ERR_TOO_BIG)
                and len(batch) > 1
            ):
                for single in batch:
                    s_req = SnmpPdu(
                        pdu_type=PDU_GET_REQUEST,
                        request_id=0,
                        error_status=0,
                        error_index=0,
                        varbinds=[VarBind(single, SnmpValue(TAG_NULL))],
                    )
                    try:
                        s_resp = await self._exchange_pdu(
                            dev, transport, pending, peer_ip, s_req, counters
                        )
                        if s_resp.error_status == 0:
                            for vb in s_resp.varbinds:
                                values_by_oid[vb.oid] = vb.value
                    except (TimeoutError, BerError):
                        pass
                continue
            if resp.error_status == 0:
                for vb in resp.varbinds:
                    values_by_oid[vb.oid] = vb.value
        return values_by_oid

    async def _poll_processors(
        self,
        dev: DeviceInventory,
        transport: asyncio.DatagramTransport,
        pending: dict[tuple[str, int, int], asyncio.Future[bytes]],
        peer_ip: str,
        now_ts: int,
        counters: list[int],
    ) -> tuple[list[ProcessorSample], bool]:
        values_by_oid = await self._get_oids_batched(
            dev, transport, pending, peer_ip, [p.oid for p in dev.processors], counters
        )

        out: list[ProcessorSample] = []
        all_ok = True
        for proc in dev.processors:
            val = values_by_oid.get(proc.oid)
            raw_num = (
                val.as_f64() if val is not None and not val.is_exception() else None
            )
            if raw_num is None:
                all_ok = False
                usage = None
            else:
                usage = compute_processor_usage(raw_num, proc.precision)
            out.append(
                ProcessorSample(
                    processor_id=proc.processor_id,
                    device_id=dev.device_id,
                    hostname=dev.hostname,
                    processor_index=proc.processor_index,
                    processor_type=proc.processor_type,
                    timestamp=now_ts,
                    usage=usage,
                )
            )
        return out, bool(out) and all_ok

    async def _poll_mempools(
        self,
        dev: DeviceInventory,
        transport: asyncio.DatagramTransport,
        pending: dict[tuple[str, int, int], asyncio.Future[bytes]],
        peer_ip: str,
        now_ts: int,
        counters: list[int],
    ) -> tuple[list[MempoolSample], bool]:
        unique_oids: list[Oid] = []
        seen: set[Oid] = set()
        for m in dev.mempools:
            for o in (m.perc_oid, m.used_oid, m.free_oid, m.total_oid):
                if o is not None and o not in seen:
                    seen.add(o)
                    unique_oids.append(o)

        values_by_oid = await self._get_oids_batched(
            dev, transport, pending, peer_ip, unique_oids, counters
        )

        def _get_f(oid: Oid | None) -> float | None:
            if oid is None:
                return None
            v = values_by_oid.get(oid)
            if v is None or v.is_exception():
                return None
            return v.as_f64()

        samples: list[MempoolSample] = []
        all_ok = True
        for m in dev.mempools:
            calc = compute_mempool_usage(
                used_raw=_get_f(m.used_oid),
                total_raw=_get_f(m.total_oid),
                free_raw=_get_f(m.free_oid),
                perc_raw=_get_f(m.perc_oid),
                prev_total=m.prev_total,
                precision=m.precision,
            )
            if calc is None:
                all_ok = False
                continue
            total, used, free, perc = calc
            samples.append(
                MempoolSample(
                    mempool_id=m.mempool_id,
                    device_id=dev.device_id,
                    hostname=dev.hostname,
                    mempool_index=m.mempool_index,
                    mempool_type=m.mempool_type,
                    mempool_class=m.mempool_class,
                    timestamp=now_ts,
                    total=total,
                    used=used,
                    free=free,
                    perc=perc,
                )
            )
        adjust_available_mempools(samples)
        return samples, all_ok


def _apply_port_varbind(
    dev: DeviceInventory,
    samples_by_idx: dict[int, PortSample],
    high_speed_seen: set[int],
    vb: VarBind,
    now_ts: int,
) -> None:
    classified = classify_port_oid(vb.oid)
    if classified is None:
        return
    kind, if_index = classified
    inv = dev.ports_by_index.get(if_index)
    if inv is None:
        return

    sample = samples_by_idx.get(if_index)
    if sample is None:
        sample = PortSample(
            device_id=dev.device_id,
            port_id=inv.port_id,
            hostname=dev.hostname,
            if_index=if_index,
            if_name=inv.if_name or inv.if_descr or f"if{if_index}",
            timestamp=now_ts,
        )
        samples_by_idx[if_index] = sample

    val = vb.value
    if val.is_exception():
        return

    if kind == PortOidKind.IF_HC_IN_OCTETS:
        if (n := val.as_u64()) is not None:
            sample.in_octets = n
            sample.is_hc_octets = True
    elif kind == PortOidKind.IF_HC_OUT_OCTETS:
        if (n := val.as_u64()) is not None:
            sample.out_octets = n
            sample.is_hc_octets = True
    elif kind == PortOidKind.IF_IN_OCTETS and sample.in_octets is None:
        sample.in_octets = val.as_u64()
    elif kind == PortOidKind.IF_OUT_OCTETS and sample.out_octets is None:
        sample.out_octets = val.as_u64()
    elif kind == PortOidKind.IF_HC_IN_UCAST_PKTS:
        if (n := val.as_u64()) is not None:
            sample.in_ucast_pkts = n
            sample.is_hc_ucast_pkts = True
    elif kind == PortOidKind.IF_HC_OUT_UCAST_PKTS:
        if (n := val.as_u64()) is not None:
            sample.out_ucast_pkts = n
            sample.is_hc_ucast_pkts = True
    elif kind == PortOidKind.IF_IN_UCAST_PKTS and sample.in_ucast_pkts is None:
        sample.in_ucast_pkts = val.as_u64()
    elif kind == PortOidKind.IF_OUT_UCAST_PKTS and sample.out_ucast_pkts is None:
        sample.out_ucast_pkts = val.as_u64()
    elif kind == PortOidKind.IF_IN_NUCAST_PKTS:
        sample.in_nucast_pkts = val.as_u64()
    elif kind == PortOidKind.IF_OUT_NUCAST_PKTS:
        sample.out_nucast_pkts = val.as_u64()
    elif kind == PortOidKind.IF_HC_IN_MULTICAST_PKTS:
        if (n := val.as_u64()) is not None:
            sample.in_multicast_pkts = n
    elif kind == PortOidKind.IF_HC_OUT_MULTICAST_PKTS:
        if (n := val.as_u64()) is not None:
            sample.out_multicast_pkts = n
    elif kind == PortOidKind.IF_IN_MULTICAST_PKTS and sample.in_multicast_pkts is None:
        sample.in_multicast_pkts = val.as_u64()
    elif (
        kind == PortOidKind.IF_OUT_MULTICAST_PKTS and sample.out_multicast_pkts is None
    ):
        sample.out_multicast_pkts = val.as_u64()
    elif kind == PortOidKind.IF_HC_IN_BROADCAST_PKTS:
        if (n := val.as_u64()) is not None:
            sample.in_broadcast_pkts = n
    elif kind == PortOidKind.IF_HC_OUT_BROADCAST_PKTS:
        if (n := val.as_u64()) is not None:
            sample.out_broadcast_pkts = n
    elif kind == PortOidKind.IF_IN_BROADCAST_PKTS and sample.in_broadcast_pkts is None:
        sample.in_broadcast_pkts = val.as_u64()
    elif (
        kind == PortOidKind.IF_OUT_BROADCAST_PKTS and sample.out_broadcast_pkts is None
    ):
        sample.out_broadcast_pkts = val.as_u64()
    elif kind == PortOidKind.IF_IN_ERRORS:
        sample.in_errors = val.as_u64()
    elif kind == PortOidKind.IF_OUT_ERRORS:
        sample.out_errors = val.as_u64()
    elif kind == PortOidKind.IF_IN_DISCARDS:
        sample.in_discards = val.as_u64()
    elif kind == PortOidKind.IF_OUT_DISCARDS:
        sample.out_discards = val.as_u64()
    elif kind == PortOidKind.IF_IN_UNKNOWN_PROTOS:
        sample.in_unknown_protos = val.as_u64()
    elif kind == PortOidKind.IF_OPER_STATUS:
        if (c := val.as_i64()) is not None:
            sample.if_oper_status = map_if_status(c)
    elif kind == PortOidKind.IF_ADMIN_STATUS:
        if (c := val.as_i64()) is not None:
            sample.if_admin_status = map_if_status(c)
    elif kind == PortOidKind.IF_HIGH_SPEED:
        if (mbps := val.as_u64()) is not None:
            high_speed_seen.add(if_index)
            if mbps > 0:
                sample.if_speed = mbps * 1_000_000
            elif sample.if_speed is None or sample.if_speed >= 1_000_000:
                sample.if_speed = 0
    elif kind == PortOidKind.IF_SPEED:
        if (bps := val.as_u64()) is not None:
            if if_index not in high_speed_seen:
                sample.if_speed = bps
            elif sample.if_speed == 0 and bps < 1_000_000:
                sample.if_speed = bps
    elif kind == PortOidKind.IF_ALIAS:
        sample.if_alias = val.as_string()
