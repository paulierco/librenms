#!/usr/bin/env python3
"""CLI entrypoint and built-in UDP mock scale benchmark for librenms-fast-poller-py."""

from __future__ import annotations

import argparse
import asyncio
import bisect
import ipaddress
import logging
import os
from pathlib import Path
import sys
import time

_SCRIPT_DIR = str(Path(__file__).resolve().parent)
if _SCRIPT_DIR not in sys.path:
    sys.path.insert(0, _SCRIPT_DIR)

from fast_poller.config import Config
from fast_poller.models import (
    CachedPortState,
    DeviceInventory,
    MempoolInventory,
    Oid,
    PortInventory,
    ProcessorInventory,
    SnmpVersion,
    compute_dirty_update,
)
from fast_poller.poller import FastPollerDaemon
from fast_poller.sink.influx import format_port_line
from fast_poller.snmp.adaptive import AdaptiveBounds, AdaptiveRegistry
from fast_poller.snmp.ber import (
    PDU_GET_BULK_REQUEST,
    PDU_GET_NEXT_REQUEST,
    PDU_GET_REQUEST,
    TAG_COUNTER32,
    TAG_COUNTER64,
    TAG_END_OF_MIB_VIEW,
    TAG_GAUGE32,
    TAG_INTEGER,
    TAG_NO_SUCH_OBJECT,
    TAG_OCTET_STRING,
    SnmpValue,
    VarBind,
    decode_v1_v2c_message,
    encode_get_response,
)
from fast_poller.snmp.client import SnmpPoller
from fast_poller.snmp.oids import (
    IF_ADMIN_STATUS,
    IF_ALIAS,
    IF_HC_IN_BROADCAST_PKTS,
    IF_HC_IN_MULTICAST_PKTS,
    IF_HC_IN_OCTETS,
    IF_HC_IN_UCAST_PKTS,
    IF_HC_OUT_BROADCAST_PKTS,
    IF_HC_OUT_MULTICAST_PKTS,
    IF_HC_OUT_OCTETS,
    IF_HC_OUT_UCAST_PKTS,
    IF_HIGH_SPEED,
    IF_IN_DISCARDS,
    IF_IN_ERRORS,
    IF_IN_NUCAST_PKTS,
    IF_IN_OCTETS,
    IF_IN_UCAST_PKTS,
    IF_IN_UNKNOWN_PROTOS,
    IF_OPER_STATUS,
    IF_OUT_DISCARDS,
    IF_OUT_ERRORS,
    IF_OUT_NUCAST_PKTS,
    IF_OUT_OCTETS,
    IF_OUT_UCAST_PKTS,
    IF_SPEED,
)


def _install_uvloop_if_available() -> None:
    try:
        import uvloop  # type: ignore[import-not-found]

        uvloop.install()
    except ImportError:
        pass


class _MockSnmpAgentProtocol(asyncio.DatagramProtocol):
    """Lightweight in-process UDP SNMPv2c mock responder for bench-mock."""

    def __init__(self, mib_oids: list[Oid], mib_vals: list[SnmpValue]) -> None:
        self.mib_oids = mib_oids
        self.mib_vals = mib_vals
        self.mib_map = dict(zip(mib_oids, mib_vals))
        self.transport: asyncio.DatagramTransport | None = None

    def connection_made(self, transport: asyncio.BaseTransport) -> None:
        self.transport = transport  # type: ignore[assignment]

    def datagram_received(self, data: bytes, addr: tuple) -> None:
        if self.transport is None:
            return
        try:
            msg = decode_v1_v2c_message(data)
        except Exception:
            return
        pdu = msg.pdu
        out_vbs: list[VarBind] = []
        if pdu.pdu_type == PDU_GET_REQUEST:
            for vb in pdu.varbinds:
                val = self.mib_map.get(vb.oid, SnmpValue(TAG_NO_SUCH_OBJECT))
                out_vbs.append(VarBind(vb.oid, val))
        elif pdu.pdu_type == PDU_GET_BULK_REQUEST:
            max_rep = max(1, pdu.error_index)
            n_mib = len(self.mib_oids)
            cursors = [
                bisect.bisect_right(self.mib_oids, vb.oid) for vb in pdu.varbinds
            ]
            for _ in range(max_rep):
                for c_idx, pos in enumerate(cursors):
                    if pos < n_mib:
                        out_vbs.append(VarBind(self.mib_oids[pos], self.mib_vals[pos]))
                        cursors[c_idx] = pos + 1
                    else:
                        out_vbs.append(
                            VarBind(
                                pdu.varbinds[c_idx].oid,
                                SnmpValue(TAG_END_OF_MIB_VIEW),
                            )
                        )
        elif pdu.pdu_type == PDU_GET_NEXT_REQUEST:
            n_mib = len(self.mib_oids)
            for vb in pdu.varbinds:
                pos = bisect.bisect_right(self.mib_oids, vb.oid)
                if pos < n_mib:
                    out_vbs.append(VarBind(self.mib_oids[pos], self.mib_vals[pos]))
                else:
                    out_vbs.append(VarBind(vb.oid, SnmpValue(TAG_END_OF_MIB_VIEW)))

        resp = encode_get_response(
            msg.version, msg.community, pdu.request_id, 0, 0, out_vbs
        )
        self.transport.sendto(resp, addr)


def _build_mock_mib(ports_per_device: int) -> tuple[list[Oid], list[SnmpValue]]:
    entries: list[tuple[Oid, SnmpValue]] = []
    for if_idx in range(1, ports_per_device + 1):
        oper = 2 if if_idx % 10 == 0 else 1
        entries.extend(
            [
                (IF_SPEED + (if_idx,), SnmpValue(TAG_GAUGE32, 4_294_967_295)),
                (IF_ADMIN_STATUS + (if_idx,), SnmpValue(TAG_INTEGER, 1)),
                (IF_OPER_STATUS + (if_idx,), SnmpValue(TAG_INTEGER, oper)),
                (IF_IN_OCTETS + (if_idx,), SnmpValue(TAG_COUNTER32, 100_000 * if_idx)),
                (
                    IF_IN_UCAST_PKTS + (if_idx,),
                    SnmpValue(TAG_COUNTER32, 5_000 * if_idx),
                ),
                (IF_IN_NUCAST_PKTS + (if_idx,), SnmpValue(TAG_COUNTER32, 200 * if_idx)),
                (IF_IN_DISCARDS + (if_idx,), SnmpValue(TAG_COUNTER32, 0)),
                (IF_IN_ERRORS + (if_idx,), SnmpValue(TAG_COUNTER32, if_idx % 3)),
                (IF_IN_UNKNOWN_PROTOS + (if_idx,), SnmpValue(TAG_COUNTER32, 0)),
                (IF_OUT_OCTETS + (if_idx,), SnmpValue(TAG_COUNTER32, 200_000 * if_idx)),
                (
                    IF_OUT_UCAST_PKTS + (if_idx,),
                    SnmpValue(TAG_COUNTER32, 6_000 * if_idx),
                ),
                (
                    IF_OUT_NUCAST_PKTS + (if_idx,),
                    SnmpValue(TAG_COUNTER32, 150 * if_idx),
                ),
                (IF_OUT_DISCARDS + (if_idx,), SnmpValue(TAG_COUNTER32, 0)),
                (IF_OUT_ERRORS + (if_idx,), SnmpValue(TAG_COUNTER32, 0)),
                (
                    IF_HC_IN_OCTETS + (if_idx,),
                    SnmpValue(TAG_COUNTER64, 1_000_000_000 * if_idx),
                ),
                (
                    IF_HC_IN_UCAST_PKTS + (if_idx,),
                    SnmpValue(TAG_COUNTER64, 5_000_000 * if_idx),
                ),
                (
                    IF_HC_IN_MULTICAST_PKTS + (if_idx,),
                    SnmpValue(TAG_COUNTER64, 10_000 * if_idx),
                ),
                (
                    IF_HC_IN_BROADCAST_PKTS + (if_idx,),
                    SnmpValue(TAG_COUNTER64, 2_000 * if_idx),
                ),
                (
                    IF_HC_OUT_OCTETS + (if_idx,),
                    SnmpValue(TAG_COUNTER64, 2_000_000_000 * if_idx),
                ),
                (
                    IF_HC_OUT_UCAST_PKTS + (if_idx,),
                    SnmpValue(TAG_COUNTER64, 6_000_000 * if_idx),
                ),
                (
                    IF_HC_OUT_MULTICAST_PKTS + (if_idx,),
                    SnmpValue(TAG_COUNTER64, 8_000 * if_idx),
                ),
                (
                    IF_HC_OUT_BROADCAST_PKTS + (if_idx,),
                    SnmpValue(TAG_COUNTER64, 1_500 * if_idx),
                ),
                (IF_HIGH_SPEED + (if_idx,), SnmpValue(TAG_GAUGE32, 10_000)),
                (
                    IF_ALIAS + (if_idx,),
                    SnmpValue(TAG_OCTET_STRING, f"Core-Link-{if_idx:03d}".encode()),
                ),
            ]
        )
    # Processors & Mempools (HOST-RESOURCES-MIB)
    entries.extend(
        [
            ((1, 3, 6, 1, 2, 1, 25, 2, 3, 1, 5, 1), SnmpValue(TAG_INTEGER, 8_388_608)),
            ((1, 3, 6, 1, 2, 1, 25, 2, 3, 1, 6, 1), SnmpValue(TAG_INTEGER, 3_145_728)),
            ((1, 3, 6, 1, 2, 1, 25, 3, 3, 1, 2, 1), SnmpValue(TAG_INTEGER, 24)),
            ((1, 3, 6, 1, 2, 1, 25, 3, 3, 1, 2, 2), SnmpValue(TAG_INTEGER, 31)),
        ]
    )
    entries.sort(key=lambda pair: pair[0])
    return [o for o, _ in entries], [v for _, v in entries]


async def _run_bench_mock(
    device_count: int, ports_per_device: int, concurrency: int, rounds: int
) -> None:
    loop = asyncio.get_running_loop()
    mib_oids, mib_vals = _build_mock_mib(ports_per_device)

    transports: list[asyncio.DatagramTransport] = []
    devices: list[DeviceInventory] = []
    next_port_id = 1

    for idx in range(device_count):
        transport, _ = await loop.create_datagram_endpoint(
            lambda: _MockSnmpAgentProtocol(mib_oids, mib_vals),
            local_addr=("127.0.0.1", 0),
        )
        transports.append(transport)  # type: ignore[arg-type]
        udp_port = transport.get_extra_info("sockname")[1]

        dev_id = idx + 1
        ports_by_index: dict[int, PortInventory] = {}
        for if_idx in range(1, ports_per_device + 1):
            ports_by_index[if_idx] = PortInventory(
                port_id=next_port_id,
                device_id=dev_id,
                if_index=if_idx,
                if_name=f"et-0/0/{if_idx}",
                if_descr=f"Ethernet0/{if_idx}",
                if_alias=f"Core-Link-{if_idx:03d}",
                if_oper_status="down" if if_idx % 10 == 0 else "up",
                if_admin_status="up",
                if_speed=10_000_000_000,
            )
            next_port_id += 1

        devices.append(
            DeviceInventory(
                device_id=dev_id,
                hostname=f"mock-sw-{dev_id:04d}.lab",
                target_ip=ipaddress.IPv4Address("127.0.0.1"),
                snmp_version=SnmpVersion.V2C,
                community="public",
                snmp_port=udp_port,
                retries=1,
                ports_by_index=ports_by_index,
                processors=[
                    ProcessorInventory(
                        processor_id=dev_id * 10 + 1,
                        device_id=dev_id,
                        oid=(1, 3, 6, 1, 2, 1, 25, 3, 3, 1, 2, 1),
                        processor_index="1",
                        processor_type="hr",
                        processor_descr="CPU 0",
                        precision=1,
                    ),
                    ProcessorInventory(
                        processor_id=dev_id * 10 + 2,
                        device_id=dev_id,
                        oid=(1, 3, 6, 1, 2, 1, 25, 3, 3, 1, 2, 2),
                        processor_index="2",
                        processor_type="hr",
                        processor_descr="CPU 1",
                        precision=1,
                    ),
                ],
                mempools=[
                    MempoolInventory(
                        mempool_id=dev_id * 10 + 1,
                        device_id=dev_id,
                        mempool_index="1",
                        mempool_type="hrstorage",
                        mempool_class="system",
                        precision=1024,
                        mempool_descr="Physical memory",
                        prev_total=8_589_934_592,
                        used_oid=(1, 3, 6, 1, 2, 1, 25, 2, 3, 1, 6, 1),
                        total_oid=(1, 3, 6, 1, 2, 1, 25, 2, 3, 1, 5, 1),
                    )
                ],
            )
        )

    adaptive = AdaptiveRegistry(
        AdaptiveBounds(
            initial_max_repeaters=40,
            min_max_repeaters=5,
            max_max_repeaters=64,
            min_timeout_ms=500,
            max_timeout_ms=3000,
        )
    )
    poller = SnmpPoller(adaptive, concurrency=concurrency, max_retries=1)
    cache: dict[int, CachedPortState] = {}

    try:
        for r in range(1, rounds + 1):
            t0 = time.perf_counter()
            outcomes = await poller.poll_devices(devices)
            poll_elapsed = time.perf_counter() - t0

            total_ports = 0
            total_procs = 0
            total_mems = 0
            total_pkts = 0
            errors = 0
            dirty_meta = 0
            rrd_bytes = 0
            tsdb_bytes = 0

            for o in outcomes:
                total_pkts += o.packets_sent
                if o.error is not None:
                    errors += 1
                total_procs += len(o.processor_samples)
                total_mems += len(o.mempool_samples)
                for s in o.samples:
                    total_ports += 1
                    upd, nxt = compute_dirty_update(cache.get(s.port_id), s)
                    if upd.metadata_changed:
                        dirty_meta += 1
                    cache[s.port_id] = nxt
                    rrd_bytes += len(s.to_rrd_values())
                    if (lp := format_port_line(s)) is not None:
                        tsdb_bytes += len(lp)

            total_elapsed = time.perf_counter() - t0
            ports_per_sec = total_ports / max(total_elapsed, 1e-6)
            print(
                f"Round {r}/{rounds}: devices={device_count} (err={errors}) | "
                f"ports={total_ports} | cpus={total_procs} | mems={total_mems} | "
                f"snmp_pkts={total_pkts} | poll={poll_elapsed * 1000.0:.1f}ms | "
                f"total={total_elapsed * 1000.0:.1f}ms | throughput={ports_per_sec:.0f} ports/sec | "
                f"dirty_meta_rows={dirty_meta} | rrd_payload={rrd_bytes / 1024.0:.1f} KiB | "
                f"tsdb_payload={tsdb_bytes / 1024.0:.1f} KiB"
            )
    finally:
        for tr in transports:
            tr.close()


async def _run_daemon(config_path: str, mode: str) -> None:
    cfg = Config.load(config_path)
    daemon = await FastPollerDaemon.init(cfg)
    if mode == "run":
        await daemon.run_forever()
    elif mode == "poll-once":
        try:
            await daemon.run_snmp_cycle()
        finally:
            await daemon.close()
    elif mode == "ping-once":
        try:
            await daemon.run_icmp_cycle()
        finally:
            await daemon.close()


def main() -> None:
    log_level = os.environ.get("LOG_LEVEL", "INFO").upper()
    logging.basicConfig(
        level=getattr(logging, log_level, logging.INFO),
        format="%(asctime)s %(levelname)s %(message)s",
    )

    parser = argparse.ArgumentParser(
        prog="librenms-fast-poller.py",
        description="High-throughput async Python SNMPv3/v2c/v1 + ICMP sidecar poller for LibreNMS",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    for cmd, desc in (
        ("run", "Run continuous SNMP + ICMP + inventory refresh daemon"),
        ("poll-once", "Load inventory and execute a single SNMP poll cycle"),
        ("ping-once", "Load inventory and execute a single ICMP ping sweep"),
    ):
        sp = sub.add_parser(cmd, help=desc)
        sp.add_argument("-c", "--config", default="config.toml")

    bench = sub.add_parser(
        "bench-mock",
        help="Run a local UDP mock SNMP benchmark (ports + CPUs + mempools)",
    )
    bench.add_argument("--devices", type=int, default=50)
    bench.add_argument("--ports-per-device", type=int, default=48)
    bench.add_argument("--concurrency", type=int, default=64)
    bench.add_argument("--rounds", type=int, default=2)

    args = parser.parse_args()
    _install_uvloop_if_available()

    if args.command == "bench-mock":
        asyncio.run(
            _run_bench_mock(
                args.devices, args.ports_per_device, args.concurrency, args.rounds
            )
        )
    else:
        asyncio.run(_run_daemon(args.config, args.command))


if __name__ == "__main__":
    main()
