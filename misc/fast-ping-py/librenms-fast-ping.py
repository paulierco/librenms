#!/usr/bin/env python3
"""CLI entrypoint for librenms-fast-ping-py."""

from __future__ import annotations

import argparse
import asyncio
import ipaddress
import logging
import os
from pathlib import Path
import sys
import time

_SCRIPT_DIR = str(Path(__file__).resolve().parent)
if _SCRIPT_DIR not in sys.path:
    sys.path.insert(0, _SCRIPT_DIR)

from fast_ping.config import Config
from fast_ping.icmp import build_icmpv4_echo_request, parse_icmpv4_echo_reply
from fast_ping.models import PingResult
from fast_ping.runner import FastPingDaemon


def _install_uvloop_if_available() -> None:
    try:
        import uvloop  # type: ignore[import-not-found]

        uvloop.install()
    except ImportError:
        pass


def _run_bench_sim(devices: int) -> None:
    t0 = time.perf_counter()
    rrd_bytes = 0
    lp_bytes = 0
    for i in range(devices):
        pkt = bytearray(build_icmpv4_echo_request(0x4242, i & 0xFFFF))
        pkt[0] = 0  # simulate echo reply
        _ = parse_icmpv4_echo_reply(bytes(pkt), False)
        ip = ipaddress.IPv4Address(
            (10 << 24)
            | (((i >> 16) & 0xFF) << 16)
            | (((i >> 8) & 0xFF) << 8)
            | (i & 0xFF)
        )
        res = PingResult(
            device_id=i + 1,
            hostname=f"sw-{i + 1:05d}.lab",
            target_ip=ip,
            timestamp=1_750_000_000,
            xmt=3,
            rcv=3,
            loss_pct=0.0,
            min_ms=1.2,
            avg_ms=1.8,
            max_ms=2.4,
        )
        rrd_bytes += len(res.to_rrd_values())
        lp_bytes += len(res.to_line_protocol())
    elapsed = time.perf_counter() - t0
    rate = devices / max(elapsed, 1e-6)
    print(
        f"Simulated {devices} devices in {elapsed * 1000.0:.2f}ms "
        f"({rate:.0f} devices/sec) | rrd={rrd_bytes / 1024.0:.1f} KiB "
        f"| tsdb={lp_bytes / 1024.0:.1f} KiB"
    )


async def _run_daemon(config_path: str, once: bool) -> None:
    cfg = Config.load(config_path)
    daemon = await FastPingDaemon.init(cfg)
    if once:
        try:
            await daemon.run_sweep()
        finally:
            await daemon.close()
    else:
        await daemon.run_forever()


def main() -> None:
    log_level = os.environ.get("LOG_LEVEL", "INFO").upper()
    logging.basicConfig(
        level=getattr(logging, log_level, logging.INFO),
        format="%(asctime)s %(levelname)s %(message)s",
    )

    parser = argparse.ArgumentParser(
        prog="librenms-fast-ping.py",
        description="Lightweight async Python ICMPv4/ICMPv6 ping daemon for LibreNMS",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    run_p = sub.add_parser(
        "run",
        help="Run continuous 15-second ICMP sweep loop with periodic MariaDB sync",
    )
    run_p.add_argument("-c", "--config", default="config.toml")

    once_p = sub.add_parser(
        "ping-once", help="Load inventory from MariaDB and execute a single ICMP sweep"
    )
    once_p.add_argument("-c", "--config", default="config.toml")

    bench_p = sub.add_parser(
        "bench-sim",
        help="Benchmark ICMP packet build/parse + RRD/TSDB encoding for N simulated devices",
    )
    bench_p.add_argument("--devices", type=int, default=10000)

    args = parser.parse_args()
    if args.command == "bench-sim":
        _run_bench_sim(args.devices)
        return

    _install_uvloop_if_available()
    asyncio.run(_run_daemon(args.config, once=(args.command == "ping-once")))


if __name__ == "__main__":
    main()
