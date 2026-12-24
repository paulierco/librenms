"""Unit and local mock-server integration tests for librenms-fast-ping-py."""

from __future__ import annotations

import asyncio
import gzip
from http.server import BaseHTTPRequestHandler, HTTPServer
import ipaddress
from pathlib import Path
import threading
import time

import pytest

from fast_ping.config import Config, RrdcachedConfig, TsdbConfig
from fast_ping.db import parse_address_family
from fast_ping.icmp import (
    build_icmpv4_echo_request,
    build_icmpv6_echo_request,
    group_indices_by_ip,
    icmp_checksum,
    parse_icmpv4_echo_reply,
    parse_icmpv6_echo_reply,
)
from fast_ping.models import (
    AddressFamilyPref,
    PingResult,
    PingTarget,
    escape_tag,
    icmp_rrd_relative_path,
    rrd_safe_name,
)
from fast_ping.sinks import RrdcachedPingSink, TsdbPingSink


def test_icmpv4_and_icmpv6_packet_roundtrip() -> None:
    req4 = build_icmpv4_echo_request(0x1234, 7)
    assert icmp_checksum(req4) == 0

    reply4 = bytearray(req4)
    reply4[0] = 0  # Echo Reply
    reply4[2:4] = b"\x00\x00"
    ck = icmp_checksum(bytes(reply4))
    reply4[2:4] = ck.to_bytes(2, "big")
    assert parse_icmpv4_echo_reply(bytes(reply4), False) == (0x1234, 7)

    # Simulate raw socket with 20-byte IPv4 header
    ip_hdr = bytearray(20)
    ip_hdr[0] = 0x45
    assert parse_icmpv4_echo_reply(bytes(ip_hdr) + bytes(reply4), True) == (0x1234, 7)

    req6 = build_icmpv6_echo_request(0xABCD, 42)
    reply6 = bytearray(req6)
    reply6[0] = 129
    assert parse_icmpv6_echo_reply(bytes(reply6)) == (0xABCD, 42)


def test_shared_ip_grouping_preserves_all_devices() -> None:
    ip_a = "10.0.0.1"
    ip_b = "10.0.0.2"
    grouped = group_indices_by_ip([ip_a, ip_b, ip_a, ip_a])
    assert len(grouped) == 2
    assert grouped[0] == (ip_a, [0, 2, 3])
    assert grouped[1] == (ip_b, [1])


def test_target_ip_resolution_and_rrd_safe_paths() -> None:
    assert PingTarget.resolve_ip("10.1.2.3", b"\xc0\xa8\x01\x01", "sw1.lab") == (
        ipaddress.IPv4Address("10.1.2.3")
    )
    assert PingTarget.resolve_ip(None, b"\xc0\xa8\x01\x01", "sw1.lab") == (
        ipaddress.IPv4Address("192.168.1.1")
    )
    v4_mapped = b"\x00" * 10 + b"\xff\xff" + bytes([10, 20, 30, 40])
    assert PingTarget.resolve_ip(None, v4_mapped, "sw1.lab") == (
        ipaddress.IPv4Address("10.20.30.40")
    )
    v6_bytes = ipaddress.IPv6Address("2001:db8::1").packed
    assert PingTarget.resolve_ip(None, v6_bytes, "sw6.lab") == (
        ipaddress.IPv6Address("2001:db8::1")
    )
    assert PingTarget.resolve_ip(None, None, "198.51.100.7") == (
        ipaddress.IPv4Address("198.51.100.7")
    )
    assert PingTarget.resolve_ip(None, None, "[2001:db8::42]") == (
        ipaddress.IPv6Address("2001:db8::42")
    )
    assert (
        PingTarget.resolve_ip(None, v4_mapped, "dualstack.lab", AddressFamilyPref.V6)
        is None
    )
    assert parse_address_family('{"ip_version":"ipv6"}', None) is AddressFamilyPref.V6
    assert (
        parse_address_family(
            '{"ip_version":"match_snmp_transport"}', '{"transport":"udp6"}'
        )
        is AddressFamilyPref.V6
    )
    assert escape_tag("") == "_blank_"
    assert escape_tag(r"a\b,c=d e") == r"a\\b\,c\=d\ e"
    assert PingTarget.resolve_ip(None, None, "core-rtr.example.net") is None

    assert rrd_safe_name("[2001:db8::1]") == "2001_db8__1"
    assert icmp_rrd_relative_path("sw-01/core") == "sw-01_core/icmp-perf.rrd"


def test_example_config_parses_and_validates() -> None:
    example_path = Path(__file__).resolve().parent.parent / "config.example.toml"
    cfg = Config.load(example_path)
    assert cfg.general.interval_secs == 15
    assert cfg.general.count == 3
    assert cfg.redis.key_prefix == "librenms:fastping"
    assert cfg.tsdb.gzip is True


@pytest.mark.asyncio
async def test_rrdcached_and_gzip_tsdb_sinks_push_icmp_perf() -> None:
    # 1) Mock TCP rrdcached server
    received_rrd: list[str] = []

    async def _handle_rrd(
        reader: asyncio.StreamReader, writer: asyncio.StreamWriter
    ) -> None:
        first = (await reader.readline()).decode().strip()
        assert first == "BATCH"
        writer.write(b"0 Go ahead.  End with dot '.' on its own line.\n")
        await writer.drain()
        while True:
            line = (await reader.readline()).decode().strip()
            if line == ".":
                break
            received_rrd.append(line)
        writer.write(b"0 errors\n")
        await writer.drain()
        writer.close()
        await writer.wait_closed()

    rrd_server = await asyncio.start_server(_handle_rrd, "127.0.0.1", 0)
    rrd_port = rrd_server.sockets[0].getsockname()[1]

    # 2) Mock gzip HTTP TSDB server
    received_tsdb: list[str] = []
    received_auth: list[str] = []

    class _TsdbHandler(BaseHTTPRequestHandler):
        def do_POST(self) -> None:  # noqa: N802
            length = int(self.headers.get("Content-Length", "0"))
            raw = self.rfile.read(length)
            if self.headers.get("Content-Encoding") == "gzip":
                raw = gzip.decompress(raw)
            received_tsdb.append(raw.decode("utf-8"))
            received_auth.append(self.headers.get("Authorization", ""))
            self.send_response(204)
            self.end_headers()

        def log_message(self, format: str, *args: object) -> None:
            pass

    httpd = HTTPServer(("127.0.0.1", 0), _TsdbHandler)
    tsdb_port = httpd.server_address[1]
    thread = threading.Thread(target=httpd.serve_forever, daemon=True)
    thread.start()

    try:
        sample = [
            PingResult(
                device_id=101,
                hostname="core-01.lab",
                target_ip=ipaddress.IPv4Address("10.0.0.1"),
                timestamp=int(time.time()),
                xmt=3,
                rcv=3,
                loss_pct=0.0,
                min_ms=0.45,
                avg_ms=0.60,
                max_ms=0.80,
            ),
            PingResult(
                device_id=102,
                hostname="down-02.lab",
                target_ip=ipaddress.IPv4Address("10.0.0.2"),
                timestamp=int(time.time()),
                xmt=3,
                rcv=0,
                loss_pct=100.0,
                min_ms=None,
                avg_ms=None,
                max_ms=None,
            ),
        ]

        rrd_sink = RrdcachedPingSink(
            RrdcachedConfig(
                enabled=True,
                address=f"tcp:127.0.0.1:{rrd_port}",
                batch_size=100,
                only_existing_files=False,
                rrd_dir="/tmp",
            )
        )
        written_rrd = await rrd_sink.write(sample)
        assert written_rrd == 2
        assert len(received_rrd) == 2
        assert "core-01.lab/icmp-perf.rrd" in received_rrd[0]
        assert ":U:3:0:U:U" in received_rrd[1]

        tsdb_sink = TsdbPingSink(
            TsdbConfig(
                enabled=True,
                write_url=f"http://127.0.0.1:{tsdb_port}/api/v2/write?bucket=librenms",
                token="secret-ci-token",
                batch_lines=100,
                timeout_ms=3000,
                gzip=True,
            )
        )
        written_tsdb = await tsdb_sink.write(sample)
        assert written_tsdb == 2
        assert received_auth == ["Token secret-ci-token"]
        assert (
            "icmp-perf,hostname=core-01.lab,device_id=101 xmt=3,rcv=3,"
            in received_tsdb[0]
        )
        assert "loss=100.00" in received_tsdb[0]
    finally:
        rrd_server.close()
        await rrd_server.wait_closed()
        httpd.shutdown()
        httpd.server_close()


@pytest.mark.asyncio
async def test_rrdcached_negative_batch_summary_raises() -> None:
    async def _handle_err(
        reader: asyncio.StreamReader, writer: asyncio.StreamWriter
    ) -> None:
        await reader.readline()
        writer.write(b"0 Go ahead.\n")
        await writer.drain()
        while (await reader.readline()).decode().strip() != ".":
            pass
        writer.write(b"-1 Permission denied\n")
        await writer.drain()
        writer.close()
        await writer.wait_closed()

    srv = await asyncio.start_server(_handle_err, "127.0.0.1", 0)
    port = srv.sockets[0].getsockname()[1]
    try:
        sink = RrdcachedPingSink(
            RrdcachedConfig(
                enabled=True,
                address=f"tcp:127.0.0.1:{port}",
                batch_size=100,
                only_existing_files=False,
                rrd_dir="/tmp",
            )
        )
        sample = [
            PingResult(
                device_id=1,
                hostname="core-01.lab",
                target_ip=ipaddress.IPv4Address("10.0.0.1"),
                timestamp=int(time.time()),
                xmt=3,
                rcv=3,
                loss_pct=0.0,
                min_ms=0.5,
                avg_ms=0.5,
                max_ms=0.5,
            )
        ]
        with pytest.raises(RuntimeError, match="Permission denied"):
            await sink.write(sample)
    finally:
        srv.close()
        await srv.wait_closed()
