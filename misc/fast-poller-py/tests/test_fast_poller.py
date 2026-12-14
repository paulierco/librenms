"""Unit and protocol integration tests for librenms-fast-poller-py."""

from __future__ import annotations

import asyncio
import base64
import gzip
import hashlib
import hmac
from http.server import BaseHTTPRequestHandler, HTTPServer
import ipaddress
import json
from pathlib import Path
import threading
import time

from cryptography.hazmat.primitives import padding as sym_padding
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
import pytest

from fast_poller.config import Config, RrdcachedConfig, TsdbConfig
from fast_poller.db import (
    _trunc,
    decrypt_laravel_secret_json,
    parse_laravel_app_key,
    parse_mysql_url,
)
from fast_poller.icmp import (
    build_echo_request,
    build_icmpv6_echo_request,
    group_indices_by_ip,
    icmp_checksum,
    parse_echo_reply,
    parse_icmpv6_echo_reply,
)
from fast_poller.models import (
    DeviceInventory,
    MempoolInventory,
    MempoolSample,
    PingResult,
    PortInventory,
    PortSample,
    ProcessorInventory,
    ProcessorSample,
    RateFlushGate,
    SnmpV3AuthAlgo,
    SnmpV3AuthLevel,
    SnmpV3Credentials,
    SnmpV3PrivAlgo,
    SnmpVersion,
    adjust_available_mempools,
    compute_dirty_update,
    compute_mempool_usage,
    compute_processor_usage,
    counter_delta,
)
from fast_poller.sink.influx import (
    TsdbSink,
    format_mempool_line,
    format_port_line,
    format_processor_line,
)
from fast_poller.sink.rrdcached import (
    RrdcachedSink,
    mempool_rrd_relative_path,
    port_rrd_relative_path,
    processor_rrd_relative_path,
)
from fast_poller.snmp.adaptive import AdaptiveBounds, AdaptiveRegistry
from fast_poller.snmp.ber import (
    PDU_GET_BULK_REQUEST,
    PDU_GET_REQUEST,
    PDU_GET_RESPONSE,
    PDU_REPORT,
    TAG_COUNTER32,
    TAG_COUNTER64,
    TAG_END_OF_MIB_VIEW,
    TAG_GAUGE32,
    TAG_INTEGER,
    TAG_NO_SUCH_OBJECT,
    TAG_OCTET_STRING,
    BerError,
    SnmpPdu,
    SnmpValue,
    VarBind,
    decode_v1_v2c_message,
    encode_get_bulk_request,
    encode_get_response,
)
from fast_poller.snmp.client import SnmpPoller
from fast_poller.snmp.oids import (
    IF_ADMIN_STATUS,
    IF_ALIAS,
    IF_HC_IN_OCTETS,
    IF_HC_OUT_OCTETS,
    IF_HIGH_SPEED,
    IF_OPER_STATUS,
    PortOidKind,
    classify_port_oid,
)
from fast_poller.snmp.v3 import (
    OID_USM_UNKNOWN_ENGINE_IDS,
    EngineState,
    decode_v3_message,
    derive_priv_key,
    encode_v3_message,
    localize_key,
    password_to_key,
)


def test_ber_and_oid_classification_roundtrip() -> None:
    pkt = encode_get_bulk_request(b"public", 4242, 0, 20, [IF_HC_IN_OCTETS, IF_ALIAS])
    msg = decode_v1_v2c_message(pkt)
    assert msg.version == 1
    assert msg.community == b"public"
    assert msg.pdu.pdu_type == PDU_GET_BULK_REQUEST
    assert msg.pdu.request_id == 4242
    assert msg.pdu.error_index == 20
    assert [vb.oid for vb in msg.pdu.varbinds] == [IF_HC_IN_OCTETS, IF_ALIAS]

    assert classify_port_oid(IF_HC_IN_OCTETS + (17,)) == (
        PortOidKind.IF_HC_IN_OCTETS,
        17,
    )
    assert classify_port_oid(IF_OPER_STATUS + (9,)) == (PortOidKind.IF_OPER_STATUS, 9)
    assert classify_port_oid((1, 3, 6, 1, 2, 1, 1, 1, 0)) is None


def test_snmpv3_rfc3414_key_vectors_and_authpriv_roundtrip() -> None:
    # RFC 3414 Appendix A.3.1 (MD5) & A.3.2 (SHA-1) test vectors
    engine_id = bytes.fromhex("000000000000000000000002")
    assert (
        password_to_key(SnmpV3AuthAlgo.MD5, "maplesyrup").hex()
        == "9faf3283884e92834ebc9847d8edd963"
    )
    assert (
        localize_key(SnmpV3AuthAlgo.MD5, "maplesyrup", engine_id).hex()
        == "526f5eed9fcce26f8964c2930787d82b"
    )
    assert (
        password_to_key(SnmpV3AuthAlgo.SHA, "maplesyrup").hex()
        == "9fb5cc0381497b3793528939ff788d5d79145211"
    )
    assert (
        localize_key(SnmpV3AuthAlgo.SHA, "maplesyrup", engine_id).hex()
        == "6695febc9288e36282235fc7151f128497b38f3f"
    )

    eng = EngineState(
        engine_id=b"\x80\x00\x1f\x88\x03\xaa\xbb\xcc",
        engine_boots=5,
        engine_time=1234,
        synced_at=time.monotonic(),
    )
    pdu = SnmpPdu(
        pdu_type=PDU_GET_RESPONSE,
        request_id=99,
        error_status=0,
        error_index=0,
        varbinds=[VarBind(IF_HC_IN_OCTETS + (1,), SnmpValue(TAG_COUNTER64, 987654321))],
    )

    for auth_algo, priv_algo in (
        (SnmpV3AuthAlgo.MD5, SnmpV3PrivAlgo.DES),
        (SnmpV3AuthAlgo.SHA, SnmpV3PrivAlgo.AES),
        (SnmpV3AuthAlgo.SHA256, SnmpV3PrivAlgo.AES192),
        (SnmpV3AuthAlgo.SHA512, SnmpV3PrivAlgo.AES256),
        (SnmpV3AuthAlgo.SHA256, SnmpV3PrivAlgo.AES256C),
    ):
        creds = SnmpV3Credentials(
            username="netops",
            auth_level=SnmpV3AuthLevel.AUTH_PRIV,
            auth_algo=auth_algo,
            auth_pass="authpass1234",
            priv_algo=priv_algo,
            priv_pass="privpass5678",
        )
        wire = encode_v3_message(777, creds, eng, pdu)
        dec = decode_v3_message(wire, creds)
        assert dec.msg_id == 777
        assert dec.pdu.varbinds[0].value.as_u64() == 987654321

        # Tampered packet must fail HMAC verification
        tampered = bytearray(wire)
        tampered[-1] ^= 0xFF
        with pytest.raises(BerError):
            decode_v3_message(bytes(tampered), creds)


def test_snmpv3_rejects_downgraded_response_but_allows_unauthenticated_report() -> None:
    eng = EngineState(
        engine_id=b"\x80\x00\x1f\x88\x01\x02\x03\x04",
        engine_boots=2,
        engine_time=500,
        synced_at=time.monotonic(),
    )
    strict_creds = SnmpV3Credentials(
        username="secops",
        auth_level=SnmpV3AuthLevel.AUTH_PRIV,
        auth_algo=SnmpV3AuthAlgo.SHA256,
        auth_pass="strongauthpass",
        priv_algo=SnmpV3PrivAlgo.AES,
        priv_pass="strongprivpass",
    )
    noauth_creds = SnmpV3Credentials(
        username="secops", auth_level=SnmpV3AuthLevel.NO_AUTH_NO_PRIV
    )

    # Forged plaintext GetResponse must be rejected
    forged = encode_v3_message(
        101,
        noauth_creds,
        eng,
        SnmpPdu(PDU_GET_RESPONSE, 10, 0, 0, []),
        reportable=False,
    )
    with pytest.raises(BerError, match="downgrade"):
        decode_v3_message(forged, strict_creds)

    # Unauthenticated Report PDU (RFC 3414 discovery/sync) must be allowed
    report = encode_v3_message(
        102,
        noauth_creds,
        eng,
        SnmpPdu(
            PDU_REPORT,
            11,
            0,
            0,
            [VarBind(OID_USM_UNKNOWN_ENGINE_IDS, SnmpValue(TAG_COUNTER32, 1))],
        ),
        reportable=False,
    )
    dec = decode_v3_message(report, strict_creds)
    assert dec.pdu.pdu_type == PDU_REPORT
    assert dec.engine_id == eng.engine_id


def test_laravel_encrypted_secret_roundtrip_and_tamper_rejection() -> None:
    raw_key = bytes([0x42] * 32)
    app_key = "base64:" + base64.b64encode(raw_key).decode()
    parsed_key = parse_laravel_app_key(app_key)
    assert parsed_key == raw_key

    json_body = json.dumps(
        {
            "authlevel": "authPriv",
            "authname": "netops",
            "authalgo": "SHA-256",
            "authpass": "a1234567",
            "cryptoalgo": "AES",
            "cryptopass": "p1234567",
        }
    )
    serialized = f's:{len(json_body)}:"{json_body}";'.encode("utf-8")
    iv = bytes([0x11] * 16)
    padder = sym_padding.PKCS7(128).padder()
    padded = padder.update(serialized) + padder.finalize()
    enc = Cipher(algorithms.AES(raw_key), modes.CBC(iv)).encryptor()
    ct = enc.update(padded) + enc.finalize()

    iv_b64 = base64.b64encode(iv).decode()
    val_b64 = base64.b64encode(ct).decode()
    mac_hex = hmac.new(raw_key, (iv_b64 + val_b64).encode(), hashlib.sha256).hexdigest()
    encoded = base64.b64encode(
        json.dumps({"iv": iv_b64, "value": val_b64, "mac": mac_hex, "tag": ""}).encode()
    ).decode()

    decoded = decrypt_laravel_secret_json(encoded, parsed_key)
    assert decoded["authname"] == "netops"
    assert decoded["authalgo"] == "SHA-256"

    with pytest.raises(ValueError, match="MAC"):
        decrypt_laravel_secret_json(encoded, bytes([0x99] * 32))


def test_cpu_mempool_dirty_diff_and_rate_flush_gate() -> None:
    assert compute_processor_usage(42.0, 1) == 42.0
    assert compute_processor_usage(25.0, -1) == 75.0
    assert compute_processor_usage(425.0, 10) == 42.5

    assert compute_mempool_usage(4096.0, 8192.0, None, None, 0, 1024) == (
        8_388_608,
        4_194_304,
        4_194_304,
        50,
    )

    mems = [
        MempoolSample(1, 1, "srv1", "1", "hr", "system", 1000, 1000, 800, 200, 80),
        MempoolSample(2, 1, "srv1", "2", "hr", "buffers", 1000, 1000, 100, 900, 10),
        MempoolSample(3, 1, "srv1", "3", "hr", "cached", 1000, 1000, 200, 800, 20),
    ]
    adjust_available_mempools(mems)
    assert mems[0].used == 500
    assert mems[0].free == 500
    assert mems[0].perc == 50

    assert counter_delta(0xFFFF_FF00, 0x0000_0100, is_64bit=False) == 0x200
    assert counter_delta(500, 100, is_64bit=True) is None

    s1 = PortSample(
        device_id=1,
        port_id=10,
        hostname="sw1",
        if_index=1,
        if_name="Gi0/1",
        timestamp=1000,
        if_oper_status="up",
        if_admin_status="up",
        if_speed=1_000_000_000,
        if_alias="Uplink",
        in_octets=1000,
        out_octets=2000,
        is_hc_octets=True,
    )
    u1, st1 = compute_dirty_update(None, s1)
    assert u1.metadata_changed is True
    assert u1.events == []

    s2 = PortSample(
        device_id=1,
        port_id=10,
        hostname="sw1",
        if_index=1,
        if_name="Gi0/1",
        timestamp=1060,
        if_oper_status="up",
        if_admin_status="up",
        if_speed=1_000_000_000,
        if_alias="Uplink",
        in_octets=7000,
        out_octets=14000,
        is_hc_octets=True,
    )
    u2, st2 = compute_dirty_update(st1, s2)
    assert u2.metadata_changed is False
    assert u2.in_octets_rate == 100
    assert u2.out_octets_rate == 200

    s3 = PortSample(
        device_id=1,
        port_id=10,
        hostname="sw1",
        if_index=1,
        if_name="Gi0/1",
        timestamp=1120,
        if_oper_status="down",
        if_admin_status="up",
        if_speed=1_000_000_000,
        if_alias="Uplink-Maint",
        in_octets=7000,
        out_octets=14000,
        is_hc_octets=True,
    )
    u3, _ = compute_dirty_update(st2, s3)
    assert u3.metadata_changed is True
    assert len(u3.events) == 2

    gate = RateFlushGate(300)
    assert gate.should_flush_rates(1000) is True
    gate.mark_flushed(1000)
    assert gate.should_flush_rates(1299) is False
    assert gate.should_flush_rates(1300) is True
    assert RateFlushGate(0).should_flush_rates(1000) is False


def test_icmp_packets_and_shared_ip_fanout() -> None:
    req = build_echo_request(0x1122, 5)
    assert icmp_checksum(req) == 0
    rep = bytearray(req)
    rep[0] = 0
    assert parse_echo_reply(bytes(rep), False) == (0x1122, 5)

    req6 = build_icmpv6_echo_request(0x3344, 9)
    rep6 = bytearray(req6)
    rep6[0] = 129
    assert parse_icmpv6_echo_reply(bytes(rep6)) == (0x3344, 9)

    assert group_indices_by_ip(["10.0.0.1", "10.0.0.2", "10.0.0.1"]) == [
        ("10.0.0.1", [0, 2]),
        ("10.0.0.2", [1]),
    ]


def test_config_example_and_rrd_tsdb_formatting() -> None:
    cfg = Config.load(Path(__file__).resolve().parent.parent / "config.example.toml")
    assert cfg.polling.snmp_interval_secs == 60
    assert cfg.database.metadata_changes_only is True
    assert port_rrd_relative_path("core-01/a", 42) == "core-01_a/port-id42.rrd"
    assert (
        processor_rrd_relative_path("core-01", "hr", "1")
        == "core-01/processor-hr-1.rrd"
    )
    assert (
        mempool_rrd_relative_path("core-01", "hrstorage", "system", "1")
        == "core-01/mempool-hrstorage-system-1.rrd"
    )


@pytest.mark.asyncio
async def test_live_udp_snmpv3_authpriv_poller_and_sinks() -> None:
    """Full end-to-end mock UDP SNMPv3 authPriv device polling ports + CPU + memory."""
    engine = EngineState(
        engine_id=b"\x80\x00\x1f\x88\x03\x11\x22\x33",
        engine_boots=4,
        engine_time=900,
        synced_at=time.monotonic(),
    )
    creds = SnmpV3Credentials(
        username="v3poller",
        auth_level=SnmpV3AuthLevel.AUTH_PRIV,
        auth_algo=SnmpV3AuthAlgo.SHA256,
        auth_pass="v3authsecret",
        priv_algo=SnmpV3PrivAlgo.AES,
        priv_pass="v3privsecret",
    )

    mib: list[tuple[tuple[int, ...], SnmpValue]] = sorted(
        [
            (IF_ADMIN_STATUS + (1,), SnmpValue(TAG_INTEGER, 1)),
            (IF_OPER_STATUS + (1,), SnmpValue(TAG_INTEGER, 1)),
            (IF_HC_IN_OCTETS + (1,), SnmpValue(TAG_COUNTER64, 55_000_000)),
            (IF_HC_OUT_OCTETS + (1,), SnmpValue(TAG_COUNTER64, 77_000_000)),
            (IF_HIGH_SPEED + (1,), SnmpValue(TAG_GAUGE32, 10_000)),
            (IF_ALIAS + (1,), SnmpValue(TAG_OCTET_STRING, b"V3-Uplink")),
            ((1, 3, 6, 1, 2, 1, 25, 3, 3, 1, 2, 1), SnmpValue(TAG_INTEGER, 37)),
            ((1, 3, 6, 1, 2, 1, 25, 2, 3, 1, 5, 1), SnmpValue(TAG_INTEGER, 8192)),
            ((1, 3, 6, 1, 2, 1, 25, 2, 3, 1, 6, 1), SnmpValue(TAG_INTEGER, 2048)),
        ],
        key=lambda x: x[0],
    )
    mib_map = dict(mib)

    class _MockV3Agent(asyncio.DatagramProtocol):
        def connection_made(self, transport: asyncio.BaseTransport) -> None:
            self.transport = transport  # type: ignore[assignment]

        def datagram_received(self, data: bytes, addr: tuple) -> None:
            dec = decode_v3_message(data, creds if b"v3poller" in data else None)
            if not dec.engine_id:
                report = SnmpPdu(
                    PDU_REPORT,
                    dec.pdu.request_id,
                    0,
                    0,
                    [VarBind(OID_USM_UNKNOWN_ENGINE_IDS, SnmpValue(TAG_COUNTER32, 1))],
                )
                reply = encode_v3_message(
                    dec.msg_id,
                    SnmpV3Credentials(
                        username="", auth_level=SnmpV3AuthLevel.NO_AUTH_NO_PRIV
                    ),
                    engine,
                    report,
                    reportable=False,
                )
                self.transport.sendto(reply, addr)
                return

            out_vbs: list[VarBind] = []
            if dec.pdu.pdu_type == PDU_GET_REQUEST:
                for vb in dec.pdu.varbinds:
                    out_vbs.append(
                        VarBind(
                            vb.oid, mib_map.get(vb.oid, SnmpValue(TAG_NO_SUCH_OBJECT))
                        )
                    )
            elif dec.pdu.pdu_type == PDU_GET_BULK_REQUEST:
                for vb in dec.pdu.varbinds:
                    found = next((pair for pair in mib if pair[0] > vb.oid), None)
                    if found is not None:
                        out_vbs.append(VarBind(found[0], found[1]))
                    else:
                        out_vbs.append(VarBind(vb.oid, SnmpValue(TAG_END_OF_MIB_VIEW)))

            resp = SnmpPdu(PDU_GET_RESPONSE, dec.pdu.request_id, 0, 0, out_vbs)
            wire = encode_v3_message(dec.msg_id, creds, engine, resp, reportable=False)
            self.transport.sendto(wire, addr)

    loop = asyncio.get_running_loop()
    transport, _ = await loop.create_datagram_endpoint(
        _MockV3Agent, local_addr=("127.0.0.1", 0)
    )
    udp_port = transport.get_extra_info("sockname")[1]

    # Also test rrdcached TCP + gzip HTTP TSDB sinks with the polled data
    rrd_cmds: list[str] = []

    async def _rrd_srv(r: asyncio.StreamReader, w: asyncio.StreamWriter) -> None:
        assert (await r.readline()).decode().strip() == "BATCH"
        w.write(b"0 Go ahead\n")
        await w.drain()
        while True:
            ln = (await r.readline()).decode().strip()
            if ln == ".":
                break
            rrd_cmds.append(ln)
        w.write(b"0 errors\n")
        await w.drain()
        w.close()
        await w.wait_closed()

    rrd_server = await asyncio.start_server(_rrd_srv, "127.0.0.1", 0)
    rrd_port = rrd_server.sockets[0].getsockname()[1]

    tsdb_bodies: list[str] = []

    class _TsdbH(BaseHTTPRequestHandler):
        def do_POST(self) -> None:  # noqa: N802
            raw = self.rfile.read(int(self.headers.get("Content-Length", "0")))
            if self.headers.get("Content-Encoding") == "gzip":
                raw = gzip.decompress(raw)
            tsdb_bodies.append(raw.decode())
            self.send_response(204)
            self.end_headers()

        def log_message(self, format: str, *args: object) -> None:
            pass

    httpd = HTTPServer(("127.0.0.1", 0), _TsdbH)
    tsdb_port = httpd.server_address[1]
    threading.Thread(target=httpd.serve_forever, daemon=True).start()

    try:
        dev = DeviceInventory(
            device_id=501,
            hostname="v3-core.lab",
            target_ip=ipaddress.IPv4Address("127.0.0.1"),
            snmp_version=SnmpVersion.V3,
            snmp_v3=creds,
            snmp_port=udp_port,
            ports_by_index={
                1: PortInventory(
                    port_id=5001, device_id=501, if_index=1, if_name="et-0/0/1"
                )
            },
            processors=[
                ProcessorInventory(
                    processor_id=701,
                    device_id=501,
                    oid=(1, 3, 6, 1, 2, 1, 25, 3, 3, 1, 2, 1),
                    processor_index="1",
                    processor_type="hr",
                    processor_descr="CPU0",
                )
            ],
            mempools=[
                MempoolInventory(
                    mempool_id=801,
                    device_id=501,
                    mempool_index="1",
                    mempool_type="hrstorage",
                    mempool_class="system",
                    precision=1024,
                    mempool_descr="RAM",
                    used_oid=(1, 3, 6, 1, 2, 1, 25, 2, 3, 1, 6, 1),
                    total_oid=(1, 3, 6, 1, 2, 1, 25, 2, 3, 1, 5, 1),
                )
            ],
        )

        poller = SnmpPoller(
            AdaptiveRegistry(AdaptiveBounds()), concurrency=8, max_retries=1
        )
        outcomes = await poller.poll_devices([dev])
        assert len(outcomes) == 1
        o = outcomes[0]
        assert o.error is None
        assert len(o.samples) == 1
        assert o.samples[0].in_octets == 55_000_000
        assert o.samples[0].if_alias == "V3-Uplink"
        assert o.samples[0].if_speed == 10_000_000_000
        assert len(o.processor_samples) == 1
        assert o.processor_samples[0].usage == 37.0
        assert o.processors_complete is True
        assert len(o.mempool_samples) == 1
        assert o.mempool_samples[0].perc == 25
        assert o.mempools_complete is True

        rrd_sink = RrdcachedSink(
            RrdcachedConfig(
                enabled=True,
                address=f"tcp:127.0.0.1:{rrd_port}",
                only_existing_files=False,
            )
        )
        assert await rrd_sink.write_ports(o.samples) == 1
        assert await rrd_sink.write_processors(o.processor_samples) == 1
        assert await rrd_sink.write_mempools(o.mempool_samples) == 1
        assert len(rrd_cmds) == 3

        tsdb_sink = TsdbSink(
            TsdbConfig(
                enabled=True,
                write_url=f"http://127.0.0.1:{tsdb_port}/api/v2/write",
                gzip=True,
            )
        )
        assert await tsdb_sink.write_ports(o.samples) == 1
        assert await tsdb_sink.write_processors(o.processor_samples) == 1
        assert await tsdb_sink.write_mempools(o.mempool_samples) == 1
        assert "INOCTETS=55000000" in tsdb_bodies[0]
        assert "INOCTETS=55000000u" not in tsdb_bodies[0]
        assert "usage=37.00" in tsdb_bodies[1]
        assert "perc=25" in tsdb_bodies[2]
        assert "perc=25i" not in tsdb_bodies[2]
    finally:
        transport.close()
        rrd_server.close()
        await rrd_server.wait_closed()
        httpd.shutdown()
        httpd.server_close()


def test_pymysql_url_compat_reeder_aes256c_and_sql_truncation() -> None:
    import inspect
    import pymysql

    kwargs = parse_mysql_url("mysql://user:p%40ss@127.0.0.1:3306/librenms")
    valid_params = set(
        inspect.signature(pymysql.connections.Connection.__init__).parameters
    )
    assert set(kwargs.keys()).issubset(valid_params)
    assert "collation" not in kwargs
    assert kwargs["init_command"] == "SET NAMES utf8mb4 COLLATE utf8mb4_unicode_ci"

    # Cross-language exact RFC/Reeder Cisco AES-256-C key vector (matches PR #2 Rust v3.rs)
    engine_id = bytes.fromhex("000000000000000000000002")
    assert (
        derive_priv_key(
            SnmpV3AuthAlgo.SHA, SnmpV3PrivAlgo.AES256C, "maplesyrup", engine_id
        ).hex()
        == "6695febc9288e36282235fc7151f128497b38f3f9b8b6d78936ba6e7d19dfd9c"
    )

    assert len(_trunc("x" * 300, 255) or "") == 255
    assert _trunc(None, 255) is None


@pytest.mark.asyncio
async def test_snmp_toobig_adaptive_backoff_and_v1_nosuchname_fallback() -> None:
    """Verify GetBulk tooBig halves max_repeaters and SNMPv1 noSuchName falls back per-OID."""
    good_cpu = (1, 3, 6, 1, 2, 1, 25, 3, 3, 1, 2, 1)
    missing_cpu = (1, 3, 6, 1, 2, 1, 25, 3, 3, 1, 2, 99)

    class _QuirkyAgent(asyncio.DatagramProtocol):
        def __init__(self) -> None:
            self.toobig_count = 0

        def connection_made(self, transport: asyncio.BaseTransport) -> None:
            self.transport = transport  # type: ignore[assignment]

        def datagram_received(self, data: bytes, addr: tuple) -> None:
            msg = decode_v1_v2c_message(data)
            pdu = msg.pdu
            if pdu.pdu_type == PDU_GET_BULK_REQUEST:
                # Reject large max_repetitions with SNMP tooBig (error_status=1)
                if pdu.error_index > 4:
                    self.toobig_count += 1
                    resp = encode_get_response(
                        msg.version, msg.community, pdu.request_id, 1, 0, []
                    )
                    self.transport.sendto(resp, addr)
                    return
                out = []
                for vb in pdu.varbinds:
                    if vb.oid == IF_HC_IN_OCTETS:
                        out.append(
                            VarBind(
                                IF_HC_IN_OCTETS + (1,), SnmpValue(TAG_COUNTER64, 12345)
                            )
                        )
                    else:
                        out.append(VarBind(vb.oid, SnmpValue(TAG_END_OF_MIB_VIEW)))
                resp = encode_get_response(
                    msg.version, msg.community, pdu.request_id, 0, 0, out
                )
                self.transport.sendto(resp, addr)
            elif pdu.pdu_type == PDU_GET_REQUEST:
                # SNMPv1 returns noSuchName (error_status=2) if any OID in a batch is missing
                oids = [vb.oid for vb in pdu.varbinds]
                if missing_cpu in oids:
                    resp = encode_get_response(
                        msg.version, msg.community, pdu.request_id, 2, 2, pdu.varbinds
                    )
                    self.transport.sendto(resp, addr)
                    return
                out = [
                    VarBind(good_cpu, SnmpValue(TAG_INTEGER, 55))
                    for o in oids
                    if o == good_cpu
                ]
                resp = encode_get_response(
                    msg.version, msg.community, pdu.request_id, 0, 0, out
                )
                self.transport.sendto(resp, addr)

    loop = asyncio.get_running_loop()
    agent = _QuirkyAgent()
    transport, _ = await loop.create_datagram_endpoint(
        lambda: agent, local_addr=("127.0.0.1", 0)
    )
    udp_port = transport.get_extra_info("sockname")[1]

    try:
        adaptive = AdaptiveRegistry(
            AdaptiveBounds(initial_max_repeaters=40, min_max_repeaters=5)
        )
        poller = SnmpPoller(adaptive, concurrency=4, max_retries=2)

        v2_dev = DeviceInventory(
            device_id=601,
            hostname="toobig-sw.lab",
            target_ip=ipaddress.IPv4Address("127.0.0.1"),
            snmp_version=SnmpVersion.V2C,
            community="public",
            snmp_port=udp_port,
            ports_by_index={
                1: PortInventory(
                    port_id=6001, device_id=601, if_index=1, if_name="eth0"
                )
            },
        )
        outcomes = await poller.poll_devices([v2_dev])
        assert outcomes[0].error is None
        assert agent.toobig_count >= 1
        assert outcomes[0].max_repeaters_used <= 20
        assert outcomes[0].samples[0].in_octets == 12345

        v1_dev = DeviceInventory(
            device_id=602,
            hostname="v1-cpu.lab",
            target_ip=ipaddress.IPv4Address("127.0.0.1"),
            snmp_version=SnmpVersion.V1,
            community="public",
            snmp_port=udp_port,
            processors=[
                ProcessorInventory(1, 602, good_cpu, "1", "hr", "CPU0"),
                ProcessorInventory(2, 602, missing_cpu, "2", "hr", "CPU99"),
            ],
        )
        v1_out = await poller.poll_devices([v1_dev])
        assert v1_out[0].error is None
        usages = {p.processor_id: p.usage for p in v1_out[0].processor_samples}
        assert usages[1] == 55.0
        assert usages[2] is None
    finally:
        transport.close()


def test_cycle1_prev_preservation_v1_alias_ucast_wrap_and_ipv6_brackets() -> None:
    from fast_poller.models import CachedPortState
    from fast_poller.sink.influx import escape_tag

    seeded = CachedPortState(
        timestamp=0,
        if_oper_status="up",
        if_admin_status="up",
        if_speed=10_000_000_000,
        if_alias="Core-Uplink",
        in_octets=None,
        out_octets=None,
        in_errors=None,
        out_errors=None,
        in_ucast_pkts=None,
        out_ucast_pkts=None,
    )
    sample1 = PortSample(
        device_id=1,
        port_id=10,
        hostname="sw01.lab",
        if_index=1,
        if_name="Et1/1",
        timestamp=1_750_000_060,
        if_oper_status="up",
        if_admin_status="up",
        if_speed=10_000_000_000,
        if_alias="Core-Uplink",
        in_octets=1000,
        in_ucast_pkts=0xFFFFFFFF - 5,
        is_hc_octets=True,
        is_hc_ucast_pkts=False,
    )
    upd1, state1 = compute_dirty_update(seeded, sample1)
    assert upd1.prev_timestamp is None
    assert upd1.poll_period is None
    assert not upd1.metadata_changed
    assert upd1.if_oper_status_prev is None

    # SNMPv1 missing ifAlias (None) must not trigger churn, and 32-bit ucast wrap works with 64-bit octets
    sample2 = PortSample(
        device_id=1,
        port_id=10,
        hostname="sw01.lab",
        if_index=1,
        if_name="Et1/1",
        timestamp=1_750_000_120,
        if_oper_status="up",
        if_admin_status="up",
        if_speed=10_000_000_000,
        if_alias=None,
        in_octets=7000,
        in_ucast_pkts=10,
        is_hc_octets=True,
        is_hc_ucast_pkts=False,
    )
    upd2, state2 = compute_dirty_update(state1, sample2)
    assert not upd2.metadata_changed
    assert upd2.if_oper_status_prev is None
    assert state2.if_alias == "Core-Uplink"
    assert upd2.in_ucast_pkts_delta == 16

    assert DeviceInventory.resolve_ip(None, None, "[2001:db8::99]") == (
        ipaddress.IPv6Address("2001:db8::99")
    )
    assert escape_tag("") == "_blank_"
    assert escape_tag(r"a\b,c=d e") == r"a\\b\,c\=d\ e"
