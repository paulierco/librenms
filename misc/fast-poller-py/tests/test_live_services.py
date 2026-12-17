"""Live MariaDB 10.11 + Redis 7 E2E tests for librenms-fast-poller-py.

Verifies:
- Dual-schema LibreNMS inventory loading including Laravel APP_KEY AES-256-CBC secret decryption
- Ghost-safe sorted UPDATE ports p INNER JOIN (...) v ... WHERE p.deleted = 0
  (deleted ports are never touched/resurrected, unknown port_ids are never inserted)
- Ghost-safe batched eventlog inserts (no orphan eventlog rows for deleted ports)
- Periodic SQL rate flush (force_full_rates=True) + processors & mempools SQL batch updates
- Pipelined Redis heartbeats (ports, processors, mempools, icmp) for Python->PHP FastPoller E2E
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import ipaddress
import json
import os
import time

from cryptography.hazmat.primitives import padding as sym_padding
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
import pymysql
import pytest
import redis.asyncio as aioredis

from fast_poller.config import DatabaseConfig, RedisConfig
from fast_poller.db import LibreNmsDb, parse_mysql_url
from fast_poller.models import (
    MempoolSample,
    PingResult,
    PortSample,
    ProcessorSample,
    SnmpV3AuthLevel,
    SnmpVersion,
    compute_dirty_update,
)
from fast_poller.sink.redis_state import RedisStateSink


def _laravel_encrypt(payload: dict, raw_key: bytes) -> str:
    body = json.dumps(payload)
    serialized = f's:{len(body)}:"{body}";'.encode("utf-8")
    iv = bytes([0x22] * 16)
    padder = sym_padding.PKCS7(128).padder()
    padded = padder.update(serialized) + padder.finalize()
    enc = Cipher(algorithms.AES(raw_key), modes.CBC(iv)).encryptor()
    ct = enc.update(padded) + enc.finalize()
    iv_b64 = base64.b64encode(iv).decode()
    val_b64 = base64.b64encode(ct).decode()
    mac_hex = hmac.new(raw_key, (iv_b64 + val_b64).encode(), hashlib.sha256).hexdigest()
    return base64.b64encode(
        json.dumps({"iv": iv_b64, "value": val_b64, "mac": mac_hex, "tag": ""}).encode()
    ).decode()


@pytest.mark.asyncio
async def test_live_mariadb_ghost_safe_sql_and_redis_heartbeats() -> None:
    db_url = os.environ.get("TEST_LIBRENMS_DB_URL")
    redis_url = os.environ.get("TEST_REDIS_URL")
    if not db_url or not redis_url:
        pytest.skip("TEST_LIBRENMS_DB_URL / TEST_REDIS_URL not set")

    raw_key = bytes([0x33] * 32)
    app_key = "base64:" + base64.b64encode(raw_key).decode()
    kwargs = parse_mysql_url(db_url)
    conn = pymysql.connect(**kwargs)
    try:
        with conn.cursor() as cur:
            cur.execute("DELETE FROM eventlog WHERE device_id IN (9001, 9002)")
            cur.execute("DELETE FROM ports WHERE port_id IN (9101, 9102, 999999)")
            cur.execute("DELETE FROM processors WHERE processor_id = 9201")
            cur.execute("DELETE FROM mempools WHERE mempool_id = 9301")
            cur.execute("DELETE FROM devices WHERE device_id IN (9001, 9002)")

            # Seed 2 devices (9001 with SNMPv3 authPriv, 9002 with SNMPv2c)
            cur.execute(
                "INSERT INTO devices (device_id, hostname, overwrite_ip, ip, community, "
                "snmpver, authlevel, authname, authpass, authalgo, cryptopass, cryptoalgo, "
                "port, transport, snmp_disable, disabled, status, status_reason, "
                "poller_group, type) VALUES "
                "(9001, 'fp-py-core.lab', '127.0.0.1', INET6_ATON('127.0.0.1'), '', "
                "'v3', 'authPriv', 'pyv3user', 'pyauthpass123', 'SHA-256', "
                "'pyprivpass123', 'AES', 161, 'udp', 0, 0, 1, '', 0, 'network'), "
                "(9002, 'fp-py-down.lab', '192.0.2.55', INET6_ATON('192.0.2.55'), 'public', "
                "'v2c', NULL, NULL, NULL, NULL, NULL, NULL, 161, 'udp', 0, 0, 1, '', 0, 'network')"
            )

            # Populate modern secrets + device_polling_methods if present on this schema
            cur.execute(
                "SELECT COUNT(*) AS cnt FROM INFORMATION_SCHEMA.TABLES "
                "WHERE TABLE_SCHEMA = DATABASE() AND TABLE_NAME = 'secrets'"
            )
            if int(cur.fetchone()["cnt"]) > 0:
                enc_v3 = _laravel_encrypt(
                    {
                        "authlevel": "authPriv",
                        "authname": "pyv3user",
                        "authalgo": "SHA-256",
                        "authpass": "pyauthpass123",
                        "cryptoalgo": "AES",
                        "cryptopass": "pyprivpass123",
                    },
                    raw_key,
                )
                cur.execute(
                    "INSERT INTO secrets (id, name, secret_type, data) "
                    "VALUES (901, 'py-v3-secret', 'snmp-v3', %s) "
                    "ON DUPLICATE KEY UPDATE data=VALUES(data)",
                    (enc_v3,),
                )
                cur.execute(
                    "INSERT INTO device_polling_methods "
                    "(device_id, method_type, enabled, affects_availability, secret_id, settings) "
                    "VALUES (9001, 'snmp', 1, 1, 901, %s) "
                    "ON DUPLICATE KEY UPDATE enabled=1, secret_id=901, settings=VALUES(settings)",
                    (json.dumps({"version": "v3", "port": 161}),),
                )

            cur.execute(
                "INSERT INTO ports (port_id, device_id, ifIndex, ifName, ifDescr, ifAlias, "
                "ifOperStatus, ifAdminStatus, ifSpeed, deleted, disabled, `ignore`) "
                "VALUES (9101, 9001, 1, 'et-0/0/1', 'Ethernet1', 'Old', 'up', 'up', 10000000000, 0, 0, 0), "
                "(9102, 9001, 2, 'et-0/0/2', 'Ethernet2', 'Deleted', 'up', 'up', 1000000000, 1, 0, 0)"
            )
            cur.execute(
                "INSERT INTO processors (processor_id, device_id, processor_oid, processor_index, processor_type, processor_descr, processor_usage, processor_precision) "
                "VALUES (9201, 9001, '.1.3.6.1.2.1.25.3.3.1.2.1', '1', 'hr', 'CPU0', 0, 1)"
            )
            cur.execute(
                "INSERT INTO mempools (mempool_id, device_id, mempool_index, mempool_type, mempool_class, mempool_precision, mempool_descr, mempool_perc, mempool_used, mempool_free, mempool_total, mempool_used_oid, mempool_total_oid, mempool_deleted) "
                "VALUES (9301, 9001, '1', 'hrstorage', 'system', 1024, 'RAM', 0, 0, 0, 8388608, '.1.3.6.1.2.1.25.2.3.1.6.1', '.1.3.6.1.2.1.25.2.3.1.5.1', 0)"
            )
    finally:
        conn.close()

    db = await LibreNmsDb.connect(
        DatabaseConfig(
            url=db_url,
            write_back_enabled=True,
            metadata_changes_only=True,
            emit_eventlog=True,
            app_key=app_key,
        )
    )
    inv = await db.load_inventory([], only_active_ports=False)
    dev_9001 = next((d for d in inv if d.device_id == 9001), None)
    assert dev_9001 is not None
    if (
        db.schema_caps.has_polling_methods_and_secrets
        and not db.schema_caps.devices_has_legacy_snmp
    ):
        assert dev_9001.snmp_version == SnmpVersion.V3
        assert dev_9001.snmp_v3 is not None
        assert dev_9001.snmp_v3.username == "pyv3user"
        assert dev_9001.snmp_v3.auth_level == SnmpV3AuthLevel.AUTH_PRIV

    # Exercise ghost-safe sorted UPDATE ... INNER JOIN + eventlog on active (9101),
    # soft-deleted (9102), and non-existent ghost (999999) port_ids.
    now_ts = int(time.time())
    s_active_1 = PortSample(
        9001,
        9101,
        "fp-py-core.lab",
        1,
        "et-0/0/1",
        now_ts - 60,
        if_oper_status="up",
        if_admin_status="up",
        if_speed=10_000_000_000,
        if_alias="Old",
        in_octets=1000,
        out_octets=2000,
        is_hc_octets=True,
    )
    _, st_active = compute_dirty_update(None, s_active_1)

    s_active_2 = PortSample(
        9001,
        9101,
        "fp-py-core.lab",
        1,
        "et-0/0/1",
        now_ts,
        if_oper_status="down",
        if_admin_status="up",
        if_speed=10_000_000_000,
        if_alias="New-Uplink",
        in_octets=7000,
        out_octets=14000,
        is_hc_octets=True,
    )
    upd_active, _ = compute_dirty_update(st_active, s_active_2)

    s_deleted_1 = PortSample(
        9001,
        9102,
        "fp-py-core.lab",
        2,
        "et-0/0/2",
        now_ts - 60,
        if_oper_status="up",
        if_admin_status="up",
        if_speed=1_000_000_000,
    )
    _, st_del = compute_dirty_update(None, s_deleted_1)
    s_deleted_2 = PortSample(
        9001,
        9102,
        "fp-py-core.lab",
        2,
        "et-0/0/2",
        now_ts,
        if_oper_status="down",
        if_admin_status="down",
        if_speed=1_000_000_000,
    )
    upd_deleted, _ = compute_dirty_update(st_del, s_deleted_2)

    s_ghost = PortSample(
        9001,
        999999,
        "fp-py-core.lab",
        99,
        "ghost",
        now_ts,
        if_oper_status="up",
        if_admin_status="up",
        if_speed=1_000_000_000,
    )
    upd_ghost, _ = compute_dirty_update(None, s_ghost)

    updated, ev_written = await db.flush_port_updates(
        [upd_ghost, upd_deleted, upd_active], force_full_rates=True
    )
    assert updated == 1
    assert ev_written == 2  # ifOperStatus + ifAlias ONLY for active port 9101

    assert (
        await db.flush_processor_updates(
            [ProcessorSample(9201, 9001, "fp-py-core.lab", "1", "hr", now_ts, 44.6)]
        )
        == 1
    )
    assert (
        await db.flush_mempool_updates(
            [
                MempoolSample(
                    9301,
                    9001,
                    "fp-py-core.lab",
                    "1",
                    "hrstorage",
                    "system",
                    now_ts,
                    8388608,
                    4194304,
                    4194304,
                    50,
                )
            ]
        )
        == 1
    )

    conn = pymysql.connect(**kwargs)
    try:
        with conn.cursor() as cur:
            cur.execute(
                "SELECT ifOperStatus, ifOperStatus_prev, ifAlias, ifInOctets_rate, deleted "
                "FROM ports WHERE port_id IN (9101, 9102, 999999) ORDER BY port_id"
            )
            rows = cur.fetchall()
            assert len(rows) == 2  # 999999 was never ghost-inserted
            assert rows[0]["ifOperStatus"] == "down"
            assert rows[0]["ifOperStatus_prev"] == "up"
            assert rows[0]["ifAlias"] == "New-Uplink"
            assert int(rows[0]["ifInOctets_rate"]) == 100
            assert rows[1]["ifOperStatus"] == "up"  # deleted port untouched
            assert int(rows[1]["deleted"]) == 1

            cur.execute("SELECT COUNT(*) AS cnt FROM eventlog WHERE reference = '9102'")
            assert (
                int(cur.fetchone()["cnt"]) == 0
            )  # no orphan eventlog for deleted port

            cur.execute(
                "SELECT processor_usage FROM processors WHERE processor_id = 9201"
            )
            assert int(cur.fetchone()["processor_usage"]) == 45

            cur.execute("SELECT mempool_perc FROM mempools WHERE mempool_id = 9301")
            assert int(cur.fetchone()["mempool_perc"]) == 50
    finally:
        conn.close()

    # Publish Redis heartbeats + ICMP status for PHP FastPoller E2E verification
    prefix = os.environ.get("TEST_REDIS_PREFIX", "librenms:fastpoller")
    redis_sink = await RedisStateSink.connect(
        RedisConfig(enabled=True, url=redis_url, key_prefix=prefix, ttl_secs=120)
    )
    try:
        assert await redis_sink.publish_ports_heartbeats([(9001, 1)]) == 1
        assert await redis_sink.publish_processors_heartbeats([(9001, 1)]) == 1
        assert await redis_sink.publish_mempools_heartbeats([(9001, 1)]) == 1
        assert (
            await redis_sink.publish_pings(
                [
                    PingResult(
                        9001,
                        "fp-py-core.lab",
                        ipaddress.IPv4Address("127.0.0.1"),
                        now_ts,
                        3,
                        3,
                        0.0,
                        0.5,
                        0.8,
                        1.1,
                    ),
                    PingResult(
                        9002,
                        "fp-py-down.lab",
                        ipaddress.IPv4Address("192.0.2.55"),
                        now_ts,
                        3,
                        0,
                        100.0,
                        None,
                        None,
                        None,
                    ),
                ]
            )
            == 2
        )
    finally:
        await redis_sink.close()

    client = aioredis.from_url(redis_url, decode_responses=True)
    try:
        assert await client.hget(f"{prefix}:device:9001:ports", "ports") == "1"
        assert await client.hget(f"{prefix}:device:9002:icmp", "up") == "0"
    finally:
        await client.aclose()
