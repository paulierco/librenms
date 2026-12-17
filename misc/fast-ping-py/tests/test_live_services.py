"""Live MariaDB + Redis E2E tests for librenms-fast-ping-py.

Activated in CI via TEST_LIBRENMS_DB_URL and TEST_REDIS_URL; cleanly skipped locally.
"""

from __future__ import annotations

import ipaddress
import os
import time

import pymysql
import pytest
import redis.asyncio as aioredis

from fast_ping.config import DatabaseConfig, RedisConfig
from fast_ping.db import InventoryDb, parse_mysql_url
from fast_ping.models import PingResult
from fast_ping.sinks import RedisPingSink


@pytest.mark.asyncio
async def test_live_mariadb_inventory_and_redis_fast_ping_publish() -> None:
    db_url = os.environ.get("TEST_LIBRENMS_DB_URL")
    redis_url = os.environ.get("TEST_REDIS_URL")
    if not db_url or not redis_url:
        pytest.skip("TEST_LIBRENMS_DB_URL / TEST_REDIS_URL not set")

    kwargs = parse_mysql_url(db_url)
    conn = pymysql.connect(**kwargs)
    try:
        with conn.cursor() as cur:
            cur.execute("DELETE FROM devices WHERE device_id IN (8101, 8102)")
            cur.execute(
                "INSERT INTO devices (device_id, hostname, overwrite_ip, ip, community, "
                "snmpver, port, transport, snmp_disable, disabled, status, status_reason, "
                "poller_group, type) VALUES "
                "(8101, 'fp-up.lab', '127.0.0.1', INET6_ATON('127.0.0.1'), 'public', "
                "'v2c', 161, 'udp', 0, 0, 1, '', 0, 'network'), "
                "(8102, 'fp-down.lab', '192.0.2.99', INET6_ATON('192.0.2.99'), 'public', "
                "'v2c', 161, 'udp', 0, 0, 1, '', 0, 'network')"
            )
    finally:
        conn.close()

    inv_db = await InventoryDb.connect(DatabaseConfig(url=db_url, max_connections=2))
    targets = await inv_db.load_targets([])
    target_ids = {t.device_id for t in targets}
    assert 8101 in target_ids
    assert 8102 in target_ids

    prefix = os.environ.get("TEST_REDIS_PREFIX", "librenms:fastping")
    now_ts = int(time.time())

    redis_sink = await RedisPingSink.connect(
        RedisConfig(
            enabled=True,
            url=redis_url,
            key_prefix=prefix,
            ttl_secs=60,
        )
    )
    try:
        published = await redis_sink.publish(
            [
                PingResult(
                    device_id=8101,
                    hostname="fp-up.lab",
                    target_ip=ipaddress.IPv4Address("127.0.0.1"),
                    timestamp=now_ts,
                    xmt=3,
                    rcv=3,
                    loss_pct=0.0,
                    min_ms=0.5,
                    avg_ms=0.8,
                    max_ms=1.2,
                ),
                PingResult(
                    device_id=8102,
                    hostname="fp-down.lab",
                    target_ip=ipaddress.IPv4Address("192.0.2.99"),
                    timestamp=now_ts,
                    xmt=3,
                    rcv=0,
                    loss_pct=100.0,
                    min_ms=None,
                    avg_ms=None,
                    max_ms=None,
                ),
            ]
        )
        assert published == 2
    finally:
        await redis_sink.close()

    client = aioredis.from_url(redis_url, decode_responses=True)
    try:
        assert await client.hget(f"{prefix}:device:8101:icmp", "up") == "1"
        assert await client.hget(f"{prefix}:device:8102:icmp", "up") == "0"
    finally:
        await client.aclose()
