"""Periodic MariaDB reader for enabled LibreNMS ping targets."""

from __future__ import annotations

import asyncio
import json
import logging
from typing import Any
from urllib.parse import parse_qs, unquote, urlparse

import pymysql
from pymysql.cursors import DictCursor

from .config import DatabaseConfig
from .models import AddressFamilyPref, PingTarget

logger = logging.getLogger(__name__)


def parse_mysql_url(url: str) -> dict[str, Any]:
    """Parse a mysql:// URL into PyMySQL connection kwargs."""
    parsed = urlparse(url)
    if parsed.scheme not in ("mysql", "mariadb"):
        raise ValueError(f"unsupported database URL scheme: {parsed.scheme!r}")

    query = parse_qs(parsed.query)
    kwargs: dict[str, Any] = {
        "user": unquote(parsed.username or ""),
        "password": unquote(parsed.password or ""),
        "database": unquote(parsed.path.lstrip("/")),
        "charset": "utf8mb4",
        "init_command": "SET NAMES utf8mb4 COLLATE utf8mb4_unicode_ci",
        "autocommit": True,
        "cursorclass": DictCursor,
        "connect_timeout": 10,
        "read_timeout": 30,
        "write_timeout": 30,
    }
    if "unix_socket" in query and query["unix_socket"]:
        kwargs["unix_socket"] = query["unix_socket"][0]
    else:
        kwargs["host"] = parsed.hostname or "127.0.0.1"
        kwargs["port"] = parsed.port or 3306
    return kwargs


class InventoryDb:
    def __init__(
        self, conn_kwargs: dict[str, Any], has_polling_methods_table: bool
    ) -> None:
        self._conn_kwargs = conn_kwargs
        self.has_polling_methods_table = has_polling_methods_table

    @classmethod
    async def connect(cls, cfg: DatabaseConfig) -> InventoryDb:
        kwargs = parse_mysql_url(cfg.url)
        has_table = await asyncio.to_thread(cls._probe_schema, kwargs)
        return cls(kwargs, has_table)

    @staticmethod
    def _probe_schema(kwargs: dict[str, Any]) -> bool:
        conn = pymysql.connect(**kwargs)
        try:
            with conn.cursor() as cur:
                cur.execute(
                    "SELECT COUNT(*) AS cnt FROM INFORMATION_SCHEMA.TABLES "
                    "WHERE TABLE_SCHEMA = DATABASE() "
                    "AND TABLE_NAME = 'device_polling_methods'"
                )
                row = cur.fetchone()
                return bool(row and int(row["cnt"]) > 0)
        finally:
            conn.close()

    def _load_targets_sync(self, poller_groups: list[int]) -> list[PingTarget]:
        if self.has_polling_methods_table:
            sql = (
                "SELECT d.device_id, d.hostname, d.overwrite_ip, d.ip, "
                "CAST(m.settings AS CHAR) AS icmp_settings, "
                "CAST(sm.settings AS CHAR) AS snmp_settings "
                "FROM devices d "
                "INNER JOIN device_polling_methods m "
                "ON m.device_id = d.device_id AND m.method_type = 'icmp' AND m.enabled = 1 "
                "LEFT JOIN device_polling_methods sm "
                "ON sm.device_id = d.device_id AND sm.method_type = 'snmp' "
                "WHERE d.disabled = 0"
            )
        else:
            sql = (
                "SELECT d.device_id, d.hostname, d.overwrite_ip, d.ip, "
                "NULL AS icmp_settings, NULL AS snmp_settings "
                "FROM devices d WHERE d.disabled = 0"
            )

        params: list[Any] = []
        if poller_groups:
            placeholders = ", ".join(["%s"] * len(poller_groups))
            sql += f" AND d.poller_group IN ({placeholders})"
            params.extend(poller_groups)
        sql += " ORDER BY d.device_id ASC"

        conn = pymysql.connect(**self._conn_kwargs)
        try:
            with conn.cursor() as cur:
                cur.execute(sql, params)
                rows = cur.fetchall()
        finally:
            conn.close()

        targets: list[PingTarget] = []
        for row in rows:
            device_id = int(row["device_id"])
            hostname = str(row["hostname"] or "")
            overwrite_ip = row.get("overwrite_ip")
            raw_ip = row.get("ip")
            if isinstance(raw_ip, memoryview):
                raw_ip = raw_ip.tobytes()
            elif isinstance(raw_ip, bytearray):
                raw_ip = bytes(raw_ip)
            elif not isinstance(raw_ip, bytes):
                raw_ip = None

            ip_family = parse_address_family(
                row.get("icmp_settings"), row.get("snmp_settings")
            )
            target_ip = PingTarget.resolve_ip(
                overwrite_ip if isinstance(overwrite_ip, str) else None,
                raw_ip,
                hostname,
                ip_family,
            )
            targets.append(
                PingTarget(
                    device_id=device_id,
                    hostname=hostname,
                    target_ip=target_ip,
                    ip_family=ip_family,
                )
            )
        return targets

    async def load_targets(self, poller_groups: list[int]) -> list[PingTarget]:
        targets = await asyncio.to_thread(self._load_targets_sync, poller_groups)
        logger.info(
            "loaded LibreNMS fast-ping target inventory devices=%d has_polling_methods_table=%s",
            len(targets),
            self.has_polling_methods_table,
        )
        return targets


def parse_address_family(
    icmp_settings_raw: Any, snmp_settings_raw: Any
) -> AddressFamilyPref:
    def _parse_json(val: Any) -> dict[str, Any]:
        if isinstance(val, dict):
            return val
        if isinstance(val, (bytes, bytearray)):
            val = val.decode("utf-8", errors="ignore")
        if isinstance(val, str) and val.strip():
            try:
                parsed = json.loads(val)
                if isinstance(parsed, dict):
                    return parsed
            except json.JSONDecodeError:
                pass
        return {}

    icmp_cfg = _parse_json(icmp_settings_raw)
    ip_version = icmp_cfg.get("ip_version")
    if ip_version == "ipv4":
        return AddressFamilyPref.V4
    if ip_version == "ipv6":
        return AddressFamilyPref.V6
    if ip_version == "match_snmp_transport":
        snmp_cfg = _parse_json(snmp_settings_raw)
        transport = str(snmp_cfg.get("transport") or "udp")
        return AddressFamilyPref.V6 if transport.endswith("6") else AddressFamilyPref.V4
    return AddressFamilyPref.ANY
