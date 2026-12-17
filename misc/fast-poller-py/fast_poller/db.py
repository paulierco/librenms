"""MariaDB inventory loader (legacy + modern secrets schema) and ghost-safe batched writer."""

from __future__ import annotations

import asyncio
import base64
from dataclasses import dataclass
import hashlib
import hmac
import json
import logging
from typing import Any
from urllib.parse import parse_qs, unquote, urlparse

import pymysql
from pymysql.cursors import DictCursor

from .config import DatabaseConfig
from .models import (
    DeviceInventory,
    DirtyPortUpdate,
    MempoolInventory,
    MempoolSample,
    PortEvent,
    PortInventory,
    ProcessorInventory,
    ProcessorSample,
    SnmpV3AuthAlgo,
    SnmpV3AuthLevel,
    SnmpV3Credentials,
    SnmpV3PrivAlgo,
    SnmpVersion,
    parse_numeric_oid,
)

logger = logging.getLogger(__name__)


@dataclass(slots=True)
class SchemaCapabilities:
    ports_has_in_discards: bool = False
    ports_has_out_discards: bool = False
    devices_has_legacy_snmp: bool = False
    has_polling_methods_and_secrets: bool = False
    has_processors_table: bool = False
    has_mempools_table: bool = False
    mempools_has_polling_method: bool = False
    has_eventlog_table: bool = False


def _trunc(val: str | None, max_chars: int) -> str | None:
    if val is None:
        return None
    return val if len(val) <= max_chars else val[:max_chars]


def parse_mysql_url(url: str) -> dict[str, Any]:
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
        "read_timeout": 60,
        "write_timeout": 60,
    }
    if "unix_socket" in query and query["unix_socket"]:
        kwargs["unix_socket"] = query["unix_socket"][0]
    else:
        kwargs["host"] = parsed.hostname or "127.0.0.1"
        kwargs["port"] = parsed.port or 3306
    return kwargs


def parse_laravel_app_key(raw: str) -> bytes:
    """Parse Laravel APP_KEY (base64:... or raw 16/32-byte key)."""
    trimmed = raw.strip()
    if trimmed.startswith("base64:"):
        key = base64.b64decode(trimmed[7:].strip())
    else:
        key = trimmed.encode("utf-8")
    if len(key) not in (16, 32):
        raise ValueError(
            f"Laravel APP_KEY must decode to 16 or 32 bytes (got {len(key)})"
        )
    return key


def _unwrap_php_serialized_string(text: str) -> str | None:
    if not text.startswith("s:"):
        return None
    rest = text[2:]
    colon = rest.find(":")
    if colon <= 0:
        return None
    try:
        declared_len = int(rest[:colon])
    except ValueError:
        return None
    after = rest[colon + 1 :]
    if not after.startswith('"'):
        return None
    inner = after[1:]
    raw_bytes = inner.encode("utf-8")
    if len(raw_bytes) < declared_len + 2:
        return None
    if raw_bytes[declared_len:] != b'";':
        return None
    return raw_bytes[:declared_len].decode("utf-8")


def decrypt_laravel_secret_json(encoded: str, key: bytes) -> dict[str, Any]:
    """Decrypt a Laravel encrypt(json_encode(...)) payload from LibreNMS secrets.data."""
    try:
        from cryptography.hazmat.primitives import padding as sym_padding
        from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
    except ImportError as exc:
        raise RuntimeError(
            "Decrypting LibreNMS secrets requires the 'cryptography' Python package"
        ) from exc

    env_raw = base64.b64decode(encoded.strip())
    envelope = json.loads(env_raw.decode("utf-8"))
    iv_b64 = envelope["iv"]
    val_b64 = envelope["value"]
    mac_hex = str(envelope["mac"]).lower()

    computed_hex = hmac.new(
        key, (iv_b64 + val_b64).encode("utf-8"), hashlib.sha256
    ).hexdigest()
    if not hmac.compare_digest(computed_hex, mac_hex):
        raise ValueError("Laravel payload MAC verification failed")

    iv = base64.b64decode(iv_b64)
    ct = base64.b64decode(val_b64)

    cipher = Cipher(algorithms.AES(key), modes.CBC(iv))
    dec = cipher.decryptor()
    padded = dec.update(ct) + dec.finalize()

    unpadder = sym_padding.PKCS7(128).unpadder()
    plaintext = unpadder.update(padded) + unpadder.finalize()
    raw_str = plaintext.decode("utf-8")
    json_str = _unwrap_php_serialized_string(raw_str) or raw_str
    parsed = json.loads(json_str)
    if not isinstance(parsed, dict):
        raise ValueError("decrypted secret JSON is not an object")
    return parsed


class LibreNmsDb:
    def __init__(
        self,
        cfg: DatabaseConfig,
        conn_kwargs: dict[str, Any],
        schema_caps: SchemaCapabilities,
    ) -> None:
        self.cfg = cfg
        self._conn_kwargs = conn_kwargs
        self.schema_caps = schema_caps

    @classmethod
    async def connect(cls, cfg: DatabaseConfig) -> LibreNmsDb:
        kwargs = parse_mysql_url(cfg.url)
        caps = await asyncio.to_thread(cls._detect_schema_sync, kwargs)
        logger.info("connected to LibreNMS MariaDB schema=%s", caps)
        return cls(cfg, kwargs, caps)

    @staticmethod
    def _detect_schema_sync(kwargs: dict[str, Any]) -> SchemaCapabilities:
        conn = pymysql.connect(**kwargs)
        try:
            with conn.cursor() as cur:
                cur.execute(
                    "SELECT TABLE_NAME, COLUMN_NAME FROM INFORMATION_SCHEMA.COLUMNS "
                    "WHERE TABLE_SCHEMA = DATABASE() "
                    "AND TABLE_NAME IN "
                    "('ports', 'devices', 'device_polling_methods', 'secrets', "
                    "'processors', 'mempools', 'eventlog')"
                )
                rows = cur.fetchall()
        finally:
            conn.close()

        by_table: dict[str, set[str]] = {}
        for r in rows:
            by_table.setdefault(str(r["TABLE_NAME"]), set()).add(str(r["COLUMN_NAME"]))

        ports_cols = by_table.get("ports", set())
        dev_cols = by_table.get("devices", set())
        mem_cols = by_table.get("mempools", set())

        return SchemaCapabilities(
            ports_has_in_discards="ifInDiscards" in ports_cols,
            ports_has_out_discards="ifOutDiscards" in ports_cols,
            devices_has_legacy_snmp=("snmpver" in dev_cols and "community" in dev_cols),
            has_polling_methods_and_secrets=(
                "device_polling_methods" in by_table and "secrets" in by_table
            ),
            has_processors_table="processors" in by_table,
            has_mempools_table="mempools" in by_table,
            mempools_has_polling_method="polling_method" in mem_cols,
            has_eventlog_table="eventlog" in by_table,
        )

    async def load_inventory(
        self, poller_groups: list[int], only_active_ports: bool
    ) -> list[DeviceInventory]:
        return await asyncio.to_thread(
            self._load_inventory_sync, poller_groups, only_active_ports
        )

    def _load_inventory_sync(
        self, poller_groups: list[int], only_active_ports: bool
    ) -> list[DeviceInventory]:
        conn = pymysql.connect(**self._conn_kwargs)
        try:
            # Transitional schema precedence: when both legacy devices.snmpver and modern
            # device_polling_methods+secrets exist, prefer modern whenever SNMP rows exist.
            use_modern = False
            if (
                self.schema_caps.has_polling_methods_and_secrets
                and self.schema_caps.devices_has_legacy_snmp
            ):
                with conn.cursor() as cur:
                    cur.execute(
                        "SELECT COUNT(*) AS cnt FROM device_polling_methods "
                        "WHERE method_type = 'snmp'"
                    )
                    cnt_row = cur.fetchone()
                    use_modern = bool(cnt_row and int(cnt_row["cnt"]) > 0)
            elif self.schema_caps.has_polling_methods_and_secrets:
                use_modern = True

            if use_modern:
                devices_by_id = self._load_devices_modern(conn, poller_groups)
            elif self.schema_caps.devices_has_legacy_snmp:
                devices_by_id = self._load_devices_legacy(conn, poller_groups)
            else:
                raise RuntimeError(
                    "unsupported LibreNMS schema: neither devices.snmpver nor "
                    "device_polling_methods+secrets found"
                )

            if not devices_by_id:
                return []

            # Optional SQL poller_group filter so sharded deployments only scan/load
            # rows belonging to their assigned poller_groups.
            pg_join = ""
            if poller_groups:
                pg_list = ",".join(str(int(g)) for g in poller_groups)
                pg_join = (
                    " INNER JOIN devices d ON d.device_id = t.device_id "
                    f"AND d.disabled = 0 AND d.poller_group IN ({pg_list})"
                )

            # Ports
            if only_active_ports:
                port_sql = (
                    "SELECT t.port_id, t.device_id, t.ifIndex, t.ifName, t.ifDescr, t.ifAlias, "
                    "t.ifOperStatus, t.ifAdminStatus, t.ifSpeed "
                    f"FROM ports t{pg_join} WHERE t.deleted = 0 AND t.disabled = 0 AND t.`ignore` = 0"
                )
            else:
                port_sql = (
                    "SELECT t.port_id, t.device_id, t.ifIndex, t.ifName, t.ifDescr, t.ifAlias, "
                    "t.ifOperStatus, t.ifAdminStatus, t.ifSpeed "
                    f"FROM ports t{pg_join} WHERE t.deleted = 0"
                )
            total_ports = 0
            with conn.cursor() as cur:
                cur.execute(port_sql)
                for r in cur.fetchall():
                    dev = devices_by_id.get(int(r["device_id"]))
                    if dev is None:
                        continue
                    if_idx = int(r["ifIndex"] or 0)
                    if if_idx <= 0:
                        continue
                    spd = r.get("ifSpeed")
                    dev.ports_by_index[if_idx] = PortInventory(
                        port_id=int(r["port_id"]),
                        device_id=dev.device_id,
                        if_index=if_idx,
                        if_name=r.get("ifName"),
                        if_descr=r.get("ifDescr"),
                        if_alias=r.get("ifAlias"),
                        if_oper_status=r.get("ifOperStatus"),
                        if_admin_status=r.get("ifAdminStatus"),
                        if_speed=(
                            int(spd) if spd is not None and int(spd) >= 0 else None
                        ),
                    )
                    total_ports += 1

            # Processors
            total_procs = 0
            if self.schema_caps.has_processors_table:
                with conn.cursor() as cur:
                    cur.execute(
                        "SELECT t.processor_id, t.device_id, t.processor_oid, t.processor_index, "
                        f"t.processor_type, t.processor_descr, t.processor_precision FROM processors t{pg_join}"
                    )
                    for r in cur.fetchall():
                        dev = devices_by_id.get(int(r["device_id"]))
                        if dev is None:
                            continue
                        oid = parse_numeric_oid(str(r.get("processor_oid") or ""))
                        if oid is None:
                            dev.all_processors_numeric = False
                            continue
                        dev.processors.append(
                            ProcessorInventory(
                                processor_id=int(r["processor_id"]),
                                device_id=dev.device_id,
                                oid=oid,
                                processor_index=str(r.get("processor_index") or ""),
                                processor_type=str(r.get("processor_type") or ""),
                                processor_descr=str(r.get("processor_descr") or ""),
                                precision=int(r.get("processor_precision") or 1),
                            )
                        )
                        total_procs += 1

            # Mempools
            total_mems = 0
            if self.schema_caps.has_mempools_table:
                pm_col = (
                    ", t.polling_method"
                    if self.schema_caps.mempools_has_polling_method
                    else ""
                )
                with conn.cursor() as cur:
                    cur.execute(
                        "SELECT t.mempool_id, t.device_id, t.mempool_index, t.mempool_type, "
                        "t.mempool_class, t.mempool_precision, t.mempool_descr, t.mempool_total, "
                        "t.mempool_perc_oid, t.mempool_used_oid, t.mempool_free_oid, "
                        f"t.mempool_total_oid{pm_col} FROM mempools t{pg_join} WHERE t.mempool_deleted = 0"
                    )
                    for r in cur.fetchall():
                        dev = devices_by_id.get(int(r["device_id"]))
                        if dev is None:
                            continue
                        if self.schema_caps.mempools_has_polling_method:
                            pm = str(r.get("polling_method") or "snmp").lower()
                            if pm != "snmp":
                                dev.all_mempools_numeric = False
                                continue

                        any_non_numeric = False

                        def _opt_oid(val: Any) -> tuple[int, ...] | None:
                            nonlocal any_non_numeric
                            if not val:
                                return None
                            s = str(val).strip()
                            if not s:
                                return None
                            parsed = parse_numeric_oid(s)
                            if parsed is None:
                                any_non_numeric = True
                            return parsed

                        inv = MempoolInventory(
                            mempool_id=int(r["mempool_id"]),
                            device_id=dev.device_id,
                            mempool_index=str(r.get("mempool_index") or ""),
                            mempool_type=str(r.get("mempool_type") or ""),
                            mempool_class=str(r.get("mempool_class") or "system"),
                            precision=int(r.get("mempool_precision") or 1),
                            mempool_descr=str(r.get("mempool_descr") or ""),
                            prev_total=int(r.get("mempool_total") or 0),
                            perc_oid=_opt_oid(r.get("mempool_perc_oid")),
                            used_oid=_opt_oid(r.get("mempool_used_oid")),
                            free_oid=_opt_oid(r.get("mempool_free_oid")),
                            total_oid=_opt_oid(r.get("mempool_total_oid")),
                        )
                        if any_non_numeric or not inv.has_any_oid():
                            dev.all_mempools_numeric = False
                            continue
                        dev.mempools.append(inv)
                        total_mems += 1

            result = sorted(devices_by_id.values(), key=lambda d: d.device_id)
            logger.info(
                "loaded LibreNMS inventory devices=%d ports=%d processors=%d mempools=%d",
                len(result),
                total_ports,
                total_procs,
                total_mems,
            )
            return result
        finally:
            conn.close()

    def _load_devices_legacy(
        self, conn: pymysql.Connection, poller_groups: list[int]
    ) -> dict[int, DeviceInventory]:
        sql = (
            "SELECT device_id, hostname, overwrite_ip, ip, snmpver, community, "
            "authlevel, authname, authpass, authalgo, cryptopass, cryptoalgo, "
            "port, timeout, retries, poller_group "
            "FROM devices WHERE disabled = 0 AND snmp_disable = 0"
        )
        params: list[Any] = []
        if poller_groups:
            sql += (
                " AND poller_group IN (" + ", ".join(["%s"] * len(poller_groups)) + ")"
            )
            params.extend(poller_groups)
        sql += " ORDER BY device_id ASC"

        devices: dict[int, DeviceInventory] = {}
        with conn.cursor() as cur:
            cur.execute(sql, params)
            for r in cur.fetchall():
                dev_id = int(r["device_id"])
                hostname = str(r["hostname"] or "")
                ver = SnmpVersion.from_librenms(str(r.get("snmpver") or "v2c"))
                snmp_v3 = None
                if ver == SnmpVersion.V3:
                    snmp_v3 = SnmpV3Credentials(
                        username=str(r.get("authname") or ""),
                        auth_level=SnmpV3AuthLevel.from_librenms(
                            str(r.get("authlevel") or "noAuthNoPriv")
                        ),
                        auth_algo=SnmpV3AuthAlgo.from_librenms(
                            str(r.get("authalgo") or "MD5")
                        ),
                        auth_pass=str(r.get("authpass") or ""),
                        priv_algo=SnmpV3PrivAlgo.from_librenms(
                            str(r.get("cryptoalgo") or "AES")
                        ),
                        priv_pass=str(r.get("cryptopass") or ""),
                    )
                raw_ip = _as_bytes(r.get("ip"))
                timeout_raw = r.get("timeout")
                retries_raw = r.get("retries")
                devices[dev_id] = DeviceInventory(
                    device_id=dev_id,
                    hostname=hostname,
                    target_ip=DeviceInventory.resolve_ip(
                        r.get("overwrite_ip"), raw_ip, hostname
                    ),
                    snmp_version=ver,
                    community=str(r.get("community") or ""),
                    snmp_v3=snmp_v3,
                    snmp_port=int(r.get("port") or 161),
                    timeout_ms=(
                        int(timeout_raw) * 1000
                        if timeout_raw is not None and int(timeout_raw) > 0
                        else None
                    ),
                    retries=(
                        min(10, int(retries_raw))
                        if retries_raw is not None and int(retries_raw) >= 0
                        else None
                    ),
                    poller_group=int(r.get("poller_group") or 0),
                )
        return devices

    def _load_devices_modern(
        self, conn: pymysql.Connection, poller_groups: list[int]
    ) -> dict[int, DeviceInventory]:
        sql = (
            "SELECT d.device_id, d.hostname, d.overwrite_ip, d.ip, d.poller_group, "
            "CAST(dpm.settings AS CHAR) AS snmp_settings, "
            "s.id AS secret_id, s.secret_type, s.data AS secret_data, "
            "COALESCE(im.enabled, 0) AS icmp_enabled, "
            "COALESCE(im.affects_availability, 0) AS icmp_affects_availability "
            "FROM devices d "
            "INNER JOIN device_polling_methods dpm "
            "  ON dpm.device_id = d.device_id AND dpm.method_type = 'snmp' AND dpm.enabled = 1 "
            "LEFT JOIN device_polling_methods im "
            "  ON im.device_id = d.device_id AND im.method_type = 'icmp' "
            "LEFT JOIN secrets s ON s.id = dpm.secret_id "
            "WHERE d.disabled = 0"
        )
        params: list[Any] = []
        if poller_groups:
            sql += (
                " AND d.poller_group IN ("
                + ", ".join(["%s"] * len(poller_groups))
                + ")"
            )
            params.extend(poller_groups)
        sql += " ORDER BY d.device_id ASC"

        app_key = (
            parse_laravel_app_key(self.cfg.app_key)
            if self.cfg.app_key.strip()
            else None
        )
        decrypted_cache: dict[int, dict[str, Any]] = {}
        devices: dict[int, DeviceInventory] = {}

        with conn.cursor() as cur:
            cur.execute(sql, params)
            for r in cur.fetchall():
                dev_id = int(r["device_id"])
                hostname = str(r["hostname"] or "")
                try:
                    settings = (
                        json.loads(r["snmp_settings"]) if r.get("snmp_settings") else {}
                    )
                except (ValueError, TypeError):
                    settings = {}

                if not isinstance(settings, dict):
                    settings = {}
                port_raw = _parse_int(settings.get("port"))
                port = port_raw if (port_raw is not None and port_raw > 0) else 161
                t_val = _parse_float(settings.get("timeout"))
                timeout_ms = (
                    int(t_val * 1000) if (t_val is not None and t_val > 0) else None
                )
                r_val = _parse_int(settings.get("retries"))
                retries = min(10, r_val) if (r_val is not None and r_val >= 0) else None
                icmp_enabled = bool(int(r.get("icmp_enabled") or 0))
                icmp_affects_availability = icmp_enabled and bool(
                    int(r.get("icmp_affects_availability") or 0)
                )
                context_name = str(settings.get("context") or "")

                secret_json: dict[str, Any] | None = None
                sid = r.get("secret_id")
                sdata = r.get("secret_data")
                if sid is not None and sdata and app_key is not None:
                    sid_i = int(sid)
                    if sid_i in decrypted_cache:
                        secret_json = decrypted_cache[sid_i]
                    else:
                        try:
                            secret_json = decrypt_laravel_secret_json(
                                str(sdata), app_key
                            )
                            decrypted_cache[sid_i] = secret_json
                        except Exception as exc:
                            logger.warning(
                                "failed to decrypt LibreNMS secret id=%d: %s",
                                sid_i,
                                exc,
                            )

                sec_type = str(r.get("secret_type") or "")
                ver_s = str(settings.get("version") or "")
                if sec_type == "snmp-v3" or ver_s == "v3":
                    ver = SnmpVersion.V3
                elif ver_s == "v1":
                    ver = SnmpVersion.V1
                else:
                    ver = SnmpVersion.V2C

                community = ""
                snmp_v3 = None
                if secret_json is not None:
                    if ver == SnmpVersion.V3:
                        snmp_v3 = SnmpV3Credentials(
                            username=str(secret_json.get("authname") or ""),
                            auth_level=SnmpV3AuthLevel.from_librenms(
                                str(secret_json.get("authlevel") or "noAuthNoPriv")
                            ),
                            auth_algo=SnmpV3AuthAlgo.from_librenms(
                                str(secret_json.get("authalgo") or "SHA")
                            ),
                            auth_pass=str(secret_json.get("authpass") or ""),
                            priv_algo=SnmpV3PrivAlgo.from_librenms(
                                str(secret_json.get("cryptoalgo") or "AES")
                            ),
                            priv_pass=str(secret_json.get("cryptopass") or ""),
                            context_name=context_name,
                        )
                    else:
                        community = str(secret_json.get("community") or "")

                raw_ip = _as_bytes(r.get("ip"))
                devices[dev_id] = DeviceInventory(
                    device_id=dev_id,
                    hostname=hostname,
                    target_ip=DeviceInventory.resolve_ip(
                        r.get("overwrite_ip"), raw_ip, hostname
                    ),
                    snmp_version=ver,
                    community=community,
                    snmp_v3=snmp_v3,
                    snmp_port=port,
                    timeout_ms=timeout_ms,
                    retries=retries,
                    poller_group=int(r.get("poller_group") or 0),
                    icmp_enabled=icmp_enabled,
                    icmp_affects_availability=icmp_affects_availability,
                )
        return devices

    async def flush_port_updates(
        self, updates: list[DirtyPortUpdate], force_full_rates: bool = False
    ) -> tuple[int, int]:
        return await asyncio.to_thread(
            self._flush_port_updates_sync, updates, force_full_rates
        )

    def _flush_port_updates_sync(
        self, updates: list[DirtyPortUpdate], force_full_rates: bool
    ) -> tuple[int, int]:
        if not self.cfg.write_back_enabled or not updates:
            return 0, 0

        full_mode = (not self.cfg.metadata_changes_only) or force_full_rates
        rows = (
            list(updates) if full_mode else [u for u in updates if u.metadata_changed]
        )
        events: list[PortEvent] = []
        for u in updates:
            if u.events:
                events.extend(u.events)

        rows.sort(key=lambda u: u.port_id)
        chunk_size = max(1, min(self.cfg.write_batch_size, 1000))
        updated_total = 0
        events_written = 0

        conn = pymysql.connect(**self._conn_kwargs)
        try:
            with conn.cursor() as cur:
                for i in range(0, len(rows), chunk_size):
                    chunk = rows[i : i + chunk_size]
                    if full_mode:
                        updated_total += self._exec_full_port_join_update(cur, chunk)
                    else:
                        updated_total += self._exec_meta_port_join_update(cur, chunk)

                if (
                    self.cfg.emit_eventlog
                    and self.schema_caps.has_eventlog_table
                    and events
                ):
                    for i in range(0, len(events), chunk_size):
                        events_written += self._exec_eventlog_batch(
                            cur, events[i : i + chunk_size]
                        )
        finally:
            conn.close()

        return updated_total, events_written

    def _exec_meta_port_join_update(
        self, cur: Any, chunk: list[DirtyPortUpdate]
    ) -> int:
        selects: list[str] = []
        params: list[Any] = []
        for idx, u in enumerate(chunk):
            if idx == 0:
                selects.append(
                    "SELECT CAST(%s AS UNSIGNED) AS port_id, "
                    "CAST(%s AS CHAR(16)) AS ifOperStatus, "
                    "CAST(%s AS CHAR(16)) AS ifOperStatus_prev, "
                    "CAST(%s AS CHAR(16)) AS ifAdminStatus, "
                    "CAST(%s AS CHAR(16)) AS ifAdminStatus_prev, "
                    "CAST(%s AS SIGNED) AS ifSpeed, "
                    "CAST(%s AS SIGNED) AS ifSpeed_prev, "
                    "CAST(%s AS CHAR(255)) AS ifAlias, "
                    "CAST(%s AS UNSIGNED) AS poll_time, "
                    "CAST(%s AS UNSIGNED) AS poll_prev, "
                    "CAST(%s AS UNSIGNED) AS poll_period"
                )
            else:
                selects.append("SELECT %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s")
            params.extend(
                (
                    u.port_id,
                    _trunc(u.if_oper_status, 16),
                    _trunc(u.if_oper_status_prev, 16),
                    _trunc(u.if_admin_status, 16),
                    _trunc(u.if_admin_status_prev, 16),
                    u.if_speed,
                    u.if_speed_prev,
                    _trunc(u.if_alias, 255),
                    u.timestamp,
                    u.prev_timestamp,
                    u.poll_period,
                )
            )

        sql = (
            "UPDATE ports p INNER JOIN ("
            + " UNION ALL ".join(selects)
            + ") v ON p.port_id = v.port_id SET "
            "p.ifOperStatus = COALESCE(v.ifOperStatus, p.ifOperStatus), "
            "p.ifOperStatus_prev = COALESCE(v.ifOperStatus_prev, p.ifOperStatus_prev), "
            "p.ifAdminStatus = COALESCE(v.ifAdminStatus, p.ifAdminStatus), "
            "p.ifAdminStatus_prev = COALESCE(v.ifAdminStatus_prev, p.ifAdminStatus_prev), "
            "p.ifSpeed = COALESCE(v.ifSpeed, p.ifSpeed), "
            "p.ifSpeed_prev = COALESCE(v.ifSpeed_prev, p.ifSpeed_prev), "
            "p.ifAlias = COALESCE(v.ifAlias, p.ifAlias), "
            "p.poll_time = v.poll_time, "
            "p.poll_prev = COALESCE(v.poll_prev, p.poll_prev), "
            "p.poll_period = COALESCE(v.poll_period, p.poll_period) "
            "WHERE p.deleted = 0"
        )
        return int(cur.execute(sql, params))

    def _exec_full_port_join_update(
        self, cur: Any, chunk: list[DirtyPortUpdate]
    ) -> int:
        inc_discards = (
            self.schema_caps.ports_has_in_discards
            and self.schema_caps.ports_has_out_discards
        )
        selects: list[str] = []
        params: list[Any] = []
        for idx, u in enumerate(chunk):
            if idx == 0:
                disc_sel = (
                    ", CAST(%s AS UNSIGNED) AS ifInDiscards, "
                    "CAST(%s AS UNSIGNED) AS ifOutDiscards"
                    if inc_discards
                    else ""
                )
                selects.append(
                    "SELECT CAST(%s AS UNSIGNED) AS port_id, "
                    "CAST(%s AS CHAR(16)) AS ifOperStatus, "
                    "CAST(%s AS CHAR(16)) AS ifOperStatus_prev, "
                    "CAST(%s AS CHAR(16)) AS ifAdminStatus, "
                    "CAST(%s AS CHAR(16)) AS ifAdminStatus_prev, "
                    "CAST(%s AS SIGNED) AS ifSpeed, "
                    "CAST(%s AS SIGNED) AS ifSpeed_prev, "
                    "CAST(%s AS CHAR(255)) AS ifAlias, "
                    "CAST(%s AS UNSIGNED) AS ifInOctets, "
                    "CAST(%s AS UNSIGNED) AS ifInOctets_prev, "
                    "CAST(%s AS UNSIGNED) AS ifInOctets_delta, "
                    "CAST(%s AS UNSIGNED) AS ifInOctets_rate, "
                    "CAST(%s AS UNSIGNED) AS ifOutOctets, "
                    "CAST(%s AS UNSIGNED) AS ifOutOctets_prev, "
                    "CAST(%s AS UNSIGNED) AS ifOutOctets_delta, "
                    "CAST(%s AS UNSIGNED) AS ifOutOctets_rate, "
                    "CAST(%s AS UNSIGNED) AS ifInErrors, "
                    "CAST(%s AS UNSIGNED) AS ifInErrors_prev, "
                    "CAST(%s AS UNSIGNED) AS ifInErrors_delta, "
                    "CAST(%s AS UNSIGNED) AS ifInErrors_rate, "
                    "CAST(%s AS UNSIGNED) AS ifOutErrors, "
                    "CAST(%s AS UNSIGNED) AS ifOutErrors_prev, "
                    "CAST(%s AS UNSIGNED) AS ifOutErrors_delta, "
                    "CAST(%s AS UNSIGNED) AS ifOutErrors_rate, "
                    "CAST(%s AS UNSIGNED) AS ifInUcastPkts, "
                    "CAST(%s AS UNSIGNED) AS ifInUcastPkts_prev, "
                    "CAST(%s AS UNSIGNED) AS ifInUcastPkts_delta, "
                    "CAST(%s AS UNSIGNED) AS ifInUcastPkts_rate, "
                    "CAST(%s AS UNSIGNED) AS ifOutUcastPkts, "
                    "CAST(%s AS UNSIGNED) AS ifOutUcastPkts_prev, "
                    "CAST(%s AS UNSIGNED) AS ifOutUcastPkts_delta, "
                    "CAST(%s AS UNSIGNED) AS ifOutUcastPkts_rate"
                    f"{disc_sel}, "
                    "CAST(%s AS UNSIGNED) AS poll_time, "
                    "CAST(%s AS UNSIGNED) AS poll_prev, "
                    "CAST(%s AS UNSIGNED) AS poll_period"
                )
            else:
                n_cols = 37 if inc_discards else 35
                selects.append("SELECT " + ", ".join(["%s"] * n_cols))

            row_vals: list[Any] = [
                u.port_id,
                _trunc(u.if_oper_status, 16),
                _trunc(u.if_oper_status_prev, 16),
                _trunc(u.if_admin_status, 16),
                _trunc(u.if_admin_status_prev, 16),
                u.if_speed,
                u.if_speed_prev,
                _trunc(u.if_alias, 255),
                u.in_octets,
                u.in_octets_prev,
                u.in_octets_delta,
                u.in_octets_rate,
                u.out_octets,
                u.out_octets_prev,
                u.out_octets_delta,
                u.out_octets_rate,
                u.in_errors,
                u.in_errors_prev,
                u.in_errors_delta,
                u.in_errors_rate,
                u.out_errors,
                u.out_errors_prev,
                u.out_errors_delta,
                u.out_errors_rate,
                u.in_ucast_pkts,
                u.in_ucast_pkts_prev,
                u.in_ucast_pkts_delta,
                u.in_ucast_pkts_rate,
                u.out_ucast_pkts,
                u.out_ucast_pkts_prev,
                u.out_ucast_pkts_delta,
                u.out_ucast_pkts_rate,
            ]
            if inc_discards:
                row_vals.extend((u.in_discards, u.out_discards))
            row_vals.extend((u.timestamp, u.prev_timestamp, u.poll_period))
            params.extend(row_vals)

        disc_set = (
            "p.ifInDiscards = COALESCE(v.ifInDiscards, p.ifInDiscards), "
            "p.ifOutDiscards = COALESCE(v.ifOutDiscards, p.ifOutDiscards), "
            if inc_discards
            else ""
        )
        sql = (
            "UPDATE ports p INNER JOIN ("
            + " UNION ALL ".join(selects)
            + ") v ON p.port_id = v.port_id SET "
            "p.ifOperStatus = COALESCE(v.ifOperStatus, p.ifOperStatus), "
            "p.ifOperStatus_prev = COALESCE(v.ifOperStatus_prev, p.ifOperStatus_prev), "
            "p.ifAdminStatus = COALESCE(v.ifAdminStatus, p.ifAdminStatus), "
            "p.ifAdminStatus_prev = COALESCE(v.ifAdminStatus_prev, p.ifAdminStatus_prev), "
            "p.ifSpeed = COALESCE(v.ifSpeed, p.ifSpeed), "
            "p.ifSpeed_prev = COALESCE(v.ifSpeed_prev, p.ifSpeed_prev), "
            "p.ifAlias = COALESCE(v.ifAlias, p.ifAlias), "
            "p.ifInOctets = COALESCE(v.ifInOctets, p.ifInOctets), "
            "p.ifInOctets_prev = COALESCE(v.ifInOctets_prev, p.ifInOctets_prev), "
            "p.ifInOctets_delta = CASE WHEN v.ifInOctets IS NOT NULL AND v.ifInOctets_prev IS NOT NULL THEN COALESCE(v.ifInOctets_delta, 0) ELSE COALESCE(v.ifInOctets_delta, p.ifInOctets_delta) END, "
            "p.ifInOctets_rate = CASE WHEN v.ifInOctets IS NOT NULL AND v.ifInOctets_prev IS NOT NULL THEN COALESCE(v.ifInOctets_rate, 0) ELSE COALESCE(v.ifInOctets_rate, p.ifInOctets_rate) END, "
            "p.ifOutOctets = COALESCE(v.ifOutOctets, p.ifOutOctets), "
            "p.ifOutOctets_prev = COALESCE(v.ifOutOctets_prev, p.ifOutOctets_prev), "
            "p.ifOutOctets_delta = CASE WHEN v.ifOutOctets IS NOT NULL AND v.ifOutOctets_prev IS NOT NULL THEN COALESCE(v.ifOutOctets_delta, 0) ELSE COALESCE(v.ifOutOctets_delta, p.ifOutOctets_delta) END, "
            "p.ifOutOctets_rate = CASE WHEN v.ifOutOctets IS NOT NULL AND v.ifOutOctets_prev IS NOT NULL THEN COALESCE(v.ifOutOctets_rate, 0) ELSE COALESCE(v.ifOutOctets_rate, p.ifOutOctets_rate) END, "
            "p.ifInErrors = COALESCE(v.ifInErrors, p.ifInErrors), "
            "p.ifInErrors_prev = COALESCE(v.ifInErrors_prev, p.ifInErrors_prev), "
            "p.ifInErrors_delta = CASE WHEN v.ifInErrors IS NOT NULL AND v.ifInErrors_prev IS NOT NULL THEN COALESCE(v.ifInErrors_delta, 0) ELSE COALESCE(v.ifInErrors_delta, p.ifInErrors_delta) END, "
            "p.ifInErrors_rate = CASE WHEN v.ifInErrors IS NOT NULL AND v.ifInErrors_prev IS NOT NULL THEN COALESCE(v.ifInErrors_rate, 0) ELSE COALESCE(v.ifInErrors_rate, p.ifInErrors_rate) END, "
            "p.ifOutErrors = COALESCE(v.ifOutErrors, p.ifOutErrors), "
            "p.ifOutErrors_prev = COALESCE(v.ifOutErrors_prev, p.ifOutErrors_prev), "
            "p.ifOutErrors_delta = CASE WHEN v.ifOutErrors IS NOT NULL AND v.ifOutErrors_prev IS NOT NULL THEN COALESCE(v.ifOutErrors_delta, 0) ELSE COALESCE(v.ifOutErrors_delta, p.ifOutErrors_delta) END, "
            "p.ifOutErrors_rate = CASE WHEN v.ifOutErrors IS NOT NULL AND v.ifOutErrors_prev IS NOT NULL THEN COALESCE(v.ifOutErrors_rate, 0) ELSE COALESCE(v.ifOutErrors_rate, p.ifOutErrors_rate) END, "
            "p.ifInUcastPkts = COALESCE(v.ifInUcastPkts, p.ifInUcastPkts), "
            "p.ifInUcastPkts_prev = COALESCE(v.ifInUcastPkts_prev, p.ifInUcastPkts_prev), "
            "p.ifInUcastPkts_delta = CASE WHEN v.ifInUcastPkts IS NOT NULL AND v.ifInUcastPkts_prev IS NOT NULL THEN COALESCE(v.ifInUcastPkts_delta, 0) ELSE COALESCE(v.ifInUcastPkts_delta, p.ifInUcastPkts_delta) END, "
            "p.ifInUcastPkts_rate = CASE WHEN v.ifInUcastPkts IS NOT NULL AND v.ifInUcastPkts_prev IS NOT NULL THEN COALESCE(v.ifInUcastPkts_rate, 0) ELSE COALESCE(v.ifInUcastPkts_rate, p.ifInUcastPkts_rate) END, "
            "p.ifOutUcastPkts = COALESCE(v.ifOutUcastPkts, p.ifOutUcastPkts), "
            "p.ifOutUcastPkts_prev = COALESCE(v.ifOutUcastPkts_prev, p.ifOutUcastPkts_prev), "
            "p.ifOutUcastPkts_delta = CASE WHEN v.ifOutUcastPkts IS NOT NULL AND v.ifOutUcastPkts_prev IS NOT NULL THEN COALESCE(v.ifOutUcastPkts_delta, 0) ELSE COALESCE(v.ifOutUcastPkts_delta, p.ifOutUcastPkts_delta) END, "
            "p.ifOutUcastPkts_rate = CASE WHEN v.ifOutUcastPkts IS NOT NULL AND v.ifOutUcastPkts_prev IS NOT NULL THEN COALESCE(v.ifOutUcastPkts_rate, 0) ELSE COALESCE(v.ifOutUcastPkts_rate, p.ifOutUcastPkts_rate) END, "
            f"{disc_set}"
            "p.poll_time = v.poll_time, "
            "p.poll_prev = COALESCE(v.poll_prev, p.poll_prev), "
            "p.poll_period = COALESCE(v.poll_period, p.poll_period) "
            "WHERE p.deleted = 0"
        )
        return int(cur.execute(sql, params))

    def _exec_eventlog_batch(self, cur: Any, chunk: list[PortEvent]) -> int:
        selects: list[str] = []
        params: list[Any] = []
        for idx, e in enumerate(chunk):
            if idx == 0:
                selects.append(
                    "SELECT CAST(%s AS UNSIGNED) AS device_id, "
                    "CAST(%s AS UNSIGNED) AS port_id, "
                    "CAST(%s AS CHAR(512)) AS message, "
                    "CAST(%s AS SIGNED) AS severity"
                )
            else:
                selects.append("SELECT %s, %s, %s, %s")
            params.extend(
                (e.device_id, e.port_id, _trunc(e.message, 512) or "", e.severity)
            )
        sql = (
            "INSERT INTO eventlog "
            "(device_id, datetime, message, type, reference, username, severity) "
            "SELECT v.device_id, NOW(), v.message, 'interface', "
            "CAST(v.port_id AS CHAR(64)), '', v.severity FROM ("
            + " UNION ALL ".join(selects)
            + ") v INNER JOIN ports p ON p.port_id = v.port_id AND p.deleted = 0"
        )
        return int(cur.execute(sql, params))

    async def flush_processor_updates(self, samples: list[ProcessorSample]) -> int:
        return await asyncio.to_thread(self._flush_processor_updates_sync, samples)

    def _flush_processor_updates_sync(self, samples: list[ProcessorSample]) -> int:
        if not self.cfg.write_back_enabled or not self.schema_caps.has_processors_table:
            return 0
        valid = sorted(
            (s for s in samples if s.usage is not None),
            key=lambda s: s.processor_id,
        )
        if not valid:
            return 0
        chunk_size = max(1, min(self.cfg.write_batch_size, 1000))
        written = 0
        conn = pymysql.connect(**self._conn_kwargs)
        try:
            with conn.cursor() as cur:
                for i in range(0, len(valid), chunk_size):
                    chunk = valid[i : i + chunk_size]
                    whens = " ".join("WHEN %s THEN %s" for _ in chunk)
                    in_list = ", ".join(["%s"] * len(chunk))
                    params: list[Any] = []
                    for s in chunk:
                        params.extend((s.processor_id, int(round(s.usage or 0.0))))
                    for s in chunk:
                        params.append(s.processor_id)
                    sql = (
                        f"UPDATE processors SET processor_usage = CASE processor_id "
                        f"{whens} END WHERE processor_id IN ({in_list})"
                    )
                    written += int(cur.execute(sql, params))
        finally:
            conn.close()
        return written

    async def flush_mempool_updates(self, samples: list[MempoolSample]) -> int:
        return await asyncio.to_thread(self._flush_mempool_updates_sync, samples)

    def _flush_mempool_updates_sync(self, samples: list[MempoolSample]) -> int:
        if (
            not self.cfg.write_back_enabled
            or not self.schema_caps.has_mempools_table
            or not samples
        ):
            return 0
        ordered = sorted(samples, key=lambda s: s.mempool_id)
        chunk_size = max(1, min(self.cfg.write_batch_size, 1000))
        written = 0
        conn = pymysql.connect(**self._conn_kwargs)
        try:
            with conn.cursor() as cur:
                for i in range(0, len(ordered), chunk_size):
                    chunk = ordered[i : i + chunk_size]
                    whens = " ".join("WHEN %s THEN %s" for _ in chunk)
                    in_list = ", ".join(["%s"] * len(chunk))
                    params: list[Any] = []
                    for s in chunk:
                        params.extend((s.mempool_id, s.perc))
                    for s in chunk:
                        params.extend((s.mempool_id, s.used))
                    for s in chunk:
                        params.extend((s.mempool_id, s.free))
                    for s in chunk:
                        params.extend((s.mempool_id, s.total))
                    for s in chunk:
                        params.append(s.mempool_id)
                    sql = (
                        f"UPDATE mempools SET "
                        f"mempool_perc = CASE mempool_id {whens} END, "
                        f"mempool_used = CASE mempool_id {whens} END, "
                        f"mempool_free = CASE mempool_id {whens} END, "
                        f"mempool_total = CASE mempool_id {whens} END "
                        f"WHERE mempool_id IN ({in_list})"
                    )
                    written += int(cur.execute(sql, params))
        finally:
            conn.close()
        return written


def _as_bytes(raw: Any) -> bytes | None:
    if isinstance(raw, bytes):
        return raw
    if isinstance(raw, bytearray):
        return bytes(raw)
    if isinstance(raw, memoryview):
        return raw.tobytes()
    return None


def _parse_int(val: Any) -> int | None:
    if isinstance(val, bool) or val is None:
        return None
    if isinstance(val, int):
        return val
    if isinstance(val, str):
        s = val.strip()
        if s:
            try:
                return int(s)
            except ValueError:
                return None
    return None


def _parse_float(val: Any) -> float | None:
    if isinstance(val, bool) or val is None:
        return None
    if isinstance(val, (int, float)):
        return float(val)
    if isinstance(val, str):
        s = val.strip()
        if s:
            try:
                return float(s)
            except ValueError:
                return None
    return None
