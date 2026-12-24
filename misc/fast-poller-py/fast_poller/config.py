"""TOML configuration loader with environment variable overrides."""

from __future__ import annotations

from dataclasses import dataclass, field
import os
from pathlib import Path
import tomllib
from typing import Any


@dataclass
class GeneralConfig:
    poller_groups: list[int] = field(default_factory=list)
    inventory_refresh_secs: int = 300
    snmp_concurrency: int = 256
    icmp_concurrency: int = 512
    socket_buffer_bytes: int = 8 * 1024 * 1024
    skip_snmp_when_icmp_down: bool = True
    dry_run: bool = False


@dataclass
class PollingConfig:
    snmp_interval_secs: int = 60
    icmp_interval_secs: int = 15
    icmp_count: int = 3
    icmp_timeout_ms: int = 1000
    poll_ports: bool = True
    poll_processors: bool = True
    poll_mempools: bool = True
    max_oids_per_get: int = 20
    only_active_ports: bool = False
    initial_max_repeaters: int = 40
    min_max_repeaters: int = 5
    max_max_repeaters: int = 64
    min_timeout_ms: int = 500
    max_timeout_ms: int = 5000
    max_retries: int = 2


@dataclass
class DatabaseConfig:
    url: str = "mysql://librenms:password@127.0.0.1:3306/librenms"
    max_connections: int = 8
    write_back_enabled: bool = False
    write_batch_size: int = 500
    metadata_changes_only: bool = True
    rate_flush_interval_secs: int = 0
    emit_eventlog: bool = True
    app_key: str = ""


@dataclass
class RedisConfig:
    enabled: bool = False
    url: str = "redis://127.0.0.1:6379/0"
    key_prefix: str = "librenms:fastpoller"
    ttl_secs: int = 120


@dataclass
class RrdcachedConfig:
    enabled: bool = False
    address: str = "unix:/run/rrdcached.sock"
    batch_size: int = 500
    only_existing_files: bool = True
    rrd_dir: str = "/opt/librenms/rrd"


@dataclass
class TsdbConfig:
    enabled: bool = False
    write_url: str = "http://127.0.0.1:8428/api/v2/write?bucket=librenms"
    token: str = ""
    batch_lines: int = 2000
    timeout_ms: int = 5000
    gzip: bool = True


@dataclass
class Config:
    general: GeneralConfig = field(default_factory=GeneralConfig)
    polling: PollingConfig = field(default_factory=PollingConfig)
    database: DatabaseConfig = field(default_factory=DatabaseConfig)
    redis: RedisConfig = field(default_factory=RedisConfig)
    rrdcached: RrdcachedConfig = field(default_factory=RrdcachedConfig)
    tsdb: TsdbConfig = field(default_factory=TsdbConfig)

    @classmethod
    def from_dict(cls, raw: dict[str, Any]) -> Config:
        g = raw.get("general", {})
        p = raw.get("polling", {})
        d = raw.get("database", {})
        r = raw.get("redis", {})
        rrd = raw.get("rrdcached", {})
        t = raw.get("tsdb", {})

        cfg = cls(
            general=GeneralConfig(
                poller_groups=[int(x) for x in g.get("poller_groups", [])],
                inventory_refresh_secs=int(g.get("inventory_refresh_secs", 300)),
                snmp_concurrency=int(g.get("snmp_concurrency", 256)),
                icmp_concurrency=int(g.get("icmp_concurrency", 512)),
                socket_buffer_bytes=int(g.get("socket_buffer_bytes", 8 * 1024 * 1024)),
                skip_snmp_when_icmp_down=bool(g.get("skip_snmp_when_icmp_down", True)),
                dry_run=bool(g.get("dry_run", False)),
            ),
            polling=PollingConfig(
                snmp_interval_secs=int(p.get("snmp_interval_secs", 60)),
                icmp_interval_secs=int(p.get("icmp_interval_secs", 15)),
                icmp_count=int(p.get("icmp_count", 3)),
                icmp_timeout_ms=int(p.get("icmp_timeout_ms", 1000)),
                poll_ports=bool(p.get("poll_ports", True)),
                poll_processors=bool(p.get("poll_processors", True)),
                poll_mempools=bool(p.get("poll_mempools", True)),
                max_oids_per_get=int(p.get("max_oids_per_get", 20)),
                only_active_ports=bool(p.get("only_active_ports", False)),
                initial_max_repeaters=int(p.get("initial_max_repeaters", 40)),
                min_max_repeaters=int(p.get("min_max_repeaters", 5)),
                max_max_repeaters=int(p.get("max_max_repeaters", 64)),
                min_timeout_ms=int(p.get("min_timeout_ms", 500)),
                max_timeout_ms=int(p.get("max_timeout_ms", 5000)),
                max_retries=int(p.get("max_retries", 2)),
            ),
            database=DatabaseConfig(
                url=str(
                    d.get("url", "mysql://librenms:password@127.0.0.1:3306/librenms")
                ),
                max_connections=int(d.get("max_connections", 8)),
                write_back_enabled=bool(d.get("write_back_enabled", False)),
                write_batch_size=int(d.get("write_batch_size", 500)),
                metadata_changes_only=bool(d.get("metadata_changes_only", True)),
                rate_flush_interval_secs=int(d.get("rate_flush_interval_secs", 0)),
                emit_eventlog=bool(d.get("emit_eventlog", True)),
                app_key=str(d.get("app_key", "")),
            ),
            redis=RedisConfig(
                enabled=bool(r.get("enabled", False)),
                url=str(r.get("url", "redis://127.0.0.1:6379/0")),
                key_prefix=str(r.get("key_prefix", "librenms:fastpoller")),
                ttl_secs=int(r.get("ttl_secs", 120)),
            ),
            rrdcached=RrdcachedConfig(
                enabled=bool(rrd.get("enabled", False)),
                address=str(rrd.get("address", "unix:/run/rrdcached.sock")),
                batch_size=int(rrd.get("batch_size", 500)),
                only_existing_files=bool(rrd.get("only_existing_files", True)),
                rrd_dir=str(rrd.get("rrd_dir", "/opt/librenms/rrd")),
            ),
            tsdb=TsdbConfig(
                enabled=bool(t.get("enabled", False)),
                write_url=str(
                    t.get(
                        "write_url",
                        "http://127.0.0.1:8428/api/v2/write?bucket=librenms",
                    )
                ),
                token=str(t.get("token", "")),
                batch_lines=int(t.get("batch_lines", 2000)),
                timeout_ms=int(t.get("timeout_ms", 5000)),
                gzip=bool(t.get("gzip", True)),
            ),
        )
        cfg.apply_env_overrides()
        cfg.validate()
        return cfg

    @classmethod
    def load(cls, path: str | Path) -> Config:
        with Path(path).open("rb") as fh:
            raw = tomllib.load(fh)
        return cls.from_dict(raw)

    def apply_env_overrides(self) -> None:
        if db_url := os.environ.get("LIBRENMS_DB_URL"):
            self.database.url = db_url
        if redis_url := os.environ.get("LIBRENMS_REDIS_URL"):
            self.redis.url = redis_url
        if tsdb_token := os.environ.get("LIBRENMS_TSDB_TOKEN"):
            self.tsdb.token = tsdb_token
        if app_key := os.environ.get("LIBRENMS_APP_KEY") or os.environ.get("APP_KEY"):
            self.database.app_key = app_key

    def validate(self) -> None:
        if self.general.snmp_concurrency < 1:
            raise ValueError("general.snmp_concurrency must be >= 1")
        if self.general.icmp_concurrency < 1:
            raise ValueError("general.icmp_concurrency must be >= 1")
        if self.polling.snmp_interval_secs < 1:
            raise ValueError("polling.snmp_interval_secs must be >= 1")
        if self.polling.icmp_interval_secs < 1:
            raise ValueError("polling.icmp_interval_secs must be >= 1")
        if self.polling.min_max_repeaters < 1:
            raise ValueError("polling.min_max_repeaters must be >= 1")
        if self.polling.max_max_repeaters < self.polling.min_max_repeaters:
            raise ValueError("polling.max_max_repeaters must be >= min_max_repeaters")
        if self.polling.min_timeout_ms < 50:
            raise ValueError("polling.min_timeout_ms must be >= 50")
        if self.polling.max_timeout_ms < self.polling.min_timeout_ms:
            raise ValueError("polling.max_timeout_ms must be >= min_timeout_ms")
        if not self.database.url:
            raise ValueError("database.url cannot be empty")
