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
    interval_secs: int = 15
    count: int = 3
    timeout_ms: int = 1000
    inter_round_delay_ms: int = 50
    concurrency: int = 512
    socket_buffer_bytes: int = 8 * 1024 * 1024
    dry_run: bool = False


@dataclass
class DatabaseConfig:
    url: str = "mysql://librenms:password@127.0.0.1:3306/librenms"
    max_connections: int = 4


@dataclass
class RedisConfig:
    enabled: bool = True
    url: str = "redis://127.0.0.1:6379/0"
    key_prefix: str = "librenms:fastping"
    ttl_secs: int = 45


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
    database: DatabaseConfig = field(default_factory=DatabaseConfig)
    redis: RedisConfig = field(default_factory=RedisConfig)
    rrdcached: RrdcachedConfig = field(default_factory=RrdcachedConfig)
    tsdb: TsdbConfig = field(default_factory=TsdbConfig)

    @classmethod
    def from_dict(cls, raw: dict[str, Any]) -> Config:
        general_raw = raw.get("general", {})
        db_raw = raw.get("database", {})
        redis_raw = raw.get("redis", {})
        rrd_raw = raw.get("rrdcached", {})
        tsdb_raw = raw.get("tsdb", {})

        cfg = cls(
            general=GeneralConfig(
                poller_groups=[int(g) for g in general_raw.get("poller_groups", [])],
                inventory_refresh_secs=int(
                    general_raw.get("inventory_refresh_secs", 300)
                ),
                interval_secs=int(general_raw.get("interval_secs", 15)),
                count=int(general_raw.get("count", 3)),
                timeout_ms=int(general_raw.get("timeout_ms", 1000)),
                inter_round_delay_ms=int(general_raw.get("inter_round_delay_ms", 50)),
                concurrency=int(general_raw.get("concurrency", 512)),
                socket_buffer_bytes=int(
                    general_raw.get("socket_buffer_bytes", 8 * 1024 * 1024)
                ),
                dry_run=bool(general_raw.get("dry_run", False)),
            ),
            database=DatabaseConfig(
                url=str(
                    db_raw.get(
                        "url", "mysql://librenms:password@127.0.0.1:3306/librenms"
                    )
                ),
                max_connections=int(db_raw.get("max_connections", 4)),
            ),
            redis=RedisConfig(
                enabled=bool(redis_raw.get("enabled", True)),
                url=str(redis_raw.get("url", "redis://127.0.0.1:6379/0")),
                key_prefix=str(redis_raw.get("key_prefix", "librenms:fastping")),
                ttl_secs=int(redis_raw.get("ttl_secs", 45)),
            ),
            rrdcached=RrdcachedConfig(
                enabled=bool(rrd_raw.get("enabled", False)),
                address=str(rrd_raw.get("address", "unix:/run/rrdcached.sock")),
                batch_size=int(rrd_raw.get("batch_size", 500)),
                only_existing_files=bool(rrd_raw.get("only_existing_files", True)),
                rrd_dir=str(rrd_raw.get("rrd_dir", "/opt/librenms/rrd")),
            ),
            tsdb=TsdbConfig(
                enabled=bool(tsdb_raw.get("enabled", False)),
                write_url=str(
                    tsdb_raw.get(
                        "write_url",
                        "http://127.0.0.1:8428/api/v2/write?bucket=librenms",
                    )
                ),
                token=str(tsdb_raw.get("token", "")),
                batch_lines=int(tsdb_raw.get("batch_lines", 2000)),
                timeout_ms=int(tsdb_raw.get("timeout_ms", 5000)),
                gzip=bool(tsdb_raw.get("gzip", True)),
            ),
        )
        cfg.apply_env_overrides()
        cfg.validate()
        return cfg

    @classmethod
    def load(cls, path: str | Path) -> Config:
        p = Path(path)
        with p.open("rb") as fh:
            raw = tomllib.load(fh)
        return cls.from_dict(raw)

    def apply_env_overrides(self) -> None:
        if db_url := os.environ.get("LIBRENMS_DB_URL"):
            self.database.url = db_url
        if redis_url := os.environ.get("LIBRENMS_REDIS_URL"):
            self.redis.url = redis_url
        if tsdb_token := os.environ.get("LIBRENMS_TSDB_TOKEN"):
            self.tsdb.token = tsdb_token

    def validate(self) -> None:
        if self.general.interval_secs < 1:
            raise ValueError("general.interval_secs must be >= 1")
        if self.general.count < 1:
            raise ValueError("general.count must be >= 1")
        if self.general.timeout_ms < 50:
            raise ValueError("general.timeout_ms must be >= 50")
        if self.general.concurrency < 1:
            raise ValueError("general.concurrency must be >= 1")
        if not self.database.url:
            raise ValueError("database.url cannot be empty")
