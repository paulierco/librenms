"""Output sinks for librenms-fast-ping-py:

- Pipelined Redis reachability & RTT state publisher (consumed by LibreNMS FastPingGate)
- Pipelined rrdcached BATCH UNIX/TCP writer (<safe_hostname>/icmp-perf.rrd)
- Gzip-batched HTTP InfluxDB Line Protocol writer (VictoriaMetrics / InfluxDB v2)
"""

from __future__ import annotations

import asyncio
import gzip
import logging
from pathlib import Path
from urllib import error as urllib_error
from urllib import request as urllib_request

import redis.asyncio as aioredis

from .config import RedisConfig, RrdcachedConfig, TsdbConfig
from .models import PingResult, icmp_rrd_relative_path

logger = logging.getLogger(__name__)


class RedisPingSink:
    def __init__(self, cfg: RedisConfig, client: aioredis.Redis) -> None:
        self.cfg = cfg
        self.client = client

    @classmethod
    async def connect(cls, cfg: RedisConfig) -> RedisPingSink:
        client = aioredis.from_url(cfg.url, decode_responses=True)
        await client.ping()
        return cls(cfg, client)

    async def publish(self, results: list[PingResult]) -> int:
        if not results:
            return 0
        prefix = self.cfg.key_prefix.rstrip(":")
        ttl = max(self.cfg.ttl_secs, 10)

        async with self.client.pipeline(transaction=False) as pipe:
            for p in results:
                key = f"{prefix}:device:{p.device_id}:icmp"
                loss_rounded = min(99, round(p.loss_pct)) if p.is_up() else 100
                mapping = {
                    "up": "1" if p.is_up() else "0",
                    "xmt": str(p.xmt),
                    "rcv": str(p.rcv),
                    "loss_pct": str(loss_rounded),
                    "target": str(p.target_ip),
                    "min_ms": f"{p.min_ms:.3f}" if p.min_ms is not None else "0",
                    "avg_ms": f"{p.avg_ms:.3f}" if p.avg_ms is not None else "0",
                    "max_ms": f"{p.max_ms:.3f}" if p.max_ms is not None else "0",
                    "ts": str(p.timestamp),
                }
                pipe.hset(key, mapping=mapping)
                pipe.expire(key, ttl)
            await pipe.execute()

        logger.debug("published fast-ping status to Redis devices=%d", len(results))
        return len(results)

    async def close(self) -> None:
        await self.client.aclose()


class RrdcachedPingSink:
    def __init__(self, cfg: RrdcachedConfig) -> None:
        self.cfg = cfg

    async def write(self, results: list[PingResult]) -> int:
        candidates = [
            (icmp_rrd_relative_path(p.hostname), p.to_rrd_values()) for p in results
        ]
        if self.cfg.only_existing_files:
            rrd_root = Path(self.cfg.rrd_dir)

            def _filter_existing() -> list[str]:
                return [
                    f"UPDATE {rel} {vals}"
                    for rel, vals in candidates
                    if (rrd_root / rel).exists()
                ]

            cmds = await asyncio.to_thread(_filter_existing)
        else:
            cmds = [f"UPDATE {rel} {vals}" for rel, vals in candidates]

        if not cmds:
            return 0

        batch_size = max(1, min(self.cfg.batch_size, 4096))
        address = self.cfg.address
        if address.startswith("unix:"):
            reader, writer = await asyncio.open_unix_connection(address[5:])
        elif address.startswith("tcp:"):
            host_port = address[4:]
            host, port_s = host_port.rsplit(":", 1)
            host = host.strip("[]")
            reader, writer = await asyncio.open_connection(host, int(port_s))
        else:
            raise ValueError(
                f"unsupported rrdcached address {address!r} "
                "(expected unix:<path> or tcp:<host:port>)"
            )

        sent = 0
        try:
            for i in range(0, len(cmds), batch_size):
                chunk = cmds[i : i + batch_size]
                sent += await _exec_rrd_batch(reader, writer, chunk)
        finally:
            writer.close()
            try:
                await writer.wait_closed()
            except OSError:
                pass
        return sent


async def _exec_rrd_batch(
    reader: asyncio.StreamReader,
    writer: asyncio.StreamWriter,
    cmds: list[str],
) -> int:
    payload = "BATCH\n" + "\n".join(cmds) + "\n.\n"
    writer.write(payload.encode("utf-8"))
    await writer.drain()

    header = (await reader.readline()).decode("utf-8", errors="replace").strip()
    if not header.startswith("0"):
        raise RuntimeError(f"rrdcached rejected BATCH: {header}")

    summary = (await reader.readline()).decode("utf-8", errors="replace").strip()
    try:
        status = int(summary.split()[0])
    except (IndexError, ValueError) as exc:
        raise RuntimeError(f"unexpected rrdcached BATCH summary: {summary!r}") from exc

    if status < 0:
        raise RuntimeError(f"rrdcached BATCH failed: {summary}")

    for _ in range(status):
        err_line = (await reader.readline()).decode("utf-8", errors="replace").strip()
        logger.warning("rrdcached BATCH item error: %s", err_line)

    return max(0, len(cmds) - status)


class TsdbPingSink:
    def __init__(self, cfg: TsdbConfig) -> None:
        self.cfg = cfg

    def _post_batch_sync(self, body_text: str) -> None:
        headers = {"Content-Type": "text/plain; charset=utf-8"}
        raw = body_text.encode("utf-8")
        if self.cfg.gzip:
            data = gzip.compress(raw, compresslevel=1)
            headers["Content-Encoding"] = "gzip"
        else:
            data = raw
        if self.cfg.token:
            headers["Authorization"] = f"Token {self.cfg.token}"

        req = urllib_request.Request(
            self.cfg.write_url, data=data, headers=headers, method="POST"
        )
        timeout_secs = max(self.cfg.timeout_ms, 500) / 1000.0
        try:
            with urllib_request.urlopen(req, timeout=timeout_secs) as resp:
                status = resp.status
                if not (200 <= status < 300):
                    text = resp.read().decode("utf-8", errors="replace")
                    raise RuntimeError(f"TSDB returned HTTP {status}: {text}")
        except urllib_error.HTTPError as exc:
            text = exc.read().decode("utf-8", errors="replace")
            raise RuntimeError(f"TSDB returned HTTP {exc.code}: {text}") from exc

    async def write(self, results: list[PingResult]) -> int:
        if not results:
            return 0
        lines = [p.to_line_protocol() for p in results]
        batch_size = max(1, min(self.cfg.batch_lines, 20_000))
        total = 0
        for i in range(0, len(lines), batch_size):
            chunk = lines[i : i + batch_size]
            await asyncio.to_thread(self._post_batch_sync, "\n".join(chunk))
            total += len(chunk)
        return total
