"""Pipelined Redis state & module heartbeat publisher matching LibreNMS FastPoller."""

from __future__ import annotations

import logging
import time

import redis.asyncio as aioredis

from ..config import RedisConfig
from ..models import PingResult

logger = logging.getLogger(__name__)


class RedisStateSink:
    def __init__(self, cfg: RedisConfig, client: aioredis.Redis) -> None:
        self.cfg = cfg
        self.client = client

    @classmethod
    async def connect(cls, cfg: RedisConfig) -> RedisStateSink:
        client = aioredis.from_url(cfg.url, decode_responses=True)
        await client.ping()
        return cls(cfg, client)

    async def publish_ports_heartbeats(self, polled: list[tuple[int, int]]) -> int:
        return await self._publish_module_heartbeats("ports", "ports", polled)

    async def publish_processors_heartbeats(self, polled: list[tuple[int, int]]) -> int:
        return await self._publish_module_heartbeats("processors", "processors", polled)

    async def publish_mempools_heartbeats(self, polled: list[tuple[int, int]]) -> int:
        return await self._publish_module_heartbeats("mempools", "mempools", polled)

    async def _publish_module_heartbeats(
        self, suffix: str, count_field: str, polled: list[tuple[int, int]]
    ) -> int:
        if not polled:
            return 0
        now_ts = int(time.time())
        prefix = self.cfg.key_prefix.rstrip(":")
        ttl = max(self.cfg.ttl_secs, 30)

        async with self.client.pipeline(transaction=False) as pipe:
            for device_id, count in polled:
                key = f"{prefix}:device:{device_id}:{suffix}"
                pipe.hset(key, mapping={"ts": str(now_ts), count_field: str(count)})
                pipe.expire(key, ttl)
            await pipe.execute()

        logger.debug("published %s heartbeats to Redis devices=%d", suffix, len(polled))
        return len(polled)

    async def publish_pings(self, pings: list[PingResult]) -> int:
        if not pings:
            return 0
        prefix = self.cfg.key_prefix.rstrip(":")
        ttl = max(self.cfg.ttl_secs, 30)

        async with self.client.pipeline(transaction=False) as pipe:
            for p in pings:
                key = f"{prefix}:device:{p.device_id}:icmp"
                avg = f"{p.avg_ms:.3f}" if p.avg_ms is not None else "NaN"
                loss_pct = min(99.0, p.loss_pct) if p.is_up() else 100.0
                pipe.hset(
                    key,
                    mapping={
                        "up": "1" if p.is_up() else "0",
                        "loss_pct": f"{loss_pct:.2f}",
                        "target": str(p.target_ip),
                        "avg_ms": avg,
                        "ts": str(p.timestamp),
                    },
                )
                pipe.expire(key, ttl)
            await pipe.execute()

        logger.debug("published ICMP fast status to Redis devices=%d", len(pings))
        return len(pings)

    async def close(self) -> None:
        await self.client.aclose()
