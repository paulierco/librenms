"""Daemon orchestration loop for periodic inventory reload and 15-second ICMP sweeps."""

from __future__ import annotations

import asyncio
import logging
import signal
import time

from .config import Config
from .db import InventoryDb
from .icmp import DualStackPinger
from .models import PingTarget
from .sinks import RedisPingSink, RrdcachedPingSink, TsdbPingSink

logger = logging.getLogger(__name__)


class FastPingDaemon:
    def __init__(
        self,
        cfg: Config,
        db: InventoryDb,
        pinger: DualStackPinger,
        redis_sink: RedisPingSink | None,
        rrdcached_sink: RrdcachedPingSink | None,
        tsdb_sink: TsdbPingSink | None,
    ) -> None:
        self.cfg = cfg
        self.db = db
        self.pinger = pinger
        self.redis_sink = redis_sink
        self.rrdcached_sink = rrdcached_sink
        self.tsdb_sink = tsdb_sink
        self.targets: list[PingTarget] = []

    @classmethod
    async def init(cls, cfg: Config) -> FastPingDaemon:
        db = await InventoryDb.connect(cfg.database)
        pinger = DualStackPinger(
            concurrency=cfg.general.concurrency,
            socket_buffer_bytes=cfg.general.socket_buffer_bytes,
            count=cfg.general.count,
            timeout_ms=cfg.general.timeout_ms,
            inter_round_delay_ms=cfg.general.inter_round_delay_ms,
        )
        redis_sink = (
            await RedisPingSink.connect(cfg.redis)
            if cfg.redis.enabled and not cfg.general.dry_run
            else None
        )
        rrdcached_sink = (
            RrdcachedPingSink(cfg.rrdcached)
            if cfg.rrdcached.enabled and not cfg.general.dry_run
            else None
        )
        tsdb_sink = (
            TsdbPingSink(cfg.tsdb)
            if cfg.tsdb.enabled and not cfg.general.dry_run
            else None
        )
        daemon = cls(cfg, db, pinger, redis_sink, rrdcached_sink, tsdb_sink)
        await daemon.refresh_inventory()
        return daemon

    async def refresh_inventory(self) -> None:
        self.targets = await self.db.load_targets(self.cfg.general.poller_groups)

    async def run_sweep(self) -> None:
        started = time.monotonic()
        targets = list(self.targets)
        if not targets:
            return

        results = await self.pinger.sweep(targets)
        up = sum(1 for r in results if r.is_up())
        down = len(results) - up

        redis_n = 0
        rrd_n = 0
        tsdb_n = 0
        if not self.cfg.general.dry_run:

            async def _push_redis() -> int:
                return await self.redis_sink.publish(results) if self.redis_sink else 0

            async def _push_rrd() -> int:
                return (
                    await self.rrdcached_sink.write(results)
                    if self.rrdcached_sink
                    else 0
                )

            async def _push_tsdb() -> int:
                return await self.tsdb_sink.write(results) if self.tsdb_sink else 0

            r_res, rrd_res, t_res = await asyncio.gather(
                _push_redis(), _push_rrd(), _push_tsdb(), return_exceptions=True
            )
            if isinstance(r_res, BaseException):
                logger.error("Redis publish failed: %s", r_res)
            else:
                redis_n = r_res
            if isinstance(rrd_res, BaseException):
                logger.error("rrdcached batch write failed: %s", rrd_res)
            else:
                rrd_n = rrd_res
            if isinstance(t_res, BaseException):
                logger.error("TSDB batch write failed: %s", t_res)
            else:
                tsdb_n = t_res

        elapsed_ms = int((time.monotonic() - started) * 1000)
        logger.info(
            "completed fast-ping sweep devices=%d up=%d down=%d redis_n=%d rrd_n=%d tsdb_n=%d elapsed_ms=%d dry_run=%s",
            len(results),
            up,
            down,
            redis_n,
            rrd_n,
            tsdb_n,
            elapsed_ms,
            self.cfg.general.dry_run,
        )

    async def close(self) -> None:
        if self.redis_sink is not None:
            await self.redis_sink.close()

    async def run_forever(self) -> None:
        stop_event = asyncio.Event()
        loop = asyncio.get_running_loop()
        for sig in (signal.SIGINT, signal.SIGTERM):
            try:
                loop.add_signal_handler(sig, stop_event.set)
            except NotImplementedError:
                pass

        inv_interval = max(self.cfg.general.inventory_refresh_secs, 10)
        sweep_interval = max(self.cfg.general.interval_secs, 1)
        last_inv = time.monotonic()

        logger.info(
            "librenms-fast-ping-py daemon started interval_secs=%d count=%d timeout_ms=%d dry_run=%s",
            sweep_interval,
            self.cfg.general.count,
            self.cfg.general.timeout_ms,
            self.cfg.general.dry_run,
        )

        try:
            while not stop_event.is_set():
                tick_start = time.monotonic()
                if tick_start - last_inv >= inv_interval:
                    try:
                        await self.refresh_inventory()
                        last_inv = time.monotonic()
                    except Exception as exc:
                        logger.error(
                            "inventory refresh failed (keeping previous list): %s", exc
                        )

                try:
                    await self.run_sweep()
                except Exception as exc:
                    logger.error("fast-ping sweep failed: %s", exc)

                sleep_for = sweep_interval - (time.monotonic() - tick_start)
                if sleep_for > 0:
                    try:
                        await asyncio.wait_for(stop_event.wait(), timeout=sleep_for)
                    except asyncio.TimeoutError:
                        pass
        finally:
            await self.close()
            logger.info("librenms-fast-ping-py exited cleanly")
