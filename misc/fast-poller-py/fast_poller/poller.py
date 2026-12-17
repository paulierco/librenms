"""Main FastPollerDaemon orchestrating inventory sync, 15s ICMP, and 60s SNMP loops."""

from __future__ import annotations

import asyncio
import logging
import signal
import time

from .config import Config
from .db import LibreNmsDb
from .icmp import IcmpSweeper
from .models import (
    CachedPortState,
    DeviceInventory,
    DirtyPortUpdate,
    MempoolSample,
    PortSample,
    ProcessorSample,
    RateFlushGate,
    compute_dirty_update,
)
from .sink.influx import TsdbSink
from .sink.redis_state import RedisStateSink
from .sink.rrdcached import RrdcachedSink
from .snmp.adaptive import AdaptiveBounds, AdaptiveRegistry
from .snmp.client import SnmpPoller, SnmpPollOptions

logger = logging.getLogger(__name__)


class FastPollerDaemon:
    def __init__(
        self,
        cfg: Config,
        db: LibreNmsDb,
        snmp: SnmpPoller,
        icmp: IcmpSweeper,
        redis_sink: RedisStateSink | None,
        rrd_sink: RrdcachedSink | None,
        tsdb_sink: TsdbSink | None,
    ) -> None:
        self.cfg = cfg
        self.db = db
        self.snmp = snmp
        self.icmp = icmp
        self.redis_sink = redis_sink
        self.rrd_sink = rrd_sink
        self.tsdb_sink = tsdb_sink
        self.devices: list[DeviceInventory] = []
        self.icmp_down_ids: set[int] = set()
        self.port_cache: dict[int, CachedPortState] = {}
        self.rate_flush_gate = RateFlushGate(cfg.database.rate_flush_interval_secs)

    @classmethod
    async def init(cls, cfg: Config) -> FastPollerDaemon:
        db = await LibreNmsDb.connect(cfg.database)
        adaptive = AdaptiveRegistry(
            AdaptiveBounds(
                initial_max_repeaters=cfg.polling.initial_max_repeaters,
                min_max_repeaters=cfg.polling.min_max_repeaters,
                max_max_repeaters=cfg.polling.max_max_repeaters,
                min_timeout_ms=cfg.polling.min_timeout_ms,
                max_timeout_ms=cfg.polling.max_timeout_ms,
            )
        )
        snmp = SnmpPoller(
            adaptive=adaptive,
            concurrency=cfg.general.snmp_concurrency,
            socket_buffer_bytes=cfg.general.socket_buffer_bytes,
            max_retries=cfg.polling.max_retries,
            options=SnmpPollOptions(
                poll_ports=cfg.polling.poll_ports,
                poll_processors=cfg.polling.poll_processors,
                poll_mempools=cfg.polling.poll_mempools,
                max_oids_per_get=cfg.polling.max_oids_per_get,
            ),
        )
        icmp = IcmpSweeper(
            concurrency=cfg.general.icmp_concurrency,
            socket_buffer_bytes=cfg.general.socket_buffer_bytes,
            count=cfg.polling.icmp_count,
            timeout_ms=cfg.polling.icmp_timeout_ms,
        )
        redis_sink = (
            await RedisStateSink.connect(cfg.redis)
            if cfg.redis.enabled and not cfg.general.dry_run
            else None
        )
        rrd_sink = (
            RrdcachedSink(cfg.rrdcached)
            if cfg.rrdcached.enabled and not cfg.general.dry_run
            else None
        )
        tsdb_sink = (
            TsdbSink(cfg.tsdb) if cfg.tsdb.enabled and not cfg.general.dry_run else None
        )
        daemon = cls(cfg, db, snmp, icmp, redis_sink, rrd_sink, tsdb_sink)
        await daemon.refresh_inventory()
        return daemon

    async def refresh_inventory(self) -> None:
        self.devices = await self.db.load_inventory(
            self.cfg.general.poller_groups, self.cfg.polling.only_active_ports
        )
        for dev in self.devices:
            for p in dev.ports_by_index.values():
                if p.port_id not in self.port_cache:
                    self.port_cache[p.port_id] = CachedPortState(
                        timestamp=0,
                        if_oper_status=p.if_oper_status,
                        if_admin_status=p.if_admin_status,
                        if_speed=p.if_speed,
                        if_alias=p.if_alias,
                        in_octets=None,
                        out_octets=None,
                        in_errors=None,
                        out_errors=None,
                        in_ucast_pkts=None,
                        out_ucast_pkts=None,
                    )

    async def run_icmp_cycle(self) -> None:
        started = time.monotonic()
        devices = [d for d in self.devices if d.icmp_enabled]
        if not devices:
            return
        results = await self.icmp.sweep(devices)
        down_ids = {r.device_id for r in results if not r.is_up()}
        self.icmp_down_ids = down_ids

        if not self.cfg.general.dry_run:
            tasks = []
            if self.redis_sink is not None:
                tasks.append(self.redis_sink.publish_pings(results))
            if self.rrd_sink is not None:
                tasks.append(self.rrd_sink.write_pings(results))
            if self.tsdb_sink is not None:
                tasks.append(self.tsdb_sink.write_pings(results))
            if tasks:
                outcomes = await asyncio.gather(*tasks, return_exceptions=True)
                for res in outcomes:
                    if isinstance(res, BaseException):
                        logger.error("ICMP sink error: %s", res)

        logger.info(
            "completed ICMP cycle devices=%d up=%d down=%d elapsed_ms=%d",
            len(results),
            len(results) - len(down_ids),
            len(down_ids),
            int((time.monotonic() - started) * 1000),
        )

    async def run_snmp_cycle(self) -> None:
        started = time.monotonic()
        if self.cfg.general.skip_snmp_when_icmp_down and self.icmp_down_ids:
            targets = [
                d
                for d in self.devices
                if not (
                    d.icmp_affects_availability and d.device_id in self.icmp_down_ids
                )
            ]
            skipped = len(self.devices) - len(targets)
        else:
            targets = list(self.devices)
            skipped = 0

        if not targets:
            return

        outcomes = await self.snmp.poll_devices(targets)

        all_ports: list[PortSample] = []
        all_procs: list[ProcessorSample] = []
        all_mems: list[MempoolSample] = []
        dirty_updates: list[DirtyPortUpdate] = []
        ports_hb: list[tuple[int, int]] = []
        procs_hb: list[tuple[int, int]] = []
        mems_hb: list[tuple[int, int]] = []
        errors = 0

        for o in outcomes:
            if o.error is not None:
                errors += 1
                continue
            if o.samples:
                if o.ports_complete:
                    ports_hb.append((o.device_id, len(o.samples)))
                for s in o.samples:
                    upd, next_st = compute_dirty_update(
                        self.port_cache.get(s.port_id), s
                    )
                    self.port_cache[s.port_id] = next_st
                    dirty_updates.append(upd)
                    all_ports.append(s)
            if o.processor_samples and o.processors_complete:
                all_procs.extend(o.processor_samples)
                procs_hb.append((o.device_id, len(o.processor_samples)))
            if o.mempool_samples and o.mempools_complete:
                all_mems.extend(o.mempool_samples)
                mems_hb.append((o.device_id, len(o.mempool_samples)))

        now_ts = int(time.time())
        force_full_rates = self.rate_flush_gate.should_flush_rates(now_ts)

        if not self.cfg.general.dry_run:
            tasks = []
            if self.cfg.database.write_back_enabled:
                tasks.append(
                    self.db.flush_port_updates(
                        dirty_updates, force_full_rates=force_full_rates
                    )
                )
                if all_procs:
                    tasks.append(self.db.flush_processor_updates(all_procs))
                if all_mems:
                    tasks.append(self.db.flush_mempool_updates(all_mems))
            if self.rrd_sink is not None:
                if all_ports:
                    tasks.append(self.rrd_sink.write_ports(all_ports))
                if all_procs:
                    tasks.append(self.rrd_sink.write_processors(all_procs))
                if all_mems:
                    tasks.append(self.rrd_sink.write_mempools(all_mems))
            if self.tsdb_sink is not None:
                if all_ports:
                    tasks.append(self.tsdb_sink.write_ports(all_ports))
                if all_procs:
                    tasks.append(self.tsdb_sink.write_processors(all_procs))
                if all_mems:
                    tasks.append(self.tsdb_sink.write_mempools(all_mems))
            if self.redis_sink is not None:
                if ports_hb:
                    tasks.append(self.redis_sink.publish_ports_heartbeats(ports_hb))
                if procs_hb:
                    tasks.append(
                        self.redis_sink.publish_processors_heartbeats(procs_hb)
                    )
                if mems_hb:
                    tasks.append(self.redis_sink.publish_mempools_heartbeats(mems_hb))

            if tasks:
                sink_outcomes = await asyncio.gather(*tasks, return_exceptions=True)
                any_db_err = False
                for idx, res in enumerate(sink_outcomes):
                    if isinstance(res, BaseException):
                        logger.error("SNMP sink error: %s", res)
                        if idx == 0 and self.cfg.database.write_back_enabled:
                            any_db_err = True
                if force_full_rates and not any_db_err:
                    self.rate_flush_gate.mark_flushed(now_ts)

        logger.info(
            "completed SNMP cycle devices=%d skipped_down=%d errors=%d ports=%d cpus=%d mems=%d elapsed_ms=%d",
            len(targets),
            skipped,
            errors,
            len(all_ports),
            len(all_procs),
            len(all_mems),
            int((time.monotonic() - started) * 1000),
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

        async def _periodic(interval_s: int, label: str, fn) -> None:
            while not stop_event.is_set():
                t0 = time.monotonic()
                try:
                    await fn()
                except Exception as exc:
                    logger.error("%s cycle failed: %s", label, exc)
                delay = max(0.1, interval_s - (time.monotonic() - t0))
                try:
                    await asyncio.wait_for(stop_event.wait(), timeout=delay)
                except asyncio.TimeoutError:
                    pass

        logger.info(
            "librenms-fast-poller-py started snmp_interval=%ds icmp_interval=%ds dry_run=%s",
            self.cfg.polling.snmp_interval_secs,
            self.cfg.polling.icmp_interval_secs,
            self.cfg.general.dry_run,
        )
        try:
            await asyncio.gather(
                _periodic(
                    max(10, self.cfg.general.inventory_refresh_secs),
                    "inventory",
                    self.refresh_inventory,
                ),
                _periodic(
                    max(1, self.cfg.polling.icmp_interval_secs),
                    "icmp",
                    self.run_icmp_cycle,
                ),
                _periodic(
                    max(1, self.cfg.polling.snmp_interval_secs),
                    "snmp",
                    self.run_snmp_cycle,
                ),
            )
        finally:
            await self.close()
            logger.info("librenms-fast-poller-py exited cleanly")
