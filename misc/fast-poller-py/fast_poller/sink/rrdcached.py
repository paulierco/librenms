"""Pipelined rrdcached UNIX/TCP BATCH writer matching LibreNMS RRD conventions."""

from __future__ import annotations

import asyncio
import logging
from pathlib import Path
import re

from ..config import RrdcachedConfig
from ..models import MempoolSample, PingResult, PortSample, ProcessorSample

logger = logging.getLogger(__name__)
_RRD_UNSAFE_RE = re.compile(r"[^A-Za-z0-9,._-]")


def rrd_safe_name(name: str) -> str:
    return _RRD_UNSAFE_RE.sub("_", name.strip("[]"))


def port_rrd_relative_path(hostname: str, port_id: int) -> str:
    return f"{rrd_safe_name(hostname)}/port-id{port_id}.rrd"


def icmp_rrd_relative_path(hostname: str) -> str:
    return f"{rrd_safe_name(hostname)}/icmp-perf.rrd"


def processor_rrd_relative_path(hostname: str, proc_type: str, proc_index: str) -> str:
    return (
        f"{rrd_safe_name(hostname)}/"
        f"{rrd_safe_name(f'processor-{proc_type}-{proc_index}')}.rrd"
    )


def mempool_rrd_relative_path(
    hostname: str, mem_type: str, mem_class: str, mem_index: str
) -> str:
    return (
        f"{rrd_safe_name(hostname)}/"
        f"{rrd_safe_name(f'mempool-{mem_type}-{mem_class}-{mem_index}')}.rrd"
    )


class RrdcachedSink:
    def __init__(self, cfg: RrdcachedConfig) -> None:
        self.cfg = cfg

    def _exists_ok(self, rel: str) -> bool:
        if not self.cfg.only_existing_files:
            return True
        return (Path(self.cfg.rrd_dir) / rel).exists()

    def build_port_commands(self, samples: list[PortSample]) -> list[str]:
        cmds: list[str] = []
        for s in samples:
            rel = port_rrd_relative_path(s.hostname, s.port_id)
            if self._exists_ok(rel):
                cmds.append(f"UPDATE {rel} {s.to_rrd_values()}")
        return cmds

    def build_ping_commands(self, pings: list[PingResult]) -> list[str]:
        cmds: list[str] = []
        for p in pings:
            rel = icmp_rrd_relative_path(p.hostname)
            if self._exists_ok(rel):
                cmds.append(f"UPDATE {rel} {p.to_rrd_values()}")
        return cmds

    def build_processor_commands(self, samples: list[ProcessorSample]) -> list[str]:
        cmds: list[str] = []
        for s in samples:
            rel = processor_rrd_relative_path(
                s.hostname, s.processor_type, s.processor_index
            )
            if self._exists_ok(rel):
                cmds.append(f"UPDATE {rel} {s.to_rrd_values()}")
        return cmds

    def build_mempool_commands(self, samples: list[MempoolSample]) -> list[str]:
        cmds: list[str] = []
        for s in samples:
            rel = mempool_rrd_relative_path(
                s.hostname, s.mempool_type, s.mempool_class, s.mempool_index
            )
            if self._exists_ok(rel):
                cmds.append(f"UPDATE {rel} {s.to_rrd_values()}")
        return cmds

    async def send_batches(self, cmds: list[str]) -> int:
        if not cmds:
            return 0
        batch_size = max(1, min(self.cfg.batch_size, 4096))
        address = self.cfg.address
        if address.startswith("unix:"):
            reader, writer = await asyncio.open_unix_connection(address[5:])
        elif address.startswith("tcp:"):
            host, port_s = address[4:].rsplit(":", 1)
            reader, writer = await asyncio.open_connection(
                host.strip("[]"), int(port_s)
            )
        else:
            raise ValueError(f"unsupported rrdcached address {address!r}")

        sent = 0
        try:
            for i in range(0, len(cmds), batch_size):
                chunk = cmds[i : i + batch_size]
                payload = "BATCH\n" + "\n".join(chunk) + "\n.\n"
                writer.write(payload.encode("utf-8"))
                await writer.drain()

                hdr = (
                    (await reader.readline()).decode("utf-8", errors="replace").strip()
                )
                if not hdr.startswith("0"):
                    raise RuntimeError(f"rrdcached rejected BATCH: {hdr}")
                summary = (
                    (await reader.readline()).decode("utf-8", errors="replace").strip()
                )
                try:
                    status = int(summary.split()[0])
                except (IndexError, ValueError) as exc:
                    raise RuntimeError(
                        f"unexpected rrdcached BATCH summary: {summary!r}"
                    ) from exc
                if status < 0:
                    raise RuntimeError(f"rrdcached BATCH failed: {summary}")
                for _ in range(status):
                    err_line = (
                        (await reader.readline())
                        .decode("utf-8", errors="replace")
                        .strip()
                    )
                    logger.warning("rrdcached item error: %s", err_line)
                sent += max(0, len(chunk) - status)
        finally:
            writer.close()
            try:
                await writer.wait_closed()
            except OSError:
                pass
        return sent

    async def write_ports(self, samples: list[PortSample]) -> int:
        cmds = (
            await asyncio.to_thread(self.build_port_commands, samples)
            if self.cfg.only_existing_files
            else self.build_port_commands(samples)
        )
        return await self.send_batches(cmds)

    async def write_pings(self, pings: list[PingResult]) -> int:
        cmds = (
            await asyncio.to_thread(self.build_ping_commands, pings)
            if self.cfg.only_existing_files
            else self.build_ping_commands(pings)
        )
        return await self.send_batches(cmds)

    async def write_processors(self, samples: list[ProcessorSample]) -> int:
        cmds = (
            await asyncio.to_thread(self.build_processor_commands, samples)
            if self.cfg.only_existing_files
            else self.build_processor_commands(samples)
        )
        return await self.send_batches(cmds)

    async def write_mempools(self, samples: list[MempoolSample]) -> int:
        cmds = (
            await asyncio.to_thread(self.build_mempool_commands, samples)
            if self.cfg.only_existing_files
            else self.build_mempool_commands(samples)
        )
        return await self.send_batches(cmds)
