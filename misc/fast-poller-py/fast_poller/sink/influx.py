"""Batched gzip HTTP InfluxDB Line Protocol sink (VictoriaMetrics & InfluxDB v2)."""

from __future__ import annotations

import asyncio
import gzip
import math
from urllib import error as urllib_error
from urllib import request as urllib_request

from ..config import TsdbConfig
from ..models import MempoolSample, PingResult, PortSample, ProcessorSample


def escape_tag(val: str) -> str:
    if not val:
        return "_blank_"
    return (
        val.replace("\\", r"\\")
        .replace("\r", "_")
        .replace("\n", "_")
        .replace(",", r"\,")
        .replace("=", r"\=")
        .replace(" ", r"\ ")
    )


def format_port_line(s: PortSample) -> str | None:
    pairs = (
        ("INOCTETS", s.in_octets),
        ("OUTOCTETS", s.out_octets),
        ("INERRORS", s.in_errors),
        ("OUTERRORS", s.out_errors),
        ("INUCASTPKTS", s.in_ucast_pkts),
        ("OUTUCASTPKTS", s.out_ucast_pkts),
        ("INNUCASTPKTS", s.in_nucast_pkts),
        ("OUTNUCASTPKTS", s.out_nucast_pkts),
        ("INDISCARDS", s.in_discards),
        ("OUTDISCARDS", s.out_discards),
        ("INUNKNOWNPROTOS", s.in_unknown_protos),
        ("INBROADCASTPKTS", s.in_broadcast_pkts),
        ("OUTBROADCASTPKTS", s.out_broadcast_pkts),
        ("INMULTICASTPKTS", s.in_multicast_pkts),
        ("OUTMULTICASTPKTS", s.out_multicast_pkts),
        ("ifSpeed", s.if_speed),
    )
    fields = ",".join(f"{k}={v}" for k, v in pairs if v is not None)
    if not fields:
        return None
    return (
        f"ports,hostname={escape_tag(s.hostname)},ifName={escape_tag(s.if_name)},"
        f"port_id={s.port_id},ifIndex={s.if_index} {fields} {s.timestamp}"
    )


def format_processor_line(s: ProcessorSample) -> str | None:
    if s.usage is None or not math.isfinite(s.usage):
        return None
    return (
        f"processors,hostname={escape_tag(s.hostname)},"
        f"processor_type={escape_tag(s.processor_type)},"
        f"processor_index={escape_tag(s.processor_index)},"
        f"processor_id={s.processor_id} usage={s.usage:.2f} {s.timestamp}"
    )


def format_mempool_line(s: MempoolSample) -> str:
    return (
        f"mempool,hostname={escape_tag(s.hostname)},"
        f"mempool_type={escape_tag(s.mempool_type)},"
        f"mempool_class={escape_tag(s.mempool_class)},"
        f"mempool_index={escape_tag(s.mempool_index)},"
        f"mempool_id={s.mempool_id} "
        f"used={s.used},free={s.free},total={s.total},perc={s.perc} {s.timestamp}"
    )


def format_ping_line(p: PingResult) -> str:
    parts = [f"xmt={p.xmt}", f"rcv={p.rcv}", f"loss={p.loss_pct:.2f}"]
    if p.avg_ms is not None:
        parts.append(f"avg={p.avg_ms:.3f}")
    if p.min_ms is not None:
        parts.append(f"min={p.min_ms:.3f}")
    if p.max_ms is not None:
        parts.append(f"max={p.max_ms:.3f}")
    return (
        f"icmp-perf,hostname={escape_tag(p.hostname)},device_id={p.device_id} "
        f"{','.join(parts)} {p.timestamp}"
    )


class TsdbSink:
    def __init__(self, cfg: TsdbConfig) -> None:
        self.cfg = cfg

    def _post_sync(self, body: str) -> None:
        headers = {"Content-Type": "text/plain; charset=utf-8"}
        raw = body.encode("utf-8")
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
        timeout = max(self.cfg.timeout_ms, 500) / 1000.0
        try:
            with urllib_request.urlopen(req, timeout=timeout) as resp:
                if not (200 <= resp.status < 300):
                    raise RuntimeError(
                        f"TSDB HTTP {resp.status}: {resp.read().decode(errors='replace')}"
                    )
        except urllib_error.HTTPError as exc:
            raise RuntimeError(
                f"TSDB HTTP {exc.code}: {exc.read().decode(errors='replace')}"
            ) from exc

    async def write_lines(self, lines: list[str]) -> int:
        if not lines:
            return 0
        batch = max(1, min(self.cfg.batch_lines, 20_000))
        total = 0
        for i in range(0, len(lines), batch):
            chunk = lines[i : i + batch]
            await asyncio.to_thread(self._post_sync, "\n".join(chunk))
            total += len(chunk)
        return total

    async def write_ports(self, samples: list[PortSample]) -> int:
        lines = [ln for s in samples if (ln := format_port_line(s)) is not None]
        return await self.write_lines(lines)

    async def write_processors(self, samples: list[ProcessorSample]) -> int:
        lines = [ln for s in samples if (ln := format_processor_line(s)) is not None]
        return await self.write_lines(lines)

    async def write_mempools(self, samples: list[MempoolSample]) -> int:
        return await self.write_lines([format_mempool_line(s) for s in samples])

    async def write_pings(self, pings: list[PingResult]) -> int:
        return await self.write_lines([format_ping_line(p) for p in pings])
