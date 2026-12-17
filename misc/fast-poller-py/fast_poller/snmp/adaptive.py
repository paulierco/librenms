"""Per-device adaptive SNMP profile (EWMA RTT timeout + dynamic max_repeaters)."""

from __future__ import annotations

from dataclasses import dataclass


@dataclass(slots=True)
class AdaptiveBounds:
    initial_max_repeaters: int = 40
    min_max_repeaters: int = 5
    max_max_repeaters: int = 64
    min_timeout_ms: int = 500
    max_timeout_ms: int = 5000


@dataclass(slots=True)
class DeviceSnmpProfile:
    max_repeaters: int
    ewma_rtt_ms: float
    consecutive_ok: int = 0
    timeouts: int = 0

    def timeout_ms(self, bounds: AdaptiveBounds, device_override_ms: int | None) -> int:
        if device_override_ms is not None and device_override_ms > 0:
            return device_override_ms
        if self.ewma_rtt_ms <= 0.0:
            return bounds.min_timeout_ms
        computed = int(round(self.ewma_rtt_ms * 3.0))
        return max(bounds.min_timeout_ms, min(bounds.max_timeout_ms, computed))


class AdaptiveRegistry:
    def __init__(self, bounds: AdaptiveBounds) -> None:
        self.bounds = bounds
        self._profiles: dict[int, DeviceSnmpProfile] = {}

    def get(self, device_id: int) -> DeviceSnmpProfile:
        prof = self._profiles.get(device_id)
        if prof is None:
            prof = DeviceSnmpProfile(
                max_repeaters=max(
                    self.bounds.min_max_repeaters,
                    min(
                        self.bounds.max_max_repeaters,
                        self.bounds.initial_max_repeaters,
                    ),
                ),
                ewma_rtt_ms=0.0,
            )
            self._profiles[device_id] = prof
        return prof

    def record_success(self, device_id: int, rtt_ms: float) -> DeviceSnmpProfile:
        prof = self.get(device_id)
        if prof.ewma_rtt_ms <= 0.0:
            prof.ewma_rtt_ms = rtt_ms
        else:
            prof.ewma_rtt_ms = 0.7 * prof.ewma_rtt_ms + 0.3 * rtt_ms
        prof.consecutive_ok += 1
        if (
            prof.consecutive_ok >= 3
            and prof.max_repeaters < self.bounds.max_max_repeaters
        ):
            prof.max_repeaters = min(
                self.bounds.max_max_repeaters, prof.max_repeaters + 5
            )
            prof.consecutive_ok = 0
        return prof

    def record_timeout(self, device_id: int) -> DeviceSnmpProfile:
        prof = self.get(device_id)
        prof.timeouts += 1
        prof.consecutive_ok = 0
        prof.max_repeaters = max(self.bounds.min_max_repeaters, prof.max_repeaters // 2)
        return prof
