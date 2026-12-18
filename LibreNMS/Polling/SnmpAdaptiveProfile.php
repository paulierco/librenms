<?php

declare(strict_types=1);

namespace LibreNMS\Polling;

/**
 * Lightweight per-device adaptive SNMP profile (EWMA RTT, GETBULK max-repetitions, dynamic timeout).
 */
final class SnmpAdaptiveProfile
{
    public function __construct(
        public float $avgRttMs,
        public int $optimalMaxRep,
        public int $timeoutMs,
        public int $cleanCycles = 0,
        public int $timeouts = 0,
        public int $tooBig = 0,
        public int $updatedAt = 0,
    ) {
    }

    public function timeoutSeconds(): float
    {
        return round($this->timeoutMs / 1000, 3);
    }

    /**
     * @return array{avg_rtt_ms: float, optimal_max_rep: int, timeout_ms: int, clean_cycles: int, timeouts: int, too_big: int, updated_at: int}
     */
    public function toArray(): array
    {
        return [
            'avg_rtt_ms' => round($this->avgRttMs, 2),
            'optimal_max_rep' => $this->optimalMaxRep,
            'timeout_ms' => $this->timeoutMs,
            'clean_cycles' => $this->cleanCycles,
            'timeouts' => $this->timeouts,
            'too_big' => $this->tooBig,
            'updated_at' => $this->updatedAt,
        ];
    }

    /**
     * @param  array<string, mixed>  $data
     */
    public static function fromArray(array $data): ?self
    {
        if (! isset($data['optimal_max_rep'], $data['timeout_ms'])) {
            return null;
        }

        $maxRep = (int) $data['optimal_max_rep'];
        $timeoutMs = (int) $data['timeout_ms'];
        if ($maxRep <= 0 || $timeoutMs < 0) {
            return null;
        }

        return new self(
            avgRttMs: max(0.0, (float) ($data['avg_rtt_ms'] ?? 0.0)),
            optimalMaxRep: $maxRep,
            timeoutMs: $timeoutMs,
            cleanCycles: max(0, (int) ($data['clean_cycles'] ?? 0)),
            timeouts: max(0, (int) ($data['timeouts'] ?? 0)),
            tooBig: max(0, (int) ($data['too_big'] ?? 0)),
            updatedAt: max(0, (int) ($data['updated_at'] ?? 0)),
        );
    }

    /**
     * Avoid unnecessary MariaDB `devices_attribs` writes when only minor RTT jitter occurred.
     */
    public function isSignificantlyDifferentFrom(?self $previous, ?int $maxMaxRep = null): bool
    {
        if (! $previous instanceof self) {
            return true;
        }

        if (
            $this->optimalMaxRep !== $previous->optimalMaxRep
            || $this->timeoutMs !== $previous->timeoutMs
            || $this->timeouts !== $previous->timeouts
            || $this->tooBig !== $previous->tooBig
        ) {
            return true;
        }

        // Persist cleanCycles progress only while recovering below the max_repeaters ceiling
        if (
            $this->cleanCycles !== $previous->cleanCycles
            && $this->cleanCycles <= 5
            && ($maxMaxRep === null || $this->optimalMaxRep < $maxMaxRep)
        ) {
            return true;
        }

        // Persist RTT if it shifted by >= 20% and >= 25ms
        $rttDiff = abs($this->avgRttMs - $previous->avgRttMs);

        return $rttDiff >= 25.0 && ($previous->avgRttMs <= 0.0 || ($rttDiff / $previous->avgRttMs) >= 0.20);
    }
}
