<?php

declare(strict_types=1);

namespace LibreNMS\DispatcherPhp;

/**
 * Detects host or container (cgroup v2 / /proc/meminfo) memory pressure
 * so the dispatcher pauses spawning new workers before OOM occurs.
 */
final class MemoryPressureGate
{
    public function __construct(
        private readonly float $maxUsedPercent = 85.0,
        private readonly string $cgroupCurrentPath = '/sys/fs/cgroup/memory.current',
        private readonly string $cgroupMaxPath = '/sys/fs/cgroup/memory.max',
        private readonly string $procMeminfoPath = '/proc/meminfo',
    ) {
    }

    /**
     * Returns current memory utilization percentage (0.0 - 100.0), or null if unreadable.
     */
    public function usedPercent(): ?float
    {
        $cgroupPct = $this->readCgroupV2Percent();
        if ($cgroupPct !== null) {
            return $cgroupPct;
        }

        return $this->readProcMeminfoPercent();
    }

    public function isUnderPressure(): bool
    {
        if ($this->maxUsedPercent <= 0.0 || $this->maxUsedPercent >= 100.0) {
            return false;
        }

        $pct = $this->usedPercent();

        return $pct !== null && $pct >= $this->maxUsedPercent;
    }

    private function readCgroupV2Percent(): ?float
    {
        if (! is_readable($this->cgroupCurrentPath) || ! is_readable($this->cgroupMaxPath)) {
            return null;
        }

        $curRaw = trim((string) @file_get_contents($this->cgroupCurrentPath));
        $maxRaw = trim((string) @file_get_contents($this->cgroupMaxPath));

        if ($curRaw === '' || $maxRaw === '' || $maxRaw === 'max' || ! ctype_digit($curRaw) || ! ctype_digit($maxRaw)) {
            return null;
        }

        $cur = (float) $curRaw;
        $max = (float) $maxRaw;
        if ($max <= 0.0) {
            return null;
        }

        return min(100.0, max(0.0, ($cur / $max) * 100.0));
    }

    private function readProcMeminfoPercent(): ?float
    {
        if (! is_readable($this->procMeminfoPath)) {
            return null;
        }

        $content = (string) @file_get_contents($this->procMeminfoPath);
        if ($content === '') {
            return null;
        }

        $total = null;
        $available = null;
        foreach (explode("\n", $content) as $line) {
            if (str_starts_with($line, 'MemTotal:')) {
                $total = $this->parseKb($line);
            } elseif (str_starts_with($line, 'MemAvailable:')) {
                $available = $this->parseKb($line);
            }
        }

        if ($total === null || $total <= 0.0 || $available === null) {
            return null;
        }

        $used = max(0.0, $total - $available);

        return min(100.0, ($used / $total) * 100.0);
    }

    private function parseKb(string $line): ?float
    {
        if (preg_match('/:\s+(\d+)/', $line, $m) === 1) {
            return (float) $m[1];
        }

        return null;
    }
}
