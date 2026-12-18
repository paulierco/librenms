<?php

declare(strict_types=1);

namespace LibreNMS\Dispatcher;

/**
 * Detects host or container (cgroup v2 / cgroup v1 / /proc/meminfo) memory pressure
 * so the dispatcher pauses spawning new workers before OOM occurs.
 *
 * Subtracts reclaimable Linux page cache (`inactive_file` in cgroup v2 `memory.stat`)
 * so RRD I/O cache never falsely trips the gate in Docker/Kubernetes/LXC containers.
 */
final class MemoryPressureGate
{
    private const float RESUME_MARGIN_PCT = 5.0;

    private bool $paused = false;

    public function __construct(
        private readonly float $maxUsedPercent = 85.0,
        private readonly string $cgroupCurrentPath = '/sys/fs/cgroup/memory.current',
        private readonly string $cgroupMaxPath = '/sys/fs/cgroup/memory.max',
        private readonly string $procMeminfoPath = '/proc/meminfo',
        private readonly ?string $cgroupStatPath = null,
        private readonly string $procCgroupPath = '/proc/self/cgroup',
        private readonly string $cgroupRoot = '/sys/fs/cgroup',
    ) {
    }

    /**
     * Returns current non-reclaimable memory utilization percentage (0.0 - 100.0), or null if unreadable.
     */
    public function usedPercent(): ?float
    {
        $cgroupPct = $this->readCgroupV2Percent($this->cgroupCurrentPath, $this->cgroupMaxPath, $this->cgroupStatPath);

        // Support systemd unit cgroups (MemoryMax=), nested slices, and cgroup v1 when using default paths
        if ($this->cgroupCurrentPath === $this->cgroupRoot . '/memory.current') {
            $selfV2 = $this->readProcessCgroupV2Percent();
            if ($selfV2 !== null) {
                return $cgroupPct !== null ? max($cgroupPct, $selfV2) : $selfV2;
            }
            if ($cgroupPct !== null) {
                return $cgroupPct;
            }
            $v1 = $this->readCgroupV1Percent();
            if ($v1 !== null) {
                return $v1;
            }
        }

        if ($cgroupPct !== null) {
            return $cgroupPct;
        }

        return $this->readProcMeminfoPercent();
    }

    public function isUnderPressure(): bool
    {
        if ($this->maxUsedPercent <= 0.0 || $this->maxUsedPercent >= 100.0) {
            $this->paused = false;

            return false;
        }

        $pct = $this->usedPercent();
        if ($pct === null) {
            $this->paused = false;

            return false;
        }

        if ($pct >= $this->maxUsedPercent) {
            $this->paused = true;
        } elseif ($pct <= max($this->maxUsedPercent / 2.0, $this->maxUsedPercent - self::RESUME_MARGIN_PCT)) {
            $this->paused = false;
        }

        return $this->paused;
    }

    private function readCgroupV2Percent(string $curPath, string $maxPath, ?string $statPath = null): ?float
    {
        if (! is_readable($curPath) || ! is_readable($maxPath)) {
            return null;
        }

        $curRaw = trim((string) @file_get_contents($curPath));
        $maxRaw = trim((string) @file_get_contents($maxPath));

        if ($curRaw === '' || $maxRaw === '' || $maxRaw === 'max' || ! ctype_digit($curRaw) || ! ctype_digit($maxRaw)) {
            return null;
        }

        $cur = (float) $curRaw;
        $max = (float) $maxRaw;
        if ($max <= 0.0) {
            return null;
        }

        // Subtract reclaimable page cache (`inactive_file` in memory.stat) matching Kubernetes/systemd/Python gate
        $effectiveStatPath = $statPath ?? (dirname($curPath) . '/memory.stat');
        $reclaimable = $this->readCgroupStatField($effectiveStatPath, 'inactive_file') ?? 0.0;
        $used = max(0.0, $cur - $reclaimable);

        return min(100.0, max(0.0, ($used / $max) * 100.0));
    }

    private function readProcessCgroupV2Percent(): ?float
    {
        if (! is_readable($this->procCgroupPath)) {
            return null;
        }
        $content = (string) @file_get_contents($this->procCgroupPath);
        foreach (explode("\n", $content) as $line) {
            if (str_starts_with($line, '0::')) {
                $rel = trim(substr($line, 3));
                if ($rel === '' || $rel === '/' || str_contains($rel, '..')) {
                    return null;
                }
                $maxPct = null;
                $currentRel = '/' . trim($rel, '/');
                while (true) {
                    $dir = $currentRel === '/' ? $this->cgroupRoot : ($this->cgroupRoot . $currentRel);
                    $pct = $this->readCgroupV2Percent($dir . '/memory.current', $dir . '/memory.max', $dir . '/memory.stat');
                    if ($pct !== null && ($maxPct === null || $pct > $maxPct)) {
                        $maxPct = $pct;
                    }
                    if ($currentRel === '/') {
                        break;
                    }
                    $parent = dirname($currentRel);
                    if ($parent === $currentRel || $parent === '.' || $parent === '\\') {
                        break;
                    }
                    $currentRel = $parent;
                }

                return $maxPct;
            }
        }

        return null;
    }

    private function resolveCgroupV1MemoryDir(): string
    {
        $defaultDir = $this->cgroupRoot . '/memory';
        if (! is_readable($this->procCgroupPath)) {
            return $defaultDir;
        }
        $content = (string) @file_get_contents($this->procCgroupPath);
        foreach (explode("\n", $content) as $line) {
            $parts = explode(':', trim($line), 3);
            if (count($parts) !== 3) {
                continue;
            }
            $controllers = explode(',', $parts[1]);
            if (! in_array('memory', $controllers, true)) {
                continue;
            }
            $rel = trim($parts[2]);
            if ($rel === '' || $rel === '/' || str_contains($rel, '..')) {
                return $defaultDir;
            }
            $candidate = $defaultDir . '/' . trim($rel, '/');
            if (is_readable($candidate . '/memory.usage_in_bytes') && is_readable($candidate . '/memory.limit_in_bytes')) {
                return $candidate;
            }

            return $defaultDir;
        }

        return $defaultDir;
    }

    private function readCgroupV1Percent(): ?float
    {
        $dir = $this->resolveCgroupV1MemoryDir();
        $curPath = $dir . '/memory.usage_in_bytes';
        $maxPath = $dir . '/memory.limit_in_bytes';
        if (! is_readable($curPath) || ! is_readable($maxPath)) {
            return null;
        }
        $curRaw = trim((string) @file_get_contents($curPath));
        $maxRaw = trim((string) @file_get_contents($maxPath));
        if (! ctype_digit($curRaw) || ! ctype_digit($maxRaw)) {
            return null;
        }
        $cur = (float) $curRaw;
        $max = (float) $maxRaw;
        // Ignore sentinel "unlimited" cgroup v1 limits (>= 2^60)
        if ($max <= 0.0 || $max >= 1_152_921_504_606_846_976.0) {
            return null;
        }
        $statPath = $dir . '/memory.stat';
        $cache = $this->readCgroupStatField($statPath, 'total_inactive_file');
        if ($cache === null) {
            $cache = $this->readCgroupStatField($statPath, 'cache') ?? 0.0;
        }
        $used = max(0.0, $cur - $cache);

        return min(100.0, max(0.0, ($used / $max) * 100.0));
    }

    private function readCgroupStatField(string $path, string $field): ?float
    {
        if (! is_readable($path)) {
            return null;
        }
        $content = (string) @file_get_contents($path);
        $prefix = $field . ' ';
        foreach (explode("\n", $content) as $line) {
            if (str_starts_with($line, $prefix)) {
                $val = trim(substr($line, strlen($prefix)));
                if (ctype_digit($val)) {
                    return (float) $val;
                }
            }
        }

        return null;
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
