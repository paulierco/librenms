<?php

declare(strict_types=1);

namespace LibreNMS\Polling;

use App\Facades\LibrenmsConfig;
use Illuminate\Support\Facades\Log;
use Illuminate\Support\Facades\Redis;

/**
 * Tiered & event-driven poller module throttling (opt-in, fail-open).
 *
 * Allows slow-changing inventory/topology poller modules (such as `vlans`, `stp`,
 * `arp-table`, `fdb-table`, `entity-physical`, `entity-state`, `packages`) to run on
 * longer intervals (e.g. 15–60 min) while high-frequency telemetry (`ports`, `processors`,
 * `mempools`, `sensors`, `os`, `hr-mib`, `ports-poe`) continues on every poll cycle.
 *
 * Manual polls (`lnms device:poll -m <module>`) and event-driven refresh triggers
 * (`triggerDeviceRefresh()`, e.g. on `sysUpTime` reset in `PollDevice` or real-time
 * syslog/trap events in `AsyncEventReceiver`) always bypass throttling immediately.
 */
final class ModuleThrottle
{
    /** @var array<string, int> */
    public const array DEFAULT_INTERVALS = [
        'vlans' => 1800,
        'stp' => 1800,
        'arp-table' => 900,
        'fdb-table' => 900,
        'entity-physical' => 3600,
        'entity-state' => 1800,
        'packages' => 3600,
    ];

    /**
     * Inventory/topology modules that do not register `device_graphs` rows and therefore
     * should not suppress stale graph pruning in `PollDevice` when throttled.
     *
     * @var list<string>
     */
    public const array NON_GRAPH_MODULES = [
        'vlans',
        'stp',
        'arp-table',
        'fdb-table',
        'entity-physical',
        'entity-state',
        'packages',
    ];

    public static function producesGraphs(string $module): bool
    {
        return ! in_array($module, self::NON_GRAPH_MODULES, true);
    }

    /** @var (callable(string, string): mixed)|null */
    private static $redisHashReader;

    /** @var (callable(string, string, string, int): void)|null */
    private static $redisHashWriter;

    /** @var (callable(): float)|null */
    private static $clock;

    public static function isEnabled(): bool
    {
        return (bool) LibrenmsConfig::get('poller_module_throttle.enable', false);
    }

    /**
     * Return the configured throttle interval in seconds for `$module`, or `0` if not throttled.
     */
    public static function intervalFor(string $module): int
    {
        if ($module === '' || $module === 'core') {
            return 0;
        }

        $configured = LibrenmsConfig::get('poller_module_throttle.intervals', self::DEFAULT_INTERVALS);
        if (! is_array($configured)) {
            return 0;
        }

        if (! array_key_exists($module, $configured)) {
            return 0;
        }

        return max(0, (int) $configured[$module]);
    }

    /**
     * Determine whether `$module` can be skipped on `$deviceId` for this cycle.
     *
     * Always fail-open (returns `false`) when disabled, manually requested, unconfigured,
     * invalidated by an event-driven refresh trigger, or when Redis is unreachable.
     */
    public static function shouldSkip(int $deviceId, string $module, bool $isManual = false, ?int $now = null): bool
    {
        if ($deviceId <= 0 || $isManual || ! self::isEnabled()) {
            return false;
        }

        $interval = self::intervalFor($module);
        if ($interval <= 0) {
            return false;
        }

        $nowTs = $now !== null ? (float) $now : self::now();
        $prefix = self::redisPrefix();

        try {
            $lastTs = self::readTimestampOrThrow("{$prefix}:device:{$deviceId}:{$module}", 'ts');
            if ($lastTs === null || $lastTs <= 0.0) {
                return false;
            }

            // Event-driven refresh trigger (e.g. device reboot, syslog/trap)
            $forceTs = self::readTimestampOrThrow("{$prefix}:device:{$deviceId}:force", 'ts');
            if ($forceTs !== null && $forceTs > $lastTs) {
                return false;
            }
        } catch (\Throwable $throwable) {
            Log::debug('ModuleThrottle Redis read failed (failing open): ' . $throwable->getMessage());

            return false;
        }

        $age = $nowTs - $lastTs;

        return $age >= 0.0 && $age < $interval;
    }

    /**
     * Record a successful poll timestamp for `$module` on `$deviceId`.
     */
    public static function recordPolled(int $deviceId, string $module, ?float $timestamp = null): void
    {
        if ($deviceId <= 0 || ! self::isEnabled()) {
            return;
        }

        $interval = self::intervalFor($module);
        if ($interval <= 0) {
            return;
        }

        $nowStr = $timestamp !== null ? sprintf('%.6f', $timestamp) : sprintf('%.6f', self::now());
        $prefix = self::redisPrefix();
        $ttl = max($interval * 2, 3600);

        self::writeHashField("{$prefix}:device:{$deviceId}:{$module}", 'ts', $nowStr, $ttl);
    }

    /**
     * Force all throttled modules on `$deviceId` to re-poll on the very next cycle
     * (e.g. after a device reboot, interface table change, or real-time syslog/trap event).
     */
    public static function triggerDeviceRefresh(int $deviceId, ?int $now = null): void
    {
        if ($deviceId <= 0 || ! self::isEnabled()) {
            return;
        }

        $nowStr = $now !== null ? (string) $now : sprintf('%.6f', self::now());
        $prefix = self::redisPrefix();

        self::writeHashField("{$prefix}:device:{$deviceId}:force", 'ts', $nowStr, 86400);
    }

    public static function now(): float
    {
        return self::$clock !== null ? (self::$clock)() : microtime(true);
    }

    /**
     * Test hook to inject fake Redis hash reader/writer and clock closures.
     *
     * @param  (callable(string, string): mixed)|null  $reader
     * @param  (callable(string, string, string, int): void)|null  $writer
     * @param  (callable(): float)|null  $clock
     */
    public static function setTestHooks(?callable $reader = null, ?callable $writer = null, ?callable $clock = null): void
    {
        self::$redisHashReader = $reader;
        self::$redisHashWriter = $writer;
        self::$clock = $clock;
    }

    private static function redisPrefix(): string
    {
        $prefix = trim((string) LibrenmsConfig::get('poller_module_throttle.redis_prefix', 'librenms:module_throttle'));

        return rtrim($prefix !== '' ? $prefix : 'librenms:module_throttle', ':');
    }

    private static function readTimestampOrThrow(string $key, string $field): ?float
    {
        $raw = self::$redisHashReader !== null
            ? (self::$redisHashReader)($key, $field)
            : Redis::connection()->hGet($key, $field);

        if (in_array($raw, [null, false, ''], true)) {
            return null;
        }

        if (is_numeric($raw)) {
            return (float) $raw;
        }

        return null;
    }

    private static function writeHashField(string $key, string $field, string $value, int $ttl): void
    {
        try {
            if (self::$redisHashWriter !== null) {
                (self::$redisHashWriter)($key, $field, $value, $ttl);

                return;
            }

            $conn = Redis::connection();
            $conn->hSet($key, $field, $value);
            $conn->expire($key, $ttl);
        } catch (\Throwable $throwable) {
            Log::debug('ModuleThrottle Redis write failed: ' . $throwable->getMessage());
        }
    }
}
