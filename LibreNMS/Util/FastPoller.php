<?php

declare(strict_types=1);

namespace LibreNMS\Util;

use App\Facades\LibrenmsConfig;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Log;
use Illuminate\Support\Facades\Redis;

/**
 * Integration helper for the optional Rust async sidecar poller (`misc/fast-poller`).
 *
 * All hooks are opt-in (disabled by default) and fail-safe: if Redis/DB cannot confirm
 * a fresh sidecar heartbeat within `fast_poller.stale_seconds`, LibreNMS automatically
 * falls back to standard PHP polling.
 */
final class FastPoller
{
    /** @var (callable(string, string): mixed)|null */
    private static $redisHashReader = null;

    /** @var (callable(int): ?int)|null */
    private static $dbPollTimeReader = null;

    public static function isEnabled(): bool
    {
        return (bool) LibrenmsConfig::get('fast_poller.enable', false);
    }

    /**
     * Determine whether the legacy PHP `ports` poller module can safely skip this device
     * because `librenms-fast-poller` has already polled it within `fast_poller.stale_seconds`.
     */
    public static function shouldSkipPhpPorts(int $deviceId, ?int $now = null): bool
    {
        if ($deviceId <= 0) {
            return false;
        }

        if (! self::isEnabled() || ! LibrenmsConfig::get('fast_poller.skip_php_ports', false)) {
            return false;
        }

        $nowTs = $now ?? time();
        $staleSeconds = max(30, (int) LibrenmsConfig::get('fast_poller.stale_seconds', 180));

        if (self::hasFreshRedisModuleHeartbeat($deviceId, 'ports', $staleSeconds, $nowTs)) {
            return true;
        }

        if ((bool) LibrenmsConfig::get('fast_poller.use_db_fallback', false)) {
            $dbTs = self::readLatestPortPollTimeFromDb($deviceId);
            if (self::isFreshTimestamp($dbTs, $staleSeconds, $nowTs)) {
                return true;
            }
        }

        return false;
    }

    /**
     * Determine whether the PHP `processors` poller module can safely skip this device
     * because `librenms-fast-poller` has already polled all numeric CPU OIDs within `stale_seconds`.
     */
    public static function shouldSkipPhpProcessors(int $deviceId, ?int $now = null): bool
    {
        if ($deviceId <= 0 || ! self::isEnabled() || ! LibrenmsConfig::get('fast_poller.skip_php_processors', false)) {
            return false;
        }

        $nowTs = $now ?? time();
        $staleSeconds = max(30, (int) LibrenmsConfig::get('fast_poller.stale_seconds', 180));

        return self::hasFreshRedisModuleHeartbeat($deviceId, 'processors', $staleSeconds, $nowTs);
    }

    /**
     * Determine whether the PHP `mempools` poller module can safely skip this device
     * because `librenms-fast-poller` has already polled all numeric SNMP mempool OIDs within `stale_seconds`.
     */
    public static function shouldSkipPhpMempools(int $deviceId, ?int $now = null): bool
    {
        if ($deviceId <= 0 || ! self::isEnabled() || ! LibrenmsConfig::get('fast_poller.skip_php_mempools', false)) {
            return false;
        }

        $nowTs = $now ?? time();
        $staleSeconds = max(30, (int) LibrenmsConfig::get('fast_poller.stale_seconds', 180));

        return self::hasFreshRedisModuleHeartbeat($deviceId, 'mempools', $staleSeconds, $nowTs);
    }

    private static function hasFreshRedisModuleHeartbeat(int $deviceId, string $module, int $staleSeconds, int $nowTs): bool
    {
        $prefix = trim((string) LibrenmsConfig::get('fast_poller.redis_prefix', 'librenms:fastpoller'), ':');
        if ($prefix === '') {
            $prefix = 'librenms:fastpoller';
        }

        $redisKey = "{$prefix}:device:{$deviceId}:{$module}";
        $redisTs = self::readTimestampFromRedis($redisKey, 'ts');

        return self::isFreshTimestamp($redisTs, $staleSeconds, $nowTs);
    }

    /**
     * Check whether a device is currently marked down by the sidecar's high-frequency ICMP sweep.
     */
    public static function isIcmpDown(int $deviceId, ?int $now = null): bool
    {
        if ($deviceId <= 0 || ! self::isEnabled()) {
            return false;
        }

        $nowTs = $now ?? time();
        $staleSeconds = max(30, (int) LibrenmsConfig::get('fast_poller.stale_seconds', 180));
        $prefix = trim((string) LibrenmsConfig::get('fast_poller.redis_prefix', 'librenms:fastpoller'), ':');
        if ($prefix === '') {
            $prefix = 'librenms:fastpoller';
        }

        $redisKey = "{$prefix}:device:{$deviceId}:icmp";
        $ts = self::readTimestampFromRedis($redisKey, 'ts');
        if (! self::isFreshTimestamp($ts, $staleSeconds, $nowTs)) {
            return false;
        }

        $up = self::readRawRedisHashField($redisKey, 'up');

        return $up === '0' || $up === 0;
    }

    public static function isFreshTimestamp(?int $ts, int $staleSeconds, int $now): bool
    {
        if ($ts === null || $ts <= 0) {
            return false;
        }

        // Allow up to 60s clock skew ahead of local wall clock
        if ($ts > $now + 60) {
            return false;
        }

        return ($now - $ts) <= $staleSeconds;
    }

    /**
     * Test hook for overriding Redis/DB lookups without requiring live services.
     *
     * @param  (callable(string, string): mixed)|null  $redisHashReader
     * @param  (callable(int): ?int)|null  $dbPollTimeReader
     */
    public static function setTestReaders(?callable $redisHashReader, ?callable $dbPollTimeReader = null): void
    {
        self::$redisHashReader = $redisHashReader;
        self::$dbPollTimeReader = $dbPollTimeReader;
    }

    private static function readTimestampFromRedis(string $key, string $field): ?int
    {
        $raw = self::readRawRedisHashField($key, $field);
        if ($raw === null || $raw === false || ! is_numeric($raw)) {
            return null;
        }

        return (int) $raw;
    }

    private static function readRawRedisHashField(string $key, string $field): mixed
    {
        if (self::$redisHashReader !== null) {
            return (self::$redisHashReader)($key, $field);
        }

        try {
            $client = Redis::connection()->client();

            // Bypass Laravel's automatic REDIS_PREFIX so raw keys written by the Rust sidecar match
            if (is_object($client) && method_exists($client, 'executeRaw')) {
                return $client->executeRaw(['HGET', $key, $field]);
            }
            if (is_object($client) && method_exists($client, 'rawCommand')) {
                return $client->rawCommand('HGET', $key, $field);
            }

            return Redis::hGet($key, $field);
        } catch (\Throwable $throwable) {
            Log::debug('FastPoller Redis lookup failed (falling back safely): ' . $throwable->getMessage());

            return null;
        }
    }

    private static function readLatestPortPollTimeFromDb(int $deviceId): ?int
    {
        if (self::$dbPollTimeReader !== null) {
            return (self::$dbPollTimeReader)($deviceId);
        }

        try {
            $val = DB::table('ports')
                ->where('device_id', $deviceId)
                ->where('deleted', 0)
                ->max('poll_time');

            return is_numeric($val) ? (int) $val : null;
        } catch (\Throwable $throwable) {
            Log::debug('FastPoller DB fallback lookup failed: ' . $throwable->getMessage());

            return null;
        }
    }
}
