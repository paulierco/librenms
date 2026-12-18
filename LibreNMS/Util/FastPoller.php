<?php

declare(strict_types=1);

namespace LibreNMS\Util;

use App\Facades\DeviceCache;
use App\Facades\LibrenmsConfig;
use App\Models\Port;
use Illuminate\Support\Facades\Log;
use Illuminate\Support\Facades\Redis;

/**
 * Integration helper for the optional Python async sidecar poller (`misc/fast-poller-py`).
 *
 * All hooks are opt-in (disabled by default) and fail-safe: if Redis/DB cannot confirm
 * a fresh sidecar heartbeat within `fast_poller.stale_seconds`, LibreNMS automatically
 * falls back to standard PHP polling.
 */
final class FastPoller
{
    /** @var (callable(string, string): mixed)|null */
    private static $redisHashReader = null;

    /** @var (callable(string, string, string, int): void)|null */
    private static $redisHashWriter = null;

    /** @var (callable(int): ?int)|null */
    private static $dbPollTimeReader = null;

    public static function isEnabled(): bool
    {
        if (! (bool) LibrenmsConfig::get('fast_poller.enable', false)) {
            return false;
        }

        // When local RRD storage is enabled without rrdcached, FastPoller cannot update RRD files;
        // never skip PHP polling or local RRDs will go stale/blank even if VictoriaMetrics is enabled.
        if ((bool) LibrenmsConfig::get('rrd.enable', true) && trim((string) LibrenmsConfig::get('rrdcached', '')) === '') {
            return false;
        }

        // Never skip PHP polling when a non-RRD/VictoriaMetrics datastore (InfluxDB, Graphite, OpenTSDB, Prometheus, Kafka) is enabled
        return ! (LibrenmsConfig::get('influxdb.enable', false) || LibrenmsConfig::get('influxdbv2.enable', false) || LibrenmsConfig::get('graphite.enable', false) || LibrenmsConfig::get('opentsdb.enable', false) || LibrenmsConfig::get('prometheus.enable', false) || LibrenmsConfig::get('kafka.enable', false));
    }

    /**
     * Determine whether the legacy PHP `ports` poller module can safely skip this device
     * because `librenms-fast-poller` has already polled it within `fast_poller.stale_seconds`.
     *
     * When `$device` is provided, devices with OS-specific port polling scripts (`f5`,
     * `exalink-fusion`, `includes/polling/ports/os/{os}.inc.php`, or `bad_ifXEntry` hardware)
     * never skip PHP ports polling, and a periodic full PHP sync runs every
     * `fast_poller.full_php_ports_interval` seconds (default 3600s) so port discovery, RRD
     * tuning, VLAN/PAgP, and `ports_statistics` stay in sync.
     *
     * @param  array<string, mixed>|null  $device
     */
    public static function shouldSkipPhpPorts(int $deviceId, ?int $now = null, ?array $device = null): bool
    {
        if ($deviceId <= 0) {
            return false;
        }

        if (! self::isEnabled() || ! LibrenmsConfig::get('fast_poller.skip_php_ports', false)) {
            return false;
        }

        if ($device !== null && self::requiresPhpPorts($device)) {
            return false;
        }

        $nowTs = $now ?? time();
        $staleSeconds = max(30, (int) LibrenmsConfig::get('fast_poller.stale_seconds', 180));

        // Periodically allow a full PHP ports poll for discovery, RRD limit tuning, and extended stats
        if ($device !== null) {
            $fullSyncInterval = max(0, (int) LibrenmsConfig::get('fast_poller.full_php_ports_interval', 3600));
            if ($fullSyncInterval > 0 && ! self::hasFreshRedisModuleHeartbeat($deviceId, 'ports_php_sync', $fullSyncInterval, $nowTs)) {
                return false;
            }
        }

        if (self::hasFreshRedisModuleHeartbeat($deviceId, 'ports', $staleSeconds, $nowTs)) {
            return true;
        }

        // Note: DB fallback must never override a recorded Redis failure (`fail_ts`), never run when Redis is
        // unreachable (null `ports_php_sync`), and never self-trigger on PHP's own sync write.
        if ((bool) LibrenmsConfig::get('fast_poller.use_db_fallback', false)) {
            $failTs = self::readTimestampFromRedis(self::redisPrefix() . ":device:{$deviceId}:ports", 'fail_ts');
            if (self::isFreshTimestamp($failTs, $staleSeconds, $nowTs)) {
                return false;
            }
            $phpSyncTs = self::readTimestampFromRedis(self::redisPrefix() . ":device:{$deviceId}:ports_php_sync", 'ts');
            if ($phpSyncTs === null) {
                return false;
            }
            $dbTs = self::readLatestPortPollTimeFromDb($deviceId);
            if ($dbTs !== null && $dbTs > ($phpSyncTs + 5) && self::isFreshTimestamp($dbTs, $staleSeconds, $nowTs)) {
                return true;
            }
        }

        return false;
    }

    /**
     * Record that PHP `ports.inc.php` completed a full port discovery / extended-stats pass so
     * subsequent high-frequency polls can safely defer to the sidecar until the next sync window.
     */
    public static function markPhpPortsSynced(int $deviceId, ?int $now = null): void
    {
        if ($deviceId <= 0 || ! self::isEnabled() || ! LibrenmsConfig::get('fast_poller.skip_php_ports', false)) {
            return;
        }

        $fullSyncInterval = max(0, (int) LibrenmsConfig::get('fast_poller.full_php_ports_interval', 3600));
        $staleSeconds = max(30, (int) LibrenmsConfig::get('fast_poller.stale_seconds', 180));
        $ttl = max($fullSyncInterval, $staleSeconds * 2);

        $prefix = self::redisPrefix();
        $redisKey = "{$prefix}:device:{$deviceId}:ports_php_sync";
        $nowTs = $now ?? time();
        self::writeRawRedisHashField($redisKey, 'ts', (string) $nowTs, $ttl);
    }

    /**
     * Return true when a device requires PHP-only port polling handlers (custom OS scripts,
     * F5/Exalink special walks, or `bad_ifXEntry` hardware workarounds).
     *
     * @param  array<string, mixed>  $device
     */
    public static function requiresPhpPorts(array $device): bool
    {
        $assoc = (string) ($device['port_association_mode'] ?? '');
        if ($assoc === '') {
            $deviceId = (int) ($device['device_id'] ?? 0);
            if ($deviceId > 0) {
                try {
                    $cached = DeviceCache::get($deviceId);
                    if ($cached->exists) {
                        $assoc = (string) $cached->polling()->snmp()->portAssociationMode;
                    }
                } catch (\Throwable) {
                    // Fall back to global setting
                }
            }
            if ($assoc === '') {
                $assoc = (string) LibrenmsConfig::get('default_port_association_mode', 'ifIndex');
            }
        }
        if ($assoc !== '' && $assoc !== '1' && strcasecmp($assoc, 'ifIndex') !== 0) {
            return true;
        }

        $os = (string) ($device['os'] ?? '');
        if ($os === 'f5' || $os === 'exalink-fusion') {
            return true;
        }

        if ($os !== '' && preg_match('/^[A-Za-z0-9_.-]+$/', $os) === 1) {
            $osHandler = dirname(__DIR__, 2) . "/includes/polling/ports/os/{$os}.inc.php";
            if (is_file($osHandler)) {
                return true;
            }

            $hardware = strtolower((string) ($device['hardware'] ?? ''));
            if ($hardware !== '') {
                $badIfX = LibrenmsConfig::get("os.{$os}.bad_ifXEntry", []);
                if (is_array($badIfX)) {
                    foreach ($badIfX as $entry) {
                        if (is_string($entry) && strtolower($entry) === $hardware) {
                            return true;
                        }
                    }
                }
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

    /**
     * Determine whether the PHP `sensors` poller module can safely skip this device
     * because `librenms-fast-poller` has already polled all numeric SNMP sensor OIDs within `stale_seconds`.
     */
    public static function shouldSkipPhpSensors(int $deviceId, ?int $now = null): bool
    {
        if ($deviceId <= 0 || ! self::isEnabled() || ! LibrenmsConfig::get('fast_poller.skip_php_sensors', false)) {
            return false;
        }

        $nowTs = $now ?? time();
        $staleSeconds = max(30, (int) LibrenmsConfig::get('fast_poller.stale_seconds', 180));

        return self::hasFreshRedisModuleHeartbeat($deviceId, 'sensors', $staleSeconds, $nowTs);
    }

    /**
     * Determine whether the PHP `storage` poller module can safely skip this device
     * because `librenms-fast-poller` has already polled all numeric SNMP storage OIDs within `stale_seconds`.
     */
    public static function shouldSkipPhpStorage(int $deviceId, ?int $now = null): bool
    {
        if ($deviceId <= 0 || ! self::isEnabled() || ! LibrenmsConfig::get('fast_poller.skip_php_storage', false)) {
            return false;
        }

        $nowTs = $now ?? time();
        $staleSeconds = max(30, (int) LibrenmsConfig::get('fast_poller.stale_seconds', 180));

        return self::hasFreshRedisModuleHeartbeat($deviceId, 'storage', $staleSeconds, $nowTs);
    }

    /**
     * Determine whether the PHP `bgp-peers` poller module can safely skip this device
     * because `librenms-fast-poller` has already polled all RFC 4273 BGP peer OIDs within `stale_seconds`.
     */
    public static function shouldSkipPhpBgpPeers(int $deviceId, ?int $now = null): bool
    {
        if ($deviceId <= 0 || ! self::isEnabled() || ! LibrenmsConfig::get('fast_poller.skip_php_bgp', false)) {
            return false;
        }

        $nowTs = $now ?? time();
        $staleSeconds = max(30, (int) LibrenmsConfig::get('fast_poller.stale_seconds', 180));

        return self::hasFreshRedisModuleHeartbeat($deviceId, 'bgp-peers', $staleSeconds, $nowTs);
    }

    private static function redisPrefix(): string
    {
        $prefix = trim((string) LibrenmsConfig::get('fast_poller.redis_prefix', 'librenms:fastpoller'), ':');

        return $prefix !== '' ? $prefix : 'librenms:fastpoller';
    }

    private static function hasFreshRedisModuleHeartbeat(int $deviceId, string $module, int $staleSeconds, int $nowTs): bool
    {
        $prefix = self::redisPrefix();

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
     * @param  (callable(string, string, string, int): void)|null  $redisHashWriter
     */
    public static function setTestReaders(
        ?callable $redisHashReader,
        ?callable $dbPollTimeReader = null,
        ?callable $redisHashWriter = null,
    ): void {
        self::$redisHashReader = $redisHashReader;
        self::$dbPollTimeReader = $dbPollTimeReader;
        self::$redisHashWriter = $redisHashWriter;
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

            // Bypass Laravel's automatic REDIS_PREFIX so raw keys written by the sidecar match
            if (is_object($client) && method_exists($client, 'executeRaw')) {
                return $client->executeRaw(['HGET', $key, $field]);
            }
            if (is_object($client) && method_exists($client, 'rawCommand')) {
                // PhpRedis \RedisCluster requires the routing key as the first argument to rawCommand()
                if (is_a($client, 'RedisCluster')) {
                    return $client->rawcommand($key, 'HGET', $key, $field);
                }

                return $client->rawCommand('HGET', $key, $field);
            }

            return Redis::hGet($key, $field);
        } catch (\Throwable $throwable) {
            Log::debug('FastPoller Redis lookup failed (falling back safely): ' . $throwable->getMessage());

            return null;
        }
    }

    private static function writeRawRedisHashField(string $key, string $field, string $value, int $ttlSeconds): void
    {
        if (self::$redisHashWriter !== null) {
            (self::$redisHashWriter)($key, $field, $value, $ttlSeconds);

            return;
        }

        try {
            $client = Redis::connection()->client();
            if (is_object($client) && method_exists($client, 'executeRaw')) {
                $client->executeRaw(['HSET', $key, $field, $value]);
                $client->executeRaw(['EXPIRE', $key, (string) $ttlSeconds]);

                return;
            }
            if (is_object($client) && method_exists($client, 'rawCommand')) {
                if (is_a($client, 'RedisCluster')) {
                    $client->rawcommand($key, 'HSET', $key, $field, $value);
                    $client->rawcommand($key, 'EXPIRE', $key, $ttlSeconds);
                } else {
                    $client->rawCommand('HSET', $key, $field, $value);
                    $client->rawCommand('EXPIRE', $key, $ttlSeconds);
                }

                return;
            }

            Redis::hSet($key, $field, $value);
            Redis::expire($key, $ttlSeconds);
        } catch (\Throwable $throwable) {
            Log::debug('FastPoller Redis sync marker write failed: ' . $throwable->getMessage());
        }
    }

    private static function readLatestPortPollTimeFromDb(int $deviceId): ?int
    {
        if (self::$dbPollTimeReader !== null) {
            return (self::$dbPollTimeReader)($deviceId);
        }

        try {
            $val = Port::query()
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
