<?php

declare(strict_types=1);

namespace App\Console\Commands;

use App\Console\LnmsCommand;
use App\Facades\LibrenmsConfig;
use App\Models\Device;
use App\Models\PollerCluster;
use Illuminate\Database\Eloquent\Builder;
use Illuminate\Support\Facades\Redis;
use LibreNMS\Enum\AddressFamily;
use LibreNMS\Polling\AsyncIcmpPinger;
use LibreNMS\Polling\Method\Methods\IcmpPollingMethod;
use Symfony\Component\Console\Input\InputOption;

class FastPingRun extends LnmsCommand
{
    private const int DNS_CACHE_TTL_SEC = 300;
    private const int DNS_NEGATIVE_CACHE_TTL_SEC = 300;
    private const int DNS_CACHE_JITTER_SEC = 120;
    private const int MAX_STALE_DNS_AGE_SEC = 1800;
    private const int MAX_DNS_LOOKUPS_PER_SWEEP = 250;
    private const float MAX_DNS_WALL_TIME_SEC = 4.0;
    private const int DNS_CACHE_MAX_ENTRIES = 50_000;
    private const int REDIS_PIPELINE_CHUNK = 500;

    private const string INVALIDATE_OWNED_LUA = "if redis.call('HGET', KEYS[1], 'writer') == ARGV[1] and tonumber(redis.call('HGET', KEYS[1], 'gen') or '0') < tonumber(ARGV[2]) then return redis.call('DEL', KEYS[1]) end return 0";

    /** @var array<string, array{ip: string, expires: float}> */
    private static array $dnsCache = [];

    private static int $lastDeferredDnsCount = 0;

    /** @var (callable(list<array{device_id:int, hostname:string, ip:string}>, int, int, int): list<array{device_id:int, hostname:string, ip:string, xmt:int, rcv:int, duplicates:int, up:bool, unknown:bool, min_ms:float, avg_ms:float, max_ms:float, jitter_ms:float, loss_pct:float}>)|null */
    private static $sweepHook;

    /** @var (callable(list<array{key:string, fields:array<string, string>}>, list<string>, int, string, int): array{published:int, invalidated:int, failed:int})|null */
    private static $redisSyncHook;

    /** @var (callable(list<int>): list<array{device_id:int, hostname:string, ip:string}>)|null */
    private static $targetLoaderHook;

    private static ?string $testWriterId = null;

    private static int $testGeneration = 0;

    private bool $running = true;
    private bool $signalReceived = false;

    protected $name = 'fast-ping:run';

    protected $description = 'Run the high-frequency pure-PHP async ICMP ping engine using Eloquent Device::canPing() and Laravel Redis';

    public function __construct()
    {
        parent::__construct();
        $this->addOption('interval', 'i', InputOption::VALUE_REQUIRED, 'Sweep interval in seconds (defaults to fast_ping.interval_secs)');
        $this->addOption('count', 'c', InputOption::VALUE_REQUIRED, 'ICMP echo probes per device (defaults to fast_ping.count)');
        $this->addOption('timeout-ms', 't', InputOption::VALUE_REQUIRED, 'ICMP reply timeout in milliseconds (defaults to fast_ping.timeout_ms)');
        $this->addOption('inter-round-ms', null, InputOption::VALUE_REQUIRED, 'Delay between burst probes in milliseconds (defaults to fast_ping.inter_round_delay_ms)');
        $this->addOption('poller-group', 'g', InputOption::VALUE_REQUIRED, 'Comma-separated poller group IDs');
        $this->addOption('once', null, InputOption::VALUE_NONE, 'Run a single ICMP sweep and exit');
    }

    public function handle(): int
    {
        $interval = max(1, (int) ($this->option('interval') ?? LibrenmsConfig::get('fast_ping.interval_secs', 15)));
        $count = max(1, (int) ($this->option('count') ?? LibrenmsConfig::get('fast_ping.count', 3)));
        $timeoutMs = max(100, (int) ($this->option('timeout-ms') ?? LibrenmsConfig::get('fast_ping.timeout_ms', 1000)));
        $interRoundMs = max(0, (int) ($this->option('inter-round-ms') ?? LibrenmsConfig::get('fast_ping.inter_round_delay_ms', 50)));
        $runOnce = (bool) $this->option('once');
        $cliPollerGroup = $this->option('poller-group');
        $pollerGroups = [];
        if ($cliPollerGroup !== null) {
            try {
                $pollerGroups = self::resolvePollerGroups($cliPollerGroup);
            } catch (\InvalidArgumentException $invalidArgumentException) {
                $this->error($invalidArgumentException->getMessage());

                return self::INVALID;
            }
        }

        $redisPrefix = trim((string) LibrenmsConfig::get('fast_ping.redis_prefix', 'librenms:fastping'), ':');
        if ($redisPrefix === '') {
            $redisPrefix = 'librenms:fastping';
        }
        $redisTtl = max(30, (int) LibrenmsConfig::get('fast_ping.stale_seconds', 45));

        $pinger = new AsyncIcmpPinger();
        $writerId = self::$testWriterId ?? bin2hex(random_bytes(8));
        $generation = self::$testGeneration;

        $this->running = true;
        $this->signalReceived = false;
        if (function_exists('pcntl_async_signals') && function_exists('pcntl_signal')) {
            pcntl_async_signals(true);
            $stop = function (): void {
                $this->running = false;
                $this->signalReceived = true;
            };
            pcntl_signal(SIGTERM, $stop);
            pcntl_signal(SIGINT, $stop);
        }

        $this->info(sprintf('Pure-PHP fast-ping started (interval=%ds, count=%d, timeout=%dms)', $interval, $count, $timeoutMs));

        while ($this->running) {
            $t0 = microtime(true);
            $generation++;
            if (self::$testWriterId !== null) {
                self::$testGeneration = $generation;
            }

            // Refresh DB-derived poller group assignments each cycle unless overridden on CLI
            if ($cliPollerGroup === null) {
                try {
                    $pollerGroups = self::resolvePollerGroups(null);
                } catch (\InvalidArgumentException|\RuntimeException $exception) {
                    $this->error('Failed to resolve poller group assignment (skipping sweep): ' . $exception->getMessage());
                    if ($runOnce) {
                        return self::FAILURE;
                    }
                    $this->sleepUntilNextCycle($t0 + $interval);
                    continue;
                }
            }

            try {
                $targets = self::$targetLoaderHook !== null
                    ? (self::$targetLoaderHook)($pollerGroups)
                    : self::loadPingTargets($pollerGroups);
                if (self::$lastDeferredDnsCount > 0) {
                    $this->warn(sprintf('Deferred %d DNS target(s) due to per-sweep lookup budget', self::$lastDeferredDnsCount));
                }
            } catch (\Throwable $throwable) {
                $this->error('Failed to load ping targets: ' . $throwable->getMessage());
                if ($runOnce) {
                    return self::FAILURE;
                }
                $this->sleepUntilNextCycle($t0 + $interval);
                continue;
            }

            $publishFailed = false;
            if ($targets === []) {
                $elapsed = microtime(true) - $t0;
                $this->line(sprintf('Swept 0 devices (measured=0, up=0, published=0, unknown=0) in %.3fs', $elapsed));
            } else {
                $results = self::$sweepHook !== null
                    ? (self::$sweepHook)($targets, $count, $timeoutMs, $interRoundMs)
                    : $pinger->sweep($targets, $count, $timeoutMs, $interRoundMs);
                $measuredCount = 0;
                $upCount = 0;
                $unknownCount = 0;
                $nowTs = time();
                /** @var list<array{key: string, fields: array<string, string>}> $redisUpdates */
                $redisUpdates = [];
                /** @var list<string> $redisInvalidations */
                $redisInvalidations = [];

                foreach ($results as $r) {
                    $key = "{$redisPrefix}:device:{$r['device_id']}:icmp";
                    if ($r['unknown']) {
                        $unknownCount++;
                        $redisInvalidations[] = $key;
                        continue;
                    }

                    $measuredCount++;
                    if ($r['up']) {
                        $upCount++;
                    }
                    $lossStr = ($r['up'] && $r['loss_pct'] >= 99.5) ? '99' : (string) (int) round($r['loss_pct']);
                    $redisUpdates[] = [
                        'key' => $key,
                        'fields' => [
                            'up' => $r['up'] ? '1' : '0',
                            'ts' => (string) $nowTs,
                            'xmt' => (string) $r['xmt'],
                            'rcv' => (string) $r['rcv'],
                            'duplicates' => (string) $r['duplicates'],
                            'loss_pct' => $lossStr,
                            'min_ms' => sprintf('%.3f', $r['min_ms']),
                            'avg_ms' => sprintf('%.3f', $r['avg_ms']),
                            'max_ms' => sprintf('%.3f', $r['max_ms']),
                            'jitter_ms' => sprintf('%.3f', $r['jitter_ms']),
                            'target' => $r['ip'],
                            'writer' => $writerId,
                            'gen' => (string) $generation,
                        ],
                    ];
                }

                $outcome = self::$redisSyncHook !== null
                    ? (self::$redisSyncHook)($redisUpdates, $redisInvalidations, $redisTtl, $writerId, $generation)
                    : $this->syncSweepToRedis($redisUpdates, $redisInvalidations, $redisTtl, $writerId, $generation);
                $publishFailed = $outcome['failed'] > 0;

                $elapsed = microtime(true) - $t0;
                $this->line(sprintf(
                    'Swept %d devices (measured=%d, up=%d, published=%d, unknown=%d) in %.3fs',
                    count($results),
                    $measuredCount,
                    $upCount,
                    $outcome['published'],
                    $unknownCount,
                    $elapsed
                ));
            }

            if ($runOnce) {
                return $publishFailed ? self::FAILURE : self::SUCCESS;
            }
            // @phpstan-ignore booleanNot.alwaysFalse (mutated asynchronously by POSIX signal handler)
            if (! $this->running) {
                break;
            }

            $this->sleepUntilNextCycle($t0 + $interval);
        }

        if ($this->signalReceived) {
            $this->warn('Shutdown signal received, fast-ping stopped cleanly.');
        }

        return self::SUCCESS;
    }

    private function sleepUntilNextCycle(float $sleepUntil): void
    {
        while ($this->running && microtime(true) < $sleepUntil) {
            $remUs = (int) min(100_000, max(10_000, ($sleepUntil - microtime(true)) * 1_000_000));
            usleep($remUs);
        }
    }

    /**
     * Test hooks for exercising fast-ping:run deterministically without raw ICMP sockets or live Redis.
     *
     * @param  (callable(list<array{device_id:int, hostname:string, ip:string}>, int, int, int): list<array{device_id:int, hostname:string, ip:string, xmt:int, rcv:int, duplicates:int, up:bool, unknown:bool, min_ms:float, avg_ms:float, max_ms:float, jitter_ms:float, loss_pct:float}>)|null  $sweepHook
     * @param  (callable(list<array{key:string, fields:array<string, string>}>, list<string>, int, string, int): array{published:int, invalidated:int, failed:int})|null  $redisSyncHook
     * @param  (callable(list<int>): list<array{device_id:int, hostname:string, ip:string}>)|null  $targetLoaderHook
     */
    public static function setTestHooks(
        ?callable $sweepHook = null,
        ?callable $redisSyncHook = null,
        ?callable $targetLoaderHook = null,
        ?string $writerId = null,
        int $startGeneration = 0,
    ): void {
        self::$sweepHook = $sweepHook;
        self::$redisSyncHook = $redisSyncHook;
        self::$targetLoaderHook = $targetLoaderHook;
        self::$testWriterId = $writerId;
        self::$testGeneration = $startGeneration;
    }

    public static function resetTestHooks(): void
    {
        self::$sweepHook = null;
        self::$redisSyncHook = null;
        self::$targetLoaderHook = null;
        self::$testWriterId = null;
        self::$testGeneration = 0;
    }

    /**
     * Apply sweep updates and writer/generation-guarded invalidations against an in-memory Redis store.
     * Mirrors the exact Lua guard executed on live Redis.
     *
     * @param  array<string, array<string, string>>  $store
     * @param  list<array{key:string, fields:array<string, string>}>  $updates
     * @param  list<string>  $invalidations
     * @return array{published:int, invalidated:int, failed:int}
     */
    public static function applyRedisSyncToArray(array &$store, array $updates, array $invalidations, string $writerId, int $generation): array
    {
        foreach ($updates as $item) {
            $store[$item['key']] = $item['fields'];
        }

        $invalidated = 0;
        foreach ($invalidations as $key) {
            $existing = $store[$key] ?? null;
            if ($existing !== null && ($existing['writer'] ?? null) === $writerId && (int) ($existing['gen'] ?? '0') < $generation) {
                unset($store[$key]);
                $invalidated++;
            }
        }

        return [
            'published' => count($updates),
            'invalidated' => $invalidated,
            'failed' => 0,
        ];
    }

    public static function resetDnsState(): void
    {
        self::$dnsCache = [];
        self::$lastDeferredDnsCount = 0;
    }

    public static function lastDeferredDnsCount(): int
    {
        return self::$lastDeferredDnsCount;
    }

    /**
     * Load pingable IPv4/IPv6 targets using LibreNMS's Eloquent Device::canPing() scope,
     * honoring each device's configured ICMP address-family preference.
     *
     * @param  list<int>  $pollerGroups
     * @return list<array{device_id:int, hostname:string, ip:string}>
     */
    public static function loadPingTargets(array $pollerGroups = []): array
    {
        $devices = Device::query()
            ->canPing()
            ->with('pollingMethods')
            ->when($pollerGroups !== [], static fn (Builder $query): Builder => $query->whereIn('poller_group', $pollerGroups))
            ->select(['device_id', 'hostname', 'overwrite_ip', 'ip'])
            ->get();

        $icmpMethod = new IcmpPollingMethod();
        $rows = [];
        foreach ($devices as $device) {
            $rows[] = [
                'device_id' => (int) $device->device_id,
                'hostname' => (string) $device->hostname,
                'primary_target' => trim($device->pollerTarget(), " \t\n\r\0\x0B[]"),
                'fallback_ip' => trim((string) ($device->ip ?? ''), " \t\n\r\0\x0B[]"),
                'family' => $icmpMethod->resolveAddressFamily($device),
            ];
        }

        return self::resolvePingTargets($rows, microtime(true));
    }

    /**
     * Resolve device targets with fair starvation-free DNS budgeting:
     * 1) Literal IPs and fresh cache hits resolve immediately with zero lookup cost.
     * 2) Cold/uncached hostnames are prioritized ahead of routine TTL refreshes so large fleets
     *    reach 100% initial resolution in ceil(N / MAX_DNS_LOOKUPS_PER_SWEEP) sweeps without tail starvation.
     * 3) Remaining budget refreshes expired entries oldest-expired-first, capping stale address reuse to MAX_STALE_DNS_AGE_SEC.
     *
     * @param  list<array{device_id:int, hostname:string, primary_target:string, fallback_ip:string, family:?AddressFamily}>  $rows
     * @param  (callable(string, ?AddressFamily): string)|null  $dnsResolver
     * @return list<array{device_id:int, hostname:string, ip:string}>
     */
    public static function resolvePingTargets(
        array $rows,
        float $now,
        ?callable $dnsResolver = null,
        int $budget = self::MAX_DNS_LOOKUPS_PER_SWEEP,
        float $maxDnsWallTimeSec = self::MAX_DNS_WALL_TIME_SEC,
    ): array {
        $resolvedByIdx = [];
        /** @var list<array{idx:int, row:array{device_id:int, hostname:string, primary_target:string, fallback_ip:string, family:?AddressFamily}, cache_key:string}> $coldQueue */
        $coldQueue = [];
        /** @var list<array{idx:int, row:array{device_id:int, hostname:string, primary_target:string, fallback_ip:string, family:?AddressFamily}, cache_key:string, expires:float}> $expiredQueue */
        $expiredQueue = [];

        foreach ($rows as $idx => $row) {
            $primary = $row['primary_target'];
            $fallback = $row['fallback_ip'];
            $family = $row['family'];
            if ($primary === '' && $fallback === '') {
                continue;
            }

            if ($primary === '') {
                $ip = self::validateLiteralIp($fallback, $family);
                if ($ip !== '') {
                    $resolvedByIdx[$idx] = ['device_id' => $row['device_id'], 'hostname' => $row['hostname'], 'ip' => $ip];
                }
                continue;
            }

            if (filter_var($primary, FILTER_VALIDATE_IP) !== false) {
                $ip = self::validateLiteralIp($primary, $family);
                if ($ip === '' && $fallback !== '' && $fallback !== $primary) {
                    $ip = self::validateLiteralIp($fallback, $family);
                }
                if ($ip !== '') {
                    $resolvedByIdx[$idx] = ['device_id' => $row['device_id'], 'hostname' => $row['hostname'], 'ip' => $ip];
                }
                continue;
            }

            $cacheKey = ($family instanceof AddressFamily ? $family->value : 'any') . ':' . $primary;
            if (isset(self::$dnsCache[$cacheKey]) && self::$dnsCache[$cacheKey]['expires'] > $now) {
                $ip = self::$dnsCache[$cacheKey]['ip'];
                if ($ip === '' && $fallback !== '') {
                    $ip = self::validateLiteralIp($fallback, $family);
                }
                if ($ip !== '') {
                    $resolvedByIdx[$idx] = ['device_id' => $row['device_id'], 'hostname' => $row['hostname'], 'ip' => $ip];
                }
                continue;
            }

            if (! isset(self::$dnsCache[$cacheKey])) {
                $coldQueue[] = ['idx' => $idx, 'row' => $row, 'cache_key' => $cacheKey];
            } else {
                $expiredQueue[] = [
                    'idx' => $idx,
                    'row' => $row,
                    'cache_key' => $cacheKey,
                    'expires' => self::$dnsCache[$cacheKey]['expires'],
                ];
            }
        }

        $remainingBudget = max(0, $budget);
        $dnsDeadline = $maxDnsWallTimeSec > 0.0 ? (microtime(true) + $maxDnsWallTimeSec) : null;
        $deferred = 0;

        // Pass 1: prioritize cold/uncached hostnames so large fleets converge to 100% resolution
        foreach ($coldQueue as $item) {
            $row = $item['row'];
            $cacheKey = $item['cache_key'];
            $attempted = false;
            $ip = '';

            if (isset(self::$dnsCache[$cacheKey]) && self::$dnsCache[$cacheKey]['expires'] > $now) {
                // Already resolved by an earlier duplicate hostname in this same sweep
                $attempted = true;
                $ip = self::$dnsCache[$cacheKey]['ip'];
            } elseif ($remainingBudget > 0) {
                if ($dnsDeadline !== null && microtime(true) >= $dnsDeadline) {
                    $remainingBudget = 0;
                } else {
                    $remainingBudget--;
                    $attempted = true;
                    $ip = self::lookupAndCacheDns($row['primary_target'], $row['family'], $cacheKey, $now, $dnsResolver);
                }
            }

            if ($ip === '' && $row['fallback_ip'] !== '') {
                $ip = self::validateLiteralIp($row['fallback_ip'], $row['family']);
            }
            if (! $attempted && $ip === '') {
                $deferred++;
            }
            if ($ip !== '') {
                $resolvedByIdx[$item['idx']] = ['device_id' => $row['device_id'], 'hostname' => $row['hostname'], 'ip' => $ip];
            }
        }

        // Pass 2: spend remaining budget refreshing expired cache entries oldest-expired-first
        if ($expiredQueue !== []) {
            usort($expiredQueue, static fn (array $a, array $b): int => ($a['expires'] <=> $b['expires']) ?: ($a['idx'] <=> $b['idx']));
            foreach ($expiredQueue as $item) {
                $row = $item['row'];
                $cacheKey = $item['cache_key'];
                $attempted = false;
                $ip = '';

                if (isset(self::$dnsCache[$cacheKey]) && self::$dnsCache[$cacheKey]['expires'] > $now) {
                    $attempted = true;
                    $ip = self::$dnsCache[$cacheKey]['ip'];
                } elseif ($remainingBudget > 0 && ($dnsDeadline === null || microtime(true) < $dnsDeadline)) {
                    $remainingBudget--;
                    $attempted = true;
                    $ip = self::lookupAndCacheDns($row['primary_target'], $row['family'], $cacheKey, $now, $dnsResolver);
                } else {
                    if ($remainingBudget > 0 && $dnsDeadline !== null) {
                        $remainingBudget = 0;
                    }
                    // Reuse stale cached IP only up to MAX_STALE_DNS_AGE_SEC so obsolete addresses cannot persist indefinitely
                    $entry = self::$dnsCache[$cacheKey] ?? null;
                    $staleAge = $entry !== null ? ($now - $entry['expires']) : (self::MAX_STALE_DNS_AGE_SEC + 1);
                    if ($entry !== null && $entry['ip'] !== '' && $staleAge <= self::MAX_STALE_DNS_AGE_SEC) {
                        $ip = $entry['ip'];
                    }
                }

                if ($ip === '' && $row['fallback_ip'] !== '') {
                    $ip = self::validateLiteralIp($row['fallback_ip'], $row['family']);
                }
                if (! $attempted && $ip === '') {
                    $deferred++;
                }
                if ($ip !== '') {
                    $resolvedByIdx[$item['idx']] = ['device_id' => $row['device_id'], 'hostname' => $row['hostname'], 'ip' => $ip];
                }
            }
        }

        self::$lastDeferredDnsCount = $deferred;
        ksort($resolvedByIdx, SORT_NUMERIC);

        return array_values($resolvedByIdx);
    }

    private static function normalizeIp(string $ip): string
    {
        $bin = @inet_pton($ip);
        if ($bin !== false && strlen($bin) === 16 && str_starts_with($bin, "\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\xff\xff")) {
            $v4 = @inet_ntop(substr($bin, 12, 4));
            if (is_string($v4)) {
                return $v4;
            }
        }

        return $ip;
    }

    private static function validateLiteralIp(string $ip, ?AddressFamily $family): string
    {
        if (filter_var($ip, FILTER_VALIDATE_IP) === false) {
            return '';
        }
        $normalized = self::normalizeIp($ip);
        if ($family === AddressFamily::IPv4 && filter_var($normalized, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4) === false) {
            return '';
        }
        if ($family === AddressFamily::IPv6 && filter_var($normalized, FILTER_VALIDATE_IP, FILTER_FLAG_IPV6) === false) {
            return '';
        }

        return $normalized;
    }

    /**
     * @param  (callable(string, ?AddressFamily): string)|null  $dnsResolver
     */
    private static function lookupAndCacheDns(
        string $rawTarget,
        ?AddressFamily $family,
        string $cacheKey,
        float $now,
        ?callable $dnsResolver = null,
    ): string {
        if ($dnsResolver !== null) {
            $ip = self::validateLiteralIp($dnsResolver($rawTarget, $family), $family);
        } else {
            if ($family === AddressFamily::IPv6) {
                $aaaa = @dns_get_record($rawTarget, DNS_AAAA);
                $candidate = is_array($aaaa) && isset($aaaa[0]['ipv6']) ? (string) $aaaa[0]['ipv6'] : '';
                $ip = self::validateLiteralIp($candidate, AddressFamily::IPv6);
            } elseif ($family === AddressFamily::IPv4) {
                $a = gethostbyname($rawTarget);
                $ip = self::validateLiteralIp($a, AddressFamily::IPv4);
            } else {
                $a = gethostbyname($rawTarget);
                $ip = self::validateLiteralIp($a, AddressFamily::IPv4);
                if ($ip === '') {
                    $aaaa = @dns_get_record($rawTarget, DNS_AAAA);
                    $candidate = is_array($aaaa) && isset($aaaa[0]['ipv6']) ? (string) $aaaa[0]['ipv6'] : '';
                    $ip = self::validateLiteralIp($candidate, AddressFamily::IPv6);
                }
            }
        }

        if (! isset(self::$dnsCache[$cacheKey]) && count(self::$dnsCache) >= self::DNS_CACHE_MAX_ENTRIES) {
            self::evictDnsCache($now);
        }
        $baseTtl = $ip !== '' ? self::DNS_CACHE_TTL_SEC : self::DNS_NEGATIVE_CACHE_TTL_SEC;
        self::$dnsCache[$cacheKey] = [
            'ip' => $ip,
            'expires' => $now + $baseTtl + random_int(0, self::DNS_CACHE_JITTER_SEC),
        ];

        return $ip;
    }

    private static function evictDnsCache(float $now): void
    {
        foreach (self::$dnsCache as $key => $entry) {
            if ($entry['expires'] <= $now) {
                unset(self::$dnsCache[$key]);
            }
        }

        $count = count(self::$dnsCache);
        if ($count < self::DNS_CACHE_MAX_ENTRIES) {
            return;
        }

        $toEvict = max(1, intdiv($count, 10));
        $expiries = [];
        foreach (self::$dnsCache as $key => $entry) {
            $expiries[$key] = $entry['expires'];
        }
        asort($expiries, SORT_NUMERIC);
        $removed = 0;
        foreach (array_keys($expiries) as $key) {
            unset(self::$dnsCache[$key]);
            $removed++;
            if ($removed >= $toEvict) {
                break;
            }
        }
    }

    /**
     * Parse a comma-separated list of non-negative poller group IDs.
     * Blank input returns [] (unrestricted). Malformed tokens throw InvalidArgumentException
     * so restricted nodes never silently widen to all devices.
     *
     * @return list<int>
     */
    public static function parsePollerGroups(string $raw): array
    {
        $trimmed = trim($raw);
        if ($trimmed === '') {
            return [];
        }

        $groups = [];
        foreach (explode(',', $trimmed) as $item) {
            $item = trim($item);
            if ($item === '' || ! ctype_digit($item)) {
                throw new \InvalidArgumentException("Invalid poller group ID '{$item}': expected a non-negative integer");
            }
            $groups[] = (int) $item;
        }
        $groups = array_values(array_unique($groups, SORT_NUMERIC));
        sort($groups, SORT_NUMERIC);

        return $groups;
    }

    /**
     * Resolve poller group IDs from an explicit CLI override, this node's PollerCluster record,
     * or the global distributed_poller_group config when intentionally unset.
     *
     * @return list<int>
     */
    public static function resolvePollerGroups(mixed $option): array
    {
        if ($option !== null) {
            $cliRaw = trim((string) $option);
            if ($cliRaw === '') {
                throw new \InvalidArgumentException('Invalid --poller-group value: expected one or more non-negative integer group IDs');
            }

            return self::parsePollerGroups($cliRaw);
        }

        $nodeId = trim((string) config('librenms.node_id', ''));
        if ($nodeId !== '') {
            try {
                $cluster = PollerCluster::query()->where('node_id', $nodeId)->first();
            } catch (\Throwable $throwable) {
                throw new \RuntimeException('Failed to read poller_cluster assignment: ' . $throwable->getMessage(), 0, $throwable);
            }

            if ($cluster !== null && $cluster->poller_groups !== null) {
                $storedRaw = trim((string) $cluster->poller_groups);
                if ($storedRaw !== '') {
                    return self::parsePollerGroups($storedRaw);
                }
            }
        }

        return self::parsePollerGroups((string) LibrenmsConfig::get('distributed_poller_group', ''));
    }

    /**
     * Publish measured sweep results and conditionally invalidate stale entries owned by this writer.
     *
     * @param  list<array{key: string, fields: array<string, string>}>  $updates
     * @param  list<string>  $invalidations
     * @return array{published: int, invalidated: int, failed: int}
     */
    private function syncSweepToRedis(array $updates, array $invalidations, int $redisTtl, string $writerId, int $generation): array
    {
        if ($updates === [] && $invalidations === []) {
            return ['published' => 0, 'invalidated' => 0, 'failed' => 0];
        }

        $published = 0;
        $invalidated = 0;
        $failed = 0;

        try {
            $redis = Redis::connection();
            $rawClient = method_exists($redis, 'client') ? $redis->client() : null;
        } catch (\Throwable $throwable) {
            $this->error('Redis connection failed: ' . $throwable->getMessage());

            return [
                'published' => 0,
                'invalidated' => 0,
                'failed' => count($updates) + count($invalidations),
            ];
        }

        foreach (array_chunk($updates, self::REDIS_PIPELINE_CHUNK) as $chunk) {
            try {
                $chunkStats = $this->writeRedisChunk($redis, $rawClient, $chunk, $redisTtl);
                $published += $chunkStats['published'];
                $failed += $chunkStats['failed'];
                if ($chunkStats['failed'] > 0) {
                    $this->error(sprintf('Redis publish chunk had %d failed key(s) out of %d', $chunkStats['failed'], count($chunk)));
                }
            } catch (\Throwable $throwable) {
                $failed += count($chunk);
                $this->error('Redis publish chunk failed: ' . $throwable->getMessage());
            }
        }

        foreach ($invalidations as $key) {
            try {
                if ($this->invalidateOwnedKey($redis, $rawClient, $key, $writerId, $generation)) {
                    $invalidated++;
                }
            } catch (\Throwable $throwable) {
                $failed++;
                $this->error('Redis invalidation failed: ' . $throwable->getMessage());
            }
        }

        return [
            'published' => $published,
            'invalidated' => $invalidated,
            'failed' => $failed,
        ];
    }

    /**
     * @param  list<array{key: string, fields: array<string, string>}>  $chunk
     * @return array{published: int, failed: int}
     */
    private function writeRedisChunk(object $redis, mixed $rawClient, array $chunk, int $redisTtl): array
    {
        $published = 0;
        $failed = 0;

        if (is_object($rawClient) && method_exists($rawClient, 'pipeline') && method_exists($rawClient, 'executeRaw')) {
            $isPredisCluster = method_exists($rawClient, 'getConnection')
                && interface_exists(\Predis\Connection\Cluster\ClusterInterface::class)
                && $rawClient->getConnection() instanceof \Predis\Connection\Cluster\ClusterInterface;
            if (! $isPredisCluster && class_exists(\Predis\Command\RawCommand::class)) {
                // Predis pipelined RawCommand (bypasses Laravel REDIS_PREFIX; Pipeline has no executeRaw())
                $replies = $rawClient->pipeline(static function ($pipe) use ($chunk, $redisTtl): void {
                    foreach ($chunk as $item) {
                        $hsetArgs = [$item['key']];
                        foreach ($item['fields'] as $f => $v) {
                            $hsetArgs[] = $f;
                            $hsetArgs[] = $v;
                        }
                        $pipe->executeCommand(new \Predis\Command\RawCommand('HSET', $hsetArgs));
                        $pipe->executeCommand(new \Predis\Command\RawCommand('EXPIRE', [$item['key'], (string) $redisTtl]));
                    }
                });
                if (! is_array($replies)) {
                    return ['published' => 0, 'failed' => count($chunk)];
                }
                foreach (array_keys($chunk) as $i) {
                    $hsetOk = array_key_exists($i * 2, $replies) && self::isRedisWriteOk($replies[$i * 2]);
                    $expOk = array_key_exists($i * 2 + 1, $replies) && self::isRedisExpireOk($replies[$i * 2 + 1]);
                    if ($hsetOk && $expOk) {
                        $published++;
                    } else {
                        $failed++;
                    }
                }
            } else {
                foreach ($chunk as $item) {
                    $hsetArgs = ['HSET', $item['key']];
                    foreach ($item['fields'] as $f => $v) {
                        $hsetArgs[] = $f;
                        $hsetArgs[] = $v;
                    }
                    $hsetErr = false;
                    $hsetReply = $rawClient->executeRaw($hsetArgs, $hsetErr);
                    if (! self::isRedisWriteOk($hsetReply, $hsetErr)) {
                        $failed++;
                        continue;
                    }
                    $expErr = false;
                    $expReply = $rawClient->executeRaw(['EXPIRE', $item['key'], (string) $redisTtl], $expErr);
                    if (! self::isRedisExpireOk($expReply, $expErr)) {
                        $failed++;
                        continue;
                    }
                    $published++;
                }
            }
        } elseif ($rawClient instanceof \Redis) {
            // PhpRedis pipelined write with OPT_PREFIX temporarily cleared
            $origPrefix = $rawClient->getOption(\Redis::OPT_PREFIX);
            try {
                $rawClient->setOption(\Redis::OPT_PREFIX, '');
                $pipe = $rawClient->multi(\Redis::PIPELINE);
                foreach ($chunk as $item) {
                    $pipe->hMset($item['key'], $item['fields']);
                    $pipe->expire($item['key'], $redisTtl);
                }
                $execResult = $pipe->exec();
                if (! is_array($execResult)) {
                    throw new \RuntimeException('PhpRedis pipeline exec() returned false');
                }
                foreach (array_keys($chunk) as $i) {
                    $hsetOk = array_key_exists($i * 2, $execResult) && self::isRedisWriteOk($execResult[$i * 2]);
                    $expOk = array_key_exists($i * 2 + 1, $execResult) && self::isRedisExpireOk($execResult[$i * 2 + 1]);
                    if ($hsetOk && $expOk) {
                        $published++;
                    } else {
                        $failed++;
                    }
                }
            } finally {
                $rawClient->setOption(\Redis::OPT_PREFIX, is_string($origPrefix) ? $origPrefix : '');
            }
        } elseif (is_object($rawClient) && is_a($rawClient, 'RedisCluster')) {
            foreach ($chunk as $item) {
                $args = [$item['key'], 'HSET', $item['key']];
                foreach ($item['fields'] as $f => $v) {
                    $args[] = $f;
                    $args[] = $v;
                }
                $hsetReply = $rawClient->rawcommand(...$args);
                if (! self::isRedisWriteOk($hsetReply)) {
                    $failed++;
                    continue;
                }
                $expReply = $rawClient->rawcommand($item['key'], 'EXPIRE', $item['key'], (string) $redisTtl);
                if (! self::isRedisExpireOk($expReply)) {
                    $failed++;
                    continue;
                }
                $published++;
            }
        } else {
            foreach ($chunk as $item) {
                $hsetReply = $redis->hMset($item['key'], $item['fields']);
                if (! self::isRedisWriteOk($hsetReply)) {
                    $failed++;
                    continue;
                }
                $expReply = $redis->expire($item['key'], $redisTtl);
                if (! self::isRedisExpireOk($expReply)) {
                    $failed++;
                    continue;
                }
                $published++;
            }
        }

        return ['published' => $published, 'failed' => $failed];
    }

    private function invalidateOwnedKey(object $redis, mixed $rawClient, string $key, string $writerId, int $generation): bool
    {
        $genStr = (string) $generation;

        if (is_object($rawClient) && method_exists($rawClient, 'executeRaw')) {
            $rawError = false;
            $reply = $rawClient->executeRaw(['EVAL', self::INVALIDATE_OWNED_LUA, '1', $key, $writerId, $genStr], $rawError);

            return self::parseInvalidationReply($reply, $rawError);
        }

        if ($rawClient instanceof \Redis) {
            $origPrefix = $rawClient->getOption(\Redis::OPT_PREFIX);
            try {
                $rawClient->setOption(\Redis::OPT_PREFIX, '');
                $reply = $rawClient->eval(self::INVALIDATE_OWNED_LUA, [$key, $writerId, $genStr], 1);

                return self::parseInvalidationReply($reply);
            } finally {
                $rawClient->setOption(\Redis::OPT_PREFIX, is_string($origPrefix) ? $origPrefix : '');
            }
        }

        if (is_object($rawClient) && is_a($rawClient, 'RedisCluster')) {
            $reply = $rawClient->rawcommand($key, 'EVAL', self::INVALIDATE_OWNED_LUA, '1', $key, $writerId, $genStr);

            return self::parseInvalidationReply($reply);
        }

        $reply = $redis->eval(self::INVALIDATE_OWNED_LUA, 1, $key, $writerId, $genStr);

        return self::parseInvalidationReply($reply);
    }

    private static function isRedisErrorObject(mixed $reply): bool
    {
        if (! is_object($reply)) {
            return false;
        }
        if (interface_exists(\Predis\Response\ErrorInterface::class) && $reply instanceof \Predis\Response\ErrorInterface) {
            return true;
        }

        return method_exists($reply, 'getErrorType');
    }

    private static function isRedisWriteOk(mixed $reply, bool $rawError = false): bool
    {
        if ($rawError || $reply === false || $reply === null || self::isRedisErrorObject($reply)) {
            return false;
        }
        if ($reply === true || (is_int($reply) && $reply >= 0)) {
            return true;
        }
        if (is_string($reply)) {
            return $reply === 'OK' || ctype_digit($reply);
        }
        if ($reply instanceof \Stringable) {
            return (string) $reply === 'OK';
        }

        return false;
    }

    private static function isRedisExpireOk(mixed $reply, bool $rawError = false): bool
    {
        if ($rawError || $reply === false || $reply === null || self::isRedisErrorObject($reply)) {
            return false;
        }
        if ($reply === true || $reply === 1) {
            return true;
        }
        if (is_string($reply)) {
            return $reply === '1' || $reply === 'OK';
        }
        if ($reply instanceof \Stringable) {
            return (string) $reply === 'OK';
        }

        return false;
    }

    private static function parseInvalidationReply(mixed $reply, bool $rawError = false): bool
    {
        if ($rawError || $reply === false || $reply === null || self::isRedisErrorObject($reply)) {
            $detail = is_string($reply) ? $reply : ($reply instanceof \Stringable ? (string) $reply : get_debug_type($reply));

            throw new \RuntimeException('Redis EVAL invalidation rejected: ' . $detail);
        }
        if (is_int($reply)) {
            return $reply > 0;
        }
        if (is_string($reply) && ctype_digit($reply)) {
            return ((int) $reply) > 0;
        }

        throw new \RuntimeException('Unexpected Redis EVAL invalidation reply: ' . (is_string($reply) ? $reply : get_debug_type($reply)));
    }
}
