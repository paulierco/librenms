<?php

declare(strict_types=1);

namespace App\Console\Commands;

use App\Console\LnmsCommand;
use App\Facades\LibrenmsConfig;
use App\Models\Device;
use App\Models\PollerCluster;
use Illuminate\Database\Eloquent\Builder;
use Illuminate\Support\Facades\Http;
use Illuminate\Support\Facades\Redis;
use LibreNMS\Enum\AddressFamily;
use LibreNMS\Polling\AsyncIcmpPinger;
use LibreNMS\Polling\Method\Methods\IcmpPollingMethod;
use LibreNMS\Util\VictoriaMetricsAnalytics;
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
    private const int VM_WRITE_CHUNK = 5000;
    private const int REDIS_PIPELINE_CHUNK = 500;

    /** @var array<string, array{ip: string, expires: float}> */
    private static array $dnsCache = [];

    private static int $lastDeferredDnsCount = 0;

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
        $writeVm = (bool) LibrenmsConfig::get('fast_ping.write_victoriametrics', false) && (bool) LibrenmsConfig::get('victoriametrics.enable', false);
        $vmWriteUrl = self::resolveVictoriaMetricsWriteUrl();
        $vmToken = (string) LibrenmsConfig::get('victoriametrics.token', '');
        $runOnce = (bool) $this->option('once');
        $cliPollerGroup = $this->option('poller-group');
        try {
            $pollerGroups = self::resolvePollerGroups($cliPollerGroup);
        } catch (\InvalidArgumentException $invalidArgumentException) {
            $this->error($invalidArgumentException->getMessage());

            return self::INVALID;
        }

        $redisPrefix = trim((string) LibrenmsConfig::get('fast_ping.redis_prefix', 'librenms:fastping'), ':');
        if ($redisPrefix === '') {
            $redisPrefix = 'librenms:fastping';
        }
        $redisTtl = max(30, (int) LibrenmsConfig::get('fast_ping.stale_seconds', 45));

        $pinger = new AsyncIcmpPinger();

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
            // Refresh DB-derived poller group assignments each cycle unless overridden on CLI
            if ($cliPollerGroup === null) {
                try {
                    $pollerGroups = self::resolvePollerGroups(null);
                } catch (\InvalidArgumentException $invalidArgumentException) {
                    $this->warn('Invalid stored poller group assignment (skipping sweep): ' . $invalidArgumentException->getMessage());
                    if ($runOnce) {
                        return self::FAILURE;
                    }
                    usleep(1_000_000);
                    continue;
                }
            }
            try {
                $targets = self::loadPingTargets($pollerGroups);
                if (self::$lastDeferredDnsCount > 0) {
                    $this->warn(sprintf('Deferred %d DNS target(s) due to per-sweep lookup budget', self::$lastDeferredDnsCount));
                }
            } catch (\Throwable $throwable) {
                $this->warn('Failed to load ping targets: ' . $throwable->getMessage());
                $targets = [];
            }

            if ($targets !== []) {
                $results = $pinger->sweep($targets, $count, $timeoutMs, $interRoundMs);
                $upCount = 0;
                $nowTs = time();
                $vmLines = [];
                /** @var list<array{key: string, fields: array<string, string>}> $redisUpdates */
                $redisUpdates = [];

                foreach ($results as $r) {
                    if ($r['up']) {
                        $upCount++;
                    }
                    $lossStr = ($r['up'] && $r['loss_pct'] >= 99.5) ? '99' : (string) (int) round($r['loss_pct']);
                    $redisUpdates[] = [
                        'key' => "{$redisPrefix}:device:{$r['device_id']}:icmp",
                        'fields' => [
                            'up' => $r['up'] ? '1' : '0',
                            'ts' => (string) $nowTs,
                            'xmt' => (string) $r['xmt'],
                            'rcv' => (string) $r['rcv'],
                            'duplicates' => (string) ($r['duplicates'] ?? 0),
                            'loss_pct' => $lossStr,
                            'min_ms' => sprintf('%.3f', $r['min_ms']),
                            'avg_ms' => sprintf('%.3f', $r['avg_ms']),
                            'max_ms' => sprintf('%.3f', $r['max_ms']),
                            'jitter_ms' => sprintf('%.3f', $r['jitter_ms']),
                            'target' => $r['ip'],
                        ],
                    ];
                    if ($writeVm) {
                        $vmLines[] = AsyncIcmpPinger::formatVictoriaMetricsLine($r, $nowTs);
                    }
                }

                $this->publishToRedis($redisUpdates, $redisTtl);

                if ($writeVm && $vmLines !== [] && $vmWriteUrl !== '') {
                    $this->publishToVictoriaMetrics($vmWriteUrl, $vmToken, $vmLines);
                }

                $elapsed = microtime(true) - $t0;
                $this->line(sprintf('Swept %d devices (%d up) in %.3fs', count($results), $upCount, $elapsed));
            }

            if ($runOnce || ! $this->isRunning()) {
                break;
            }

            $sleepUntil = $t0 + $interval;
            // @phpstan-ignore booleanAnd.leftAlwaysTrue (mutated asynchronously by POSIX signal handler)
            while ($this->isRunning() && microtime(true) < $sleepUntil) {
                $remUs = (int) min(100_000, max(10_000, ($sleepUntil - microtime(true)) * 1_000_000));
                usleep($remUs);
            }
        }

        if ($this->signalReceived) {
            $this->warn('Shutdown signal received, fast-ping stopped cleanly.');
        }

        return self::SUCCESS;
    }

    private function isRunning(): bool
    {
        return $this->running;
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

    public static function resolveVictoriaMetricsWriteUrl(): string
    {
        $base = VictoriaMetricsAnalytics::resolveBaseUrl();

        return $base !== '' ? $base . '/write?precision=s' : '';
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
     * @return list<int>
     */
    private static function resolvePollerGroups(mixed $option): array
    {
        if (is_string($option) && trim($option) !== '') {
            return self::parsePollerGroups($option);
        }

        $nodeId = trim((string) config('librenms.node_id', ''));
        if ($nodeId !== '') {
            try {
                $cluster = PollerCluster::query()->where('node_id', $nodeId)->first();
                if ($cluster !== null && is_string($cluster->poller_groups) && trim($cluster->poller_groups) !== '') {
                    return self::parsePollerGroups($cluster->poller_groups);
                }
            } catch (\Throwable) {
                // Fall back to config
            }
        }

        return self::parsePollerGroups((string) LibrenmsConfig::get('distributed_poller_group', ''));
    }

    /**
     * @param  list<array{key: string, fields: array<string, string>}>  $updates
     */
    private function publishToRedis(array $updates, int $redisTtl): void
    {
        if ($updates === []) {
            return;
        }

        try {
            $redis = Redis::connection();
            $rawClient = method_exists($redis, 'client') ? $redis->client() : null;

            foreach (array_chunk($updates, self::REDIS_PIPELINE_CHUNK) as $chunk) {
                if (is_object($rawClient) && method_exists($rawClient, 'pipeline') && method_exists($rawClient, 'executeRaw')) {
                    $isPredisCluster = method_exists($rawClient, 'getConnection')
                        && interface_exists(\Predis\Connection\Cluster\ClusterInterface::class)
                        && $rawClient->getConnection() instanceof \Predis\Connection\Cluster\ClusterInterface;
                    if (! $isPredisCluster && class_exists(\Predis\Command\RawCommand::class)) {
                        // Predis pipelined RawCommand (bypasses Laravel REDIS_PREFIX; Pipeline has no executeRaw())
                        $rawClient->pipeline(static function ($pipe) use ($chunk, $redisTtl): void {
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
                    } else {
                        foreach ($chunk as $item) {
                            $hsetArgs = ['HSET', $item['key']];
                            foreach ($item['fields'] as $f => $v) {
                                $hsetArgs[] = $f;
                                $hsetArgs[] = $v;
                            }
                            $rawClient->executeRaw($hsetArgs);
                            $rawClient->executeRaw(['EXPIRE', $item['key'], (string) $redisTtl]);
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
                        $pipe->exec();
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
                        $rawClient->rawcommand(...$args);
                        $rawClient->rawcommand($item['key'], 'EXPIRE', $item['key'], (string) $redisTtl);
                    }
                } else {
                    foreach ($chunk as $item) {
                        $redis->hMset($item['key'], $item['fields']);
                        $redis->expire($item['key'], $redisTtl);
                    }
                }
            }
        } catch (\Throwable $throwable) {
            $this->warn('Redis publish failed: ' . $throwable->getMessage());
        }
    }

    /**
     * @param  list<string>  $vmLines
     */
    private function publishToVictoriaMetrics(string $vmWriteUrl, string $vmToken, array $vmLines): void
    {
        $headers = ['Content-Type' => 'text/plain; charset=utf-8'];
        if ($vmToken !== '') {
            $headers['Authorization'] = 'Bearer ' . $vmToken;
        }

        foreach (array_chunk($vmLines, self::VM_WRITE_CHUNK) as $chunk) {
            $payload = implode("\n", $chunk) . "\n";
            $reqHeaders = $headers;
            $gz = function_exists('gzencode') ? gzencode($payload, 1) : false;
            if ($gz !== false) {
                $reqHeaders['Content-Encoding'] = 'gzip';
                $body = $gz;
            } else {
                $body = $payload;
            }

            try {
                $resp = Http::timeout(5)->withHeaders($reqHeaders)->withBody($body, 'text/plain')->post($vmWriteUrl);
                if ($resp->failed()) {
                    $this->warn(sprintf('VictoriaMetrics SLA publish failed (HTTP %d)', $resp->status()));
                }
            } catch (\Throwable $throwable) {
                $this->warn('VictoriaMetrics SLA publish failed: ' . $throwable->getMessage());
            }
        }
    }
}
