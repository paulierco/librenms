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
    private const int MAX_DNS_LOOKUPS_PER_SWEEP = 50;
    private const int VM_WRITE_CHUNK = 5000;
    private const int REDIS_PIPELINE_CHUNK = 500;

    /** @var array<string, array{ip: string, expires: float}> */
    private static array $dnsCache = [];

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
        $pollerGroups = self::resolvePollerGroups($this->option('poller-group'));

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
            try {
                $targets = self::loadPingTargets($pollerGroups);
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
        $now = microtime(true);
        $dnsLookupsThisSweep = 0;
        $targets = [];

        foreach ($devices as $device) {
            $primaryTarget = trim($device->pollerTarget(), " \t\n\r\0\x0B[]");
            $fallbackIp = trim((string) ($device->ip ?? ''), " \t\n\r\0\x0B[]");
            if ($primaryTarget === '' && $fallbackIp === '') {
                continue;
            }
            $family = $icmpMethod->resolveAddressFamily($device);
            $ip = $primaryTarget !== ''
                ? self::resolveTargetIp($primaryTarget, $family, $now, $dnsLookupsThisSweep)
                : '';
            if ($ip === '' && $fallbackIp !== '' && $fallbackIp !== $primaryTarget) {
                $ip = self::resolveTargetIp($fallbackIp, $family, $now, $dnsLookupsThisSweep);
            }
            if ($ip === '') {
                continue;
            }
            $targets[] = [
                'device_id' => (int) $device->device_id,
                'hostname' => (string) $device->hostname,
                'ip' => $ip,
            ];
        }

        return $targets;
    }

    private static function resolveTargetIp(string $rawTarget, ?AddressFamily $family, float $now, int &$dnsLookupsThisSweep): string
    {
        if (filter_var($rawTarget, FILTER_VALIDATE_IP) !== false) {
            if ($family === AddressFamily::IPv4 && filter_var($rawTarget, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4) === false) {
                return '';
            }
            if ($family === AddressFamily::IPv6 && filter_var($rawTarget, FILTER_VALIDATE_IP, FILTER_FLAG_IPV6) === false) {
                return '';
            }

            return $rawTarget;
        }

        $cacheKey = ($family instanceof AddressFamily ? $family->value : 'any') . ':' . $rawTarget;
        if (isset(self::$dnsCache[$cacheKey]) && self::$dnsCache[$cacheKey]['expires'] > $now) {
            return self::$dnsCache[$cacheKey]['ip'];
        }

        // Bound synchronous DNS refreshes per sweep to prevent sweep stalls on large/unhealthy fleets
        if ($dnsLookupsThisSweep >= self::MAX_DNS_LOOKUPS_PER_SWEEP) {
            return self::$dnsCache[$cacheKey]['ip'] ?? '';
        }
        $dnsLookupsThisSweep++;

        $ip = '';
        if ($family === AddressFamily::IPv6) {
            $aaaa = @dns_get_record($rawTarget, DNS_AAAA);
            $ip = is_array($aaaa) && isset($aaaa[0]['ipv6']) ? (string) $aaaa[0]['ipv6'] : '';
        } elseif ($family === AddressFamily::IPv4) {
            $a = gethostbyname($rawTarget);
            $ip = filter_var($a, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4) !== false ? $a : '';
        } else {
            $a = gethostbyname($rawTarget);
            if (filter_var($a, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4) !== false) {
                $ip = $a;
            } else {
                $aaaa = @dns_get_record($rawTarget, DNS_AAAA);
                $ip = is_array($aaaa) && isset($aaaa[0]['ipv6']) ? (string) $aaaa[0]['ipv6'] : '';
            }
        }

        if (count(self::$dnsCache) > 50_000) {
            self::$dnsCache = [];
        }
        $baseTtl = $ip !== '' ? self::DNS_CACHE_TTL_SEC : self::DNS_NEGATIVE_CACHE_TTL_SEC;
        self::$dnsCache[$cacheKey] = [
            'ip' => $ip,
            'expires' => $now + $baseTtl + random_int(0, self::DNS_CACHE_JITTER_SEC),
        ];

        return $ip;
    }

    public static function resolveVictoriaMetricsWriteUrl(): string
    {
        $base = VictoriaMetricsAnalytics::resolveBaseUrl();

        return $base !== '' ? $base . '/write?precision=s' : '';
    }

    /**
     * @return list<int>
     */
    public static function parsePollerGroups(string $raw): array
    {
        $groups = [];
        foreach (explode(',', trim($raw)) as $item) {
            $item = trim($item);
            if ($item !== '' && ctype_digit($item)) {
                $groups[] = (int) $item;
            }
        }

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
