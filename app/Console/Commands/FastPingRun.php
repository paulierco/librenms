<?php

declare(strict_types=1);

namespace App\Console\Commands;

use App\Console\LnmsCommand;
use App\Facades\LibrenmsConfig;
use App\Models\Device;
use Illuminate\Database\Eloquent\Builder;
use Illuminate\Support\Facades\Http;
use Illuminate\Support\Facades\Redis;
use LibreNMS\Polling\AsyncIcmpPinger;
use Symfony\Component\Console\Input\InputOption;

class FastPingRun extends LnmsCommand
{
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
        $runOnce = (bool) $this->option('once');
        $pollerGroups = self::parsePollerGroups((string) ($this->option('poller-group') ?? LibrenmsConfig::get('distributed_poller_group', '')));

        $redisPrefix = trim((string) LibrenmsConfig::get('fast_ping.redis_prefix', 'librenms:fastping'), ':');
        $redisTtl = max(30, (int) LibrenmsConfig::get('fast_ping.stale_seconds', 45));

        $pinger = new AsyncIcmpPinger();

        $running = true;
        if (function_exists('pcntl_async_signals') && function_exists('pcntl_signal')) {
            pcntl_async_signals(true);
            $stop = function () use (&$running): void {
                $running = false;
                $this->warn('Shutdown signal received, stopping fast-ping...');
            };
            pcntl_signal(SIGTERM, $stop);
            pcntl_signal(SIGINT, $stop);
        }

        $this->info(sprintf('Pure-PHP fast-ping started (interval=%ds, count=%d, timeout=%dms)', $interval, $count, $timeoutMs));

        while ($running) {
            $t0 = microtime(true);
            $targets = self::loadPingTargets($pollerGroups);

            if ($targets !== []) {
                $results = $pinger->sweep($targets, $count, $timeoutMs, $interRoundMs);
                $upCount = 0;
                $nowTs = time();
                $vmLines = [];

                try {
                    $redis = Redis::connection();
                    $rawClient = method_exists($redis, 'client') ? $redis->client() : null;
                    foreach ($results as $r) {
                        if ($r['up']) {
                            $upCount++;
                        }
                        $key = "{$redisPrefix}:device:{$r['device_id']}:icmp";
                        $lossStr = ($r['up'] && $r['loss_pct'] >= 99.5) ? '99' : (string) (int) round($r['loss_pct']);
                        $fields = [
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
                        ];
                        if ($writeVm) {
                            $vmLines[] = AsyncIcmpPinger::formatVictoriaMetricsLine($r, $nowTs);
                        }
                        if (is_object($rawClient) && method_exists($rawClient, 'executeRaw')) {
                            $hsetArgs = ['HSET', $key];
                            foreach ($fields as $f => $v) {
                                $hsetArgs[] = $f;
                                $hsetArgs[] = $v;
                            }
                            $rawClient->executeRaw($hsetArgs);
                            $rawClient->executeRaw(['EXPIRE', $key, (string) $redisTtl]);
                        } elseif ($rawClient instanceof \Redis) {
                            $rawClient->rawcommand(
                                'HSET',
                                $key,
                                'up', $fields['up'],
                                'ts', $fields['ts'],
                                'xmt', $fields['xmt'],
                                'rcv', $fields['rcv'],
                                'loss_pct', $fields['loss_pct'],
                                'min_ms', $fields['min_ms'],
                                'avg_ms', $fields['avg_ms'],
                                'max_ms', $fields['max_ms'],
                                'jitter_ms', $fields['jitter_ms'],
                                'target', $fields['target'],
                            );
                            $rawClient->rawcommand('EXPIRE', $key, (string) $redisTtl);
                        } else {
                            $redis->hMset($key, $fields);
                            $redis->expire($key, $redisTtl);
                        }
                    }
                } catch (\Throwable $throwable) {
                    $this->warn('Redis publish failed: ' . $throwable->getMessage());
                }

                if ($writeVm && $vmLines !== [] && $vmWriteUrl !== '') {
                    try {
                        Http::timeout(5)->withBody(implode("\n", $vmLines) . "\n", 'text/plain')->post($vmWriteUrl);
                    } catch (\Throwable $throwable) {
                        $this->warn('VictoriaMetrics SLA publish failed: ' . $throwable->getMessage());
                    }
                }

                $elapsed = microtime(true) - $t0;
                $this->line(sprintf('Swept %d devices (%d up) in %.3fs', count($results), $upCount, $elapsed));
            }

            if ($runOnce) {
                break;
            }

            $sleepSec = max(0.05, $interval - (microtime(true) - $t0));
            usleep((int) ($sleepSec * 1_000_000));
        }

        return self::SUCCESS;
    }

    /**
     * Load pingable IPv4 targets using LibreNMS's Eloquent Device::canPing() scope.
     *
     * @param  list<int>  $pollerGroups
     * @return list<array{device_id:int, hostname:string, ip:string}>
     */
    public static function loadPingTargets(array $pollerGroups = []): array
    {
        $devices = Device::query()
            ->canPing()
            ->when($pollerGroups !== [], static fn (Builder $query): Builder => $query->whereIn('poller_group', $pollerGroups))
            ->select(['device_id', 'hostname', 'overwrite_ip', 'ip'])
            ->get();

        $targets = [];
        foreach ($devices as $device) {
            $rawTarget = trim((string) ($device->overwrite_ip ?: $device->ip ?: $device->hostname));
            if ($rawTarget === '') {
                continue;
            }
            $ip = filter_var($rawTarget, FILTER_VALIDATE_IP) !== false
                ? $rawTarget
                : (gethostbyname($rawTarget) ?: '');
            if (filter_var($ip, FILTER_VALIDATE_IP) === false) {
                $aaaa = @dns_get_record($rawTarget, DNS_AAAA);
                $ip = is_array($aaaa) && isset($aaaa[0]['ipv6']) ? (string) $aaaa[0]['ipv6'] : '';
            }
            if (filter_var($ip, FILTER_VALIDATE_IP) === false) {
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

    public static function resolveVictoriaMetricsWriteUrl(): string
    {
        $host = trim((string) LibrenmsConfig::get('victoriametrics.host', '127.0.0.1'));
        if ($host === '') {
            return '';
        }
        $port = (int) LibrenmsConfig::get('victoriametrics.port', 8428);
        $scheme = str_starts_with($host, 'http://') || str_starts_with($host, 'https://') ? '' : 'http://';
        $base = rtrim($scheme . $host, '/');
        if ($scheme !== '' && ! str_contains($host, ':')) {
            $base .= ':' . $port;
        }

        return $base . '/write?precision=s';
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
}
