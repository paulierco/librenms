<?php

declare(strict_types=1);

namespace App\Console\Commands;

use App\Console\LnmsCommand;
use App\Facades\LibrenmsConfig;
use LibreNMS\FastPoller\Config;
use LibreNMS\FastPoller\FastPollerRunner;
use LibreNMS\Util\VictoriaMetricsAnalytics;
use Symfony\Component\Console\Input\InputOption;

class FastPollerRun extends LnmsCommand
{
    protected $name = 'fast-poller:run';

    protected $description = 'Run the Pure-PHP async fast poller configured directly from LibreNMS Settings and .env (no TOML file needed)';

    public function __construct()
    {
        parent::__construct();
        $this->addOption('once', null, InputOption::VALUE_NONE, 'Run a single SNMP polling cycle and exit');
        $this->addOption('dry-run', null, InputOption::VALUE_NONE, 'Poll devices without writing to DB, Redis, rrdcached, or TSDB');
        $this->addOption('poller-group', 'g', InputOption::VALUE_REQUIRED, 'Comma-separated poller group IDs (overrides distributed_poller_group)');
        $this->addOption('concurrency', 'c', InputOption::VALUE_REQUIRED, 'Maximum concurrent SNMP polls in flight');
        $this->addOption('interval', 'i', InputOption::VALUE_REQUIRED, 'SNMP polling interval in seconds');
        $this->addOption('show-config', null, InputOption::VALUE_NONE, 'Print generated runtime configuration (secrets redacted) and exit');
    }

    public function handle(): int
    {
        $once = (bool) $this->option('once');
        $dryRun = (bool) $this->option('dry-run');
        $showConfig = (bool) $this->option('show-config');

        $pollerGroupRaw = (string) ($this->option('poller-group') ?? LibrenmsConfig::get('distributed_poller_group', ''));
        $pollerGroups = self::parsePollerGroups($pollerGroupRaw);

        $interval = max(10, (int) ($this->option('interval') ?? LibrenmsConfig::get('fast_poller.snmp_interval_secs', 60)));
        $concurrency = max(1, (int) ($this->option('concurrency') ?? LibrenmsConfig::get('fast_poller.snmp_concurrency', 256)));

        $toml = self::renderRuntimeToml(
            pollerGroups: $pollerGroups,
            intervalSecs: $interval,
            concurrency: $concurrency,
            dryRun: $dryRun,
            redactSecrets: $showConfig,
        );

        if ($showConfig) {
            $this->line($toml);

            return self::SUCCESS;
        }

        $cfg = Config::fromToml($toml);
        $exitCode = FastPollerRunner::run($cfg, once: $once);

        return $exitCode === 0 ? self::SUCCESS : self::FAILURE;
    }

    /**
     * Build a complete runtime TOML configuration directly from Laravel .env and LibreNMS Settings.
     *
     * @param  list<int>  $pollerGroups
     */
    public static function renderRuntimeToml(
        array $pollerGroups,
        int $intervalSecs,
        int $concurrency,
        bool $dryRun,
        bool $redactSecrets = false,
    ): string {
        $dbHost = trim((string) config('database.connections.mysql.host', '127.0.0.1'));
        if ($dbHost === '') {
            $dbHost = '127.0.0.1';
        }
        $dbHostFmt = str_contains($dbHost, ':') && ! str_starts_with($dbHost, '[') ? "[{$dbHost}]" : $dbHost;
        $dbPort = (int) config('database.connections.mysql.port', 3306);
        $dbName = (string) config('database.connections.mysql.database', 'librenms');
        $dbUser = (string) config('database.connections.mysql.username', 'librenms');
        $dbPass = (string) config('database.connections.mysql.password', '');
        $dbSocket = trim((string) config('database.connections.mysql.unix_socket', ''));
        $dbUrl = sprintf(
            'mysql://%s:%s@%s:%d/%s%s',
            rawurlencode($dbUser),
            $redactSecrets ? '***' : rawurlencode($dbPass),
            $dbHostFmt,
            $dbPort,
            $dbName,
            $dbSocket !== '' ? '?unix_socket=' . rawurlencode($dbSocket) : ''
        );

        $appKey = $redactSecrets ? '***' : (string) config('app.key', '');

        $redisUrlCfg = trim((string) config('database.redis.default.url', ''));
        $redisUnixSocket = '';
        if ($redisUrlCfg !== '') {
            $parsedRedis = parse_url($redisUrlCfg) ?: [];
            $redisScheme = strtolower((string) ($parsedRedis['scheme'] ?? 'redis'));
            $redisHost = trim((string) ($parsedRedis['host'] ?? ''), '[]');
            $redisPort = (int) ($parsedRedis['port'] ?? 6379);
            $redisUser = isset($parsedRedis['user']) ? rawurldecode((string) $parsedRedis['user']) : '';
            $redisPass = isset($parsedRedis['pass']) ? rawurldecode((string) $parsedRedis['pass']) : '';
            $redisDb = isset($parsedRedis['path']) ? (int) ltrim($parsedRedis['path'], '/') : 0;
        } else {
            $rawScheme = strtolower((string) config('database.redis.default.scheme', 'tcp'));
            $redisScheme = ($rawScheme === 'tls' || $rawScheme === 'rediss') ? 'rediss' : 'redis';
            $redisHost = trim((string) config('database.redis.default.host', ''), '[]');
            $redisPort = (int) config('database.redis.default.port', 6379);
            $redisUser = (string) config('database.redis.default.username', '');
            $redisPass = (string) config('database.redis.default.password', '');
            $redisDb = (int) config('database.redis.default.database', 0);
            if ($rawScheme === 'unix' || str_starts_with($redisHost, '/')) {
                $redisUnixSocket = $redisHost;
            }
        }
        $redisEnabled = $redisHost !== '';
        $redisHostFmt = str_contains($redisHost, ':') ? "[{$redisHost}]" : $redisHost;
        $hasRedisPass = $redisPass !== '' && $redisPass !== 'null';
        $hasRedisUser = $redisUser !== '' && $redisUser !== 'null';
        $redisAuth = $hasRedisPass
            ? ($hasRedisUser ? rawurlencode($redisUser) : '') . ':' . ($redactSecrets ? '***' : rawurlencode($redisPass)) . '@'
            : '';
        if ($redisEnabled && $redisUnixSocket !== '') {
            $redisUrl = sprintf(
                'unix://%s%s?db=%d',
                $redisAuth,
                $redisUnixSocket,
                $redisDb
            );
        } elseif ($redisEnabled) {
            $redisUrl = sprintf('%s://%s%s:%d/%d', $redisScheme, $redisAuth, $redisHostFmt, $redisPort, $redisDb);
        } else {
            $redisUrl = 'redis://127.0.0.1:6379/0';
        }

        $redisPrefix = trim((string) LibrenmsConfig::get('fast_poller.redis_prefix', 'librenms:fastpoller'), ':');
        $staleSeconds = max(30, (int) LibrenmsConfig::get('fast_poller.stale_seconds', 180));
        $writeBack = (bool) LibrenmsConfig::get('fast_poller.write_back_enabled', true);
        $metaOnly = (bool) LibrenmsConfig::get('fast_poller.metadata_changes_only', true);
        $rateFlush = max(0, (int) LibrenmsConfig::get('fast_poller.rate_flush_interval_secs', 300));

        $rrdEnabled = (bool) LibrenmsConfig::get('rrd.enable', true);
        $rrdcachedRaw = trim((string) LibrenmsConfig::get('rrdcached', ''));
        $rrdcachedEnabled = $rrdEnabled && $rrdcachedRaw !== '';
        $rrdcachedAddr = str_starts_with($rrdcachedRaw, 'unix:') || str_starts_with($rrdcachedRaw, 'tcp:')
            ? $rrdcachedRaw
            : ($rrdcachedRaw !== '' ? 'tcp:' . $rrdcachedRaw : 'unix:/run/rrdcached/rrdcached.sock');
        $rrdDir = (string) LibrenmsConfig::get('rrd_dir', base_path('rrd'));

        $vmEnabled = (bool) LibrenmsConfig::get('victoriametrics.enable', false);
        $vmUrl = VictoriaMetricsAnalytics::resolveBaseUrl() . '/api/v2/write?precision=s';
        $vmToken = $redactSecrets && (string) LibrenmsConfig::get('victoriametrics.token', '') !== ''
            ? '***'
            : (string) LibrenmsConfig::get('victoriametrics.token', '');

        // Do not publish Redis skip markers when no time-series sink is active OR when local RRD is enabled without rrdcached
        if ((! $rrdcachedEnabled && ! $vmEnabled) || ($rrdEnabled && ! $rrdcachedEnabled)) {
            $redisEnabled = false;
        }

        $pgToml = '[' . implode(', ', $pollerGroups) . ']';
        $b = static fn (bool $v): string => $v ? 'true' : 'false';
        $q = static fn (string $s): string => '"' . str_replace(['\\', '"', "\r", "\n"], ['\\\\', '\\"', '\\r', '\\n'], $s) . '"';

        return implode("\n", [
            '[general]',
            "poller_groups = {$pgToml}",
            'inventory_refresh_secs = 300',
            "snmp_concurrency = {$concurrency}",
            'socket_buffer_bytes = 8388608',
            'skip_snmp_when_icmp_down = true',
            'dry_run = ' . $b($dryRun),
            '',
            '[polling]',
            "snmp_interval_secs = {$intervalSecs}",
            'poll_ports = ' . $b((bool) LibrenmsConfig::get('fast_poller.skip_php_ports', false)),
            'poll_processors = ' . $b((bool) LibrenmsConfig::get('fast_poller.skip_php_processors', false)),
            'poll_mempools = ' . $b((bool) LibrenmsConfig::get('fast_poller.skip_php_mempools', false)),
            'poll_sensors = ' . $b((bool) LibrenmsConfig::get('fast_poller.skip_php_sensors', false)),
            'poll_storage = ' . $b((bool) LibrenmsConfig::get('fast_poller.skip_php_storage', false)),
            'poll_bgp = ' . $b((bool) LibrenmsConfig::get('fast_poller.skip_php_bgp', false)),
            'max_oids_per_get = 20',
            'only_active_ports = true',
            'initial_max_repeaters = 40',
            'min_max_repeaters = 5',
            'max_max_repeaters = 64',
            'min_timeout_ms = 1000',
            'max_timeout_ms = 5000',
            'max_retries = 2',
            '',
            '[database]',
            'url = ' . $q($dbUrl),
            'app_key = ' . $q($appKey),
            'write_back_enabled = ' . $b($writeBack),
            'write_batch_size = 500',
            'metadata_changes_only = ' . $b($metaOnly),
            "rate_flush_interval_secs = {$rateFlush}",
            'emit_eventlog = true',
            '',
            '[redis]',
            'enabled = ' . $b($redisEnabled),
            'url = ' . $q($redisUrl),
            'key_prefix = ' . $q($redisPrefix !== '' ? $redisPrefix : 'librenms:fastpoller'),
            "ttl_secs = {$staleSeconds}",
            '',
            '[rrdcached]',
            'enabled = ' . $b($rrdcachedEnabled),
            'rrd_enabled = ' . $b($rrdEnabled),
            'address = ' . $q($rrdcachedAddr),
            'batch_size = 500',
            'only_existing_files = ' . $b(str_starts_with($rrdcachedAddr, 'unix:')),
            'rrd_dir = ' . $q($rrdDir),
            '',
            '[tsdb]',
            'enabled = ' . $b($vmEnabled),
            'write_url = ' . $q($vmUrl),
            'token = ' . $q($vmToken),
            'batch_lines = 2000',
            'timeout_ms = 10000',
            'gzip = true',
            '',
        ]);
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
