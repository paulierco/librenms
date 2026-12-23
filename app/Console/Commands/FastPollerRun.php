<?php

declare(strict_types=1);

namespace App\Console\Commands;

use App\Console\LnmsCommand;
use App\Facades\LibrenmsConfig;
use LibreNMS\FastPoller\Config;
use LibreNMS\FastPoller\FastPollerRunner;
use LibreNMS\FastPoller\Sinks;
use LibreNMS\Util\FastPoller;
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

        $cliPollerGroup = $this->option('poller-group');
        $cliInterval = $this->option('interval');
        $cliConcurrency = $this->option('concurrency');

        $pollerGroupRaw = (string) ($cliPollerGroup ?? LibrenmsConfig::get('distributed_poller_group', ''));
        try {
            $pollerGroups = self::parsePollerGroups($pollerGroupRaw);
        } catch (\InvalidArgumentException $invalidArgumentException) {
            $this->error($invalidArgumentException->getMessage());

            return self::INVALID;
        }

        $interval = max(5, (int) ($cliInterval ?? LibrenmsConfig::get('fast_poller.snmp_interval_secs', 60)));
        $concurrency = max(1, (int) ($cliConcurrency ?? LibrenmsConfig::get('fast_poller.snmp_concurrency', 256)));

        try {
            $toml = self::renderRuntimeToml(
                pollerGroups: $pollerGroups,
                intervalSecs: $interval,
                concurrency: $concurrency,
                dryRun: $dryRun,
                redactSecrets: $showConfig,
            );
        } catch (\InvalidArgumentException $invalidArgumentException) {
            $this->error($invalidArgumentException->getMessage());

            return self::INVALID;
        }

        if ($showConfig) {
            $this->line($toml);

            return self::SUCCESS;
        }

        $dbCfg = self::resolveActiveDbConfig();
        $pdoOptions = is_array($dbCfg['options'] ?? null) ? $dbCfg['options'] : [];

        $cfg = Config::fromToml($toml);
        $reloadConfig = static function () use ($cliPollerGroup, $cliInterval, $cliConcurrency, $dryRun): Config {
            LibrenmsConfig::reload();
            $pgRaw = (string) ($cliPollerGroup ?? LibrenmsConfig::get('distributed_poller_group', ''));
            $groups = self::parsePollerGroups($pgRaw);
            $iv = max(5, (int) ($cliInterval ?? LibrenmsConfig::get('fast_poller.snmp_interval_secs', 60)));
            $conc = max(1, (int) ($cliConcurrency ?? LibrenmsConfig::get('fast_poller.snmp_concurrency', 256)));

            return Config::fromToml(self::renderRuntimeToml(
                pollerGroups: $groups,
                intervalSecs: $iv,
                concurrency: $conc,
                dryRun: $dryRun,
                redactSecrets: false,
            ));
        };
        if (! $dryRun && ! FastPoller::isEnabled()) {
            $this->warn('fast_poller integration is disabled or coordination is unavailable; standing by until enabled.');
        }
        $exitCode = FastPollerRunner::run(
            $cfg,
            once: $once,
            pdoOptions: $pdoOptions,
            reloadConfigCallback: $reloadConfig,
        );

        return $exitCode === 0 ? self::SUCCESS : self::FAILURE;
    }

    /**
     * Resolve the active Laravel database connection array (falling back to `mysql`).
     *
     * @return array<string, mixed>
     */
    private static function resolveActiveDbConfig(): array
    {
        $defaultConn = (string) config('database.default', 'mysql');
        $dbCfg = (array) config("database.connections.{$defaultConn}", []);

        return $dbCfg !== [] ? $dbCfg : (array) config('database.connections.mysql', []);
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
        $dbCfg = self::resolveActiveDbConfig();
        $rawHost = $dbCfg['write']['host'] ?? $dbCfg['host'] ?? '127.0.0.1';
        if (is_array($rawHost)) {
            $candidates = array_values(array_filter(
                array_map(static fn (mixed $h): string => trim((string) $h), $rawHost),
                static fn (string $h): bool => $h !== ''
            ));
            $rawHost = $candidates[0] ?? '127.0.0.1';
        }
        $dbHost = trim((string) $rawHost, '[]');
        $dbPort = (int) ($dbCfg['write']['port'] ?? $dbCfg['port'] ?? 3306);
        $dbName = (string) ($dbCfg['database'] ?? 'librenms');
        $dbUser = (string) ($dbCfg['write']['username'] ?? $dbCfg['username'] ?? 'librenms');
        $dbPass = (string) ($dbCfg['write']['password'] ?? $dbCfg['password'] ?? '');
        $dbSocket = trim((string) ($dbCfg['unix_socket'] ?? ''));

        $rawDbUrl = trim((string) ($dbCfg['url'] ?? ''));
        if ($rawDbUrl !== '') {
            $parsedDb = parse_url($rawDbUrl);
            if ($parsedDb === false) {
                throw new \InvalidArgumentException('Invalid database URL configured in active Laravel database connection');
            }
            if (isset($parsedDb['host']) && trim((string) $parsedDb['host'], '[]') !== '') {
                $dbHost = trim((string) $parsedDb['host'], '[]');
            }
            if (isset($parsedDb['port'])) {
                $dbPort = (int) $parsedDb['port'];
            }
            if (isset($parsedDb['path']) && ltrim($parsedDb['path'], '/') !== '') {
                $dbName = rawurldecode(ltrim($parsedDb['path'], '/'));
            }
            if (isset($parsedDb['user'])) {
                $dbUser = rawurldecode((string) $parsedDb['user']);
            }
            if (isset($parsedDb['pass'])) {
                $dbPass = rawurldecode((string) $parsedDb['pass']);
            }
            if (isset($parsedDb['query'])) {
                $qp = [];
                parse_str($parsedDb['query'], $qp);
                if (isset($qp['unix_socket']) && is_string($qp['unix_socket']) && trim($qp['unix_socket']) !== '') {
                    $dbSocket = trim($qp['unix_socket']);
                }
            }
        }
        if ($dbHost === '') {
            $dbHost = '127.0.0.1';
        }
        $dbHostFmt = str_contains($dbHost, ':') && ! str_starts_with($dbHost, '[') ? "[{$dbHost}]" : $dbHost;
        $dbUrl = sprintf(
            'mysql://%s:%s@%s:%d/%s%s',
            rawurlencode($dbUser),
            $redactSecrets ? '***' : rawurlencode($dbPass),
            $dbHostFmt,
            $dbPort,
            rawurlencode($dbName),
            $dbSocket !== '' ? '?unix_socket=' . rawurlencode($dbSocket) : ''
        );

        $appKey = $redactSecrets ? '***' : (string) config('app.key', '');

        $redisUrlCfg = trim((string) config('database.redis.default.url', ''));
        $redisUnixSocket = '';
        if ($redisUrlCfg !== '') {
            $parsedRedis = Sinks::parseRedisUrl($redisUrlCfg);
            $redisScheme = $parsedRedis['scheme'];
            $redisHost = $parsedRedis['host'];
            $redisPort = $parsedRedis['port'];
            $redisUser = $parsedRedis['user'] ?? '';
            $redisPass = $parsedRedis['pass'] ?? '';
            $redisDb = $parsedRedis['db'];
            if ($redisScheme === 'unix') {
                $redisUnixSocket = $redisHost;
            }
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
        $redisAuth = ($hasRedisPass || $hasRedisUser)
            ? ($hasRedisUser ? rawurlencode($redisUser) : '') . ':' . ($hasRedisPass ? ($redactSecrets ? '***' : rawurlencode($redisPass)) : '') . '@'
            : '';
        if ($redisEnabled && $redisUnixSocket !== '') {
            $redisUrl = sprintf(
                'unix://%s%s?db=%d',
                $redisAuth,
                '/' . ltrim($redisUnixSocket, '/'),
                $redisDb
            );
        } elseif ($redisEnabled) {
            $redisUrl = sprintf('%s://%s%s:%d/%d', $redisScheme, $redisAuth, $redisHostFmt, $redisPort, $redisDb);
        } else {
            $redisUrl = 'redis://127.0.0.1:6379/0';
        }

        $redisPrefix = trim((string) LibrenmsConfig::get('fast_poller.redis_prefix', 'librenms:fastpoller'), ':');
        $staleSeconds = max(30, (int) LibrenmsConfig::get('fast_poller.stale_seconds', 180));
        $ttlSecs = max($staleSeconds, $intervalSecs + 30);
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

        $hasAltDatastore = LibrenmsConfig::get('influxdb.enable', false)
        || LibrenmsConfig::get('influxdbv2.enable', false)
        || LibrenmsConfig::get('graphite.enable', false)
        || LibrenmsConfig::get('opentsdb.enable', false)
        || LibrenmsConfig::get('prometheus.enable', false)
        || LibrenmsConfig::get('kafka.enable', false);
        // Do not write to RRD, SQL, or Redis when FastPoller integration is disabled, rrdcached is inactive,
        // or an alternate datastore (matching FastPoller::isEnabled()) is enabled.
        $integrationEnabled = (bool) LibrenmsConfig::get('fast_poller.enable', false);
        $requireLease = (bool) LibrenmsConfig::get('distributed_poller', false);
        $canWrite = $integrationEnabled && $rrdcachedEnabled && ! $hasAltDatastore;
        if (! $canWrite) {
            $redisEnabled = false;
            $rrdcachedEnabled = false;
            $writeBack = false;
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
            'integration_enabled = ' . $b($canWrite),
            'require_lease = ' . $b($requireLease),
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
            "ttl_secs = {$ttlSecs}",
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
            'enabled = false',
            'write_url = ""',
            'token = ""',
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
            if ($item === '') {
                continue;
            }
            if (! ctype_digit($item)) {
                throw new \InvalidArgumentException("Invalid poller group ID '{$item}': expected a non-negative integer");
            }
            $groups[] = (int) $item;
        }

        $groups = array_values(array_unique($groups));
        sort($groups);

        return $groups;
    }
}
