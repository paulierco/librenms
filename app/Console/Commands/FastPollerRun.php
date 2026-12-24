<?php

declare(strict_types=1);

namespace App\Console\Commands;

use App\Console\LnmsCommand;
use App\Facades\LibrenmsConfig;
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

        $runtimeDir = storage_path('framework/cache');
        if (! is_dir($runtimeDir)) {
            @mkdir($runtimeDir, 0750, true);
        }
        $configPath = $runtimeDir . '/fast-poller-runtime-' . getmypid() . '.toml';
        file_put_contents($configPath, $toml);
        @chmod($configPath, 0600);

        $script = base_path('misc/fast-poller-php/librenms-fast-poller.php');
        $subcommand = $once ? 'poll-once' : 'run';
        $cmd = [
            PHP_BINARY,
            '-d', 'opcache.enable_cli=1',
            '-d', 'opcache.jit=tracing',
            '-d', 'opcache.jit_buffer_size=32M',
            $script,
            $subcommand,
            '--config',
            $configPath,
        ];

        $descriptors = [
            0 => STDIN,
            1 => STDOUT,
            2 => STDERR,
        ];

        $proc = proc_open($cmd, $descriptors, $pipes, base_path());
        if (! is_resource($proc)) {
            @unlink($configPath);
            $this->error('Failed to launch misc/fast-poller-php/librenms-fast-poller.php');

            return self::FAILURE;
        }

        if (function_exists('pcntl_async_signals') && function_exists('pcntl_signal')) {
            pcntl_async_signals(true);
            $forward = static function (int $sig) use ($proc): void {
                if (is_resource($proc)) {
                    @proc_terminate($proc, $sig);
                }
            };
            pcntl_signal(SIGTERM, $forward);
            pcntl_signal(SIGINT, $forward);
        }

        try {
            $exitCode = proc_close($proc);
        } finally {
            @unlink($configPath);
        }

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
        $dbHost = (string) config('database.connections.mysql.host', '127.0.0.1');
        if ($dbHost === 'localhost' || $dbHost === '') {
            $dbHost = '127.0.0.1';
        }
        $dbPort = (int) config('database.connections.mysql.port', 3306);
        $dbName = (string) config('database.connections.mysql.database', 'librenms');
        $dbUser = (string) config('database.connections.mysql.username', 'librenms');
        $dbPass = (string) config('database.connections.mysql.password', '');
        $dbUrl = sprintf(
            'mysql://%s:%s@%s:%d/%s',
            rawurlencode($dbUser),
            $redactSecrets ? '***' : rawurlencode($dbPass),
            $dbHost,
            $dbPort,
            $dbName
        );

        $appKey = $redactSecrets ? '***' : (string) config('app.key', '');

        $redisHost = (string) config('database.redis.default.host', '');
        $redisPort = (int) config('database.redis.default.port', 6379);
        $redisPass = (string) config('database.redis.default.password', '');
        $redisDb = (int) config('database.redis.default.database', 0);
        $redisEnabled = $redisHost !== '';
        $redisAuth = ($redisPass !== '' && $redisPass !== 'null')
            ? ':' . ($redactSecrets ? '***' : rawurlencode($redisPass)) . '@'
            : '';
        $redisUrl = $redisEnabled
            ? sprintf('redis://%s%s:%d/%d', $redisAuth, $redisHost, $redisPort, $redisDb)
            : 'redis://127.0.0.1:6379/0';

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
        $vmUrl = rtrim((string) LibrenmsConfig::get('victoriametrics.url', 'http://127.0.0.1:8428'), '/') . '/api/v2/write?precision=s';
        $vmToken = $redactSecrets && (string) LibrenmsConfig::get('victoriametrics.token', '') !== ''
            ? '***'
            : (string) LibrenmsConfig::get('victoriametrics.token', '');

        // Do not publish Redis skip markers when no time-series sink (rrdcached or VictoriaMetrics) is active
        if (! $rrdcachedEnabled && ! $vmEnabled) {
            $redisEnabled = false;
        }

        $pgToml = '[' . implode(', ', $pollerGroups) . ']';
        $b = static fn (bool $v): string => $v ? 'true' : 'false';
        $q = static fn (string $s): string => '"' . str_replace(['\\', '"'], ['\\\\', '\\"'], $s) . '"';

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
            'poll_ports = ' . $b((bool) LibrenmsConfig::get('fast_poller.skip_php_ports', true)),
            'poll_processors = ' . $b((bool) LibrenmsConfig::get('fast_poller.skip_php_processors', true)),
            'poll_mempools = ' . $b((bool) LibrenmsConfig::get('fast_poller.skip_php_mempools', false)),
            'poll_sensors = ' . $b((bool) LibrenmsConfig::get('fast_poller.skip_php_sensors', false)),
            'max_oids_per_get = 20',
            'only_active_ports = true',
            'initial_max_repeaters = 40',
            'min_max_repeaters = 5',
            'max_max_repeaters = 64',
            'min_timeout_ms = 500',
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
