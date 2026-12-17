<?php

declare(strict_types=1);

namespace App\Console\Commands;

use App\Console\LnmsCommand;
use App\Facades\LibrenmsConfig;
use App\Models\Device;
use App\Models\PollerCluster;
use App\Models\PollerClusterStat;
use Illuminate\Database\Eloquent\Builder;
use LibreNMS\Dispatcher\MemoryPressureGate;
use LibreNMS\Dispatcher\RedisLock;
use LibreNMS\Dispatcher\WorkerPool;
use LibreNMS\Util\Version;
use Symfony\Component\Console\Input\InputOption;

class DispatcherRun extends LnmsCommand
{
    protected $name = 'dispatcher:run';

    protected $description = 'Run the opt-in Pure-PHP async dispatcher service using Laravel Eloquent and Redis locks';

    public function __construct()
    {
        parent::__construct();
        $this->addOption('workers', 'w', InputOption::VALUE_REQUIRED, 'Maximum concurrent poller workers');
        $this->addOption('poller-group', 'g', InputOption::VALUE_REQUIRED, 'Comma-separated poller group IDs');
        $this->addOption('interval', 'i', InputOption::VALUE_REQUIRED, 'Polling cycle interval in seconds');
        $this->addOption('timeout', 't', InputOption::VALUE_REQUIRED, 'Per-device poll timeout in seconds');
        $this->addOption('memory-limit-pct', null, InputOption::VALUE_REQUIRED, 'Pause new spawns above this memory %', '85');
        $this->addOption('once', null, InputOption::VALUE_NONE, 'Run a single dispatch cycle and exit');
        $this->addOption('dry-run', null, InputOption::VALUE_NONE, 'Log due devices without spawning pollers');
    }

    public function handle(): int
    {
        $maxWorkers = max(1, (int) ($this->option('workers') ?? LibrenmsConfig::get('service_poller_workers', 16)));
        $interval = max(10, (int) ($this->option('interval') ?? LibrenmsConfig::get('service_poller_frequency', 300)));
        $timeout = max(10.0, (float) ($this->option('timeout') ?? max(30, $interval - 10)));
        $memLimitPct = (float) $this->option('memory-limit-pct');
        $runOnce = (bool) $this->option('once');
        $dryRun = (bool) $this->option('dry-run');

        $pollerGroupRaw = (string) ($this->option('poller-group') ?? LibrenmsConfig::get('distributed_poller_group', ''));
        $pollerGroups = self::parsePollerGroups($pollerGroupRaw);

        $lock = RedisLock::fromLaravel();
        $memGate = new MemoryPressureGate($memLimitPct);
        $pool = new WorkerPool($maxWorkers, $memGate);

        $running = true;
        if (function_exists('pcntl_async_signals') && function_exists('pcntl_signal')) {
            pcntl_async_signals(true);
            $shutdown = function () use (&$running, $pool): void {
                $running = false;
                $this->warn('Shutdown signal received, draining workers...');
                $pool->terminateAll();
            };
            pcntl_signal(SIGTERM, $shutdown);
            pcntl_signal(SIGINT, $shutdown);
        }

        $baseDir = base_path();
        $lnmsBin = base_path('lnms');

        $this->info(sprintf(
            'Pure-PHP dispatcher started (workers=%d, interval=%ds, redis=%s, mem_gate=%.0f%%)',
            $maxWorkers,
            $interval,
            $lock->isDistributed() ? 'enabled' : 'local',
            $memLimitPct
        ));

        $lastCycleStart = 0.0;
        $lastHeartbeat = 0.0;
        $nodeId = (string) config('librenms.node_id', gethostname() ?: 'php-dispatcher');
        $pollerName = (string) LibrenmsConfig::get('distributed_poller_name', gethostname() ?: $nodeId);
        /** @var list<int> $queue */
        $queue = [];

        while ($running) {
            $now = microtime(true);

            if (($now - $lastHeartbeat) >= 30.0) {
                $lastHeartbeat = $now;
                $poolStats = $pool->stats();
                self::recordHeartbeat(
                    $nodeId,
                    $pollerName,
                    $pollerGroups,
                    $maxWorkers,
                    $interval,
                    $poolStats['completed'],
                    count($queue),
                );
            }

            if ($queue === [] && ($now - $lastCycleStart) >= $interval) {
                $lastCycleStart = $now;
                $queue = self::fetchDueDeviceIds($pollerGroups);
                $this->line(sprintf('Queued %d devices for polling', count($queue)));
            }

            while ($queue !== [] && $pool->hasCapacity()) {
                $deviceId = array_shift($queue);
                $lockName = "poll:device:{$deviceId}";

                if (! $lock->acquire($lockName, (int) ceil($timeout) + 15)) {
                    continue;
                }

                if ($dryRun) {
                    $this->line("DRY-RUN poll device_id={$deviceId}");
                    $lock->release($lockName);
                    continue;
                }

                $cmd = [PHP_BINARY, $lnmsBin, 'device:poll', (string) $deviceId, '--no-ansi'];
                $spawned = $pool->spawn(
                    "poll:{$deviceId}",
                    $cmd,
                    $timeout,
                    static function () use ($lock, $lockName): void {
                        $lock->release($lockName);
                    },
                    $baseDir
                );

                if (! $spawned) {
                    $lock->release($lockName);
                    array_unshift($queue, $deviceId);
                    break;
                }
            }

            $pool->poll();

            if ($runOnce && $queue === [] && $pool->activeCount() === 0) {
                break;
            }

            usleep(50_000);
        }

        while ($pool->activeCount() > 0) {
            $pool->poll();
            usleep(50_000);
        }

        $stats = $pool->stats();
        $this->info(sprintf(
            'Pure-PHP dispatcher stopped (completed=%d, failed=%d, timed_out=%d)',
            $stats['completed'],
            $stats['failed'],
            $stats['timed_out']
        ));

        return self::SUCCESS;
    }

    /**
     * Fetch enabled device IDs ordered by oldest poll using Eloquent.
     *
     * @param  list<int>  $pollerGroups
     * @return list<int>
     */
    public static function fetchDueDeviceIds(array $pollerGroups = []): array
    {
        /** @var array<int, int|string> $ids */
        $ids = Device::query()
            ->isNotDisabled()
            ->when($pollerGroups !== [], static fn (Builder $query): Builder => $query->whereIn('poller_group', $pollerGroups))
            ->orderBy('last_polled')
            ->pluck('device_id')
            ->all();

        return array_values(array_map(static fn (int|string $id): int => (int) $id, $ids));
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
     * Register or refresh this dispatcher node in `poller_cluster` so it appears in the Web UI (/poller).
     *
     * @param  list<int>  $pollerGroups
     */
    private static function recordHeartbeat(
        string $nodeId,
        string $pollerName,
        array $pollerGroups,
        int $maxWorkers,
        int $interval,
        int $completedDevices,
        int $pendingDevices,
    ): void {
        try {
            $osName = php_uname('s') . ' ' . php_uname('r');
            if (is_readable('/etc/os-release')) {
                $osRelease = @parse_ini_file('/etc/os-release');
                if (is_array($osRelease) && ! empty($osRelease['PRETTY_NAME']) && is_string($osRelease['PRETTY_NAME'])) {
                    $osName = $osRelease['PRETTY_NAME'];
                }
            }

            $node = PollerCluster::query()->firstOrNew(['node_id' => $nodeId]);
            $node->node_id = $nodeId;
            $node->poller_name = $pollerName;
            $node->poller_version = 'php-dispatcher';
            $node->poller_details = [
                'librenms_version' => Version::get()->name(),
                'php_version' => PHP_VERSION,
                'os_version' => $osName,
            ];
            $node->poller_groups = implode(',', $pollerGroups);
            $node->last_report = now();
            $node->master = true;
            $node->poller_enabled = true;
            $node->poller_workers = $maxWorkers;
            $node->poller_frequency = $interval;
            $node->save();

            $stat = PollerClusterStat::query()
                ->where('parent_poller', $node->id)
                ->where('poller_type', 'poller')
                ->first() ?? new PollerClusterStat();
            $stat->parent_poller = (int) $node->id;
            $stat->poller_type = 'poller';
            $stat->workers = $maxWorkers;
            $stat->devices = $completedDevices;
            $stat->depth = $pendingDevices;
            $stat->worker_seconds = 0.0;
            $stat->frequency = $interval;
            $stat->save();
        } catch (\Throwable) {
            // Non-fatal: polling continues even if heartbeat write fails transiently
        }
    }
}
