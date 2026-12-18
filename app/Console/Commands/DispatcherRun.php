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
use LibreNMS\Dispatcher\PersistentWorkerPool;
use LibreNMS\Dispatcher\RedisLock;
use LibreNMS\Dispatcher\WorkerPool;
use Symfony\Component\Console\Input\InputOption;

class DispatcherRun extends LnmsCommand
{
    protected $name = 'dispatcher:run';

    protected $description = 'Run the Pure-PHP async dispatcher service (polling, discovery, alerting, services, billing, ping, daily)';

    public function __construct()
    {
        parent::__construct();
        $this->addOption('workers', 'w', InputOption::VALUE_REQUIRED, 'Maximum concurrent poller workers');
        $this->addOption('discovery-workers', null, InputOption::VALUE_REQUIRED, 'Maximum concurrent discovery workers');
        $this->addOption('services-workers', null, InputOption::VALUE_REQUIRED, 'Maximum concurrent service-check workers');
        $this->addOption('poller-group', 'g', InputOption::VALUE_REQUIRED, 'Comma-separated poller group IDs');
        $this->addOption('interval', 'i', InputOption::VALUE_REQUIRED, 'Polling cycle interval in seconds');
        $this->addOption('timeout', 't', InputOption::VALUE_REQUIRED, 'Per-device poll timeout in seconds');
        $this->addOption('memory-limit-pct', null, InputOption::VALUE_REQUIRED, 'Pause new spawns above this memory %', '85');
        $this->addOption('once', null, InputOption::VALUE_NONE, 'Run a single poller dispatch cycle and exit');
        $this->addOption('dry-run', null, InputOption::VALUE_NONE, 'Log due jobs without spawning child processes');
        $this->addOption('no-persistent-workers', null, InputOption::VALUE_NONE, 'Spawn a fresh PHP process per device instead of keeping warm OPcache+JIT workers');
    }

    public function handle(): int
    {
        $nodeId = (string) (config('librenms.node_id') ?: (gethostname() ?: 'node'));
        $pollerName = (string) (LibrenmsConfig::get('distributed_poller_name') ?: (gethostname() ?: 'librenms'));

        $nodeConfig = null;
        try {
            $nodeConfig = PollerCluster::query()->where('node_id', $nodeId)->first();
        } catch (\Throwable) {
            // Allow startup/dry-run even if poller_cluster table is unavailable
        }

        $defaultPollerFreq = (int) (LibrenmsConfig::get('service_poller_frequency') ?: LibrenmsConfig::get('rrd.step', 300));
        // Match LibreNMS/service.py schedule_type semantics: 'legacy' defers to service_*_enabled,
        // otherwise require 'dispatcher' (excluding 'cron', 'disabled', 'queue', etc.), with per-node DB override.
        $isTaskEnabled = static function (string $key, mixed $nodeEnabled, bool $serviceDefault): bool {
            $sched = (string) LibrenmsConfig::get("schedule_type.{$key}", 'legacy');
            $globalEnabled = $sched === 'legacy'
                ? (bool) LibrenmsConfig::get("service_{$key}_enabled", $serviceDefault)
                : $sched === 'dispatcher';

            return $nodeEnabled !== null ? (bool) $nodeEnabled : $globalEnabled;
        };

        $pollerEnabled = $isTaskEnabled('poller', $nodeConfig?->poller_enabled, true);
        $pollerWorkers = max(1, (int) ($this->option('workers') ?? $nodeConfig->poller_workers ?? LibrenmsConfig::get('service_poller_workers', 24)));
        $pollerFreq = max(10, (int) ($this->option('interval') ?? $nodeConfig->poller_frequency ?? $defaultPollerFreq));
        $pollerTimeout = max(10.0, (float) ($this->option('timeout') ?? max(30, $pollerFreq - 10)));

        $discoveryEnabled = $isTaskEnabled('discovery', $nodeConfig?->discovery_enabled, true);
        $discoveryWorkers = max(0, (int) ($this->option('discovery-workers') ?? $nodeConfig->discovery_workers ?? LibrenmsConfig::get('service_discovery_workers', 4)));
        $discoveryFreq = max(60, (int) ($nodeConfig->discovery_frequency ?? LibrenmsConfig::get('service_discovery_frequency', 21600)));

        $servicesEnabled = $isTaskEnabled('services', $nodeConfig?->services_enabled, true);
        $servicesWorkers = max(0, (int) ($this->option('services-workers') ?? $nodeConfig->services_workers ?? LibrenmsConfig::get('service_services_workers', 4)));
        $servicesFreq = max(30, (int) ($nodeConfig->services_frequency ?? LibrenmsConfig::get('service_services_frequency', 300)));

        $alertingEnabled = $isTaskEnabled('alerting', $nodeConfig?->alerting_enabled, true);
        $alertingFreq = max(15, (int) ($nodeConfig->alerting_frequency ?? LibrenmsConfig::get('service_alerting_frequency', 60)));

        $billingEnabled = $isTaskEnabled('billing', $nodeConfig?->billing_enabled, true);
        $billingPollFreq = max(60, (int) ($nodeConfig->billing_frequency ?? LibrenmsConfig::get('service_billing_frequency', 300)));
        $billingCalcFreq = max(60, (int) ($nodeConfig->billing_calculate_frequency ?? LibrenmsConfig::get('service_billing_calculate_frequency', 60)));

        $pingEnabled = $isTaskEnabled('ping', $nodeConfig?->ping_enabled, false);
        $pingFreq = max(15, (int) ($nodeConfig->ping_frequency ?? LibrenmsConfig::get('service_ping_frequency', 60)));

        $updateEnabled = (bool) ($nodeConfig->update_enabled ?? LibrenmsConfig::get('service_update_enabled', false));
        $updateFreq = max(3600, (int) ($nodeConfig->update_frequency ?? LibrenmsConfig::get('service_update_frequency', 86400)));

        $memLimitPct = (float) $this->option('memory-limit-pct');
        $runOnce = (bool) $this->option('once');
        $dryRun = (bool) $this->option('dry-run');

        $cliGroupOverride = $this->option('poller-group') !== null;
        $nodeGroupVal = ($nodeConfig !== null && trim((string) $nodeConfig->poller_groups) !== '')
            ? (string) $nodeConfig->poller_groups
            : null;
        $pollerGroupRaw = (string) ($this->option('poller-group') ?? $nodeGroupVal ?? LibrenmsConfig::get('distributed_poller_group', ''));
        $pollerGroups = self::parsePollerGroups($pollerGroupRaw);

        $baseDir = base_path();
        $lnmsBin = base_path('lnms');
        $usePersistent = ! $runOnce && ! (bool) $this->option('no-persistent-workers');
        $requireDistributed = (bool) LibrenmsConfig::get('distributed_poller', false);

        $lock = RedisLock::fromLaravel(requireDistributed: $requireDistributed);
        $memGate = new MemoryPressureGate($memLimitPct);
        $pollerPool = $usePersistent
            ? new PersistentWorkerPool($pollerWorkers, $memGate, $lnmsBin, $baseDir)
            : new WorkerPool($pollerWorkers, $memGate);
        $discoveryPool = new WorkerPool(max(1, $discoveryWorkers), $memGate);
        $servicesPool = new WorkerPool(max(1, $servicesWorkers), $memGate);
        $schedPool = new WorkerPool(6, $memGate);

        $running = true;
        $shutdownRequested = false;
        if (function_exists('pcntl_async_signals') && function_exists('pcntl_signal')) {
            pcntl_async_signals(true);
            // Keep async signal handler strictly re-entrancy-safe (set flags only; terminate outside main loop)
            $shutdown = static function () use (&$running, &$shutdownRequested): void {
                $running = false;
                $shutdownRequested = true;
            };
            pcntl_signal(SIGTERM, $shutdown);
            pcntl_signal(SIGINT, $shutdown);
        }

        $this->info(sprintf(
            'Pure-PHP dispatcher started (poller=%d/%ds [%s], discovery=%d/%ds, services=%d/%ds, alerts=%s, billing=%s, ping=%s, redis=%s, mem_gate=%.0f%%)',
            $pollerEnabled ? $pollerWorkers : 0,
            $pollerFreq,
            $usePersistent ? 'persistent-jit' : 'oneshot',
            $discoveryEnabled ? $discoveryWorkers : 0,
            $discoveryFreq,
            $servicesEnabled ? $servicesWorkers : 0,
            $servicesFreq,
            $alertingEnabled ? "{$alertingFreq}s" : 'off',
            $billingEnabled ? "{$billingPollFreq}s" : 'off',
            $pingEnabled ? "{$pingFreq}s" : 'off',
            $lock->coordinationMode(),
            $memLimitPct
        ));

        $lastPollBucket = -1;
        $lastHealthBucket = -1;
        $lastPollFetchErr = 0.0;
        $onceFetchFailed = false;
        $lastDiscoverStart = 0.0;
        $lastServicesStart = 0.0;
        $lastAlertStart = 0.0;
        $lastBillingPoll = 0.0;
        $lastBillingCalc = 0.0;
        $lastPingStart = 0.0;
        $lastUpdateStart = microtime(true);
        $lastClusterCheckin = 0.0;
        $lastClusterConfigReload = microtime(true);
        $lastRedisReconnect = 0.0;
        $wasMaster = false;
        $cliWorkersOverride = $this->option('workers') !== null;
        $cliIntervalOverride = $this->option('interval') !== null;
        $intervalDevices = ['poller' => 0, 'discovery' => 0, 'services' => 0, 'alerting' => 0, 'billing' => 0, 'ping' => 0];
        $intervalSeconds = ['poller' => 0.0, 'discovery' => 0.0, 'services' => 0.0, 'alerting' => 0.0, 'billing' => 0.0, 'ping' => 0.0];

        /** @var list<int> $pollQueue */
        $pollQueue = [];
        /** @var list<int> $discoverQueue */
        $discoverQueue = [];
        /** @var list<int> $servicesQueue */
        $servicesQueue = [];

        $emitClusterHealth = static function (float $ts, bool $flushStats = true) use (
            &$lastClusterCheckin,
            &$wasMaster,
            &$pollQueue,
            &$discoverQueue,
            &$servicesQueue,
            &$intervalDevices,
            &$intervalSeconds,
            &$pollerWorkers,
            &$pollerFreq,
            $nodeId,
            $pollerName,
            $pollerGroups,
            $cliGroupOverride,
            $lock,
            $pollerEnabled,
            $discoveryEnabled,
            $discoveryWorkers,
            $discoveryFreq,
            $servicesEnabled,
            $servicesWorkers,
            $servicesFreq,
            $alertingEnabled,
            $alertingFreq,
            $billingEnabled,
            $billingPollFreq,
            $pingEnabled,
            $pingFreq,
        ): void {
            $lastClusterCheckin = $ts;
            $statsPayload = $flushStats ? [
                'poller' => ['depth' => count($pollQueue), 'devices' => $intervalDevices['poller'], 'worker_seconds' => $intervalSeconds['poller'], 'workers' => $pollerEnabled ? $pollerWorkers : 0, 'frequency' => $pollerFreq],
                'discovery' => ['depth' => count($discoverQueue), 'devices' => $intervalDevices['discovery'], 'worker_seconds' => $intervalSeconds['discovery'], 'workers' => $discoveryEnabled ? $discoveryWorkers : 0, 'frequency' => $discoveryFreq],
                'services' => ['depth' => count($servicesQueue), 'devices' => $intervalDevices['services'], 'worker_seconds' => $intervalSeconds['services'], 'workers' => $servicesEnabled ? $servicesWorkers : 0, 'frequency' => $servicesFreq],
                'alerting' => ['depth' => 0, 'devices' => $intervalDevices['alerting'], 'worker_seconds' => $intervalSeconds['alerting'], 'workers' => $alertingEnabled ? 1 : 0, 'frequency' => $alertingFreq],
                'billing' => ['depth' => 0, 'devices' => $intervalDevices['billing'], 'worker_seconds' => $intervalSeconds['billing'], 'workers' => $billingEnabled ? 2 : 0, 'frequency' => $billingPollFreq],
                'ping' => ['depth' => 0, 'devices' => $intervalDevices['ping'], 'worker_seconds' => $intervalSeconds['ping'], 'workers' => $pingEnabled ? 1 : 0, 'frequency' => $pingFreq],
            ] : [];
            $wasMaster = self::reportClusterHealth(
                nodeId: $nodeId,
                pollerName: $pollerName,
                pollerGroups: $pollerGroups,
                persistPollerGroups: ! $cliGroupOverride,
                lock: $lock,
                stats: $statsPayload,
                wasMaster: $wasMaster,
            );
            if ($flushStats) {
                foreach (array_keys($intervalDevices) as $k) {
                    $intervalDevices[$k] = 0;
                    $intervalSeconds[$k] = 0.0;
                }
            }
        };

        while ($running) {
            $now = microtime(true);

            // Reconnect Redis with bounded backoff so alert-only / billing-only nodes also recover after a Redis outage
            if ($lock->shouldReconnect() && ($now - $lastRedisReconnect) >= 10.0) {
                $lastRedisReconnect = $now;
                if ($lock->reconnect()) {
                    $this->info('Reconnected to Redis distributed lock backend');
                }
            }

            // 0. Hot-reload PollerCluster settings every 60s so Web UI changes take effect without restarting systemd
            if (! $runOnce && ($now - $lastClusterConfigReload) >= 60.0) {
                $lastClusterConfigReload = $now;
                try {
                    $freshNode = PollerCluster::query()->where('node_id', $nodeId)->first();
                    if ($freshNode !== null) {
                        if (! $cliWorkersOverride && $freshNode->poller_workers !== null) {
                            $newWorkers = max(1, (int) $freshNode->poller_workers);
                            if ($newWorkers !== $pollerWorkers) {
                                $this->info("Hot-reloaded poller_workers: {$pollerWorkers} -> {$newWorkers}");
                                $pollerWorkers = $newWorkers;
                                $pollerPool->setMaxWorkers($pollerWorkers);
                            }
                        }
                        if (! $cliIntervalOverride && $freshNode->poller_frequency !== null) {
                            $newFreq = max(10, (int) $freshNode->poller_frequency);
                            if ($newFreq !== $pollerFreq) {
                                $this->info("Hot-reloaded poller_frequency: {$pollerFreq}s -> {$newFreq}s");
                                $pollerFreq = $newFreq;
                                $pollerTimeout = max(10.0, (float) ($this->option('timeout') ?? max(30, $pollerFreq - 10)));
                                $reconciledBucket = intdiv((int) $now, $pollerFreq) * $pollerFreq;
                                if ($lastPollBucket !== -1) {
                                    $lastPollBucket = $reconciledBucket;
                                }
                                if ($lastHealthBucket !== -1) {
                                    $lastHealthBucket = $reconciledBucket;
                                }
                            }
                        }
                    }
                } catch (\Throwable) {
                    // Keep existing settings if DB is momentarily unavailable
                }
            }

            // 1. Poller queue: wall-clock cycle buckets (matching librenms-service.py)
            // so poll duration never causes 60s cadence drift; per-cycle Redis locks
            // guarantee each device is polled at most once per cycle across all nodes.
            $currentBucket = intdiv((int) $now, $pollerFreq) * $pollerFreq;
            if ($pollerEnabled && ($runOnce ? $lastPollBucket === -1 : $currentBucket !== $lastPollBucket)) {
                // Report end-of-cycle cluster health once per bucket boundary (:00)
                // before queuing the next cycle so Devices Pending reflects real overruns.
                if (! $runOnce && $lastPollBucket !== -1 && $lastHealthBucket !== $currentBucket) {
                    $emitClusterHealth($now, flushStats: true);
                    $lastHealthBucket = $currentBucket;
                }
                if (($now - $lastPollFetchErr) >= 5.0) {
                    try {
                        $pollQueue = self::fetchDueDeviceIds($pollerGroups, 0, orderLongestFirst: ! $runOnce, overdueSeconds: (int) ceil($pollerFreq * 1.5));
                        $lastPollBucket = $currentBucket;
                        $lastPollFetchErr = 0.0;
                        if ($pollQueue !== []) {
                            $this->line(sprintf('Queued %d devices for polling', count($pollQueue)));
                        }
                    } catch (\Throwable $e) {
                        $lastPollFetchErr = $now;
                        $this->warn('Failed to fetch due poll devices (retrying in 5s): ' . $e->getMessage());
                        if ($runOnce) {
                            $onceFetchFailed = true;
                            break;
                        }
                    }
                }
            }

            $this->drainDeviceQueue(
                queue: $pollQueue,
                pool: $pollerPool,
                lock: $lock,
                lockPrefix: $runOnce ? 'poll:device:' : "poll:cycle:{$lastPollBucket}:device:",
                jobPrefix: 'poll:',
                timeout: $pollerTimeout,
                dryRun: $dryRun,
                baseDir: $baseDir,
                buildCmd: static fn (int $id): array => [PHP_BINARY, $lnmsBin, 'device:poll', (string) $id, '--no-ansi'],
                lockTtl: $runOnce ? null : max(20, $pollerFreq + 15),
                releaseOnComplete: $runOnce,
                execLockPrefix: 'poll:exec:device:',
            );

            if (! $runOnce) {
                // 2. Discovery queue: check every 60s for due devices (with per-device cooldown to avoid retry storms)
                $discoverCheckInterval = min(60, $discoveryFreq);
                if ($discoveryEnabled && $discoveryWorkers > 0 && $discoverQueue === [] && ($now - $lastDiscoverStart) >= $discoverCheckInterval) {
                    $lastDiscoverStart = $now;
                    try {
                        $discoverQueue = self::fetchDueDiscoveryDeviceIds($pollerGroups, $discoveryFreq);
                        if ($discoverQueue !== []) {
                            $this->line(sprintf('Queued %d devices for discovery', count($discoverQueue)));
                        }
                    } catch (\Throwable $e) {
                        $this->warn('Failed to fetch due discovery devices: ' . $e->getMessage());
                    }
                }
                if ($discoveryEnabled && $discoveryWorkers > 0) {
                    $this->drainDeviceQueue(
                        queue: $discoverQueue,
                        pool: $discoveryPool,
                        lock: $lock,
                        lockPrefix: 'discover:cooldown:device:',
                        jobPrefix: 'discover:',
                        timeout: 600.0,
                        dryRun: $dryRun,
                        baseDir: $baseDir,
                        buildCmd: static fn (int $id): array => [PHP_BINARY, $lnmsBin, 'device:discover', (string) $id, '--no-ansi'],
                        lockTtl: max(300, min($discoveryFreq, 1800)),
                        releaseOnComplete: false,
                        execLockPrefix: 'discover:exec:device:',
                    );
                }

                // 3. Services checks queue
                if ($servicesEnabled && $servicesWorkers > 0 && $servicesQueue === [] && ($now - $lastServicesStart) >= $servicesFreq) {
                    $lastServicesStart = $now;
                    try {
                        $servicesQueue = self::fetchServiceDeviceIds($pollerGroups);
                    } catch (\Throwable $e) {
                        $this->warn('Failed to fetch service devices: ' . $e->getMessage());
                    }
                }
                if ($servicesEnabled && $servicesWorkers > 0) {
                    $this->drainDeviceQueue(
                        queue: $servicesQueue,
                        pool: $servicesPool,
                        lock: $lock,
                        lockPrefix: 'services:device:',
                        jobPrefix: 'services:',
                        timeout: (float) max(60, $servicesFreq - 10),
                        dryRun: $dryRun,
                        baseDir: $baseDir,
                        buildCmd: static fn (int $id): array => [PHP_BINARY, base_path('check-services.php'), '-h', (string) $id],
                    );
                }

                // 4. Cluster-singleton periodic tasks (pass -f so schedule_type.*=dispatcher executes them)
                if ($alertingEnabled && ($now - $lastAlertStart) >= $alertingFreq) {
                    if ($this->dispatchSingleton($schedPool, $lock, 'alerts:run', max(30, $alertingFreq - 5), [PHP_BINARY, base_path('alerts.php'), '-f'], $dryRun, $baseDir)) {
                        $lastAlertStart = $now;
                    }
                }
                if ($billingEnabled && ($now - $lastBillingPoll) >= $billingPollFreq) {
                    if ($this->dispatchSingleton($schedPool, $lock, 'billing:poll', max(60, $billingPollFreq - 10), [PHP_BINARY, base_path('poll-billing.php'), '-f'], $dryRun, $baseDir)) {
                        $lastBillingPoll = $now;
                    }
                }
                if ($billingEnabled && ($now - $lastBillingCalc) >= $billingCalcFreq) {
                    if ($this->dispatchSingleton($schedPool, $lock, 'billing:calc', max(60, $billingCalcFreq - 10), [PHP_BINARY, base_path('billing-calculate.php'), '-f'], $dryRun, $baseDir)) {
                        $lastBillingCalc = $now;
                    }
                }
                if ($pingEnabled && ($now - $lastPingStart) >= $pingFreq) {
                    $pingCmd = [PHP_BINARY, base_path('ping.php'), '-f'];
                    $pingLock = 'ping:run:' . ($pollerGroups === [] ? 'all' : implode(',', $pollerGroups));
                    if ($pollerGroups !== []) {
                        $pingCmd[] = '-g';
                        $pingCmd[] = implode(',', $pollerGroups);
                    }
                    if ($this->dispatchSingleton($schedPool, $lock, $pingLock, max(20, $pingFreq - 5), $pingCmd, $dryRun, $baseDir)) {
                        $lastPingStart = $now;
                    }
                }
                if ($updateEnabled && ($now - $lastUpdateStart) >= $updateFreq) {
                    if ($this->dispatchSingleton($schedPool, $lock, 'daily:run', 1800, ['/bin/bash', base_path('daily.sh')], $dryRun, $baseDir)) {
                        $lastUpdateStart = $now;
                    }
                }
            }

            foreach ($pollerPool->poll() as $res) {
                $intervalDevices['poller']++;
                $intervalSeconds['poller'] += $res['duration'];
            }
            foreach ($discoveryPool->poll() as $res) {
                $intervalDevices['discovery']++;
                $intervalSeconds['discovery'] += $res['duration'];
            }
            foreach ($servicesPool->poll() as $res) {
                $intervalDevices['services']++;
                $intervalSeconds['services'] += $res['duration'];
            }
            foreach ($schedPool->poll() as $res) {
                $jobType = match (true) {
                    str_starts_with($res['id'], 'alerts:') => 'alerting',
                    str_starts_with($res['id'], 'billing:') => 'billing',
                    str_starts_with($res['id'], 'ping:') => 'ping',
                    default => null,
                };
                if ($jobType !== null) {
                    $intervalDevices[$jobType]++;
                    $intervalSeconds[$jobType] += $res['duration'];
                }
            }

            // Heartbeat < 60s keeps PollerController green; only reset cycle counters on cycle boundaries or non-poller nodes
            $fallbackCheckinSecs = 50.0;
            if (! $runOnce && ($lastClusterCheckin === 0.0 || ($now - $lastClusterCheckin) >= $fallbackCheckinSecs)) {
                $emitClusterHealth($now, flushStats: ! $pollerEnabled || $lastClusterCheckin === 0.0);
            }

            if ($runOnce && $pollQueue === [] && $pollerPool->activeCount() === 0) {
                break;
            }

            usleep(50_000);
        }

        if ($shutdownRequested) {
            $this->warn('Shutdown signal received, draining workers...');
        }
        $pollerPool->terminateAll();
        $discoveryPool->terminateAll();
        $servicesPool->terminateAll();
        $schedPool->terminateAll();

        $shutdownDeadline = microtime(true) + 10.0;
        while (
            microtime(true) < $shutdownDeadline
            && (
                $pollerPool->activeCount() > 0
                || $discoveryPool->activeCount() > 0
                || $servicesPool->activeCount() > 0
                || $schedPool->activeCount() > 0
            )
        ) {
            $pollerPool->poll();
            $discoveryPool->poll();
            $servicesPool->poll();
            $schedPool->poll();
            usleep(50_000);
        }

        $pStats = $pollerPool->stats();
        $dStats = $discoveryPool->stats();
        $sStats = $schedPool->stats();
        $this->info(sprintf(
            'Pure-PHP dispatcher stopped (poll=%d/%d, discover=%d/%d, sched=%d/%d)',
            $pStats['completed'],
            $pStats['failed'],
            $dStats['completed'],
            $dStats['failed'],
            $sStats['completed'],
            $sStats['failed'],
        ));

        return $onceFetchFailed ? self::FAILURE : self::SUCCESS;
    }

    /**
     * @param  list<int>  $queue
     * @param  callable(int): list<string>  $buildCmd
     */
    private function drainDeviceQueue(
        array &$queue,
        WorkerPool|PersistentWorkerPool $pool,
        RedisLock $lock,
        string $lockPrefix,
        string $jobPrefix,
        float $timeout,
        bool $dryRun,
        string $baseDir,
        callable $buildCmd,
        ?int $lockTtl = null,
        bool $releaseOnComplete = true,
        ?string $execLockPrefix = null,
    ): void {
        $effectiveTtl = $lockTtl ?? ((int) ceil($timeout) + 15);
        $execTtl = (int) ceil($timeout) + 15;
        while ($queue !== [] && $pool->hasCapacity()) {
            $deviceId = array_shift($queue);
            $lockName = $lockPrefix . $deviceId;
            $execLockName = $execLockPrefix !== null ? $execLockPrefix . $deviceId : null;

            $status = $lock->acquireStatus($lockName, $effectiveTtl);
            if ($status === RedisLock::STATUS_UNAVAILABLE) {
                array_unshift($queue, $deviceId);
                $lock->reconnect();
                break;
            }
            if ($status !== RedisLock::STATUS_ACQUIRED) {
                continue;
            }

            if ($execLockName !== null) {
                $execStatus = $lock->acquireStatus($execLockName, $execTtl);
                if ($execStatus === RedisLock::STATUS_UNAVAILABLE) {
                    $lock->release($lockName);
                    array_unshift($queue, $deviceId);
                    $lock->reconnect();
                    break;
                }
                if ($execStatus !== RedisLock::STATUS_ACQUIRED) {
                    // Previous cycle's poll is still running for this device; release cycle claim so it isn't overlapped
                    $lock->release($lockName);
                    continue;
                }
            }

            if ($dryRun) {
                $this->line("DRY-RUN {$jobPrefix}{$deviceId}");
                if ($execLockName !== null) {
                    $lock->release($execLockName);
                }
                $lock->release($lockName);
                continue;
            }

            $onComplete = static function () use ($lock, $lockName, $releaseOnComplete, $execLockName): void {
                if ($execLockName !== null) {
                    $lock->release($execLockName);
                }
                if ($releaseOnComplete) {
                    $lock->release($lockName);
                }
            };

            $spawned = $pool instanceof PersistentWorkerPool
                ? $pool->dispatch($jobPrefix . $deviceId, $deviceId, $timeout, $onComplete)
                : $pool->spawn(
                    $jobPrefix . $deviceId,
                    $buildCmd($deviceId),
                    $timeout,
                    $onComplete,
                    $baseDir
                );

            if (! $spawned) {
                if ($execLockName !== null) {
                    $lock->release($execLockName);
                }
                $lock->release($lockName);
                array_unshift($queue, $deviceId);
                break;
            }
        }
    }

    /**
     * @param  list<string>  $cmd
     * @return bool True when the singleton was spawned (or is already held by a peer); false on local capacity/Redis unavailability so the caller retries next tick.
     */
    private function dispatchSingleton(
        WorkerPool $pool,
        RedisLock $lock,
        string $lockName,
        int $ttlSeconds,
        array $cmd,
        bool $dryRun,
        string $baseDir,
    ): bool {
        if (! $pool->hasCapacity()) {
            return false;
        }
        // Add +15s grace buffer so the 5s SIGTERM->SIGKILL timeout window never outlives the Redis lock
        $lockStatus = $lock->acquireStatus($lockName, $ttlSeconds + 15);
        if ($lockStatus === RedisLock::STATUS_UNAVAILABLE) {
            $lock->reconnect();

            return false;
        }
        if ($lockStatus !== RedisLock::STATUS_ACQUIRED) {
            return true;
        }

        if ($dryRun) {
            $this->line("DRY-RUN {$lockName}");
            $lock->release($lockName);

            return true;
        }

        $spawned = $pool->spawn(
            $lockName,
            $cmd,
            (float) $ttlSeconds,
            static function () use ($lock, $lockName): void {
                $lock->release($lockName);
            },
            $baseDir
        );

        if (! $spawned) {
            $lock->release($lockName);

            return false;
        }

        return true;
    }

    /**
     * Fetch enabled device IDs ordered by oldest poll using Eloquent.
     *
     * @param  list<int>  $pollerGroups
     * @return list<int>
     */
    public static function fetchDueDeviceIds(
        array $pollerGroups = [],
        int $minAgeSeconds = 0,
        bool $orderLongestFirst = false,
        int $overdueSeconds = 0,
    ): array {
        $cutoff = $minAgeSeconds > 0 ? now()->subSeconds(max(1, $minAgeSeconds - 5)) : null;
        $overdueCutoff = $overdueSeconds > 0 ? now()->subSeconds($overdueSeconds) : null;

        /** @var array<int, int|string> $ids */
        $ids = Device::query()
            ->where('disabled', 0)
            ->when($pollerGroups !== [], static fn (Builder $query): Builder => $query->whereIn('poller_group', $pollerGroups))
            ->when($cutoff !== null, static fn (Builder $query): Builder => $query->where(static function (Builder $q) use ($cutoff): void {
                $q->whereNull('last_polled')->orWhere('last_polled', '<=', $cutoff);
            }))
            ->when(
                $orderLongestFirst,
                static function (Builder $query) use ($overdueCutoff): Builder {
                    // Prioritize never-polled / overdue devices first so fast devices at the tail never starve under overload
                    if ($overdueCutoff !== null) {
                        $query->orderByRaw('CASE WHEN last_polled IS NULL OR last_polled <= ? THEN 0 ELSE 1 END ASC', [$overdueCutoff->format('Y-m-d H:i:s')]);
                    }

                    return $query->orderByDesc('last_polled_timetaken')->orderBy('last_polled');
                },
                static fn (Builder $query): Builder => $query->orderBy('last_polled'),
            )
            ->pluck('device_id')
            ->all();

        return array_values(array_map(static fn (int|string $id): int => (int) $id, $ids));
    }

    /**
     * Fetch enabled device IDs ordered by oldest discovery using Eloquent.
     *
     * @param  list<int>  $pollerGroups
     * @return list<int>
     */
    public static function fetchDueDiscoveryDeviceIds(array $pollerGroups = [], int $minAgeSeconds = 0): array
    {
        $cutoff = $minAgeSeconds > 0 ? now()->subSeconds(max(1, $minAgeSeconds - 30)) : null;

        /** @var array<int, int|string> $ids */
        $ids = Device::query()
            ->where('disabled', 0)
            ->where(static function (Builder $q): void {
                $q->where('status', 1)->orWhereNull('last_discovered');
            })
            ->when($pollerGroups !== [], static fn (Builder $query): Builder => $query->whereIn('poller_group', $pollerGroups))
            ->when($cutoff !== null, static fn (Builder $query): Builder => $query->where(static function (Builder $q) use ($cutoff): void {
                $q->whereNull('last_discovered')->orWhere('last_discovered', '<=', $cutoff);
            }))
            ->orderBy('last_discovered')
            ->pluck('device_id')
            ->all();

        return array_values(array_map(static fn (int|string $id): int => (int) $id, $ids));
    }

    /**
     * Fetch enabled device IDs that have Nagios/check-services configured using Eloquent.
     *
     * @param  list<int>  $pollerGroups
     * @return list<int>
     */
    public static function fetchServiceDeviceIds(array $pollerGroups = []): array
    {
        /** @var array<int, int|string> $ids */
        $ids = Device::query()
            ->where('disabled', 0)
            ->whereHas('services')
            ->when($pollerGroups !== [], static fn (Builder $query): Builder => $query->whereIn('poller_group', $pollerGroups))
            ->pluck('device_id')
            ->all();

        return array_values(array_map(static fn (int|string $id): int => (int) $id, $ids));
    }

    /**
     * Report dispatcher health & worker stats to LibreNMS Poller Cluster Health UI via Eloquent.
     *
     * @param  list<int>  $pollerGroups
     * @param  array<string, array{depth:int, devices:int, worker_seconds:float, workers:int, frequency:int}>  $stats
     */
    private static function reportClusterHealth(
        string $nodeId,
        string $pollerName,
        array $pollerGroups,
        bool $persistPollerGroups,
        RedisLock $lock,
        array $stats,
        bool $wasMaster = false,
    ): bool {
        $isMaster = false;
        try {
            $isMaster = $wasMaster
                ? ($lock->renew('cluster:master', 120) || $lock->acquire('cluster:master', 120))
                : $lock->acquire('cluster:master', 120);

            $cluster = PollerCluster::query()->firstOrNew(['node_id' => $nodeId]);
            $cluster->node_id = $nodeId;
            $cluster->poller_name = $pollerName;
            $cluster->poller_version = 'dispatcher-php';
            // Preserve all-groups ('') vs explicit group 0 ('0') and never persist one-off CLI overrides
            if (! $cluster->exists && $persistPollerGroups) {
                $cluster->poller_groups = $pollerGroups === [] ? '' : implode(',', $pollerGroups);
            }
            $cluster->last_report = now();
            $cluster->master = $isMaster;
            $cluster->save();

            foreach ($stats as $type => $row) {
                $stat = PollerClusterStat::query()->firstOrNew([
                    'parent_poller' => $cluster->id,
                    'poller_type' => $type,
                ]);
                $stat->parent_poller = $cluster->id;
                $stat->poller_type = $type;
                $stat->depth = $row['depth'];
                $stat->devices = $row['devices'];
                $stat->worker_seconds = round($row['worker_seconds'], 2);
                $stat->workers = $row['workers'];
                $stat->frequency = $row['frequency'];
                $stat->save();
            }
        } catch (\Throwable) {
            // Best-effort UI heartbeat; never interrupt active polling
        }

        return $isMaster;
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
        $groups = array_unique($groups, SORT_NUMERIC);
        sort($groups, SORT_NUMERIC);

        return $groups;
    }
}
