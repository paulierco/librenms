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
        if ($cliGroupOverride) {
            $groupSource = '--poller-group';
            $pollerGroupRaw = (string) $this->option('poller-group');
        } elseif ($nodeConfig !== null && trim((string) $nodeConfig->poller_groups) !== '') {
            $groupSource = 'poller_cluster.poller_groups';
            $pollerGroupRaw = (string) $nodeConfig->poller_groups;
        } else {
            $groupSource = 'distributed_poller_group';
            $pollerGroupRaw = (string) LibrenmsConfig::get('distributed_poller_group', '');
        }
        try {
            $pollerGroups = self::parsePollerGroups($pollerGroupRaw);
        } catch (\InvalidArgumentException $invalidArgumentException) {
            $this->error("Invalid poller group selector from {$groupSource} ('{$pollerGroupRaw}'): {$invalidArgumentException->getMessage()}");

            return self::FAILURE;
        }

        $baseDir = base_path();
        $lnmsBin = base_path('lnms');
        $usePersistent = ! $runOnce && ! (bool) $this->option('no-persistent-workers');
        $requireDistributed = (bool) LibrenmsConfig::get('distributed_poller', false);

        $lock = RedisLock::fromLaravel(requireDistributed: $requireDistributed);
        $localDailyLock = new RedisLock('librenms:dispatcher:local:');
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
        $onceInfraFailures = 0;
        $reloadAfterDaily = false;
        $lastDiscoverStart = 0.0;
        $lastServicesBucket = -1;
        $lastAlertBucket = -1;
        $lastBillingPollBucket = -1;
        $lastBillingCalcBucket = -1;
        $lastPingBucket = -1;
        $lastUpdateStart = microtime(true);
        $lastClusterCheckin = 0.0;
        $lastClusterConfigReload = microtime(true);
        $lastGcAt = microtime(true);
        $lastRedisReconnect = 0.0;
        $wasMaster = false;
        $masterToken = null;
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
        /** @var list<array{device_id: int, retry_at: float}> $pollDeferred */
        $pollDeferred = [];
        /** @var list<array{device_id: int, retry_at: float}> $discoverDeferred */
        $discoverDeferred = [];
        /** @var list<array{device_id: int, retry_at: float}> $servicesDeferred */
        $servicesDeferred = [];

        $emitClusterHealth = static function (float $ts, bool $flushStats = true) use (
            &$lastClusterCheckin,
            &$wasMaster,
            &$masterToken,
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
            $masterResult = self::reportClusterHealth(
                nodeId: $nodeId,
                pollerName: $pollerName,
                pollerGroups: $pollerGroups,
                persistPollerGroups: ! $cliGroupOverride,
                lock: $lock,
                stats: $statsPayload,
                wasMaster: $wasMaster,
                masterToken: $masterToken,
            );
            $wasMaster = $masterResult['is_master'];
            $masterToken = $masterResult['token'];
            if ($flushStats) {
                foreach (array_keys($intervalDevices) as $k) {
                    $intervalDevices[$k] = 0;
                    $intervalSeconds[$k] = 0.0;
                }
            }
        };

        $recordResult = function (string $bucket, array $res) use (&$intervalDevices, &$intervalSeconds, &$onceInfraFailures, $runOnce): void {
            $exitCode = (int) ($res['exit_code'] ?? 1);
            $timedOut = (bool) ($res['timed_out'] ?? false);
            $missingAck = (bool) ($res['missing_ack'] ?? false);
            $error = isset($res['error']) && is_string($res['error']) ? $res['error'] : null;
            $duration = (float) ($res['duration'] ?? 0.0);
            $intervalSeconds[$bucket] += $duration;

            // Exit code 6 is LibreNMS's standard unreachable-device result, not an infrastructure failure
            $isSuccessOrDown = ! $timedOut && ! $missingAck && ($exitCode === 0 || ($bucket === 'poller' && $exitCode === 6));
            if ($isSuccessOrDown) {
                $intervalDevices[$bucket]++;

                return;
            }

            if ($runOnce && $bucket === 'poller') {
                $onceInfraFailures++;
            }
            $this->warn(sprintf(
                'Worker job %s failed (exit=%d, timed_out=%s, missing_ack=%s, duration=%.2fs%s)',
                (string) ($res['id'] ?? 'unknown'),
                $exitCode,
                $timedOut ? 'yes' : 'no',
                $missingAck ? 'yes' : 'no',
                $duration,
                $error !== null ? ", error={$error}" : '',
            ));
        };

        while ($running) {
            $now = microtime(true);

            // Reap finished jobs FIRST so completed workers release execution locks before dispatch checks them
            foreach ($pollerPool->poll() as $res) {
                $recordResult('poller', $res);
            }
            foreach ($discoveryPool->poll() as $res) {
                $recordResult('discovery', $res);
            }
            foreach ($servicesPool->poll() as $res) {
                $recordResult('services', $res);
            }
            foreach ($schedPool->poll() as $res) {
                $jobId = (string) ($res['id'] ?? '');
                if (str_starts_with($jobId, 'daily:local:')) {
                    if ((bool) ($res['timed_out'] ?? false) || (int) ($res['exit_code'] ?? 1) !== 0) {
                        $this->warn(sprintf(
                            'Daily update job %s failed (exit=%d, timed_out=%s)',
                            $jobId,
                            (int) ($res['exit_code'] ?? 1),
                            (bool) ($res['timed_out'] ?? false) ? 'yes' : 'no',
                        ));
                    } elseif (! $dryRun) {
                        $this->info('Daily update completed cleanly; restarting dispatcher to load updated code.');
                        $reloadAfterDaily = true;
                        $running = false;
                    }
                    continue;
                }
                $jobType = match (true) {
                    str_starts_with($jobId, 'alerts:') => 'alerting',
                    str_starts_with($jobId, 'billing:') => 'billing',
                    str_starts_with($jobId, 'ping:') => 'ping',
                    default => null,
                };
                if ($jobType !== null) {
                    $recordResult($jobType, $res);
                }
            }

            if (! $running) {
                break;
            }

            // Re-queue deferred busy devices whose retry delay has elapsed
            self::promoteDeferred($pollDeferred, $pollQueue, $now);
            self::promoteDeferred($discoverDeferred, $discoverQueue, $now);
            self::promoteDeferred($servicesDeferred, $servicesQueue, $now);

            // Reconnect Redis with bounded backoff so alert-only / billing-only nodes also recover after a Redis outage
            if (! $dryRun && $lock->shouldReconnect() && ($now - $lastRedisReconnect) >= 10.0) {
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
                if (! $runOnce && ! $dryRun && $lastPollBucket !== -1 && $lastHealthBucket !== $currentBucket) {
                    $emitClusterHealth($now, flushStats: true);
                    $lastHealthBucket = $currentBucket;
                }
                if (($now - $lastPollFetchErr) >= 5.0) {
                    try {
                        $pollQueue = self::fetchDueDeviceIds($pollerGroups, 0, orderLongestFirst: ! $runOnce, overdueSeconds: (int) ceil($pollerFreq * 1.5));
                        $pollDeferred = [];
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
                deferred: $pollDeferred,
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
                if ($discoveryEnabled && $discoveryWorkers > 0 && $discoverQueue === [] && $discoverDeferred === [] && ($now - $lastDiscoverStart) >= $discoverCheckInterval) {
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
                        deferred: $discoverDeferred,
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

                // 3. Services checks queue: wall-clock interval claims prevent staggered nodes from double-running
                $servicesBucket = intdiv((int) $now, $servicesFreq) * $servicesFreq;
                if ($servicesEnabled && $servicesWorkers > 0 && $servicesBucket !== $lastServicesBucket) {
                    $lastServicesBucket = $servicesBucket;
                    $servicesDeferred = [];
                    try {
                        $servicesQueue = self::fetchServiceDeviceIds($pollerGroups);
                    } catch (\Throwable $e) {
                        $this->warn('Failed to fetch service devices: ' . $e->getMessage());
                    }
                }
                if ($servicesEnabled && $servicesWorkers > 0) {
                    $this->drainDeviceQueue(
                        queue: $servicesQueue,
                        deferred: $servicesDeferred,
                        pool: $servicesPool,
                        lock: $lock,
                        lockPrefix: "services:cycle:{$lastServicesBucket}:device:",
                        jobPrefix: 'services:',
                        timeout: (float) max(60, $servicesFreq - 10),
                        dryRun: $dryRun,
                        baseDir: $baseDir,
                        buildCmd: static fn (int $id): array => [PHP_BINARY, base_path('check-services.php'), '-h', (string) $id],
                        lockTtl: $servicesFreq + 15,
                        releaseOnComplete: false,
                        execLockPrefix: 'services:exec:device:',
                    );
                }

                // 4. Cluster-singleton periodic tasks keyed by wall-clock bucket (one run per interval across all nodes)
                if ($alertingEnabled) {
                    $alertBucket = intdiv((int) $now, $alertingFreq) * $alertingFreq;
                    if ($alertBucket !== $lastAlertBucket) {
                        if ($this->dispatchIntervalSingleton($schedPool, $lock, "alerts:cycle:{$alertBucket}", 'alerts:exec', $alertingFreq + 15, max(30, $alertingFreq - 5), [PHP_BINARY, base_path('alerts.php'), '-f'], $dryRun, $baseDir)) {
                            $lastAlertBucket = $alertBucket;
                        }
                    }
                }
                if ($billingEnabled) {
                    $billingPollBucket = intdiv((int) $now, $billingPollFreq) * $billingPollFreq;
                    if ($billingPollBucket !== $lastBillingPollBucket) {
                        if ($this->dispatchIntervalSingleton($schedPool, $lock, "billing:poll:cycle:{$billingPollBucket}", 'billing:poll:exec', $billingPollFreq + 15, max(60, $billingPollFreq - 10), [PHP_BINARY, base_path('poll-billing.php'), '-f'], $dryRun, $baseDir)) {
                            $lastBillingPollBucket = $billingPollBucket;
                        }
                    }
                    $billingCalcBucket = intdiv((int) $now, $billingCalcFreq) * $billingCalcFreq;
                    if ($billingCalcBucket !== $lastBillingCalcBucket) {
                        if ($this->dispatchIntervalSingleton($schedPool, $lock, "billing:calc:cycle:{$billingCalcBucket}", 'billing:calc:exec', $billingCalcFreq + 15, max(60, $billingCalcFreq - 10), [PHP_BINARY, base_path('billing-calculate.php'), '-f'], $dryRun, $baseDir)) {
                            $lastBillingCalcBucket = $billingCalcBucket;
                        }
                    }
                }
                if ($pingEnabled) {
                    $pingBucket = intdiv((int) $now, $pingFreq) * $pingFreq;
                    if ($pingBucket !== $lastPingBucket) {
                        try {
                            $pingGroups = $pollerGroups !== [] ? $pollerGroups : self::fetchActivePollerGroups();
                            $allHandled = true;
                            foreach ($pingGroups as $groupId) {
                                $ok = $this->dispatchIntervalSingleton(
                                    $schedPool,
                                    $lock,
                                    "ping:cycle:{$pingBucket}:group:{$groupId}",
                                    "ping:exec:group:{$groupId}",
                                    $pingFreq + 15,
                                    max(20, $pingFreq - 5),
                                    [PHP_BINARY, base_path('ping.php'), '-f', '-g', (string) $groupId],
                                    $dryRun,
                                    $baseDir,
                                );
                                if (! $ok) {
                                    $allHandled = false;
                                }
                            }
                            if ($allHandled) {
                                $lastPingBucket = $pingBucket;
                            }
                        } catch (\Throwable $e) {
                            $this->warn('Failed to resolve active poller groups for ping: ' . $e->getMessage());
                        }
                    }
                }
                // Installation-local daily update: every node with separate checkout updates independently
                if ($updateEnabled && ($now - $lastUpdateStart) >= $updateFreq) {
                    $dailyKey = 'daily:local:' . sha1($nodeId . ':' . $baseDir);
                    if ($this->dispatchIntervalSingleton($schedPool, $localDailyLock, $dailyKey, $dailyKey . ':exec', 1800, 1800, ['/bin/bash', base_path('daily.sh')], $dryRun, $baseDir)) {
                        $lastUpdateStart = $now;
                    }
                }
            }

            // Heartbeat < 60s keeps PollerController green; skip completely in dry-run mode
            $fallbackCheckinSecs = 50.0;
            if (! $runOnce && ! $dryRun && ($lastClusterCheckin === 0.0 || ($now - $lastClusterCheckin) >= $fallbackCheckinSecs)) {
                $emitClusterHealth($now, flushStats: ! $pollerEnabled || $lastClusterCheckin === 0.0);
            }

            if ($runOnce && $pollQueue === [] && $pollDeferred === [] && $pollerPool->activeCount() === 0) {
                break;
            }

            if (($now - $lastGcAt) >= 60.0) {
                $lastGcAt = $now;
                gc_collect_cycles();
                gc_mem_caches();
            }

            usleep(50_000);
        }

        if ($shutdownRequested) {
            $this->warn('Shutdown signal received, draining workers...');
        } elseif ($reloadAfterDaily) {
            $this->info('Draining workers before post-update reload...');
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
            'Pure-PHP dispatcher stopped (poll=%d/%d/to=%d, discover=%d/%d/to=%d, sched=%d/%d/to=%d)',
            $pStats['completed'],
            $pStats['failed'],
            $pStats['timed_out'],
            $dStats['completed'],
            $dStats['failed'],
            $dStats['timed_out'],
            $sStats['completed'],
            $sStats['failed'],
            $sStats['timed_out'],
        ));

        return ($onceFetchFailed || ($runOnce && $onceInfraFailures > 0)) ? self::FAILURE : self::SUCCESS;
    }

    /**
     * Move deferred busy devices whose retry delay has elapsed back to the active queue.
     *
     * @param  list<array{device_id: int, retry_at: float}>  $deferred
     * @param  list<int>  $queue
     */
    private static function promoteDeferred(array &$deferred, array &$queue, float $now): void
    {
        if ($deferred === []) {
            return;
        }
        $remaining = [];
        foreach ($deferred as $entry) {
            if ($entry['retry_at'] <= $now) {
                $queue[] = $entry['device_id'];
            } else {
                $remaining[] = $entry;
            }
        }
        $deferred = $remaining;
    }

    /**
     * @param  list<int>  $queue
     * @param  list<array{device_id: int, retry_at: float}>  $deferred
     * @param  callable(int): list<string>  $buildCmd
     */
    private function drainDeviceQueue(
        array &$queue,
        array &$deferred,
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

            // Never acquire production locks during dry-run
            if ($dryRun) {
                $this->line("DRY-RUN {$jobPrefix}{$deviceId}");
                continue;
            }

            if ($pool instanceof PersistentWorkerPool && $pool->isDeviceInFlight($deviceId)) {
                $deferred[] = ['device_id' => $deviceId, 'retry_at' => microtime(true) + 1.0];
                continue;
            }

            $lockName = $lockPrefix . $deviceId;
            $execLockName = $execLockPrefix !== null ? $execLockPrefix . $deviceId : null;

            $claim = $lock->acquireLease($lockName, $effectiveTtl);
            if ($claim['status'] === RedisLock::STATUS_UNAVAILABLE) {
                array_unshift($queue, $deviceId);
                $lock->reconnect();
                break;
            }
            if ($claim['status'] !== RedisLock::STATUS_ACQUIRED) {
                continue;
            }
            $claimToken = $claim['token'];

            $execToken = null;
            if ($execLockName !== null) {
                $exec = $lock->acquireLease($execLockName, $execTtl);
                if ($exec['status'] === RedisLock::STATUS_UNAVAILABLE) {
                    $lock->release($lockName, $claimToken);
                    array_unshift($queue, $deviceId);
                    $lock->reconnect();
                    break;
                }
                if ($exec['status'] !== RedisLock::STATUS_ACQUIRED) {
                    // Previous cycle's poll is still running: release the new cycle claim and retry shortly within this bucket
                    $lock->release($lockName, $claimToken);
                    $deferred[] = ['device_id' => $deviceId, 'retry_at' => microtime(true) + 1.0];
                    continue;
                }
                $execToken = $exec['token'];
            }

            $onComplete = static function () use ($lock, $lockName, $claimToken, $releaseOnComplete, $execLockName, $execToken): void {
                if ($execLockName !== null) {
                    $lock->release($execLockName, $execToken);
                }
                if ($releaseOnComplete) {
                    $lock->release($lockName, $claimToken);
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
                    $lock->release($execLockName, $execToken);
                }
                $lock->release($lockName, $claimToken);
                array_unshift($queue, $deviceId);
                break;
            }
        }
    }

    /**
     * Dispatch a scheduled task at most once per wall-clock interval using a persistent claim
     * key plus a separate execution lock for overruns.
     *
     * @param  list<string>  $cmd
     * @return bool True when handled for this interval (spawned, dry-run, or already claimed); false to retry next tick.
     */
    private function dispatchIntervalSingleton(
        WorkerPool $pool,
        RedisLock $lock,
        string $claimName,
        string $execName,
        int $claimTtlSeconds,
        int $execTimeoutSeconds,
        array $cmd,
        bool $dryRun,
        string $baseDir,
    ): bool {
        if ($dryRun) {
            $this->line("DRY-RUN {$claimName}");

            return true;
        }

        if (! $pool->hasCapacity()) {
            return false;
        }

        $claim = $lock->acquireLease($claimName, $claimTtlSeconds);
        if ($claim['status'] === RedisLock::STATUS_UNAVAILABLE) {
            $lock->reconnect();

            return false;
        }
        if ($claim['status'] !== RedisLock::STATUS_ACQUIRED) {
            return true;
        }
        $claimToken = $claim['token'];

        // Separate execution lock prevents overlapping overruns across interval boundaries
        $exec = $lock->acquireLease($execName, $execTimeoutSeconds + 15);
        if ($exec['status'] === RedisLock::STATUS_UNAVAILABLE) {
            $lock->release($claimName, $claimToken);
            $lock->reconnect();

            return false;
        }
        if ($exec['status'] !== RedisLock::STATUS_ACQUIRED) {
            // Prior interval's run is still executing; do not overlap it
            return true;
        }
        $execToken = $exec['token'];

        $spawned = $pool->spawn(
            $claimName,
            $cmd,
            (float) $execTimeoutSeconds,
            static function () use ($lock, $execName, $execToken): void {
                $lock->release($execName, $execToken);
            },
            $baseDir
        );

        if (! $spawned) {
            $lock->release($execName, $execToken);
            $lock->release($claimName, $claimToken);

            return false;
        }

        return true;
    }

    /**
     * Fetch distinct active poller groups for per-group ping scheduling when unrestricted.
     *
     * @return list<int>
     */
    public static function fetchActivePollerGroups(): array
    {
        /** @var array<int, int|string|null> $groups */
        $groups = Device::query()
            ->where('disabled', 0)
            ->distinct()
            ->pluck('poller_group')
            ->all();

        $parsed = [];
        foreach ($groups as $g) {
            $parsed[] = $g === null ? 0 : (int) $g;
        }
        $parsed = array_values(array_unique($parsed, SORT_NUMERIC));
        sort($parsed, SORT_NUMERIC);

        return $parsed !== [] ? $parsed : [0];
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
     * @return array{is_master: bool, token: ?string}
     */
    private static function reportClusterHealth(
        string $nodeId,
        string $pollerName,
        array $pollerGroups,
        bool $persistPollerGroups,
        RedisLock $lock,
        array $stats,
        bool $wasMaster = false,
        ?string $masterToken = null,
    ): array {
        static $lastErrorLog = 0.0;
        $isMaster = false;
        $nextToken = null;
        try {
            if ($wasMaster && $lock->renew('cluster:master', 120, $masterToken)) {
                $isMaster = true;
                $nextToken = $masterToken;
            } else {
                $lease = $lock->acquireLease('cluster:master', 120);
                if ($lease['status'] === RedisLock::STATUS_ACQUIRED) {
                    $isMaster = true;
                    $nextToken = $lease['token'];
                }
            }

            $cluster = PollerCluster::query()->where('node_id', $nodeId)->first() ?? new PollerCluster();
            $cluster->node_id = $nodeId;
            if (! $cluster->exists || trim((string) $cluster->poller_name) === '') {
                $cluster->poller_name = $pollerName;
            }
            $cluster->poller_version = 'dispatcher-php';
            // Preserve all-groups ('') vs explicit group 0 ('0') and never persist one-off CLI overrides
            if (! $cluster->exists && $persistPollerGroups) {
                $cluster->poller_groups = implode(',', $pollerGroups);
            }
            $cluster->last_report = now();
            $cluster->master = $isMaster;
            $cluster->save();

            // PollerClusterStat has no active $fillable; avoid firstOrNew([...]) mass-assignment guard failure
            foreach ($stats as $type => $row) {
                $stat = PollerClusterStat::query()
                    ->where('parent_poller', $cluster->id)
                    ->where('poller_type', $type)
                    ->first() ?? new PollerClusterStat();
                $stat->parent_poller = $cluster->id;
                $stat->poller_type = $type;
                $stat->depth = $row['depth'];
                $stat->devices = $row['devices'];
                $stat->worker_seconds = round($row['worker_seconds'], 2);
                $stat->workers = $row['workers'];
                $stat->frequency = $row['frequency'];
                $stat->save();
            }
        } catch (\Throwable $throwable) {
            $now = microtime(true);
            if (($now - $lastErrorLog) >= 60.0) {
                $lastErrorLog = $now;
                \Illuminate\Support\Facades\Log::warning('Dispatcher cluster health update failed: ' . $throwable->getMessage());
            }
        }

        return ['is_master' => $isMaster, 'token' => $nextToken];
    }

    /**
     * Parse a comma-separated list of non-negative poller group IDs.
     * Blank input returns [] (unrestricted). Any malformed token throws InvalidArgumentException
     * so restricted nodes never silently widen to the entire fleet.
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
}
