<?php

declare(strict_types=1);

namespace App\Console\Commands;

use App\Console\LnmsCommand;
use App\Facades\LibrenmsConfig;
use App\Models\Device;
use App\Models\PollerCluster;
use App\Models\PollerClusterStat;
use Illuminate\Database\Eloquent\Builder;
use Illuminate\Support\Facades\Log;
use LibreNMS\Dispatcher\MemoryPressureGate;
use LibreNMS\Dispatcher\PersistentWorkerPool;
use LibreNMS\Dispatcher\RedisLock;
use LibreNMS\Dispatcher\WorkerPool;
use Symfony\Component\Console\Input\InputOption;

class DispatcherRun extends LnmsCommand
{
    public const string DISPATCH_HANDLED = 'handled';

    public const string DISPATCH_RETRY = 'retry';

    public const int MAX_SPAWN_RETRIES = 3;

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
        $this->addOption('once-stall-timeout', null, InputOption::VALUE_REQUIRED, 'Maximum seconds --once waits without progress before failing', '60');
        $this->addOption('dry-run', null, InputOption::VALUE_NONE, 'Log due jobs without spawning child processes');
        $this->addOption('no-persistent-workers', null, InputOption::VALUE_NONE, 'Spawn a fresh PHP process per device instead of keeping warm OPcache+JIT workers');
    }

    public function handle(): int
    {
        $nodeId = (string) (config('librenms.node_id') ?: (gethostname() ?: 'node'));
        $pollerName = (string) (LibrenmsConfig::get('distributed_poller_name') ?: (gethostname() ?: 'librenms'));
        $memLimitPct = (float) $this->option('memory-limit-pct');
        $runOnce = (bool) $this->option('once');
        $onceStallTimeout = max(1.0, (float) $this->option('once-stall-timeout'));
        $dryRun = (bool) $this->option('dry-run');
        $requireDistributed = (bool) LibrenmsConfig::get('distributed_poller', false);

        $cliOverrides = [
            'workers' => $this->option('workers'),
            'discovery_workers' => $this->option('discovery-workers'),
            'services_workers' => $this->option('services-workers'),
            'poller_group' => $this->option('poller-group'),
            'interval' => $this->option('interval'),
            'timeout' => $this->option('timeout'),
        ];
        $cliGroupOverride = $cliOverrides['poller_group'] !== null;

        // Validate explicit CLI group selector upfront before doing any DB lookups
        if ($cliGroupOverride) {
            try {
                self::parsePollerGroups((string) $cliOverrides['poller_group']);
            } catch (\InvalidArgumentException $invalidArgumentException) {
                $this->error("Invalid poller group selector from --poller-group ('{$cliOverrides['poller_group']}'): {$invalidArgumentException->getMessage()}");

                return self::FAILURE;
            }
        }

        // Distinguish an absent poller_cluster row from a failed DB read.
        // Never fall back to global defaults when the node lookup throws.
        $nodeScopeResolved = false;
        $nodeLookupFailures = 0;
        $nextNodeLookupAt = 0.0;
        $nodeConfig = null;
        $startupAttempts = $runOnce ? 3 : 1;
        for ($attempt = 1; $attempt <= $startupAttempts; $attempt++) {
            $lookup = self::lookupNodeConfig($nodeId);
            if ($lookup['ok']) {
                $nodeScopeResolved = true;
                $nodeConfig = $lookup['node'];
                break;
            }
            $nodeLookupFailures++;
            $this->warn(sprintf(
                'Failed to load poller_cluster config for node %s (attempt %d): %s',
                $nodeId,
                $attempt,
                $lookup['error'] ?? 'unknown error',
            ));
            if ($runOnce && $attempt < $startupAttempts) {
                usleep(min(2_000_000, 500_000 * $attempt));
            }
        }

        if (! $nodeScopeResolved && $runOnce) {
            $this->error("Unable to resolve poller_cluster configuration for node '{$nodeId}'; aborting without admitting work.");

            return self::FAILURE;
        }
        if (! $nodeScopeResolved) {
            $nextNodeLookupAt = microtime(true) + 2.0;
        }

        try {
            $settings = self::resolveNodeSettings($nodeConfig, $cliOverrides);
        } catch (\InvalidArgumentException $invalidArgumentException) {
            $this->error($invalidArgumentException->getMessage());

            return self::FAILURE;
        }

        $pollerEnabled = $settings['poller_enabled'];
        $pollerWorkers = $settings['poller_workers'];
        $pollerFreq = $settings['poller_frequency'];
        $pollerTimeout = $settings['poller_timeout'];
        $discoveryEnabled = $settings['discovery_enabled'];
        $discoveryWorkers = $settings['discovery_workers'];
        $discoveryFreq = $settings['discovery_frequency'];
        $servicesEnabled = $settings['services_enabled'];
        $servicesWorkers = $settings['services_workers'];
        $servicesFreq = $settings['services_frequency'];
        $alertingEnabled = $settings['alerting_enabled'];
        $alertingFreq = $settings['alerting_frequency'];
        $billingEnabled = $settings['billing_enabled'];
        $billingPollFreq = $settings['billing_frequency'];
        $billingCalcFreq = $settings['billing_calculate_frequency'];
        $pingEnabled = $settings['ping_enabled'];
        $pingFreq = $settings['ping_frequency'];
        $updateEnabled = $settings['update_enabled'];
        $updateFreq = $settings['update_frequency'];
        $pollerGroups = $settings['poller_groups'];

        $baseDir = base_path();
        $lnmsBin = base_path('lnms');
        $usePersistent = ! $runOnce && ! (bool) $this->option('no-persistent-workers');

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
            // Keep async signal handler strictly re-entrancy-safe (set flags only; drain outside main loop)
            $shutdown = static function () use (&$running, &$shutdownRequested): void {
                $running = false;
                $shutdownRequested = true;
            };
            pcntl_signal(SIGTERM, $shutdown);
            pcntl_signal(SIGINT, $shutdown);
        }

        $this->info(sprintf(
            'Pure-PHP dispatcher started (poller=%d/%ds [%s], discovery=%d/%ds, services=%d/%ds, alerts=%s, billing=%s, ping=%s, redis=%s, scope=%s, mem_gate=%.0f%%)',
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
            $nodeScopeResolved ? ($pollerGroups === [] ? 'all' : implode(',', $pollerGroups)) : 'pending-node-lookup',
            $memLimitPct
        ));

        $lastPollBucket = -1;
        $lastPollDispatchAt = -1.0;
        $lastHealthBucket = -1;
        $lastPollFetchErr = 0.0;
        $lastServicesFetchErr = 0.0;
        $onceFetchFailed = false;
        $onceInfraFailures = 0;
        $lastOnceProgressAt = microtime(true);
        $lastOncePendingCount = -1;
        $expiredUnservedIntervals = 0;
        $reloadAfterDaily = false;
        $lastDiscoverStart = 0.0;
        $lastServicesBucket = -1;
        $lastAlertBucket = -1;
        $lastBillingPollBucket = -1;
        $lastBillingCalcBucket = -1;
        $lastPingBucket = -1;
        $cachedPingBucket = -1;
        /** @var list<int> $cachedPingGroups */
        $cachedPingGroups = [];
        $lastPingGroupsErr = 0.0;
        /** @var array<int, array<int, true>> $pingHandledGroups */
        $pingHandledGroups = [];
        /** @var array<string, float> $schedRetryAt */
        $schedRetryAt = [];
        $lastUpdateStart = microtime(true);
        $lastClusterCheckin = 0.0;
        $lastClusterConfigReload = microtime(true);
        $lastGcAt = microtime(true);
        $lastRedisReconnect = 0.0;
        $wasMaster = false;
        $masterToken = null;
        $intervalDevices = ['poller' => 0, 'discovery' => 0, 'services' => 0, 'alerting' => 0, 'billing' => 0, 'ping' => 0];
        $intervalSeconds = ['poller' => 0.0, 'discovery' => 0.0, 'services' => 0.0, 'alerting' => 0.0, 'billing' => 0.0, 'ping' => 0.0];
        $summary = [
            'poller' => ['ok' => 0, 'down' => 0, 'failed' => 0, 'timed_out' => 0],
            'discovery' => ['ok' => 0, 'down' => 0, 'failed' => 0, 'timed_out' => 0],
            'services' => ['ok' => 0, 'down' => 0, 'failed' => 0, 'timed_out' => 0],
            'sched' => ['ok' => 0, 'down' => 0, 'failed' => 0, 'timed_out' => 0],
        ];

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
        /** @var array<string, array{claim_key: string, claim_token: string, exec_token: string, expires_at: float}> $pendingReservations */
        $pendingReservations = [];
        /** @var array<string, int> $spawnFailures */
        $spawnFailures = [];
        /** @var array<string, array{lock: RedisLock, claim_key: string, claim_token: string, exec_key: string, exec_token: string}> $inFlightClaims */
        $inFlightClaims = [];

        $emitClusterHealth = static function (float $ts, bool $flushStats = true) use (
            &$lastClusterCheckin,
            &$wasMaster,
            &$masterToken,
            &$pollQueue,
            &$discoverQueue,
            &$servicesQueue,
            &$intervalDevices,
            &$intervalSeconds,
            &$pollerEnabled,
            &$pollerWorkers,
            &$pollerFreq,
            &$pollerGroups,
            &$discoveryEnabled,
            &$discoveryWorkers,
            &$discoveryFreq,
            &$servicesEnabled,
            &$servicesWorkers,
            &$servicesFreq,
            &$alertingEnabled,
            &$alertingFreq,
            &$billingEnabled,
            &$billingPollFreq,
            &$pingEnabled,
            &$pingFreq,
            $nodeId,
            $pollerName,
            $cliGroupOverride,
            $lock,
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

        $recordResult = function (string $bucket, array $res) use (&$intervalDevices, &$intervalSeconds, &$summary, &$onceInfraFailures, $runOnce): void {
            $duration = (float) ($res['duration'] ?? 0.0);
            $intervalSeconds[$bucket] += $duration;
            $summaryBucket = in_array($bucket, ['poller', 'discovery', 'services'], true) ? $bucket : 'sched';
            $outcome = self::classifyWorkerResult($bucket, $res);
            $summary[$summaryBucket][$outcome]++;

            if ($outcome === 'ok' || $outcome === 'down') {
                $intervalDevices[$bucket]++;

                return;
            }

            if ($runOnce && $bucket === 'poller') {
                $onceInfraFailures++;
            }
            $exitCode = (int) ($res['exit_code'] ?? 1);
            $timedOut = (bool) ($res['timed_out'] ?? false);
            $missingAck = (bool) ($res['missing_ack'] ?? false);
            $error = isset($res['error']) && is_string($res['error']) ? $res['error'] : null;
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

        $applyNodeSettings = function (?PollerCluster $freshNode, float $now, bool $isInitialResolution) use (
            $cliOverrides,
            &$pollerEnabled,
            &$pollerWorkers,
            &$pollerFreq,
            &$pollerTimeout,
            &$discoveryEnabled,
            &$discoveryWorkers,
            &$discoveryFreq,
            &$servicesEnabled,
            &$servicesWorkers,
            &$servicesFreq,
            &$alertingEnabled,
            &$alertingFreq,
            &$billingEnabled,
            &$billingPollFreq,
            &$billingCalcFreq,
            &$pingEnabled,
            &$pingFreq,
            &$updateEnabled,
            &$updateFreq,
            &$pollerGroups,
            &$pollQueue,
            &$pollDeferred,
            &$discoverQueue,
            &$discoverDeferred,
            &$servicesQueue,
            &$servicesDeferred,
            &$pendingReservations,
            &$spawnFailures,
            &$lastPollBucket,
            &$lastPollDispatchAt,
            &$lastHealthBucket,
            &$lastServicesBucket,
            &$lastPingBucket,
            &$cachedPingBucket,
            &$cachedPingGroups,
            &$pingHandledGroups,
            &$schedRetryAt,
            $pollerPool,
            $discoveryPool,
            $servicesPool,
        ): bool {
            try {
                $next = self::resolveNodeSettings($freshNode, $cliOverrides);
            } catch (\InvalidArgumentException $invalidArgumentException) {
                $this->error('Ignoring invalid reloaded poller_cluster settings: ' . $invalidArgumentException->getMessage());

                return false;
            }

            $scopeChanged = $next['poller_groups'] !== $pollerGroups;
            $pollerDisabledNow = $pollerEnabled && ! $next['poller_enabled'];
            $discoverDisabledNow = $discoveryEnabled && ! $next['discovery_enabled'];
            $servicesDisabledNow = $servicesEnabled && ! $next['services_enabled'];
            $freqChanged = $next['poller_frequency'] !== $pollerFreq;

            if ($next['poller_workers'] !== $pollerWorkers) {
                $this->info("Hot-reloaded poller_workers: {$pollerWorkers} -> {$next['poller_workers']}");
                $pollerWorkers = $next['poller_workers'];
                $pollerPool->setMaxWorkers($pollerWorkers);
            }
            if ($next['discovery_workers'] !== $discoveryWorkers) {
                $discoveryWorkers = $next['discovery_workers'];
                $discoveryPool->setMaxWorkers(max(1, $discoveryWorkers));
            }
            if ($next['services_workers'] !== $servicesWorkers) {
                $servicesWorkers = $next['services_workers'];
                $servicesPool->setMaxWorkers(max(1, $servicesWorkers));
            }

            $pollerEnabled = $next['poller_enabled'];
            $discoveryEnabled = $next['discovery_enabled'];
            $discoveryFreq = $next['discovery_frequency'];
            $servicesEnabled = $next['services_enabled'];
            $servicesFreq = $next['services_frequency'];
            $alertingEnabled = $next['alerting_enabled'];
            $alertingFreq = $next['alerting_frequency'];
            $billingEnabled = $next['billing_enabled'];
            $billingPollFreq = $next['billing_frequency'];
            $billingCalcFreq = $next['billing_calculate_frequency'];
            $pingEnabled = $next['ping_enabled'];
            $pingFreq = $next['ping_frequency'];
            $updateEnabled = $next['update_enabled'];
            $updateFreq = $next['update_frequency'];

            if ($freqChanged) {
                $this->info("Hot-reloaded poller_frequency: {$pollerFreq}s -> {$next['poller_frequency']}s");
                $pollerFreq = $next['poller_frequency'];
                $pollerTimeout = $next['poller_timeout'];
                $lastPollBucket = self::reconcileBucketOnFrequencyChange((int) $now, $pollerFreq, $lastPollDispatchAt, $lastPollBucket);
                $lastHealthBucket = self::reconcileBucketOnFrequencyChange((int) $now, $pollerFreq, $lastPollDispatchAt, $lastHealthBucket);
            } else {
                $pollerTimeout = $next['poller_timeout'];
            }

            if ($scopeChanged || $isInitialResolution) {
                if ($scopeChanged) {
                    $this->info(sprintf(
                        'Hot-reloaded poller_groups: %s -> %s (invalidating pending queues)',
                        $pollerGroups === [] ? 'all' : implode(',', $pollerGroups),
                        $next['poller_groups'] === [] ? 'all' : implode(',', $next['poller_groups']),
                    ));
                }
                $pollerGroups = $next['poller_groups'];
                $pollQueue = [];
                $pollDeferred = [];
                $discoverQueue = [];
                $discoverDeferred = [];
                $servicesQueue = [];
                $servicesDeferred = [];
                $pendingReservations = [];
                $spawnFailures = [];
                $lastPollBucket = -1;
                $lastServicesBucket = -1;
                $lastPingBucket = -1;
                $cachedPingBucket = -1;
                $cachedPingGroups = [];
                $pingHandledGroups = [];
                $schedRetryAt = [];
            } else {
                if ($pollerDisabledNow) {
                    $pollQueue = [];
                    $pollDeferred = [];
                }
                if ($discoverDisabledNow) {
                    $discoverQueue = [];
                    $discoverDeferred = [];
                }
                if ($servicesDisabledNow) {
                    $servicesQueue = [];
                    $servicesDeferred = [];
                }
            }

            return true;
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
                if (str_starts_with($jobId, '{daily:local:') || str_starts_with($jobId, 'daily:local:')) {
                    if ((bool) ($res['timed_out'] ?? false) || (int) ($res['exit_code'] ?? 1) !== 0) {
                        $this->warn(sprintf(
                            'Daily update job %s failed (exit=%d, timed_out=%s)',
                            $jobId,
                            (int) ($res['exit_code'] ?? 1),
                            (bool) ($res['timed_out'] ?? false) ? 'yes' : 'no',
                        ));
                    } elseif (! $dryRun) {
                        $this->info('Daily update completed cleanly; draining active workers before reload.');
                        $reloadAfterDaily = true;
                        $running = false;
                    }
                    continue;
                }
                $jobType = match (true) {
                    str_contains($jobId, 'alerts') => 'alerting',
                    str_contains($jobId, 'billing') => 'billing',
                    str_contains($jobId, 'ping') => 'ping',
                    default => null,
                };
                if ($jobType !== null) {
                    $recordResult($jobType, $res);
                }
            }

            if (! $running) {
                break;
            }

            // Reconnect Redis with bounded backoff so alert-only / billing-only nodes also recover after a Redis outage
            if (! $dryRun && $lock->shouldReconnect() && ($now - $lastRedisReconnect) >= 10.0) {
                $lastRedisReconnect = $now;
                if ($lock->reconnect()) {
                    $this->info('Reconnected to Redis distributed lock backend');
                }
            }

            // If startup poller_cluster lookup failed or returned invalid settings, retry with bounded backoff BEFORE admitting any work
            if (! $nodeScopeResolved) {
                if ($now >= $nextNodeLookupAt) {
                    $lookup = self::lookupNodeConfig($nodeId);
                    if ($lookup['ok']) {
                        if ($applyNodeSettings($lookup['node'], $now, true)) {
                            $nodeScopeResolved = true;
                            $nodeLookupFailures = 0;
                            $lastClusterConfigReload = $now;
                            $this->info(sprintf(
                                'Resolved poller_cluster scope for node %s (groups=%s, poller=%s)',
                                $nodeId,
                                $pollerGroups === [] ? 'all' : implode(',', $pollerGroups),
                                $pollerEnabled ? 'on' : 'off',
                            ));
                        } else {
                            $nodeLookupFailures++;
                            $backoff = min(30.0, 2.0 * (2 ** min($nodeLookupFailures - 1, 4)));
                            $nextNodeLookupAt = $now + $backoff;
                            $this->warn(sprintf(
                                'Withholding work for node %s due to invalid poller_cluster settings (retry in %.0fs)',
                                $nodeId,
                                $backoff,
                            ));
                        }
                    } else {
                        $nodeLookupFailures++;
                        $backoff = min(30.0, 2.0 * (2 ** min($nodeLookupFailures - 1, 4)));
                        $nextNodeLookupAt = $now + $backoff;
                        $this->warn(sprintf(
                            'Still unable to load poller_cluster config for node %s (retry in %.0fs): %s',
                            $nodeId,
                            $backoff,
                            $lookup['error'] ?? 'unknown error',
                        ));
                    }
                }
                if (! $nodeScopeResolved) {
                    usleep(50_000);
                    continue;
                }
            }

            // Re-queue deferred busy devices whose retry delay has elapsed
            self::promoteDeferred($pollDeferred, $pollQueue, $now);
            self::promoteDeferred($discoverDeferred, $discoverQueue, $now);
            self::promoteDeferred($servicesDeferred, $servicesQueue, $now);

            // 0. Hot-reload PollerCluster settings every 60s so Web UI changes take effect without restarting systemd
            if (! $runOnce && ($now - $lastClusterConfigReload) >= 60.0) {
                $lastClusterConfigReload = $now;
                $lookup = self::lookupNodeConfig($nodeId);
                if ($lookup['ok'] && $lookup['node'] !== null) {
                    $applyNodeSettings($lookup['node'], $now, false);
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
                        $newPollQueue = self::fetchDueDeviceIds($pollerGroups, 0, orderLongestFirst: ! $runOnce, overdueSeconds: (int) ceil($pollerFreq * 1.5));
                        $pollQueue = $newPollQueue;
                        $pollDeferred = [];
                        $lastPollBucket = $currentBucket;
                        $lastPollDispatchAt = $now;
                        $lastPollFetchErr = 0.0;
                        $spawnFailures = array_filter(
                            $spawnFailures,
                            static fn (string $k): bool => ! str_starts_with($k, 'poll:'),
                            ARRAY_FILTER_USE_KEY
                        );
                        if ($pollQueue !== []) {
                            $this->line(sprintf('Queued %d devices for polling', count($pollQueue)));
                        }
                    } catch (\Throwable $throwable) {
                        $lastPollFetchErr = $now;
                        $this->warn('Failed to fetch due poll devices (retrying in 5s): ' . $throwable->getMessage());
                        if ($runOnce) {
                            $onceFetchFailed = true;
                            break;
                        }
                    }
                }
            }

            if ($pollerEnabled && $lastPollBucket >= 0) {
                $this->drainDeviceQueue(
                    queue: $pollQueue,
                    deferred: $pollDeferred,
                    pool: $pollerPool,
                    lock: $lock,
                    buildClaimKey: $runOnce
                        ? static fn (int $id): string => "{poll:dev:{$id}}:once"
                        : static fn (int $id): string => "{poll:dev:{$id}}:cycle:{$lastPollBucket}",
                    buildExecKey: static fn (int $id): string => "{poll:dev:{$id}}:exec",
                    jobPrefix: 'poll:',
                    timeout: $pollerTimeout,
                    dryRun: $dryRun,
                    baseDir: $baseDir,
                    buildCmd: static fn (int $id): array => [PHP_BINARY, $lnmsBin, 'device:poll', (string) $id, '--no-ansi'],
                    pendingReservations: $pendingReservations,
                    spawnFailures: $spawnFailures,
                    inFlightClaims: $inFlightClaims,
                    onPermanentSpawnFailure: function () use (&$summary, &$onceInfraFailures, $runOnce): void {
                        $summary['poller']['failed']++;
                        if ($runOnce) {
                            $onceInfraFailures++;
                        }
                    },
                    lockTtl: $runOnce ? null : max(20, $pollerFreq + 15),
                    releaseOnComplete: $runOnce,
                    expiredUnservedIntervals: $expiredUnservedIntervals,
                );
            }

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
                    } catch (\Throwable $throwable) {
                        $this->warn('Failed to fetch due discovery devices: ' . $throwable->getMessage());
                    }
                }
                if ($discoveryEnabled && $discoveryWorkers > 0) {
                    $this->drainDeviceQueue(
                        queue: $discoverQueue,
                        deferred: $discoverDeferred,
                        pool: $discoveryPool,
                        lock: $lock,
                        buildClaimKey: static fn (int $id): string => "{discover:dev:{$id}}:cooldown",
                        buildExecKey: static fn (int $id): string => "{discover:dev:{$id}}:exec",
                        jobPrefix: 'discover:',
                        timeout: 600.0,
                        dryRun: $dryRun,
                        baseDir: $baseDir,
                        buildCmd: static fn (int $id): array => [PHP_BINARY, $lnmsBin, 'device:discover', (string) $id, '--no-ansi'],
                        pendingReservations: $pendingReservations,
                        spawnFailures: $spawnFailures,
                        inFlightClaims: $inFlightClaims,
                        onPermanentSpawnFailure: static function () use (&$summary): void {
                            $summary['discovery']['failed']++;
                        },
                        lockTtl: max(300, min($discoveryFreq, 1800)),
                        releaseOnComplete: false,
                        expiredUnservedIntervals: $expiredUnservedIntervals,
                    );
                }

                // 3. Services checks queue: build new queue first, then commit queue + bucket atomically; retry on failure
                $servicesBucket = intdiv((int) $now, $servicesFreq) * $servicesFreq;
                if ($servicesEnabled && $servicesWorkers > 0 && $servicesBucket !== $lastServicesBucket && ($now - $lastServicesFetchErr) >= 5.0) {
                    try {
                        $newServicesQueue = self::fetchServiceDeviceIds($pollerGroups);
                        $servicesQueue = $newServicesQueue;
                        $servicesDeferred = [];
                        $lastServicesBucket = $servicesBucket;
                        $lastServicesFetchErr = 0.0;
                        $spawnFailures = array_filter(
                            $spawnFailures,
                            static fn (string $k): bool => ! str_starts_with($k, 'services:'),
                            ARRAY_FILTER_USE_KEY
                        );
                    } catch (\Throwable $throwable) {
                        $lastServicesFetchErr = $now;
                        $this->warn('Failed to fetch service devices (retrying in 5s): ' . $throwable->getMessage());
                    }
                }
                if ($servicesEnabled && $servicesWorkers > 0 && $lastServicesBucket >= 0) {
                    $this->drainDeviceQueue(
                        queue: $servicesQueue,
                        deferred: $servicesDeferred,
                        pool: $servicesPool,
                        lock: $lock,
                        buildClaimKey: static fn (int $id): string => "{services:dev:{$id}}:cycle:{$lastServicesBucket}",
                        buildExecKey: static fn (int $id): string => "{services:dev:{$id}}:exec",
                        jobPrefix: 'services:',
                        timeout: (float) max(60, $servicesFreq - 10),
                        dryRun: $dryRun,
                        baseDir: $baseDir,
                        buildCmd: static fn (int $id): array => [PHP_BINARY, base_path('check-services.php'), '-h', (string) $id],
                        pendingReservations: $pendingReservations,
                        spawnFailures: $spawnFailures,
                        inFlightClaims: $inFlightClaims,
                        onPermanentSpawnFailure: static function () use (&$summary): void {
                            $summary['services']['failed']++;
                        },
                        lockTtl: $servicesFreq + 15,
                        releaseOnComplete: false,
                        expiredUnservedIntervals: $expiredUnservedIntervals,
                    );
                }

                // 4. Cluster-singleton periodic tasks keyed by wall-clock bucket (one run per interval across all nodes;
                //    retry briefly within the same interval when a prior execution is still finishing).
                if ($alertingEnabled) {
                    $alertBucket = intdiv((int) $now, $alertingFreq) * $alertingFreq;
                    if ($alertBucket !== $lastAlertBucket && ($schedRetryAt['alerts'] ?? 0.0) <= $now) {
                        $outcome = $this->dispatchIntervalSingleton(
                            pool: $schedPool,
                            lock: $lock,
                            claimName: "{alerts}:cycle:{$alertBucket}",
                            execName: '{alerts}:exec',
                            claimTtlSeconds: $alertingFreq + 15,
                            execTimeoutSeconds: max(30, $alertingFreq - 5),
                            cmd: [PHP_BINARY, base_path('alerts.php'), '-f'],
                            dryRun: $dryRun,
                            baseDir: $baseDir,
                            pendingReservations: $pendingReservations,
                            inFlightClaims: $inFlightClaims,
                            expiredUnservedIntervals: $expiredUnservedIntervals,
                        );
                        if ($outcome === self::DISPATCH_HANDLED) {
                            $lastAlertBucket = $alertBucket;
                            unset($schedRetryAt['alerts']);
                        } else {
                            $schedRetryAt['alerts'] = $now + 1.0;
                        }
                    }
                }
                if ($billingEnabled) {
                    $billingPollBucket = intdiv((int) $now, $billingPollFreq) * $billingPollFreq;
                    if ($billingPollBucket !== $lastBillingPollBucket && ($schedRetryAt['billing:poll'] ?? 0.0) <= $now) {
                        $outcome = $this->dispatchIntervalSingleton(
                            pool: $schedPool,
                            lock: $lock,
                            claimName: "{billing:poll}:cycle:{$billingPollBucket}",
                            execName: '{billing:poll}:exec',
                            claimTtlSeconds: $billingPollFreq + 15,
                            execTimeoutSeconds: max(60, $billingPollFreq - 10),
                            cmd: [PHP_BINARY, base_path('poll-billing.php'), '-f'],
                            dryRun: $dryRun,
                            baseDir: $baseDir,
                            pendingReservations: $pendingReservations,
                            inFlightClaims: $inFlightClaims,
                            expiredUnservedIntervals: $expiredUnservedIntervals,
                        );
                        if ($outcome === self::DISPATCH_HANDLED) {
                            $lastBillingPollBucket = $billingPollBucket;
                            unset($schedRetryAt['billing:poll']);
                        } else {
                            $schedRetryAt['billing:poll'] = $now + 1.0;
                        }
                    }
                    $billingCalcBucket = intdiv((int) $now, $billingCalcFreq) * $billingCalcFreq;
                    if ($billingCalcBucket !== $lastBillingCalcBucket && ($schedRetryAt['billing:calc'] ?? 0.0) <= $now) {
                        $outcome = $this->dispatchIntervalSingleton(
                            pool: $schedPool,
                            lock: $lock,
                            claimName: "{billing:calc}:cycle:{$billingCalcBucket}",
                            execName: '{billing:calc}:exec',
                            claimTtlSeconds: $billingCalcFreq + 15,
                            execTimeoutSeconds: max(60, $billingCalcFreq - 10),
                            cmd: [PHP_BINARY, base_path('billing-calculate.php'), '-f'],
                            dryRun: $dryRun,
                            baseDir: $baseDir,
                            pendingReservations: $pendingReservations,
                            inFlightClaims: $inFlightClaims,
                            expiredUnservedIntervals: $expiredUnservedIntervals,
                        );
                        if ($outcome === self::DISPATCH_HANDLED) {
                            $lastBillingCalcBucket = $billingCalcBucket;
                            unset($schedRetryAt['billing:calc']);
                        } else {
                            $schedRetryAt['billing:calc'] = $now + 1.0;
                        }
                    }
                }
                if ($pingEnabled) {
                    $pingBucket = intdiv((int) $now, $pingFreq) * $pingFreq;
                    if ($pingBucket !== $lastPingBucket) {
                        $pingGroupsReady = true;
                        if ($pollerGroups !== []) {
                            $pingGroups = $pollerGroups;
                        } elseif ($cachedPingBucket === $pingBucket) {
                            $pingGroups = $cachedPingGroups;
                        } elseif (($now - $lastPingGroupsErr) >= 5.0) {
                            try {
                                $cachedPingGroups = self::fetchActivePollerGroups();
                                $cachedPingBucket = $pingBucket;
                                $lastPingGroupsErr = 0.0;
                                $pingGroups = $cachedPingGroups;
                            } catch (\Throwable $throwable) {
                                $lastPingGroupsErr = $now;
                                $pingGroupsReady = false;
                                $pingGroups = [];
                                $this->warn('Failed to resolve active poller groups for ping (retrying in 5s): ' . $throwable->getMessage());
                            }
                        } else {
                            $pingGroupsReady = false;
                            $pingGroups = [];
                        }

                        if ($pingGroupsReady) {
                            $allHandled = true;
                            foreach ($pingGroups as $groupId) {
                                if (isset($pingHandledGroups[$pingBucket][$groupId])) {
                                    continue;
                                }
                                $retryKey = "ping:{$groupId}";
                                if (($schedRetryAt[$retryKey] ?? 0.0) > $now) {
                                    $allHandled = false;
                                    continue;
                                }
                                $outcome = $this->dispatchIntervalSingleton(
                                    pool: $schedPool,
                                    lock: $lock,
                                    claimName: "{ping:group:{$groupId}}:cycle:{$pingBucket}",
                                    execName: "{ping:group:{$groupId}}:exec",
                                    claimTtlSeconds: $pingFreq + 15,
                                    execTimeoutSeconds: max(20, $pingFreq - 5),
                                    cmd: [PHP_BINARY, base_path('ping.php'), '-f', '-g', (string) $groupId],
                                    dryRun: $dryRun,
                                    baseDir: $baseDir,
                                    pendingReservations: $pendingReservations,
                                    inFlightClaims: $inFlightClaims,
                                    expiredUnservedIntervals: $expiredUnservedIntervals,
                                );
                                if ($outcome === self::DISPATCH_HANDLED) {
                                    $pingHandledGroups[$pingBucket][$groupId] = true;
                                    unset($schedRetryAt[$retryKey]);
                                } else {
                                    $schedRetryAt[$retryKey] = $now + 1.0;
                                    $allHandled = false;
                                }
                            }
                            if ($allHandled) {
                                $lastPingBucket = $pingBucket;
                                $pingHandledGroups = [];
                            }
                        }
                    }
                }
                // Installation-local daily update: every node with separate checkout updates independently
                if ($updateEnabled && ($now - $lastUpdateStart) >= $updateFreq && ($schedRetryAt['daily'] ?? 0.0) <= $now) {
                    $dailyTag = '{daily:local:' . sha1($nodeId . ':' . $baseDir) . '}';
                    $outcome = $this->dispatchIntervalSingleton(
                        pool: $schedPool,
                        lock: $localDailyLock,
                        claimName: "{$dailyTag}:claim",
                        execName: "{$dailyTag}:exec",
                        claimTtlSeconds: 1800,
                        execTimeoutSeconds: 1800,
                        cmd: ['/bin/bash', base_path('daily.sh')],
                        dryRun: $dryRun,
                        baseDir: $baseDir,
                        pendingReservations: $pendingReservations,
                        inFlightClaims: $inFlightClaims,
                    );
                    if ($outcome === self::DISPATCH_HANDLED) {
                        $lastUpdateStart = $now;
                        unset($schedRetryAt['daily']);
                    } else {
                        $schedRetryAt['daily'] = $now + 5.0;
                    }
                }
            }

            // Heartbeat < 60s keeps PollerController green; skip completely in dry-run mode
            $fallbackCheckinSecs = 50.0;
            if (! $runOnce && ! $dryRun && ($lastClusterCheckin === 0.0 || ($now - $lastClusterCheckin) >= $fallbackCheckinSecs)) {
                $emitClusterHealth($now, flushStats: ! $pollerEnabled || $lastClusterCheckin === 0.0);
            }

            if ($runOnce) {
                $pendingCount = count($pollQueue) + count($pollDeferred);
                $activeWorkers = $pollerPool->activeCount();
                if ($pendingCount === 0 && $activeWorkers === 0) {
                    break;
                }
                if ($activeWorkers > 0 || $pendingCount !== $lastOncePendingCount) {
                    $lastOnceProgressAt = $now;
                    $lastOncePendingCount = $pendingCount;
                } elseif (($now - $lastOnceProgressAt) >= $onceStallTimeout) {
                    $reason = $lock->coordinationMode() === 'unavailable'
                        ? 'redis=unavailable'
                        : ($memGate->isUnderPressure() ? 'memory_pressure' : 'pool_capacity');
                    $this->error(sprintf(
                        'One-shot dispatch stalled for %.1fs with %d pending device(s) (%s); exiting.',
                        $now - $lastOnceProgressAt,
                        $pendingCount,
                        $reason,
                    ));
                    $onceFetchFailed = true;
                    break;
                }
            }

            if (($now - $lastGcAt) >= 60.0) {
                $lastGcAt = $now;
                self::prunePendingReservations($pendingReservations, $now);
                gc_collect_cycles();
                gc_mem_caches();
            }

            usleep(50_000);
        }

        if ($shutdownRequested) {
            $this->warn('Shutdown signal received; draining active workers before exit...');
        } elseif ($reloadAfterDaily) {
            $this->info('Draining active workers naturally before post-update reload...');
        }

        $graceSeconds = min(20.0, max(5.0, $pollerTimeout));
        $unresolvedIds = [];
        $interruptedIds = self::drainPoolsGracefully(
            pollerPool: $pollerPool,
            discoveryPool: $discoveryPool,
            servicesPool: $servicesPool,
            schedPool: $schedPool,
            inFlightClaims: $inFlightClaims,
            recordResult: $recordResult,
            graceSeconds: $graceSeconds,
            forceKillWaitSeconds: 5.0,
            unresolvedIds: $unresolvedIds,
        );
        if ($interruptedIds !== []) {
            $this->warn(sprintf(
                'Terminated %d straggler job(s) after %.0fs drain deadline: %s',
                count($interruptedIds),
                $graceSeconds,
                implode(', ', $interruptedIds),
            ));
        }
        if ($unresolvedIds !== []) {
            $this->error(sprintf(
                'Shutdown deadline expired with %d job(s) still running (locks retained): %s',
                count($unresolvedIds),
                implode(', ', $unresolvedIds),
            ));
        }

        $this->info(sprintf(
            'Pure-PHP dispatcher stopped (poll=%d/down=%d/fail=%d/to=%d, discover=%d/fail=%d/to=%d, services=%d/fail=%d/to=%d, sched=%d/fail=%d/to=%d, expired=%d)',
            $summary['poller']['ok'],
            $summary['poller']['down'],
            $summary['poller']['failed'],
            $summary['poller']['timed_out'],
            $summary['discovery']['ok'],
            $summary['discovery']['failed'],
            $summary['discovery']['timed_out'],
            $summary['services']['ok'],
            $summary['services']['failed'],
            $summary['services']['timed_out'],
            $summary['sched']['ok'],
            $summary['sched']['failed'],
            $summary['sched']['timed_out'],
            $expiredUnservedIntervals,
        ));

        return ($onceFetchFailed || ($runOnce && $onceInfraFailures > 0)) ? self::FAILURE : self::SUCCESS;
    }

    /**
     * Look up a node's `poller_cluster` row, explicitly distinguishing an absent row (`ok=true, node=null`)
     * from a database failure (`ok=false, error=...`).
     *
     * @return array{ok: bool, node: ?PollerCluster, error: ?string}
     */
    public static function lookupNodeConfig(string $nodeId): array
    {
        try {
            $node = PollerCluster::query()->where('node_id', $nodeId)->first();

            return ['ok' => true, 'node' => $node, 'error' => null];
        } catch (\Throwable $throwable) {
            return ['ok' => false, 'node' => null, 'error' => $throwable->getMessage()];
        }
    }

    /**
     * Resolve effective runtime configuration from an optional `PollerCluster` row plus explicit CLI overrides.
     *
     * @param  array<string, mixed>  $cliOverrides
     * @return array{
     *     poller_enabled: bool,
     *     poller_workers: int,
     *     poller_frequency: int,
     *     poller_timeout: float,
     *     discovery_enabled: bool,
     *     discovery_workers: int,
     *     discovery_frequency: int,
     *     services_enabled: bool,
     *     services_workers: int,
     *     services_frequency: int,
     *     alerting_enabled: bool,
     *     alerting_frequency: int,
     *     billing_enabled: bool,
     *     billing_frequency: int,
     *     billing_calculate_frequency: int,
     *     ping_enabled: bool,
     *     ping_frequency: int,
     *     update_enabled: bool,
     *     update_frequency: int,
     *     poller_groups: list<int>,
     * }
     */
    public static function resolveNodeSettings(?PollerCluster $nodeConfig, array $cliOverrides = []): array
    {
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

        $pollerFreq = max(10, (int) ($cliOverrides['interval'] ?? $nodeConfig->poller_frequency ?? $defaultPollerFreq));

        $cliGroupRaw = $cliOverrides['poller_group'] ?? null;
        if ($cliGroupRaw !== null) {
            $groupSource = '--poller-group';
            $pollerGroupRaw = (string) $cliGroupRaw;
        } elseif ($nodeConfig instanceof PollerCluster && trim((string) $nodeConfig->poller_groups) !== '') {
            $groupSource = 'poller_cluster.poller_groups';
            $pollerGroupRaw = (string) $nodeConfig->poller_groups;
        } else {
            $groupSource = 'distributed_poller_group';
            $pollerGroupRaw = (string) LibrenmsConfig::get('distributed_poller_group', '');
        }
        try {
            $pollerGroups = self::parsePollerGroups($pollerGroupRaw);
        } catch (\InvalidArgumentException $invalidArgumentException) {
            throw new \InvalidArgumentException(
                "Invalid poller group selector from {$groupSource} ('{$pollerGroupRaw}'): {$invalidArgumentException->getMessage()}",
                0,
                $invalidArgumentException
            );
        }

        return [
            'poller_enabled' => $isTaskEnabled('poller', $nodeConfig?->poller_enabled, true),
            'poller_workers' => max(1, (int) ($cliOverrides['workers'] ?? $nodeConfig->poller_workers ?? LibrenmsConfig::get('service_poller_workers', 24))),
            'poller_frequency' => $pollerFreq,
            'poller_timeout' => max(10.0, (float) ($cliOverrides['timeout'] ?? max(30, $pollerFreq - 10))),
            'discovery_enabled' => $isTaskEnabled('discovery', $nodeConfig?->discovery_enabled, true),
            'discovery_workers' => max(0, (int) ($cliOverrides['discovery_workers'] ?? $nodeConfig->discovery_workers ?? LibrenmsConfig::get('service_discovery_workers', 4))),
            'discovery_frequency' => max(60, (int) ($nodeConfig->discovery_frequency ?? LibrenmsConfig::get('service_discovery_frequency', 21600))),
            'services_enabled' => $isTaskEnabled('services', $nodeConfig?->services_enabled, true),
            'services_workers' => max(0, (int) ($cliOverrides['services_workers'] ?? $nodeConfig->services_workers ?? LibrenmsConfig::get('service_services_workers', 4))),
            'services_frequency' => max(30, (int) ($nodeConfig->services_frequency ?? LibrenmsConfig::get('service_services_frequency', 300))),
            'alerting_enabled' => $isTaskEnabled('alerting', $nodeConfig?->alerting_enabled, true),
            'alerting_frequency' => max(15, (int) ($nodeConfig->alerting_frequency ?? LibrenmsConfig::get('service_alerting_frequency', 60))),
            'billing_enabled' => $isTaskEnabled('billing', $nodeConfig?->billing_enabled, true),
            'billing_frequency' => max(60, (int) ($nodeConfig->billing_frequency ?? LibrenmsConfig::get('service_billing_frequency', 300))),
            'billing_calculate_frequency' => max(60, (int) ($nodeConfig->billing_calculate_frequency ?? LibrenmsConfig::get('service_billing_calculate_frequency', 60))),
            'ping_enabled' => $isTaskEnabled('ping', $nodeConfig?->ping_enabled, false),
            'ping_frequency' => max(15, (int) ($nodeConfig->ping_frequency ?? LibrenmsConfig::get('service_ping_frequency', 60))),
            'update_enabled' => (bool) ($nodeConfig->update_enabled ?? LibrenmsConfig::get('service_update_enabled', false)),
            'update_frequency' => max(3600, (int) ($nodeConfig->update_frequency ?? LibrenmsConfig::get('service_update_frequency', 86400))),
            'poller_groups' => $pollerGroups,
        ];
    }

    /**
     * Reconcile the last-handled bucket after a live polling-frequency change so a newly due
     * boundary runs once (e.g. 300s -> 60s at t=60 after t=0) without duplicating an already-run boundary.
     */
    public static function reconcileBucketOnFrequencyChange(int $nowInt, int $newFreq, float $lastDispatchAt, int $lastBucket): int
    {
        if ($lastBucket === -1) {
            return -1;
        }
        $safeFreq = max(1, $newFreq);
        $newBucket = intdiv($nowInt, $safeFreq) * $safeFreq;
        if ($lastDispatchAt >= 0.0 && $lastDispatchAt < $newBucket) {
            return $newBucket - $safeFreq;
        }

        return $newBucket;
    }

    /**
     * Classify a worker completion result consistently across command exit codes and shutdown summary counters.
     *
     * @param  array<string, mixed>  $res
     * @return 'ok'|'down'|'failed'|'timed_out'
     */
    public static function classifyWorkerResult(string $bucket, array $res): string
    {
        $timedOut = (bool) ($res['timed_out'] ?? false);
        if ($timedOut) {
            return 'timed_out';
        }
        $missingAck = (bool) ($res['missing_ack'] ?? false);
        $exitCode = (int) ($res['exit_code'] ?? 1);
        if (! $missingAck && $exitCode === 0) {
            return 'ok';
        }
        // Exit code 6 is LibreNMS's standard unreachable-device result, not an infrastructure failure
        if (! $missingAck && $bucket === 'poller' && $exitCode === 6) {
            return 'down';
        }

        return 'failed';
    }

    /**
     * Drain all worker pools naturally up to `$graceSeconds`, escalate stragglers from SIGTERM
     * to SIGKILL, confirm child exit before releasing execution and cycle claims, and report
     * any still-running jobs in `$unresolvedIds` with their locks protected.
     *
     * @param  array<string, array{lock: RedisLock, claim_key: string, claim_token: string, exec_key: string, exec_token: string}>  $inFlightClaims
     * @param  callable(string, array<string, mixed>): void  $recordResult
     * @param  list<string>|null  $unresolvedIds
     * @return list<string> Interrupted job IDs that exceeded the natural grace deadline.
     */
    public static function drainPoolsGracefully(
        WorkerPool|PersistentWorkerPool $pollerPool,
        WorkerPool $discoveryPool,
        WorkerPool $servicesPool,
        WorkerPool $schedPool,
        array &$inFlightClaims,
        callable $recordResult,
        float $graceSeconds = 15.0,
        float $forceKillWaitSeconds = 5.0,
        ?array &$unresolvedIds = null,
    ): array {
        if ($pollerPool instanceof PersistentWorkerPool) {
            $pollerPool->beginDrain();
        }

        $hasActive = static fn (): bool => $pollerPool->activeCount() > 0
            || $discoveryPool->activeCount() > 0
            || $servicesPool->activeCount() > 0
            || $schedPool->activeCount() > 0
            || ($pollerPool instanceof PersistentWorkerPool && $pollerPool->terminatingCount() > 0);

        $reapAll = static function () use ($pollerPool, $discoveryPool, $servicesPool, $schedPool, $recordResult): void {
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
                if (! str_starts_with($jobId, '{daily:local:') && ! str_starts_with($jobId, 'daily:local:')) {
                    $jobType = match (true) {
                        str_contains($jobId, 'alerts') => 'alerting',
                        str_contains($jobId, 'billing') => 'billing',
                        str_contains($jobId, 'ping') => 'ping',
                        default => 'alerting',
                    };
                    $recordResult($jobType, $res);
                }
            }
        };

        // Phase 1: Natural drain — allow in-flight polls/jobs to complete cleanly without SIGTERM
        $graceDeadline = microtime(true) + max(0.0, $graceSeconds);
        while ($hasActive() && microtime(true) < $graceDeadline) {
            $reapAll();
            usleep(50_000);
        }
        $reapAll();

        // Phase 2: Terminate only stragglers that exceeded the grace window and reconcile their claims
        $interruptedIds = array_values(array_unique(array_merge(
            $pollerPool->activeJobIds(),
            $discoveryPool->activeJobIds(),
            $servicesPool->activeJobIds(),
            $schedPool->activeJobIds(),
        )));

        // Snapshot claims BEFORE terminateAll() because pool termination callbacks may unset
        // $inFlightClaims[$jobId] while releasing only exec_key (leaving claim_key retained).
        $stragglerClaims = [];
        foreach ($interruptedIds as $jobId) {
            if (isset($inFlightClaims[$jobId])) {
                $stragglerClaims[$jobId] = $inFlightClaims[$jobId];
            }
        }

        $pollerPool->terminateAll();
        $discoveryPool->terminateAll();
        $servicesPool->terminateAll();
        $schedPool->terminateAll();

        if ($forceKillWaitSeconds > 0.0) {
            $sigtermWait = min(2.5, max(0.2, $forceKillWaitSeconds / 2.0));
            $sigtermDeadline = microtime(true) + $sigtermWait;
            while (self::poolsHaveRunningJobs($pollerPool, $discoveryPool, $servicesPool, $schedPool) && microtime(true) < $sigtermDeadline) {
                $reapAll();
                usleep(50_000);
            }
            $reapAll();

            // Explicitly escalate any remaining WorkerPool stragglers to SIGKILL and wait for exit
            if (self::poolsHaveRunningJobs($pollerPool, $discoveryPool, $servicesPool, $schedPool)) {
                if ($pollerPool instanceof WorkerPool) {
                    $pollerPool->forceKillAll();
                }
                $discoveryPool->forceKillAll();
                $servicesPool->forceKillAll();
                $schedPool->forceKillAll();

                $sigkillDeadline = microtime(true) + max(0.5, $forceKillWaitSeconds - $sigtermWait);
                while (self::poolsHaveRunningJobs($pollerPool, $discoveryPool, $servicesPool, $schedPool) && microtime(true) < $sigkillDeadline) {
                    $reapAll();
                    usleep(50_000);
                }
                $reapAll();
            }
        } else {
            $reapAll();
        }

        // Only release locks for interrupted jobs confirmed exited; keep still-running jobs protected
        $stillAliveIds = array_values(array_unique(array_merge(
            $pollerPool->activeJobIds(),
            $discoveryPool->activeJobIds(),
            $servicesPool->activeJobIds(),
            $schedPool->activeJobIds(),
        )));
        $stillAliveSet = array_fill_keys($stillAliveIds, true);
        if ($unresolvedIds !== null) {
            $unresolvedIds = $stillAliveIds;
        }

        foreach ($stragglerClaims as $jobId => $claim) {
            if (isset($stillAliveSet[$jobId])) {
                continue;
            }
            $claim['lock']->release($claim['exec_key'], $claim['exec_token']);
            $claim['lock']->release($claim['claim_key'], $claim['claim_token']);
            unset($inFlightClaims[$jobId]);
        }

        return $interruptedIds;
    }

    /**
     * @phpstan-impure
     */
    private static function poolsHaveRunningJobs(
        WorkerPool|PersistentWorkerPool $pollerPool,
        WorkerPool $discoveryPool,
        WorkerPool $servicesPool,
        WorkerPool $schedPool,
    ): bool {
        return $pollerPool->activeCount() > 0
            || $discoveryPool->activeCount() > 0
            || $servicesPool->activeCount() > 0
            || $schedPool->activeCount() > 0;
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
     * @param  array<string, array{claim_key: string, claim_token: string, exec_token: string, expires_at: float}>  $pendingReservations
     */
    private static function prunePendingReservations(array &$pendingReservations, float $now): void
    {
        foreach ($pendingReservations as $key => $entry) {
            if ($entry['expires_at'] <= $now) {
                unset($pendingReservations[$key]);
            }
        }
    }

    /**
     * @param  list<int>  $queue
     * @param  list<array{device_id: int, retry_at: float}>  $deferred
     * @param  callable(int): string  $buildClaimKey
     * @param  callable(int): string  $buildExecKey
     * @param  callable(int): list<string>  $buildCmd
     * @param  array<string, array{claim_key: string, claim_token: string, exec_token: string, expires_at: float}>  $pendingReservations
     * @param  array<string, int>  $spawnFailures
     * @param  array<string, array{lock: RedisLock, claim_key: string, claim_token: string, exec_key: string, exec_token: string}>  $inFlightClaims
     * @param  (callable(): void)|null  $onPermanentSpawnFailure
     */
    public function drainDeviceQueue(
        array &$queue,
        array &$deferred,
        WorkerPool|PersistentWorkerPool $pool,
        RedisLock $lock,
        callable $buildClaimKey,
        callable $buildExecKey,
        string $jobPrefix,
        float $timeout,
        bool $dryRun,
        string $baseDir,
        callable $buildCmd,
        array &$pendingReservations,
        array &$spawnFailures,
        array &$inFlightClaims,
        ?callable $onPermanentSpawnFailure = null,
        ?int $lockTtl = null,
        bool $releaseOnComplete = true,
        int &$expiredUnservedIntervals = 0,
    ): void {
        // Print dry-run plan immediately regardless of memory-pressure capacity gates and without touching locks
        if ($dryRun) {
            while ($queue !== []) {
                $deviceId = array_shift($queue);
                $this->line("DRY-RUN {$jobPrefix}{$deviceId}");
            }

            return;
        }

        $effectiveTtl = $lockTtl ?? ((int) ceil($timeout) + 15);
        $execTtl = (int) ceil($timeout) + 15;
        while ($queue !== [] && $pool->hasCapacity()) {
            $deviceId = array_shift($queue);

            if ($pool instanceof PersistentWorkerPool && $pool->isDeviceInFlight($deviceId)) {
                $deferred[] = ['device_id' => $deviceId, 'retry_at' => microtime(true) + 1.0];
                continue;
            }

            $claimName = $buildClaimKey($deviceId);
            $execName = $buildExecKey($deviceId);
            $jobId = $jobPrefix . $deviceId;
            $pending = $pendingReservations[$execName] ?? null;
            $rolledOver = $pending !== null && $pending['claim_key'] !== $claimName;
            if ($rolledOver) {
                $expiredUnservedIntervals++;
            }

            $pair = $lock->acquireClaimAndExecLease(
                $claimName,
                $effectiveTtl,
                $execName,
                $execTtl,
                $rolledOver ? null : ($pending['claim_token'] ?? null),
                $pending['exec_token'] ?? null,
            );
            if ($pair['status'] === RedisLock::STATUS_UNAVAILABLE) {
                // Index unlaunched reservations by stable exec key so recovery survives both same-interval retries and interval rollovers
                if ($pair['claim_token'] !== null && $pair['exec_token'] !== null) {
                    $pendingReservations[$execName] = [
                        'claim_key' => $claimName,
                        'claim_token' => $pair['claim_token'],
                        'exec_token' => $pair['exec_token'],
                        'expires_at' => microtime(true) + max($effectiveTtl, $execTtl),
                    ];
                }
                array_unshift($queue, $deviceId);
                $lock->reconnect();
                break;
            }
            unset($pendingReservations[$execName]);

            if ($pair['status'] === RedisLock::STATUS_CLAIM_BUSY) {
                continue;
            }
            if ($pair['status'] === RedisLock::STATUS_EXEC_BUSY) {
                // Prior cycle's job is still executing; claim was NOT retained, so retry shortly within this interval
                $deferred[] = ['device_id' => $deviceId, 'retry_at' => microtime(true) + 1.0];
                continue;
            }
            if ($pair['status'] !== RedisLock::STATUS_ACQUIRED || $pair['claim_token'] === null || $pair['exec_token'] === null) {
                continue;
            }

            $claimToken = $pair['claim_token'];
            $execToken = $pair['exec_token'];

            $inFlightClaims[$jobId] = [
                'lock' => $lock,
                'claim_key' => $claimName,
                'claim_token' => $claimToken,
                'exec_key' => $execName,
                'exec_token' => $execToken,
            ];

            $onComplete = static function () use ($lock, $claimName, $claimToken, $releaseOnComplete, $execName, $execToken, $jobId, &$inFlightClaims): void {
                unset($inFlightClaims[$jobId]);
                $lock->release($execName, $execToken);
                if ($releaseOnComplete) {
                    $lock->release($claimName, $claimToken);
                }
            };

            $spawned = $pool instanceof PersistentWorkerPool
                ? $pool->dispatch($jobId, $deviceId, $timeout, $onComplete)
                : $pool->spawn(
                    $jobId,
                    $buildCmd($deviceId),
                    $timeout,
                    $onComplete,
                    $baseDir
                );

            if (! $spawned) {
                unset($inFlightClaims[$jobId]);
                $lock->release($execName, $execToken);
                $lock->release($claimName, $claimToken);

                // Distinguish transient capacity exhaustion from a genuine spawn error
                if (! $pool->hasCapacity()) {
                    $deferred[] = ['device_id' => $deviceId, 'retry_at' => microtime(true) + 0.5];
                    break;
                }

                $attempts = ($spawnFailures[$jobId] ?? 0) + 1;
                $spawnFailures[$jobId] = $attempts;
                $this->warn(sprintf('Failed to spawn worker for %s (attempt %d/%d)', $jobId, $attempts, self::MAX_SPAWN_RETRIES));

                if ($attempts >= self::MAX_SPAWN_RETRIES) {
                    unset($spawnFailures[$jobId]);
                    $this->error(sprintf('Giving up on %s for this cycle after %d failed spawn attempts', $jobId, $attempts));
                    if ($onPermanentSpawnFailure !== null) {
                        $onPermanentSpawnFailure();
                    }
                    continue;
                }

                // Back off failed device without starving the rest of the queue
                $backoff = 0.5 * (2 ** ($attempts - 1));
                $deferred[] = ['device_id' => $deviceId, 'retry_at' => microtime(true) + $backoff];
                continue;
            }

            unset($spawnFailures[$jobId]);
        }
    }

    /**
     * Dispatch a scheduled task at most once per wall-clock interval using an atomic claim+exec pair.
     *
     * Returns `DISPATCH_HANDLED` when spawned, dry-run, or already claimed by a peer;
     * returns `DISPATCH_RETRY` when the prior execution is still running (without consuming the claim),
     * the pool is full, Redis is unavailable, or process spawning fails.
     *
     * @param  list<string>  $cmd
     * @param  array<string, array{claim_key: string, claim_token: string, exec_token: string, expires_at: float}>  $pendingReservations
     * @param  array<string, array{lock: RedisLock, claim_key: string, claim_token: string, exec_key: string, exec_token: string}>  $inFlightClaims
     * @return self::DISPATCH_HANDLED|self::DISPATCH_RETRY
     */
    public function dispatchIntervalSingleton(
        WorkerPool $pool,
        RedisLock $lock,
        string $claimName,
        string $execName,
        int $claimTtlSeconds,
        int $execTimeoutSeconds,
        array $cmd,
        bool $dryRun,
        string $baseDir,
        array &$pendingReservations,
        array &$inFlightClaims,
        int &$expiredUnservedIntervals = 0,
    ): string {
        if ($dryRun) {
            $this->line("DRY-RUN {$claimName}");

            return self::DISPATCH_HANDLED;
        }

        if (! $pool->hasCapacity()) {
            return self::DISPATCH_RETRY;
        }

        $execTtl = $execTimeoutSeconds + 15;
        $pending = $pendingReservations[$execName] ?? null;
        $rolledOver = $pending !== null && $pending['claim_key'] !== $claimName;
        if ($rolledOver) {
            $expiredUnservedIntervals++;
        }

        $pair = $lock->acquireClaimAndExecLease(
            $claimName,
            $claimTtlSeconds,
            $execName,
            $execTtl,
            $rolledOver ? null : ($pending['claim_token'] ?? null),
            $pending['exec_token'] ?? null,
        );

        if ($pair['status'] === RedisLock::STATUS_UNAVAILABLE) {
            if ($pair['claim_token'] !== null && $pair['exec_token'] !== null) {
                $pendingReservations[$execName] = [
                    'claim_key' => $claimName,
                    'claim_token' => $pair['claim_token'],
                    'exec_token' => $pair['exec_token'],
                    'expires_at' => microtime(true) + max($claimTtlSeconds, $execTtl),
                ];
            }
            $lock->reconnect();

            return self::DISPATCH_RETRY;
        }
        unset($pendingReservations[$execName]);

        if ($pair['status'] === RedisLock::STATUS_CLAIM_BUSY) {
            return self::DISPATCH_HANDLED;
        }
        if ($pair['status'] !== RedisLock::STATUS_ACQUIRED || $pair['claim_token'] === null || $pair['exec_token'] === null) {
            // Prior interval's execution is still running; no claim was retained so retry shortly within this interval
            return self::DISPATCH_RETRY;
        }

        $claimToken = $pair['claim_token'];
        $execToken = $pair['exec_token'];

        $inFlightClaims[$claimName] = [
            'lock' => $lock,
            'claim_key' => $claimName,
            'claim_token' => $claimToken,
            'exec_key' => $execName,
            'exec_token' => $execToken,
        ];

        $spawned = $pool->spawn(
            $claimName,
            $cmd,
            (float) $execTimeoutSeconds,
            static function () use ($lock, $execName, $execToken, $claimName, &$inFlightClaims): void {
                unset($inFlightClaims[$claimName]);
                $lock->release($execName, $execToken);
            },
            $baseDir
        );

        if (! $spawned) {
            unset($inFlightClaims[$claimName]);
            $lock->release($execName, $execToken);
            $lock->release($claimName, $claimToken);

            return self::DISPATCH_RETRY;
        }

        return self::DISPATCH_HANDLED;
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
                Log::warning('Dispatcher cluster health update failed: ' . $throwable->getMessage());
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
