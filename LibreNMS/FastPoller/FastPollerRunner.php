<?php

declare(strict_types=1);

namespace LibreNMS\FastPoller;

use LibreNMS\Util\PortActivityTracker;

/**
 * In-process orchestrator for the Pure-PHP async SNMP fast-poller loop.
 */
final class FastPollerRunner
{
    private const string UINT32_MOD = '4294967296';
    private const string UINT32_MAX = '4294967295';
    private const string UINT64_MOD = '18446744073709551616';

    private static bool $running = true;

    /**
     * @param  array<int, mixed>  $pdoOptions
     * @param  (callable(): bool)|null  $canWriteCallback
     * @param  (callable(): Config)|null  $reloadConfigCallback
     */
    public static function run(
        Config $cfg,
        bool $once = false,
        array $pdoOptions = [],
        ?callable $canWriteCallback = null,
        ?callable $reloadConfigCallback = null,
    ): int {
        $db = new Db((string) $cfg->get('database', 'url', ''), (string) $cfg->get('database', 'app_key', ''), $pdoOptions);
        $leaseToken = (gethostname() ?: 'node') . ':' . getmypid() . ':' . bin2hex(random_bytes(6));

        $poller = new AsyncSnmpPoller();
        /** @var array<string, mixed> $state */
        $state = [
            'prev_port_counters' => [],
            'held_lease_groups' => null,
            'held_lease_cfg' => null,
            'held_lease_redis_fence' => 0,
            'durable_fence_epoch' => 0,
            'interval_secs' => max(5, (int) $cfg->get('polling', 'snmp_interval_secs', 60)),
            'lease_token' => $leaseToken,
            'hot_path' => new HotPathEngine(),
        ];

        self::$running = true;
        if (function_exists('pcntl_async_signals') && function_exists('pcntl_signal')) {
            pcntl_async_signals(true);
            $stop = static function (): void {
                self::$running = false;
            };
            pcntl_signal(SIGTERM, $stop);
            pcntl_signal(SIGINT, $stop);
        }

        $ops = [
            'reload_config' => $reloadConfigCallback,
            'can_write' => $canWriteCallback,
            'allocate_fence' => $db->allocateDurableFenceEpoch(...),
            'verify_fences' => $db->verifyDeviceFences(...),
            'load_inventory' => $db->loadInventory(...),
            'poll_all' => $poller->pollAll(...),
            'flush_db' => $db->flushBatchedUpdates(...),
            'flush_rates' => $db->flushPortRateUpdates(...),
            'should_stop' => static fn (): bool => ! self::$running,
        ];

        $releaseHeld = static function () use (&$state): void {
            if ($state['held_lease_cfg'] instanceof Config && is_array($state['held_lease_groups'])) {
                Sinks::releaseGroupLease($state['held_lease_cfg'], $state['held_lease_groups'], (string) $state['lease_token']);
                $state['held_lease_cfg'] = null;
                $state['held_lease_groups'] = null;
                $state['held_lease_redis_fence'] = 0;
                $state['durable_fence_epoch'] = 0;
            }
        };

        if ($once) {
            $res = self::executeCycle($cfg, $state, $ops);
            $releaseHeld();

            return $res['ok'] ? 0 : 1;
        }

        while (self::isRunning()) {
            $start = microtime(true);
            self::executeCycle($cfg, $state, $ops);
            $intervalSecs = max(5, (int) ($state['interval_secs'] ?? 60));
            $sleep = $intervalSecs - (microtime(true) - $start);
            while (self::isRunning() && $sleep > 0) {
                $chunk = min($sleep, 0.5);
                usleep((int) ($chunk * 1_000_000));
                $sleep = $intervalSecs - (microtime(true) - $start);
            }
        }
        $releaseHeld();

        return 0;
    }

    /**
     * @phpstan-impure
     */
    private static function isRunning(): bool
    {
        if (function_exists('pcntl_signal_dispatch')) {
            pcntl_signal_dispatch();
        }

        return self::$running;
    }

    /**
     * Execute a single fenced fast-poller cycle using one consistent configuration snapshot for
     * module selection, lease scope, and destination sinks.
     *
     * @param  array<string, mixed>  $state
     * @param  array<string, mixed>  $ops
     * @return array{ok:bool, lease_status:string, fence_epoch:int, snmp_packets:int, db_written:int, sql_rejected:int, rrd_written:int, redis_written:int, tsdb_written:int}
     */
    public static function executeCycle(Config $cfg, array &$state, array $ops = []): array
    {
        $t0 = microtime(true);
        $leaseToken = (string) ($state['lease_token'] ?? ((gethostname() ?: 'node') . ':' . getmypid() . ':' . bin2hex(random_bytes(6))));
        $state['lease_token'] = $leaseToken;
        if (! ($state['hot_path'] ?? null) instanceof HotPathEngine) {
            $state['hot_path'] = new HotPathEngine();
        }
        $hotPath = $state['hot_path'];
        if (! is_array($state['prev_port_counters'] ?? null)) {
            $state['prev_port_counters'] = [];
        }
        /** @var array<int, array<string, mixed>> $prevPortCounters */
        $prevPortCounters = $state['prev_port_counters'];

        $releaseHeld = static function () use (&$state, $leaseToken): void {
            if (($state['held_lease_cfg'] ?? null) instanceof Config && is_array($state['held_lease_groups'] ?? null)) {
                Sinks::releaseGroupLease($state['held_lease_cfg'], $state['held_lease_groups'], $leaseToken);
                $state['held_lease_cfg'] = null;
                $state['held_lease_groups'] = null;
                $state['held_lease_redis_fence'] = 0;
                $state['durable_fence_epoch'] = 0;
            }
        };

        $cycleCfg = $cfg;
        $reloadCb = $ops['reload_config'] ?? null;
        if (is_callable($reloadCb)) {
            try {
                $reloaded = $reloadCb();
                if (! $reloaded instanceof Config) {
                    throw new \RuntimeException('Config reload callback did not return a Config instance');
                }
                $cycleCfg = $reloaded;
            } catch (\Throwable $throwable) {
                fwrite(STDERR, 'WARN fast-poller config reload failed (fail-closed): ' . $throwable->getMessage() . "\n");
                $releaseHeld();
                self::logCycleSummary('config_error', [], 0, 0, 0, 0, 0, (int) round((microtime(true) - $t0) * 1000));

                return [
                    'ok' => false,
                    'lease_status' => 'config_error',
                    'fence_epoch' => 0,
                    'snmp_packets' => 0,
                    'db_written' => 0,
                    'sql_rejected' => 0,
                    'rrd_written' => 0,
                    'redis_written' => 0,
                    'tsdb_written' => 0,
                ];
            }
        }

        $pollerGroups = array_values(array_unique(array_map(intval(...), (array) $cycleCfg->get('general', 'poller_groups', []))));
        sort($pollerGroups, SORT_NUMERIC);
        $dryRun = (bool) $cycleCfg->get('general', 'dry_run', false);
        $integrationEnabled = (bool) $cycleCfg->get('general', 'integration_enabled', true);
        $requireLease = (bool) $cycleCfg->get('general', 'require_lease', false);
        $redisEnabled = (bool) $cycleCfg->get('redis', 'enabled', false);
        $writeBack = (bool) $cycleCfg->get('database', 'write_back_enabled', false);
        $batchSize = max(100, (int) $cycleCfg->get('database', 'write_batch_size', 500));
        $rateFlushInterval = max(0, (int) $cycleCfg->get('database', 'rate_flush_interval_secs', 300));
        $emitEventlog = (bool) $cycleCfg->get('database', 'emit_eventlog', true);
        $intervalSecs = max(5, (int) $cycleCfg->get('polling', 'snmp_interval_secs', 60));
        $state['interval_secs'] = $intervalSecs;
        $leaseTtl = max(90, $intervalSecs * 2);
        $rrdEnabled = (bool) $cycleCfg->get('rrdcached', 'enabled', false);
        $tsdbEnabled = (bool) $cycleCfg->get('tsdb', 'enabled', false);
        $hasTimeSeriesSink = $rrdEnabled || $tsdbEnabled;

        $canWriteCb = $ops['can_write'] ?? null;
        if (! $dryRun && $integrationEnabled && is_callable($canWriteCb)) {
            $integrationEnabled = (bool) $canWriteCb();
        }

        // Release previously held lease whenever disabled, dry-run, Redis disabled, or poller-group scope changed
        $heldGroups = is_array($state['held_lease_groups'] ?? null) ? $state['held_lease_groups'] : null;
        if ($heldGroups !== null && ($dryRun || ! $integrationEnabled || ! $redisEnabled || $heldGroups !== $pollerGroups)) {
            $releaseHeld();
        }

        $effectiveDryRun = $dryRun;
        $leaseStatus = 'uncoordinated';
        $fenceEpoch = 0;
        $leaseGuard = new class
        {
            public bool $held = false;
            public bool $lost = false;
            public float $lastRenewed = 0.0;
        };
        $leaseGuard->lastRenewed = microtime(true);

        $verifyLease = static function () use ($cycleCfg, $pollerGroups, $leaseToken, $leaseTtl, $leaseGuard, &$state): bool {
            if (! $leaseGuard->held) {
                return true;
            }
            if ($leaseGuard->lost) {
                return false;
            }
            $renew = Sinks::acquireGroupLeaseDetailed($cycleCfg, $pollerGroups, $leaseToken, $leaseTtl, true);
            if ($renew['status'] !== Sinks::LEASE_ACQUIRED) {
                $leaseGuard->lost = true;
                $state['held_lease_cfg'] = null;
                $state['held_lease_groups'] = null;
                $state['held_lease_redis_fence'] = 0;
                $state['durable_fence_epoch'] = 0;
                fwrite(STDERR, "WARN fast-poller lost group lease mid-cycle; aborting remaining persistence\n");

                return false;
            }
            $leaseGuard->lastRenewed = microtime(true);

            return true;
        };

        if ($dryRun) {
            $leaseStatus = 'dry_run';
        } elseif (! $integrationEnabled) {
            $leaseStatus = 'disabled';
            fwrite(STDERR, "INFO fast-poller integration disabled; standing by (skipping SNMP collection and writes)\n");
            self::logCycleSummary($leaseStatus, [], 0, 0, 0, 0, 0, (int) round((microtime(true) - $t0) * 1000));

            return [
                'ok' => true,
                'lease_status' => $leaseStatus,
                'fence_epoch' => 0,
                'snmp_packets' => 0,
                'db_written' => 0,
                'sql_rejected' => 0,
                'rrd_written' => 0,
                'redis_written' => 0,
                'tsdb_written' => 0,
            ];
        } elseif (! $redisEnabled) {
            if ($requireLease) {
                $leaseStatus = 'error';
                fwrite(STDERR, "ERROR fast-poller distributed coordination requires Redis; skipping SNMP collection and writes\n");
                self::logCycleSummary($leaseStatus, [], 0, 0, 0, 0, 0, (int) round((microtime(true) - $t0) * 1000));

                return [
                    'ok' => false,
                    'lease_status' => $leaseStatus,
                    'fence_epoch' => 0,
                    'snmp_packets' => 0,
                    'db_written' => 0,
                    'sql_rejected' => 0,
                    'rrd_written' => 0,
                    'redis_written' => 0,
                    'tsdb_written' => 0,
                ];
            }
            $leaseStatus = 'uncoordinated';
        } else {
            $prevRedisFence = (int) ($state['held_lease_redis_fence'] ?? 0);
            $prevDurableFence = (int) ($state['durable_fence_epoch'] ?? 0);
            $hadLeaseForScope = is_array($state['held_lease_groups'] ?? null)
                && $state['held_lease_groups'] === $pollerGroups
                && $prevRedisFence > 0
                && $prevDurableFence > 0;

            $isFreshAcquisition = true;
            if ($hadLeaseForScope) {
                // Attempt renew-only first so Redis restarts/expiries are always detected as fresh acquisitions
                $leaseRes = Sinks::acquireGroupLeaseDetailed($cycleCfg, $pollerGroups, $leaseToken, $leaseTtl, true);
                if ($leaseRes['status'] === Sinks::LEASE_ACQUIRED && $leaseRes['fence'] === $prevRedisFence) {
                    $isFreshAcquisition = false;
                } elseif ($leaseRes['status'] === Sinks::LEASE_CONTENDED) {
                    $leaseRes = Sinks::acquireGroupLeaseDetailed($cycleCfg, $pollerGroups, $leaseToken, $leaseTtl, false);
                }
            } else {
                $leaseRes = Sinks::acquireGroupLeaseDetailed($cycleCfg, $pollerGroups, $leaseToken, $leaseTtl, false);
            }

            if ($leaseRes['status'] === Sinks::LEASE_CONTENDED) {
                $leaseStatus = 'standby';
                $state['held_lease_cfg'] = null;
                $state['held_lease_groups'] = null;
                $state['held_lease_redis_fence'] = 0;
                $state['durable_fence_epoch'] = 0;
                fwrite(STDERR, "INFO another fast-poller instance owns an overlapping group lease; standing by (skipping SNMP collection)\n");
                self::logCycleSummary($leaseStatus, [], 0, 0, 0, 0, 0, (int) round((microtime(true) - $t0) * 1000));

                return [
                    'ok' => true,
                    'lease_status' => $leaseStatus,
                    'fence_epoch' => 0,
                    'snmp_packets' => 0,
                    'db_written' => 0,
                    'sql_rejected' => 0,
                    'rrd_written' => 0,
                    'redis_written' => 0,
                    'tsdb_written' => 0,
                ];
            }
            if ($leaseRes['status'] !== Sinks::LEASE_ACQUIRED) {
                $leaseStatus = 'error';
                $state['held_lease_cfg'] = null;
                $state['held_lease_groups'] = null;
                $state['held_lease_redis_fence'] = 0;
                $state['durable_fence_epoch'] = 0;
                fwrite(STDERR, "ERROR fast-poller Redis lease acquisition failed; skipping SNMP collection and writes\n");
                self::logCycleSummary($leaseStatus, [], 0, 0, 0, 0, 0, (int) round((microtime(true) - $t0) * 1000));

                return [
                    'ok' => false,
                    'lease_status' => $leaseStatus,
                    'fence_epoch' => 0,
                    'snmp_packets' => 0,
                    'db_written' => 0,
                    'sql_rejected' => 0,
                    'rrd_written' => 0,
                    'redis_written' => 0,
                    'tsdb_written' => 0,
                ];
            }

            $leaseStatus = 'acquired';
            $leaseGuard->held = true;
            $leaseGuard->lastRenewed = microtime(true);

            if ($isFreshAcquisition) {
                $allocateFence = $ops['allocate_fence'] ?? null;
                if (is_callable($allocateFence)) {
                    try {
                        $allocated = (int) $allocateFence($pollerGroups, $verifyLease);
                        $fenceEpoch = $allocated > 0 ? $allocated : $leaseRes['fence'];
                    } catch (\Throwable $throwable) {
                        $errStatus = $leaseGuard->lost ? 'lease_lost' : 'error';
                        if (! $leaseGuard->lost) {
                            Sinks::releaseGroupLease($cycleCfg, $pollerGroups, $leaseToken);
                        }
                        $state['held_lease_cfg'] = null;
                        $state['held_lease_groups'] = null;
                        $state['held_lease_redis_fence'] = 0;
                        $state['durable_fence_epoch'] = 0;
                        fwrite(STDERR, 'ERROR fast-poller durable fence epoch allocation failed: ' . $throwable->getMessage() . "\n");
                        self::logCycleSummary($errStatus, [], 0, 0, 0, 0, 0, (int) round((microtime(true) - $t0) * 1000));

                        return [
                            'ok' => false,
                            'lease_status' => $errStatus,
                            'fence_epoch' => 0,
                            'snmp_packets' => 0,
                            'db_written' => 0,
                            'sql_rejected' => 0,
                            'rrd_written' => 0,
                            'redis_written' => 0,
                            'tsdb_written' => 0,
                        ];
                    }
                } else {
                    $fenceEpoch = $leaseRes['fence'];
                }
            } else {
                $fenceEpoch = $prevDurableFence;
            }

            $state['held_lease_cfg'] = $cycleCfg;
            $state['held_lease_groups'] = $pollerGroups;
            $state['held_lease_redis_fence'] = $leaseRes['fence'];
            $state['durable_fence_epoch'] = $fenceEpoch;
        }

        $loadInventory = $ops['load_inventory'] ?? null;
        if (! is_callable($loadInventory)) {
            throw new \RuntimeException('FastPollerRunner::executeCycle requires load_inventory callable');
        }
        try {
            /** @var array<int, array<string, mixed>> $devices */
            $devices = $loadInventory($pollerGroups);
        } catch (\Throwable $throwable) {
            fwrite(STDERR, 'WARN inventory load failed: ' . $throwable->getMessage() . "\n");
            self::logCycleSummary($leaseStatus, [], 0, 0, 0, 0, 0, (int) round((microtime(true) - $t0) * 1000));

            return [
                'ok' => false,
                'lease_status' => $leaseStatus,
                'fence_epoch' => $fenceEpoch,
                'snmp_packets' => 0,
                'db_written' => 0,
                'sql_rejected' => 0,
                'rrd_written' => 0,
                'redis_written' => 0,
                'tsdb_written' => 0,
            ];
        }
        $tInv = microtime(true);

        // Prune deleted/removed ports & hot-path state so memory stays bounded
        $activePortIds = [];
        $portSpeedById = [];
        $activeDeviceIds = [];
        $activeSensorIds = [];
        foreach ($devices as $dev) {
            $activeDeviceIds[(int) $dev['device_id']] = true;
            foreach ($dev['ports'] as $p) {
                $pid = (int) $p['port_id'];
                $activePortIds[$pid] = true;
                $portSpeedById[$pid] = (int) ($p['speed_override'] ?? $p['ifSpeed'] ?? 0);
            }
            foreach ($dev['sensors'] ?? [] as $sn) {
                $activeSensorIds[(int) $sn['sensor_id']] = true;
            }
        }
        if ($prevPortCounters !== []) {
            foreach (array_keys($prevPortCounters) as $pid) {
                if (! isset($activePortIds[$pid])) {
                    unset($prevPortCounters[$pid]);
                }
            }
            $state['prev_port_counters'] = $prevPortCounters;
        }
        $hotPath->pruneState($activeDeviceIds, $activeSensorIds);

        $baseStop = is_callable($ops['should_stop'] ?? null)
            ? $ops['should_stop']
            : static fn (): bool => ! self::$running;
        $renewInterval = (float) max(10, intdiv($leaseTtl, 3));
        $pollStop = static function () use ($baseStop, $leaseGuard, $renewInterval, $verifyLease): bool {
            if ($baseStop()) {
                return true;
            }
            if ($leaseGuard->held && (microtime(true) - $leaseGuard->lastRenewed) >= $renewInterval) {
                return ! $verifyLease();
            }

            return false;
        };

        $pollAll = $ops['poll_all'] ?? null;
        if (! is_callable($pollAll)) {
            throw new \RuntimeException('FastPollerRunner::executeCycle requires poll_all callable');
        }
        /** @var array<string, mixed> $res */
        $res = $pollAll($devices, $cycleCfg, $pollStop);

        $dbWritten = 0;
        $redisWritten = 0;
        $rrdWritten = 0;
        $tsdbWritten = 0;
        $rrdOk = true;
        $rrdFailedModules = [];
        /** @var array<string, string> $sqlRejectedModules */
        $sqlRejectedModules = [];
        $tsdbOk = true;
        $dbOk = true;
        $redisWriteOk = true;

        $writeRrd = is_callable($ops['write_rrd'] ?? null)
            ? $ops['write_rrd']
            : Sinks::writeRrdcachedTracked(...);
        $writeTsdb = is_callable($ops['write_tsdb'] ?? null)
            ? $ops['write_tsdb']
            : Sinks::writeTsdb(...);
        $writeRedis = is_callable($ops['write_redis'] ?? null)
            ? $ops['write_redis']
            : Sinks::writeRedis(...);
        $invalidateRedis = is_callable($ops['invalidate_redis'] ?? null)
            ? $ops['invalidate_redis']
            : Sinks::invalidateRedis(...);

        $flagMap = [
            'ports' => 'ports_ok',
            'processors' => 'procs_ok',
            'mempools' => 'mems_ok',
            'sensors' => 'sensors_ok',
            'storage' => 'storage_ok',
            'bgp-peers' => 'bgp_ok',
        ];

        if (! $effectiveDryRun && ! $leaseGuard->lost) {
            // Checkpoint before time-series writes: verify lease ownership is still intact
            if ($verifyLease()) {
                // 1. Write time-series sinks FIRST so Redis skip markers never hide failed storage writes
                if ($rrdEnabled) {
                    try {
                        $rrdRes = $writeRrd($cycleCfg, $res['rrd_items'] ?? []);
                        $rrdWritten = (int) ($rrdRes['written'] ?? 0);
                        $rrdFailedModules = is_array($rrdRes['failed_modules'] ?? null) ? $rrdRes['failed_modules'] : [];
                        $rrdOk = (int) ($rrdRes['unattributed_errors'] ?? 0) === 0;
                    } catch (\Throwable $throwable) {
                        $rrdOk = false;
                        fwrite(STDERR, 'WARN rrdcached write failed: ' . $throwable->getMessage() . "\n");
                    }
                }
                if ($tsdbEnabled) {
                    try {
                        $tsdbWritten = (int) $writeTsdb($cycleCfg, $res['tsdb_lines'] ?? []);
                        $tsdbOk = $tsdbWritten === count($res['tsdb_lines'] ?? []);
                    } catch (\Throwable $throwable) {
                        $tsdbOk = false;
                        fwrite(STDERR, 'WARN tsdb write failed: ' . $throwable->getMessage() . "\n");
                    }
                }

                if (is_callable($ops['after_rrd'] ?? null)) {
                    ($ops['after_rrd'])();
                }
            }

            // Strip skip eligibility ONLY for specific device:module pairs that had RRD line rejections
            $redisStates = is_array($res['redis_states'] ?? null) ? $res['redis_states'] : [];
            $failedPortDevices = [];
            if ($rrdFailedModules !== []) {
                foreach ($redisStates as &$st) {
                    $did = $st['device_id'];
                    foreach ($flagMap as $mod => $flag) {
                        if (isset($rrdFailedModules["{$did}:{$mod}"])) {
                            $st[$flag] = false;
                            if ($mod === 'ports') {
                                $failedPortDevices[$did] = true;
                            }
                        }
                    }
                }
                unset($st);
            }

            // 2. Checkpoint before SQL writes: renew lease and reject older generations/samples/moved devices inside each SQL transaction
            if (! $leaseGuard->lost && $writeBack && $hasTimeSeriesSink && $rrdOk && $tsdbOk && $verifyLease()) {
                try {
                    /** @var array<int, int> $deviceTsById */
                    $deviceTsById = [];
                    foreach ($redisStates as $st) {
                        $stDid = (int) ($st['device_id'] ?? 0);
                        $stTs = (int) ($st['ts'] ?? 0);
                        if ($stDid > 0 && $stTs > 0) {
                            $deviceTsById[$stDid] = max($deviceTsById[$stDid] ?? 0, $stTs);
                        }
                    }
                    foreach ($res['port_counters'] ?? [] as $pcRow) {
                        $pcDid = (int) ($pcRow['device_id'] ?? 0);
                        $pcTs = (int) ($pcRow['ts'] ?? 0);
                        if ($pcDid > 0 && $pcTs > 0) {
                            $deviceTsById[$pcDid] = max($deviceTsById[$pcDid] ?? 0, $pcTs);
                        }
                    }

                    $filterMod = static function (array $rows, string $mod) use ($rrdFailedModules, $deviceTsById): array {
                        $out = [];
                        foreach ($rows as $r) {
                            $rDid = (int) ($r['device_id'] ?? 0);
                            if ($rDid > 0 && isset($rrdFailedModules["{$rDid}:{$mod}"])) {
                                continue;
                            }
                            if (! isset($r['sample_ts']) && $rDid > 0 && isset($deviceTsById[$rDid])) {
                                $r['sample_ts'] = $deviceTsById[$rDid];
                            }
                            $out[] = $r;
                        }

                        return $out;
                    };

                    $recordSqlRejection = static function (int $did, string $mod, string $reason = 'fence') use (&$sqlRejectedModules): void {
                        if ($did <= 0 || $mod === '') {
                            return;
                        }
                        $key = "{$did}:{$mod}";
                        // Preserve 'ownership' so a moved/superseded worker never invalidates another owner's Redis key
                        if (($sqlRejectedModules[$key] ?? null) !== 'ownership') {
                            $sqlRejectedModules[$key] = $reason;
                        }
                    };

                    $cycleTs = (int) ($res['ts'] ?? time());
                    $leasedGroupsArg = $leaseGuard->held ? $pollerGroups : null;

                    $portUpdatesFiltered = $filterMod($res['port_updates'] ?? [], 'ports');
                    $procUpdatesFiltered = $filterMod($res['proc_updates'] ?? [], 'processors');
                    $memUpdatesFiltered = $filterMod($res['mem_updates'] ?? [], 'mempools');
                    $sensorUpdatesFiltered = $filterMod($res['sensor_updates'] ?? [], 'sensors');
                    $storageUpdatesFiltered = $filterMod($res['storage_updates'] ?? [], 'storage');
                    $bgpUpdatesFiltered = $filterMod($res['bgp_updates'] ?? [], 'bgp-peers');

                    $flushDb = $ops['flush_db'] ?? null;
                    if (is_callable($flushDb)) {
                        $flushRes = $flushDb(
                            $portUpdatesFiltered,
                            $procUpdatesFiltered,
                            $memUpdatesFiltered,
                            $batchSize,
                            $sensorUpdatesFiltered,
                            $emitEventlog,
                            $storageUpdatesFiltered,
                            $bgpUpdatesFiltered,
                            $fenceEpoch,
                            $cycleTs,
                            $leaseGuard->held ? $verifyLease : null,
                            $leasedGroupsArg,
                            $recordSqlRejection,
                        );
                        if (is_array($flushRes)) {
                            $dbWritten = (int) ($flushRes['written'] ?? 0);
                            foreach ($flushRes['rejected_modules'] ?? [] as $k => $reason) {
                                [$dStr, $mStr] = array_pad(explode(':', (string) $k, 2), 2, '');
                                $recordSqlRejection((int) $dStr, $mStr, is_string($reason) ? $reason : 'fence');
                            }
                        } else {
                            $dbWritten = (int) $flushRes;
                        }
                    }

                    // Only check rate flush window once we actually have previous baselines; defer advancing until flush succeeds
                    $doRateFlush = $prevPortCounters !== [] && $hotPath->isTelemetrySqlFlushDue($cycleTs, $rateFlushInterval);
                    $rateUpdates = [];
                    $trafficPids = [];
                    $nextPortCounters = $prevPortCounters;

                    foreach ($res['port_updates'] ?? [] as $pu) {
                        if (isset($pu['port_id'], $pu['speed']) && (int) $pu['speed'] > 0) {
                            $portSpeedById[(int) $pu['port_id']] = (int) $pu['speed'];
                        }
                    }

                    foreach ($res['port_counters'] ?? [] as $cur) {
                        $pid = $cur['port_id'];
                        $curDid = (int) ($cur['device_id'] ?? 0);
                        if ($curDid > 0 && (isset($failedPortDevices[$curDid]) || isset($sqlRejectedModules["{$curDid}:ports"]))) {
                            continue;
                        }
                        $prev = $prevPortCounters[$pid] ?? null;
                        if ($prev !== null && $cur['ts'] > $prev['ts']) {
                            $dt = $cur['ts'] - $prev['ts'];
                            $ifSpeed = (int) ($cur['ifSpeed'] ?? $portSpeedById[$pid] ?? 0);
                            $maxOctetRate = self::maxOctetRateForSpeed($ifSpeed);
                            $maxPktRate = self::maxPktRateForSpeed($ifSpeed);
                            $maxErrRate = min($maxPktRate, 10_000_000);

                            $inOctBits = (int) ($cur['in_oct_bits'] ?? 64);
                            $outOctBits = (int) ($cur['out_oct_bits'] ?? 64);
                            $inPktBits = (int) ($cur['in_pkt_bits'] ?? 64);
                            $outPktBits = (int) ($cur['out_pkt_bits'] ?? 64);
                            $prevInOctBits = (int) ($prev['in_oct_bits'] ?? 64);
                            $prevOutOctBits = (int) ($prev['out_oct_bits'] ?? 64);
                            $prevInPktBits = (int) ($prev['in_pkt_bits'] ?? 64);
                            $prevOutPktBits = (int) ($prev['out_pkt_bits'] ?? 64);

                            $inRate = $inOctBits === $prevInOctBits
                                ? self::calculateCounterRate($cur['in_oct'], $prev['in_oct'], $dt, $inOctBits, $maxOctetRate)
                                : null;
                            $outRate = $outOctBits === $prevOutOctBits
                                ? self::calculateCounterRate($cur['out_oct'], $prev['out_oct'], $dt, $outOctBits, $maxOctetRate)
                                : null;
                            $inDelta = $inOctBits === $prevInOctBits
                                ? self::subtractCounter($cur['in_oct'], $prev['in_oct'], $inOctBits, $dt, $maxOctetRate)
                                : null;
                            $outDelta = $outOctBits === $prevOutOctBits
                                ? self::subtractCounter($cur['out_oct'], $prev['out_oct'], $outOctBits, $dt, $maxOctetRate)
                                : null;

                            // Track traffic every cycle independent of SQL rate_flush_interval_secs
                            if (($inDelta !== null && $inDelta > 0) || ($outDelta !== null && $outDelta > 0)) {
                                $trafficPids[$pid] = true;
                            }
                            if ($doRateFlush && $inRate !== null && $outRate !== null) {
                                $rateUpdates[] = [
                                    'device_id' => $curDid,
                                    'port_id' => $pid,
                                    'sample_ts' => (int) $cur['ts'],
                                    'in_oct_rate' => $inRate,
                                    'out_oct_rate' => $outRate,
                                    'in_pkt_rate' => $inPktBits === $prevInPktBits
                                        ? self::calculateCounterRate($cur['in_pkt'], $prev['in_pkt'], $dt, $inPktBits, $maxPktRate)
                                        : null,
                                    'out_pkt_rate' => $outPktBits === $prevOutPktBits
                                        ? self::calculateCounterRate($cur['out_pkt'], $prev['out_pkt'], $dt, $outPktBits, $maxPktRate)
                                        : null,
                                    'in_err_rate' => self::calculateCounterRate($cur['in_err'], $prev['in_err'], $dt, 32, $maxErrRate),
                                    'out_err_rate' => self::calculateCounterRate($cur['out_err'], $prev['out_err'], $dt, 32, $maxErrRate),
                                ];
                            }
                        }
                        $nextPortCounters[$pid] = $cur;
                    }
                    $flushRates = $ops['flush_rates'] ?? null;
                    if ($rateUpdates !== [] && is_callable($flushRates)) {
                        $rateRes = $flushRates(
                            $rateUpdates,
                            $batchSize,
                            $fenceEpoch,
                            $cycleTs,
                            $leaseGuard->held ? $verifyLease : null,
                            $leasedGroupsArg,
                            $recordSqlRejection,
                        );
                        if (is_array($rateRes)) {
                            $dbWritten += (int) ($rateRes['written'] ?? 0);
                            foreach ($rateRes['rejected_modules'] ?? [] as $k => $reason) {
                                [$dStr, $mStr] = array_pad(explode(':', (string) $k, 2), 2, '');
                                $recordSqlRejection((int) $dStr, $mStr, is_string($reason) ? $reason : 'fence');
                            }
                        } else {
                            $dbWritten += (int) $rateRes;
                        }
                    }

                    // Verify ownership/fence for unchanged polled devices (e.g. unchanged port metadata) without extra SQL writes
                    $verifyFences = $ops['verify_fences'] ?? null;
                    if (is_callable($verifyFences) && $redisStates !== []) {
                        $checkedDevices = [];
                        foreach ([$portUpdatesFiltered, $procUpdatesFiltered, $memUpdatesFiltered, $sensorUpdatesFiltered, $storageUpdatesFiltered, $bgpUpdatesFiltered, $rateUpdates] as $rows) {
                            foreach ($rows as $row) {
                                $rDid = (int) ($row['device_id'] ?? 0);
                                if ($rDid > 0) {
                                    $checkedDevices[$rDid] = true;
                                }
                            }
                        }
                        /** @var array<int, int> $unchangedToVerify */
                        $unchangedToVerify = [];
                        foreach ($redisStates as $st) {
                            $did = (int) ($st['device_id'] ?? 0);
                            if ($did <= 0 || isset($checkedDevices[$did])) {
                                continue;
                            }
                            $hasOk = array_any($flagMap, fn (string $flag): bool => ($st[$flag] ?? null) === true);
                            if ($hasOk) {
                                $unchangedToVerify[$did] = max($unchangedToVerify[$did] ?? 0, (int) ($st['ts'] ?? $cycleTs));
                            }
                        }
                        if ($unchangedToVerify !== []) {
                            $vfRes = $verifyFences($unchangedToVerify, $fenceEpoch, $leasedGroupsArg, $leaseGuard->held ? $verifyLease : null);
                            foreach ($vfRes['rejected'] ?? [] as $rDid => $reason) {
                                $rDidInt = (int) $rDid;
                                foreach ($redisStates as $st) {
                                    if ((int) ($st['device_id'] ?? 0) !== $rDidInt) {
                                        continue;
                                    }
                                    foreach ($flagMap as $mod => $flag) {
                                        if (($st[$flag] ?? null) === true) {
                                            $recordSqlRejection($rDidInt, $mod, is_string($reason) ? $reason : 'fence');
                                        }
                                    }
                                }
                            }
                        }
                    }

                    // Drop counter baselines for ports whose device had its ports SQL write rejected
                    if ($sqlRejectedModules !== []) {
                        foreach ($res['port_counters'] ?? [] as $cur) {
                            $curDid = (int) ($cur['device_id'] ?? 0);
                            $pid = $cur['port_id'];
                            if ($curDid > 0 && isset($sqlRejectedModules["{$curDid}:ports"])) {
                                if (isset($prevPortCounters[$pid])) {
                                    $nextPortCounters[$pid] = $prevPortCounters[$pid];
                                } else {
                                    unset($nextPortCounters[$pid]);
                                }
                            }
                        }
                    }

                    // Commit baselines and flush timestamp ONLY after SQL writes succeed
                    $prevPortCounters = $nextPortCounters;
                    $state['prev_port_counters'] = $prevPortCounters;
                    if ($doRateFlush) {
                        $hotPath->markTelemetrySqlFlushed($cycleTs);
                    }

                    // Change-only port_activity tracking (zero steady-state SQL writes)
                    $activityObs = [];
                    foreach ($res['port_counters'] ?? [] as $pc) {
                        $pcDid = (int) ($pc['device_id'] ?? 0);
                        if (isset($pc['port_id']) && $pcDid > 0 && ! isset($failedPortDevices[$pcDid]) && ! isset($sqlRejectedModules["{$pcDid}:ports"])) {
                            $pid = (int) $pc['port_id'];
                            $activityObs[] = [
                                'port_id' => $pid,
                                'device_id' => $pcDid,
                                'oper_status' => (string) ($pc['oper_status'] ?? 'unknown'),
                                'has_traffic' => isset($trafficPids[$pid]),
                            ];
                        }
                    }
                    if ($activityObs !== [] && class_exists(PortActivityTracker::class)) {
                        try {
                            $actWritten = PortActivityTracker::flushBatchActivity($activityObs, $cycleTs);
                            if ($actWritten < 0) {
                                fwrite(STDERR, "WARN port_activity flush returned unexpected count: {$actWritten}\n");
                            }
                        } catch (\Throwable $throwable) {
                            fwrite(STDERR, 'WARN port_activity flush failed: ' . $throwable->getMessage() . "\n");
                        }
                    }
                } catch (\Throwable $throwable) {
                    $dbOk = false;
                    fwrite(STDERR, 'WARN SQL write failed: ' . $throwable->getMessage() . "\n");
                }
            }

            // Suppress Redis success markers for any device:module rejected by SQL fencing/ownership/poll_time
            if ($sqlRejectedModules !== []) {
                foreach ($redisStates as &$st) {
                    $did = $st['device_id'];
                    foreach ($flagMap as $mod => $flag) {
                        $rejKey = "{$did}:{$mod}";
                        if (isset($sqlRejectedModules[$rejKey])) {
                            // Ownership rejection (moved group or superseded worker): suppress without touching another owner's key.
                            // Same-owner SQL rejection: invalidate via timestamp-guarded LUA_DEL_IF_NOT_NEWER so standard PHP resumes.
                            $st[$flag] = $sqlRejectedModules[$rejKey] === 'ownership' ? null : false;
                        }
                    }
                }
                unset($st);
            }

            // 3. Publish Redis skip markers ONLY while lease is still held AND all configured sinks succeeded.
            // Never invalidate another active owner's Redis markers after losing the lease.
            if (! $leaseGuard->lost) {
                if ($writeBack && $hasTimeSeriesSink && $rrdOk && $tsdbOk && $dbOk) {
                    if ($verifyLease()) {
                        try {
                            $redisWritten = (int) $writeRedis($cycleCfg, $redisStates);
                        } catch (\Throwable $throwable) {
                            $redisWriteOk = false;
                            fwrite(STDERR, 'WARN Redis heartbeat write failed: ' . $throwable->getMessage() . "\n");
                        }
                    }
                } elseif ($verifyLease()) {
                    $invalidateRedis($cycleCfg, $redisStates);
                }
            }
        }

        $sqlRejectedCount = count($sqlRejectedModules);
        $finalLeaseStatus = $leaseGuard->lost ? 'lease_lost' : $leaseStatus;
        $cycleOk = self::evaluateCycleSuccess(
            pollResult: $res,
            dryRun: $dryRun,
            writeBack: $writeBack,
            hasTimeSeriesSink: $hasTimeSeriesSink,
            rrdOk: $rrdOk,
            tsdbOk: $tsdbOk,
            dbOk: $dbOk,
            rrdFailedModules: $rrdFailedModules,
            redisWriteOk: $redisWriteOk,
            leaseStatus: $finalLeaseStatus,
            sqlRejectedCount: $sqlRejectedCount,
        );

        $elapsedMs = (int) round((microtime(true) - $t0) * 1000);
        $invMs = (int) round(($tInv - $t0) * 1000);
        self::logCycleSummary($finalLeaseStatus, $res, $dbWritten, $redisWritten, $rrdWritten, $tsdbWritten, $invMs, $elapsedMs, $sqlRejectedCount);

        return [
            'ok' => $cycleOk,
            'lease_status' => $finalLeaseStatus,
            'fence_epoch' => $fenceEpoch,
            'snmp_packets' => (int) ($res['snmp_packets'] ?? 0),
            'db_written' => $dbWritten,
            'sql_rejected' => $sqlRejectedCount,
            'rrd_written' => $rrdWritten,
            'redis_written' => $redisWritten,
            'tsdb_written' => $tsdbWritten,
        ];
    }

    /**
     * @param  array<string, mixed>  $res
     */
    private static function logCycleSummary(
        string $leaseStatus,
        array $res,
        int $dbWritten,
        int $redisWritten,
        int $rrdWritten,
        int $tsdbWritten,
        int $invMs,
        int $elapsedMs,
        int $sqlRejected = 0,
    ): void {
        fprintf(
            STDERR,
            "INFO completed PHP-8.5-async SNMP cycle lease_status=%s ok_devices=%d partial_devices=%d err_devices=%d skipped_devices=%d ports=%d cpus=%d mems=%d sensors=%d storages=%d bgp=%d snmp_packets=%d snmp_retries=%d db_written=%d sql_rejected=%d redis_written=%d rrd_written=%d tsdb_written=%d inv_ms=%d elapsed_ms=%d\n",
            $leaseStatus,
            (int) ($res['ok_devices'] ?? 0),
            (int) ($res['partial_devices'] ?? 0),
            (int) ($res['err_devices'] ?? 0),
            (int) ($res['skipped_devices'] ?? 0),
            (int) ($res['ports_polled'] ?? 0),
            (int) ($res['processors_polled'] ?? 0),
            (int) ($res['mempools_polled'] ?? 0),
            (int) ($res['sensors_polled'] ?? 0),
            (int) ($res['storages_polled'] ?? 0),
            (int) ($res['bgp_polled'] ?? 0),
            (int) ($res['snmp_packets'] ?? 0),
            (int) ($res['snmp_retries'] ?? 0),
            $dbWritten,
            $sqlRejected,
            $redisWritten,
            $rrdWritten,
            $tsdbWritten,
            $invMs,
            $elapsedMs
        );
    }

    /**
     * Evaluate whether a polling cycle succeeded.
     *
     * Distinguishes standby/disabled cycles from coordination errors (`error`, `lease_lost`, `config_error`),
     * empty inventory (`attempted_devices === 0`, healthy no-op) from total SNMP outages
     * (`attempted_devices > 0 && succeeded_modules === 0`, failure), and enforces sink write health
     * and zero SQL fence/freshness rejections when not running in dry-run mode.
     *
     * @param  array<string, mixed>  $pollResult
     * @param  array<string, true>  $rrdFailedModules
     */
    public static function evaluateCycleSuccess(
        array $pollResult,
        bool $dryRun,
        bool $writeBack,
        bool $hasTimeSeriesSink,
        bool $rrdOk,
        bool $tsdbOk,
        bool $dbOk,
        array $rrdFailedModules,
        bool $redisWriteOk,
        string $leaseStatus = 'acquired',
        int $sqlRejectedCount = 0,
    ): bool {
        if (in_array($leaseStatus, ['error', 'lease_lost', 'config_error'], true)) {
            return false;
        }
        if (in_array($leaseStatus, ['standby', 'disabled'], true)) {
            return true;
        }

        $attemptedDevices = (int) ($pollResult['attempted_devices'] ?? ((int) ($pollResult['ok_devices'] ?? 0) + (int) ($pollResult['partial_devices'] ?? 0) + (int) ($pollResult['err_devices'] ?? 0)));
        $succeededModules = (int) ($pollResult['succeeded_modules'] ?? ((int) ($pollResult['ok_devices'] ?? 0) + (int) ($pollResult['partial_devices'] ?? 0)));

        if ($attemptedDevices > 0 && $succeededModules === 0) {
            return false;
        }

        if ($dryRun) {
            return true;
        }

        if (! $rrdOk || ! $tsdbOk || ! $dbOk || ! $redisWriteOk || $rrdFailedModules !== [] || $sqlRejectedCount > 0) {
            return false;
        }

        return ! $writeBack || $hasTimeSeriesSink;
    }

    /**
     * Exact unsigned counter delta with 32-bit / 64-bit wraparound handling and optional rate-ceiling suppression.
     */
    public static function subtractCounter(
        int|string $cur,
        int|string $prev,
        int $bitWidth = 64,
        int $dt = 0,
        ?int $maxRatePerSec = null,
    ): ?int {
        $cs = self::normalizeUintString($cur);
        $ps = self::normalizeUintString($prev);
        if ($cs === null || $ps === null) {
            return null;
        }
        $cmp = self::cmpUint($cs, $ps);
        if ($cmp === 0) {
            return 0;
        }
        if ($cmp > 0) {
            $diff = self::subUint($cs, $ps);
        } else {
            // Wraparound: use 2^32 for 32-bit counters (unless values exceeded UINT32_MAX), else 2^64
            $use32 = $bitWidth === 32
                && self::cmpUint($cs, self::UINT32_MAX) <= 0
                && self::cmpUint($ps, self::UINT32_MAX) <= 0;
            $mod = $use32 ? self::UINT32_MOD : self::UINT64_MOD;
            $diff = self::subUint(self::addUint($cs, $mod), $ps);
        }

        if (self::cmpUint($diff, (string) PHP_INT_MAX) > 0) {
            return null;
        }
        $delta = (int) $diff;
        if ($maxRatePerSec !== null && $dt > 0) {
            $rate = self::roundedIntDiv($delta, $dt);
            if ($rate > $maxRatePerSec) {
                return null;
            }
        } elseif ($cmp < 0) {
            // Without an explicit ceiling or dt, reject wraps exceeding half the counter range (likely reset)
            $use32 = $bitWidth === 32
                && self::cmpUint($cs, self::UINT32_MAX) <= 0
                && self::cmpUint($ps, self::UINT32_MAX) <= 0;
            if ($use32 && $delta > 2_147_483_648) {
                return null;
            }
            if (! $use32) {
                return null;
            }
        }

        return $delta;
    }

    /**
     * Calculate rounded unsigned per-second rate with 32-bit/64-bit wraparound and overflow-safe bounds checks.
     */
    public static function calculateCounterRate(
        int|string|null $cur,
        int|string|null $prev,
        int $dt,
        int $bitWidth = 64,
        ?int $maxRatePerSec = null,
    ): ?int {
        if ($cur === null || $prev === null || $dt <= 0) {
            return null;
        }
        $delta = self::subtractCounter($cur, $prev, $bitWidth, $dt, $maxRatePerSec);
        if ($delta === null) {
            return null;
        }

        $rate = self::roundedIntDiv($delta, $dt);
        if ($maxRatePerSec !== null && $rate > $maxRatePerSec) {
            return null;
        }

        return $rate;
    }

    private static function roundedIntDiv(int $num, int $den): int
    {
        $q = intdiv($num, $den);
        $r = $num % $den;

        return ($r >= $den - $r && $q < PHP_INT_MAX) ? $q + 1 : $q;
    }

    private static function maxOctetRateForSpeed(int $ifSpeedBps): int
    {
        if ($ifSpeedBps <= 0) {
            return 1_000_000_000_000; // 1 TB/s (8 Tbps) fallback ceiling
        }
        $ceiling = ceil(($ifSpeedBps / 8.0) * 2.0);
        if (! is_finite($ceiling) || $ceiling >= 9_223_372_036_854_775_808.0) {
            return PHP_INT_MAX;
        }

        return max(125_000, (int) $ceiling);
    }

    private static function maxPktRateForSpeed(int $ifSpeedBps): int
    {
        if ($ifSpeedBps <= 0) {
            return 10_000_000_000; // 10 Bpps fallback ceiling
        }
        $ceiling = ceil(($ifSpeedBps / 512.0) * 2.0);
        if (! is_finite($ceiling) || $ceiling >= 9_223_372_036_854_775_808.0) {
            return PHP_INT_MAX;
        }

        return max(2_000, (int) $ceiling);
    }

    private static function normalizeUintString(int|string $v): ?string
    {
        if (is_int($v)) {
            return $v >= 0 ? (string) $v : null;
        }
        $s = trim($v);
        if (! ctype_digit($s)) {
            return null;
        }

        return ltrim($s, '0') ?: '0';
    }

    private static function cmpUint(string $a, string $b): int
    {
        $a = ltrim($a, '0') ?: '0';
        $b = ltrim($b, '0') ?: '0';
        $la = strlen($a);
        $lb = strlen($b);
        if ($la !== $lb) {
            return $la <=> $lb;
        }

        return strcmp($a, $b);
    }

    private static function addUint(string $a, string $b): string
    {
        $la = strlen($a);
        $lb = strlen($b);
        $max = max($la, $lb);
        $carry = 0;
        $out = '';
        for ($i = 1; $i <= $max; $i++) {
            $da = $i <= $la ? (int) $a[$la - $i] : 0;
            $db = $i <= $lb ? (int) $b[$lb - $i] : 0;
            $sum = $da + $db + $carry;
            $out = ($sum % 10) . $out;
            $carry = intdiv($sum, 10);
        }
        if ($carry > 0) {
            $out = $carry . $out;
        }

        return ltrim($out, '0') ?: '0';
    }

    private static function subUint(string $a, string $b): string
    {
        $la = strlen($a);
        $lb = strlen($b);
        $diff = '';
        $borrow = 0;
        for ($i = 1; $i <= $la; $i++) {
            $d1 = (int) $a[$la - $i];
            $d2 = $i <= $lb ? (int) $b[$lb - $i] : 0;
            $sub = $d1 - $d2 - $borrow;
            if ($sub < 0) {
                $sub += 10;
                $borrow = 1;
            } else {
                $borrow = 0;
            }
            $diff = $sub . $diff;
        }

        return ltrim($diff, '0') ?: '0';
    }
}
