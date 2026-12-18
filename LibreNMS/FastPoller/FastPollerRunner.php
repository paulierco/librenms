<?php

declare(strict_types=1);

namespace LibreNMS\FastPoller;

use LibreNMS\Util\PortActivityTracker;

/**
 * In-process orchestrator for the Pure-PHP async SNMP fast-poller loop.
 */
final class FastPollerRunner
{
    private static bool $running = true;

    public static function run(Config $cfg, bool $once = false): int
    {
        $db = new Db((string) $cfg->get('database', 'url', ''), (string) $cfg->get('database', 'app_key', ''));
        $pollerGroups = array_map(intval(...), (array) $cfg->get('general', 'poller_groups', []));
        $dryRun = (bool) $cfg->get('general', 'dry_run', false);
        $writeBack = (bool) $cfg->get('database', 'write_back_enabled', false);
        $batchSize = max(100, (int) $cfg->get('database', 'write_batch_size', 500));
        $rateFlushInterval = max(0, (int) $cfg->get('database', 'rate_flush_interval_secs', 300));
        $emitEventlog = (bool) $cfg->get('database', 'emit_eventlog', true);
        $intervalSecs = max(5, (int) $cfg->get('polling', 'snmp_interval_secs', 60));

        $poller = new AsyncSnmpPoller();
        $hotPath = new HotPathEngine();
        /** @var array<int, array{device_id?:int, port_id:int, ts:int, in_oct:int|string, out_oct:int|string, in_pkt:int|string|null, out_pkt:int|string|null, in_err:int|string|null, out_err:int|string|null}> $prevPortCounters */
        $prevPortCounters = [];

        self::$running = true;
        if (function_exists('pcntl_async_signals') && function_exists('pcntl_signal')) {
            pcntl_async_signals(true);
            $stop = static function (): void {
                self::$running = false;
            };
            pcntl_signal(SIGTERM, $stop);
            pcntl_signal(SIGINT, $stop);
        }

        $runCycle = static function () use (
            $db,
            $poller,
            $hotPath,
            &$prevPortCounters,
            $cfg,
            $pollerGroups,
            $dryRun,
            $writeBack,
            $batchSize,
            $rateFlushInterval,
            $emitEventlog,
        ): bool {
            $t0 = microtime(true);
            try {
                $devices = $db->loadInventory($pollerGroups);
            } catch (\Throwable $throwable) {
                fwrite(STDERR, 'WARN inventory load failed: ' . $throwable->getMessage() . "\n");

                return false;
            }
            $tInv = microtime(true);

            // Prune deleted/removed ports from $prevPortCounters so memory stays bounded
            if ($prevPortCounters !== []) {
                $activePortIds = [];
                foreach ($devices as $dev) {
                    foreach ($dev['ports'] as $p) {
                        $activePortIds[$p['port_id']] = true;
                    }
                }
                foreach (array_keys($prevPortCounters) as $pid) {
                    if (! isset($activePortIds[$pid])) {
                        unset($prevPortCounters[$pid]);
                    }
                }
            }

            $res = $poller->pollAll($devices, $cfg, static fn (): bool => ! self::$running);

            $dbWritten = 0;
            $redisWritten = 0;
            $rrdWritten = 0;
            $tsdbWritten = 0;
            $rrdOk = true;
            $rrdFailedModules = [];
            $tsdbOk = true;
            $dbOk = true;
            $redisWriteOk = true;
            $rrdEnabled = (bool) $cfg->get('rrdcached', 'enabled', false);
            $tsdbEnabled = (bool) $cfg->get('tsdb', 'enabled', false);
            $hasTimeSeriesSink = $rrdEnabled || $tsdbEnabled;

            if (! $dryRun) {
                // 1. Write time-series sinks FIRST so Redis skip markers never hide failed storage writes
                if ($rrdEnabled) {
                    try {
                        $rrdRes = Sinks::writeRrdcachedTracked($cfg, $res['rrd_items'] ?? []);
                        $rrdWritten = $rrdRes['written'];
                        $rrdFailedModules = $rrdRes['failed_modules'];
                        $rrdOk = $rrdRes['unattributed_errors'] === 0;
                    } catch (\Throwable $e) {
                        $rrdOk = false;
                        fwrite(STDERR, 'WARN rrdcached write failed: ' . $e->getMessage() . "\n");
                    }
                }
                if ($tsdbEnabled) {
                    try {
                        $tsdbWritten = Sinks::writeTsdb($cfg, $res['tsdb_lines']);
                        $tsdbOk = $tsdbWritten === count($res['tsdb_lines']);
                    } catch (\Throwable $e) {
                        $tsdbOk = false;
                        fwrite(STDERR, 'WARN tsdb write failed: ' . $e->getMessage() . "\n");
                    }
                }

                // Strip skip eligibility ONLY for specific device:module pairs that had RRD line rejections
                $redisStates = $res['redis_states'];
                $failedPortDevices = [];
                if ($rrdFailedModules !== []) {
                    $flagMap = [
                        'ports' => 'ports_ok',
                        'processors' => 'procs_ok',
                        'mempools' => 'mems_ok',
                        'sensors' => 'sensors_ok',
                        'storage' => 'storage_ok',
                        'bgp-peers' => 'bgp_ok',
                    ];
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

                // 2. Write SQL updates ONLY if required time-series sinks succeeded, filtering out RRD-rejected modules
                if ($writeBack && $hasTimeSeriesSink && $rrdOk && $tsdbOk) {
                    try {
                        $filterMod = static function (array $rows, string $mod) use ($rrdFailedModules): array {
                            if ($rrdFailedModules === []) {
                                return $rows;
                            }

                            return array_values(array_filter(
                                $rows,
                                static fn (array $r): bool => ! isset($r['device_id']) || ! isset($rrdFailedModules[$r['device_id'] . ':' . $mod])
                            ));
                        };

                        $dbWritten = $db->flushBatchedUpdates(
                            $filterMod($res['port_updates'], 'ports'),
                            $filterMod($res['proc_updates'], 'processors'),
                            $filterMod($res['mem_updates'], 'mempools'),
                            $batchSize,
                            $filterMod($res['sensor_updates'] ?? [], 'sensors'),
                            $emitEventlog,
                            $filterMod($res['storage_updates'] ?? [], 'storage'),
                            $filterMod($res['bgp_updates'] ?? [], 'bgp-peers'),
                        );

                        $nowTs = (int) ($res['ts'] ?? time());
                        // Only check rate flush window once we actually have previous baselines
                        $doRateFlush = $prevPortCounters !== [] && $hotPath->shouldFlushTelemetrySql($nowTs, $rateFlushInterval);
                        $rateUpdates = [];
                        $trafficPids = [];

                        $subtractUnsigned = static function (int|string $cur, int|string $prev): ?int {
                            $cs = is_int($cur) ? (string) $cur : trim($cur);
                            $ps = is_int($prev) ? (string) $prev : trim($prev);
                            if (! ctype_digit($cs) || ! ctype_digit($ps)) {
                                return null;
                            }
                            $cl = strlen($cs);
                            $pl = strlen($ps);
                            if ($cl < $pl || ($cl === $pl && strcmp($cs, $ps) < 0)) {
                                return null; // counter wrapped or reset
                            }
                            if ($cs === $ps) {
                                return 0;
                            }
                            // Exact arbitrary-precision decimal subtraction (no float rounding > 2^53)
                            $diff = '';
                            $borrow = 0;
                            for ($i = 1; $i <= $cl; $i++) {
                                $d1 = (int) $cs[$cl - $i];
                                $d2 = $i <= $pl ? (int) $ps[$pl - $i] : 0;
                                $sub = $d1 - $d2 - $borrow;
                                if ($sub < 0) {
                                    $sub += 10;
                                    $borrow = 1;
                                } else {
                                    $borrow = 0;
                                }
                                $diff = $sub . $diff;
                            }
                            $diff = ltrim($diff, '0');
                            if ($diff === '') {
                                return 0;
                            }
                            // Reject deltas exceeding PHP_INT_MAX (impossible rate / counter glitch)
                            $maxIntStr = (string) PHP_INT_MAX;
                            if (strlen($diff) > strlen($maxIntStr) || (strlen($diff) === strlen($maxIntStr) && strcmp($diff, $maxIntStr) > 0)) {
                                return null;
                            }

                            return (int) $diff;
                        };

                        $calcDeltaRate = static function (int|string|null $c, int|string|null $p, int $dt) use ($subtractUnsigned): ?int {
                            if ($c === null || $p === null || $dt <= 0) {
                                return null;
                            }
                            $delta = $subtractUnsigned($c, $p);
                            if ($delta === null) {
                                return null;
                            }

                            return (int) round($delta / $dt);
                        };
                        foreach ($res['port_counters'] ?? [] as $cur) {
                            $pid = $cur['port_id'];
                            if (isset($cur['device_id']) && isset($failedPortDevices[$cur['device_id']])) {
                                continue;
                            }
                            $prev = $prevPortCounters[$pid] ?? null;
                            if ($prev !== null && $cur['ts'] > $prev['ts']) {
                                $inDelta = $subtractUnsigned($cur['in_oct'], $prev['in_oct']);
                                $outDelta = $subtractUnsigned($cur['out_oct'], $prev['out_oct']);
                                // Track traffic every cycle independent of SQL rate_flush_interval_secs
                                if (($inDelta !== null && $inDelta > 0) || ($outDelta !== null && $outDelta > 0)) {
                                    $trafficPids[$pid] = true;
                                }
                                if ($doRateFlush) {
                                    $dt = $cur['ts'] - $prev['ts'];
                                    $inRate = $calcDeltaRate($cur['in_oct'], $prev['in_oct'], $dt);
                                    $outRate = $calcDeltaRate($cur['out_oct'], $prev['out_oct'], $dt);
                                    if ($inRate !== null && $outRate !== null) {
                                        $rateUpdates[] = [
                                            'port_id' => $pid,
                                            'in_oct_rate' => $inRate,
                                            'out_oct_rate' => $outRate,
                                            'in_pkt_rate' => $calcDeltaRate($cur['in_pkt'], $prev['in_pkt'], $dt),
                                            'out_pkt_rate' => $calcDeltaRate($cur['out_pkt'], $prev['out_pkt'], $dt),
                                            'in_err_rate' => $calcDeltaRate($cur['in_err'], $prev['in_err'], $dt),
                                            'out_err_rate' => $calcDeltaRate($cur['out_err'], $prev['out_err'], $dt),
                                        ];
                                    }
                                }
                            }
                            $prevPortCounters[$pid] = $cur;
                        }
                        if ($rateUpdates !== []) {
                            $dbWritten += $db->flushPortRateUpdates($rateUpdates, $batchSize);
                        }

                        // Change-only port_activity tracking (zero steady-state SQL writes)
                        $activityObs = [];
                        foreach ($res['port_counters'] ?? [] as $pc) {
                            if (isset($pc['port_id'], $pc['device_id']) && ! isset($failedPortDevices[$pc['device_id']])) {
                                $pid = (int) $pc['port_id'];
                                $activityObs[] = [
                                    'port_id' => $pid,
                                    'device_id' => (int) $pc['device_id'],
                                    'oper_status' => (string) ($pc['oper_status'] ?? 'down'),
                                    'has_traffic' => isset($trafficPids[$pid]),
                                ];
                            }
                        }
                        if ($activityObs !== []) {
                            PortActivityTracker::flushBatchActivity($activityObs, $nowTs);
                        }
                    } catch (\Throwable $e) {
                        $dbOk = false;
                        fwrite(STDERR, 'WARN SQL write failed: ' . $e->getMessage() . "\n");
                    }
                }

                // 3. Publish Redis skip markers ONLY when SQL write-back is enabled AND all configured sinks succeed
                if ($writeBack && $hasTimeSeriesSink && $rrdOk && $tsdbOk && $dbOk) {
                    try {
                        $redisWritten = Sinks::writeRedis($cfg, $redisStates);
                    } catch (\Throwable $e) {
                        $redisWriteOk = false;
                        fwrite(STDERR, 'WARN Redis heartbeat write failed: ' . $e->getMessage() . "\n");
                    }
                } else {
                    Sinks::invalidateRedis($cfg, $redisStates);
                }
            }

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
            );

            $elapsedMs = (int) round((microtime(true) - $t0) * 1000);
            $invMs = (int) round(($tInv - $t0) * 1000);
            fprintf(
                STDERR,
                "INFO completed PHP-8.5-async SNMP cycle ok_devices=%d partial_devices=%d err_devices=%d skipped_devices=%d ports=%d cpus=%d mems=%d sensors=%d storages=%d bgp=%d snmp_packets=%d snmp_retries=%d db_written=%d redis_written=%d rrd_written=%d tsdb_written=%d inv_ms=%d elapsed_ms=%d\n",
                $res['ok_devices'],
                $res['partial_devices'] ?? 0,
                $res['err_devices'],
                $res['skipped_devices'] ?? 0,
                $res['ports_polled'],
                $res['processors_polled'],
                $res['mempools_polled'],
                $res['sensors_polled'] ?? 0,
                $res['storages_polled'] ?? 0,
                $res['bgp_polled'] ?? 0,
                $res['snmp_packets'],
                $res['snmp_retries'],
                $dbWritten,
                $redisWritten,
                $rrdWritten,
                $tsdbWritten,
                $invMs,
                $elapsedMs
            );

            return $cycleOk;
        };

        if ($once) {
            return $runCycle() ? 0 : 1;
        }

        while (self::$running) {
            $start = microtime(true);
            $runCycle();
            $sleep = $intervalSecs - (microtime(true) - $start);
            while (self::$running && $sleep > 0) {
                $chunk = min($sleep, 0.5);
                usleep((int) ($chunk * 1_000_000));
                $sleep = $intervalSecs - (microtime(true) - $start);
            }
        }

        return 0;
    }

    /**
     * Evaluate whether a polling cycle succeeded.
     *
     * Distinguishes an empty inventory (`attempted_devices === 0`, healthy no-op) from a total
     * SNMP outage (`attempted_devices > 0 && succeeded_modules === 0`, failure), and enforces
     * sink write health when not running in dry-run mode.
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
    ): bool {
        $attemptedDevices = (int) ($pollResult['attempted_devices'] ?? ((int) ($pollResult['ok_devices'] ?? 0) + (int) ($pollResult['partial_devices'] ?? 0) + (int) ($pollResult['err_devices'] ?? 0)));
        $succeededModules = (int) ($pollResult['succeeded_modules'] ?? ((int) ($pollResult['ok_devices'] ?? 0) + (int) ($pollResult['partial_devices'] ?? 0)));

        if ($attemptedDevices > 0 && $succeededModules === 0) {
            return false;
        }

        if ($dryRun) {
            return true;
        }

        if (! $rrdOk || ! $tsdbOk || ! $dbOk || ! $redisWriteOk || $rrdFailedModules !== []) {
            return false;
        }

        return ! ($writeBack && ! $hasTimeSeriesSink);
    }
}
