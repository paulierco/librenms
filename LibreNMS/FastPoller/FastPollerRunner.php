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
     */
    public static function run(Config $cfg, bool $once = false, array $pdoOptions = [], ?callable $canWriteCallback = null): int
    {
        $db = new Db((string) $cfg->get('database', 'url', ''), (string) $cfg->get('database', 'app_key', ''), $pdoOptions);
        $pollerGroups = array_map(intval(...), (array) $cfg->get('general', 'poller_groups', []));
        $dryRun = (bool) $cfg->get('general', 'dry_run', false);
        $writeBack = (bool) $cfg->get('database', 'write_back_enabled', false);
        $batchSize = max(100, (int) $cfg->get('database', 'write_batch_size', 500));
        $rateFlushInterval = max(0, (int) $cfg->get('database', 'rate_flush_interval_secs', 300));
        $emitEventlog = (bool) $cfg->get('database', 'emit_eventlog', true);
        $intervalSecs = max(5, (int) $cfg->get('polling', 'snmp_interval_secs', 60));
        $leaseToken = (gethostname() ?: 'node') . ':' . getmypid() . ':' . bin2hex(random_bytes(6));
        $leaseTtl = max(90, $intervalSecs * 2);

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
            $canWriteCallback,
            $leaseToken,
            $leaseTtl,
        ): bool {
            $t0 = microtime(true);
            $effectiveDryRun = $dryRun;
            if (! $effectiveDryRun && $canWriteCallback !== null && ! $canWriteCallback()) {
                fwrite(STDERR, "INFO fast-poller integration disabled or coordination unavailable; running cycle observe-only\n");
                $effectiveDryRun = true;
            }
            if (! $effectiveDryRun && (bool) $cfg->get('redis', 'enabled', false)) {
                if (! Sinks::acquireGroupLease($cfg, $pollerGroups, $leaseToken, $leaseTtl)) {
                    fwrite(STDERR, "WARN another fast-poller instance owns the lease for these poller groups; running cycle observe-only\n");
                    $effectiveDryRun = true;
                }
            }
            try {
                $devices = $db->loadInventory($pollerGroups);
            } catch (\Throwable $throwable) {
                fwrite(STDERR, 'WARN inventory load failed: ' . $throwable->getMessage() . "\n");

                return false;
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
            }
            $hotPath->pruneState($activeDeviceIds, $activeSensorIds);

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

            if (! $effectiveDryRun) {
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
                        // Only check rate flush window once we actually have previous baselines; defer advancing until flush succeeds
                        $doRateFlush = $prevPortCounters !== [] && $hotPath->isTelemetrySqlFlushDue($nowTs, $rateFlushInterval);
                        $rateUpdates = [];
                        $trafficPids = [];
                        $nextPortCounters = $prevPortCounters;

                        foreach ($res['port_updates'] as $pu) {
                            if (isset($pu['port_id'], $pu['speed']) && (int) $pu['speed'] > 0) {
                                $portSpeedById[(int) $pu['port_id']] = (int) $pu['speed'];
                            }
                        }

                        foreach ($res['port_counters'] ?? [] as $cur) {
                            $pid = $cur['port_id'];
                            if (isset($cur['device_id']) && isset($failedPortDevices[$cur['device_id']])) {
                                continue;
                            }
                            $prev = $prevPortCounters[$pid] ?? null;
                            if ($prev !== null && $cur['ts'] > $prev['ts']) {
                                $dt = $cur['ts'] - $prev['ts'];
                                $ifSpeed = (int) ($cur['ifSpeed'] ?? $portSpeedById[$pid] ?? 0);
                                $maxOctetRate = self::maxOctetRateForSpeed($ifSpeed);
                                $maxPktRate = self::maxPktRateForSpeed($ifSpeed);
                                $maxErrRate = min($maxPktRate, 10_000_000);

                                $inRate = self::calculateCounterRate($cur['in_oct'], $prev['in_oct'], $dt, 64, $maxOctetRate);
                                $outRate = self::calculateCounterRate($cur['out_oct'], $prev['out_oct'], $dt, 64, $maxOctetRate);
                                $inDelta = self::subtractCounter($cur['in_oct'], $prev['in_oct'], 64, $dt, $maxOctetRate);
                                $outDelta = self::subtractCounter($cur['out_oct'], $prev['out_oct'], 64, $dt, $maxOctetRate);
                                // Track traffic every cycle independent of SQL rate_flush_interval_secs
                                if (($inDelta !== null && $inDelta > 0) || ($outDelta !== null && $outDelta > 0)) {
                                    $trafficPids[$pid] = true;
                                }
                                if ($doRateFlush && $inRate !== null && $outRate !== null) {
                                    $rateUpdates[] = [
                                        'port_id' => $pid,
                                        'in_oct_rate' => $inRate,
                                        'out_oct_rate' => $outRate,
                                        'in_pkt_rate' => self::calculateCounterRate($cur['in_pkt'], $prev['in_pkt'], $dt, 64, $maxPktRate),
                                        'out_pkt_rate' => self::calculateCounterRate($cur['out_pkt'], $prev['out_pkt'], $dt, 64, $maxPktRate),
                                        'in_err_rate' => self::calculateCounterRate($cur['in_err'], $prev['in_err'], $dt, 32, $maxErrRate),
                                        'out_err_rate' => self::calculateCounterRate($cur['out_err'], $prev['out_err'], $dt, 32, $maxErrRate),
                                    ];
                                }
                            }
                            $nextPortCounters[$pid] = $cur;
                        }
                        if ($rateUpdates !== []) {
                            $dbWritten += $db->flushPortRateUpdates($rateUpdates, $batchSize);
                        }
                        // Commit baselines and flush timestamp ONLY after flushPortRateUpdates() succeeds
                        $prevPortCounters = $nextPortCounters;
                        if ($doRateFlush) {
                            $hotPath->markTelemetrySqlFlushed($nowTs);
                        }

                        // Change-only port_activity tracking (zero steady-state SQL writes)
                        $activityObs = [];
                        foreach ($res['port_counters'] ?? [] as $pc) {
                            if (isset($pc['port_id'], $pc['device_id']) && ! isset($failedPortDevices[$pc['device_id']])) {
                                $pid = (int) $pc['port_id'];
                                $activityObs[] = [
                                    'port_id' => $pid,
                                    'device_id' => (int) $pc['device_id'],
                                    'oper_status' => (string) ($pc['oper_status'] ?? 'unknown'),
                                    'has_traffic' => isset($trafficPids[$pid]),
                                ];
                            }
                        }
                        if ($activityObs !== [] && class_exists(PortActivityTracker::class)) {
                            try {
                                $actWritten = PortActivityTracker::flushBatchActivity($activityObs, $nowTs);
                                if ($actWritten < 0) {
                                    fwrite(STDERR, "WARN port_activity flush returned unexpected count: {$actWritten}\n");
                                }
                            } catch (\Throwable $actErr) {
                                fwrite(STDERR, 'WARN port_activity flush failed: ' . $actErr->getMessage() . "\n");
                            }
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
            $ok = $runCycle();
            if (! $dryRun && (bool) $cfg->get('redis', 'enabled', false)) {
                Sinks::releaseGroupLease($cfg, $pollerGroups, $leaseToken);
            }

            return $ok ? 0 : 1;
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
        if (! $dryRun && (bool) $cfg->get('redis', 'enabled', false)) {
            Sinks::releaseGroupLease($cfg, $pollerGroups, $leaseToken);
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
