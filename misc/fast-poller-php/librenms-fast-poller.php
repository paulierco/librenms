#!/usr/bin/env php
<?php

declare(strict_types=1);

require_once __DIR__ . "/src/Config.php";
require_once __DIR__ . "/src/Ber.php";
require_once __DIR__ . "/src/SnmpV3.php";
require_once __DIR__ . "/src/Db.php";
require_once __DIR__ . "/src/Sinks.php";
require_once __DIR__ . "/src/HotPathEngine.php";
require_once __DIR__ . "/src/AsyncSnmpPoller.php";

use FastPollerPhp\AsyncSnmpPoller;
use FastPollerPhp\Config;
use FastPollerPhp\Db;
use FastPollerPhp\HotPathEngine;
use FastPollerPhp\Sinks;

$cmd = $argv[1] ?? "help";
$configPath = "";
for ($i = 2; $i < count($argv); $i++) {
    if (($argv[$i] === "--config" || $argv[$i] === "-c") && isset($argv[$i + 1])) {
        $configPath = $argv[++$i];
    }
}

if ($cmd !== "poll-once" && $cmd !== "run") {
    fwrite(STDERR, "Usage: librenms-fast-poller.php <poll-once|run> --config <path.toml>\n");
    exit($cmd === "help" || $cmd === "--help" ? 0 : 1);
}
if ($configPath === "") {
    fwrite(STDERR, "Error: --config <path.toml> is required\n");
    exit(1);
}

$cfg = Config::load($configPath);
$db = new Db((string) $cfg->get("database", "url", ""), (string) $cfg->get("database", "app_key", ""));
$pollerGroups = array_map("intval", (array) $cfg->get("general", "poller_groups", []));
$dryRun = (bool) $cfg->get("general", "dry_run", false);
$writeBack = (bool) $cfg->get("database", "write_back_enabled", false);
$batchSize = max(100, (int) $cfg->get("database", "write_batch_size", 500));
$rateFlushInterval = max(0, (int) $cfg->get("database", "rate_flush_interval_secs", 300));
$emitEventlog = (bool) $cfg->get("database", "emit_eventlog", true);
$intervalSecs = max(5, (int) $cfg->get("polling", "snmp_interval_secs", 60));

$poller = new AsyncSnmpPoller();
$hotPath = new HotPathEngine();
/** @var array<int, array{device_id?:int, port_id:int, ts:int, in_oct:int, out_oct:int, in_pkt:?int, out_pkt:?int, in_err:?int, out_err:?int}> $prevPortCounters */
$prevPortCounters = [];

$runCycle = function () use ($db, $poller, $hotPath, &$prevPortCounters, $cfg, $pollerGroups, $dryRun, $writeBack, $batchSize, $rateFlushInterval, $emitEventlog): bool {
    $t0 = microtime(true);
    $devices = $db->loadInventory($pollerGroups);
    $tInv = microtime(true);

    $res = $poller->pollAll($devices, $cfg);

    $dbWritten = 0;
    $redisWritten = 0;
    $rrdWritten = 0;
    $tsdbWritten = 0;
    $cycleOk = true;

    if (!$dryRun) {
        $rrdEnabled = (bool) $cfg->get("rrdcached", "enabled", false);
        $tsdbEnabled = (bool) $cfg->get("tsdb", "enabled", false);
        $hasTimeSeriesSink = $rrdEnabled || $tsdbEnabled;

        $rrdOk = true;
        $rrdFailedModules = [];
        $tsdbOk = true;
        $dbOk = true;

        // 1. Write time-series sinks FIRST so Redis skip markers never hide failed storage writes
        if ($rrdEnabled) {
            try {
                $rrdRes = Sinks::writeRrdcachedTracked($cfg, $res["rrd_items"] ?? []);
                $rrdWritten = $rrdRes["written"];
                $rrdFailedModules = $rrdRes["failed_modules"];
                $rrdOk = $rrdRes["unattributed_errors"] === 0;
            } catch (\Throwable $e) {
                $rrdOk = false;
                fwrite(STDERR, "WARN rrdcached write failed: " . $e->getMessage() . "\n");
            }
        }
        if ($tsdbEnabled) {
            try {
                $tsdbWritten = Sinks::writeTsdb($cfg, $res["tsdb_lines"]);
                $tsdbOk = $tsdbWritten === count($res["tsdb_lines"]);
            } catch (\Throwable $e) {
                $tsdbOk = false;
                fwrite(STDERR, "WARN tsdb write failed: " . $e->getMessage() . "\n");
            }
        }

        // Strip skip eligibility ONLY for specific device:module pairs that had RRD line rejections (e.g. missing .rrd file)
        $redisStates = $res["redis_states"];
        $failedPortDevices = [];
        if ($rrdFailedModules !== []) {
            $flagMap = ["ports" => "ports_ok", "processors" => "procs_ok", "mempools" => "mems_ok", "sensors" => "sensors_ok"];
            foreach ($redisStates as &$st) {
                $did = $st["device_id"];
                foreach ($flagMap as $mod => $flag) {
                    if (isset($rrdFailedModules["{$did}:{$mod}"])) {
                        $st[$flag] = false;
                        if ($mod === "ports") {
                            $failedPortDevices[$did] = true;
                        }
                    }
                }
            }
            unset($st);
        }

        // 2. Write SQL updates ONLY if required time-series sinks succeeded, filtering out any RRD-rejected device:module pairs
        if ($writeBack && $hasTimeSeriesSink && $rrdOk && $tsdbOk) {
            try {
                $filterMod = static function (array $rows, string $mod) use ($rrdFailedModules): array {
                    if ($rrdFailedModules === []) {
                        return $rows;
                    }
                    return array_values(array_filter(
                        $rows,
                        static fn (array $r): bool => !isset($r["device_id"]) || !isset($rrdFailedModules[$r["device_id"] . ":" . $mod])
                    ));
                };

                $dbWritten = $db->flushBatchedUpdates(
                    $filterMod($res["port_updates"], "ports"),
                    $filterMod($res["proc_updates"], "processors"),
                    $filterMod($res["mem_updates"], "mempools"),
                    $batchSize,
                    $filterMod($res["sensor_updates"] ?? [], "sensors"),
                    $emitEventlog
                );

                $nowTs = (int) ($res["ts"] ?? time());
                $doRateFlush = $hotPath->shouldFlushTelemetrySql($nowTs, $rateFlushInterval);
                $rateUpdates = [];
                foreach ($res["port_counters"] ?? [] as $cur) {
                    $pid = $cur["port_id"];
                    if (isset($cur["device_id"]) && isset($failedPortDevices[$cur["device_id"]])) {
                        continue;
                    }
                    $prev = $prevPortCounters[$pid] ?? null;
                    if ($doRateFlush && $prev !== null && $cur["ts"] > $prev["ts"]) {
                        $dt = $cur["ts"] - $prev["ts"];
                        // Always update octet rates when monotonic; optional packet/error rates update independently when present
                        if ($cur["in_oct"] >= $prev["in_oct"] && $cur["out_oct"] >= $prev["out_oct"]) {
                            $calcOptRate = static function (?int $c, ?int $p, int $dt): ?int {
                                if ($c === null || $p === null || $c < $p) {
                                    return null;
                                }
                                return (int) round(($c - $p) / $dt);
                            };
                            $rateUpdates[] = [
                                "port_id" => $pid,
                                "in_oct_rate" => (int) round(($cur["in_oct"] - $prev["in_oct"]) / $dt),
                                "out_oct_rate" => (int) round(($cur["out_oct"] - $prev["out_oct"]) / $dt),
                                "in_pkt_rate" => $calcOptRate($cur["in_pkt"], $prev["in_pkt"], $dt),
                                "out_pkt_rate" => $calcOptRate($cur["out_pkt"], $prev["out_pkt"], $dt),
                                "in_err_rate" => $calcOptRate($cur["in_err"], $prev["in_err"], $dt),
                                "out_err_rate" => $calcOptRate($cur["out_err"], $prev["out_err"], $dt),
                            ];
                        }
                    }
                    $prevPortCounters[$pid] = $cur;
                }
                if ($rateUpdates !== []) {
                    $dbWritten += $db->flushPortRateUpdates($rateUpdates, $batchSize);
                }
            } catch (\Throwable $e) {
                $dbOk = false;
                fwrite(STDERR, "WARN SQL write failed: " . $e->getMessage() . "\n");
            }
        }

        // 3. Publish Redis skip markers ONLY after all configured sinks succeed (failed device:module pairs are explicitly cleared)
        if ($hasTimeSeriesSink && $rrdOk && $tsdbOk && $dbOk) {
            $redisWritten = Sinks::writeRedis($cfg, $redisStates);
        } else {
            $cycleOk = false;
            Sinks::invalidateRedis($cfg, $redisStates);
        }
    }

    $elapsedMs = (int) round((microtime(true) - $t0) * 1000);
    $invMs = (int) round(($tInv - $t0) * 1000);
    fprintf(
        STDERR,
        "INFO completed PHP-8.5-async SNMP cycle ok_devices=%d partial_devices=%d err_devices=%d ports=%d cpus=%d mems=%d sensors=%d snmp_packets=%d snmp_retries=%d db_written=%d redis_written=%d rrd_written=%d tsdb_written=%d inv_ms=%d elapsed_ms=%d\n",
        $res["ok_devices"],
        $res["partial_devices"] ?? 0,
        $res["err_devices"],
        $res["ports_polled"],
        $res["processors_polled"],
        $res["mempools_polled"],
        $res["sensors_polled"] ?? 0,
        $res["snmp_packets"],
        $res["snmp_retries"],
        $dbWritten,
        $redisWritten,
        $rrdWritten,
        $tsdbWritten,
        $invMs,
        $elapsedMs
    );

    return $cycleOk;
};

if ($cmd === "poll-once") {
    $ok = $runCycle();
    exit($ok ? 0 : 1);
}

while (true) {
    $start = microtime(true);
    $runCycle();
    $sleep = $intervalSecs - (microtime(true) - $start);
    if ($sleep > 0) {
        usleep((int) ($sleep * 1000000));
    }
}
