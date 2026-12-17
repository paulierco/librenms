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
$intervalSecs = max(5, (int) $cfg->get("polling", "snmp_interval_secs", 60));

$poller = new AsyncSnmpPoller();
$hotPath = new HotPathEngine();
/** @var array<int, array{ts:int, in_oct:int, out_oct:int, in_pkt:int, out_pkt:int, in_err:int, out_err:int}> $prevPortCounters */
$prevPortCounters = [];

$runCycle = function () use ($db, $poller, $hotPath, &$prevPortCounters, $cfg, $pollerGroups, $dryRun, $writeBack, $batchSize, $rateFlushInterval): void {
    $t0 = microtime(true);
    $devices = $db->loadInventory($pollerGroups);
    $tInv = microtime(true);

    $res = $poller->pollAll($devices, $cfg);

    $dbWritten = 0;
    $redisWritten = 0;
    $rrdWritten = 0;
    $tsdbWritten = 0;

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

        // 2. Write SQL updates ONLY if required time-series sinks succeeded (and exclude ports whose RRD write failed)
        if ($writeBack && $hasTimeSeriesSink && $rrdOk && $tsdbOk) {
            try {
                $dbWritten = $db->flushBatchedUpdates($res["port_updates"], $res["proc_updates"], $res["mem_updates"], $batchSize, $res["sensor_updates"] ?? []);

                $nowTs = (int) ($res["ts"] ?? time());
                $doRateFlush = $hotPath->shouldFlushTelemetrySql($nowTs, $rateFlushInterval);
                $rateUpdates = [];
                foreach ($res["port_counters"] ?? [] as $cur) {
                    $pid = $cur["port_id"];
                    if (isset($cur["device_id"]) && isset($failedPortDevices[$cur["device_id"]])) {
                        continue;
                    }
                    $prev = $prevPortCounters[$pid] ?? null;
                    $allPresent = $prev !== null
                        && $cur["ts"] > $prev["ts"]
                        && $cur["in_pkt"] !== null && $prev["in_pkt"] !== null
                        && $cur["out_pkt"] !== null && $prev["out_pkt"] !== null
                        && $cur["in_err"] !== null && $prev["in_err"] !== null
                        && $cur["out_err"] !== null && $prev["out_err"] !== null;

                    if ($doRateFlush && $allPresent) {
                        $dt = $cur["ts"] - $prev["ts"];
                        // Guard counter resets / reboots across all 6 core counter columns
                        $monotonic = $cur["in_oct"] >= $prev["in_oct"]
                            && $cur["out_oct"] >= $prev["out_oct"]
                            && $cur["in_pkt"] >= $prev["in_pkt"]
                            && $cur["out_pkt"] >= $prev["out_pkt"]
                            && $cur["in_err"] >= $prev["in_err"]
                            && $cur["out_err"] >= $prev["out_err"];

                        if ($monotonic) {
                            $dIn = $cur["in_oct"] - $prev["in_oct"];
                            $dOut = $cur["out_oct"] - $prev["out_oct"];
                            $dInPkt = $cur["in_pkt"] - $prev["in_pkt"];
                            $dOutPkt = $cur["out_pkt"] - $prev["out_pkt"];
                            $dInErr = $cur["in_err"] - $prev["in_err"];
                            $dOutErr = $cur["out_err"] - $prev["out_err"];
                            $rateUpdates[] = [
                                "port_id" => $pid,
                                "ts" => $cur["ts"],
                                "in_oct" => $cur["in_oct"],
                                "out_oct" => $cur["out_oct"],
                                "in_oct_prev" => $prev["in_oct"],
                                "out_oct_prev" => $prev["out_oct"],
                                "in_oct_delta" => $dIn,
                                "out_oct_delta" => $dOut,
                                "in_oct_rate" => (int) round($dIn / $dt),
                                "out_oct_rate" => (int) round($dOut / $dt),
                                "in_pkt" => $cur["in_pkt"],
                                "out_pkt" => $cur["out_pkt"],
                                "in_pkt_prev" => $prev["in_pkt"],
                                "out_pkt_prev" => $prev["out_pkt"],
                                "in_pkt_delta" => $dInPkt,
                                "out_pkt_delta" => $dOutPkt,
                                "in_pkt_rate" => (int) round($dInPkt / $dt),
                                "out_pkt_rate" => (int) round($dOutPkt / $dt),
                                "in_err" => $cur["in_err"],
                                "out_err" => $cur["out_err"],
                                "in_err_prev" => $prev["in_err"],
                                "out_err_prev" => $prev["out_err"],
                                "in_err_delta" => $dInErr,
                                "out_err_delta" => $dOutErr,
                                "in_err_rate" => (int) round($dInErr / $dt),
                                "out_err_rate" => (int) round($dOutErr / $dt),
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
            Sinks::invalidateRedis($cfg, $redisStates);
        }
    }

    $elapsedMs = (int) round((microtime(true) - $t0) * 1000);
    $invMs = (int) round(($tInv - $t0) * 1000);
    fprintf(
        STDERR,
        "INFO completed PHP-8.5-async SNMP cycle ok_devices=%d err_devices=%d ports=%d cpus=%d mems=%d sensors=%d snmp_packets=%d snmp_retries=%d db_written=%d redis_written=%d rrd_written=%d tsdb_written=%d inv_ms=%d elapsed_ms=%d\n",
        $res["ok_devices"],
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
};

if ($cmd === "poll-once") {
    $runCycle();
    exit(0);
}

while (true) {
    $start = microtime(true);
    $runCycle();
    $sleep = $intervalSecs - (microtime(true) - $start);
    if ($sleep > 0) {
        usleep((int) ($sleep * 1000000));
    }
}
