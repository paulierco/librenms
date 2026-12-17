#!/usr/bin/env php
<?php

declare(strict_types=1);

require_once __DIR__ . "/src/Config.php";
require_once __DIR__ . "/src/Ber.php";
require_once __DIR__ . "/src/SnmpV3.php";
require_once __DIR__ . "/src/Db.php";
require_once __DIR__ . "/src/Sinks.php";
require_once __DIR__ . "/src/AsyncSnmpPoller.php";

use FastPollerPhp\AsyncSnmpPoller;
use FastPollerPhp\Config;
use FastPollerPhp\Db;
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
$intervalSecs = max(5, (int) $cfg->get("polling", "snmp_interval_secs", 60));

$poller = new AsyncSnmpPoller();

$runCycle = function () use ($db, $poller, $cfg, $pollerGroups, $dryRun, $writeBack, $batchSize): void {
    $t0 = microtime(true);
    $devices = $db->loadInventory($pollerGroups);
    $tInv = microtime(true);

    $res = $poller->pollAll($devices, $cfg);

    $dbWritten = 0;
    $redisWritten = 0;
    $rrdWritten = 0;
    $tsdbWritten = 0;

    if (!$dryRun) {
        if ($writeBack) {
            $dbWritten = $db->flushBatchedUpdates($res["port_updates"], $res["proc_updates"], $res["mem_updates"], $batchSize, $res["sensor_updates"] ?? []);
        }
        $redisWritten = Sinks::writeRedis($cfg, $res["redis_states"]);
        $rrdWritten = Sinks::writeRrdcached($cfg, $res["rrd_lines"]);
        $tsdbWritten = Sinks::writeTsdb($cfg, $res["tsdb_lines"]);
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
