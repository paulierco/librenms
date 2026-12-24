#!/usr/bin/env php
<?php

declare(strict_types=1);

require_once __DIR__ . "/src/Config.php";
require_once __DIR__ . "/src/AsyncIcmpPinger.php";

use FastPingPhp\AsyncIcmpPinger;
use FastPingPhp\Config;

$cmd = $argv[1] ?? "help";
$configPath = "";
for ($i = 2; $i < count($argv); $i++) {
    if (($argv[$i] === "--config" || $argv[$i] === "-c") && isset($argv[$i + 1])) {
        $configPath = $argv[++$i];
    }
}

if ($cmd !== "ping-once" && $cmd !== "run") {
    fwrite(STDERR, "Usage: librenms-fast-ping.php <ping-once|run> --config <path.toml>\n");
    exit($cmd === "help" || $cmd === "--help" ? 0 : 1);
}
if ($configPath === "") {
    fwrite(STDERR, "Error: --config <path.toml> is required\n");
    exit(1);
}

$cfg = Config::load($configPath);
$u = parse_url((string) $cfg->get("database", "url", ""));
$dsn = sprintf("mysql:host=%s;port=%d;dbname=%s;charset=utf8mb4", $u["host"] ?? "127.0.0.1", $u["port"] ?? 3306, ltrim($u["path"] ?? "/librenms", "/"));
$pdo = new \PDO($dsn, urldecode($u["user"] ?? "librenms"), urldecode($u["pass"] ?? ""), [
    \PDO::ATTR_ERRMODE => \PDO::ERRMODE_EXCEPTION,
    \PDO::ATTR_DEFAULT_FETCH_MODE => \PDO::FETCH_ASSOC,
]);

$pollerGroups = array_map("intval", (array) $cfg->get("general", "poller_groups", []));
$dryRun = (bool) $cfg->get("general", "dry_run", false);
$intervalSecs = max(5, (int) $cfg->get("general", "interval_secs", 15));

$loadTargets = function () use ($pdo, $pollerGroups): array {
    $params = [];
    $sql = "SELECT d.device_id, d.hostname, d.overwrite_ip, d.ip FROM devices d "
         . "INNER JOIN device_polling_methods m ON m.device_id = d.device_id AND m.method_type = \x27icmp\x27 AND m.enabled = 1 "
         . "WHERE d.disabled = 0";
    if ($pollerGroups !== []) {
        $sql .= " AND d.poller_group IN (" . implode(",", array_fill(0, count($pollerGroups), "?")) . ")";
        $params = array_values($pollerGroups);
    }
    $stmt = $pdo->prepare($sql);
    $stmt->execute($params);
    $out = [];
    while ($r = $stmt->fetch()) {
        $ip = "";
        if (!empty($r["overwrite_ip"]) && filter_var($r["overwrite_ip"], FILTER_VALIDATE_IP, FILTER_FLAG_IPV4)) {
            $ip = (string) $r["overwrite_ip"];
        } elseif (!empty($r["ip"])) {
            $inet = @inet_ntop((string) $r["ip"]);
            if ($inet !== false && filter_var($inet, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4)) {
                $ip = $inet;
            }
        }
        if ($ip === "" && filter_var($r["hostname"], FILTER_VALIDATE_IP, FILTER_FLAG_IPV4)) {
            $ip = (string) $r["hostname"];
        }
        if ($ip !== "") {
            $out[] = ["device_id" => (int) $r["device_id"], "hostname" => (string) $r["hostname"], "ip" => $ip];
        }
    }
    return $out;
};

$pinger = new AsyncIcmpPinger();

$runSweep = function () use ($loadTargets, $pinger, $cfg, $dryRun): void {
    $t0 = microtime(true);
    $targets = $loadTargets();
    $tSweep0 = microtime(true);
    $results = $pinger->sweep($targets, $cfg);
    $ts = time();

    $up = 0;
    $down = 0;
    foreach ($results as $r) {
        if ($r["up"]) {
            $up++;
        } else {
            $down++;
        }
    }

    $redisN = 0;
    $tsdbN = 0;
    if (!$dryRun && $cfg->get("redis", "enabled", false)) {
        $ru = parse_url((string) $cfg->get("redis", "url", "redis://127.0.0.1:6379/0"));
        $redis = new \Redis();
        $redis->connect($ru["host"] ?? "127.0.0.1", (int) ($ru["port"] ?? 6379), 2.0);
        $prefix = rtrim((string) $cfg->get("redis", "key_prefix", "librenms:fastping"), ":");
        $ttl = (int) $cfg->get("redis", "ttl_secs", 45);
        foreach (array_chunk($results, 2000) as $chunk) {
            $pipe = $redis->multi(\Redis::PIPELINE);
            foreach ($chunk as $r) {
                $k = "{$prefix}:device:{$r["device_id"]}:icmp";
                $pipe->hMSet($k, [
                    "up" => $r["up"] ? "1" : "0",
                    "loss_pct" => ($r["up"] && $r["loss_pct"] >= 99.5) ? "99" : (string) ((int) round($r["loss_pct"])),
                    "min_ms" => sprintf("%.3f", $r["min_ms"]),
                    "avg_ms" => sprintf("%.3f", $r["avg_ms"]),
                    "max_ms" => sprintf("%.3f", $r["max_ms"]),
                    "xmt" => (string) $r["xmt"],
                    "rcv" => (string) $r["rcv"],
                    "target" => $r["ip"],
                    "ts" => (string) $ts,
                ]);
                $pipe->expire($k, $ttl);
                $redisN++;
            }
            $pipe->exec();
        }
        $redis->close();
    }

    if (!$dryRun && $cfg->get("tsdb", "enabled", false)) {
        $url = (string) $cfg->get("tsdb", "write_url", "");
        if ($url !== "") {
            $ch = curl_init();
            $useGzip = (bool) $cfg->get("tsdb", "gzip", true);
            $batchLines = max(500, (int) $cfg->get("tsdb", "batch_lines", 5000));
            foreach (array_chunk($results, $batchLines) as $chunk) {
                $lines = [];
                foreach ($chunk as $r) {
                    $h = str_replace(["\\", ",", " ", "="], ["\\\\", "\\,", "\\ ", "\\="], $r["hostname"]);
                    $lines[] = sprintf("icmp_perf,hostname=%s xmt=%d,rcv=%d,loss=%.2f,min=%.3f,avg=%.3f,max=%.3f %d", $h, $r["xmt"], $r["rcv"], $r["loss_pct"], $r["min_ms"], $r["avg_ms"], $r["max_ms"], $ts);
                }
                $body = implode("\n", $lines) . "\n";
                $hdrs = ["Content-Type: text/plain; charset=utf-8"];
                if ($useGzip) {
                    $body = gzencode($body, 1);
                    $hdrs[] = "Content-Encoding: gzip";
                }
                curl_setopt_array($ch, [
                    CURLOPT_URL => $url,
                    CURLOPT_POST => true,
                    CURLOPT_POSTFIELDS => $body,
                    CURLOPT_HTTPHEADER => $hdrs,
                    CURLOPT_RETURNTRANSFER => true,
                    CURLOPT_TIMEOUT => 10,
                ]);
                curl_exec($ch);
                $code = (int) curl_getinfo($ch, CURLINFO_HTTP_CODE);
                if ($code >= 200 && $code < 300) {
                    $tsdbN += count($chunk);
                }
            }
            curl_close($ch);
        }
    }

    $sweepMs = (int) round((microtime(true) - $tSweep0) * 1000);
    $totalMs = (int) round((microtime(true) - $t0) * 1000);
    fprintf(
        STDERR,
        "INFO completed PHP-8.5-async fast-ping sweep devices=%d up=%d down=%d redis_n=%d tsdb_n=%d sweep_ms=%d total_ms=%d\n",
        count($results), $up, $down, $redisN, $tsdbN, $sweepMs, $totalMs
    );
};

if ($cmd === "ping-once") {
    $runSweep();
    exit(0);
}
while (true) {
    $s = microtime(true);
    $runSweep();
    $rem = $intervalSecs - (microtime(true) - $s);
    if ($rem > 0) {
        usleep((int) ($rem * 1000000));
    }
}
