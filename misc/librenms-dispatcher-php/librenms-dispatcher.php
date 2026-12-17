#!/usr/bin/env php
<?php

declare(strict_types=1);

require_once __DIR__ . '/src/RedisLock.php';
require_once __DIR__ . '/src/MemoryPressureGate.php';
require_once __DIR__ . '/src/WorkerPool.php';

use LibreNMS\DispatcherPhp\MemoryPressureGate;
use LibreNMS\DispatcherPhp\RedisLock;
use LibreNMS\DispatcherPhp\WorkerPool;

$opts = getopt('', [
    'base-dir::',
    'workers::',
    'poller-group::',
    'interval::',
    'timeout::',
    'memory-limit-pct::',
    'once',
    'dry-run',
]);

$baseDir = is_string($opts['base-dir'] ?? null) ? rtrim($opts['base-dir'], '/') : dirname(__DIR__, 2);
$maxWorkers = max(1, (int) ($opts['workers'] ?? 16));
$pollerGroupRaw = is_string($opts['poller-group'] ?? null) ? trim($opts['poller-group']) : '';
$interval = max(10, (int) ($opts['interval'] ?? 300));
$timeout = max(10.0, (float) ($opts['timeout'] ?? 290));
$memLimitPct = (float) ($opts['memory-limit-pct'] ?? 85.0);
$runOnce = array_key_exists('once', $opts);
$dryRun = array_key_exists('dry-run', $opts);

/** @return array<string, string> */
function loadDotEnv(string $path): array
{
    $env = [];
    if (! is_readable($path)) {
        return $env;
    }

    foreach (file($path, FILE_IGNORE_NEW_LINES | FILE_SKIP_EMPTY_LINES) ?: [] as $line) {
        $line = trim($line);
        if ($line === '' || str_starts_with($line, '#') || ! str_contains($line, '=')) {
            continue;
        }
        [$k, $v] = explode('=', $line, 2);
        $env[trim($k)] = trim($v, " \t\n\r\0\x0B\"'");
    }

    return $env;
}

$env = loadDotEnv($baseDir . '/.env');
$dbHost = $env['DB_HOST'] ?? '127.0.0.1';
$dbPort = (int) ($env['DB_PORT'] ?? 3306);
$dbName = $env['DB_DATABASE'] ?? 'librenms';
$dbUser = $env['DB_USERNAME'] ?? 'librenms';
$dbPass = $env['DB_PASSWORD'] ?? '';

$redisHost = $env['REDIS_HOST'] ?? '';
$redisPort = (int) ($env['REDIS_PORT'] ?? 6379);
$redisPass = ($env['REDIS_PASSWORD'] ?? '') !== '' && ($env['REDIS_PASSWORD'] ?? '') !== 'null'
    ? $env['REDIS_PASSWORD']
    : null;
$redisDb = (int) ($env['REDIS_DB'] ?? 0);

$lock = RedisLock::connect($redisHost, $redisPort, $redisPass, $redisDb);
$memGate = new MemoryPressureGate($memLimitPct);
$pool = new WorkerPool($maxWorkers, $memGate);

$running = true;
if (function_exists('pcntl_async_signals') && function_exists('pcntl_signal')) {
    pcntl_async_signals(true);
    $shutdown = static function () use (&$running, $pool): void {
        $running = false;
        fwrite(STDERR, "[dispatcher-php] Shutdown signal received, draining workers...\n");
        $pool->terminateAll();
    };
    pcntl_signal(SIGTERM, $shutdown);
    pcntl_signal(SIGINT, $shutdown);
}

$dsn = sprintf('mysql:host=%s;port=%d;dbname=%s;charset=utf8mb4', $dbHost, $dbPort, $dbName);
$pdo = new PDO($dsn, $dbUser, $dbPass, [
    PDO::ATTR_ERRMODE => PDO::ERRMODE_EXCEPTION,
    PDO::ATTR_DEFAULT_FETCH_MODE => PDO::FETCH_ASSOC,
]);

$pollerGroups = [];
if ($pollerGroupRaw !== '') {
    foreach (explode(',', $pollerGroupRaw) as $g) {
        $g = trim($g);
        if ($g !== '' && ctype_digit($g)) {
            $pollerGroups[] = (int) $g;
        }
    }
}

$phpBin = PHP_BINARY;
$lnmsBin = $baseDir . '/lnms';

fwrite(
    STDOUT,
    sprintf(
        "[dispatcher-php] Started (workers=%d, interval=%ds, redis=%s, mem_gate=%.0f%%)\n",
        $maxWorkers,
        $interval,
        $lock->isDistributed() ? 'enabled' : 'local',
        $memLimitPct
    )
);

$lastCycleStart = 0.0;
/** @var list<int> $queue */
$queue = [];

while ($running) {
    $now = microtime(true);

    if ($queue === [] && ($now - $lastCycleStart) >= $interval) {
        $lastCycleStart = $now;

        if ($pollerGroups !== []) {
            $placeholders = implode(',', array_fill(0, count($pollerGroups), '?'));
            $stmt = $pdo->prepare(
                "SELECT device_id FROM devices WHERE disabled = 0 AND poller_group IN ({$placeholders}) ORDER BY last_polled ASC"
            );
            $stmt->execute($pollerGroups);
        } else {
            $stmt = $pdo->query('SELECT device_id FROM devices WHERE disabled = 0 ORDER BY last_polled ASC');
        }

        $rows = $stmt->fetchAll();
        foreach ($rows as $row) {
            $queue[] = (int) $row['device_id'];
        }

        fwrite(STDOUT, sprintf("[dispatcher-php] Queued %d devices for polling\n", count($queue)));
    }

    while ($queue !== [] && $pool->hasCapacity()) {
        $deviceId = array_shift($queue);
        $lockName = "poll:device:{$deviceId}";

        if (! $lock->acquire($lockName, (int) ceil($timeout) + 15)) {
            continue;
        }

        if ($dryRun) {
            fwrite(STDOUT, "[dispatcher-php] DRY-RUN poll device_id={$deviceId}\n");
            $lock->release($lockName);
            continue;
        }

        $cmd = [$phpBin, $lnmsBin, 'device:poll', (string) $deviceId, '--no-ansi'];
        $spawned = $pool->spawn(
            "poll:{$deviceId}",
            $cmd,
            $timeout,
            static function () use ($lock, $lockName): void {
                $lock->release($lockName);
            },
            $baseDir
        );

        if (! $spawned) {
            $lock->release($lockName);
            array_unshift($queue, $deviceId);
            break;
        }
    }

    $pool->poll();

    if ($runOnce && $queue === [] && $pool->activeCount() === 0) {
        break;
    }

    usleep(50_000); // 50ms tick
}

while ($pool->activeCount() > 0) {
    $pool->poll();
    usleep(50_000);
}

$stats = $pool->stats();
fwrite(
    STDOUT,
    sprintf(
        "[dispatcher-php] Stopped (completed=%d, failed=%d, timed_out=%d)\n",
        $stats['completed'],
        $stats['failed'],
        $stats['timed_out']
    )
);
