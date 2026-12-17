<?php

declare(strict_types=1);

require_once __DIR__ . '/../src/RedisLock.php';
require_once __DIR__ . '/../src/MemoryPressureGate.php';
require_once __DIR__ . '/../src/WorkerPool.php';

use LibreNMS\DispatcherPhp\MemoryPressureGate;
use LibreNMS\DispatcherPhp\RedisLock;
use LibreNMS\DispatcherPhp\WorkerPool;

// 1. RedisLock local mode: acquire, double-acquire rejection, renew, release
$lockA = new RedisLock('test:', 'node-a', null);
assert($lockA->acquire('dev:1', 60) === true);
assert($lockA->acquire('dev:1', 60) === false);
assert($lockA->isHeldByUs('dev:1') === true);
assert($lockA->renew('dev:1', 120) === true);
assert($lockA->release('dev:1') === true);
assert($lockA->isHeldByUs('dev:1') === false);
assert($lockA->acquire('dev:1', 60) === true);

// 2. MemoryPressureGate with synthetic cgroup v2 files
$tmpDir = sys_get_temp_dir() . '/dispatcher_php_test_' . getmypid();
@mkdir($tmpDir, 0755, true);
file_put_contents($tmpDir . '/memory.current', '900000000');
file_put_contents($tmpDir . '/memory.max', '1000000000');

$highGate = new MemoryPressureGate(85.0, $tmpDir . '/memory.current', $tmpDir . '/memory.max', '/nonexistent');
assert(abs(($highGate->usedPercent() ?? 0.0) - 90.0) < 0.01);
assert($highGate->isUnderPressure() === true);

file_put_contents($tmpDir . '/memory.current', '400000000');
$okGate = new MemoryPressureGate(85.0, $tmpDir . '/memory.current', $tmpDir . '/memory.max', '/nonexistent');
assert(abs(($okGate->usedPercent() ?? 0.0) - 40.0) < 0.01);
assert($okGate->isUnderPressure() === false);

@unlink($tmpDir . '/memory.current');
@unlink($tmpDir . '/memory.max');
@rmdir($tmpDir);

// 3. WorkerPool concurrent spawn, completion callback, and capacity enforcement
$pool = new WorkerPool(2, $okGate);
$doneIds = [];

assert($pool->spawn('job-1', [PHP_BINARY, '-r', 'usleep(20000); exit(0);'], 10.0, static function (array $r) use (&$doneIds): void {
    $doneIds[] = $r['id'];
}) === true);
assert($pool->spawn('job-2', [PHP_BINARY, '-r', 'usleep(20000); exit(0);'], 10.0, static function (array $r) use (&$doneIds): void {
    $doneIds[] = $r['id'];
}) === true);
// Pool is full (max 2)
assert($pool->spawn('job-3', [PHP_BINARY, '-r', 'exit(0);'], 10.0) === false);

$deadline = microtime(true) + 5.0;
while ($pool->activeCount() > 0 && microtime(true) < $deadline) {
    $pool->poll();
    usleep(10_000);
}

$stats = $pool->stats();
assert($stats['active'] === 0);
assert($stats['completed'] === 2);
assert($stats['failed'] === 0);
assert(count($doneIds) === 2);

echo "DISPATCHER_PHP_SMOKE_TEST_OK\n";
