<?php

declare(strict_types=1);

namespace LibreNMS\Tests\Unit;

use App\Console\Commands\DispatcherRun;
use LibreNMS\Dispatcher\MemoryPressureGate;
use LibreNMS\Dispatcher\RedisLock;
use LibreNMS\Dispatcher\WorkerPool;
use PHPUnit\Framework\TestCase;

final class DispatcherPhpTest extends TestCase
{
    public function testRedisLockLocalModeLifecycle(): void
    {
        $lock = new RedisLock('test:', 'node-a');

        $this->assertFalse($lock->isDistributed());
        $this->assertTrue($lock->acquire('dev:1', 60));
        $this->assertFalse($lock->acquire('dev:1', 60));
        $this->assertTrue($lock->isHeldByUs('dev:1'));
        $this->assertTrue($lock->renew('dev:1', 120));
        $this->assertTrue($lock->release('dev:1'));
        $this->assertFalse($lock->isHeldByUs('dev:1'));
        $this->assertTrue($lock->acquire('dev:1', 60));
    }

    public function testMemoryPressureGateCgroupV2(): void
    {
        $tmpDir = sys_get_temp_dir() . '/dispatcher_php_unit_' . getmypid();
        @mkdir($tmpDir, 0755, true);
        file_put_contents($tmpDir . '/memory.current', '900000000');
        file_put_contents($tmpDir . '/memory.max', '1000000000');

        $highGate = new MemoryPressureGate(85.0, $tmpDir . '/memory.current', $tmpDir . '/memory.max', '/nonexistent');
        $this->assertEqualsWithDelta(90.0, (float) $highGate->usedPercent(), 0.01);
        $this->assertTrue($highGate->isUnderPressure());

        file_put_contents($tmpDir . '/memory.current', '400000000');
        $okGate = new MemoryPressureGate(85.0, $tmpDir . '/memory.current', $tmpDir . '/memory.max', '/nonexistent');
        $this->assertEqualsWithDelta(40.0, (float) $okGate->usedPercent(), 0.01);
        $this->assertFalse($okGate->isUnderPressure());

        @unlink($tmpDir . '/memory.current');
        @unlink($tmpDir . '/memory.max');
        @rmdir($tmpDir);
    }

    public function testWorkerPoolConcurrencyAndCallbacks(): void
    {
        $pool = new WorkerPool(2);
        $doneIds = [];

        $this->assertTrue($pool->spawn('job-1', [PHP_BINARY, '-r', 'usleep(20000); exit(0);'], 10.0, static function (array $r) use (&$doneIds): void {
            $doneIds[] = $r['id'];
        }));
        $this->assertTrue($pool->spawn('job-2', [PHP_BINARY, '-r', 'usleep(20000); exit(0);'], 10.0, static function (array $r) use (&$doneIds): void {
            $doneIds[] = $r['id'];
        }));
        $this->assertFalse($pool->spawn('job-3', [PHP_BINARY, '-r', 'exit(0);'], 10.0));

        $deadline = microtime(true) + 5.0;
        while ($pool->activeCount() > 0 && microtime(true) < $deadline) {
            $pool->poll();
            usleep(10_000);
        }

        $stats = $pool->stats();
        $this->assertSame(0, $stats['active']);
        $this->assertSame(2, $stats['completed']);
        $this->assertSame(0, $stats['failed']);
        $this->assertCount(2, $doneIds);
    }

    public function testParsePollerGroups(): void
    {
        $this->assertSame([0, 2, 5], DispatcherRun::parsePollerGroups(' 0, 2 , foo, 5 '));
        $this->assertSame([], DispatcherRun::parsePollerGroups(''));
    }

    public function testRedisLockDistributedUnavailableAndLocalPrune(): void
    {
        $distLock = new RedisLock('test:', 'node-a', null, null, requireDistributed: true);
        $this->assertSame(RedisLock::STATUS_UNAVAILABLE, $distLock->acquireStatus('dev:1', 60));
        $this->assertSame('unavailable', $distLock->coordinationMode());

        $localLock = new RedisLock('test:', 'node-b');
        $this->assertSame('local', $localLock->coordinationMode());
        for ($i = 0; $i < 80; $i++) {
            $this->assertSame(RedisLock::STATUS_ACQUIRED, $localLock->acquireStatus("bucket:1:dev:{$i}", 1));
        }
        $localLock->pruneExpiredLocalLocks(microtime(true) + 10.0, force: true);
        $this->assertSame(0, $localLock->localLockCount());
    }

    public function testWorkerPoolDynamicResize(): void
    {
        $pool = new WorkerPool(1);
        $this->assertTrue($pool->spawn('resize-1', [PHP_BINARY, '-r', 'usleep(40000); exit(0);'], 5.0));
        $this->assertFalse($pool->hasCapacity());
        $pool->setMaxWorkers(2);
        $this->assertTrue($pool->hasCapacity());
        $pool->terminateAll();
    }

    public function testMemoryPressureGateSubtractsInactiveFileAndAppliesHysteresis(): void
    {
        $dir = sys_get_temp_dir() . '/lnms-memgate-' . uniqid('', true);
        mkdir($dir, 0777, true);
        try {
            $curPath = $dir . '/memory.current';
            $maxPath = $dir . '/memory.max';
            $statPath = $dir . '/memory.stat';

            // 900 MB current with 300 MB reclaimable inactive_file on 1000 MB limit -> effective 60% (< 85%)
            file_put_contents($maxPath, (string) 1_000_000_000);
            file_put_contents($curPath, (string) 900_000_000);
            file_put_contents($statPath, "anon 600000000\ninactive_file 300000000\n");

            $gate = new MemoryPressureGate(85, $curPath, $maxPath, '/nonexistent/meminfo', $statPath);
            $this->assertFalse($gate->isUnderPressure());

            // Effective 90% (>= 85%) triggers pressure
            file_put_contents($statPath, "anon 900000000\ninactive_file 0\n");
            $this->assertTrue($gate->isUnderPressure());

            // Drops to 83% (still above 85 - 5 = 80% resume threshold) -> stays under pressure (hysteresis)
            file_put_contents($curPath, (string) 830_000_000);
            $this->assertTrue($gate->isUnderPressure());

            // Drops to 79% (< 80% resume threshold) -> resumes
            file_put_contents($curPath, (string) 790_000_000);
            $this->assertFalse($gate->isUnderPressure());

            // Low maxUsedPercent (<= 5%) must still have a positive resume threshold (maxUsedPercent / 2)
            file_put_contents($curPath, (string) 50_000_000); // 5%
            $lowGate = new MemoryPressureGate(4.0, $curPath, $maxPath, '/nonexistent/meminfo', $statPath);
            $this->assertTrue($lowGate->isUnderPressure());
            file_put_contents($curPath, (string) 15_000_000); // 1.5% <= 2.0% -> resumes
            $this->assertFalse($lowGate->isUnderPressure());
        } finally {
            @unlink($dir . '/memory.current');
            @unlink($dir . '/memory.max');
            @unlink($dir . '/memory.stat');
            @rmdir($dir);
        }
    }
}
