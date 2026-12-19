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
        $this->assertSame([0, 2, 5], DispatcherRun::parsePollerGroups(' 5, 2 , 0, 2, 5 '));
        $this->assertSame([0], DispatcherRun::parsePollerGroups('0'));
        $this->assertSame([], DispatcherRun::parsePollerGroups(''));
        $this->assertSame([], DispatcherRun::parsePollerGroups('   '));

        foreach (['bad', '1,bad', '2,1,', '-1', '1.5'] as $invalid) {
            try {
                DispatcherRun::parsePollerGroups($invalid);
                $this->fail("Expected InvalidArgumentException for '{$invalid}'");
            } catch (\InvalidArgumentException) {
                $this->addToAssertionCount(1);
            }
        }
    }

    public function testRedisLockUniqueLeaseTokensPreventStaleRelease(): void
    {
        $lock = new RedisLock('test:', 'node-a');
        $lease1 = $lock->acquireLease('poll:exec:device:17', 1);
        $this->assertSame(RedisLock::STATUS_ACQUIRED, $lease1['status']);
        $this->assertNotNull($lease1['token']);

        // Simulate lease expiry via reflection on local lock timestamp
        $ref = new \ReflectionProperty($lock, 'localLocks');
        $locks = $ref->getValue($lock);
        $locks['test:poll:exec:device:17']['expires_at'] = microtime(true) - 1.0;
        $ref->setValue($lock, $locks);

        // Replacement acquisition on the SAME dispatcher gets a distinct token
        $lease2 = $lock->acquireLease('poll:exec:device:17', 60);
        $this->assertSame(RedisLock::STATUS_ACQUIRED, $lease2['status']);
        $this->assertNotNull($lease2['token']);
        $this->assertNotSame($lease1['token'], $lease2['token']);

        // Delayed release/renew from lease #1 must NOT touch lease #2
        $this->assertFalse($lock->renew('poll:exec:device:17', 120, $lease1['token']));
        $this->assertFalse($lock->release('poll:exec:device:17', $lease1['token']));
        $this->assertTrue($lock->isHeldByUs('poll:exec:device:17', $lease2['token']));
        $this->assertTrue($lock->release('poll:exec:device:17', $lease2['token']));
        $this->assertFalse($lock->isHeldByUs('poll:exec:device:17', $lease2['token']));
    }

    public function testWorkerPoolResultContractIncludesFailureDiagnostic(): void
    {
        $pool = new WorkerPool(1);
        $this->assertTrue($pool->spawn('fail-7', [PHP_BINARY, '-r', 'exit(7);'], 10.0));

        $results = [];
        $deadline = microtime(true) + 5.0;
        while ($pool->activeCount() > 0 && microtime(true) < $deadline) {
            foreach ($pool->poll() as $r) {
                $results[] = $r;
            }
            usleep(10_000);
        }

        $this->assertCount(1, $results);
        $this->assertSame(7, $results[0]['exit_code']);
        $this->assertFalse($results[0]['timed_out']);
        $this->assertFalse($results[0]['missing_ack']);
        $this->assertNotNull($results[0]['error']);
    }

    public function testPersistentWorkerPoolRejectsDuplicateInFlightDeviceAndFlagsMissingAck(): void
    {
        $tmpScript = tempnam(sys_get_temp_dir(), 'lnms_pw_test_');
        // Fake lnms worker: ignores stdin device ID and exits cleanly without DONE_PREFIX
        file_put_contents($tmpScript, "<?php\n\$line = fgets(STDIN);\nusleep(50000);\nexit(0);\n");
        try {
            $gate = new MemoryPressureGate(99.0, '/nonexistent', '/nonexistent', '/nonexistent');
            $pool = new \LibreNMS\Dispatcher\PersistentWorkerPool(2, $gate, $tmpScript, sys_get_temp_dir());
            $this->assertTrue($pool->dispatch('poll:17', 17, 5.0));
            $this->assertTrue($pool->isDeviceInFlight(17));
            // Must reject dispatching the same device while it is still in flight
            $this->assertFalse($pool->dispatch('poll:17', 17, 5.0));

            $results = [];
            $deadline = microtime(true) + 5.0;
            while ($pool->activeCount() > 0 && microtime(true) < $deadline) {
                foreach ($pool->poll() as $r) {
                    $results[] = $r;
                }
                usleep(10_000);
            }

            $this->assertCount(1, $results);
            $this->assertTrue($results[0]['missing_ack']);
            $this->assertSame(1, $results[0]['exit_code']);
            $this->assertNotNull($results[0]['error']);
            $this->assertFalse($pool->isDeviceInFlight(17));
        } finally {
            @unlink($tmpScript);
        }
    }

    public function testRedisLockDropsConnectionWithoutLocalFallbackAndRequestsReconnect(): void
    {
        $conn = $this->createStub(\Illuminate\Redis\Connections\Connection::class);
        $conn->method('__call')->willReturnCallback(static function (string $method): never {
            throw new \RuntimeException("Redis down on {$method}");
        });

        // renew() failure on non-required distributed lock clears connection & flags reconnect
        $lock = new RedisLock('test:', 'node-a', $conn, requireDistributed: false);
        $this->assertTrue($lock->isDistributed());
        $this->assertFalse($lock->shouldReconnect());
        $this->assertFalse($lock->renew('cluster:master', 120));
        $this->assertFalse($lock->isDistributed());
        $this->assertTrue($lock->shouldReconnect());
        $this->assertSame('unavailable', $lock->coordinationMode());
        $this->assertFalse($lock->isHeldByUs('cluster:master'));
        $this->assertFalse($lock->release('cluster:master'));
        $this->assertSame(RedisLock::STATUS_UNAVAILABLE, $lock->acquireStatus('dev:1', 60));

        // release() and isHeldByUs() failures also clear connection & flag reconnect
        $releaseLock = new RedisLock('test:', 'node-a', $conn, requireDistributed: false);
        $this->assertFalse($releaseLock->release('dev:1'));
        $this->assertTrue($releaseLock->shouldReconnect());

        $heldLock = new RedisLock('test:', 'node-a', $conn, requireDistributed: false);
        $this->assertFalse($heldLock->isHeldByUs('cluster:master'));
        $this->assertTrue($heldLock->shouldReconnect());

        // Pure local lock never requests reconnect
        $localLock = new RedisLock('test:', 'node-local');
        $this->assertFalse($localLock->shouldReconnect());
        $this->assertFalse($localLock->reconnect(0.0));
    }

    public function testMemoryPressureGateCgroupV2AncestorWalkReturnsMax(): void
    {
        $root = sys_get_temp_dir() . '/lnms-cgv2-' . uniqid('', true);
        $slice = $root . '/system.slice';
        $leaf = $slice . '/librenms-dispatcher.service';
        $procCgroup = $root . '/proc_cgroup';
        mkdir($leaf, 0777, true);
        try {
            file_put_contents($procCgroup, "0::/system.slice/librenms-dispatcher.service\n");
            // Root at 50%, parent slice at 88%, leaf at 40% -> max is 88%
            file_put_contents($root . '/memory.max', '1000000000');
            file_put_contents($root . '/memory.current', '500000000');
            file_put_contents($slice . '/memory.max', '1000000000');
            file_put_contents($slice . '/memory.current', '880000000');
            file_put_contents($leaf . '/memory.max', '2000000000');
            file_put_contents($leaf . '/memory.current', '800000000');

            $gate = new MemoryPressureGate(
                maxUsedPercent: 85.0,
                cgroupCurrentPath: $root . '/memory.current',
                cgroupMaxPath: $root . '/memory.max',
                procMeminfoPath: '/nonexistent/meminfo',
                procCgroupPath: $procCgroup,
                cgroupRoot: $root,
            );
            $this->assertEqualsWithDelta(88.0, (float) $gate->usedPercent(), 0.01);
            $this->assertTrue($gate->isUnderPressure());

            // Parent drops to 30%, root is max -> leaf 40% wins
            file_put_contents($root . '/memory.max', 'max');
            file_put_contents($slice . '/memory.current', '300000000');
            $this->assertEqualsWithDelta(40.0, (float) $gate->usedPercent(), 0.01);
            $this->assertFalse($gate->isUnderPressure());
        } finally {
            foreach ([$leaf, $slice, $root] as $dir) {
                @unlink($dir . '/memory.max');
                @unlink($dir . '/memory.current');
                @unlink($dir . '/memory.stat');
            }
            @unlink($procCgroup);
            @rmdir($leaf);
            @rmdir($slice);
            @rmdir($root);
        }
    }

    public function testMemoryPressureGateCgroupV1PathResolutionAndZeroInactiveFile(): void
    {
        $root = sys_get_temp_dir() . '/lnms-cgv1-' . uniqid('', true);
        $memDefault = $root . '/memory';
        $memSub = $memDefault . '/docker/abc123';
        $procCgroup = $root . '/proc_cgroup';
        mkdir($memSub, 0777, true);
        try {
            file_put_contents($procCgroup, "5:cpu,memory:/docker/abc123\n");
            file_put_contents($memSub . '/memory.usage_in_bytes', '900000000');
            file_put_contents($memSub . '/memory.limit_in_bytes', '1000000000');
            // Explicit total_inactive_file 0 must NOT fall back to cache
            file_put_contents($memSub . '/memory.stat', "total_inactive_file 0\ncache 500000000\n");

            $gate = new MemoryPressureGate(
                maxUsedPercent: 85.0,
                cgroupCurrentPath: $root . '/memory.current',
                cgroupMaxPath: $root . '/memory.max',
                procMeminfoPath: '/nonexistent/meminfo',
                procCgroupPath: $procCgroup,
                cgroupRoot: $root,
            );
            $this->assertEqualsWithDelta(90.0, (float) $gate->usedPercent(), 0.01);

            // Missing total_inactive_file falls back to cache
            file_put_contents($memSub . '/memory.stat', "cache 500000000\n");
            $this->assertEqualsWithDelta(40.0, (float) $gate->usedPercent(), 0.01);

            // Unreadable subsystem path falls back to <root>/memory
            file_put_contents($procCgroup, "5:memory:/missing/pod\n");
            file_put_contents($memDefault . '/memory.usage_in_bytes', '700000000');
            file_put_contents($memDefault . '/memory.limit_in_bytes', '1000000000');
            file_put_contents($memDefault . '/memory.stat', "total_inactive_file 100000000\n");
            $this->assertEqualsWithDelta(60.0, (float) $gate->usedPercent(), 0.01);
        } finally {
            foreach ([$memSub, $memDefault] as $dir) {
                @unlink($dir . '/memory.usage_in_bytes');
                @unlink($dir . '/memory.limit_in_bytes');
                @unlink($dir . '/memory.stat');
            }
            @unlink($procCgroup);
            @rmdir($memSub);
            @rmdir($memDefault . '/docker');
            @rmdir($memDefault);
            @rmdir($root);
        }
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
