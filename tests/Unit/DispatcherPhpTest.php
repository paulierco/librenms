<?php

declare(strict_types=1);

namespace LibreNMS\Tests\Unit;

use App\Console\Commands\DispatcherRun;
use Illuminate\Console\OutputStyle;
use Illuminate\Redis\Connections\Connection;
use LibreNMS\Dispatcher\MemoryPressureGate;
use LibreNMS\Dispatcher\PersistentWorkerPool;
use LibreNMS\Dispatcher\RedisLock;
use LibreNMS\Dispatcher\WorkerPool;
use PHPUnit\Framework\TestCase;
use Symfony\Component\Console\Input\ArrayInput;
use Symfony\Component\Console\Output\BufferedOutput;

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
            $pool = new PersistentWorkerPool(2, $gate, $tmpScript, sys_get_temp_dir());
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
        $conn = $this->createStub(Connection::class);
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

    public function testDispatchIntervalSingletonRetriesOnBusyExecAndDeduplicatesPeers(): void
    {
        // Exercise both local mode and distributed Redis test double
        $sharedStore = $this->makeFakeRedisStore();

        $makeRedisConn = fn (): Connection => $this->makeFakeRedisConnection($sharedStore);

        /** @var array<string, array{0: RedisLock, 1: ?RedisLock}> $backends */
        $backends = [
            'local' => [
                new RedisLock('test:', 'node-a'),
                null,
            ],
            'redis' => [
                new RedisLock('test:', 'node-a', $makeRedisConn(), requireDistributed: true),
                new RedisLock('test:', 'node-b', $makeRedisConn(), requireDistributed: true),
            ],
        ];

        foreach ($backends as $mode => [$lockA, $lockB]) {
            $sharedStore->keys = [];
            $sharedStore->failNext = null;
            $cmd = $this->makeDispatcherCommand();
            $pool = new WorkerPool(4);
            $pending = [];
            $inFlight = [];

            // 00:55: previous cycle (bucket 0) acquires claim+exec and is still running
            $prev = $lockA->acquireClaimAndExecLease('{alerts}:cycle:0', 75, '{alerts}:exec', 75);
            $this->assertSame(RedisLock::STATUS_ACQUIRED, $prev['status'], "Failed prev acquire in {$mode}");

            // 01:00: new cycle (bucket 60) sees busy exec lock -> must return DISPATCH_RETRY and NOT retain cycle:60 claim
            $outcomeBusy = $cmd->dispatchIntervalSingleton(
                pool: $pool,
                lock: $lockA,
                claimName: '{alerts}:cycle:60',
                execName: '{alerts}:exec',
                claimTtlSeconds: 75,
                execTimeoutSeconds: 55,
                cmd: [PHP_BINARY, '-r', 'usleep(40000); exit(0);'],
                dryRun: false,
                baseDir: sys_get_temp_dir(),
                pendingReservations: $pending,
                inFlightClaims: $inFlight,
            );
            $this->assertSame(DispatcherRun::DISPATCH_RETRY, $outcomeBusy, "Busy exec must retry in {$mode}");
            $this->assertSame(0, $pool->activeCount());

            // 01:01: old job finishes and releases exec lock
            $this->assertTrue($lockA->release('{alerts}:exec', $prev['exec_token']));

            // Retry within the same interval must acquire claim+exec and launch ONCE
            $outcomeRetry = $cmd->dispatchIntervalSingleton(
                pool: $pool,
                lock: $lockA,
                claimName: '{alerts}:cycle:60',
                execName: '{alerts}:exec',
                claimTtlSeconds: 75,
                execTimeoutSeconds: 55,
                cmd: [PHP_BINARY, '-r', 'usleep(40000); exit(0);'],
                dryRun: false,
                baseDir: sys_get_temp_dir(),
                pendingReservations: $pending,
                inFlightClaims: $inFlight,
            );
            $this->assertSame(DispatcherRun::DISPATCH_HANDLED, $outcomeRetry, "Retry after exec finish must handle in {$mode}");
            $this->assertSame(1, $pool->activeCount());

            $this->waitForPool($pool);
            $this->assertSame(1, $pool->stats()['completed']);

            // 01:20: staggered second node (or same node) sees peer's retained cycle:60 claim -> HANDLED with zero duplicate launch
            $peerLock = $lockB ?? $lockA;
            $peerPool = new WorkerPool(4);
            $peerPending = [];
            $peerInFlight = [];
            $outcomePeer = $cmd->dispatchIntervalSingleton(
                pool: $peerPool,
                lock: $peerLock,
                claimName: '{alerts}:cycle:60',
                execName: '{alerts}:exec',
                claimTtlSeconds: 75,
                execTimeoutSeconds: 55,
                cmd: [PHP_BINARY, '-r', 'exit(0);'],
                dryRun: false,
                baseDir: sys_get_temp_dir(),
                pendingReservations: $peerPending,
                inFlightClaims: $peerInFlight,
            );
            $this->assertSame(DispatcherRun::DISPATCH_HANDLED, $outcomePeer, "Staggered peer must see handled in {$mode}");
            $this->assertSame(0, $peerPool->activeCount());
            $this->assertSame(0, $peerPool->stats()['completed']);
        }
    }

    public function testRedisDisconnectBeforeAndAfterWriteRecoversIdempotentlyWithoutTouchingPeer(): void
    {
        $store = $this->makeFakeRedisStore();

        $cmd = $this->makeDispatcherCommand();
        $redisRef = new \ReflectionProperty(RedisLock::class, 'redis');

        // Case A: Disconnect BEFORE atomic Lua write executes on Redis
        $lock = new RedisLock('test:', 'node-a', $this->makeFakeRedisConnection($store), requireDistributed: true);
        $pool = new WorkerPool(4);
        $queue = [17];
        $deferred = [];
        $pending = [];
        $spawnFailures = [];
        $inFlight = [];
        $store->failNext = 'before';

        $cmd->drainDeviceQueue(
            queue: $queue,
            deferred: $deferred,
            pool: $pool,
            lock: $lock,
            buildClaimKey: static fn (int $id): string => "{poll:dev:{$id}}:cycle:60",
            buildExecKey: static fn (int $id): string => "{poll:dev:{$id}}:exec",
            jobPrefix: 'poll:',
            timeout: 30.0,
            dryRun: false,
            baseDir: sys_get_temp_dir(),
            buildCmd: static fn (int $id): array => [PHP_BINARY, '-r', 'usleep(20000); exit(0);'],
            pendingReservations: $pending,
            spawnFailures: $spawnFailures,
            inFlightClaims: $inFlight,
            lockTtl: 75,
            releaseOnComplete: false,
        );
        $this->assertSame([17], $queue);
        $this->assertArrayHasKey('{poll:dev:17}:exec', $pending);
        $this->assertSame(0, $pool->activeCount());

        // Simulate reconnect to the same Redis keyspace
        $redisRef->setValue($lock, $this->makeFakeRedisConnection($store));
        $cmd->drainDeviceQueue(
            queue: $queue,
            deferred: $deferred,
            pool: $pool,
            lock: $lock,
            buildClaimKey: static fn (int $id): string => "{poll:dev:{$id}}:cycle:60",
            buildExecKey: static fn (int $id): string => "{poll:dev:{$id}}:exec",
            jobPrefix: 'poll:',
            timeout: 30.0,
            dryRun: false,
            baseDir: sys_get_temp_dir(),
            buildCmd: static fn (int $id): array => [PHP_BINARY, '-r', 'usleep(20000); exit(0);'],
            pendingReservations: $pending,
            spawnFailures: $spawnFailures,
            inFlightClaims: $inFlight,
            lockTtl: 75,
            releaseOnComplete: false,
        );
        $this->assertSame([], $queue);
        $this->assertArrayNotHasKey('{poll:dev:17}:exec', $pending);
        $this->assertSame(1, $pool->activeCount());
        $this->waitForPool($pool);
        $this->assertSame(1, $pool->stats()['completed']);

        // Case B: Disconnect AFTER Redis wrote both claim and exec keys (ambiguous reply)
        $queue = [18];
        $store->failNext = 'after';
        $cmd->drainDeviceQueue(
            queue: $queue,
            deferred: $deferred,
            pool: $pool,
            lock: $lock,
            buildClaimKey: static fn (int $id): string => "{poll:dev:{$id}}:cycle:60",
            buildExecKey: static fn (int $id): string => "{poll:dev:{$id}}:exec",
            jobPrefix: 'poll:',
            timeout: 30.0,
            dryRun: false,
            baseDir: sys_get_temp_dir(),
            buildCmd: static fn (int $id): array => [PHP_BINARY, '-r', 'usleep(20000); exit(0);'],
            pendingReservations: $pending,
            spawnFailures: $spawnFailures,
            inFlightClaims: $inFlight,
            lockTtl: 75,
            releaseOnComplete: false,
        );
        $this->assertSame([18], $queue);
        $this->assertArrayHasKey('test:{poll:dev:18}:cycle:60', $store->keys);
        $this->assertArrayHasKey('{poll:dev:18}:exec', $pending);
        $this->assertSame(0, $pool->activeCount());

        // Reconnect must reconcile our exact reservation tokens and launch ONCE (not treat as busy!)
        $redisRef->setValue($lock, $this->makeFakeRedisConnection($store));
        $cmd->drainDeviceQueue(
            queue: $queue,
            deferred: $deferred,
            pool: $pool,
            lock: $lock,
            buildClaimKey: static fn (int $id): string => "{poll:dev:{$id}}:cycle:60",
            buildExecKey: static fn (int $id): string => "{poll:dev:{$id}}:exec",
            jobPrefix: 'poll:',
            timeout: 30.0,
            dryRun: false,
            baseDir: sys_get_temp_dir(),
            buildCmd: static fn (int $id): array => [PHP_BINARY, '-r', 'usleep(20000); exit(0);'],
            pendingReservations: $pending,
            spawnFailures: $spawnFailures,
            inFlightClaims: $inFlight,
            lockTtl: 75,
            releaseOnComplete: false,
        );
        $this->assertSame([], $queue);
        $this->assertSame(1, $pool->activeCount());
        $this->waitForPool($pool);
        $this->assertSame(2, $pool->stats()['completed']);

        // Case C: Disconnect before write + peer acquires while disconnected -> must NOT launch or release peer token
        $queue = [19];
        $store->failNext = 'before';
        $cmd->drainDeviceQueue(
            queue: $queue,
            deferred: $deferred,
            pool: $pool,
            lock: $lock,
            buildClaimKey: static fn (int $id): string => "{poll:dev:{$id}}:cycle:60",
            buildExecKey: static fn (int $id): string => "{poll:dev:{$id}}:exec",
            jobPrefix: 'poll:',
            timeout: 30.0,
            dryRun: false,
            baseDir: sys_get_temp_dir(),
            buildCmd: static fn (int $id): array => [PHP_BINARY, '-r', 'exit(0);'],
            pendingReservations: $pending,
            spawnFailures: $spawnFailures,
            inFlightClaims: $inFlight,
            lockTtl: 75,
            releaseOnComplete: false,
        );
        $store->keys['test:{poll:dev:19}:cycle:60'] = 'node-peer:token999';
        $redisRef->setValue($lock, $this->makeFakeRedisConnection($store));
        $cmd->drainDeviceQueue(
            queue: $queue,
            deferred: $deferred,
            pool: $pool,
            lock: $lock,
            buildClaimKey: static fn (int $id): string => "{poll:dev:{$id}}:cycle:60",
            buildExecKey: static fn (int $id): string => "{poll:dev:{$id}}:exec",
            jobPrefix: 'poll:',
            timeout: 30.0,
            dryRun: false,
            baseDir: sys_get_temp_dir(),
            buildCmd: static fn (int $id): array => [PHP_BINARY, '-r', 'exit(0);'],
            pendingReservations: $pending,
            spawnFailures: $spawnFailures,
            inFlightClaims: $inFlight,
            lockTtl: 75,
            releaseOnComplete: false,
        );
        $this->assertSame([], $queue);
        $this->assertSame(0, $pool->activeCount());
        $this->assertSame('node-peer:token999', $store->keys['test:{poll:dev:19}:cycle:60']);
    }

    public function testGracefulDrainLetsFastJobFinishAndReleasesStragglerClaims(): void
    {
        $cmd = $this->makeDispatcherCommand();
        $lock = new RedisLock('test:', 'node-a');
        $pollerPool = new WorkerPool(4);
        $discoveryPool = new WorkerPool(2);
        $servicesPool = new WorkerPool(2);
        $schedPool = new WorkerPool(2);
        $queue = [10, 11];
        $deferred = [];
        $pending = [];
        $spawnFailures = [];
        $inFlight = [];

        $cmd->drainDeviceQueue(
            queue: $queue,
            deferred: $deferred,
            pool: $pollerPool,
            lock: $lock,
            buildClaimKey: static fn (int $id): string => "{poll:dev:{$id}}:cycle:120",
            buildExecKey: static fn (int $id): string => "{poll:dev:{$id}}:exec",
            jobPrefix: 'poll:',
            timeout: 30.0,
            dryRun: false,
            baseDir: sys_get_temp_dir(),
            buildCmd: static fn (int $id): array => $id === 10
                ? [PHP_BINARY, '-r', 'usleep(80000); exit(0);']
                : [PHP_BINARY, '-r', 'sleep(10);'],
            pendingReservations: $pending,
            spawnFailures: $spawnFailures,
            inFlightClaims: $inFlight,
            lockTtl: 75,
            releaseOnComplete: false,
        );
        $this->assertSame(2, $pollerPool->activeCount());

        $recorded = new class
        {
            /** @var array<string, array<string, mixed>> */
            public array $byId = [];
        };

        $interrupted = DispatcherRun::drainPoolsGracefully(
            pollerPool: $pollerPool,
            discoveryPool: $discoveryPool,
            servicesPool: $servicesPool,
            schedPool: $schedPool,
            inFlightClaims: $inFlight,
            recordResult: static function (string $bucket, array $res) use ($recorded): void {
                $recorded->byId[(string) ($res['id'] ?? '')] = $res;
            },
            graceSeconds: 0.4,
            forceKillWaitSeconds: 1.0,
        );

        // Device 10 finished naturally before deadline -> NOT interrupted, cycle claim retained
        $this->assertNotContains('poll:10', $interrupted);
        $this->assertArrayHasKey('poll:10', $recorded->byId);
        $this->assertSame(0, $recorded->byId['poll:10']['exit_code']);
        $this->assertFalse($recorded->byId['poll:10']['timed_out']);
        $check10 = $lock->acquireClaimAndExecLease('{poll:dev:10}:cycle:120', 75, '{poll:dev:10}:exec', 30);
        $this->assertSame(RedisLock::STATUS_CLAIM_BUSY, $check10['status']);

        // Device 11 exceeded grace deadline -> terminated and BOTH exec + cycle claim released
        $this->assertSame(['poll:11'], $interrupted);
        $check11 = $lock->acquireClaimAndExecLease('{poll:dev:11}:cycle:120', 75, '{poll:dev:11}:exec', 30);
        $this->assertSame(RedisLock::STATUS_ACQUIRED, $check11['status']);
    }

    public function testLostRedisReplyAtRolloverReconcilesNextIntervalForDevicesAndAlerts(): void
    {
        $store = $this->makeFakeRedisStore();
        $cmd = $this->makeDispatcherCommand();
        $redisRef = new \ReflectionProperty(RedisLock::class, 'redis');
        $lock = new RedisLock('test:', 'node-a', $this->makeFakeRedisConnection($store), requireDistributed: true);
        $pool = new WorkerPool(4);
        $deferred = [];
        $pending = [];
        $spawnFailures = [];
        $inFlight = [];
        $expired = 0;

        // 00:59: Redis applies both cycle:0 and exec writes, reply is lost -> no worker starts
        $queue = [17];
        $store->failNext = 'after';
        $cmd->drainDeviceQueue(
            queue: $queue,
            deferred: $deferred,
            pool: $pool,
            lock: $lock,
            buildClaimKey: static fn (int $id): string => "{poll:dev:{$id}}:cycle:0",
            buildExecKey: static fn (int $id): string => "{poll:dev:{$id}}:exec",
            jobPrefix: 'poll:',
            timeout: 50.0,
            dryRun: false,
            baseDir: sys_get_temp_dir(),
            buildCmd: static fn (int $id): array => [PHP_BINARY, '-r', 'usleep(20000); exit(0);'],
            pendingReservations: $pending,
            spawnFailures: $spawnFailures,
            inFlightClaims: $inFlight,
            lockTtl: 75,
            releaseOnComplete: false,
            expiredUnservedIntervals: $expired,
        );
        $this->assertSame(0, $pool->activeCount());
        $this->assertArrayHasKey('test:{poll:dev:17}:exec', $store->keys);
        $this->assertArrayHasKey('{poll:dev:17}:exec', $pending);

        // 01:00: interval rolls over to cycle:60 while Redis is still unavailable -> counts expired unserved interval once, keeps exec token
        $queue = [17];
        $cmd->drainDeviceQueue(
            queue: $queue,
            deferred: $deferred,
            pool: $pool,
            lock: $lock,
            buildClaimKey: static fn (int $id): string => "{poll:dev:{$id}}:cycle:60",
            buildExecKey: static fn (int $id): string => "{poll:dev:{$id}}:exec",
            jobPrefix: 'poll:',
            timeout: 50.0,
            dryRun: false,
            baseDir: sys_get_temp_dir(),
            buildCmd: static fn (int $id): array => [PHP_BINARY, '-r', 'usleep(20000); exit(0);'],
            pendingReservations: $pending,
            spawnFailures: $spawnFailures,
            inFlightClaims: $inFlight,
            lockTtl: 75,
            releaseOnComplete: false,
            expiredUnservedIntervals: $expired,
        );
        $this->assertSame(1, $expired);
        $this->assertSame(0, $pool->activeCount());

        // 01:09: Redis reconnects -> reconciles our unlaunched exec token into cycle:60 and launches ONCE
        $redisRef->setValue($lock, $this->makeFakeRedisConnection($store));
        $cmd->drainDeviceQueue(
            queue: $queue,
            deferred: $deferred,
            pool: $pool,
            lock: $lock,
            buildClaimKey: static fn (int $id): string => "{poll:dev:{$id}}:cycle:60",
            buildExecKey: static fn (int $id): string => "{poll:dev:{$id}}:exec",
            jobPrefix: 'poll:',
            timeout: 50.0,
            dryRun: false,
            baseDir: sys_get_temp_dir(),
            buildCmd: static fn (int $id): array => [PHP_BINARY, '-r', 'usleep(20000); exit(0);'],
            pendingReservations: $pending,
            spawnFailures: $spawnFailures,
            inFlightClaims: $inFlight,
            lockTtl: 75,
            releaseOnComplete: false,
            expiredUnservedIntervals: $expired,
        );
        $this->assertSame([], $queue);
        $this->assertSame(1, $expired);
        $this->assertSame(1, $pool->activeCount());
        $this->waitForPool($pool);
        $this->assertSame(1, $pool->stats()['completed']);

        // Peer replacement token protection on rollover: if peer took exec after ours expired, never delete peer token
        $queue = [18];
        $store->failNext = 'after';
        $cmd->drainDeviceQueue(
            queue: $queue,
            deferred: $deferred,
            pool: $pool,
            lock: $lock,
            buildClaimKey: static fn (int $id): string => "{poll:dev:{$id}}:cycle:0",
            buildExecKey: static fn (int $id): string => "{poll:dev:{$id}}:exec",
            jobPrefix: 'poll:',
            timeout: 50.0,
            dryRun: false,
            baseDir: sys_get_temp_dir(),
            buildCmd: static fn (int $id): array => [PHP_BINARY, '-r', 'exit(0);'],
            pendingReservations: $pending,
            spawnFailures: $spawnFailures,
            inFlightClaims: $inFlight,
            lockTtl: 75,
            releaseOnComplete: false,
            expiredUnservedIntervals: $expired,
        );
        $store->keys['test:{poll:dev:18}:exec'] = 'peer-node:replacement';
        $redisRef->setValue($lock, $this->makeFakeRedisConnection($store));
        $queue = [18];
        $cmd->drainDeviceQueue(
            queue: $queue,
            deferred: $deferred,
            pool: $pool,
            lock: $lock,
            buildClaimKey: static fn (int $id): string => "{poll:dev:{$id}}:cycle:60",
            buildExecKey: static fn (int $id): string => "{poll:dev:{$id}}:exec",
            jobPrefix: 'poll:',
            timeout: 50.0,
            dryRun: false,
            baseDir: sys_get_temp_dir(),
            buildCmd: static fn (int $id): array => [PHP_BINARY, '-r', 'exit(0);'],
            pendingReservations: $pending,
            spawnFailures: $spawnFailures,
            inFlightClaims: $inFlight,
            lockTtl: 75,
            releaseOnComplete: false,
            expiredUnservedIntervals: $expired,
        );
        $this->assertSame(0, $pool->activeCount());
        $this->assertSame('peer-node:replacement', $store->keys['test:{poll:dev:18}:exec']);

        // Repeat rollover reconciliation for scheduled alerts singleton
        $alertPool = new WorkerPool(4);
        $alertExpired = 0;
        $store->failNext = 'after';
        $o0 = $cmd->dispatchIntervalSingleton(
            pool: $alertPool,
            lock: $lock,
            claimName: '{alerts}:cycle:0',
            execName: '{alerts}:exec',
            claimTtlSeconds: 75,
            execTimeoutSeconds: 50,
            cmd: [PHP_BINARY, '-r', 'usleep(20000); exit(0);'],
            dryRun: false,
            baseDir: sys_get_temp_dir(),
            pendingReservations: $pending,
            inFlightClaims: $inFlight,
            expiredUnservedIntervals: $alertExpired,
        );
        $this->assertSame(DispatcherRun::DISPATCH_RETRY, $o0);
        $this->assertSame(0, $alertPool->activeCount());

        $redisRef->setValue($lock, $this->makeFakeRedisConnection($store));
        $o1 = $cmd->dispatchIntervalSingleton(
            pool: $alertPool,
            lock: $lock,
            claimName: '{alerts}:cycle:60',
            execName: '{alerts}:exec',
            claimTtlSeconds: 75,
            execTimeoutSeconds: 50,
            cmd: [PHP_BINARY, '-r', 'usleep(20000); exit(0);'],
            dryRun: false,
            baseDir: sys_get_temp_dir(),
            pendingReservations: $pending,
            inFlightClaims: $inFlight,
            expiredUnservedIntervals: $alertExpired,
        );
        $this->assertSame(DispatcherRun::DISPATCH_HANDLED, $o1);
        $this->assertSame(1, $alertExpired);
        $this->assertSame(1, $alertPool->activeCount());
        $this->waitForPool($alertPool);
        $this->assertSame(1, $alertPool->stats()['completed']);
    }

    public function testGracefulDrainEscalatesSigtermIgnoringChildAndProtectsLocksWhileAlive(): void
    {
        if (! function_exists('pcntl_signal')) {
            $this->markTestSkipped('pcntl extension required for SIGTERM-ignore drain test');
        }

        $cmd = $this->makeDispatcherCommand();
        $lock = new RedisLock('test:', 'node-a');
        $pollerPool = new WorkerPool(2);
        $discoveryPool = new WorkerPool(1);
        $servicesPool = new WorkerPool(1);
        $schedPool = new WorkerPool(1);
        $queue = [55];
        $deferred = [];
        $pending = [];
        $spawnFailures = [];
        $inFlight = [];

        // Spawn a child that explicitly ignores SIGTERM and stays alive until SIGKILL
        $cmd->drainDeviceQueue(
            queue: $queue,
            deferred: $deferred,
            pool: $pollerPool,
            lock: $lock,
            buildClaimKey: static fn (int $id): string => "{poll:dev:{$id}}:cycle:180",
            buildExecKey: static fn (int $id): string => "{poll:dev:{$id}}:exec",
            jobPrefix: 'poll:',
            timeout: 30.0,
            dryRun: false,
            baseDir: sys_get_temp_dir(),
            buildCmd: static fn (int $id): array => [PHP_BINARY, '-r', 'pcntl_signal(SIGTERM, SIG_IGN); sleep(10);'],
            pendingReservations: $pending,
            spawnFailures: $spawnFailures,
            inFlightClaims: $inFlight,
            lockTtl: 75,
            releaseOnComplete: false,
        );
        // Give child a moment to install SIG_IGN handler
        usleep(120_000);
        $this->assertSame(1, $pollerPool->activeCount());

        // 1. If deadline expires while child is still alive (forceKillWaitSeconds=0), locks MUST remain protected
        $unresolved = [];
        $interrupted1 = DispatcherRun::drainPoolsGracefully(
            pollerPool: $pollerPool,
            discoveryPool: $discoveryPool,
            servicesPool: $servicesPool,
            schedPool: $schedPool,
            inFlightClaims: $inFlight,
            recordResult: static function (string $bucket, array $res): void {},
            graceSeconds: 0.05,
            forceKillWaitSeconds: 0.0,
            unresolvedIds: $unresolved,
        );
        $this->assertSame(['poll:55'], $interrupted1);
        $this->assertSame(['poll:55'], $unresolved);
        $this->assertSame(1, $pollerPool->activeCount());
        // Replacement dispatcher MUST NOT be able to acquire exec lock while child is still running
        $blocked = $lock->acquireClaimAndExecLease('{poll:dev:55}:cycle:240', 75, '{poll:dev:55}:exec', 30);
        $this->assertSame(RedisLock::STATUS_EXEC_BUSY, $blocked['status']);

        // 2. Normal bounded force-kill escalates explicitly to SIGKILL, reaps child, and ONLY THEN releases locks
        $unresolved2 = [];
        DispatcherRun::drainPoolsGracefully(
            pollerPool: $pollerPool,
            discoveryPool: $discoveryPool,
            servicesPool: $servicesPool,
            schedPool: $schedPool,
            inFlightClaims: $inFlight,
            recordResult: static function (string $bucket, array $res): void {},
            graceSeconds: 0.05,
            forceKillWaitSeconds: 1.5,
            unresolvedIds: $unresolved2,
        );
        $this->assertSame([], $unresolved2);
        $this->assertSame(0, $pollerPool->activeCount());
        $acquired = $lock->acquireClaimAndExecLease('{poll:dev:55}:cycle:180', 75, '{poll:dev:55}:exec', 30);
        $this->assertSame(RedisLock::STATUS_ACQUIRED, $acquired['status']);
    }

    public function testSpawnFailureHasBoundedRetryBudgetAndDoesNotStarveQueue(): void
    {
        $cmd = $this->makeDispatcherCommand();
        $lock = new RedisLock('test:', 'node-a');
        $pool = new WorkerPool(4);
        $state = new class
        {
            /** @var list<int> */
            public array $queue = [99, 100];

            /** @var list<array{device_id: int, retry_at: float}> */
            public array $deferred = [];

            /** @var array<string, array{claim_key: string, claim_token: string, exec_token: string, expires_at: float}> */
            public array $pending = [];

            /** @var array<string, int> */
            public array $spawnFailures = [];

            /** @var array<string, array{lock: RedisLock, claim_key: string, claim_token: string, exec_key: string, exec_token: string}> */
            public array $inFlight = [];

            public int $permanentFailures = 0;
        };

        $drain = static function () use ($cmd, $pool, $lock, $state): void {
            $cmd->drainDeviceQueue(
                queue: $state->queue,
                deferred: $state->deferred,
                pool: $pool,
                lock: $lock,
                buildClaimKey: static fn (int $id): string => "{poll:dev:{$id}}:once",
                buildExecKey: static fn (int $id): string => "{poll:dev:{$id}}:exec",
                jobPrefix: 'poll:',
                timeout: 15.0,
                dryRun: false,
                baseDir: sys_get_temp_dir(),
                buildCmd: static fn (int $id): array => $id === 99
                    ? ['/nonexistent_dispatcher_binary_xyz_99999']
                    : [PHP_BINARY, '-r', 'usleep(20000); exit(0);'],
                pendingReservations: $state->pending,
                spawnFailures: $state->spawnFailures,
                inFlightClaims: $state->inFlight,
                onPermanentSpawnFailure: static function () use ($state): void {
                    $state->permanentFailures++;
                },
            );
        };

        // Pass 1: device 99 fails spawn (attempt 1/3 -> deferred), device 100 STILL dispatches without starvation!
        $drain();
        $this->assertSame([], $state->queue);
        $this->assertCount(1, $state->deferred);
        $this->assertSame(99, $state->deferred[0]['device_id']);
        $this->assertSame(1, $pool->activeCount());
        $this->assertSame(0, $state->permanentFailures);
        $this->waitForPool($pool);
        $this->assertSame(1, $pool->stats()['completed']);

        // Pass 2: attempt 2/3 -> deferred again
        $state->queue = [99];
        $state->deferred = [];
        $drain();
        $this->assertCount(1, $state->deferred);
        $this->assertSame(0, $state->permanentFailures);

        // Pass 3: attempt 3/3 -> hits MAX_SPAWN_RETRIES, drops cleanly, invokes permanent failure callback
        $state->queue = [99];
        $state->deferred = [];
        $drain();
        $this->assertSame([], $state->queue);
        $this->assertSame([], $state->deferred);
        $this->assertSame(1, $state->permanentFailures);
        // Claims must also be released on failed spawn
        $this->assertSame(RedisLock::STATUS_ACQUIRED, $lock->acquireStatus('{poll:dev:99}:once', 60));
    }

    public function testReconcileBucketOnFrequencyChangeBothDirections(): void
    {
        // 300s -> 60s at t=60 (last dispatch at t=0): new boundary 60 > 0 -> returns 0 so t=60 runs once
        $this->assertSame(0, DispatcherRun::reconcileBucketOnFrequencyChange(60, 60, 0.0, 0));

        // 300s -> 60s at t=10 (last dispatch at t=0): new boundary 0 <= 0 -> returns 0 (no duplicate)
        $this->assertSame(0, DispatcherRun::reconcileBucketOnFrequencyChange(10, 60, 0.0, 0));

        // 60s -> 300s at t=120 (last dispatch at t=60): new boundary 0 <= 60 -> returns 0 (no duplicate)
        $this->assertSame(0, DispatcherRun::reconcileBucketOnFrequencyChange(120, 300, 60.0, 60));

        // 60s -> 300s at t=300 (last dispatch at t=240): new boundary 300 > 240 -> returns 0 so t=300 runs once
        $this->assertSame(0, DispatcherRun::reconcileBucketOnFrequencyChange(300, 300, 240.0, 240));

        // Uninitialized bucket stays -1
        $this->assertSame(-1, DispatcherRun::reconcileBucketOnFrequencyChange(60, 60, -1.0, -1));
    }

    public function testRedisLockRenewRefreshesImplicitTokenCacheExpiry(): void
    {
        $store = $this->makeFakeRedisStore();

        $locks = [
            new RedisLock('test:', 'node-local'),
            new RedisLock('test:', 'node-redis', $this->makeFakeRedisConnection($store), requireDistributed: true),
        ];

        foreach ($locks as $lock) {
            $store->keys = [];
            $this->assertTrue($lock->acquire('cluster:master', 2));
            $this->assertTrue($lock->renew('cluster:master', 120));

            // Prune 30s in the future (well past original 2s TTL, well inside renewed 120s TTL)
            $lock->pruneExpiredLocalLocks(microtime(true) + 30.0, force: true);

            // Implicit ownership and release must STILL succeed after pruning
            $this->assertTrue($lock->isHeldByUs('cluster:master'));
            $this->assertTrue($lock->release('cluster:master'));
            $this->assertFalse($lock->isHeldByUs('cluster:master'));
        }
    }

    public function testClassifyWorkerResultSeparatesDownFromFailed(): void
    {
        $this->assertSame('ok', DispatcherRun::classifyWorkerResult('poller', ['exit_code' => 0, 'timed_out' => false, 'missing_ack' => false]));
        $this->assertSame('down', DispatcherRun::classifyWorkerResult('poller', ['exit_code' => 6, 'timed_out' => false, 'missing_ack' => false]));
        $this->assertSame('failed', DispatcherRun::classifyWorkerResult('discovery', ['exit_code' => 6, 'timed_out' => false, 'missing_ack' => false]));
        $this->assertSame('failed', DispatcherRun::classifyWorkerResult('poller', ['exit_code' => 7, 'timed_out' => false, 'missing_ack' => false]));
        $this->assertSame('failed', DispatcherRun::classifyWorkerResult('poller', ['exit_code' => 0, 'timed_out' => false, 'missing_ack' => true]));
        $this->assertSame('timed_out', DispatcherRun::classifyWorkerResult('poller', ['exit_code' => 124, 'timed_out' => true, 'missing_ack' => false]));
    }

    public function testDryRunDrainsEntireQueueUnderMemoryPressureWithoutTouchingLocks(): void
    {
        $tmpDir = sys_get_temp_dir() . '/dispatcher_dryrun_' . getmypid();
        @mkdir($tmpDir, 0755, true);
        file_put_contents($tmpDir . '/memory.current', '990000000');
        file_put_contents($tmpDir . '/memory.max', '1000000000');

        try {
            $gate = new MemoryPressureGate(85.0, $tmpDir . '/memory.current', $tmpDir . '/memory.max', '/nonexistent');
            $pool = new WorkerPool(2, $gate);
            $this->assertFalse($pool->hasCapacity());

            $buffer = new BufferedOutput();
            $cmd = $this->makeDispatcherCommand($buffer);
            $unavailableLock = new RedisLock('test:', 'node-a', requireDistributed: true);
            $queue = [10, 20, 30];
            $deferred = [];
            $pending = [];
            $spawnFailures = [];
            $inFlight = [];

            $cmd->drainDeviceQueue(
                queue: $queue,
                deferred: $deferred,
                pool: $pool,
                lock: $unavailableLock,
                buildClaimKey: static fn (int $id): string => "{poll:dev:{$id}}:once",
                buildExecKey: static fn (int $id): string => "{poll:dev:{$id}}:exec",
                jobPrefix: 'poll:',
                timeout: 30.0,
                dryRun: true,
                baseDir: sys_get_temp_dir(),
                buildCmd: static fn (int $id): array => [PHP_BINARY, '-r', 'exit(0);'],
                pendingReservations: $pending,
                spawnFailures: $spawnFailures,
                inFlightClaims: $inFlight,
            );

            $this->assertSame([], $queue);
            $out = $buffer->fetch();
            $this->assertStringContainsString('DRY-RUN poll:10', $out);
            $this->assertStringContainsString('DRY-RUN poll:20', $out);
            $this->assertStringContainsString('DRY-RUN poll:30', $out);
        } finally {
            @unlink($tmpDir . '/memory.current');
            @unlink($tmpDir . '/memory.max');
            @rmdir($tmpDir);
        }
    }

    private function makeDispatcherCommand(?BufferedOutput $buffer = null): DispatcherRun
    {
        $cmd = new \ReflectionClass(DispatcherRun::class)->newInstanceWithoutConstructor();
        $cmd->setOutput(new OutputStyle(new ArrayInput([]), $buffer ?? new BufferedOutput()));

        return $cmd;
    }

    private function waitForPool(WorkerPool $pool): void
    {
        $deadline = microtime(true) + 5.0;
        while ($pool->activeCount() > 0 && microtime(true) < $deadline) {
            $pool->poll();
            usleep(10_000);
        }
    }

    private function makeFakeRedisStore(): \stdClass
    {
        $store = new \stdClass();
        $store->keys = [];
        $store->failNext = null;

        return $store;
    }

    private function makeFakeRedisConnection(\stdClass $store): Connection
    {
        $conn = $this->createStub(Connection::class);
        $conn->method('__call')->willReturnCallback(
            fn (string $method, array $args): mixed => $this->handleFakeRedisCall($method, $args, $store)
        );

        return $conn;
    }

    /**
     * @param  array<int, mixed>  $args
     */
    private function handleFakeRedisCall(string $method, array $args, \stdClass $store): mixed
    {
        $m = strtolower($method);
        if ($m === 'set') {
            $key = (string) ($args[0] ?? '');
            $val = (string) ($args[1] ?? '');
            if (! isset($store->keys[$key])) {
                $store->keys[$key] = $val;

                return true;
            }

            return false;
        }
        if ($m === 'get') {
            $key = (string) ($args[0] ?? '');

            return $store->keys[$key] ?? null;
        }
        if ($m === 'eval') {
            $script = (string) ($args[0] ?? '');
            $numKeys = (int) ($args[1] ?? 0);
            if ($numKeys === 2) {
                if ($store->failNext === 'before') {
                    $store->failNext = null;

                    throw new \RuntimeException('Simulated Redis disconnect before write');
                }
                $claimKey = (string) ($args[2] ?? '');
                $execKey = (string) ($args[3] ?? '');
                $cToken = (string) ($args[4] ?? '');
                $eToken = (string) ($args[6] ?? '');

                $curClaim = $store->keys[$claimKey] ?? null;
                if ($curClaim !== null && $curClaim !== $cToken) {
                    $res = 1;
                } else {
                    $curExec = $store->keys[$execKey] ?? null;
                    if ($curExec !== null && $curExec !== $eToken) {
                        if ($curClaim === $cToken) {
                            unset($store->keys[$claimKey]);
                        }
                        $res = 2;
                    } else {
                        if ($curClaim === null) {
                            $store->keys[$claimKey] = $cToken;
                        }
                        $store->keys[$execKey] = $eToken;
                        $res = 0;
                    }
                }

                if ($store->failNext === 'after') {
                    $store->failNext = null;

                    throw new \RuntimeException('Simulated Redis disconnect after write');
                }

                return $res;
            }
            if ($numKeys === 1) {
                $key = (string) ($args[2] ?? '');
                $expected = (string) ($args[3] ?? '');
                if (str_contains($script, 'EXPIRE')) {
                    return ($store->keys[$key] ?? null) === $expected ? 1 : 0;
                }
                if (str_contains($script, 'DEL')) {
                    if (($store->keys[$key] ?? null) === $expected) {
                        unset($store->keys[$key]);

                        return 1;
                    }

                    return 0;
                }
            }
        }

        return null;
    }
}
