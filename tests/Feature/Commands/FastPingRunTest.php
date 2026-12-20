<?php

declare(strict_types=1);

namespace LibreNMS\Tests\Feature\Commands;

use App\Console\Commands\FastPingRun;
use App\Facades\LibrenmsConfig;
use App\Models\Device;
use App\Models\DevicePollingMethod;
use App\Models\PollerCluster;
use Illuminate\Foundation\Testing\DatabaseTransactions;
use Illuminate\Support\Facades\Redis;
use LibreNMS\Enum\PollingMethodType;
use LibreNMS\Polling\AsyncIcmpPinger;
use LibreNMS\Tests\DBTestCase;
use Mockery;

final class FastPingRunTest extends DBTestCase
{
    use DatabaseTransactions;

    protected function tearDown(): void
    {
        FastPingRun::resetTestHooks();
        FastPingRun::resetDnsState();
        parent::tearDown();
    }

    public function testStoredPollerGroupTransitionSkipsInvalidAssignmentAndRejectsBlankCliOverride(): void
    {
        $origNodeId = config('librenms.node_id');
        $origGlobalGroup = LibrenmsConfig::get('distributed_poller_group');
        $origPrefix = LibrenmsConfig::get('fast_ping.redis_prefix');

        try {
            config(['librenms.node_id' => 'fp-node-group-test']);
            LibrenmsConfig::set('distributed_poller_group', '0');
            LibrenmsConfig::set('fast_ping.redis_prefix', 'librenms:fastping');

            $cluster = PollerCluster::factory()->create([
                'node_id' => 'fp-node-group-test',
                'poller_groups' => '2',
            ]);

            $dev0 = $this->createPingableDevice('192.0.2.100', 0);
            $dev2 = $this->createPingableDevice('192.0.2.102', 2);
            $dev3 = $this->createPingableDevice('192.0.2.103', 3);

            $storeBox = new class
            {
                /** @var array<string, array<string, string>> */
                public array $items = [];
            };
            FastPingRun::setTestHooks(
                sweepHook: static fn (array $targets): array => array_map(
                    static fn (array $t): array => [
                        'device_id' => $t['device_id'],
                        'hostname' => $t['hostname'],
                        'ip' => $t['ip'],
                        'xmt' => 3,
                        'rcv' => 3,
                        'duplicates' => 0,
                        'up' => true,
                        'unknown' => false,
                        'min_ms' => 1.0,
                        'avg_ms' => 1.2,
                        'max_ms' => 1.5,
                        'jitter_ms' => 0.1,
                        'loss_pct' => 0.0,
                    ],
                    $targets
                ),
                redisSyncHook: static function (array $updates, array $invalidations, int $ttl, string $writer, int $gen) use ($storeBox): array {
                    return FastPingRun::applyRedisSyncToArray($storeBox->items, $updates, $invalidations, $writer, $gen);
                },
                writerId: 'writer-group-test',
            );

            // 1. Stored group "2": publishes ONLY group 2 device
            $this->artisan('fast-ping:run', ['--once' => true])->assertExitCode(0);
            $this->assertArrayHasKey("librenms:fastping:device:{$dev2->device_id}:icmp", $storeBox->items);
            $this->assertArrayNotHasKey("librenms:fastping:device:{$dev0->device_id}:icmp", $storeBox->items);
            $this->assertArrayNotHasKey("librenms:fastping:device:{$dev3->device_id}:icmp", $storeBox->items);

            // 2. Stored group becomes malformed "2,abc": must NOT fall back to group 0, writes nothing, exits nonzero under --once
            $storeBox->items = [];
            $cluster->poller_groups = '2,abc';
            $cluster->save();

            $this->artisan('fast-ping:run', ['--once' => true])->assertExitCode(1);
            $this->assertSame([], $storeBox->items);

            // 3. Stored group repaired to "3": publishes ONLY group 3 device
            $cluster->poller_groups = '3';
            $cluster->save();

            $this->artisan('fast-ping:run', ['--once' => true])->assertExitCode(0);
            $this->assertArrayHasKey("librenms:fastping:device:{$dev3->device_id}:icmp", $storeBox->items);
            $this->assertArrayNotHasKey("librenms:fastping:device:{$dev0->device_id}:icmp", $storeBox->items);
            $this->assertArrayNotHasKey("librenms:fastping:device:{$dev2->device_id}:icmp", $storeBox->items);

            // 4. Blank/whitespace CLI override is rejected cleanly as INVALID with zero writes
            $storeBox->items = [];
            $this->artisan('fast-ping:run', ['--once' => true, '--poller-group' => '   '])->assertExitCode(2);
            $this->assertSame([], $storeBox->items);
        } finally {
            config(['librenms.node_id' => $origNodeId]);
            LibrenmsConfig::set('distributed_poller_group', $origGlobalGroup);
            LibrenmsConfig::set('fast_ping.redis_prefix', $origPrefix);
        }
    }

    public function testOnceExitsNonZeroOnTargetQueryErrorOrRedisChunkFailureAndSucceedsForEmptyGroup(): void
    {
        $origPrefix = LibrenmsConfig::get('fast_ping.redis_prefix');

        try {
            LibrenmsConfig::set('fast_ping.redis_prefix', 'librenms:fastping');
            $dev = $this->createPingableDevice('192.0.2.110', 4);

            // 1. Target-load query exception -> --once returns FAILURE (1)
            FastPingRun::setTestHooks(
                targetLoaderHook: static function (): array {
                    throw new \RuntimeException('Simulated DB query timeout');
                },
            );
            $this->artisan('fast-ping:run', ['--once' => true, '--poller-group' => '4'])->assertExitCode(1);

            // 2. Intentionally empty eligible group -> --once returns SUCCESS (0) with 0/0 counts
            FastPingRun::resetTestHooks();
            $this->artisan('fast-ping:run', ['--once' => true, '--poller-group' => '999'])
                ->expectsOutputToContain('Swept 0 devices (measured=0, up=0, published=0, unknown=0)')
                ->assertExitCode(0);

            // 3. Redis chunk write failure -> --once returns FAILURE (1) and reports published=0
            FastPingRun::setTestHooks(
                sweepHook: static fn (array $targets): array => array_map(
                    static fn (array $t): array => [
                        'device_id' => $t['device_id'],
                        'hostname' => $t['hostname'],
                        'ip' => $t['ip'],
                        'xmt' => 3,
                        'rcv' => 3,
                        'duplicates' => 0,
                        'up' => true,
                        'unknown' => false,
                        'min_ms' => 1.0,
                        'avg_ms' => 1.0,
                        'max_ms' => 1.0,
                        'jitter_ms' => 0.0,
                        'loss_pct' => 0.0,
                    ],
                    $targets
                ),
            );

            $failingRedis = Mockery::mock();
            $failingRedis->shouldReceive('hMset')->andThrow(new \RuntimeException('Simulated Redis chunk write error'));
            Redis::shouldReceive('connection')->once()->andReturn($failingRedis);

            $this->artisan('fast-ping:run', ['--once' => true, '--poller-group' => '4'])
                ->expectsOutputToContain('measured=1, up=1, published=0, unknown=0')
                ->assertExitCode(1);

            $this->assertGreaterThan(0, $dev->device_id);
        } finally {
            LibrenmsConfig::set('fast_ping.redis_prefix', $origPrefix);
        }
    }

    public function testReceiveFailureInvalidatesOwnedDownWhileKeepingUnaffectedFamilyAndOtherWriter(): void
    {
        $origPrefix = LibrenmsConfig::get('fast_ping.redis_prefix');

        try {
            LibrenmsConfig::set('fast_ping.redis_prefix', 'librenms:fastping');
            $v4Dev = $this->createPingableDevice('192.0.2.120', 5);
            $v6Dev = $this->createPingableDevice('2001:db8::120', 5);
            $otherWriterDev = $this->createPingableDevice('192.0.2.121', 5);

            /** @var array<string, array<string, string>> $store */
            $store = [
                "librenms:fastping:device:{$v4Dev->device_id}:icmp" => ['up' => '0', 'writer' => 'writer-one', 'gen' => '1'],
                "librenms:fastping:device:{$otherWriterDev->device_id}:icmp" => ['up' => '1', 'writer' => 'writer-two', 'gen' => '1'],
            ];

            FastPingRun::setTestHooks(
                sweepHook: static fn (array $targets): array => AsyncIcmpPinger::finalizeSweepResults(
                    $targets,
                    [
                        $v4Dev->device_id => 3,
                        $v6Dev->device_id => 3,
                        $otherWriterDev->device_id => 3,
                    ],
                    [$v6Dev->device_id => [0 => 3.2]],
                    [],
                    ['v4' => true, 'v6' => false],
                ),
                redisSyncHook: static function (array $updates, array $invalidations, int $ttl, string $writer, int $gen) use (&$store): array {
                    return FastPingRun::applyRedisSyncToArray($store, $updates, $invalidations, $writer, $gen);
                },
                writerId: 'writer-one',
                startGeneration: 1,
            );

            $this->artisan('fast-ping:run', ['--once' => true, '--poller-group' => '5'])
                ->expectsOutputToContain('Swept 3 devices (measured=1, up=1, published=1, unknown=2)')
                ->assertExitCode(0);

            // Owned IPv4 stale DOWN was invalidated on receive error
            $this->assertArrayNotHasKey("librenms:fastping:device:{$v4Dev->device_id}:icmp", $store);
            // Unaffected IPv6 target published normally
            $this->assertSame('1', $store["librenms:fastping:device:{$v6Dev->device_id}:icmp"]['up']);
            // Healthy UP written by a different writer survived untouched
            $this->assertSame('1', $store["librenms:fastping:device:{$otherWriterDev->device_id}:icmp"]['up']);
        } finally {
            LibrenmsConfig::set('fast_ping.redis_prefix', $origPrefix);
        }
    }

    private function createPingableDevice(string $ip, int $pollerGroup): Device
    {
        $device = Device::factory()->create([
            'hostname' => $ip,
            'disabled' => 0,
            'poller_group' => $pollerGroup,
        ]);
        DevicePollingMethod::factory()->for($device)->create([
            'method_type' => PollingMethodType::Icmp,
            'enabled' => true,
            'affects_availability' => true,
        ]);

        return $device;
    }
}
