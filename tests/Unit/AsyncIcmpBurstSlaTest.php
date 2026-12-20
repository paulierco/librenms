<?php

declare(strict_types=1);

namespace LibreNMS\Tests\Unit;

use App\Console\Commands\FastPingRun;
use LibreNMS\Enum\AddressFamily;
use LibreNMS\Polling\AsyncIcmpPinger;
use LibreNMS\Tests\TestCase;

final class AsyncIcmpBurstSlaTest extends TestCase
{
    public function test_jitter_computation_for_zero_one_and_multiple_samples(): void
    {
        $this->assertEqualsWithDelta(0.0, AsyncIcmpPinger::computeJitterMs([]), 0.0001);
        $this->assertEqualsWithDelta(0.0, AsyncIcmpPinger::computeJitterMs([12.5]), 0.0001);
        $this->assertEqualsWithDelta(0.0, AsyncIcmpPinger::computeJitterMs([10.0, 10.0, 10.0]), 0.0001);

        // |12 - 10| = 2, |16 - 12| = 4, |14 - 16| = 2 -> avg = 8 / 3 = 2.6667
        $this->assertEqualsWithDelta(2.6667, AsyncIcmpPinger::computeJitterMs([10.0, 12.0, 16.0, 14.0]), 0.001);
    }

    public function test_parse_poller_groups_rejects_malformed_tokens(): void
    {
        $this->assertSame([], FastPingRun::parsePollerGroups(''));
        $this->assertSame([0], FastPingRun::parsePollerGroups('0'));
        $this->assertSame([1, 3], FastPingRun::parsePollerGroups('3, 1, 3'));

        $this->expectException(\InvalidArgumentException::class);
        FastPingRun::parsePollerGroups('2,abc');
    }

    public function test_fair_dns_budget_converges_large_hostname_fleet_without_tail_starvation(): void
    {
        FastPingRun::resetDnsState();
        try {
            $rows = [];
            for ($i = 1; $i <= 2000; $i++) {
                $rows[] = [
                    'device_id' => $i,
                    'hostname' => sprintf('dev-%04d.example.test', $i),
                    'primary_target' => sprintf('dev-%04d.example.test', $i),
                    'fallback_ip' => '',
                    'family' => AddressFamily::IPv4,
                ];
            }

            /** @var array<string, int> $lookupsPerHost */
            $lookupsPerHost = [];
            $resolver = static function (string $host) use (&$lookupsPerHost): string {
                $lookupsPerHost[$host] = ($lookupsPerHost[$host] ?? 0) + 1;
                $num = (int) substr($host, 4, 4);

                return sprintf('10.%d.%d.%d', intdiv($num, 65536) % 256, intdiv($num, 256) % 256, $num % 256);
            };

            $baseNow = 1_750_000_000.0;
            // Sweep 1 resolves 50 cold hosts and defers the remaining 1950
            $firstSweep = FastPingRun::resolvePingTargets($rows, $baseNow, $resolver, 50);
            $this->assertCount(50, $firstSweep);
            $this->assertSame(1950, FastPingRun::lastDeferredDnsCount());

            // Sweeps 2..40 (15s apart): cold queue drains completely to 100% fleet coverage (2,000 / 2,000)
            $sweep40 = [];
            for ($s = 2; $s <= 40; $s++) {
                $sweep40 = FastPingRun::resolvePingTargets($rows, $baseNow + (($s - 1) * 15), $resolver, 50);
            }
            $this->assertCount(2000, $sweep40);
            $this->assertSame(0, FastPingRun::lastDeferredDnsCount());
            $this->assertCount(2000, $lookupsPerHost);

            // Sweeps 41..120: oldest-expired-first refresh rotates evenly across ALL 2,000 devices with zero starvation
            for ($s = 41; $s <= 120; $s++) {
                $resolved = FastPingRun::resolvePingTargets($rows, $baseNow + (($s - 1) * 15), $resolver, 50);
                $this->assertCount(2000, $resolved);
                $this->assertSame(0, FastPingRun::lastDeferredDnsCount());
            }
            $this->assertGreaterThanOrEqual(2, min($lookupsPerHost));

            // Stale-IP reuse cap: an expired cache entry older than MAX_STALE_DNS_AGE_SEC is dropped when budget=0
            $singleRow = [$rows[0]];
            $tooStale = FastPingRun::resolvePingTargets($singleRow, $baseNow + 10_000.0, $resolver, 0);
            $this->assertSame([], $tooStale);
            $this->assertSame(1, FastPingRun::lastDeferredDnsCount());
        } finally {
            FastPingRun::resetDnsState();
        }
    }

    public function test_ipv4_mapped_ipv6_normalization(): void
    {
        $this->assertSame('192.0.2.1', AsyncIcmpPinger::normalizeIp('::ffff:192.0.2.1'));
        $this->assertSame('192.0.2.1', AsyncIcmpPinger::normalizeIp('::FFFF:192.0.2.1'));
        $this->assertSame('192.0.2.1', AsyncIcmpPinger::normalizeIp('0:0:0:0:0:ffff:192.0.2.1'));
        $this->assertSame('192.0.2.1', AsyncIcmpPinger::normalizeIp('::ffff:c000:0201'));
        $this->assertSame('2001:db8::1', AsyncIcmpPinger::normalizeIp('2001:db8::1'));
        $this->assertSame('192.0.2.1', AsyncIcmpPinger::normalizeIp('192.0.2.1'));

        $rows = [
            ['device_id' => 1, 'hostname' => 'mapped-any', 'primary_target' => '::ffff:192.0.2.1', 'fallback_ip' => '', 'family' => null],
            ['device_id' => 2, 'hostname' => 'mapped-v4', 'primary_target' => '::FFFF:c000:0202', 'fallback_ip' => '', 'family' => AddressFamily::IPv4],
            ['device_id' => 3, 'hostname' => 'mapped-v6', 'primary_target' => '::ffff:192.0.2.3', 'fallback_ip' => '', 'family' => AddressFamily::IPv6],
        ];
        $resolved = FastPingRun::resolvePingTargets($rows, 1_750_000_000.0);
        $this->assertSame([
            ['device_id' => 1, 'hostname' => 'mapped-any', 'ip' => '192.0.2.1'],
            ['device_id' => 2, 'hostname' => 'mapped-v4', 'ip' => '192.0.2.2'],
        ], $resolved);
    }

    public function test_dns_wall_clock_time_budget_defers_remaining_lookups(): void
    {
        FastPingRun::resetDnsState();
        try {
            $rows = [];
            for ($i = 1; $i <= 10; $i++) {
                $rows[] = [
                    'device_id' => $i,
                    'hostname' => "slow-{$i}.example.test",
                    'primary_target' => "slow-{$i}.example.test",
                    'fallback_ip' => '',
                    'family' => AddressFamily::IPv4,
                ];
            }
            $calls = 0;
            $resolver = static function () use (&$calls): string {
                $calls++;
                usleep(30_000);

                return '192.0.2.10';
            };
            $resolved = FastPingRun::resolvePingTargets($rows, 1_750_000_000.0, $resolver, 10, 0.04);
            $this->assertLessThan(10, $calls);
            $this->assertCount($calls, $resolved);
            $this->assertSame(10 - $calls, FastPingRun::lastDeferredDnsCount());
        } finally {
            FastPingRun::resetDnsState();
        }
    }

    public function test_dns_cache_eviction_retains_working_set_instead_of_full_flush(): void
    {
        FastPingRun::resetDnsState();
        try {
            $now = 1_750_000_000.0;
            $seed = [];
            for ($i = 1; $i <= 50_000; $i++) {
                $seed["ipv4:h{$i}.example.test"] = [
                    'ip' => '192.0.2.1',
                    'expires' => $now + 100.0 + $i,
                ];
            }
            $ref = new \ReflectionProperty(FastPingRun::class, 'dnsCache');
            $ref->setValue(null, $seed);

            FastPingRun::resolvePingTargets([
                [
                    'device_id' => 99999,
                    'hostname' => 'new-host.example.test',
                    'primary_target' => 'new-host.example.test',
                    'fallback_ip' => '',
                    'family' => AddressFamily::IPv4,
                ],
            ], $now, static fn (): string => '192.0.2.99', 10);

            /** @var array<string, array{ip: string, expires: float}> $after */
            $after = $ref->getValue();
            // 10% (5,000) oldest entries evicted + 1 new entry added = 45,001
            $this->assertCount(45_001, $after);
            $this->assertArrayNotHasKey('ipv4:h1.example.test', $after);
            $this->assertArrayHasKey('ipv4:h50000.example.test', $after);
            $this->assertArrayHasKey('ipv4:new-host.example.test', $after);
        } finally {
            FastPingRun::resetDnsState();
        }
    }

    public function test_receive_failure_marks_affected_family_unknown_and_invalidates_only_owned_entries(): void
    {
        $targets = [
            ['device_id' => 10, 'hostname' => 'v4-lost.lab', 'ip' => '192.0.2.10'],
            ['device_id' => 11, 'hostname' => 'v4-alive.lab', 'ip' => '192.0.2.11'],
            ['device_id' => 12, 'hostname' => 'v6-down.lab', 'ip' => '2001:db8::12'],
            ['device_id' => 13, 'hostname' => 'v4-sendfail.lab', 'ip' => '192.0.2.13'],
        ];
        $sentPerDevice = [10 => 3, 11 => 3, 12 => 3, 13 => 0];
        $rtts = [11 => [0 => 2.5]];
        $duplicates = [11 => 1];
        $recvFailed = ['v4' => true, 'v6' => false];

        $results = AsyncIcmpPinger::finalizeSweepResults($targets, $sentPerDevice, $rtts, $duplicates, $recvFailed);
        $byId = [];
        foreach ($results as $r) {
            $byId[$r['device_id']] = $r;
        }

        // IPv4 zero-reply with recvFailed[v4]=true -> explicit unknown
        $this->assertTrue($byId[10]['unknown']);
        $this->assertFalse($byId[10]['up']);
        // IPv4 target that received a reply remains UP (not unknown)
        $this->assertFalse($byId[11]['unknown']);
        $this->assertTrue($byId[11]['up']);
        $this->assertSame(1, $byId[11]['duplicates']);
        // Unaffected IPv6 family still produces definitive DOWN (not unknown)
        $this->assertFalse($byId[12]['unknown']);
        $this->assertFalse($byId[12]['up']);
        // Send failure (xmt=0) -> explicit unknown
        $this->assertTrue($byId[13]['unknown']);

        // Conditional invalidation removes only prior samples owned by the same writer & earlier generation
        $store = [
            'librenms:fastping:device:10:icmp' => ['up' => '0', 'writer' => 'writer-a', 'gen' => '1'],
            'librenms:fastping:device:13:icmp' => ['up' => '1', 'writer' => 'writer-b', 'gen' => '1'],
        ];
        $outcome = FastPingRun::applyRedisSyncToArray(
            $store,
            [],
            ['librenms:fastping:device:10:icmp', 'librenms:fastping:device:13:icmp'],
            'writer-a',
            2,
        );

        $this->assertSame(1, $outcome['invalidated']);
        $this->assertArrayNotHasKey('librenms:fastping:device:10:icmp', $store);
        // Newer/other-writer healthy UP survives invalidation untouched
        $this->assertArrayHasKey('librenms:fastping:device:13:icmp', $store);
        $this->assertSame('1', $store['librenms:fastping:device:13:icmp']['up']);
    }

    public function test_production_default_dns_budget_converges_and_defers_under_delay(): void
    {
        FastPingRun::resetDnsState();
        try {
            $rows = [];
            for ($i = 1; $i <= 600; $i++) {
                $rows[] = [
                    'device_id' => $i,
                    'hostname' => sprintf('fleet-%04d.example.test', $i),
                    'primary_target' => sprintf('fleet-%04d.example.test', $i),
                    'fallback_ip' => '',
                    'family' => AddressFamily::IPv4,
                ];
            }

            $resolver = static function (string $host): string {
                $num = (int) substr($host, 6, 4);

                return sprintf('10.1.%d.%d', intdiv($num, 256) % 256, $num % 256);
            };

            $baseNow = 1_750_000_000.0;
            // Uses production defaults (250 lookups/sweep, 4.0s wall budget)
            $s1 = FastPingRun::resolvePingTargets($rows, $baseNow, $resolver);
            $this->assertCount(250, $s1);
            $this->assertSame(350, FastPingRun::lastDeferredDnsCount());

            $s2 = FastPingRun::resolvePingTargets($rows, $baseNow + 15.0, $resolver);
            $this->assertCount(500, $s2);
            $this->assertSame(100, FastPingRun::lastDeferredDnsCount());

            $s3 = FastPingRun::resolvePingTargets($rows, $baseNow + 30.0, $resolver);
            $this->assertCount(600, $s3);
            $this->assertSame(0, FastPingRun::lastDeferredDnsCount());
        } finally {
            FastPingRun::resetDnsState();
        }
    }
}
