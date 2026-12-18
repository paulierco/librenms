<?php

declare(strict_types=1);

namespace LibreNMS\Tests\Unit;

use App\Console\Commands\FastPingRun;
use App\Facades\LibrenmsConfig;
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

    public function test_victoriametrics_sla_line_formatting(): void
    {
        $line = AsyncIcmpPinger::formatVictoriaMetricsLine([
            'device_id' => 42,
            'hostname' => 'core sw01',
            'ip' => '2001:db8::1',
            'xmt' => 5,
            'rcv' => 4,
            'up' => true,
            'min_ms' => 1.2,
            'avg_ms' => 2.5,
            'max_ms' => 4.8,
            'jitter_ms' => 0.95,
            'loss_pct' => 20.0,
        ], 1700000000);

        $this->assertSame(
            'icmp_sla,hostname=core\ sw01,device_id=42,target=2001:db8::1 up=1i,xmt=5i,rcv=4i,loss_pct=20.000,rtt_min=1.200,rtt_avg=2.500,rtt_max=4.800,jitter_ms=0.950 1700000000',
            $line
        );
    }

    public function test_victoriametrics_write_url_resolution(): void
    {
        LibrenmsConfig::set('victoriametrics.host', '127.0.0.1');
        LibrenmsConfig::set('victoriametrics.port', 8428);
        $this->assertSame('http://127.0.0.1:8428/write?precision=s', FastPingRun::resolveVictoriaMetricsWriteUrl());

        LibrenmsConfig::set('victoriametrics.host', 'https://vm.example.com');
        $this->assertSame('https://vm.example.com/write?precision=s', FastPingRun::resolveVictoriaMetricsWriteUrl());

        // Explicit victoriametrics.url takes precedence over legacy host/port
        LibrenmsConfig::set('victoriametrics.url', 'https://vm-primary.example.com:8428/');
        $this->assertSame('https://vm-primary.example.com:8428/write?precision=s', FastPingRun::resolveVictoriaMetricsWriteUrl());

        // Newlines in hostname must be stripped from Influx line protocol
        $sanitized = AsyncIcmpPinger::formatVictoriaMetricsLine([
            'device_id' => 7,
            'hostname' => "rtr01\ninjected=1",
            'ip' => '192.0.2.7',
            'xmt' => 3,
            'rcv' => 3,
            'up' => true,
            'min_ms' => 1.0,
            'avg_ms' => 1.0,
            'max_ms' => 1.0,
            'jitter_ms' => 0.0,
            'loss_pct' => 0.0,
        ], 1700000000);
        $this->assertStringNotContainsString("\n", $sanitized);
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
}
