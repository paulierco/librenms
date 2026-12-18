<?php

declare(strict_types=1);

namespace LibreNMS\Tests\Unit;

use App\Console\Commands\FastPingRun;
use App\Facades\LibrenmsConfig;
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
}
