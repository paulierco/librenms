<?php

declare(strict_types=1);

namespace LibreNMS\Tests\Unit;

use App\Facades\LibrenmsConfig;
use LibreNMS\Tests\TestCase;
use LibreNMS\Util\VictoriaMetricsAnalytics;

final class VictoriaMetricsAnalyticsTest extends TestCase
{
    protected function tearDown(): void
    {
        VictoriaMetricsAnalytics::setQueryRunner(null);
        parent::tearDown();
    }

    public function test_window_sanitization(): void
    {
        $this->assertSame('1h', VictoriaMetricsAnalytics::sanitizeWindow('1h'));
        $this->assertSame('7d', VictoriaMetricsAnalytics::sanitizeWindow('7d'));
        $this->assertSame('30d', VictoriaMetricsAnalytics::sanitizeWindow(' 30d '));
        $this->assertSame('24h', VictoriaMetricsAnalytics::sanitizeWindow('1h; drop'));
        $this->assertSame('24h', VictoriaMetricsAnalytics::sanitizeWindow(''));
    }

    public function test_top_traffic_formats_and_sorts_descending(): void
    {
        $captured = '';
        VictoriaMetricsAnalytics::setQueryRunner(static function (string $promql) use (&$captured): array {
            $captured = $promql;

            return [
                ['metric' => ['hostname' => 'sw01', 'ifName' => 'Gi1/0/1'], 'value' => 125_000_000.0],
                ['metric' => ['hostname' => 'core01', 'ifName' => 'xe-0/0/0'], 'value' => 950_000_000.5],
            ];
        });

        $rows = VictoriaMetricsAnalytics::topTraffic('7d', 10);

        $this->assertStringContainsString('topk(10,', $captured);
        $this->assertStringContainsString('[7d]', $captured);
        $this->assertCount(2, $rows);
        $this->assertSame('core01', $rows[0]['hostname']);
        $this->assertSame('xe-0/0/0', $rows[0]['ifName']);
        $this->assertSame(950_000_000.5, $rows[0]['value']);
        $this->assertSame('bps', $rows[0]['unit']);
    }

    public function test_error_hotspots_and_sla_reports(): void
    {
        VictoriaMetricsAnalytics::setQueryRunner(static fn (string $promql): array => match (true) {
            str_contains($promql, 'ports_INERRORS') => [
                ['metric' => ['hostname' => 'edge01', 'ifName' => 'eth0'], 'value' => 42.0],
            ],
            str_contains($promql, 'icmp_sla_rtt_avg') => [
                ['metric' => ['hostname' => 'wan01', 'target' => '198.51.100.1'], 'value' => 84.3219],
            ],
            default => [
                ['metric' => ['hostname' => 'wan02', 'target' => '198.51.100.2'], 'value' => 12.5],
            ],
        });

        $errors = VictoriaMetricsAnalytics::errorHotspots('24h', 5);
        $this->assertSame('edge01', $errors[0]['hostname']);
        $this->assertSame('packets', $errors[0]['unit']);

        $latency = VictoriaMetricsAnalytics::worstLatency('24h', 5);
        $this->assertSame('wan01', $latency[0]['hostname']);
        $this->assertSame(84.322, $latency[0]['value']);
        $this->assertSame('ms', $latency[0]['unit']);

        $loss = VictoriaMetricsAnalytics::packetLossHotspots('24h', 5);
        $this->assertSame('wan02', $loss[0]['hostname']);
        $this->assertSame('%', $loss[0]['unit']);
    }

    public function test_disabled_victoriametrics_returns_empty_safely(): void
    {
        LibrenmsConfig::set('victoriametrics.enable', false);

        $this->assertSame([], VictoriaMetricsAnalytics::topTraffic('24h', 10));
        $this->assertNotNull(VictoriaMetricsAnalytics::lastError());
    }

    public function test_zero_window_rejected_and_url_resolution_prefers_victoriametrics_url(): void
    {
        $this->assertSame('24h', VictoriaMetricsAnalytics::sanitizeWindow('0h'));
        $this->assertSame('24h', VictoriaMetricsAnalytics::sanitizeWindow('00m'));

        LibrenmsConfig::set('victoriametrics.url', 'https://vm.corp.example:8428/');
        LibrenmsConfig::set('victoriametrics.host', '');
        $this->assertSame('https://vm.corp.example:8428', VictoriaMetricsAnalytics::resolveBaseUrl());

        LibrenmsConfig::set('victoriametrics.url', 'http://127.0.0.1:8428');
        LibrenmsConfig::set('victoriametrics.host', '10.0.0.50');
        LibrenmsConfig::set('victoriametrics.port', 9428);
        $this->assertSame('http://10.0.0.50:9428', VictoriaMetricsAnalytics::resolveBaseUrl());
    }

    public function test_window_cap_scoped_rbac_selector_and_error_hotspot_or_branches(): void
    {
        // Windows > 90d are rejected to prevent multi-year PromQL DoS
        $this->assertSame('90d', VictoriaMetricsAnalytics::sanitizeWindow('90d'));
        $this->assertSame('24h', VictoriaMetricsAnalytics::sanitizeWindow('91d'));
        $this->assertSame('24h', VictoriaMetricsAnalytics::sanitizeWindow('100000w'));

        // Empty allowedHostnames short-circuits without invoking VictoriaMetrics
        $called = false;
        VictoriaMetricsAnalytics::setQueryRunner(static function () use (&$called): array {
            $called = true;

            return [];
        });
        $this->assertSame([], VictoriaMetricsAnalytics::topTraffic('24h', 10, []));
        $this->assertFalse($called);

        // Scoped allowedHostnames injects regex-escaped hostname=~"..." into PromQL
        $capturedErrorPromql = '';
        VictoriaMetricsAnalytics::setQueryRunner(static function (string $promql) use (&$capturedErrorPromql): array {
            $capturedErrorPromql = $promql;

            return [
                ['metric' => ['hostname' => 'core01.dc1', 'ifName' => 'et-0/0/0'], 'value' => 15.0],
            ];
        });
        $rows = VictoriaMetricsAnalytics::errorHotspots('24h', 10, ['core01.dc1']);
        $this->assertCount(1, $rows);
        $this->assertStringContainsString('hostname=~"core01\\\\.dc1"', $capturedErrorPromql);
        $this->assertStringContainsString('ports_ifInErrors_rate', $capturedErrorPromql);
        // `> 0` must appear inside each `or` branch (at least 3 times)
        $this->assertGreaterThanOrEqual(3, substr_count($capturedErrorPromql, '> 0'));
    }
}
