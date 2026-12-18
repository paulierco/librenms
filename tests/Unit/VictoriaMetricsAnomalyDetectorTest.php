<?php

declare(strict_types=1);

namespace LibreNMS\Tests\Unit;

use LibreNMS\Tests\TestCase;
use LibreNMS\Util\VictoriaMetricsAnalytics;
use LibreNMS\Util\VictoriaMetricsAnomalyDetector;

final class VictoriaMetricsAnomalyDetectorTest extends TestCase
{
    protected function tearDown(): void
    {
        VictoriaMetricsAnalytics::setQueryRunner(null);
        parent::tearDown();
    }

    public function test_zscore_and_direction_classification(): void
    {
        $this->assertEqualsWithDelta(4.0, VictoriaMetricsAnomalyDetector::computeZScore(140.0, 100.0, 10.0), 0.001);
        $this->assertEqualsWithDelta(-3.5, VictoriaMetricsAnomalyDetector::computeZScore(65.0, 100.0, 10.0), 0.001);
        $this->assertEqualsWithDelta(0.0, VictoriaMetricsAnomalyDetector::computeZScore(50.0, 50.0, 0.0), 0.001);

        $this->assertSame('spike', VictoriaMetricsAnomalyDetector::classifyDirection(3.2, 3.0));
        $this->assertSame('drop', VictoriaMetricsAnomalyDetector::classifyDirection(-3.1, 3.0));
        $this->assertSame('normal', VictoriaMetricsAnomalyDetector::classifyDirection(1.5, 3.0));
    }

    public function test_detects_traffic_spikes_and_drops_sorted_by_abs_zscore(): void
    {
        VictoriaMetricsAnalytics::setQueryRunner(static function (string $promql): array {
            if (str_starts_with($promql, 'avg_over_time')) {
                return [
                    ['metric' => ['hostname' => 'core01', 'ifName' => 'xe-0/0/0'], 'value' => 100_000_000.0],
                    ['metric' => ['hostname' => 'sw01', 'ifName' => 'Gi1/0/1'], 'value' => 50_000_000.0],
                    ['metric' => ['hostname' => 'sw02', 'ifName' => 'Gi1/0/2'], 'value' => 20_000_000.0],
                ];
            }
            if (str_starts_with($promql, 'stddev_over_time')) {
                return [
                    ['metric' => ['hostname' => 'core01', 'ifName' => 'xe-0/0/0'], 'value' => 10_000_000.0],
                    ['metric' => ['hostname' => 'sw01', 'ifName' => 'Gi1/0/1'], 'value' => 5_000_000.0],
                    ['metric' => ['hostname' => 'sw02', 'ifName' => 'Gi1/0/2'], 'value' => 5_000_000.0],
                ];
            }

            return [
                ['metric' => ['hostname' => 'core01', 'ifName' => 'xe-0/0/0'], 'value' => 150_000_000.0], // +5σ spike
                ['metric' => ['hostname' => 'sw01', 'ifName' => 'Gi1/0/1'], 'value' => 30_000_000.0],     // -4σ drop
                ['metric' => ['hostname' => 'sw02', 'ifName' => 'Gi1/0/2'], 'value' => 24_000_000.0],     // +0.8σ normal
            ];
        });

        $rows = VictoriaMetricsAnomalyDetector::detectTrafficAnomalies('7d', 3.0, 10);

        $this->assertCount(2, $rows);
        $this->assertSame('core01', $rows[0]['hostname']);
        $this->assertSame('spike', $rows[0]['direction']);
        $this->assertSame(5.0, $rows[0]['z_score']);

        $this->assertSame('sw01', $rows[1]['hostname']);
        $this->assertSame('drop', $rows[1]['direction']);
        $this->assertSame(-4.0, $rows[1]['z_score']);
        $this->assertNull(VictoriaMetricsAnomalyDetector::lastError());
    }

    public function test_disabled_backend_surfaces_error_instead_of_clean_zero(): void
    {
        VictoriaMetricsAnalytics::setQueryRunner(null);
        \App\Facades\LibrenmsConfig::set('victoriametrics.enable', false);

        $rows = VictoriaMetricsAnomalyDetector::detectTrafficAnomalies('7d', 3.0, 10);
        $this->assertSame([], $rows);
        $this->assertNotNull(VictoriaMetricsAnomalyDetector::lastError());
    }

    public function test_multicore_cpu_separation_baseline_offset_step_and_latency_outage_exclusion(): void
    {
        $queries = [];
        VictoriaMetricsAnalytics::setQueryRunner(static function (string $promql) use (&$queries): array {
            $queries[] = $promql;
            if (str_starts_with($promql, 'avg_over_time((')) {
                return [
                    ['metric' => ['hostname' => 'rtr01', 'processor_type' => 'hr', 'processor_index' => '1'], 'value' => 20.0],
                    ['metric' => ['hostname' => 'rtr01', 'processor_type' => 'hr', 'processor_index' => '2'], 'value' => 25.0],
                ];
            }
            if (str_starts_with($promql, 'stddev_over_time((')) {
                return [
                    ['metric' => ['hostname' => 'rtr01', 'processor_type' => 'hr', 'processor_index' => '1'], 'value' => 5.0],
                    ['metric' => ['hostname' => 'rtr01', 'processor_type' => 'hr', 'processor_index' => '2'], 'value' => 5.0],
                ];
            }

            return [
                ['metric' => ['hostname' => 'rtr01', 'processor_type' => 'hr', 'processor_index' => '1'], 'value' => 95.0], // +15σ spike
                ['metric' => ['hostname' => 'rtr01', 'processor_type' => 'hr', 'processor_index' => '2'], 'value' => 26.0], // normal
            ];
        });

        $cpuRows = VictoriaMetricsAnomalyDetector::detectCpuAnomalies('30d', 3.0, 10);
        $this->assertCount(1, $cpuRows);
        $this->assertSame('hr:1', $cpuRows[0]['entity']);
        $this->assertSame('spike', $cpuRows[0]['direction']);
        $this->assertStringContainsString('[30d:1h] offset 10m', $queries[1]);
        $this->assertStringContainsString('[30d:1h] offset 10m', $queries[2]);

        $this->assertSame('10m', VictoriaMetricsAnomalyDetector::baselineSubqueryStep('24h'));
        $this->assertSame('30m', VictoriaMetricsAnomalyDetector::baselineSubqueryStep('7d'));
        $this->assertSame('1h', VictoriaMetricsAnomalyDetector::baselineSubqueryStep('30d'));

        // Latency anomaly query excludes outage zeros via icmp_sla_up and includes icmp-perf fallback
        $latencyPromql = '';
        VictoriaMetricsAnalytics::setQueryRunner(static function (string $promql) use (&$latencyPromql): array {
            if ($latencyPromql === '') {
                $latencyPromql = $promql;
            }

            return [];
        });
        VictoriaMetricsAnomalyDetector::detectLatencyAnomalies('7d', 3.0, 10);
        $this->assertStringContainsString('icmp_sla_up', $latencyPromql);
        $this->assertStringContainsString('icmp[-_]perf_avg', $latencyPromql);
    }
}
