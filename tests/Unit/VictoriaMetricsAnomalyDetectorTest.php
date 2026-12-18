<?php

declare(strict_types=1);

namespace LibreNMS\Tests\Unit;

use App\Facades\LibrenmsConfig;
use Illuminate\Http\Client\Request as HttpClientRequest;
use Illuminate\Support\Facades\Http;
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
            if (str_starts_with($promql, 'count_over_time')) {
                return [
                    ['metric' => ['hostname' => 'core01', 'ifName' => 'xe-0/0/0'], 'value' => 100.0],
                    ['metric' => ['hostname' => 'sw01', 'ifName' => 'Gi1/0/1'], 'value' => 100.0],
                    ['metric' => ['hostname' => 'sw02', 'ifName' => 'Gi1/0/2'], 'value' => 100.0],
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
        LibrenmsConfig::set('victoriametrics.enable', false);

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
            if (str_starts_with($promql, 'count_over_time((')) {
                return [
                    ['metric' => ['hostname' => 'rtr01', 'processor_type' => 'hr', 'processor_index' => '1'], 'value' => 100.0],
                    ['metric' => ['hostname' => 'rtr01', 'processor_type' => 'hr', 'processor_index' => '2'], 'value' => 100.0],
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

    public function test_distinguishes_insufficient_data_from_clean_evaluated_zero_and_errors(): void
    {
        // 1. Empty current series -> insufficient_data (not clean zero)
        VictoriaMetricsAnalytics::setQueryRunner(static fn (): array => []);
        $this->assertSame([], VictoriaMetricsAnomalyDetector::detectTrafficAnomalies('7d', 3.0, 10));
        $this->assertNull(VictoriaMetricsAnomalyDetector::lastError());
        $this->assertSame([
            'status' => 'insufficient_data',
            'current_series' => 0,
            'evaluated_series' => 0,
            'missing_baseline_series' => 0,
        ], VictoriaMetricsAnomalyDetector::lastMeta());

        // 2. Current series exist but baseline history is missing/unmatched -> insufficient_data with counts
        VictoriaMetricsAnalytics::setQueryRunner(static function (string $promql): array {
            if (str_starts_with($promql, 'avg_over_time') || str_starts_with($promql, 'stddev_over_time')) {
                return [];
            }

            return [
                ['metric' => ['hostname' => 'new-sw01', 'ifName' => 'Gi1/0/1'], 'value' => 50_000_000.0],
                ['metric' => ['hostname' => 'new-sw02', 'ifName' => 'Gi1/0/2'], 'value' => 25_000_000.0],
            ];
        });
        $this->assertSame([], VictoriaMetricsAnomalyDetector::detectTrafficAnomalies('7d', 3.0, 10));
        $this->assertNull(VictoriaMetricsAnomalyDetector::lastError());
        $this->assertSame([
            'status' => 'insufficient_data',
            'current_series' => 2,
            'evaluated_series' => 0,
            'missing_baseline_series' => 2,
        ], VictoriaMetricsAnomalyDetector::lastMeta());

        // 3. At least one series evaluated against baseline and within threshold -> clean 'ok'
        VictoriaMetricsAnalytics::setQueryRunner(static function (string $promql): array {
            if (str_starts_with($promql, 'avg_over_time')) {
                return [
                    ['metric' => ['hostname' => 'core01', 'ifName' => 'xe-0/0/0'], 'value' => 100_000_000.0],
                ];
            }
            if (str_starts_with($promql, 'stddev_over_time')) {
                return [
                    ['metric' => ['hostname' => 'core01', 'ifName' => 'xe-0/0/0'], 'value' => 10_000_000.0],
                ];
            }
            if (str_starts_with($promql, 'count_over_time')) {
                return [
                    ['metric' => ['hostname' => 'core01', 'ifName' => 'xe-0/0/0'], 'value' => 48.0],
                ];
            }

            return [
                ['metric' => ['hostname' => 'core01', 'ifName' => 'xe-0/0/0'], 'value' => 105_000_000.0], // normal
                ['metric' => ['hostname' => 'new-sw01', 'ifName' => 'Gi1/0/1'], 'value' => 50_000_000.0],  // no baseline yet
            ];
        });
        $this->assertSame([], VictoriaMetricsAnomalyDetector::detectTrafficAnomalies('7d', 3.0, 10));
        $this->assertNull(VictoriaMetricsAnomalyDetector::lastError());
        $this->assertSame([
            'status' => 'ok',
            'current_series' => 2,
            'evaluated_series' => 1,
            'missing_baseline_series' => 1,
        ], VictoriaMetricsAnomalyDetector::lastMeta());

        // 4. Disabled backend -> status 'error'
        VictoriaMetricsAnalytics::setQueryRunner(null);
        LibrenmsConfig::set('victoriametrics.enable', false);
        $this->assertSame([], VictoriaMetricsAnomalyDetector::detectTrafficAnomalies('7d', 3.0, 10));
        $this->assertNotNull(VictoriaMetricsAnomalyDetector::lastError());
        $this->assertSame('error', VictoriaMetricsAnomalyDetector::lastMeta()['status']);
    }

    public function test_min_baseline_samples_short_window_clamp_cpu_composite_dedup_and_finite_guard(): void
    {
        $this->assertSame(0.0, VictoriaMetricsAnomalyDetector::computeZScore(NAN, 10.0, 2.0));
        $this->assertSame(0.0, VictoriaMetricsAnomalyDetector::computeZScore(10.0, INF, 2.0));
        $this->assertSame(0.0, VictoriaMetricsAnomalyDetector::computeZScore(10.0, 5.0, NAN));
        $this->assertSame('5m', VictoriaMetricsAnomalyDetector::baselineSubqueryStep('1h'));

        // Series with fewer than MIN_BASELINE_SAMPLES (12) are excluded -> insufficient_data
        $queries = [];
        VictoriaMetricsAnalytics::setQueryRunner(static function (string $promql) use (&$queries): array {
            $queries[] = $promql;
            if (str_starts_with($promql, 'avg_over_time((')) {
                return [['metric' => ['hostname' => 'sw01', 'ifName' => 'Gi0/1'], 'value' => 10_000_000.0]];
            }
            if (str_starts_with($promql, 'stddev_over_time((')) {
                return [['metric' => ['hostname' => 'sw01', 'ifName' => 'Gi0/1'], 'value' => 1_000_000.0]];
            }
            if (str_starts_with($promql, 'count_over_time((')) {
                return [['metric' => ['hostname' => 'sw01', 'ifName' => 'Gi0/1'], 'value' => 5.0]];
            }

            return [['metric' => ['hostname' => 'sw01', 'ifName' => 'Gi0/1'], 'value' => 99_000_000.0]];
        });

        $this->assertSame([], VictoriaMetricsAnomalyDetector::detectTrafficAnomalies('5m', 3.0, 10));
        $this->assertStringContainsString('[1h:5m] offset 10m', $queries[1]);
        $this->assertStringContainsString('[1h:5m] offset 10m', $queries[3]);
        $this->assertSame([
            'status' => 'insufficient_data',
            'current_series' => 1,
            'evaluated_series' => 0,
            'missing_baseline_series' => 1,
        ], VictoriaMetricsAnomalyDetector::lastMeta());

    }

    public function test_cpu_composite_dedup_and_pinned_eval_time(): void
    {
        // CPU prefers hostname|type:index over processor_id and deduplicates legacy + canonical rows
        VictoriaMetricsAnalytics::setQueryRunner(static function (string $promql): array {
            if (str_starts_with($promql, 'avg_over_time((')) {
                return [['metric' => ['hostname' => 'rtr01', 'type' => 'hr', 'index' => '1'], 'value' => 20.0]];
            }
            if (str_starts_with($promql, 'stddev_over_time((')) {
                return [['metric' => ['hostname' => 'rtr01', 'type' => 'hr', 'index' => '1'], 'value' => 5.0]];
            }
            if (str_starts_with($promql, 'count_over_time((')) {
                return [['metric' => ['hostname' => 'rtr01', 'type' => 'hr', 'index' => '1'], 'value' => 24.0]];
            }

            return [
                ['metric' => ['hostname' => 'rtr01', 'processor_id' => '99', 'processor_type' => 'hr', 'processor_index' => '1'], 'value' => 90.0],
                ['metric' => ['hostname' => 'rtr01', 'type' => 'hr', 'index' => '1'], 'value' => 92.0],
            ];
        });

        $cpuRows = VictoriaMetricsAnomalyDetector::detectCpuAnomalies('24h', 3.0, 10);
        $this->assertCount(1, $cpuRows);
        $this->assertSame('hr:1', $cpuRows[0]['entity']);
        $this->assertSame(92.0, $cpuRows[0]['current']);
        $this->assertSame(1, VictoriaMetricsAnomalyDetector::lastMeta()['current_series']);

        // Pins a single eval timestamp across all 4 sequential HTTP queries
        VictoriaMetricsAnalytics::setQueryRunner(null);
        LibrenmsConfig::set('victoriametrics.enable', true);
        LibrenmsConfig::set('victoriametrics.url', 'http://vm.example.test:8428');
        $seenTimes = [];
        Http::fake([
            'http://vm.example.test:8428/api/v1/query' => function (HttpClientRequest $req) use (&$seenTimes) {
                $seenTimes[] = $req['time'] ?? null;

                return Http::response([
                    'status' => 'success',
                    'data' => [
                        'resultType' => 'vector',
                        'result' => [
                            ['metric' => ['hostname' => 'sw01', 'ifName' => 'Gi0/1'], 'value' => [1750000000, '20']],
                        ],
                    ],
                ], 200);
            },
        ]);
        VictoriaMetricsAnomalyDetector::detectTrafficAnomalies('24h', 3.0, 10);
        $this->assertCount(4, $seenTimes);
        $this->assertNotNull($seenTimes[0]);
        $this->assertCount(1, array_unique($seenTimes));
    }
}
