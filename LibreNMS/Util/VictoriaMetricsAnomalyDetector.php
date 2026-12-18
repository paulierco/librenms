<?php

declare(strict_types=1);

namespace LibreNMS\Util;

/**
 * Dynamic baseline anomaly detector powered by VictoriaMetrics PromQL.
 *
 * Compares live 5-minute traffic, ICMP latency, and CPU utilization against each
 * series' rolling baseline mean and standard deviation (`avg_over_time` / `stddev_over_time`)
 * to surface spikes and drops exceeding a configurable z-score threshold (default 3.0σ).
 */
final class VictoriaMetricsAnomalyDetector
{
    private static ?string $lastError = null;

    public static function lastError(): ?string
    {
        return self::$lastError;
    }

    public static function computeZScore(float $current, float $mean, float $stddev): float
    {
        if ($stddev <= 0.000001) {
            return 0.0;
        }

        return ($current - $mean) / $stddev;
    }

    public static function classifyDirection(float $zScore, float $threshold = 3.0): string
    {
        $t = max(0.5, $threshold);
        if ($zScore >= $t) {
            return 'spike';
        }
        if ($zScore <= -$t) {
            return 'drop';
        }

        return 'normal';
    }

    /**
     * Detect interfaces whose current 5m combined bitrate deviates significantly from their rolling baseline.
     *
     * @return list<array{hostname:string, entity:string, current:float, baseline_avg:float, z_score:float, direction:string, unit:string}>
     */
    public static function detectTrafficAnomalies(string $baselineWindow = '7d', float $zThreshold = 3.0, int $limit = 25): array
    {
        $w = VictoriaMetricsAnalytics::sanitizeWindow($baselineWindow);
        $expr = '((rate(ports_INOCTETS[5m]) + rate(ports_OUTOCTETS[5m])) or (rate(ports_ifInOctets[5m]) + rate(ports_ifOutOctets[5m]))) * 8';

        return self::evaluateAnomalies($expr, $w, $zThreshold, $limit, 'bps', ['ifName', 'ifDescr', 'port_id'], 1000.0);
    }

    /**
     * Detect devices whose current ICMP RTT deviates significantly from their rolling baseline.
     *
     * @return list<array{hostname:string, entity:string, current:float, baseline_avg:float, z_score:float, direction:string, unit:string}>
     */
    public static function detectLatencyAnomalies(string $baselineWindow = '7d', float $zThreshold = 3.0, int $limit = 25): array
    {
        $w = VictoriaMetricsAnalytics::sanitizeWindow($baselineWindow);
        $expr = 'avg_over_time(icmp_sla_rtt_avg[5m])';

        return self::evaluateAnomalies($expr, $w, $zThreshold, $limit, 'ms', ['target', 'hostname'], 1.0);
    }

    /**
     * Detect devices/CPUs whose current utilization deviates significantly from their rolling baseline.
     *
     * @return list<array{hostname:string, entity:string, current:float, baseline_avg:float, z_score:float, direction:string, unit:string}>
     */
    public static function detectCpuAnomalies(string $baselineWindow = '7d', float $zThreshold = 3.0, int $limit = 25): array
    {
        $w = VictoriaMetricsAnalytics::sanitizeWindow($baselineWindow);
        $expr = 'avg_over_time(processors_usage[5m])';

        return self::evaluateAnomalies($expr, $w, $zThreshold, $limit, '%', ['processor_id', 'processor_descr', 'hostname'], 5.0);
    }

    /**
     * @param  list<string>  $entityKeys
     * @return list<array{hostname:string, entity:string, current:float, baseline_avg:float, z_score:float, direction:string, unit:string}>
     */
    private static function evaluateAnomalies(
        string $currentExpr,
        string $window,
        float $zThreshold,
        int $limit,
        string $unit,
        array $entityKeys,
        float $minStddevFloor,
    ): array {
        self::$lastError = null;
        $z = max(0.5, $zThreshold);
        $k = max(1, min(500, $limit));

        $currentRows = VictoriaMetricsAnalytics::runInstantQuery($currentExpr);
        $err1 = VictoriaMetricsAnalytics::lastError();
        if ($err1 !== null) {
            self::$lastError = $err1;

            return [];
        }
        if ($currentRows === []) {
            return [];
        }

        $meanRows = VictoriaMetricsAnalytics::runInstantQuery(sprintf('avg_over_time((%s)[%s:5m])', $currentExpr, $window));
        $err2 = VictoriaMetricsAnalytics::lastError();
        if ($err2 !== null) {
            self::$lastError = $err2;

            return [];
        }

        $stdRows = VictoriaMetricsAnalytics::runInstantQuery(sprintf('stddev_over_time((%s)[%s:5m])', $currentExpr, $window));
        $err3 = VictoriaMetricsAnalytics::lastError();
        if ($err3 !== null) {
            self::$lastError = $err3;

            return [];
        }

        $meanMap = self::indexBySeriesKey($meanRows, $entityKeys);
        $stdMap = self::indexBySeriesKey($stdRows, $entityKeys);

        $anomalies = [];
        foreach ($currentRows as $row) {
            [$host, $entity, $key] = self::extractKey($row['metric'], $entityKeys);
            if (! isset($meanMap[$key], $stdMap[$key])) {
                continue;
            }

            $mean = $meanMap[$key];
            $stddev = max($minStddevFloor, $stdMap[$key]);
            $zScore = self::computeZScore($row['value'], $mean, $stddev);
            $dir = self::classifyDirection($zScore, $z);

            if ($dir === 'normal') {
                continue;
            }

            $anomalies[] = [
                'hostname' => $host,
                'entity' => $entity,
                'current' => round($row['value'], 2),
                'baseline_avg' => round($mean, 2),
                'z_score' => round($zScore, 2),
                'direction' => $dir,
                'unit' => $unit,
            ];
        }

        usort($anomalies, static fn (array $a, array $b): int => abs($b['z_score']) <=> abs($a['z_score']));

        return array_slice($anomalies, 0, $k);
    }

    /**
     * @param  list<array{metric:array<string, string>, value:float}>  $rows
     * @param  list<string>  $entityKeys
     * @return array<string, float>
     */
    private static function indexBySeriesKey(array $rows, array $entityKeys): array
    {
        $map = [];
        foreach ($rows as $row) {
            [, , $key] = self::extractKey($row['metric'], $entityKeys);
            $map[$key] = $row['value'];
        }

        return $map;
    }

    /**
     * @param  array<string, string>  $metric
     * @param  list<string>  $entityKeys
     * @return array{0:string, 1:string, 2:string}
     */
    private static function extractKey(array $metric, array $entityKeys): array
    {
        $host = $metric['hostname'] ?? 'unknown';
        $entity = 'all';
        foreach ($entityKeys as $ek) {
            if (isset($metric[$ek]) && $metric[$ek] !== '') {
                $entity = $metric[$ek];
                break;
            }
        }

        return [$host, $entity, $host . '|' . $entity];
    }
}
