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
     * Detect interfaces whose current 10m combined bitrate deviates significantly from their rolling baseline.
     *
     * @param  list<string>|null  $allowedHostnames
     * @return list<array{hostname:string, entity:string, current:float, baseline_avg:float, z_score:float, direction:string, unit:string}>
     */
    public static function detectTrafficAnomalies(string $baselineWindow = '7d', float $zThreshold = 3.0, int $limit = 25, ?array $allowedHostnames = null): array
    {
        $w = VictoriaMetricsAnalytics::sanitizeWindow($baselineWindow);

        return self::evaluateScopedAnomalies(
            static fn (string $sel): string => sprintf(
                'max by (hostname, ifName) (((rate(%s[10m]) + rate(%s[10m])) or (rate(%s[10m]) + rate(%s[10m])) or (avg_over_time(%s[10m]) + avg_over_time(%s[10m]))) * 8)',
                VictoriaMetricsAnalytics::withSelector('ports_INOCTETS', $sel),
                VictoriaMetricsAnalytics::withSelector('ports_OUTOCTETS', $sel),
                VictoriaMetricsAnalytics::withSelector('ports_ifInOctets', $sel),
                VictoriaMetricsAnalytics::withSelector('ports_ifOutOctets', $sel),
                VictoriaMetricsAnalytics::withSelector('ports_ifInOctets_rate', $sel),
                VictoriaMetricsAnalytics::withSelector('ports_ifOutOctets_rate', $sel)
            ),
            $w,
            $zThreshold,
            $limit,
            'bps',
            ['ifName', 'ifDescr', 'port_id'],
            1000.0,
            $allowedHostnames,
        );
    }

    /**
     * Detect devices whose current ICMP RTT deviates significantly from their rolling baseline.
     * Excludes outage zeros (`icmp_sla_up == 0`) and supports standard `icmp-perf` installs.
     *
     * @param  list<string>|null  $allowedHostnames
     * @return list<array{hostname:string, entity:string, current:float, baseline_avg:float, z_score:float, direction:string, unit:string}>
     */
    public static function detectLatencyAnomalies(string $baselineWindow = '7d', float $zThreshold = 3.0, int $limit = 25, ?array $allowedHostnames = null): array
    {
        $w = VictoriaMetricsAnalytics::sanitizeWindow($baselineWindow);

        return self::evaluateScopedAnomalies(
            static function (string $sel): string {
                $extra = $sel !== '' ? ',' . $sel : '';

                return sprintf(
                    'max by (hostname) ((sum_over_time(%s[10m]) / (sum_over_time(%s[10m]) > 0)) or (avg_over_time({__name__=~"icmp[-_]perf_avg"%s}[10m]) > 0))',
                    VictoriaMetricsAnalytics::withSelector('icmp_sla_rtt_avg', $sel),
                    VictoriaMetricsAnalytics::withSelector('icmp_sla_up', $sel),
                    $extra
                );
            },
            $w,
            $zThreshold,
            $limit,
            'ms',
            ['target', 'hostname'],
            1.0,
            $allowedHostnames,
        );
    }

    /**
     * Detect devices/CPUs whose current utilization deviates significantly from their rolling baseline.
     *
     * @param  list<string>|null  $allowedHostnames
     * @return list<array{hostname:string, entity:string, current:float, baseline_avg:float, z_score:float, direction:string, unit:string}>
     */
    public static function detectCpuAnomalies(string $baselineWindow = '7d', float $zThreshold = 3.0, int $limit = 25, ?array $allowedHostnames = null): array
    {
        $w = VictoriaMetricsAnalytics::sanitizeWindow($baselineWindow);

        return self::evaluateScopedAnomalies(
            static function (string $sel): string {
                $extra = $sel !== '' ? ',' . $sel : '';

                return sprintf('avg_over_time({__name__=~"processors?_usage"%s}[10m])', $extra);
            },
            $w,
            $zThreshold,
            $limit,
            '%',
            ['processor_id', 'processor_index', 'index', 'processor_descr', 'hostname'],
            5.0,
            $allowedHostnames,
            compositeCpuKey: true,
        );
    }

    /**
     * @param  callable(string): string  $buildExpr
     * @param  list<string>  $entityKeys
     * @param  list<string>|null  $allowedHostnames
     * @return list<array{hostname:string, entity:string, current:float, baseline_avg:float, z_score:float, direction:string, unit:string}>
     */
    private static function evaluateScopedAnomalies(
        callable $buildExpr,
        string $window,
        float $zThreshold,
        int $limit,
        string $unit,
        array $entityKeys,
        float $minStddevFloor,
        ?array $allowedHostnames,
        bool $compositeCpuKey = false,
    ): array {
        self::$lastError = null;
        $selectors = VictoriaMetricsAnalytics::chunkHostnameSelectors($allowedHostnames);
        if ($selectors === []) {
            return [];
        }

        $k = max(1, min(500, $limit));
        $all = [];
        foreach ($selectors as $sel) {
            $chunkAnomalies = self::evaluateAnomalies(
                $buildExpr($sel),
                $window,
                $zThreshold,
                $k,
                $unit,
                $entityKeys,
                $minStddevFloor,
                $compositeCpuKey,
            );
            if (self::lastError() !== null) {
                return [];
            }
            array_push($all, ...$chunkAnomalies);
        }

        usort($all, static fn (array $a, array $b): int => abs($b['z_score']) <=> abs($a['z_score']));

        return array_slice($all, 0, $k);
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
        bool $compositeCpuKey = false,
    ): array {
        self::$lastError = null;
        $z = max(0.5, $zThreshold);
        $k = max(1, min(500, $limit));
        $step = self::baselineSubqueryStep($window);

        $currentRows = VictoriaMetricsAnalytics::runInstantQuery($currentExpr);
        $err1 = VictoriaMetricsAnalytics::lastError();
        if ($err1 !== null) {
            self::$lastError = $err1;

            return [];
        }
        if ($currentRows === []) {
            return [];
        }

        // Shift baseline window by 10m so a live anomaly never contaminates its own baseline mean/stddev
        $meanRows = VictoriaMetricsAnalytics::runInstantQuery(sprintf('avg_over_time((%s)[%s:%s] offset 10m)', $currentExpr, $window, $step));
        $err2 = VictoriaMetricsAnalytics::lastError();
        if ($err2 !== null) {
            self::$lastError = $err2;

            return [];
        }

        $stdRows = VictoriaMetricsAnalytics::runInstantQuery(sprintf('stddev_over_time((%s)[%s:%s] offset 10m)', $currentExpr, $window, $step));
        $err3 = VictoriaMetricsAnalytics::lastError();
        if ($err3 !== null) {
            self::$lastError = $err3;

            return [];
        }

        $meanMap = self::indexBySeriesKey($meanRows, $entityKeys, $compositeCpuKey);
        $stdMap = self::indexBySeriesKey($stdRows, $entityKeys, $compositeCpuKey);

        $anomalies = [];
        foreach ($currentRows as $row) {
            [$host, $entity, $key] = self::extractKey($row['metric'], $entityKeys, $compositeCpuKey);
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
     * Choose a bounded subquery resolution step so long baselines (7d/30d/90d) never OOM VictoriaMetrics.
     */
    public static function baselineSubqueryStep(string $window): string
    {
        $secs = VictoriaMetricsAnalytics::windowToSeconds($window) ?? 604800;
        if ($secs <= 86400) {
            return '10m';
        }
        if ($secs <= 7 * 86400) {
            return '30m';
        }

        return '1h';
    }

    /**
     * @param  list<array{metric:array<string, string>, value:float}>  $rows
     * @param  list<string>  $entityKeys
     * @return array<string, float>
     */
    private static function indexBySeriesKey(array $rows, array $entityKeys, bool $compositeCpuKey = false): array
    {
        $map = [];
        foreach ($rows as $row) {
            [, , $key] = self::extractKey($row['metric'], $entityKeys, $compositeCpuKey);
            $map[$key] = $row['value'];
        }

        return $map;
    }

    /**
     * @param  array<string, string>  $metric
     * @param  list<string>  $entityKeys
     * @return array{0:string, 1:string, 2:string}
     */
    private static function extractKey(array $metric, array $entityKeys, bool $compositeCpuKey = false): array
    {
        $host = $metric['hostname'] ?? 'unknown';

        if ($compositeCpuKey) {
            if (isset($metric['processor_id']) && $metric['processor_id'] !== '') {
                $entity = $metric['processor_descr'] ?? ('cpu#' . $metric['processor_id']);

                return [$host, $entity, $host . '|id:' . $metric['processor_id']];
            }
            $pType = $metric['processor_type'] ?? ($metric['type'] ?? '');
            $pIdx = $metric['processor_index'] ?? ($metric['index'] ?? '');
            if ($pType !== '' || $pIdx !== '') {
                $comp = trim($pType . ':' . $pIdx, ':');
                $entity = $metric['processor_descr'] ?? $comp;

                return [$host, $entity, $host . '|' . $comp];
            }
        }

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
