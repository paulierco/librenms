<?php

declare(strict_types=1);

namespace LibreNMS\Util;

use App\Facades\LibrenmsConfig;
use Illuminate\Support\Facades\Http;
use Illuminate\Support\Facades\Log;

/**
 * PromQL-powered fleet-wide analytics backed by VictoriaMetrics.
 *
 * Runs single instant PromQL queries across all monitored interfaces and devices in
 * sub-second time (e.g. top traffic links over 24h/7d, error/discard hotspots,
 * worst latency, and packet-loss hotspots).
 */
final class VictoriaMetricsAnalytics
{
    public const int MAX_WINDOW_SECONDS = 7_776_000; // 90d cap to prevent multi-year PromQL DoS

    private const int HOSTNAME_SELECTOR_CHUNK = 100;

    private const int HOSTNAME_SELECTOR_MAX_BYTES = 1500;

    /** @var (callable(string): list<array{metric:array<string, string>, value:float}>)|null */
    private static $queryRunner = null;

    private static ?string $lastError = null;

    public static function sanitizeWindow(string $window): string
    {
        $trimmed = trim($window);
        $seconds = self::windowToSeconds($trimmed);
        if ($seconds === null || $seconds <= 0 || $seconds > self::MAX_WINDOW_SECONDS) {
            return '24h';
        }

        return $trimmed;
    }

    public static function windowToSeconds(string $window): ?int
    {
        $trimmed = trim($window);
        if (preg_match('/^([1-9]\d*)([smhdw])$/', $trimmed, $m) !== 1) {
            return null;
        }
        $n = (int) $m[1];
        $mult = match ($m[2]) {
            's' => 1,
            'm' => 60,
            'h' => 3600,
            'd' => 86400,
            'w' => 604800,
        };
        if ($n > intdiv(PHP_INT_MAX, $mult)) {
            return null;
        }

        return $n * $mult;
    }

    public static function lastError(): ?string
    {
        return self::$lastError;
    }

    /**
     * Build chunked PromQL `hostname=~"..."` label selectors for scoped RBAC queries.
     *
     * - `null` (unrestricted): returns `['']` (single unfiltered fleet query)
     * - `[]` (no accessible devices): returns `[]` (caller short-circuits with zero queries)
     * - non-empty list: returns chunked `hostname=~"..."` selectors
     *
     * @param  list<string>|null  $allowedHostnames
     * @return list<string>
     */
    public static function chunkHostnameSelectors(?array $allowedHostnames): array
    {
        if ($allowedHostnames === null) {
            return [''];
        }
        $unique = array_values(array_unique(array_filter(array_map(strval(...), $allowedHostnames), static fn (string $h): bool => $h !== '')));
        if ($unique === []) {
            return [];
        }

        $selectors = [];
        $chunk = [];
        $chunkLen = 0;
        $wrapperLen = strlen('hostname=~""');
        foreach ($unique as $hostname) {
            $escaped = self::escapePromRegex($hostname);
            $addLen = ($chunk === [] ? 0 : 1) + strlen($escaped);
            if ($chunk !== [] && (count($chunk) >= self::HOSTNAME_SELECTOR_CHUNK || ($wrapperLen + $chunkLen + $addLen) > self::HOSTNAME_SELECTOR_MAX_BYTES)) {
                $selectors[] = 'hostname=~"' . implode('|', $chunk) . '"';
                $chunk = [$escaped];
                $chunkLen = strlen($escaped);
            } else {
                $chunk[] = $escaped;
                $chunkLen += $addLen;
            }
        }
        $selectors[] = 'hostname=~"' . implode('|', $chunk) . '"';

        return $selectors;
    }

    /**
     * Top busiest interfaces across the fleet by average combined (in + out) bitrate over `$window`.
     *
     * @param  list<string>|null  $allowedHostnames
     * @return list<array{hostname:string, ifName:string, value:float, unit:string}>
     */
    public static function topTraffic(string $window = '24h', int $limit = 25, ?array $allowedHostnames = null): array
    {
        $w = self::sanitizeWindow($window);
        $k = max(1, min(500, $limit));
        $selectors = self::chunkHostnameSelectors($allowedHostnames);
        if ($selectors === []) {
            self::$lastError = null;

            return [];
        }

        $all = [];
        foreach ($selectors as $sel) {
            $promql = sprintf(
                'topk(%d, max by (hostname, ifName) (((rate(%s[%s]) + rate(%s[%s])) or (rate(%s[%s]) + rate(%s[%s])) or (avg_over_time(%s[%s]) + avg_over_time(%s[%s]))) * 8))',
                $k,
                self::withSelector('ports_INOCTETS', $sel),
                $w,
                self::withSelector('ports_OUTOCTETS', $sel),
                $w,
                self::withSelector('ports_ifInOctets', $sel),
                $w,
                self::withSelector('ports_ifOutOctets', $sel),
                $w,
                self::withSelector('ports_ifInOctets_rate', $sel),
                $w,
                self::withSelector('ports_ifOutOctets_rate', $sel),
                $w
            );
            $rows = self::runInstantQuery($promql);
            if (self::$lastError !== null) {
                return [];
            }
            array_push($all, ...$rows);
        }

        return array_slice(self::formatPortResults($all, 'bps'), 0, $k);
    }

    /**
     * Interfaces with the highest total errors + discards over `$window`.
     *
     * Places `> 0` inside each `or` branch so a zero-error `ports_INERRORS` series does not
     * shadow non-zero `ports_ifInErrors` or RRD-backfilled `ports_ifInErrors_rate` series.
     *
     * @param  list<string>|null  $allowedHostnames
     * @return list<array{hostname:string, ifName:string, value:float, unit:string}>
     */
    public static function errorHotspots(string $window = '24h', int $limit = 25, ?array $allowedHostnames = null): array
    {
        $w = self::sanitizeWindow($window);
        $wSec = self::windowToSeconds($w) ?? 86400;
        $k = max(1, min(500, $limit));
        $selectors = self::chunkHostnameSelectors($allowedHostnames);
        if ($selectors === []) {
            self::$lastError = null;

            return [];
        }

        $all = [];
        foreach ($selectors as $sel) {
            $extra = $sel !== '' ? ',' . $sel : '';
            $promql = sprintf(
                'topk(%d, ((sum by (hostname, ifName) (increase({__name__=~"ports_INERRORS|ports_OUTERRORS|ports_INDISCARDS|ports_OUTDISCARDS"%s}[%s])) > 0) or (sum by (hostname, ifName) (increase({__name__=~"ports_ifInErrors|ports_ifOutErrors|ports_ifInDiscards|ports_ifOutDiscards"%s}[%s])) > 0) or ((sum by (hostname, ifName) (avg_over_time({__name__=~"ports_ifInErrors_rate|ports_ifOutErrors_rate|ports_ifInDiscards_rate|ports_ifOutDiscards_rate"%s}[%s])) * %d) > 0)))',
                $k,
                $extra,
                $w,
                $extra,
                $w,
                $extra,
                $w,
                $wSec
            );
            $rows = self::runInstantQuery($promql);
            if (self::$lastError !== null) {
                return [];
            }
            array_push($all, ...$rows);
        }

        return array_slice(self::formatPortResults($all, 'packets'), 0, $k);
    }

    /**
     * Devices with the highest average ICMP RTT over `$window` (supports `icmp_sla` and `icmp-perf`).
     * Deduplicates per hostname and excludes outage-zero `icmp_sla_rtt_avg` samples via `icmp_sla_up`.
     *
     * @param  list<string>|null  $allowedHostnames
     * @return list<array{hostname:string, target:string, value:float, unit:string}>
     */
    public static function worstLatency(string $window = '24h', int $limit = 25, ?array $allowedHostnames = null): array
    {
        $w = self::sanitizeWindow($window);
        $k = max(1, min(500, $limit));
        $selectors = self::chunkHostnameSelectors($allowedHostnames);
        if ($selectors === []) {
            self::$lastError = null;

            return [];
        }

        $all = [];
        foreach ($selectors as $sel) {
            $extra = $sel !== '' ? ',' . $sel : '';
            $promql = sprintf(
                'topk(%d, (max by (hostname) ((sum_over_time(%s[%s]) / (sum_over_time(%s[%s]) > 0)) > 0)) or (max by (hostname) (avg_over_time({__name__=~"icmp[-_]perf_avg"%s}[%s]) > 0)))',
                $k,
                self::withSelector('icmp_sla_rtt_avg', $sel),
                $w,
                self::withSelector('icmp_sla_up', $sel),
                $w,
                $extra,
                $w
            );
            $rows = self::runInstantQuery($promql);
            if (self::$lastError !== null) {
                return [];
            }
            array_push($all, ...$rows);
        }

        return array_slice(self::formatDeviceResults($all, 'ms'), 0, $k);
    }

    /**
     * Devices with non-zero average ICMP packet loss % over `$window` (requires `icmp_sla` metrics).
     *
     * @param  list<string>|null  $allowedHostnames
     * @return list<array{hostname:string, target:string, value:float, unit:string}>
     */
    public static function packetLossHotspots(string $window = '24h', int $limit = 25, ?array $allowedHostnames = null): array
    {
        $w = self::sanitizeWindow($window);
        $k = max(1, min(500, $limit));
        $selectors = self::chunkHostnameSelectors($allowedHostnames);
        if ($selectors === []) {
            self::$lastError = null;

            return [];
        }

        $all = [];
        foreach ($selectors as $sel) {
            $promql = sprintf(
                'topk(%d, max by (hostname) (avg_over_time(%s[%s]) > 0))',
                $k,
                self::withSelector('icmp_sla_loss_pct', $sel),
                $w
            );
            $rows = self::runInstantQuery($promql);
            if (self::$lastError !== null) {
                return [];
            }
            array_push($all, ...$rows);
        }

        return array_slice(self::formatDeviceResults($all, '%'), 0, $k);
    }

    /**
     * @param  (callable(string): list<array{metric:array<string, string>, value:float}>)|null  $runner
     */
    public static function setQueryRunner(?callable $runner): void
    {
        self::$queryRunner = $runner;
    }

    /**
     * Execute an instant PromQL query against VictoriaMetrics `/api/v1/query`.
     *
     * @return list<array{metric:array<string, string>, value:float}>
     */
    public static function runInstantQuery(string $promql): array
    {
        self::$lastError = null;

        if (self::$queryRunner !== null) {
            return (self::$queryRunner)($promql);
        }

        if (! (bool) LibrenmsConfig::get('victoriametrics.enable', false)) {
            self::$lastError = 'VictoriaMetrics is disabled (victoriametrics.enable=false).';

            return [];
        }

        $baseUrl = self::resolveBaseUrl();
        if ($baseUrl === '') {
            self::$lastError = 'VictoriaMetrics URL is not configured.';

            return [];
        }

        $headers = [];
        $token = (string) LibrenmsConfig::get('victoriametrics.token', '');
        if ($token !== '') {
            $headers['Authorization'] = 'Bearer ' . $token;
        }
        $timeout = max(2, (int) LibrenmsConfig::get('victoriametrics.timeout', 10));

        try {
            $resp = Http::timeout($timeout)->withHeaders($headers)->asForm()->post($baseUrl . '/api/v1/query', [
                'query' => $promql,
            ]);
            if (! $resp->successful()) {
                Log::warning('VictoriaMetrics instant query HTTP failure', ['status' => $resp->status()]);
                self::$lastError = 'VictoriaMetrics query failed with HTTP ' . $resp->status();

                return [];
            }

            $json = $resp->json();
            if (! is_array($json) || ($json['status'] ?? '') !== 'success') {
                Log::warning('VictoriaMetrics instant query API error', ['error' => $json['error'] ?? 'unknown']);
                self::$lastError = 'VictoriaMetrics returned an error response.';

                return [];
            }

            $rawResults = $json['data']['result'] ?? [];
            if (! is_array($rawResults)) {
                return [];
            }

            $parsed = [];
            foreach ($rawResults as $item) {
                if (! is_array($item) || ! isset($item['value'][1]) || ! is_numeric($item['value'][1])) {
                    continue;
                }
                $val = (float) $item['value'][1];
                if (! is_finite($val)) {
                    continue;
                }
                $metric = [];
                foreach ((array) ($item['metric'] ?? []) as $mk => $mv) {
                    $metric[(string) $mk] = (string) $mv;
                }
                $parsed[] = [
                    'metric' => $metric,
                    'value' => $val,
                ];
            }

            return $parsed;
        } catch (\Throwable $throwable) {
            Log::warning('VictoriaMetrics instant query exception: ' . $throwable->getMessage());
            self::$lastError = 'VictoriaMetrics query failed (backend unreachable or timed out).';

            return [];
        }
    }

    public static function withSelector(string $metricName, string $selector): string
    {
        return $selector === '' ? $metricName : "{$metricName}{{$selector}}";
    }

    public static function escapePromRegex(string $value): string
    {
        $regexEscaped = preg_replace('/([\\\\.^$*+?()\\[\\]{}|])/', '\\\\$1', str_replace(["\r", "\n"], '', $value)) ?? '';

        return str_replace(['\\', '"'], ['\\\\', '\\"'], $regexEscaped);
    }

    /**
     * @param  list<array{metric:array<string, string>, value:float}>  $rows
     * @return list<array{hostname:string, ifName:string, value:float, unit:string}>
     */
    private static function formatPortResults(array $rows, string $unit): array
    {
        $out = [];
        foreach ($rows as $row) {
            $m = $row['metric'];
            $out[] = [
                'hostname' => $m['hostname'] ?? 'unknown',
                'ifName' => $m['ifName'] ?? ($m['ifDescr'] ?? ($m['port_id'] ?? 'unknown')),
                'value' => round($row['value'], 2),
                'unit' => $unit,
            ];
        }
        usort($out, static fn (array $a, array $b): int => $b['value'] <=> $a['value']);

        return $out;
    }

    /**
     * @param  list<array{metric:array<string, string>, value:float}>  $rows
     * @return list<array{hostname:string, target:string, value:float, unit:string}>
     */
    private static function formatDeviceResults(array $rows, string $unit): array
    {
        $out = [];
        foreach ($rows as $row) {
            $m = $row['metric'];
            $out[] = [
                'hostname' => $m['hostname'] ?? 'unknown',
                'target' => $m['target'] ?? ($m['hostname'] ?? 'unknown'),
                'value' => round($row['value'], 3),
                'unit' => $unit,
            ];
        }
        usort($out, static fn (array $a, array $b): int => $b['value'] <=> $a['value']);

        return $out;
    }

    public static function resolveBaseUrl(): string
    {
        $configuredUrl = trim((string) LibrenmsConfig::get('victoriametrics.url', ''));
        $host = trim((string) LibrenmsConfig::get('victoriametrics.host', ''));

        if ($configuredUrl !== '' && ($configuredUrl !== 'http://127.0.0.1:8428' || $host === '')) {
            if (! str_starts_with($configuredUrl, 'http://') && ! str_starts_with($configuredUrl, 'https://')) {
                $configuredUrl = 'http://' . $configuredUrl;
            }

            return rtrim($configuredUrl, '/');
        }

        if ($host === '') {
            return 'http://127.0.0.1:8428';
        }
        $port = (int) LibrenmsConfig::get('victoriametrics.port', 8428);
        $scheme = str_starts_with($host, 'http://') || str_starts_with($host, 'https://') ? '' : 'http://';
        if ($scheme !== '' && filter_var($host, FILTER_VALIDATE_IP, FILTER_FLAG_IPV6) !== false) {
            return "http://[{$host}]:{$port}";
        }
        $base = rtrim($scheme . $host, '/');
        if ($scheme !== '' && ! str_contains($host, ':')) {
            $base .= ':' . $port;
        }

        return $base;
    }
}
