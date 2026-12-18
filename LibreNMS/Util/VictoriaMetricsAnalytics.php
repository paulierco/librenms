<?php

declare(strict_types=1);

namespace LibreNMS\Util;

use App\Facades\LibrenmsConfig;
use Illuminate\Support\Facades\Http;

/**
 * PromQL-powered fleet-wide analytics backed by VictoriaMetrics.
 *
 * Runs single instant PromQL queries across all monitored interfaces and devices in
 * sub-second time (e.g. top traffic links over 24h/7d, error/discard hotspots,
 * worst latency, and packet-loss hotspots).
 */
final class VictoriaMetricsAnalytics
{
    /** @var (callable(string): list<array{metric:array<string, string>, value:float}>)|null */
    private static $queryRunner = null;

    private static ?string $lastError = null;

    public static function sanitizeWindow(string $window): string
    {
        $trimmed = trim($window);

        return preg_match('/^[1-9]\d*[smhdw]$/', $trimmed) === 1 ? $trimmed : '24h';
    }

    public static function lastError(): ?string
    {
        return self::$lastError;
    }

    /**
     * Top busiest interfaces across the fleet by average combined (in + out) bitrate over `$window`.
     *
     * @return list<array{hostname:string, ifName:string, value:float, unit:string}>
     */
    public static function topTraffic(string $window = '24h', int $limit = 25): array
    {
        $w = self::sanitizeWindow($window);
        $k = max(1, min(500, $limit));
        $promql = sprintf(
            'topk(%d, max by (hostname, ifName) (((rate(ports_INOCTETS[%s]) + rate(ports_OUTOCTETS[%s])) or (rate(ports_ifInOctets[%s]) + rate(ports_ifOutOctets[%s])) or (avg_over_time(ports_ifInOctets_rate[%s]) + avg_over_time(ports_ifOutOctets_rate[%s]))) * 8))',
            $k,
            $w,
            $w,
            $w,
            $w,
            $w,
            $w
        );

        return self::formatPortResults(self::runInstantQuery($promql), 'bps');
    }

    /**
     * Interfaces with the highest total errors + discards over `$window`.
     *
     * Uses `sum by (hostname, ifName)` over `or`-unioned metrics instead of `+` so interfaces
     * missing discard counters are not dropped by PromQL label-join semantics.
     *
     * @return list<array{hostname:string, ifName:string, value:float, unit:string}>
     */
    public static function errorHotspots(string $window = '24h', int $limit = 25): array
    {
        $w = self::sanitizeWindow($window);
        $k = max(1, min(500, $limit));
        $promql = sprintf(
            'topk(%d, ((sum by (hostname, ifName) (increase({__name__=~"ports_INERRORS|ports_OUTERRORS|ports_INDISCARDS|ports_OUTDISCARDS"}[%s]))) or (sum by (hostname, ifName) (increase({__name__=~"ports_ifInErrors|ports_ifOutErrors|ports_ifInDiscards|ports_ifOutDiscards"}[%s])))) > 0)',
            $k,
            $w,
            $w
        );

        return self::formatPortResults(self::runInstantQuery($promql), 'packets');
    }

    /**
     * Devices with the highest average ICMP RTT over `$window` (supports `icmp_sla` and `icmp-perf`).
     *
     * @return list<array{hostname:string, target:string, value:float, unit:string}>
     */
    public static function worstLatency(string $window = '24h', int $limit = 25): array
    {
        $w = self::sanitizeWindow($window);
        $k = max(1, min(500, $limit));
        $promql = sprintf(
            'topk(%d, (avg_over_time(icmp_sla_rtt_avg[%s]) or avg_over_time({__name__=~"icmp[-_]perf_avg"}[%s])) > 0)',
            $k,
            $w,
            $w
        );

        return self::formatDeviceResults(self::runInstantQuery($promql), 'ms');
    }

    /**
     * Devices with non-zero average ICMP packet loss % over `$window` (requires `icmp_sla` metrics).
     *
     * @return list<array{hostname:string, target:string, value:float, unit:string}>
     */
    public static function packetLossHotspots(string $window = '24h', int $limit = 25): array
    {
        $w = self::sanitizeWindow($window);
        $k = max(1, min(500, $limit));
        $promql = sprintf('topk(%d, avg_over_time(icmp_sla_loss_pct[%s]) > 0)', $k, $w);

        return self::formatDeviceResults(self::runInstantQuery($promql), '%');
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
            $resp = Http::timeout($timeout)->withHeaders($headers)->get($baseUrl . '/api/v1/query', [
                'query' => $promql,
            ]);
            if (! $resp->successful()) {
                self::$lastError = 'VictoriaMetrics query failed with HTTP ' . $resp->status();

                return [];
            }

            $json = $resp->json();
            if (! is_array($json) || ($json['status'] ?? '') !== 'success') {
                self::$lastError = (string) ($json['error'] ?? 'VictoriaMetrics returned an error response.');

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
            self::$lastError = 'VictoriaMetrics query error: ' . $throwable->getMessage();

            return [];
        }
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
