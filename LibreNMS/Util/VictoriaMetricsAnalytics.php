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

    public static function sanitizeWindow(string $window): string
    {
        $trimmed = trim($window);

        return preg_match('/^\d+[smhdw]$/', $trimmed) === 1 ? $trimmed : '24h';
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
            'topk(%d, ((rate(ports_INOCTETS[%s]) + rate(ports_OUTOCTETS[%s])) or (rate(ports_ifInOctets[%s]) + rate(ports_ifOutOctets[%s]))) * 8)',
            $k,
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
     * @return list<array{hostname:string, ifName:string, value:float, unit:string}>
     */
    public static function errorHotspots(string $window = '24h', int $limit = 25): array
    {
        $w = self::sanitizeWindow($window);
        $k = max(1, min(500, $limit));
        $promql = sprintf(
            'topk(%d, (increase(ports_INERRORS[%s]) + increase(ports_OUTERRORS[%s]) + increase(ports_INDISCARDS[%s]) + increase(ports_OUTDISCARDS[%s])) > 0)',
            $k,
            $w,
            $w,
            $w,
            $w
        );

        return self::formatPortResults(self::runInstantQuery($promql), 'packets');
    }

    /**
     * Devices with the highest average ICMP RTT over `$window` (requires `icmp_sla` metrics).
     *
     * @return list<array{hostname:string, target:string, value:float, unit:string}>
     */
    public static function worstLatency(string $window = '24h', int $limit = 25): array
    {
        $w = self::sanitizeWindow($window);
        $k = max(1, min(500, $limit));
        $promql = sprintf('topk(%d, avg_over_time(icmp_sla_rtt_avg[%s]) > 0)', $k, $w);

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
        if (self::$queryRunner !== null) {
            return (self::$queryRunner)($promql);
        }

        if (! (bool) LibrenmsConfig::get('victoriametrics.enable', false)) {
            return [];
        }

        $baseUrl = self::resolveBaseUrl();
        if ($baseUrl === '') {
            return [];
        }

        $headers = [];
        $token = (string) LibrenmsConfig::get('victoriametrics.token', '');
        if ($token !== '') {
            $headers['Authorization'] = 'Bearer ' . $token;
        }

        try {
            $resp = Http::timeout(10)->withHeaders($headers)->get($baseUrl . '/api/v1/query', [
                'query' => $promql,
            ]);
            if (! $resp->successful()) {
                return [];
            }

            $json = $resp->json();
            if (! is_array($json) || ($json['status'] ?? '') !== 'success') {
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
                $metric = [];
                foreach ((array) ($item['metric'] ?? []) as $mk => $mv) {
                    $metric[(string) $mk] = (string) $mv;
                }
                $parsed[] = [
                    'metric' => $metric,
                    'value' => (float) $item['value'][1],
                ];
            }

            return $parsed;
        } catch (\Throwable) {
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

    private static function resolveBaseUrl(): string
    {
        $host = trim((string) LibrenmsConfig::get('victoriametrics.host', '127.0.0.1'));
        if ($host === '') {
            return '';
        }
        $port = (int) LibrenmsConfig::get('victoriametrics.port', 8428);
        $scheme = str_starts_with($host, 'http://') || str_starts_with($host, 'https://') ? '' : 'http://';
        $base = rtrim($scheme . $host, '/');
        if ($scheme !== '' && ! str_contains($host, ':')) {
            $base .= ':' . $port;
        }

        return $base;
    }
}
