<?php

declare(strict_types=1);

namespace App\Graphs;

use App\Data\Graphing\DataSeries;
use App\Data\Graphing\SeriesSum;
use App\Data\TimeSeries\MetricIdentity;
use App\Data\TimeSeries\SeriesData;
use App\Facades\LibrenmsConfig;
use App\Models\Port;
use Illuminate\Http\Client\Pool;
use Illuminate\Http\Client\Response;
use Illuminate\Support\Facades\Http;

/**
 * Universal VictoriaMetrics SeriesData reader for all LibreNMS AbstractSeriesGraph subclasses.
 * Translates MetricIdentity + DataSeries + SeriesSum into parallel PromQL range queries and
 * returns null whenever RRD failback should be used.
 */
class VictoriaMetricsSeriesReader
{
    public static string $lastBackend = 'rrd';

    /** @var array<string, string> */
    private const array PORT_COUNTER_MAP = [
        'INOCTETS' => 'ifInOctets',
        'OUTOCTETS' => 'ifOutOctets',
        'INERRORS' => 'ifInErrors',
        'OUTERRORS' => 'ifOutErrors',
        'INUCASTPKTS' => 'ifInUcastPkts',
        'OUTUCASTPKTS' => 'ifOutUcastPkts',
    ];

    /**
     * Attempt to read SeriesData from VictoriaMetrics.
     * Returns null to trigger automatic failback to RrdSeriesReader.
     *
     * @param  array<string, DataSeries|SeriesSum>  $series
     */
    public function tryRead(
        array $series,
        int $from,
        int $to,
        int $points,
        ?string $backendOverride = null,
    ): ?SeriesData {
        self::$lastBackend = 'rrd';

        if (! (bool) LibrenmsConfig::get('victoriametrics.enable', false)) {
            return null;
        }

        $backend = $backendOverride ?? (string) LibrenmsConfig::get('graph.backend', 'rrd');
        if ($backend !== 'victoriametrics' && $backend !== 'auto') {
            return null;
        }

        if ($series === []) {
            return null;
        }

        $now = time();
        $start = $from < 0 ? $now + $from : $from;
        $end = $to <= 0 ? $now + $to : $to;
        if ($end <= $start) {
            $start = $end - 86400;
        }
        $range = $end - $start;
        $step = max(60, (int) ceil($range / max(60, min(300, $points))));

        /** @var array<string, array{promql: string, scale: float, offset: float}> $queries */
        $queries = [];
        foreach ($series as $key => $item) {
            if (! $item instanceof DataSeries || ! is_string($item->field)) {
                continue;
            }
            $promql = self::buildPromql($item->metric, $item->field, (string) $key);
            if ($promql !== null) {
                $queries[$key] = [
                    'promql' => $promql,
                    'scale' => $item->scale,
                    'offset' => $item->offset,
                ];
            }
        }

        if ($queries === []) {
            return null;
        }

        $baseUrl = rtrim((string) LibrenmsConfig::get('victoriametrics.url', 'http://127.0.0.1:8428'), '/');
        $token = (string) LibrenmsConfig::get('victoriametrics.token', '');
        $timeout = max(1, (int) LibrenmsConfig::get('victoriametrics.timeout', 5));
        $headers = $token !== '' ? ['Authorization' => 'Token ' . $token] : [];

        try {
            $responses = Http::pool(static function (Pool $pool) use ($queries, $baseUrl, $headers, $timeout, $start, $end, $step): void {
                foreach ($queries as $key => $q) {
                    $pool->as($key)
                        ->timeout($timeout)
                        ->withHeaders($headers)
                        ->get($baseUrl . '/api/v1/query_range', [
                            'query' => $q['promql'],
                            'start' => $start,
                            'end' => $end,
                            'step' => $step,
                        ]);
                }
            });
        } catch (\Throwable) {
            return null;
        }

        /** @var array<string, array<int, float>> $rawMaps */
        $rawMaps = [];
        /** @var array<int, true> $allTimestamps */
        $allTimestamps = [];
        $worstEarliestTs = null;
        $worstLatestTs = null;

        foreach ($queries as $key => $q) {
            $resp = $responses[$key] ?? null;
            if (! $resp instanceof Response || $resp->failed()) {
                // Any failed query aborts VM rendering so the entire graph fails back cleanly to RRD
                return null;
            }
            $json = $resp->json();
            $results = $json['data']['result'] ?? [];
            if (! is_array($results) || $results === []) {
                if ($backend === 'auto') {
                    return null;
                }
                continue;
            }
            $values = $results[0]['values'] ?? [];
            if (! is_array($values)) {
                if ($backend === 'auto') {
                    return null;
                }
                continue;
            }
            $map = [];
            $seriesEarliest = null;
            $seriesLatest = null;
            foreach ($values as $pair) {
                if (isset($pair[0], $pair[1]) && is_numeric($pair[1])) {
                    $ts = (int) round((float) $pair[0]);
                    $map[$ts] = ((float) $pair[1] * $q['scale']) + $q['offset'];
                    $allTimestamps[$ts] = true;
                    if ($seriesEarliest === null || $ts < $seriesEarliest) {
                        $seriesEarliest = $ts;
                    }
                    if ($seriesLatest === null || $ts > $seriesLatest) {
                        $seriesLatest = $ts;
                    }
                }
            }
            if ($map === [] || $seriesEarliest === null || $seriesLatest === null) {
                if ($backend === 'auto') {
                    return null;
                }
                continue;
            }
            $rawMaps[$key] = $map;
            if ($worstEarliestTs === null || $seriesEarliest > $worstEarliestTs) {
                $worstEarliestTs = $seriesEarliest;
            }
            if ($worstLatestTs === null || $seriesLatest < $worstLatestTs) {
                $worstLatestTs = $seriesLatest;
            }
        }

        if ($rawMaps === [] || $allTimestamps === [] || $worstEarliestTs === null || $worstLatestTs === null) {
            return null;
        }

        // In auto mode, fail back to RRD when any series lacks start or recent/end coverage for the window
        $maxGap = max(900, (int) ($range * 0.25));
        if ($backend === 'auto' && ($worstEarliestTs > $start + $maxGap || $worstLatestTs < $end - $maxGap)) {
            return null;
        }

        $timestamps = array_keys($allTimestamps);
        sort($timestamps, SORT_NUMERIC);

        /** @var array<string, array{avg: list<float|null>, min: list<float|null>|null, max: list<float|null>|null}> $outSeries */
        $outSeries = [];

        foreach ($series as $key => $item) {
            if ($item instanceof DataSeries) {
                if (! isset($rawMaps[$key])) {
                    continue;
                }
                $avg = [];
                foreach ($timestamps as $ts) {
                    $avg[] = $rawMaps[$key][$ts] ?? null;
                }
                $outSeries[$key] = [
                    'avg' => $avg,
                    'min' => null,
                    'max' => null,
                ];
                continue;
            }

            // SeriesSum: require all member series so incomplete totals are never fabricated
            $memberKeys = [];
            foreach ($item->series as $member) {
                if (isset($outSeries[$member])) {
                    $memberKeys[] = $member;
                }
            }
            if ($memberKeys === [] || count($memberKeys) !== count($item->series)) {
                if ($backend === 'auto') {
                    return null;
                }
                continue;
            }

            $memberArrays = [];
            foreach ($memberKeys as $mk) {
                $memberArrays[] = $outSeries[$mk]['avg'];
            }
            $outSeries[$key] = [
                'avg' => self::sumMemberSeries($memberArrays, count($timestamps)),
                'min' => null,
                'max' => null,
            ];
        }

        if ($outSeries === []) {
            return null;
        }

        self::$lastBackend = 'victoriametrics';

        return new SeriesData(
            timestamps: $timestamps,
            series: $outSeries,
        );
    }

    /**
     * Build a PromQL expression for a LibreNMS MetricIdentity + field name.
     */
    public static function buildPromql(MetricIdentity $metric, string $field, string $seriesKey = ''): ?string
    {
        $meas = $metric->measurement;
        $tags = $metric->tags;
        $host = isset($tags['hostname']) ? self::escapeLabel((string) $tags['hostname']) : null;

        // 1. Port traffic / error / packet counters (supports DataStore + fast-poller + import-rrd)
        if ($meas === 'port' && isset(self::PORT_COUNTER_MAP[$field])) {
            $altField = self::PORT_COUNTER_MAP[$field];
            $portId = isset($tags['id']) ? (int) $tags['id'] : 0;
            $selectors = [];
            if ($portId > 0) {
                $selectors[] = "port_id=\"{$portId}\"";
                $port = Port::query()->find($portId, ['ifName']);
                if ($host !== null && $port instanceof Port && $port->ifName !== null && $port->ifName !== '') {
                    $ifName = self::escapeLabel((string) $port->ifName);
                    $selectors[] = "hostname=\"{$host}\",ifName=\"{$ifName}\"";
                }
            } elseif ($host !== null) {
                $selectors[] = "hostname=\"{$host}\"";
            }
            if ($selectors === []) {
                return null;
            }
            $parts = [];
            foreach ($selectors as $sel) {
                $parts[] = "rate(ports_{$field}{{$sel}}[5m])";
                $parts[] = "rate(ports_{$altField}{{$sel}}[5m])";
                $parts[] = "ports_{$altField}_rate{{$sel}}";
            }

            return 'max(' . implode(' or ', $parts) . ')';
        }

        // 2. Processors (matches DataStore `processor_usage` + fast-poller `processors_usage`)
        if ($meas === 'processor' && $field === 'usage' && $host !== null) {
            $pType = isset($tags['type']) ? self::escapeLabel((string) $tags['type']) : null;
            $pIdx = isset($tags['index']) ? self::escapeLabel((string) $tags['index']) : null;
            $parts = [];
            if (preg_match('/^proc_(\d+)$/', $seriesKey, $m) === 1) {
                $parts[] = "processors_usage{processor_id=\"{$m[1]}\"}";
            }
            if ($pType !== null && $pIdx !== null) {
                $parts[] = "processor_usage{hostname=\"{$host}\",processor_type=\"{$pType}\",processor_index=\"{$pIdx}\"}";
                $parts[] = "processor_usage{hostname=\"{$host}\",type=\"{$pType}\",index=\"{$pIdx}\"}";
            }
            if ($parts === []) {
                $parts[] = "processors_usage{hostname=\"{$host}\"}";
            }

            return 'max(' . implode(' or ', $parts) . ')';
        }

        // 3. Generic measurement_field mapping for all other LibreNMS metrics
        // (uptime, netstats-tcp/icmp/snmp, sla, vminfo, mempool, sensor, apps, etc.)
        $safeMeas = preg_replace('/[^a-zA-Z0-9_]/', '_', $meas) ?? $meas;
        $safeField = preg_replace('/[^a-zA-Z0-9_]/', '_', $field) ?? $field;
        $metricName = $safeMeas . '_' . $safeField;

        $selParts = [];
        foreach ($tags as $k => $v) {
            $safeK = preg_replace('/[^a-zA-Z0-9_]/', '_', (string) $k) ?? (string) $k;
            $selParts[] = $safeK . '="' . self::escapeLabel((string) $v) . '"';
        }
        $selector = implode(',', $selParts);

        // Counter-style netstat fields use rate(); gauges read directly
        $isNetstatCounter = str_starts_with($meas, 'netstats-') && ! in_array($field, ['tcpCurrEstab'], true);
        if ($isNetstatCounter) {
            return "max(rate({$metricName}{{$selector}}[5m]))";
        }

        return "max({$metricName}{{$selector}})";
    }

    /**
     * Sum member series across timestamps, returning null whenever any member is missing at that point.
     *
     * @param  list<list<float|null>>  $memberArrays
     * @return list<float|null>
     */
    public static function sumMemberSeries(array $memberArrays, int $count): array
    {
        $sumAvg = [];
        for ($idx = 0; $idx < $count; $idx++) {
            $total = 0.0;
            $complete = $memberArrays !== [];
            foreach ($memberArrays as $series) {
                $v = $series[$idx] ?? null;
                if ($v === null) {
                    $complete = false;
                    break;
                }
                $total += $v;
            }
            $sumAvg[] = $complete ? $total : null;
        }

        return $sumAvg;
    }

    private static function escapeLabel(string $value): string
    {
        return str_replace(['\\', '"', "\n"], ['\\\\', '\\"', '\\n'], $value);
    }
}
