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
 * Translates MetricIdentity + DataSeries + SeriesSum into bounded parallel PromQL range queries and
 * returns null whenever RRD failback should be used.
 */
class VictoriaMetricsSeriesReader
{
    public static string $lastBackend = 'rrd';

    private const int HTTP_POOL_CONCURRENCY = 16;

    /** @var array<string, string> */
    private const array PORT_COUNTER_MAP = [
        'INOCTETS' => 'ifInOctets',
        'OUTOCTETS' => 'ifOutOctets',
        'INERRORS' => 'ifInErrors',
        'OUTERRORS' => 'ifOutErrors',
        'INDISCARDS' => 'ifInDiscards',
        'OUTDISCARDS' => 'ifOutDiscards',
        'INUCASTPKTS' => 'ifInUcastPkts',
        'OUTUCASTPKTS' => 'ifOutUcastPkts',
        'INMULTICASTPKTS' => 'ifInMulticastPkts',
        'OUTMULTICASTPKTS' => 'ifOutMulticastPkts',
        'INBROADCASTPKTS' => 'ifInBroadcastPkts',
        'OUTBROADCASTPKTS' => 'ifOutBroadcastPkts',
    ];

    /**
     * Attempt to read SeriesData from VictoriaMetrics.
     * Returns null to trigger automatic failback to RrdSeriesReader in `auto` mode.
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
        $start = $from <= 0 ? $now + ($from === 0 ? -86400 : $from) : $from;
        $end = $to <= 0 ? $now + $to : $to;
        if ($end <= $start) {
            $start = $end - 86400;
        }
        $range = $end - $start;
        $step = max(60, (int) ceil($range / max(60, min(300, $points))));
        $rateWindow = max(300, $step * 2) . 's';

        // Batch-preload referenced Port ifNames in ONE query (eliminates N+1 SQL on multi-port graphs)
        $portIds = [];
        foreach ($series as $item) {
            if ($item instanceof DataSeries && $item->metric->measurement === 'port' && isset($item->metric->tags['id'])) {
                $pid = (int) $item->metric->tags['id'];
                if ($pid > 0) {
                    $portIds[$pid] = $pid;
                }
            }
        }
        /** @var array<int, string> $portIfNames */
        $portIfNames = [];
        if ($portIds !== []) {
            foreach (Port::query()->whereIn('port_id', array_values($portIds))->get(['port_id', 'ifName']) as $p) {
                if ($p->ifName !== null && $p->ifName !== '') {
                    $portIfNames[(int) $p->port_id] = (string) $p->ifName;
                }
            }
        }

        /** @var array<string, array{promql: string, scale: float, offset: float}> $queries */
        $queries = [];
        foreach ($series as $key => $item) {
            if (! $item instanceof DataSeries) {
                continue;
            }
            if (! is_string($item->field)) {
                // Formula / unsupported series: fail back to RRD in auto mode so series are never silently dropped
                if ($backend === 'auto') {
                    return null;
                }
                continue;
            }
            $promql = self::buildPromql($item->metric, $item->field, (string) $key, $rateWindow, $portIfNames);
            if ($promql === null) {
                if ($backend === 'auto') {
                    return null;
                }
                continue;
            }
            $queries[$key] = [
                'promql' => $promql,
                'scale' => $item->scale,
                'offset' => $item->offset,
            ];
        }

        if ($queries === []) {
            return null;
        }

        $baseUrl = rtrim((string) LibrenmsConfig::get('victoriametrics.url', 'http://127.0.0.1:8428'), '/');
        $token = (string) LibrenmsConfig::get('victoriametrics.token', '');
        $timeout = max(1, (int) LibrenmsConfig::get('victoriametrics.timeout', 5));
        $headers = $token !== '' ? ['Authorization' => 'Bearer ' . $token] : [];

        /** @var array<string, Response|\Throwable> $responses */
        $responses = [];
        try {
            // Chunk pool requests to avoid exceeding VictoriaMetrics -search.maxConcurrentRequests on large switches
            foreach (array_chunk($queries, self::HTTP_POOL_CONCURRENCY, preserve_keys: true) as $chunk) {
                $chunkResponses = Http::pool(static function (Pool $pool) use ($chunk, $baseUrl, $headers, $timeout, $start, $end, $step): void {
                    foreach ($chunk as $key => $q) {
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
                foreach ($chunkResponses as $k => $resp) {
                    $responses[$k] = $resp;
                }
            }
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
                    $fv = (float) $pair[1];
                    if (! is_finite($fv)) {
                        continue;
                    }
                    $ts = (int) round((float) $pair[0]);
                    $map[$ts] = ($fv * $q['scale']) + $q['offset'];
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

            $memberKeys = [];
            foreach ($item->series as $member) {
                if (isset($outSeries[$member])) {
                    $memberKeys[] = $member;
                }
            }
            if ($memberKeys === [] || ($backend === 'auto' && count($memberKeys) !== count($item->series))) {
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
     * Supports both default legacy datastore naming (`datastore.canonical_metrics = false`),
     * canonical naming, FastPoller, FastPing, and RRD-backfilled VictoriaMetrics series.
     *
     * @param  array<int, string>  $portIfNames
     */
    public static function buildPromql(
        MetricIdentity $metric,
        string $field,
        string $seriesKey = '',
        string $rateWindow = '5m',
        array $portIfNames = [],
    ): ?string {
        $meas = $metric->measurement;
        $tags = $metric->tags;
        $host = isset($tags['hostname']) ? self::escapeLabel((string) $tags['hostname']) : null;

        // 1. Port traffic / error / discard / packet counters
        if ($meas === 'port' && isset(self::PORT_COUNTER_MAP[$field])) {
            $altField = self::PORT_COUNTER_MAP[$field];
            $portId = isset($tags['id']) ? (int) $tags['id'] : 0;
            $selectors = [];
            if ($portId > 0) {
                $selectors[] = "port_id=\"{$portId}\"";
                $ifNameStr = $portIfNames[$portId] ?? null;
                if ($ifNameStr === null && $host !== null) {
                    $port = Port::query()->find($portId, ['ifName']);
                    if ($port instanceof Port && $port->ifName !== null && $port->ifName !== '') {
                        $ifNameStr = (string) $port->ifName;
                    }
                }
                if ($host !== null && $ifNameStr !== null) {
                    $ifName = self::escapeLabel($ifNameStr);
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
                $parts[] = "rate(ports_{$field}{{$sel}}[{$rateWindow}])";
                $parts[] = "rate(ports_{$altField}{{$sel}}[{$rateWindow}])";
                $parts[] = "ports_{$altField}_rate{{$sel}}";
            }

            return 'max(' . implode(' or ', $parts) . ')';
        }

        // 2. Processors (matches DataStore `processors_usage` + FastPoller/ImportRRD `processors_usage`)
        if ($meas === 'processor' && $field === 'usage' && $host !== null) {
            $pType = isset($tags['type']) ? self::escapeLabel((string) $tags['type']) : null;
            $pIdx = isset($tags['index']) ? self::escapeLabel((string) $tags['index']) : null;
            $parts = [];
            if (preg_match('/^proc_(\d+)$/', $seriesKey, $m) === 1) {
                $parts[] = "processors_usage{processor_id=\"{$m[1]}\"}";
            }
            if ($pType !== null && $pIdx !== null) {
                $parts[] = "processors_usage{hostname=\"{$host}\",processor_type=\"{$pType}\",processor_index=\"{$pIdx}\"}";
                $parts[] = "processor_usage{hostname=\"{$host}\",type=\"{$pType}\",index=\"{$pIdx}\"}";
            }
            if ($parts === []) {
                $parts[] = "processors_usage{hostname=\"{$host}\"}";
            }

            return 'max(' . implode(' or ', $parts) . ')';
        }

        // 3. Mempools (matches legacy `mempool_{field}{mempool_type,mempool_class,mempool_index}`, canonical, and FastPoller/ImportRRD `mempools_{field}`)
        if ($meas === 'mempool' && $host !== null) {
            $safeField = preg_replace('/[^a-zA-Z0-9_]/', '_', $field) ?? $field;
            $mType = isset($tags['type']) ? self::escapeLabel((string) $tags['type']) : null;
            $mClass = isset($tags['class']) ? self::escapeLabel((string) $tags['class']) : null;
            $mIdx = isset($tags['index']) ? self::escapeLabel((string) $tags['index']) : null;
            $parts = [];
            if ($mType !== null && $mIdx !== null) {
                if ($mClass !== null) {
                    $parts[] = "mempool_{$safeField}{hostname=\"{$host}\",mempool_type=\"{$mType}\",mempool_class=\"{$mClass}\",mempool_index=\"{$mIdx}\"}";
                    $parts[] = "mempool_{$safeField}{hostname=\"{$host}\",type=\"{$mType}\",class=\"{$mClass}\",index=\"{$mIdx}\"}";
                }
                $parts[] = "mempool_{$safeField}{hostname=\"{$host}\",mempool_type=\"{$mType}\",mempool_index=\"{$mIdx}\"}";
            }
            if (preg_match('/^(?:mempool|mem)_(\d+)$/', $seriesKey, $m) === 1) {
                $parts[] = "mempool_{$safeField}{mempool_id=\"{$m[1]}\"}";
                $parts[] = "mempools_{$safeField}{mempool_id=\"{$m[1]}\"}";
            }
            if ($parts !== []) {
                return 'max(' . implode(' or ', $parts) . ')';
            }
        }

        // 4. Sensors (matches legacy `sensor_sensor{sensor_class,sensor_type,sensor_index}`, `ipmi_sensor`, and canonical `{class,type,index}`)
        if ($meas === 'sensor' && $host !== null) {
            $safeField = preg_replace('/[^a-zA-Z0-9_]/', '_', $field) ?? $field;
            $sCls = isset($tags['class']) ? self::escapeLabel((string) $tags['class']) : null;
            $sType = isset($tags['type']) ? self::escapeLabel((string) $tags['type']) : null;
            $sIdx = isset($tags['index']) ? self::escapeLabel((string) $tags['index']) : null;
            if ($sCls !== null && $sType !== null && $sIdx !== null) {
                $legacySel = "hostname=\"{$host}\",sensor_class=\"{$sCls}\",sensor_type=\"{$sType}\",sensor_index=\"{$sIdx}\"";
                $canonSel = "hostname=\"{$host}\",class=\"{$sCls}\",type=\"{$sType}\",index=\"{$sIdx}\"";
                $metricPrefix = $sType === 'ipmi' ? 'ipmi' : 'sensor';

                return "max({$metricPrefix}_{$safeField}{{$legacySel}} or sensor_{$safeField}{{$canonSel}})";
            }
        }

        // 5. Ping / ICMP (matches DataStore `icmp-perf_*`, ImportRRD `icmp_perf_*`, and FastPing `icmp_sla_*`)
        if ($meas === 'ping' && $host !== null) {
            $safeField = preg_replace('/[^a-zA-Z0-9_]/', '_', $field) ?? $field;
            $slaField = match ($safeField) {
                'min' => 'icmp_sla_rtt_min',
                'avg' => 'icmp_sla_rtt_avg',
                'max' => 'icmp_sla_rtt_max',
                'xmt' => 'icmp_sla_xmt',
                'rcv' => 'icmp_sla_rcv',
                default => null,
            };
            $parts = ["{__name__=~\"icmp[-_]perf_{$safeField}\",hostname=\"{$host}\"}"];
            if ($slaField !== null) {
                $parts[] = "{$slaField}{hostname=\"{$host}\"}";
            }
            $parts[] = "ping_{$safeField}{hostname=\"{$host}\"}";

            return 'max(' . implode(' or ', $parts) . ')';
        }

        // 6. Generic measurement_field mapping — preserve hyphens and dots via __name__ regex for VM Influx ingestion
        $safeField = preg_replace('/[^a-zA-Z0-9_]/', '_', $field) ?? $field;
        $selParts = [];
        foreach ($tags as $k => $v) {
            $safeK = preg_replace('/[^a-zA-Z0-9_]/', '_', (string) $k) ?? (string) $k;
            $selParts[] = $safeK . '="' . self::escapeLabel((string) $v) . '"';
        }

        $isCounter = (str_starts_with($meas, 'netstats-') && ! in_array($field, ['tcpCurrEstab'], true))
            || in_array($meas, ['vm.diskio', 'vm.diskops', 'vm.net', 'atm_vp', 'atm-vp'], true);

        if (preg_match('/[^a-zA-Z0-9_]/', $meas) === 1) {
            $measRegex = preg_replace('/[^a-zA-Z0-9_]/', '[-._]', $meas) ?? $meas;
            $selParts[] = '__name__=~"' . $measRegex . '_' . $safeField . '"';
            $selector = implode(',', $selParts);

            return $isCounter
                ? "max(rate({{$selector}}[{$rateWindow}]))"
                : "max({{$selector}})";
        }

        $metricName = $meas . '_' . $safeField;
        $selector = implode(',', $selParts);

        if ($isCounter) {
            return "max(rate({$metricName}{{$selector}}[{$rateWindow}]))";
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
        return str_replace(['\\', '"', "\n", "\r"], ['\\\\', '\\"', '\\n', '\\r'], $value);
    }
}
