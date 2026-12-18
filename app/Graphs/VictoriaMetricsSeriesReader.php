<?php

declare(strict_types=1);

namespace App\Graphs;

use App\Data\Graphing\DataSeries;
use App\Data\Graphing\Formula;
use App\Data\Graphing\SeriesSum;
use App\Data\TimeSeries\MetricIdentity;
use App\Data\TimeSeries\SeriesData;
use App\Facades\LibrenmsConfig;
use App\Models\Port;
use Illuminate\Http\Client\Pool;
use Illuminate\Http\Client\Response;
use Illuminate\Support\Facades\Http;
use LibreNMS\Util\VictoriaMetricsAnalytics;

/**
 * Universal VictoriaMetrics SeriesData reader for all LibreNMS AbstractSeriesGraph subclasses.
 * Translates MetricIdentity + DataSeries + SeriesSum into bounded parallel PromQL range queries and
 * returns null whenever RRD failback should be used.
 */
class VictoriaMetricsSeriesReader
{
    public static string $lastBackend = 'rrd';

    private const int HTTP_POOL_CONCURRENCY = 16;

    private const int MAX_RESPONSE_BYTES = 10_485_760; // 10 MiB response cap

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
        'INUNKNOWNPROTOS' => 'ifInUnknownProtos',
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
        $hasSum = false;
        foreach ($series as $item) {
            if ($item instanceof SeriesSum) {
                $hasSum = true;
                continue;
            }
            if (in_array($item->metric->measurement, ['port', 'port_poe'], true) && isset($item->metric->tags['id'])) {
                $pid = (int) $item->metric->tags['id'];
                if ($pid > 0) {
                    $portIds[$pid] = $pid;
                }
            }
        }
        /** @var array<int, string> $portIfNames */
        $portIfNames = [];
        if ($portIds !== []) {
            foreach (array_values($portIds) as $pid) {
                $portIfNames[$pid] = '';
            }
            foreach (Port::query()->whereIn('port_id', array_values($portIds))->get(['port_id', 'ifName']) as $p) {
                $portIfNames[(int) $p->port_id] = ($p->ifName !== null && $p->ifName !== '') ? (string) $p->ifName : '';
            }
        }

        /** @var array<string, array{promql: string, scale: float, offset: float, optional: bool}> $queries */
        $queries = [];
        /** @var array<string, list<string>> $formulaFields */
        $formulaFields = [];
        foreach ($series as $key => $item) {
            if (! $item instanceof DataSeries) {
                continue;
            }
            if ($item->field instanceof Formula) {
                $fields = $item->field->fields();
                $allBuilt = $fields !== [];
                $subQueries = [];
                foreach ($fields as $f) {
                    $promql = self::buildPromql($item->metric, $f, (string) $key, $rateWindow, $portIfNames);
                    if ($promql === null) {
                        $allBuilt = false;
                        break;
                    }
                    $subQueries["{$key}::__f::{$f}"] = [
                        'promql' => $promql,
                        'scale' => 1.0,
                        'offset' => 0.0,
                        'optional' => false,
                    ];
                }
                if (! $allBuilt) {
                    if ($backend === 'auto') {
                        return null;
                    }
                    continue;
                }
                foreach ($subQueries as $sqKey => $sqVal) {
                    $queries[$sqKey] = $sqVal;
                }
                $formulaFields[$key] = $fields;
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
                'optional' => false,
            ];
            if ($item->minField !== null && $item->minField !== $item->field) {
                $minPromql = self::buildPromql($item->metric, $item->minField, (string) $key, $rateWindow, $portIfNames);
                if ($minPromql !== null) {
                    $queries["{$key}::__min"] = [
                        'promql' => $minPromql,
                        'scale' => $item->scale,
                        'offset' => $item->offset,
                        'optional' => true,
                    ];
                }
            }
            if ($item->maxField !== null && $item->maxField !== $item->field) {
                $maxPromql = self::buildPromql($item->metric, $item->maxField, (string) $key, $rateWindow, $portIfNames);
                if ($maxPromql !== null) {
                    $queries["{$key}::__max"] = [
                        'promql' => $maxPromql,
                        'scale' => $item->scale,
                        'offset' => $item->offset,
                        'optional' => true,
                    ];
                }
            }
        }

        if ($queries === []) {
            return null;
        }

        $baseUrl = VictoriaMetricsAnalytics::resolveBaseUrl();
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
                            ->withoutRedirecting()
                            ->withHeaders($headers)
                            ->asForm()
                            ->post($baseUrl . '/api/v1/query_range', [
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
        $bestEarliestTs = null;
        $bestLatestTs = null;

        foreach ($queries as $key => $q) {
            $resp = $responses[$key] ?? null;
            if (! $resp instanceof Response || $resp->failed()) {
                if ($q['optional']) {
                    continue;
                }

                return null;
            }
            $contentLength = $resp->header('Content-Length');
            if ($contentLength !== '' && is_numeric($contentLength) && (int) $contentLength > self::MAX_RESPONSE_BYTES) {
                if ($q['optional']) {
                    continue;
                }

                return null;
            }
            $body = $resp->body();
            if (strlen($body) > self::MAX_RESPONSE_BYTES) {
                if ($q['optional']) {
                    continue;
                }

                return null;
            }
            $json = json_decode($body, true);
            if (! is_array($json) || ($json['status'] ?? '') !== 'success') {
                if ($q['optional']) {
                    continue;
                }

                return null;
            }
            $results = $json['data']['result'] ?? [];
            if (! is_array($results) || $results === []) {
                if ($backend === 'auto' && ! $q['optional']) {
                    return null;
                }
                continue;
            }
            $values = $results[0]['values'] ?? [];
            if (! is_array($values)) {
                if ($backend === 'auto' && ! $q['optional']) {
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
                if ($backend === 'auto' && ! $q['optional']) {
                    return null;
                }
                continue;
            }
            $rawMaps[$key] = $map;
            if (! $q['optional']) {
                if ($worstEarliestTs === null || $seriesEarliest > $worstEarliestTs) {
                    $worstEarliestTs = $seriesEarliest;
                }
                if ($worstLatestTs === null || $seriesLatest < $worstLatestTs) {
                    $worstLatestTs = $seriesLatest;
                }
                if ($bestEarliestTs === null || $seriesEarliest < $bestEarliestTs) {
                    $bestEarliestTs = $seriesEarliest;
                }
                if ($bestLatestTs === null || $seriesLatest > $bestLatestTs) {
                    $bestLatestTs = $seriesLatest;
                }
            }
        }

        if ($rawMaps === [] || $allTimestamps === [] || $bestEarliestTs === null || $bestLatestTs === null) {
            return null;
        }

        // In auto mode, fail back to RRD when VictoriaMetrics lacks start/end coverage across
        // all required series (including aggregate SeriesSum members so 1 port never hides 47 missing ports).
        $maxGap = max(900, (int) ($range * 0.25));
        if ($backend === 'auto' && ($worstEarliestTs === null || $worstLatestTs === null || $worstEarliestTs > $start + $maxGap || $worstLatestTs < $end - $maxGap)) {
            return null;
        }

        $timestamps = array_keys($allTimestamps);
        sort($timestamps, SORT_NUMERIC);

        /** @var array<string, array{avg: list<float|null>, min: list<float|null>|null, max: list<float|null>|null}> $outSeries */
        $outSeries = [];

        foreach ($series as $key => $item) {
            if ($item instanceof DataSeries) {
                if ($item->field instanceof Formula) {
                    $fields = $formulaFields[$key] ?? [];
                    if ($fields === []) {
                        continue;
                    }
                    $avg = [];
                    $hasAnyValue = false;
                    foreach ($timestamps as $ts) {
                        $pointFields = [];
                        foreach ($fields as $f) {
                            $pointFields[$f] = $rawMaps["{$key}::__f::{$f}"][$ts] ?? null;
                        }
                        $val = $item->field->evaluate($pointFields);
                        if ($val !== null && is_finite($val)) {
                            $avg[] = ($val * $item->scale) + $item->offset;
                            $hasAnyValue = true;
                        } else {
                            $avg[] = null;
                        }
                    }
                    if (! $hasAnyValue) {
                        if ($backend === 'auto') {
                            return null;
                        }
                        continue;
                    }
                    $outSeries[$key] = [
                        'avg' => $avg,
                        'min' => null,
                        'max' => null,
                    ];
                    continue;
                }

                if (! isset($rawMaps[$key])) {
                    continue;
                }
                $avg = [];
                $minMap = $rawMaps["{$key}::__min"] ?? null;
                $maxMap = $rawMaps["{$key}::__max"] ?? null;
                $minArr = $minMap !== null ? [] : null;
                $maxArr = $maxMap !== null ? [] : null;
                foreach ($timestamps as $ts) {
                    $avg[] = $rawMaps[$key][$ts] ?? null;
                    if ($minArr !== null) {
                        $minArr[] = $minMap[$ts] ?? null;
                    }
                    if ($maxArr !== null) {
                        $maxArr[] = $maxMap[$ts] ?? null;
                    }
                }
                $outSeries[$key] = [
                    'avg' => $avg,
                    'min' => $minArr,
                    'max' => $maxArr,
                ];
                continue;
            }

            $memberKeys = [];
            foreach ($item->series as $member) {
                if (isset($outSeries[$member])) {
                    $memberKeys[] = $member;
                }
            }
            if ($memberKeys === []) {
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
                'avg' => self::sumMemberSeries($memberArrays, count($timestamps), allowPartial: true),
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
            if ($host === null) {
                return null;
            }
            $altField = self::PORT_COUNTER_MAP[$field];
            $portId = isset($tags['id']) ? (int) $tags['id'] : 0;
            $selectors = [];
            if ($portId > 0) {
                $selectors[] = "hostname=\"{$host}\",port_id=\"{$portId}\"";
                if (array_key_exists($portId, $portIfNames)) {
                    $ifNameStr = $portIfNames[$portId] !== '' ? $portIfNames[$portId] : null;
                } else {
                    $ifNameStr = null;
                    $port = Port::query()->find($portId, ['ifName']);
                    if ($port instanceof Port && $port->ifName !== null && $port->ifName !== '') {
                        $ifNameStr = (string) $port->ifName;
                    }
                }
                if ($ifNameStr !== null) {
                    $ifName = self::escapeLabel($ifNameStr);
                    $selectors[] = "hostname=\"{$host}\",ifName=\"{$ifName}\"";
                }
            } else {
                $selectors[] = "hostname=\"{$host}\"";
            }
            $parts = [];
            foreach ($selectors as $sel) {
                $parts[] = "rate(ports_{$field}{{$sel}}[{$rateWindow}])";
                $parts[] = "rate(ports_{$altField}{{$sel}}[{$rateWindow}])";
                $parts[] = "ports_{$altField}_rate{{$sel}}";
            }

            return 'max(' . implode(' or ', $parts) . ')';
        }

        // 1b. Port PoE (legacy `poe` measurement vs canonical `port_poe`)
        if ($meas === 'port_poe' && $host !== null) {
            $safeField = preg_replace('/[^a-zA-Z0-9_]/', '_', $field) ?? $field;
            $portId = isset($tags['id']) ? (int) $tags['id'] : 0;
            $parts = [];
            if ($portId > 0) {
                $parts[] = "port_poe_{$safeField}{hostname=\"{$host}\",id=\"{$portId}\"}";
                $parts[] = "poe_{$safeField}{hostname=\"{$host}\",port_id=\"{$portId}\"}";
                if (array_key_exists($portId, $portIfNames)) {
                    $ifNameStr = $portIfNames[$portId] !== '' ? $portIfNames[$portId] : null;
                } else {
                    $ifNameStr = null;
                    $port = Port::query()->find($portId, ['ifName']);
                    if ($port instanceof Port && $port->ifName !== null && $port->ifName !== '') {
                        $ifNameStr = (string) $port->ifName;
                    }
                }
                if ($ifNameStr !== null) {
                    $ifName = self::escapeLabel($ifNameStr);
                    $parts[] = "poe_{$safeField}{hostname=\"{$host}\",ifName=\"{$ifName}\"}";
                }
            } else {
                $parts[] = "port_poe_{$safeField}{hostname=\"{$host}\"}";
                $parts[] = "poe_{$safeField}{hostname=\"{$host}\"}";
            }

            return 'max(' . implode(' or ', $parts) . ')';
        }

        // 1c. ATM VP (legacy `atm-vp` with `vp_id` tag vs canonical `atm_vp` with `vp` tag)
        if ($meas === 'atm_vp' && $host !== null) {
            $safeField = preg_replace('/[^a-zA-Z0-9_]/', '_', $field) ?? $field;
            $ifIndex = isset($tags['ifIndex']) ? self::escapeLabel((string) $tags['ifIndex']) : null;
            $vp = isset($tags['vp']) ? self::escapeLabel((string) $tags['vp']) : null;
            if ($ifIndex !== null && $vp !== null) {
                return "max(rate({__name__=~\"atm[-_]vp_{$safeField}\",hostname=\"{$host}\",ifIndex=\"{$ifIndex}\",vp_id=\"{$vp}\"}[{$rateWindow}]) or rate(atm_vp_{$safeField}{hostname=\"{$host}\",ifIndex=\"{$ifIndex}\",vp=\"{$vp}\"}[{$rateWindow}]))";
            }
        }

        // 2. Processors (matches DataStore `processors_usage` + FastPoller/ImportRRD `processors_usage`)
        if ($meas === 'processor' && $field === 'usage' && $host !== null) {
            $pType = isset($tags['type']) ? self::escapeLabel((string) $tags['type']) : null;
            $pIdx = isset($tags['index']) ? self::escapeLabel((string) $tags['index']) : null;
            $parts = [];
            if (preg_match('/^proc_(\d+)$/', $seriesKey, $m) === 1) {
                $parts[] = "processors_usage{hostname=\"{$host}\",processor_id=\"{$m[1]}\"}";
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
                $parts[] = "mempool_{$safeField}{hostname=\"{$host}\",mempool_id=\"{$m[1]}\"}";
                $parts[] = "mempools_{$safeField}{hostname=\"{$host}\",mempool_id=\"{$m[1]}\"}";
            }
            if ($parts !== []) {
                return 'max(' . implode(' or ', $parts) . ')';
            }
        }

        // 4. Sensors (matches legacy `sensor_sensor`/`ipmi_sensor` by index OR descr, and canonical `{class,type,index|descr}`)
        if ($meas === 'sensor' && $host !== null) {
            $safeField = preg_replace('/[^a-zA-Z0-9_]/', '_', $field) ?? $field;
            $sCls = isset($tags['class']) ? self::escapeLabel((string) $tags['class']) : null;
            $sType = isset($tags['type']) ? self::escapeLabel((string) $tags['type']) : null;
            $sIdx = isset($tags['index']) ? self::escapeLabel((string) $tags['index']) : null;
            $sDescr = isset($tags['descr']) ? self::escapeLabel((string) $tags['descr']) : null;
            if ($sCls !== null && $sType !== null && ($sIdx !== null || $sDescr !== null)) {
                $metricPrefix = $sType === 'ipmi' ? 'ipmi' : 'sensor';
                $parts = [];
                if ($sIdx !== null) {
                    $legacySel = "hostname=\"{$host}\",sensor_class=\"{$sCls}\",sensor_type=\"{$sType}\",sensor_index=\"{$sIdx}\"";
                    $canonSel = "hostname=\"{$host}\",class=\"{$sCls}\",type=\"{$sType}\",index=\"{$sIdx}\"";
                    $parts[] = "{$metricPrefix}_{$safeField}{{$legacySel}}";
                    $parts[] = "sensor_{$safeField}{{$canonSel}}";
                }
                if ($sDescr !== null) {
                    $legacyDescrSel = "hostname=\"{$host}\",sensor_class=\"{$sCls}\",sensor_type=\"{$sType}\",sensor_descr=\"{$sDescr}\"";
                    $canonDescrSel = "hostname=\"{$host}\",class=\"{$sCls}\",type=\"{$sType}\",descr=\"{$sDescr}\"";
                    $parts[] = "{$metricPrefix}_{$safeField}{{$legacyDescrSel}}";
                    $parts[] = "sensor_{$safeField}{{$canonDescrSel}}";
                }

                return 'max(' . implode(' or ', $parts) . ')';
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
                if (str_starts_with($slaField, 'icmp_sla_rtt_')) {
                    $parts[] = "{$slaField}{hostname=\"{$host}\"} and (icmp_sla_up{hostname=\"{$host}\"} > 0)";
                } else {
                    $parts[] = "{$slaField}{hostname=\"{$host}\"}";
                }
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
            || in_array($meas, ['vm.diskio', 'vm.diskops', 'vm.net', 'atm_vp', 'atm-vp', 'ucd_diskio'], true);
        $isGauge = in_array($meas, ['uptime', 'storage', 'sla', 'app', 'vm.cpu', 'vm.memory', 'vm.disk', 'availability', 'poller-perf', 'poller_perf', 'toner'], true)
            || ($meas === 'netstats-tcp' && $field === 'tcpCurrEstab');
        if (! $isCounter && ! $isGauge) {
            return null;
        }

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
     * Sum member series across timestamps.
     * When `$allowPartial` is false (strict mode), returns null if any member is missing at that point.
     * When `$allowPartial` is true (matching RRD `ADDNAN` semantics), sums all available members and
     * returns null only when every member is missing at that timestamp.
     *
     * @param  list<list<float|null>>  $memberArrays
     * @return list<float|null>
     */
    public static function sumMemberSeries(array $memberArrays, int $count, bool $allowPartial = false): array
    {
        $sumAvg = [];
        for ($idx = 0; $idx < $count; $idx++) {
            $total = 0.0;
            $hasValue = false;
            $complete = $memberArrays !== [];
            foreach ($memberArrays as $series) {
                $v = $series[$idx] ?? null;
                if ($v === null) {
                    $complete = false;
                    if (! $allowPartial) {
                        break;
                    }
                    continue;
                }
                $total += $v;
                $hasValue = true;
            }
            $sumAvg[] = $allowPartial
                ? ($hasValue ? $total : null)
                : ($complete ? $total : null);
        }

        return $sumAvg;
    }

    private static function escapeLabel(string $value): string
    {
        return str_replace(['\\', '"', "\n", "\r"], ['\\\\', '\\"', '\\n', '\\r'], $value);
    }
}
