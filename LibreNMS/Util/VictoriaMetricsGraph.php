<?php

namespace LibreNMS\Util;

use App\Data\Graphing\GraphData;
use App\Data\Graphing\GraphDataSeries;
use App\Data\Graphing\GraphImage;
use App\Data\Graphing\GraphParameters;
use App\Facades\LibrenmsConfig;
use App\Models\Device;
use App\Models\Port;
use App\Models\Sensor;
use Illuminate\Support\Facades\Http;
use LibreNMS\Enum\ImageFormat;

/**
 * Opt-in VictoriaMetrics PromQL graph renderer for LibreNMS graph families
 * (ports, device aggregate traffic, processors, mempools, storage, ICMP,
 * sensors, uptime, and poller performance). Supports co-existence with RRD
 * (`graph.backend = auto`) or full RRD replacement (`graph.backend = victoriametrics`).
 */
class VictoriaMetricsGraph
{
    public static function isEnabled(): bool
    {
        $backend = (string) LibrenmsConfig::get('graph.backend', 'rrd');

        return $backend === 'victoriametrics' || $backend === 'auto';
    }

    /**
     * Attempt to render the requested graph from VictoriaMetrics.
     * Returns null when the graph type is not handled (allowing automatic fallback to RRD).
     */
    public static function tryRender(GraphParameters $params): ?GraphImage
    {
        if (! self::isEnabled()) {
            return null;
        }

        $type = $params->type . '_' . $params->subtype;
        $spec = self::buildQuerySpec($type, $params);
        if ($spec === null) {
            return null;
        }

        $baseUrl = rtrim((string) LibrenmsConfig::get('victoriametrics.url', 'http://127.0.0.1:8428'), '/');
        $token = (string) LibrenmsConfig::get('victoriametrics.token', '');
        $timeout = max(1, (int) LibrenmsConfig::get('victoriametrics.timeout', 5));

        $now = time();
        $start = $params->from < 0 ? $now + $params->from : $params->from;
        $end = $params->to <= 0 ? $now + $params->to : $params->to;
        if ($end <= $start) {
            $start = $end - 86400;
        }
        $step = max(15, (int) ceil(($end - $start) / max(60, min(300, $params->width / 2))));

        $seriesList = [];
        foreach ($spec['queries'] as $q) {
            $headers = $token !== '' ? ['Authorization' => 'Token ' . $token] : [];
            try {
                $resp = Http::timeout($timeout)->withHeaders($headers)->get($baseUrl . '/api/v1/query_range', [
                    'query' => $q['promql'],
                    'start' => $start,
                    'end' => $end,
                    'step' => $step,
                ]);
                if ($resp->failed()) {
                    return null;
                }
                $json = $resp->json();
                $results = $json['data']['result'] ?? [];
                $addedForQuery = false;
                foreach ($results as $rIdx => $r) {
                    $pts = [];
                    foreach ($r['values'] ?? [] as $pair) {
                        if (isset($pair[0], $pair[1]) && is_numeric($pair[1])) {
                            $pts[] = [(float) $pair[0], (float) $pair[1]];
                        }
                    }
                    if ($pts !== []) {
                        $addedForQuery = true;
                        $label = self::resolveSeriesLabel($q['label'], $r['metric'] ?? [], count($results) > 1);
                        $color = count($results) > 1 ? self::paletteColor($rIdx) : $q['color'];
                        $seriesList[] = [
                            'label' => $label,
                            'color' => $color,
                            'points' => $pts,
                        ];
                    }
                }
                if (! $addedForQuery) {
                    return null;
                }
            } catch (\Throwable) {
                return null;
            }
        }

        if ($seriesList === []) {
            return null;
        }

        $svg = self::renderSvg($spec['title'], $spec['unit'], $seriesList, max(200, $params->width), max(100, $params->height), $params->isDark());

        return new GraphImage(ImageFormat::Svg, $spec['title'], $svg);
    }

    /**
     * Attempt to build interactive Chart/Series GraphData from VictoriaMetrics for GraphDataController.
     * In `auto` mode, automatically returns null (triggering RRD failback) if VictoriaMetrics is
     * unreachable, does not support the graph type, or lacks historical coverage for the window.
     */
    public static function tryGetGraphData(GraphParameters $params, ?string $backendOverride = null): ?GraphData
    {
        $backend = $backendOverride ?? (string) LibrenmsConfig::get('graph.backend', 'rrd');
        if ($backend !== 'victoriametrics' && $backend !== 'auto') {
            return null;
        }

        $type = $params->type . '_' . $params->subtype;
        $spec = self::buildQuerySpec($type, $params);
        if ($spec === null) {
            return null;
        }

        $baseUrl = rtrim((string) LibrenmsConfig::get('victoriametrics.url', 'http://127.0.0.1:8428'), '/');
        $token = (string) LibrenmsConfig::get('victoriametrics.token', '');
        $timeout = max(1, (int) LibrenmsConfig::get('victoriametrics.timeout', 5));

        $now = time();
        $start = $params->from < 0 ? $now + $params->from : $params->from;
        $end = $params->to <= 0 ? $now + $params->to : $params->to;
        if ($end <= $start) {
            $start = $end - 86400;
        }
        $range = $end - $start;
        $step = max(60, (int) ceil($range / 300));

        $rawSeries = [];
        $allTimestamps = [];
        $worstEarliestTs = null;
        $worstLatestTs = null;

        foreach ($spec['queries'] as $idx => $q) {
            $headers = $token !== '' ? ['Authorization' => 'Token ' . $token] : [];
            try {
                $resp = Http::timeout($timeout)->withHeaders($headers)->get($baseUrl . '/api/v1/query_range', [
                    'query' => $q['promql'],
                    'start' => $start,
                    'end' => $end,
                    'step' => $step,
                ]);
                if ($resp->failed()) {
                    return null;
                }
                $json = $resp->json();
                $results = $json['data']['result'] ?? [];
                $addedForQuery = false;
                foreach ($results as $rIdx => $r) {
                    $map = [];
                    $sEarliest = null;
                    $sLatest = null;
                    foreach ($r['values'] ?? [] as $pair) {
                        if (isset($pair[0], $pair[1]) && is_numeric($pair[1])) {
                            $ts = (int) round((float) $pair[0]);
                            $map[$ts] = (float) $pair[1];
                            $allTimestamps[$ts] = true;
                            if ($sEarliest === null || $ts < $sEarliest) {
                                $sEarliest = $ts;
                            }
                            if ($sLatest === null || $ts > $sLatest) {
                                $sLatest = $ts;
                            }
                        }
                    }
                    if ($map !== [] && $sEarliest !== null && $sLatest !== null) {
                        $addedForQuery = true;
                        if ($worstEarliestTs === null || $sEarliest > $worstEarliestTs) {
                            $worstEarliestTs = $sEarliest;
                        }
                        if ($worstLatestTs === null || $sLatest < $worstLatestTs) {
                            $worstLatestTs = $sLatest;
                        }
                        $label = self::resolveSeriesLabel($q['label'], $r['metric'] ?? [], count($results) > 1);
                        $color = count($results) > 1 ? self::paletteColor($rIdx) : $q['color'];
                        $rawSeries[] = [
                            'key' => 'vm_' . $idx . '_' . $rIdx,
                            'label' => $label,
                            'color' => $color,
                            'invert' => ($type === 'port_bits' || $type === 'device_bits' || $type === 'port_errors') && $idx === 1,
                            'map' => $map,
                        ];
                    }
                }
                if (! $addedForQuery) {
                    return null;
                }
            } catch (\Throwable) {
                return null;
            }
        }

        if ($rawSeries === [] || $allTimestamps === [] || $worstEarliestTs === null || $worstLatestTs === null) {
            return null;
        }

        // In auto mode, fail back to RRD when VictoriaMetrics lacks start or recent/end coverage for the window
        $maxGap = max(900, (int) ($range * 0.25));
        if ($backend === 'auto' && ($worstEarliestTs > $start + $maxGap || $worstLatestTs < $end - $maxGap)) {
            return null;
        }

        $timestamps = array_keys($allTimestamps);
        sort($timestamps, SORT_NUMERIC);

        $isTraffic = $type === 'port_bits' || $type === 'device_bits';
        $isPercent = $spec['unit'] === '%';

        $seriesDtos = [];
        foreach ($rawSeries as $s) {
            $avg = [];
            foreach ($timestamps as $ts) {
                $avg[] = $s['map'][$ts] ?? null;
            }
            $fillColor = $isTraffic
                ? ($s['invert'] ? '#8080C0' : '#90B040')
                : null;
            $lineColor = $isTraffic
                ? ($s['invert'] ? '#606090' : '#608720')
                : $s['color'];

            $seriesDtos[] = new GraphDataSeries(
                key: $s['key'],
                label: $s['label'],
                unit: $spec['unit'],
                color: $lineColor,
                fillColor: $fillColor,
                maxFillColor: null,
                rangeColor: null,
                legendOnly: false,
                stacked: false,
                invert: $s['invert'],
                drawScale: 1.0,
                avg: $avg,
                min: null,
                max: null,
                percentileColor: $isTraffic ? $lineColor : null,
            );
        }

        return new GraphData(
            timestamps: $timestamps,
            axis: [
                'label' => $spec['unit'],
                'min' => $isPercent ? 0.0 : null,
                'max' => $isPercent ? 100.0 : null,
                'base' => 1000,
                'margin' => $isPercent ? 0.0 : 0.05,
            ],
            series: $seriesDtos,
            thresholds: [],
            percentiles: $isTraffic ? [95] : [],
        );
    }

    /**
     * Map core LibreNMS graph types to PromQL queries against VictoriaMetrics.
     *
     * @return array{title:string, unit:string, queries:array<int, array{label:string, color:string, promql:string}>}|null
     */
    public static function buildQuerySpec(string $fullType, GraphParameters $params): ?array
    {
        $portId = ($params->portId ?? 0) > 0 ? $params->portId : null;
        $device = ($params->deviceId ?? 0) > 0 ? Device::find($params->deviceId) : null;
        $host = $device ? self::escapePromLabel((string) $device->hostname) : null;

        $portSel = null;
        if (($fullType === 'port_bits' || $fullType === 'port_errors') && ($portId !== null || $host !== null)) {
            if ($portId !== null) {
                $port = Port::with('device')->find($portId);
                $pHost = $port?->device ? self::escapePromLabel((string) $port->device->hostname) : null;
                $pIfName = ($port && $port->ifName !== null && $port->ifName !== '') ? self::escapePromLabel((string) $port->ifName) : null;
                $portSel = ($pHost !== null && $pIfName !== null)
                    ? ["port_id=\"{$portId}\"", "hostname=\"{$pHost}\",ifName=\"{$pIfName}\""]
                    : ["port_id=\"{$portId}\""];
            } else {
                $portSel = ["hostname=\"{$host}\""];
            }
        }

        if ($fullType === 'port_bits' && $portSel !== null) {
            $inParts = array_map(static fn (string $s): string => "rate(ports_INOCTETS{{$s}}[5m]) or rate(ports_ifInOctets{{$s}}[5m]) or ports_ifInOctets_rate{{$s}}", $portSel);
            $outParts = array_map(static fn (string $s): string => "rate(ports_OUTOCTETS{{$s}}[5m]) or rate(ports_ifOutOctets{{$s}}[5m]) or ports_ifOutOctets_rate{{$s}}", $portSel);

            return [
                'title' => 'Port Traffic (VictoriaMetrics)',
                'unit' => 'bps',
                'queries' => [
                    ['label' => 'Inbound', 'color' => '#22c55e', 'promql' => 'max(' . implode(' or ', $inParts) . ') * 8'],
                    ['label' => 'Outbound', 'color' => '#3b82f6', 'promql' => 'max(' . implode(' or ', $outParts) . ') * 8'],
                ],
            ];
        }

        if ($fullType === 'port_errors' && $portSel !== null) {
            $inParts = array_map(static fn (string $s): string => "rate(ports_INERRORS{{$s}}[5m]) or rate(ports_ifInErrors{{$s}}[5m]) or ports_ifInErrors_rate{{$s}}", $portSel);
            $outParts = array_map(static fn (string $s): string => "rate(ports_OUTERRORS{{$s}}[5m]) or rate(ports_ifOutErrors{{$s}}[5m]) or ports_ifOutErrors_rate{{$s}}", $portSel);

            return [
                'title' => 'Port Errors (VictoriaMetrics)',
                'unit' => 'err/s',
                'queries' => [
                    ['label' => 'In Errors', 'color' => '#ef4444', 'promql' => 'max(' . implode(' or ', $inParts) . ')'],
                    ['label' => 'Out Errors', 'color' => '#f97316', 'promql' => 'max(' . implode(' or ', $outParts) . ')'],
                ],
            ];
        }

        if ($fullType === 'device_bits' && $host !== null) {
            $inExpr = "sum(rate(ports_INOCTETS{hostname=\"{$host}\"}[5m]) or rate(ports_ifInOctets{hostname=\"{$host}\"}[5m]) or ports_ifInOctets_rate{hostname=\"{$host}\"}) * 8";
            $outExpr = "sum(rate(ports_OUTOCTETS{hostname=\"{$host}\"}[5m]) or rate(ports_ifOutOctets{hostname=\"{$host}\"}[5m]) or ports_ifOutOctets_rate{hostname=\"{$host}\"}) * 8";

            return [
                'title' => 'Total Traffic (VictoriaMetrics)',
                'unit' => 'bps',
                'queries' => [
                    ['label' => 'Inbound', 'color' => '#22c55e', 'promql' => $inExpr],
                    ['label' => 'Outbound', 'color' => '#3b82f6', 'promql' => $outExpr],
                ],
            ];
        }

        if (($fullType === 'device_processor' || $fullType === 'device_processor_stacked' || $fullType === 'processor_usage') && $host !== null) {
            return [
                'title' => 'CPU Usage (VictoriaMetrics)',
                'unit' => '%',
                'queries' => [
                    ['label' => 'CPU %', 'color' => '#f97316', 'promql' => "avg(processors_usage{hostname=\"{$host}\"}) or avg(processor_usage{hostname=\"{$host}\"})"],
                ],
            ];
        }

        if (($fullType === 'device_mempool' || $fullType === 'mempool_usage') && $host !== null) {
            return [
                'title' => 'Memory Usage (VictoriaMetrics)',
                'unit' => '%',
                'queries' => [
                    [
                        'label' => 'Mem %',
                        'color' => '#a855f7',
                        'promql' => "avg(mempools_perc{hostname=\"{$host}\"}) or (sum(mempool_used{hostname=\"{$host}\"}) / clamp_min(sum(mempool_used{hostname=\"{$host}\"}) + sum(mempool_free{hostname=\"{$host}\"}), 1) * 100)",
                    ],
                ],
            ];
        }

        if (($fullType === 'device_storage' || $fullType === 'storage_usage') && $host !== null) {
            return [
                'title' => 'Storage Usage (VictoriaMetrics)',
                'unit' => '%',
                'queries' => [
                    [
                        'label' => 'Storage %',
                        'color' => '#0ea5e9',
                        'promql' => "avg(storage_perc{hostname=\"{$host}\"}) or (sum(storage_used{hostname=\"{$host}\"}) / clamp_min(sum(storage_used{hostname=\"{$host}\"}) + sum(storage_free{hostname=\"{$host}\"}), 1) * 100)",
                    ],
                ],
            ];
        }

        if ($fullType === 'device_uptime' && $host !== null) {
            return [
                'title' => 'Uptime (VictoriaMetrics)',
                'unit' => 'days',
                'queries' => [
                    ['label' => 'Uptime', 'color' => '#14b8a6', 'promql' => "uptime_uptime{hostname=\"{$host}\"} / 86400"],
                ],
            ];
        }

        if ($fullType === 'device_poller_perf' && $host !== null) {
            return [
                'title' => 'Poller Performance (VictoriaMetrics)',
                'unit' => 's',
                'queries' => [
                    [
                        'label' => 'Poll Time',
                        'color' => '#6366f1',
                        'promql' => "{__name__=~\"poller[-_]perf_poller\",hostname=\"{$host}\",module=\"\"} or sum({__name__=~\"poller[-_]perf_poller\",hostname=\"{$host}\",module!=\"\"})",
                    ],
                ],
            ];
        }

        if ($fullType === 'device_poller_modules_perf' && $host !== null) {
            return [
                'title' => 'Poller Modules Performance (VictoriaMetrics)',
                'unit' => 's',
                'queries' => [
                    ['label' => 'Module', 'color' => '#8b5cf6', 'promql' => "{__name__=~\"poller[-_]perf_poller\",hostname=\"{$host}\",module!=\"\"}"],
                ],
            ];
        }

        if (($fullType === 'device_icmp_perf' || $fullType === 'device_ping_perf') && $host !== null) {
            return [
                'title' => 'ICMP Latency (VictoriaMetrics)',
                'unit' => 'ms',
                'queries' => [
                    ['label' => 'Avg RTT', 'color' => '#38bdf8', 'promql' => "icmp_perf_avg{hostname=\"{$host}\"}"],
                    ['label' => 'Max RTT', 'color' => '#f59e0b', 'promql' => "icmp_perf_max{hostname=\"{$host}\"}"],
                ],
            ];
        }

        if (str_starts_with($fullType, 'sensor_')) {
            $sensorId = ($params->id ?? 0) > 0 ? $params->id : null;
            $sensor = $sensorId !== null ? Sensor::find($sensorId) : null;
            if ($sensor !== null) {
                $unitMap = [
                    'temperature' => '°C',
                    'fanspeed' => 'RPM',
                    'voltage' => 'V',
                    'dbm' => 'dBm',
                    'power' => 'W',
                    'current' => 'A',
                    'humidity' => '%',
                    'load' => '%',
                ];
                $cls = (string) $sensor->sensor_class;
                $unit = $unitMap[$cls] ?? '';
                $title = trim((string) $sensor->sensor_descr) !== ''
                    ? $sensor->sensor_descr . ' (VictoriaMetrics)'
                    : 'Sensor Reading (VictoriaMetrics)';
                $sType = self::escapePromLabel((string) $sensor->sensor_type);
                $sIdx = self::escapePromLabel((string) $sensor->sensor_index);
                $sHost = $sensor->device ? self::escapePromLabel((string) $sensor->device->hostname) : ($host ?? '');
                $selCore = $sHost !== ''
                    ? "hostname=\"{$sHost}\",sensor_class=\"{$cls}\",sensor_type=\"{$sType}\",sensor_index=\"{$sIdx}\""
                    : "sensor_class=\"{$cls}\",sensor_type=\"{$sType}\",sensor_index=\"{$sIdx}\"";

                return [
                    'title' => $title,
                    'unit' => $unit,
                    'queries' => [
                        ['label' => ucfirst($cls), 'color' => '#10b981', 'promql' => "sensor_sensor{{$selCore}} or sensors_value{sensor_id=\"{$sensorId}\"}"],
                    ],
                ];
            }

            if ($host !== null) {
                return [
                    'title' => 'Sensor Reading (VictoriaMetrics)',
                    'unit' => '',
                    'queries' => [
                        ['label' => 'Value', 'color' => '#10b981', 'promql' => "sensor_sensor{hostname=\"{$host}\"} or sensors_value{hostname=\"{$host}\"}"],
                    ],
                ];
            }
        }

        return null;
    }

    /**
     * Render a lightweight, crisp standalone SVG chart from PromQL range series.
     *
     * @param  array<int, array{label:string, color:string, points:array<int, array{0:float, 1:float}>}>  $seriesList
     */
    public static function renderSvg(string $title, string $unit, array $seriesList, int $w, int $h, bool $dark = false): string
    {
        $bg = $dark ? '#121933' : '#ffffff';
        $fg = $dark ? '#e6ecff' : '#1e293b';
        $grid = $dark ? '#253159' : '#e2e8f0';

        $minT = PHP_FLOAT_MAX;
        $maxT = -PHP_FLOAT_MAX;
        $maxV = 0.0001;
        foreach ($seriesList as $s) {
            foreach ($s['points'] as [$t, $v]) {
                if ($t < $minT) {
                    $minT = $t;
                }
                if ($t > $maxT) {
                    $maxT = $t;
                }
                if ($v > $maxV) {
                    $maxV = $v;
                }
            }
        }
        $spanT = max(1.0, $maxT - $minT);
        $padL = 52;
        $padR = 16;
        $padT = 26;
        $padB = 26;
        $plotW = max(20, $w - $padL - $padR);
        $plotH = max(20, $h - $padT - $padB);

        $escTitle = htmlspecialchars($title, ENT_XML1 | ENT_QUOTES, 'UTF-8');
        $svg = "<svg xmlns=\"http://www.w3.org/2000/svg\" width=\"{$w}\" height=\"{$h}\" viewBox=\"0 0 {$w} {$h}\">"
             . "<rect width=\"100%\" height=\"100%\" fill=\"{$bg}\" rx=\"4\"/>"
             . "<text x=\"{$padL}\" y=\"17\" font-family=\"sans-serif\" font-size=\"12\" font-weight=\"bold\" fill=\"{$fg}\">{$escTitle}</text>";

        for ($i = 0; $i <= 3; $i++) {
            $y = $padT + ($plotH * $i / 3.0);
            $val = $maxV * (1.0 - $i / 3.0);
            $lbl = htmlspecialchars(self::formatCompact($val) . ($unit !== '' ? ' ' . $unit : ''), ENT_XML1 | ENT_QUOTES, 'UTF-8');
            $svg .= sprintf('<line x1="%d" y1="%.1f" x2="%d" y2="%.1f" stroke="%s" stroke-dasharray="3 3"/>', $padL, $y, $w - $padR, $y, $grid);
            $svg .= sprintf('<text x="%d" y="%.1f" text-anchor="end" font-family="sans-serif" font-size="9" fill="%s">%s</text>', $padL - 5, $y + 3, $fg, $lbl);
        }

        foreach ($seriesList as $s) {
            $coords = [];
            foreach ($s['points'] as [$t, $v]) {
                $x = $padL + (($t - $minT) / $spanT) * $plotW;
                $y = $padT + (1.0 - max(0.0, $v) / $maxV) * $plotH;
                $coords[] = sprintf('%.1f,%.1f', $x, $y);
            }
            $poly = implode(' ', $coords);
            $svg .= "<polyline fill=\"none\" stroke=\"{$s['color']}\" stroke-width=\"1.8\" points=\"{$poly}\"/>";
        }

        $svg .= '</svg>';

        return $svg;
    }

    /**
     * @param  array<string, string>  $metric
     */
    private static function resolveSeriesLabel(string $fallback, array $metric, bool $multiSeries): string
    {
        if (! $multiSeries) {
            return $fallback;
        }

        foreach (['module', 'storage_descr', 'ifName', 'descr'] as $key) {
            if (isset($metric[$key]) && $metric[$key] !== '') {
                return $metric[$key];
            }
        }

        return $fallback;
    }

    private static function paletteColor(int $index): string
    {
        $palette = [
            '#3b82f6', '#22c55e', '#f97316', '#a855f7', '#06b6d4',
            '#ef4444', '#eab308', '#ec4899', '#14b8a6', '#6366f1',
            '#84cc16', '#f43f5e',
        ];

        return $palette[$index % count($palette)];
    }

    private static function escapePromLabel(string $v): string
    {
        return str_replace(['\\', '"', "\n"], ['\\\\', '\\"', '\\n'], $v);
    }

    private static function formatCompact(float $v): string
    {
        if ($v >= 1_000_000_000) {
            return sprintf('%.1fG', $v / 1_000_000_000);
        }
        if ($v >= 1_000_000) {
            return sprintf('%.1fM', $v / 1_000_000);
        }
        if ($v >= 1_000) {
            return sprintf('%.1fK', $v / 1_000);
        }

        return sprintf('%.1f', $v);
    }
}
