<?php

namespace LibreNMS\Util;

use App\Data\Graphing\GraphImage;
use App\Data\Graphing\GraphParameters;
use App\Facades\LibrenmsConfig;
use App\Graphs\GraphAccess;
use App\Models\Device;
use App\Models\Mempool;
use App\Models\Port;
use App\Models\Processor;
use App\Models\Sensor;
use App\Models\Storage;
use Illuminate\Database\Eloquent\Model;
use Illuminate\Support\Facades\Http;
use LibreNMS\Enum\ImageFormat;

/**
 * Opt-in VictoriaMetrics PromQL SVG graph renderer for LibreNMS graph families
 * (ports, device aggregate traffic, processors, mempools, storage, ICMP,
 * sensors, uptime, and poller performance). Supports co-existence with RRD
 * (`graph.backend = auto`) or full RRD replacement (`graph.backend = victoriametrics`).
 */
class VictoriaMetricsGraph
{
    public static function isEnabled(): bool
    {
        if (! (bool) LibrenmsConfig::get('victoriametrics.enable', false)) {
            return false;
        }

        $backend = (string) LibrenmsConfig::get('graph.backend', 'rrd');

        return $backend === 'victoriametrics' || $backend === 'auto';
    }

    /**
     * Attempt to render the requested SVG graph from VictoriaMetrics.
     * Enforces GraphAccess authorization and only returns SVG when ImageFormat::Svg is requested
     * (never breaks PNG callers such as email/Telegram alert transports).
     */
    public static function tryRender(GraphParameters $params, ?string $backendOverride = null): ?GraphImage
    {
        if (! (bool) LibrenmsConfig::get('victoriametrics.enable', false) || $params->imageFormat !== ImageFormat::Svg) {
            return null;
        }

        $backend = $backendOverride ?? (string) LibrenmsConfig::get('graph.backend', 'rrd');
        if ($backend !== 'victoriametrics' && $backend !== 'auto') {
            return null;
        }
        $now = time();
        $start = $params->from <= 0 ? $now + ($params->from === 0 ? -86400 : $params->from) : $params->from;
        $end = $params->to <= 0 ? $now + $params->to : $params->to;
        if ($end <= $start) {
            $start = $end - 86400;
        }
        $range = $end - $start;
        $step = max(15, (int) ceil($range / max(60, min(300, $params->width / 2))));
        $rateWindow = max(300, $step * 2) . 's';

        $type = $params->type . '_' . $params->subtype;
        $spec = self::buildQuerySpec($type, $params, $rateWindow);
        if ($spec === null) {
            return null;
        }

        // Enforce LibreNMS GraphAccess authorization for logged-in users and untrusted guests
        $authModel = $spec['auth_model'] ?? null;
        if (! $authModel instanceof Model || ! app(GraphAccess::class)->canView($authModel)) {
            return null;
        }

        $baseUrl = VictoriaMetricsAnalytics::resolveBaseUrl();
        $token = (string) LibrenmsConfig::get('victoriametrics.token', '');
        $timeout = max(1, (int) LibrenmsConfig::get('victoriametrics.timeout', 5));

        $seriesList = [];
        $worstEarliestTs = null;
        $worstLatestTs = null;

        foreach ($spec['queries'] as $q) {
            $headers = $token !== '' ? ['Authorization' => 'Bearer ' . $token] : [];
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
                foreach ($results as $rIdx => $r) {
                    $pts = [];
                    $sEarliest = null;
                    $sLatest = null;
                    foreach ($r['values'] ?? [] as $pair) {
                        if (isset($pair[0], $pair[1]) && is_numeric($pair[1])) {
                            $ts = (float) $pair[0];
                            $val = (float) $pair[1];
                            if (! is_finite($ts) || ! is_finite($val)) {
                                continue;
                            }
                            $pts[] = [$ts, $val];
                            if ($sEarliest === null || $ts < $sEarliest) {
                                $sEarliest = $ts;
                            }
                            if ($sLatest === null || $ts > $sLatest) {
                                $sLatest = $ts;
                            }
                        }
                    }
                    if ($pts !== [] && $sEarliest !== null && $sLatest !== null) {
                        if ($worstEarliestTs === null || $sEarliest > $worstEarliestTs) {
                            $worstEarliestTs = $sEarliest;
                        }
                        if ($worstLatestTs === null || $sLatest < $worstLatestTs) {
                            $worstLatestTs = $sLatest;
                        }
                        $label = self::resolveSeriesLabel($q['label'], $r['metric'] ?? [], count($results) > 1);
                        $color = count($results) > 1 ? self::paletteColor($rIdx) : $q['color'];
                        $seriesList[] = [
                            'label' => $label,
                            'color' => $color,
                            'points' => $pts,
                        ];
                    }
                }
            } catch (\Throwable) {
                return null;
            }
        }

        if ($seriesList === [] || $worstEarliestTs === null || $worstLatestTs === null) {
            if ($backend !== 'victoriametrics') {
                return null;
            }
            $seriesList = [[
                'label' => $spec['queries'][0]['label'] ?? 'Value',
                'color' => $spec['queries'][0]['color'] ?? '#111827',
                'points' => [],
            ]];
        }

        // In auto mode, fall back to RRD if VictoriaMetrics lacks coverage across the requested window
        $maxGap = max(900, (int) ($range * 0.25));
        if ($backend === 'auto' && ($worstEarliestTs > $start + $maxGap || $worstLatestTs < $end - $maxGap)) {
            return null;
        }

        $isSparkline = $params->is_small || $params->height < 90;
        $showLegend = ! $isSparkline && $params->visible('legend');
        $showTitle = $showLegend && $params->visible('title');
        $svg = self::renderSvg(
            $spec['title'],
            $spec['unit'],
            $seriesList,
            max(40, $params->width),
            max(20, $params->height),
            $params->isDark(),
            $showLegend,
            $showTitle,
            $spec['limit_high'] ?? null,
            $spec['limit_low'] ?? null,
            $spec['percentiles'] ?? false,
            (float) $start,
            (float) $end,
        );

        return new GraphImage(ImageFormat::Svg, $spec['title'], $svg);
    }

    /**
     * Map core LibreNMS graph types to PromQL queries against VictoriaMetrics.
     *
     * @return array{title:string, unit:string, auth_model:Model, limit_high?:float|null, limit_low?:float|null, percentiles?:bool, queries:array<int, array{label:string, color:string, promql:string}>}|null
     */
    public static function buildQuerySpec(string $fullType, GraphParameters $params, string $rateWindow = '5m'): ?array
    {
        $portId = ($params->portId ?? 0) > 0 ? $params->portId : null;
        $device = ($params->deviceId ?? 0) > 0 ? Device::find($params->deviceId) : null;
        $host = $device ? self::escapePromLabel((string) $device->hostname) : null;

        if (in_array($fullType, ['port_bits', 'port_errors', 'port_upkts', 'port_nupkts'], true) && $portId !== null) {
            $port = Port::with('device')->find($portId);
            if (! $port instanceof Port) {
                return null;
            }
            $pHost = $port->device ? self::escapePromLabel((string) $port->device->hostname) : null;
            $pIfName = ($port->ifName !== null && $port->ifName !== '') ? self::escapePromLabel((string) $port->ifName) : null;
            $portSel = ($pHost !== null && $pIfName !== null)
                ? ["port_id=\"{$portId}\"", "hostname=\"{$pHost}\",ifName=\"{$pIfName}\""]
                : ["port_id=\"{$portId}\""];

            if ($fullType === 'port_bits') {
                $inParts = array_map(static fn (string $s): string => "rate(ports_ifInOctets{{$s}}[{$rateWindow}]) or rate(ports_INOCTETS{{$s}}[{$rateWindow}]) or ports_ifInOctets_rate{{$s}}", $portSel);
                $outParts = array_map(static fn (string $s): string => "rate(ports_ifOutOctets{{$s}}[{$rateWindow}]) or rate(ports_OUTOCTETS{{$s}}[{$rateWindow}]) or ports_ifOutOctets_rate{{$s}}", $portSel);

                return [
                    'title' => 'Port Traffic (VictoriaMetrics)',
                    'unit' => 'bps',
                    'auth_model' => $port,
                    'queries' => [
                        ['label' => 'Inbound', 'color' => '#669900', 'promql' => 'max(' . implode(' or ', $inParts) . ') * 8'],
                        ['label' => 'Outbound', 'color' => '#5c5ca8', 'promql' => 'max(' . implode(' or ', $outParts) . ') * -8'],
                    ],
                ];
            }

            if ($fullType === 'port_upkts') {
                $inParts = array_map(static fn (string $s): string => "rate(ports_ifInUcastPkts{{$s}}[{$rateWindow}]) or rate(ports_INUCASTPKTS{{$s}}[{$rateWindow}]) or ports_ifInUcastPkts_rate{{$s}}", $portSel);
                $outParts = array_map(static fn (string $s): string => "rate(ports_ifOutUcastPkts{{$s}}[{$rateWindow}]) or rate(ports_OUTUCASTPKTS{{$s}}[{$rateWindow}]) or ports_ifOutUcastPkts_rate{{$s}}", $portSel);

                return [
                    'title' => 'Unicast Packets (VictoriaMetrics)',
                    'unit' => 'pps',
                    'auth_model' => $port,
                    'queries' => [
                        ['label' => 'In', 'color' => '#663399', 'promql' => 'max(' . implode(' or ', $inParts) . ') or vector(0)'],
                        ['label' => 'Out', 'color' => '#d15600', 'promql' => '(max(' . implode(' or ', $outParts) . ') or vector(0)) * -1'],
                    ],
                ];
            }

            if ($fullType === 'port_nupkts') {
                $inParts = array_map(static fn (string $s): string => "rate(ports_ifInNUcastPkts{{$s}}[{$rateWindow}]) or rate(ports_ifInBroadcastPkts{{$s}}[{$rateWindow}]) or rate(ports_ifInMulticastPkts{{$s}}[{$rateWindow}]) or rate(ports_INNUCASTPKTS{{$s}}[{$rateWindow}]) or rate(ports_INBROADCASTPKTS{{$s}}[{$rateWindow}]) or rate(ports_INMULTICASTPKTS{{$s}}[{$rateWindow}])", $portSel);
                $outParts = array_map(static fn (string $s): string => "rate(ports_ifOutNUcastPkts{{$s}}[{$rateWindow}]) or rate(ports_ifOutBroadcastPkts{{$s}}[{$rateWindow}]) or rate(ports_ifOutMulticastPkts{{$s}}[{$rateWindow}]) or rate(ports_OUTNUCASTPKTS{{$s}}[{$rateWindow}]) or rate(ports_OUTBROADCASTPKTS{{$s}}[{$rateWindow}]) or rate(ports_OUTMULTICASTPKTS{{$s}}[{$rateWindow}])", $portSel);

                return [
                    'title' => 'Non-Unicast Packets (VictoriaMetrics)',
                    'unit' => 'pps',
                    'auth_model' => $port,
                    'queries' => [
                        ['label' => 'In', 'color' => '#22ccbb', 'promql' => 'max(' . implode(' or ', $inParts) . ') or vector(0)'],
                        ['label' => 'Out', 'color' => '#ef4444', 'promql' => '(max(' . implode(' or ', $outParts) . ') or vector(0)) * -1'],
                    ],
                ];
            }

            $inParts = array_map(static fn (string $s): string => "rate(ports_INERRORS{{$s}}[{$rateWindow}]) or rate(ports_ifInErrors{{$s}}[{$rateWindow}]) or ports_ifInErrors_rate{{$s}}", $portSel);
            $outParts = array_map(static fn (string $s): string => "rate(ports_OUTERRORS{{$s}}[{$rateWindow}]) or rate(ports_ifOutErrors{{$s}}[{$rateWindow}]) or ports_ifOutErrors_rate{{$s}}", $portSel);

            return [
                'title' => 'Port Errors (VictoriaMetrics)',
                'unit' => 'err/s',
                'auth_model' => $port,
                'queries' => [
                    ['label' => 'In Errors', 'color' => '#ef4444', 'promql' => 'max(' . implode(' or ', $inParts) . ')'],
                    ['label' => 'Out Errors', 'color' => '#f97316', 'promql' => 'max(' . implode(' or ', $outParts) . ')'],
                ],
            ];
        }

        if ($fullType === 'device_bits' && $device instanceof Device && $host !== null) {
            // Filter to eligible active traffic ports matching LibreNMS Device/BitsGraph (excluding deleted, disabled, loopback/virtual)
            $asaTypes = $device->os === 'asa' ? ['/virtual/', '/l2vlan/'] : [];
            $badTypes = (array) LibrenmsConfig::get('device_traffic_iftype', []);
            $badDescrs = (array) LibrenmsConfig::get('device_traffic_descr', []);
            $eligiblePorts = $device->ports()->isNotDeleted()->where('disabled', 0)->get(['port_id', 'ifType', 'ifDescr', 'ifName'])
                ->filter(static function (Port $p) use ($asaTypes, $badTypes, $badDescrs): bool {
                    foreach ($badTypes as $type) {
                        if (! in_array($type, $asaTypes, true) && @preg_match($type . 'i', (string) $p->ifType) === 1) {
                            return false;
                        }
                    }

                    return array_all($badDescrs, fn ($descr): bool => ! (@preg_match($descr . 'i', (string) $p->ifDescr) === 1 || @preg_match($descr . 'i', (string) $p->ifName) === 1));
                });

            $portFilter = '';
            $eligibleIds = $eligiblePorts->pluck('port_id')->map(static fn ($id): string => (string) (int) $id)->values()->all();
            if ($eligibleIds !== [] && count($eligibleIds) <= 500) {
                $portFilter = ',port_id=~"' . implode('|', $eligibleIds) . '"';
            }

            // Apply `or` across scalar sums (try port_id-filtered FastPoller series first, then hostname-level core DataStore series)
            $selId = "hostname=\"{$host}\"{$portFilter}";
            $selHost = "hostname=\"{$host}\"";
            $inExpr = "(sum(rate(ports_ifInOctets{{$selId}}[{$rateWindow}])) or sum(rate(ports_ifInOctets{{$selHost}}[{$rateWindow}])) or sum(rate(ports_INOCTETS{{$selId}}[{$rateWindow}])) or sum(rate(ports_INOCTETS{{$selHost}}[{$rateWindow}])) or sum(ports_ifInOctets_rate{{$selHost}})) * 8";
            $outExpr = "(sum(rate(ports_ifOutOctets{{$selId}}[{$rateWindow}])) or sum(rate(ports_ifOutOctets{{$selHost}}[{$rateWindow}])) or sum(rate(ports_OUTOCTETS{{$selId}}[{$rateWindow}])) or sum(rate(ports_OUTOCTETS{{$selHost}}[{$rateWindow}])) or sum(ports_ifOutOctets_rate{{$selHost}})) * -8";

            return [
                'title' => 'Total Traffic (VictoriaMetrics)',
                'unit' => 'bps',
                'auth_model' => $device,
                'queries' => [
                    ['label' => 'Inbound', 'color' => '#669900', 'promql' => $inExpr],
                    ['label' => 'Outbound', 'color' => '#5c5ca8', 'promql' => $outExpr],
                ],
            ];
        }

        if ($fullType === 'processor_usage' && ($params->id ?? 0) > 0) {
            $proc = Processor::with('device')->find($params->id);
            if ($proc instanceof Processor && $proc->device instanceof Device) {
                $pHost = self::escapePromLabel((string) $proc->device->hostname);
                $pType = self::escapePromLabel((string) $proc->processor_type);
                $pIdx = self::escapePromLabel((string) $proc->processor_index);

                return [
                    'title' => ($proc->processor_descr ?: 'CPU Usage') . ' (VictoriaMetrics)',
                    'unit' => '%',
                    'auth_model' => $proc,
                    'queries' => [
                        [
                            'label' => 'CPU %',
                            'color' => '#cc0000',
                            'promql' => "max(processors_usage{processor_id=\"{$proc->processor_id}\"} or processors_usage{hostname=\"{$pHost}\",processor_type=\"{$pType}\",processor_index=\"{$pIdx}\"} or processor_usage{hostname=\"{$pHost}\",type=\"{$pType}\",index=\"{$pIdx}\"})",
                        ],
                    ],
                ];
            }
        }

        if (($fullType === 'device_processor' || $fullType === 'device_processor_stacked') && $device instanceof Device && $host !== null) {
            return [
                'title' => 'CPU Usage (VictoriaMetrics)',
                'unit' => '%',
                'auth_model' => $device,
                'queries' => [
                    ['label' => 'CPU Avg', 'color' => '#ea580c', 'promql' => "avg(processors_usage{hostname=\"{$host}\"}) or avg(processor_usage{hostname=\"{$host}\"})"],
                    ['label' => 'CPU Max', 'color' => '#cc0000', 'promql' => "max(processors_usage{hostname=\"{$host}\"}) or max(processor_usage{hostname=\"{$host}\"})"],
                ],
            ];
        }

        if ($fullType === 'mempool_usage' && ($params->id ?? 0) > 0) {
            $mp = Mempool::with('device')->find($params->id);
            if ($mp instanceof Mempool && $mp->device instanceof Device) {
                $mHost = self::escapePromLabel((string) $mp->device->hostname);
                $mType = self::escapePromLabel((string) $mp->mempool_type);
                $mClass = self::escapePromLabel((string) $mp->mempool_class);
                $mIdx = self::escapePromLabel((string) $mp->mempool_index);
                $sel = "hostname=\"{$mHost}\",type=\"{$mType}\",class=\"{$mClass}\",index=\"{$mIdx}\"";
                $legacySel = "hostname=\"{$mHost}\",mempool_type=\"{$mType}\",mempool_class=\"{$mClass}\",mempool_index=\"{$mIdx}\"";

                return [
                    'title' => ($mp->mempool_descr ?: 'Memory Usage') . ' (VictoriaMetrics)',
                    'unit' => '%',
                    'auth_model' => $mp,
                    'queries' => [
                        [
                            'label' => 'Mem %',
                            'color' => Color::percentage((int) round((float) $mp->mempool_perc), $mp->mempool_perc_warn, '#')['left'],
                            'promql' => "max(mempool_perc{mempool_id=\"{$mp->mempool_id}\"} or mempools_perc{mempool_id=\"{$mp->mempool_id}\"}) or (max(mempool_used{{$sel}}) / clamp_min(max(mempool_used{{$sel}}) + max(mempool_free{{$sel}}), 1) * 100) or (max(mempool_used{{$legacySel}}) / clamp_min(max(mempool_used{{$legacySel}}) + max(mempool_free{{$legacySel}}), 1) * 100)",
                        ],
                    ],
                ];
            }
        }

        if ($fullType === 'device_mempool' && $device instanceof Device && $host !== null) {
            $classColors = [
                'system' => '#cc0000',
                'virtual' => '#2563eb',
                'buffers' => '#16a34a',
                'cached' => '#f59e0b',
                'shared' => '#06b6d4',
                'swap' => '#64748b',
            ];
            $allPools = $device->mempools()
                ->orderByRaw("CASE WHEN mempool_class = 'system' THEN 0 ELSE 1 END")
                ->orderBy('mempool_id')
                ->limit(8)
                ->get();
            $hasSystem = $allPools->contains(static fn (Mempool $p): bool => strtolower((string) $p->mempool_class) === 'system');
            $pools = $hasSystem
                ? $allPools->reject(static fn (Mempool $p): bool => in_array(strtolower((string) $p->mempool_class), ['cached', 'shared'], true))->values()
                : $allPools;

            $queries = [];
            foreach ($pools as $idx => $mp) {
                $mType = self::escapePromLabel((string) $mp->mempool_type);
                $mClass = self::escapePromLabel((string) $mp->mempool_class);
                $mIdx = self::escapePromLabel((string) $mp->mempool_index);
                $sel = "hostname=\"{$host}\",type=\"{$mType}\",class=\"{$mClass}\",index=\"{$mIdx}\"";
                $legacySel = "hostname=\"{$host}\",mempool_type=\"{$mType}\",mempool_class=\"{$mClass}\",mempool_index=\"{$mIdx}\"";
                $color = $classColors[strtolower((string) $mp->mempool_class)] ?? self::paletteColor($idx);
                $queries[] = [
                    'label' => $mp->mempool_descr ?: ucfirst((string) $mp->mempool_class),
                    'color' => $color,
                    'promql' => "max(mempool_perc{mempool_id=\"{$mp->mempool_id}\"} or mempools_perc{mempool_id=\"{$mp->mempool_id}\"}) or (max(mempool_used{{$sel}}) / clamp_min(max(mempool_used{{$sel}}) + max(mempool_free{{$sel}}), 1) * 100) or (max(mempool_used{{$legacySel}}) / clamp_min(max(mempool_used{{$legacySel}}) + max(mempool_free{{$legacySel}}), 1) * 100)",
                ];
            }

            if ($queries === []) {
                $queries[] = [
                    'label' => 'Mem %',
                    'color' => '#cc0000',
                    'promql' => "avg(mempool_perc{hostname=\"{$host}\"}) or avg(mempools_perc{hostname=\"{$host}\"}) or (sum(mempool_used{hostname=\"{$host}\"}) / clamp_min(sum(mempool_used{hostname=\"{$host}\"}) + sum(mempool_free{hostname=\"{$host}\"}), 1) * 100)",
                ];
            }

            return [
                'title' => 'Memory Usage (VictoriaMetrics)',
                'unit' => '%',
                'auth_model' => $device,
                'queries' => $queries,
            ];
        }

        if ($fullType === 'storage_usage' && ($params->id ?? 0) > 0) {
            $st = Storage::with('device')->find($params->id);
            if ($st instanceof Storage && $st->device instanceof Device) {
                $sHost = self::escapePromLabel((string) $st->device->hostname);
                $sType = self::escapePromLabel((string) $st->type);
                $sDescr = self::escapePromLabel((string) $st->storage_descr);
                $sel = "hostname=\"{$sHost}\",type=\"{$sType}\",descr=\"{$sDescr}\"";

                return [
                    'title' => ($st->storage_descr ?: 'Storage Usage') . ' (VictoriaMetrics)',
                    'unit' => '%',
                    'auth_model' => $st,
                    'queries' => [
                        [
                            'label' => 'Storage %',
                            'color' => Color::percentage((int) round((float) $st->storage_perc), $st->storage_perc_warn, '#')['left'],
                            'promql' => "max(storage_perc{{$sel}}) or (max(storage_used{{$sel}}) / clamp_min(max(storage_used{{$sel}}) + max(storage_free{{$sel}}), 1) * 100)",
                        ],
                    ],
                ];
            }
        }

        if ($fullType === 'device_storage' && $device instanceof Device && $host !== null) {
            $mounts = $device->storage()->orderByDesc('storage_perc')->orderBy('storage_id')->limit(8)->get();
            $queries = [];
            foreach ($mounts as $idx => $st) {
                $sType = self::escapePromLabel((string) $st->type);
                $sDescr = self::escapePromLabel((string) $st->storage_descr);
                $sel = "hostname=\"{$host}\",type=\"{$sType}\",descr=\"{$sDescr}\"";
                $queries[] = [
                    'label' => $st->storage_descr ?: 'Storage',
                    'color' => self::paletteColor($idx),
                    'promql' => "max(storage_perc{{$sel}}) or (max(storage_used{{$sel}}) / clamp_min(max(storage_used{{$sel}}) + max(storage_free{{$sel}}), 1) * 100)",
                ];
            }
            if ($queries === []) {
                $queries[] = [
                    'label' => 'Storage %',
                    'color' => '#0ea5e9',
                    'promql' => "avg(storage_perc{hostname=\"{$host}\"}) or (sum(storage_used{hostname=\"{$host}\"}) / clamp_min(sum(storage_used{hostname=\"{$host}\"}) + sum(storage_free{hostname=\"{$host}\"}), 1) * 100)",
                ];
            }

            return [
                'title' => 'Storage Usage (VictoriaMetrics)',
                'unit' => '%',
                'auth_model' => $device,
                'queries' => $queries,
            ];
        }

        if ($fullType === 'device_availability' && $device instanceof Device && $host !== null) {
            return [
                'title' => 'Availability (VictoriaMetrics)',
                'unit' => '%',
                'auth_model' => $device,
                'queries' => [
                    ['label' => 'Availability', 'color' => '#663399', 'promql' => "avg(availability_availability{hostname=\"{$host}\"})"],
                ],
            ];
        }

        if ($fullType === 'device_uptime' && $device instanceof Device && $host !== null) {
            return [
                'title' => 'Uptime (VictoriaMetrics)',
                'unit' => 'days',
                'auth_model' => $device,
                'queries' => [
                    ['label' => 'Uptime', 'color' => '#a3d944', 'promql' => "uptime_uptime{hostname=\"{$host}\"} / 86400"],
                ],
            ];
        }

        if ($fullType === 'global_poller_perf') {
            return [
                'title' => 'Global Poller Performance (VictoriaMetrics)',
                'unit' => 's',
                'auth_model' => new Device(),
                'queries' => [
                    ['label' => 'Total Poll Time', 'color' => '#663399', 'promql' => 'sum({__name__=~"poller[-_]perf_poller",module="ALL"}) or sum({__name__=~"poller[-_]perf_poller",module=""})'],
                ],
            ];
        }

        if ($fullType === 'global_poller_modules_perf') {
            return [
                'title' => 'Global Poller Modules Performance (VictoriaMetrics)',
                'unit' => 's',
                'auth_model' => new Device(),
                'queries' => [
                    ['label' => 'Module', 'color' => '#8b5cf6', 'promql' => 'sum by (module) ({__name__=~"poller[-_]perf_poller",module!="",module!="ALL"})'],
                ],
            ];
        }

        if (($fullType === 'device_toner' || $fullType === 'toner') && $device instanceof Device && $host !== null) {
            return [
                'title' => 'Printer Supplies (VictoriaMetrics)',
                'unit' => '%',
                'auth_model' => $device,
                'queries' => [
                    ['label' => 'Supply', 'color' => '#3b82f6', 'promql' => "toner_toner{hostname=\"{$host}\"} or printer_supply_level{hostname=\"{$host}\"}"],
                ],
            ];
        }

        if (($fullType === 'device_diskio' || $fullType === 'diskio_ops' || $fullType === 'diskio_bits') && $device instanceof Device && $host !== null) {
            $isBits = $fullType === 'diskio_bits';
            $inM = $isBits ? "rate(ucd_diskio_read{hostname=\"{$host}\"}[{$rateWindow}]) * 8" : "rate(ucd_diskio_reads{hostname=\"{$host}\"}[{$rateWindow}])";
            $outM = $isBits ? "rate(ucd_diskio_written{hostname=\"{$host}\"}[{$rateWindow}]) * -8" : "rate(ucd_diskio_writes{hostname=\"{$host}\"}[{$rateWindow}]) * -1";

            return [
                'title' => ($isBits ? 'Disk I/O Throughput' : 'Disk I/O Operations') . ' (VictoriaMetrics)',
                'unit' => $isBits ? 'bps' : 'ops/s',
                'auth_model' => $device,
                'queries' => [
                    ['label' => 'Read', 'color' => '#669900', 'promql' => "sum({$inM})"],
                    ['label' => 'Write', 'color' => '#5c5ca8', 'promql' => "sum({$outM})"],
                ],
            ];
        }

        if ($fullType === 'device_poller_perf' && $device instanceof Device && $host !== null) {
            return [
                'title' => 'Poller Performance (VictoriaMetrics)',
                'unit' => 's',
                'auth_model' => $device,
                'queries' => [
                    [
                        'label' => 'Poll Time',
                        'color' => '#6366f1',
                        'promql' => "max({__name__=~\"poller[-_]perf_poller\",hostname=\"{$host}\",module=\"ALL\"}) or max({__name__=~\"poller[-_]perf_poller\",hostname=\"{$host}\",module=\"\"}) or sum({__name__=~\"poller[-_]perf_poller\",hostname=\"{$host}\",module!=\"ALL\",module!=\"\"})",
                    ],
                ],
            ];
        }

        if ($fullType === 'device_poller_modules_perf' && $device instanceof Device && $host !== null) {
            return [
                'title' => 'Poller Modules Performance (VictoriaMetrics)',
                'unit' => 's',
                'auth_model' => $device,
                'queries' => [
                    ['label' => 'Module', 'color' => '#8b5cf6', 'promql' => "{__name__=~\"poller[-_]perf_poller\",hostname=\"{$host}\",module!=\"\",module!=\"ALL\"}"],
                ],
            ];
        }

        if ($fullType === 'device_ping_perf' && $device instanceof Device && $host !== null) {
            return [
                'title' => 'Ping Response (VictoriaMetrics)',
                'unit' => 'ms',
                'auth_model' => $device,
                'percentiles' => true,
                'queries' => [
                    ['label' => 'Milliseconds', 'color' => '#663399', 'promql' => "avg({__name__=~\"icmp[-_]perf_avg\",hostname=\"{$host}\"}) or avg(icmp_sla_rtt_avg{hostname=\"{$host}\"})"],
                ],
            ];
        }

        if ($fullType === 'device_icmp_perf' && $device instanceof Device && $host !== null) {
            return [
                'title' => 'ICMP Performance (VictoriaMetrics)',
                'unit' => 'ms',
                'auth_model' => $device,
                'queries' => [
                    ['label' => 'RTT', 'color' => '#333b42', 'promql' => "avg({__name__=~\"icmp[-_]perf_avg\",hostname=\"{$host}\"}) or avg(icmp_sla_rtt_avg{hostname=\"{$host}\"})"],
                    ['label' => 'Loss', 'color' => '#cc2200', 'promql' => "avg({__name__=~\"icmp[-_]perf_loss\",hostname=\"{$host}\"}) or avg(icmp_sla_loss_pct{hostname=\"{$host}\"}) or vector(0)"],
                ],
            ];
        }

        $deviceSensorUnits = [
            'device_temperature' => ['temperature', '°C', 'Temperature'],
            'device_fanspeed' => ['fanspeed', 'RPM', 'Fanspeed'],
            'device_voltage' => ['voltage', 'V', 'Voltage'],
            'device_dbm' => ['dbm', 'dBm', 'dBm'],
            'device_power' => ['power', 'W', 'Power'],
            'device_current' => ['current', 'A', 'Current'],
            'device_humidity' => ['humidity', '%', 'Humidity'],
            'device_load' => ['load', '%', 'Load'],
            'device_frequency' => ['frequency', 'Hz', 'Frequency'],
            'device_signal' => ['signal', 'dBm', 'Signal'],
            'device_snr' => ['snr', 'dB', 'SNR'],
        ];
        if (isset($deviceSensorUnits[$fullType]) && $device instanceof Device && $host !== null) {
            [$sCls, $sUnit, $sTitle] = $deviceSensorUnits[$fullType];
            $promql = "sensor_sensor{hostname=\"{$host}\",sensor_class=\"{$sCls}\"} or sensor_sensor{hostname=\"{$host}\",class=\"{$sCls}\"} or ipmi_sensor{hostname=\"{$host}\",sensor_class=\"{$sCls}\"}";

            return [
                'title' => $sTitle . ' (VictoriaMetrics)',
                'unit' => $sUnit,
                'auth_model' => $device,
                'queries' => [
                    ['label' => $sTitle, 'color' => '#cc0000', 'promql' => $promql],
                ],
            ];
        }

        if (str_starts_with($fullType, 'sensor_')) {
            $sensorId = ($params->id ?? 0) > 0 ? $params->id : null;
            $sensor = $sensorId !== null ? Sensor::with('device')->find($sensorId) : null;
            if ($sensor instanceof Sensor && $sensor->device instanceof Device) {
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
                $clsRaw = (string) $sensor->sensor_class;
                $cls = self::escapePromLabel($clsRaw);
                $unit = $unitMap[$clsRaw] ?? '';
                $title = trim((string) $sensor->sensor_descr) !== ''
                    ? $sensor->sensor_descr . ' (VictoriaMetrics)'
                    : 'Sensor Reading (VictoriaMetrics)';
                $sType = self::escapePromLabel((string) $sensor->sensor_type);
                $sIdx = self::escapePromLabel((string) $sensor->sensor_index);
                $sDescr = self::escapePromLabel((string) $sensor->sensor_descr);
                $sHost = self::escapePromLabel((string) $sensor->device->hostname);
                $legacyIdxSel = "hostname=\"{$sHost}\",sensor_class=\"{$cls}\",sensor_type=\"{$sType}\",sensor_index=\"{$sIdx}\"";
                $canonIdxSel = "hostname=\"{$sHost}\",class=\"{$cls}\",type=\"{$sType}\",index=\"{$sIdx}\"";
                $legacyDescrSel = "hostname=\"{$sHost}\",sensor_class=\"{$cls}\",sensor_type=\"{$sType}\",sensor_descr=\"{$sDescr}\"";
                $canonDescrSel = "hostname=\"{$sHost}\",class=\"{$cls}\",type=\"{$sType}\",descr=\"{$sDescr}\"";
                $parts = [
                    "sensor_sensor{{$legacyIdxSel}}",
                    "sensor_sensor{{$canonIdxSel}}",
                    "ipmi_sensor{{$legacyIdxSel}}",
                    "sensor_sensor{sensor_id=\"{$sensorId}\"}",
                ];
                if ($sDescr !== '') {
                    $parts[] = "ipmi_sensor{{$legacyDescrSel}}";
                    $parts[] = "sensor_sensor{{$legacyDescrSel}}";
                    $parts[] = "sensor_sensor{{$canonDescrSel}}";
                }

                return [
                    'title' => $title,
                    'unit' => $unit,
                    'auth_model' => $sensor,
                    'limit_high' => is_numeric($sensor->sensor_limit) ? (float) $sensor->sensor_limit : null,
                    'limit_low' => is_numeric($sensor->sensor_limit_low) ? (float) $sensor->sensor_limit_low : null,
                    'queries' => [
                        ['label' => trim((string) $sensor->sensor_descr) !== '' ? (string) $sensor->sensor_descr : ucfirst($clsRaw), 'color' => '#111827', 'promql' => 'max(' . implode(' or ', $parts) . ')'],
                    ],
                ];
            }
        }

        return null;
    }

    /**
     * Render a lightweight, crisp standalone SVG chart from PromQL range series.
     * Supports negative values (dBm, -48V DC, sub-zero temperatures), X-axis timestamps, and multi-series legends.
     *
     * @param  array<int, array{label:string, color:string, points:array<int, array{0:float, 1:float}>}>  $seriesList
     */
    public static function renderSvg(
        string $title,
        string $unit,
        array $seriesList,
        int $w,
        int $h,
        bool $dark = false,
        bool $showLegend = true,
        bool $showTitle = true,
        ?float $limitHigh = null,
        ?float $limitLow = null,
        bool $showPercentiles = false,
        ?float $windowStart = null,
        ?float $windowEnd = null,
    ): string {
        $bg = $dark ? '#121933' : '#ffffff';
        $fg = $dark ? '#e6ecff' : '#1e293b';
        $grid = $dark ? '#253159' : '#e2e8f0';

        $minT = PHP_FLOAT_MAX;
        $maxT = -PHP_FLOAT_MAX;
        $minV = PHP_FLOAT_MAX;
        $maxV = -PHP_FLOAT_MAX;
        foreach ($seriesList as $s) {
            foreach ($s['points'] as [$t, $v]) {
                if (! is_finite($t) || ! is_finite($v)) {
                    continue;
                }
                if ($t < $minT) {
                    $minT = $t;
                }
                if ($t > $maxT) {
                    $maxT = $t;
                }
                if ($v < $minV) {
                    $minV = $v;
                }
                if ($v > $maxV) {
                    $maxV = $v;
                }
            }
        }
        if ($minV === PHP_FLOAT_MAX) {
            $minV = 0.0;
            $maxV = 1.0;
        }
        if ($limitHigh !== null && is_finite($limitHigh)) {
            $maxV = max($maxV, $limitHigh);
            $minV = min($minV, $limitHigh);
        }
        if ($limitLow !== null && is_finite($limitLow)) {
            $minV = min($minV, $limitLow);
            $maxV = max($maxV, $limitLow);
        }
        // Keep zero baseline for non-negative non-threshold metrics, and 0-100% scale for percentage metrics
        if ($unit === '%' && $minV >= 0.0 && $maxV <= 110.0) {
            $minV = 0.0;
            $maxV = 100.0;
        } elseif ($limitLow === null && $limitHigh === null && $minV >= 0.0) {
            $minV = 0.0;
            if ($maxV > 0.0) {
                $maxV *= 1.15;
            }
        } elseif ($limitLow !== null || $limitHigh !== null) {
            $pad = max(1e-6, ($maxV - $minV) * 0.02);
            $minV = ($limitLow !== null && $limitLow >= 0.0 && ($minV - $pad) < 0.0) ? 0.0 : ($minV - $pad);
            $maxV += $pad;
        }
        if ($limitLow === null && $limitHigh === null && $minV < 0.0 && $maxV < 0.0 && in_array($unit, ['bps', 'pps', 'err/s'], true)) {
            $maxV = 0.0;
        } elseif ($limitLow === null && $limitHigh === null && $minV < 0.0 && $maxV > 0.0 && in_array($unit, ['bps', 'pps'], true)) {
            $absMax = max(abs($minV), abs($maxV));
            $minV = -$absMax;
            $maxV = $absMax;
        }
        if ($maxV <= $minV) {
            $pad = max(1.0, abs($minV) * 0.1);
            $maxV = $minV + $pad;
        }
        if ($windowStart !== null && $windowEnd !== null && $windowEnd > $windowStart) {
            $minT = $windowStart;
            $maxT = $windowEnd;
        }
        $spanV = $maxV - $minV;
        $spanT = ($maxT > $minT) ? ($maxT - $minT) : 1.0;
        $fillArea = in_array($unit, ['%', 'bps', 'pps', 'err/s', 's', 'ms', 'days'], true)
            && ($unit === 'bps' || count($seriesList) <= 2);

        $compact = $w < 224 || $h < 90;
        $hasLimits = $limitHigh !== null || $limitLow !== null;
        $legendRows = 0;
        if ($showLegend && ! $compact) {
            if (count($seriesList) <= 3) {
                $legendRows = 1 + count($seriesList);
            } else {
                $perRow = max(3, (int) floor(($w - 74) / 130));
                $legendRows = min(4, (int) ceil(min(24, count($seriesList)) / $perRow));
            }
            if ($showPercentiles) {
                $legendRows += 3;
            }
            if ($hasLimits) {
                $legendRows += 1;
            }
        }
        $padL = $compact ? 4 : 58;
        $padR = $compact ? 4 : 16;
        $padT = $compact ? 4 : ($showTitle ? 24 : 10);
        $padB = $compact ? 4 : ($showLegend ? (20 + $legendRows * 12) : 20);
        $plotW = max(16, $w - $padL - $padR);
        $plotH = max(12, $h - $padT - $padB);

        $escTitle = htmlspecialchars($title, ENT_XML1 | ENT_QUOTES, 'UTF-8');
        $svg = "<svg xmlns=\"http://www.w3.org/2000/svg\" width=\"{$w}\" height=\"{$h}\" viewBox=\"0 0 {$w} {$h}\">"
             . "<rect width=\"100%\" height=\"100%\" fill=\"{$bg}\" rx=\"3\"/>";

        if (! $compact && $showTitle) {
            $svg .= "<text x=\"{$padL}\" y=\"16\" font-family=\"sans-serif\" font-size=\"11\" font-weight=\"bold\" fill=\"{$fg}\">{$escTitle}</text>";
        }

        if ($compact) {
            // Subtle center guide line only for sparkline thumbnails
            $midY = $padT + ($plotH / 2.0);
            $svg .= sprintf('<line x1="%d" y1="%.1f" x2="%d" y2="%.1f" stroke="%s" stroke-dasharray="2 2"/>', $padL, $midY, $w - $padR, $midY, $grid);
        } else {
            $yTicks = $unit === '%' ? 5 : 4;
            for ($i = 0; $i <= $yTicks; $i++) {
                $y = $padT + ($plotH * $i / (float) $yTicks);
                $val = $maxV - ($spanV * $i / (float) $yTicks);
                $lbl = htmlspecialchars(self::formatCompact($val) . ($unit !== '' ? ' ' . $unit : ''), ENT_XML1 | ENT_QUOTES, 'UTF-8');
                $svg .= sprintf('<line x1="%d" y1="%.1f" x2="%d" y2="%.1f" stroke="%s" stroke-dasharray="2 2"/>', $padL, $y, $w - $padR, $y, $grid);
                $svg .= sprintf('<text x="%d" y="%.1f" text-anchor="end" font-family="sans-serif" font-size="9" fill="%s">%s</text>', $padL - 5, $y + 3, $fg, $lbl);
            }

            // X-axis vertical gridlines & time ticks
            if ($minT !== PHP_FLOAT_MAX && $maxT >= $minT) {
                $spanSecs = $maxT - $minT;
                $timeFmt = $spanSecs > 172800 ? 'm-d H:i' : ($spanSecs > 43200 ? 'D H:i' : 'H:i');
                $axisY = $padT + $plotH + 12;
                $xSteps = $w >= 480 ? 5 : 2;
                for ($xi = 0; $xi <= $xSteps; $xi++) {
                    $frac = $xi / (float) $xSteps;
                    $tx = $padL + $frac * $plotW;
                    $svg .= sprintf('<line x1="%.1f" y1="%d" x2="%.1f" y2="%d" stroke="%s" stroke-dasharray="2 2"/>', $tx, $padT, $tx, $padT + $plotH, $grid);
                    $tsLbl = htmlspecialchars(date($timeFmt, (int) round($minT + $frac * $spanSecs)), ENT_XML1 | ENT_QUOTES, 'UTF-8');
                    $anchor = $xi === 0 ? 'start' : ($xi === $xSteps ? 'end' : 'middle');
                    $svg .= sprintf('<text x="%.1f" y="%.1f" text-anchor="%s" font-family="sans-serif" font-size="9" fill="%s">%s</text>', $tx, $axisY, $anchor, $fg, $tsLbl);
                }
            }
        }

        $zeroYVal = ($minV < 0.0 && $maxV >= 0.0)
            ? $padT + (1.0 - ((0.0 - $minV) / $spanV)) * $plotH
            : ($padT + $plotH);
        $baseY = sprintf('%.1f', $zeroYVal);
        if ($minV < 0.0 && $maxV >= 0.0) {
            $svg .= sprintf('<line x1="%d" y1="%.1f" x2="%d" y2="%.1f" stroke="%s" stroke-width="1"/>', $padL, $zeroYVal, $w - $padR, $zeroYVal, $fg);
        }
        if ($limitHigh !== null && is_finite($limitHigh)) {
            $hy = $padT + (1.0 - (($limitHigh - $minV) / $spanV)) * $plotH;
            $svg .= sprintf('<line x1="%d" y1="%.1f" x2="%d" y2="%.1f" stroke="#dc2626" stroke-width="1.2" stroke-dasharray="4 3"/>', $padL, $hy, $w - $padR, $hy);
        }
        if ($limitLow !== null && is_finite($limitLow)) {
            $ly = $padT + (1.0 - (($limitLow - $minV) / $spanV)) * $plotH;
            $svg .= sprintf('<line x1="%d" y1="%.1f" x2="%d" y2="%.1f" stroke="#1d4ed8" stroke-width="1.2" stroke-dasharray="4 3"/>', $padL, $ly, $w - $padR, $ly);
        }
        foreach ($seriesList as $sIdx => $s) {
            $rawColor = ($dark && $s['color'] === '#111827') ? '#e6ecff' : $s['color'];
            $escColor = htmlspecialchars($rawColor, ENT_XML1 | ENT_QUOTES, 'UTF-8');
            $coords = [];
            foreach ($s['points'] as [$t, $v]) {
                if (! is_finite($t) || ! is_finite($v)) {
                    continue;
                }
                $x = $padL + (($t - $minT) / $spanT) * $plotW;
                $y = $padT + (1.0 - (($v - $minV) / $spanV)) * $plotH;
                $coords[] = [sprintf('%.1f', $x), sprintf('%.1f', $y)];
            }
            if (count($coords) === 1) {
                $svg .= "<circle cx=\"{$coords[0][0]}\" cy=\"{$coords[0][1]}\" r=\"2.5\" fill=\"{$escColor}\"/>";
            } elseif ($coords !== []) {
                $poly = implode(' ', array_map(static fn (array $p): string => $p[0] . ',' . $p[1], $coords));
                $shouldFill = $fillArea && ($unit === 'bps' || $sIdx === 0);
                if ($shouldFill) {
                    $firstX = $coords[0][0];
                    $lastX = $coords[count($coords) - 1][0];
                    $areaPoly = "{$firstX},{$baseY} {$poly} {$lastX},{$baseY}";
                    $fillOp = $unit === 'bps' ? '0.60' : ($unit === '%' ? '0.32' : '0.22');
                    $svg .= "<polygon fill=\"{$escColor}\" fill-opacity=\"{$fillOp}\" points=\"{$areaPoly}\"/>";
                }
                $svg .= "<polyline fill=\"none\" stroke=\"{$escColor}\" stroke-width=\"" . ($compact ? '1.4' : '1.8') . "\" points=\"{$poly}\"/>";
            }
        }

        $pctValues = [];
        if ($showPercentiles && isset($seriesList[0]['points']) && count($seriesList[0]['points']) >= 4) {
            $sortedVals = array_map(static fn (array $p): float => (float) $p[1], $seriesList[0]['points']);
            sort($sortedVals);
            $cnt = count($sortedVals);
            foreach ([[0.25, '#22ccbb', '25th_Percentile'], [0.50, '#00bbcc', '50th_Percentile'], [0.75, '#0099cc', '75th_Percentile']] as [$pct, $pCol, $pName]) {
                $pVal = $sortedVals[min($cnt - 1, (int) floor($pct * ($cnt - 1)))];
                $pctValues[] = [$pName, $pCol, $pVal];
                $py = $padT + (1.0 - (($pVal - $minV) / $spanV)) * $plotH;
                $svg .= sprintf('<line x1="%d" y1="%.1f" x2="%d" y2="%.1f" stroke="%s" stroke-width="1"/>', $padL, $py, $w - $padR, $py, $pCol);
            }
        }

        if (! $compact) {
            // Solid RRDtool-style X and Y axis borders
            $axisCol = $dark ? '#64748b' : '#555555';
            $svg .= sprintf('<line x1="%d" y1="%d" x2="%d" y2="%d" stroke="%s" stroke-width="1"/>', $padL, $padT, $padL, $padT + $plotH, $axisCol);
            $svg .= sprintf('<line x1="%d" y1="%d" x2="%d" y2="%d" stroke="%s" stroke-width="1"/>', $padL, $padT + $plotH, $w - $padR, $padT + $plotH, $axisCol);
        }

        if (! $compact && $showLegend) {
            // Monospace tabular legend matching LibreNMS RRDtool (Now / Min / Max / Avg + Percentiles / Limits)
            $uSuf = $unit !== '' ? ' ' . $unit : '';
            $colNow = min($w - $padR - 145, $padL + 155);
            $colMin = $colNow + 48;
            $colMax = $colMin + 48;
            $colAvg = $colMax + 48;
            $curY = $padT + $plotH + 24;

            if (count($seriesList) <= 3) {
                $svg .= sprintf(
                    '<text x="%d" y="%d" text-anchor="end" font-family="monospace" font-size="8.5" fill="%s">Now</text>'
                    . '<text x="%d" y="%d" text-anchor="end" font-family="monospace" font-size="8.5" fill="%s">Min</text>'
                    . '<text x="%d" y="%d" text-anchor="end" font-family="monospace" font-size="8.5" fill="%s">Max</text>'
                    . '<text x="%d" y="%d" text-anchor="end" font-family="monospace" font-size="8.5" fill="%s">Avg</text>',
                    $colNow,
                    $curY,
                    $fg,
                    $colMin,
                    $curY,
                    $fg,
                    $colMax,
                    $curY,
                    $fg,
                    $colAvg,
                    $curY,
                    $fg,
                );
                $curY += 12;

                foreach ($seriesList as $s) {
                    if ($s['points'] === []) {
                        continue;
                    }
                    $vals = array_map(static fn (array $p): float => abs($p[1]), $s['points']);
                    $nowV = end($vals);
                    $minS = min($vals);
                    $maxS = max($vals);
                    $avgS = array_sum($vals) / count($vals);
                    $rawColor = ($dark && $s['color'] === '#111827') ? '#e6ecff' : $s['color'];
                    $escColor = htmlspecialchars($rawColor, ENT_XML1 | ENT_QUOTES, 'UTF-8');
                    $escLbl = htmlspecialchars(mb_substr($s['label'], 0, 16), ENT_XML1 | ENT_QUOTES, 'UTF-8');
                    $svg .= "<rect x=\"{$padL}\" y=\"" . ($curY - 7) . "\" width=\"8\" height=\"8\" rx=\"1\" fill=\"{$escColor}\"/>";
                    $svg .= '<text x="' . ($padL + 11) . "\" y=\"{$curY}\" font-family=\"monospace\" font-size=\"8.5\" fill=\"{$fg}\">{$escLbl}</text>";
                    $svg .= sprintf(
                        '<text x="%d" y="%d" text-anchor="end" font-family="monospace" font-size="8.5" fill="%s">%s</text>'
                        . '<text x="%d" y="%d" text-anchor="end" font-family="monospace" font-size="8.5" fill="%s">%s</text>'
                        . '<text x="%d" y="%d" text-anchor="end" font-family="monospace" font-size="8.5" fill="%s">%s</text>'
                        . '<text x="%d" y="%d" text-anchor="end" font-family="monospace" font-size="8.5" fill="%s">%s</text>',
                        $colNow,
                        $curY,
                        $fg,
                        htmlspecialchars(self::formatCompact($nowV), ENT_XML1 | ENT_QUOTES, 'UTF-8'),
                        $colMin,
                        $curY,
                        $fg,
                        htmlspecialchars(self::formatCompact($minS), ENT_XML1 | ENT_QUOTES, 'UTF-8'),
                        $colMax,
                        $curY,
                        $fg,
                        htmlspecialchars(self::formatCompact($maxS), ENT_XML1 | ENT_QUOTES, 'UTF-8'),
                        $colAvg,
                        $curY,
                        $fg,
                        htmlspecialchars(self::formatCompact($avgS), ENT_XML1 | ENT_QUOTES, 'UTF-8'),
                    );
                    $curY += 12;
                }
            } else {
                // Sort multi-series legend by highest average value so active modules appear first
                $ranked = [];
                foreach ($seriesList as $s) {
                    $vals = array_map(static fn (array $p): float => abs($p[1]), $s['points']);
                    $avgS = $vals !== [] ? (array_sum($vals) / count($vals)) : 0.0;
                    $ranked[] = ['s' => $s, 'avg' => $avgS];
                }
                usort($ranked, static fn (array $a, array $b): int => $b['avg'] <=> $a['avg']);

                $colW = 130;
                $perRow = max(3, (int) floor(($w - $padL - $padR) / $colW));
                $maxItems = min(24, $perRow * 4);
                foreach (array_slice($ranked, 0, $maxItems) as $idx => $item) {
                    $s = $item['s'];
                    $row = intdiv($idx, $perRow);
                    $col = $idx % $perRow;
                    $lx = $padL + ($col * $colW);
                    $ly = $curY + ($row * 12);
                    $rawColor = ($dark && $s['color'] === '#111827') ? '#e6ecff' : $s['color'];
                    $escColor = htmlspecialchars($rawColor, ENT_XML1 | ENT_QUOTES, 'UTF-8');
                    $lblTxt = mb_substr($s['label'], 0, 14) . ' ' . self::formatCompact($item['avg']) . $uSuf;
                    $escLbl = htmlspecialchars($lblTxt, ENT_XML1 | ENT_QUOTES, 'UTF-8');
                    $svg .= "<rect x=\"{$lx}\" y=\"" . ($ly - 7) . "\" width=\"8\" height=\"8\" rx=\"1\" fill=\"{$escColor}\"/>";
                    $svg .= '<text x="' . ($lx + 11) . "\" y=\"{$ly}\" font-family=\"monospace\" font-size=\"8.5\" fill=\"{$fg}\">{$escLbl}</text>";
                }
                $curY += ((int) ceil(min($maxItems, count($ranked)) / $perRow)) * 12;
            }

            foreach ($pctValues as [$pName, $pCol, $pVal]) {
                $escP = htmlspecialchars(sprintf('%-16s %s%s', $pName, self::formatCompact($pVal), $uSuf), ENT_XML1 | ENT_QUOTES, 'UTF-8');
                $svg .= "<rect x=\"{$padL}\" y=\"" . ($curY - 7) . "\" width=\"8\" height=\"8\" rx=\"1\" fill=\"{$pCol}\"/>";
                $svg .= '<text x="' . ($padL + 11) . "\" y=\"{$curY}\" font-family=\"monospace\" font-size=\"8.5\" fill=\"{$fg}\">{$escP}</text>";
                $curY += 12;
            }

            if ($hasLimits) {
                $limX = $padL;
                if ($limitLow !== null) {
                    $txt = htmlspecialchars('low = ' . self::formatCompact($limitLow) . $uSuf, ENT_XML1 | ENT_QUOTES, 'UTF-8');
                    $svg .= "<rect x=\"{$limX}\" y=\"" . ($curY - 7) . '" width="8" height="8" rx="1" fill="#1d4ed8"/>';
                    $svg .= '<text x="' . ($limX + 11) . "\" y=\"{$curY}\" font-family=\"monospace\" font-size=\"8.5\" fill=\"{$fg}\">{$txt}</text>";
                    $limX += 115;
                }
                if ($limitHigh !== null) {
                    $txt = htmlspecialchars('high = ' . self::formatCompact($limitHigh) . $uSuf, ENT_XML1 | ENT_QUOTES, 'UTF-8');
                    $svg .= "<rect x=\"{$limX}\" y=\"" . ($curY - 7) . '" width="8" height="8" rx="1" fill="#dc2626"/>';
                    $svg .= '<text x="' . ($limX + 11) . "\" y=\"{$curY}\" font-family=\"monospace\" font-size=\"8.5\" fill=\"{$fg}\">{$txt}</text>";
                }
            }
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

        foreach (['module', 'sensor_descr', 'descr', 'storage_descr', 'ifName'] as $key) {
            if (isset($metric[$key]) && $metric[$key] !== '') {
                return $metric[$key];
            }
        }

        return $fallback;
    }

    private static function paletteColor(int $index): string
    {
        $palette = [
            '#cc0000', '#008c00', '#4096ee', '#73880a', '#d15600',
            '#6bba70', '#3f4c6b', '#c79810', '#8b5cf6', '#06b6d4',
            '#ec4899', '#14b8a6',
        ];

        return $palette[$index % count($palette)];
    }

    private static function escapePromLabel(string $v): string
    {
        return str_replace(['\\', '"', "\n", "\r"], ['\\\\', '\\"', '\\n', '\\r'], $v);
    }

    private static function formatCompact(float $v): string
    {
        $abs = abs($v);
        if ($abs < 1e-9) {
            return '0.0';
        }
        $sign = $v < 0 ? '-' : '';
        if ($abs >= 1_000_000_000) {
            return sprintf('%s%.1fG', $sign, $abs / 1_000_000_000);
        }
        if ($abs >= 1_000_000) {
            return sprintf('%s%.1fM', $sign, $abs / 1_000_000);
        }
        if ($abs >= 1_000) {
            return sprintf('%s%.1fK', $sign, $abs / 1_000);
        }

        if ($abs > 0.0 && $abs < 1.0) {
            return sprintf('%s%.2f', $sign, $abs);
        }

        return sprintf('%s%.1f', $sign, $abs);
    }
}
