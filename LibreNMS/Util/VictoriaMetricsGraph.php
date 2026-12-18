<?php

namespace LibreNMS\Util;

use App\Data\Graphing\GraphImage;
use App\Data\Graphing\GraphParameters;
use App\Facades\LibrenmsConfig;
use App\Graphs\GraphAccess;
use App\Models\Device;
use App\Models\DiskIo;
use App\Models\Mempool;
use App\Models\Port;
use App\Models\Processor;
use App\Models\Sensor;
use App\Models\Storage;
use Illuminate\Database\Eloquent\Model;
use Illuminate\Http\Client\Pool;
use Illuminate\Http\Client\Response;
use Illuminate\Support\Facades\Auth;
use Illuminate\Support\Facades\Gate;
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
    public static ?string $lastError = null;

    private const int HTTP_POOL_CONCURRENCY = 16;

    private const int MAX_RESPONSE_BYTES = 10_485_760; // 10 MiB response cap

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
        self::$lastError = null;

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

        // Enforce LibreNMS authorization (global viewAll ability or per-model GraphAccess check)
        $authAbility = $spec['auth_ability'] ?? null;
        $authModel = $spec['auth_model'] ?? null;
        if ($authAbility === 'viewAll') {
            if (! (Auth::check() && Gate::allows('viewAll', Device::class))) {
                return null;
            }
        } elseif (! $authModel instanceof Model || ! app(GraphAccess::class)->canView($authModel)) {
            return null;
        }

        $baseUrl = VictoriaMetricsAnalytics::resolveBaseUrl();
        if ($baseUrl === '') {
            self::$lastError = 'VictoriaMetrics URL is not configured or invalid.';

            return null;
        }
        $token = (string) LibrenmsConfig::get('victoriametrics.token', '');
        $timeout = max(1, (int) LibrenmsConfig::get('victoriametrics.timeout', 5));
        $headers = $token !== '' ? ['Authorization' => 'Bearer ' . $token] : [];

        /** @var array<int, Response|\Throwable> $responses */
        $responses = [];
        try {
            $indexedQueries = array_values($spec['queries']);
            foreach (array_chunk($indexedQueries, self::HTTP_POOL_CONCURRENCY, preserve_keys: true) as $chunk) {
                $chunkResponses = Http::pool(static function (Pool $pool) use ($chunk, $baseUrl, $headers, $timeout, $start, $end, $step): void {
                    foreach ($chunk as $idx => $q) {
                        $pool->as((string) $idx)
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
                    $responses[(int) $k] = $resp;
                }
            }
        } catch (\Throwable $throwable) {
            self::$lastError = 'VictoriaMetrics query failed: ' . $throwable->getMessage();

            return null;
        }

        $seriesList = [];
        $worstEarliestTs = null;
        $worstLatestTs = null;
        $hasMissingRequired = false;

        foreach (array_values($spec['queries']) as $qIdx => $q) {
            $resp = $responses[$qIdx] ?? null;
            if (! $resp instanceof Response) {
                self::$lastError = $resp instanceof \Throwable
                    ? 'VictoriaMetrics query failed: ' . $resp->getMessage()
                    : 'VictoriaMetrics query failed (no response).';

                return null;
            }
            if ($resp->failed()) {
                self::$lastError = 'VictoriaMetrics query failed with HTTP ' . $resp->status();

                return null;
            }
            $contentLength = $resp->header('Content-Length');
            if ($contentLength !== '' && is_numeric($contentLength) && (int) $contentLength > self::MAX_RESPONSE_BYTES) {
                self::$lastError = 'VictoriaMetrics response exceeded maximum allowed size.';

                return null;
            }
            $body = $resp->body();
            if (strlen($body) > self::MAX_RESPONSE_BYTES) {
                self::$lastError = 'VictoriaMetrics response exceeded maximum allowed size.';

                return null;
            }
            $json = json_decode($body, true);
            if (! is_array($json) || ($json['status'] ?? '') !== 'success') {
                self::$lastError = 'VictoriaMetrics returned an error response.';

                return null;
            }
            $results = $json['data']['result'] ?? [];
            if (! is_array($results) || $results === []) {
                $hasMissingRequired = true;
                continue;
            }
            $cToF = (bool) ($q['c_to_f'] ?? false);
            $mirrored = (bool) ($q['mirrored'] ?? false);
            $seriesUnit = $q['unit'] ?? null;
            $queryHadSeries = false;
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
                        if ($cToF) {
                            $val = ($val * 9.0 / 5.0) + 32.0;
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
                    $queryHadSeries = true;
                    if ($worstEarliestTs === null || $sEarliest > $worstEarliestTs) {
                        $worstEarliestTs = $sEarliest;
                    }
                    if ($worstLatestTs === null || $sLatest < $worstLatestTs) {
                        $worstLatestTs = $sLatest;
                    }
                    $label = self::resolveSeriesLabel($q['label'], $r['metric'] ?? [], count($results) > 1);
                    $color = count($results) > 1 ? self::paletteColor($rIdx) : $q['color'];
                    $entry = [
                        'label' => $label,
                        'color' => $color,
                        'points' => $pts,
                        'mirrored' => $mirrored,
                    ];
                    if ($seriesUnit !== null && $seriesUnit !== '') {
                        $entry['unit'] = $seriesUnit;
                    }
                    $seriesList[] = $entry;
                }
            }
            if (! $queryHadSeries) {
                $hasMissingRequired = true;
            }
        }

        if ($seriesList === [] || $worstEarliestTs === null || $worstLatestTs === null) {
            if ($backend !== 'victoriametrics') {
                return null;
            }
            self::$lastError = 'VictoriaMetrics returned no data for the requested window.';
            $seriesList = [[
                'label' => $spec['queries'][0]['label'] ?? 'Value',
                'color' => $spec['queries'][0]['color'] ?? '#111827',
                'points' => [],
            ]];
        }

        // In auto mode, fall back to RRD if any required query is missing or lacks coverage across the window
        $maxGap = max(900, (int) ($range * 0.25));
        if ($backend === 'auto' && ($hasMissingRequired || $worstEarliestTs > $start + $maxGap || $worstLatestTs < $end - $maxGap)) {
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
            (float) $step,
        );

        return new GraphImage(ImageFormat::Svg, $spec['title'], $svg);
    }

    /**
     * Map core LibreNMS graph types to PromQL queries against VictoriaMetrics.
     *
     * @return array{title:string, unit:string, auth_model?:Model|null, auth_ability?:string|null, limit_high?:float|null, limit_low?:float|null, percentiles?:bool, queries:array<int, array{label:string, color:string, promql:string, mirrored?:bool, unit?:string, c_to_f?:bool}>}|null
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
            if ($pHost === null) {
                return null;
            }
            $pIfName = ($port->ifName !== null && $port->ifName !== '') ? self::escapePromLabel((string) $port->ifName) : null;
            $portSel = $pIfName !== null
                ? ["hostname=\"{$pHost}\",port_id=\"{$portId}\"", "hostname=\"{$pHost}\",ifName=\"{$pIfName}\""]
                : ["hostname=\"{$pHost}\",port_id=\"{$portId}\""];

            if ($fullType === 'port_bits') {
                $inParts = array_map(static fn (string $s): string => "rate(ports_ifInOctets{{$s}}[{$rateWindow}]) or rate(ports_INOCTETS{{$s}}[{$rateWindow}]) or ports_ifInOctets_rate{{$s}}", $portSel);
                $outParts = array_map(static fn (string $s): string => "rate(ports_ifOutOctets{{$s}}[{$rateWindow}]) or rate(ports_OUTOCTETS{{$s}}[{$rateWindow}]) or ports_ifOutOctets_rate{{$s}}", $portSel);

                return [
                    'title' => 'Port Traffic (VictoriaMetrics)',
                    'unit' => 'bps',
                    'auth_model' => $port,
                    'queries' => [
                        ['label' => 'Inbound', 'color' => '#669900', 'promql' => 'max(' . implode(' or ', $inParts) . ') * 8'],
                        ['label' => 'Outbound', 'color' => '#5c5ca8', 'mirrored' => true, 'promql' => 'max(' . implode(' or ', $outParts) . ') * -8'],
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
                        ['label' => 'In', 'color' => '#663399', 'promql' => 'max(' . implode(' or ', $inParts) . ')'],
                        ['label' => 'Out', 'color' => '#d15600', 'mirrored' => true, 'promql' => 'max(' . implode(' or ', $outParts) . ') * -1'],
                    ],
                ];
            }

            if ($fullType === 'port_nupkts') {
                $nucastIn = 'max(' . implode(' or ', array_map(static fn (string $s): string => "rate(ports_ifInNUcastPkts{{$s}}[{$rateWindow}]) or rate(ports_INNUCASTPKTS{{$s}}[{$rateWindow}]) or ports_ifInNUcastPkts_rate{{$s}}", $portSel)) . ')';
                $bcastIn = 'max(' . implode(' or ', array_map(static fn (string $s): string => "rate(ports_ifInBroadcastPkts{{$s}}[{$rateWindow}]) or rate(ports_INBROADCASTPKTS{{$s}}[{$rateWindow}]) or ports_ifInBroadcastPkts_rate{{$s}}", $portSel)) . ')';
                $mcastIn = 'max(' . implode(' or ', array_map(static fn (string $s): string => "rate(ports_ifInMulticastPkts{{$s}}[{$rateWindow}]) or rate(ports_INMULTICASTPKTS{{$s}}[{$rateWindow}]) or ports_ifInMulticastPkts_rate{{$s}}", $portSel)) . ')';

                $nucastOut = 'max(' . implode(' or ', array_map(static fn (string $s): string => "rate(ports_ifOutNUcastPkts{{$s}}[{$rateWindow}]) or rate(ports_OUTNUCASTPKTS{{$s}}[{$rateWindow}]) or ports_ifOutNUcastPkts_rate{{$s}}", $portSel)) . ')';
                $bcastOut = 'max(' . implode(' or ', array_map(static fn (string $s): string => "rate(ports_ifOutBroadcastPkts{{$s}}[{$rateWindow}]) or rate(ports_OUTBROADCASTPKTS{{$s}}[{$rateWindow}]) or ports_ifOutBroadcastPkts_rate{{$s}}", $portSel)) . ')';
                $mcastOut = 'max(' . implode(' or ', array_map(static fn (string $s): string => "rate(ports_ifOutMulticastPkts{{$s}}[{$rateWindow}]) or rate(ports_OUTMULTICASTPKTS{{$s}}[{$rateWindow}]) or ports_ifOutMulticastPkts_rate{{$s}}", $portSel)) . ')';

                return [
                    'title' => 'Non-Unicast Packets (VictoriaMetrics)',
                    'unit' => 'pps',
                    'auth_model' => $port,
                    'queries' => [
                        ['label' => 'In', 'color' => '#22ccbb', 'promql' => "({$nucastIn}) or (({$bcastIn}) + ({$mcastIn})) or ({$bcastIn}) or ({$mcastIn})"],
                        ['label' => 'Out', 'color' => '#ef4444', 'mirrored' => true, 'promql' => "(({$nucastOut}) or (({$bcastOut}) + ({$mcastOut})) or ({$bcastOut}) or ({$mcastOut})) * -1"],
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

            if ($eligiblePorts->isEmpty()) {
                return null;
            }

            $eligibleIds = $eligiblePorts->pluck('port_id')->map(static fn ($id): string => (string) (int) $id)->unique()->values()->all();
            $eligibleIfNames = $eligiblePorts->pluck('ifName')
                ->filter(static fn ($n): bool => $n !== null && (string) $n !== '')
                ->map(static fn ($n): string => (string) $n)
                ->unique()
                ->values()
                ->all();

            $idChunks = self::chunkRegexValues($eligibleIds, 200, 1200);
            $ifNameChunks = self::chunkRegexValues($eligibleIfNames, 100, 1200);

            $buildSum = static function (string $metric, string $labelKey, array $chunks, bool $isRate) use ($host, $rateWindow): ?string {
                if ($chunks === []) {
                    return null;
                }
                $parts = [];
                foreach ($chunks as $regex) {
                    $sel = "hostname=\"{$host}\",{$labelKey}=~\"{$regex}\"";
                    $parts[] = $isRate ? "rate({$metric}{{$sel}}[{$rateWindow}])" : "{$metric}{{$sel}}";
                }

                return "sum(max by ({$labelKey}) (" . implode(' or ', $parts) . '))';
            };

            $inBranches = array_filter([
                $buildSum('ports_ifInOctets', 'ifName', $ifNameChunks, true),
                $buildSum('ports_ifInOctets', 'port_id', $idChunks, true),
                $buildSum('ports_INOCTETS', 'ifName', $ifNameChunks, true),
                $buildSum('ports_INOCTETS', 'port_id', $idChunks, true),
                $buildSum('ports_ifInOctets_rate', 'ifName', $ifNameChunks, false),
                $buildSum('ports_ifInOctets_rate', 'port_id', $idChunks, false),
            ]);
            $outBranches = array_filter([
                $buildSum('ports_ifOutOctets', 'ifName', $ifNameChunks, true),
                $buildSum('ports_ifOutOctets', 'port_id', $idChunks, true),
                $buildSum('ports_OUTOCTETS', 'ifName', $ifNameChunks, true),
                $buildSum('ports_OUTOCTETS', 'port_id', $idChunks, true),
                $buildSum('ports_ifOutOctets_rate', 'ifName', $ifNameChunks, false),
                $buildSum('ports_ifOutOctets_rate', 'port_id', $idChunks, false),
            ]);
            $inExpr = '(' . implode(' or ', $inBranches) . ') * 8';
            $outExpr = '(' . implode(' or ', $outBranches) . ') * -8';

            return [
                'title' => 'Total Traffic (VictoriaMetrics)',
                'unit' => 'bps',
                'auth_model' => $device,
                'queries' => [
                    ['label' => 'Inbound', 'color' => '#669900', 'promql' => $inExpr],
                    ['label' => 'Outbound', 'color' => '#5c5ca8', 'mirrored' => true, 'promql' => $outExpr],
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
                            'promql' => "max(processors_usage{hostname=\"{$pHost}\",processor_id=\"{$proc->processor_id}\"} or processors_usage{hostname=\"{$pHost}\",processor_type=\"{$pType}\",processor_index=\"{$pIdx}\"} or processor_usage{hostname=\"{$pHost}\",type=\"{$pType}\",index=\"{$pIdx}\"})",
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
                            'promql' => "max(mempool_perc{hostname=\"{$mHost}\",mempool_id=\"{$mp->mempool_id}\"}) or (max(mempool_used{{$sel}}) / clamp_min(max(mempool_used{{$sel}}) + max(mempool_free{{$sel}}), 1) * 100) or (max(mempool_used{{$legacySel}}) / clamp_min(max(mempool_used{{$legacySel}}) + max(mempool_free{{$legacySel}}), 1) * 100)",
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
            $hasSystem = $device->mempools()->where('mempool_class', 'system')->exists();
            $poolsQuery = $device->mempools()
                ->orderByRaw("CASE WHEN mempool_class = 'system' THEN 0 ELSE 1 END")
                ->orderBy('mempool_id');
            if ($hasSystem) {
                $poolsQuery->whereRaw("LOWER(COALESCE(mempool_class, '')) NOT IN ('cached', 'shared')");
            }
            $pools = $poolsQuery->limit(8)->get();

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
                    'promql' => "max(mempool_perc{hostname=\"{$host}\",mempool_id=\"{$mp->mempool_id}\"}) or (max(mempool_used{{$sel}}) / clamp_min(max(mempool_used{{$sel}}) + max(mempool_free{{$sel}}), 1) * 100) or (max(mempool_used{{$legacySel}}) / clamp_min(max(mempool_used{{$legacySel}}) + max(mempool_free{{$legacySel}}), 1) * 100)",
                ];
            }

            if ($queries === []) {
                $queries[] = [
                    'label' => 'Mem %',
                    'color' => '#cc0000',
                    'promql' => "avg(mempool_perc{hostname=\"{$host}\"}) or (sum(mempool_used{hostname=\"{$host}\"}) / clamp_min(sum(mempool_used{hostname=\"{$host}\"}) + sum(mempool_free{hostname=\"{$host}\"}), 1) * 100)",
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
                    ['label' => 'Availability', 'color' => '#663399', 'promql' => "availability_availability{hostname=\"{$host}\"}"],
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
                'auth_ability' => 'viewAll',
                'queries' => [
                    ['label' => 'Total Poll Time', 'color' => '#663399', 'promql' => 'sum(max by (hostname, module) ({__name__=~"poller[-_]perf_poller",module="ALL"})) or sum(max by (hostname) ({__name__=~"poller[-_]perf_poller",module=~"^$|_blank_"}))'],
                ],
            ];
        }

        if ($fullType === 'global_poller_modules_perf') {
            return [
                'title' => 'Global Poller Modules Performance (VictoriaMetrics)',
                'unit' => 's',
                'auth_ability' => 'viewAll',
                'queries' => [
                    ['label' => 'Module', 'color' => '#8b5cf6', 'promql' => 'sum by (module) (max by (hostname, module) ({__name__=~"poller[-_]perf_poller",module!~"^$|_blank_|ALL"}))'],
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

        if (in_array($fullType, ['device_diskio', 'device_diskio_ops', 'device_diskio_bits'], true) && $device instanceof Device && $host !== null) {
            $isBits = $fullType === 'device_diskio_bits';
            $inM = $isBits ? "rate(ucd_diskio_read{hostname=\"{$host}\"}[{$rateWindow}]) * 8" : "rate(ucd_diskio_reads{hostname=\"{$host}\"}[{$rateWindow}])";
            $outM = $isBits ? "rate(ucd_diskio_written{hostname=\"{$host}\"}[{$rateWindow}]) * -8" : "rate(ucd_diskio_writes{hostname=\"{$host}\"}[{$rateWindow}]) * -1";

            return [
                'title' => ($isBits ? 'Disk I/O Throughput' : 'Disk I/O Operations') . ' (VictoriaMetrics)',
                'unit' => $isBits ? 'bps' : 'ops/s',
                'auth_model' => $device,
                'queries' => [
                    ['label' => 'Read', 'color' => '#669900', 'promql' => "sum({$inM})"],
                    ['label' => 'Write', 'color' => '#5c5ca8', 'mirrored' => true, 'promql' => "sum({$outM})"],
                ],
            ];
        }

        if (in_array($fullType, ['diskio_ops', 'diskio_bits'], true) && ($params->id ?? 0) > 0) {
            $disk = DiskIo::with('device')->find($params->id);
            if ($disk instanceof DiskIo && $disk->device instanceof Device) {
                $dHost = self::escapePromLabel((string) $disk->device->hostname);
                $dDescr = self::escapePromLabel((string) $disk->diskio_descr);
                $isBits = $fullType === 'diskio_bits';
                $sel = "hostname=\"{$dHost}\",descr=\"{$dDescr}\"";
                $inM = $isBits ? "max(rate(ucd_diskio_read{{$sel}}[{$rateWindow}])) * 8" : "max(rate(ucd_diskio_reads{{$sel}}[{$rateWindow}]))";
                $outM = $isBits ? "max(rate(ucd_diskio_written{{$sel}}[{$rateWindow}])) * -8" : "max(rate(ucd_diskio_writes{{$sel}}[{$rateWindow}])) * -1";

                return [
                    'title' => ($disk->diskio_descr ?: 'Disk') . ($isBits ? ' I/O Throughput' : ' I/O Operations') . ' (VictoriaMetrics)',
                    'unit' => $isBits ? 'bps' : 'ops/s',
                    'auth_model' => $disk,
                    'queries' => [
                        ['label' => 'Read', 'color' => '#669900', 'promql' => $inM],
                        ['label' => 'Write', 'color' => '#5c5ca8', 'mirrored' => true, 'promql' => $outM],
                    ],
                ];
            }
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
                        'promql' => "max({__name__=~\"poller[-_]perf_poller\",hostname=\"{$host}\",module=\"ALL\"}) or max({__name__=~\"poller[-_]perf_poller\",hostname=\"{$host}\",module=~\"^$|_blank_\"}) or sum(max by (module) ({__name__=~\"poller[-_]perf_poller\",hostname=\"{$host}\",module!~\"^$|_blank_|ALL\"}))",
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
                    ['label' => 'Module', 'color' => '#8b5cf6', 'promql' => "max by (module) ({__name__=~\"poller[-_]perf_poller\",hostname=\"{$host}\",module!~\"^$|_blank_|ALL\"})"],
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
                    ['label' => 'Milliseconds', 'color' => '#663399', 'promql' => "avg({__name__=~\"icmp[-_]perf_avg\",hostname=\"{$host}\"}) or avg(icmp_sla_rtt_avg{hostname=\"{$host}\"} and (icmp_sla_up{hostname=\"{$host}\"} > 0))"],
                ],
            ];
        }

        if ($fullType === 'device_icmp_perf' && $device instanceof Device && $host !== null) {
            $lossPromql = "avg(icmp_sla_loss_pct{hostname=\"{$host}\"}) or avg({__name__=~\"icmp[-_]perf_loss\",hostname=\"{$host}\"}) or ((1 - (avg({__name__=~\"icmp[-_]perf_rcv\",hostname=\"{$host}\"}) / clamp_min(avg({__name__=~\"icmp[-_]perf_xmt\",hostname=\"{$host}\"}), 1))) * 100)";

            return [
                'title' => 'ICMP Performance (VictoriaMetrics)',
                'unit' => 'ms',
                'auth_model' => $device,
                'queries' => [
                    ['label' => 'RTT', 'color' => '#333b42', 'promql' => "avg({__name__=~\"icmp[-_]perf_avg\",hostname=\"{$host}\"}) or avg(icmp_sla_rtt_avg{hostname=\"{$host}\"} and (icmp_sla_up{hostname=\"{$host}\"} > 0))"],
                    ['label' => 'Loss', 'color' => '#cc2200', 'unit' => '%', 'promql' => $lossPromql],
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
            'device_airflow' => ['airflow', 'cfm', 'Airflow'],
            'device_charge' => ['charge', '%', 'Charge'],
            'device_delay' => ['delay', 's', 'Delay'],
            'device_ber' => ['ber', '', 'BER'],
            'device_state' => ['state', '', 'State'],
            'device_count' => ['count', '', 'Count'],
            'device_runtime' => ['runtime', 'Min', 'Runtime'],
            'device_loss' => ['loss', '%', 'Loss'],
            'device_quality_factor' => ['quality_factor', '', 'Quality Factor'],
        ];
        if (isset($deviceSensorUnits[$fullType]) && $device instanceof Device && $host !== null) {
            [$sCls, $sUnit, $sTitle] = $deviceSensorUnits[$fullType];
            $legacy = "max by (sensor_descr, sensor_index) (sensor_sensor{hostname=\"{$host}\",sensor_class=\"{$sCls}\"})";
            $canon = "max by (descr, index) (sensor_sensor{hostname=\"{$host}\",class=\"{$sCls}\"})";
            $ipmi = "max by (sensor_descr, sensor_index) (ipmi_sensor{hostname=\"{$host}\",sensor_class=\"{$sCls}\"})";
            $promql = "{$legacy} or ({$canon} unless on() {$legacy}) or ({$ipmi} unless on(sensor_descr, sensor_index) {$legacy})";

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
                    'frequency' => 'Hz',
                    'signal' => 'dBm',
                    'snr' => 'dB',
                    'airflow' => 'cfm',
                    'charge' => '%',
                    'delay' => 's',
                    'ber' => '',
                    'state' => '',
                    'count' => '',
                    'runtime' => 'Min',
                    'loss' => '%',
                    'quality_factor' => '',
                ];
                $clsRaw = (string) $sensor->sensor_class;
                $cls = self::escapePromLabel($clsRaw);
                $sensorUnit = $sensor->unit();
                $unit = ($sensorUnit !== '' && ! str_starts_with($sensorUnit, 'sensors.'))
                    ? $sensorUnit
                    : ($unitMap[$clsRaw] ?? '');
                $cToF = $clsRaw === 'temperature' && $unit === '°F';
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
                    "sensor_sensor{hostname=\"{$sHost}\",sensor_id=\"{$sensorId}\"}",
                ];
                if ($sDescr !== '') {
                    $parts[] = "ipmi_sensor{{$legacyDescrSel}}";
                    $parts[] = "sensor_sensor{{$legacyDescrSel}}";
                    $parts[] = "sensor_sensor{{$canonDescrSel}}";
                }

                $limitHigh = is_numeric($sensor->sensor_limit) ? (float) $sensor->sensor_limit : null;
                $limitLow = is_numeric($sensor->sensor_limit_low) ? (float) $sensor->sensor_limit_low : null;
                if ($cToF) {
                    $limitHigh = $limitHigh !== null ? ($limitHigh * 9.0 / 5.0) + 32.0 : null;
                    $limitLow = $limitLow !== null ? ($limitLow * 9.0 / 5.0) + 32.0 : null;
                }

                return [
                    'title' => $title,
                    'unit' => $unit,
                    'auth_model' => $sensor,
                    'limit_high' => $limitHigh,
                    'limit_low' => $limitLow,
                    'queries' => [
                        ['label' => trim((string) $sensor->sensor_descr) !== '' ? (string) $sensor->sensor_descr : ucfirst($clsRaw), 'color' => '#111827', 'c_to_f' => $cToF, 'promql' => 'max(' . implode(' or ', $parts) . ')'],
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
     * @param  array<int, array{label:string, color:string, points:array<int, array{0:float, 1:float}>, mirrored?:bool, unit?:string}>  $seriesList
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
        ?float $expectedStep = null,
    ): string {
        $bg = $dark ? '#121933' : '#ffffff';
        $fg = $dark ? '#e6ecff' : '#1e293b';
        $grid = $dark ? '#253159' : '#e2e8f0';

        // Filter non-finite points and sort each series chronologically once up front
        $normalizedSeries = [];
        $minT = PHP_FLOAT_MAX;
        $maxT = -PHP_FLOAT_MAX;
        $minV = PHP_FLOAT_MAX;
        $maxV = -PHP_FLOAT_MAX;
        foreach ($seriesList as $s) {
            $pts = [];
            foreach ($s['points'] as [$t, $v]) {
                $tf = (float) $t;
                $vf = (float) $v;
                if (! is_finite($tf) || ! is_finite($vf)) {
                    continue;
                }
                $pts[] = [$tf, $vf];
                if ($tf < $minT) {
                    $minT = $tf;
                }
                if ($tf > $maxT) {
                    $maxT = $tf;
                }
                if ($vf < $minV) {
                    $minV = $vf;
                }
                if ($vf > $maxV) {
                    $maxV = $vf;
                }
            }
            if (count($pts) > 1) {
                usort($pts, static fn (array $a, array $b): int => $a[0] <=> $b[0]);
            }
            $s['points'] = $pts;
            $normalizedSeries[] = $s;
        }
        $seriesList = $normalizedSeries;

        $hasHighLimit = $limitHigh !== null && is_finite($limitHigh);
        $hasLowLimit = $limitLow !== null && is_finite($limitLow);
        if ($minV === PHP_FLOAT_MAX) {
            $minV = 0.0;
            $maxV = 1.0;
        }
        if ($hasHighLimit) {
            $maxV = max($maxV, $limitHigh);
            $minV = min($minV, $limitHigh);
        }
        if ($hasLowLimit) {
            $minV = min($minV, $limitLow);
            $maxV = max($maxV, $limitLow);
        }
        // Keep zero baseline for non-negative non-threshold metrics, and 0-100%+ scale for percentage metrics
        if ($unit === '%' && $minV >= 0.0 && $maxV <= 110.0) {
            $minV = 0.0;
            $maxV = max(100.0, $maxV);
        } elseif (! $hasLowLimit && ! $hasHighLimit && $minV >= 0.0) {
            $minV = 0.0;
            if ($maxV > 0.0) {
                $maxV *= 1.15;
            }
        } elseif ($hasLowLimit || $hasHighLimit) {
            $pad = max(1e-6, ($maxV - $minV) * 0.02);
            $minV = ($hasLowLimit && $limitLow >= 0.0 && ($minV - $pad) < 0.0) ? 0.0 : ($minV - $pad);
            $maxV += $pad;
        }
        if (! $hasLowLimit && ! $hasHighLimit && $minV < 0.0 && $maxV < 0.0 && in_array($unit, ['bps', 'pps', 'err/s'], true)) {
            $maxV = 0.0;
        } elseif (! $hasLowLimit && ! $hasHighLimit && $minV < 0.0 && $maxV > 0.0 && in_array($unit, ['bps', 'pps'], true)) {
            $absMax = max(abs($minV), abs($maxV));
            $minV = -$absMax;
            $maxV = $absMax;
        }
        if ($maxV <= $minV) {
            $pad = max(1.0, abs($minV) * 0.1);
            $maxV = $minV + $pad;
        }
        if ($windowStart !== null && $windowEnd !== null && is_finite($windowStart) && is_finite($windowEnd) && $windowEnd > $windowStart) {
            $minT = $windowStart;
            $maxT = $windowEnd;
        }
        $spanV = $maxV - $minV;
        $spanT = ($maxT > $minT) ? ($maxT - $minT) : 1.0;
        $fillArea = in_array($unit, ['%', 'bps', 'pps', 'err/s', 's', 'ms', 'days'], true)
            && ($unit === 'bps' || count($seriesList) <= 2);

        $compact = $w < 224 || $h < 90;
        $hasLimits = $hasHighLimit || $hasLowLimit;
        $canShowPercentiles = $showPercentiles && isset($seriesList[0]['points']) && count($seriesList[0]['points']) >= 4;
        $maxLegendItems = 32;
        $legendSeriesCount = min($maxLegendItems, count($seriesList));
        $legendRows = 0;
        if ($showLegend && ! $compact) {
            $legendRows = $legendSeriesCount > 0 ? (1 + $legendSeriesCount) : 0;
            if ($canShowPercentiles) {
                $legendRows += 3;
            }
            if ($hasLimits) {
                $legendRows += 1;
            }
        }
        $padL = $compact ? 4 : 58;
        $padR = $compact ? 4 : 16;
        $padT = $compact ? 4 : ($showTitle ? 24 : 10);
        $axisPadB = $compact ? 4 : 20;
        $legendH = (! $compact && $showLegend && $legendRows > 0) ? ($legendRows * 13 + 8) : 0;
        // Keep plot area legible and expand SVG height for multi-row tabular legends (matching RRDtool)
        $minPlotH = ($compact || ! $showLegend) ? 12 : min(60, max(24, $h - $padT - $axisPadB));
        $plotH = max($minPlotH, $h - $padT - $axisPadB - ($legendSeriesCount <= 3 ? $legendH : 0));
        $svgH = $padT + $plotH + $axisPadB + $legendH;
        $plotW = max(16, $w - $padL - $padR);
        $clipId = 'vm-clip-' . bin2hex(random_bytes(4));

        $escTitle = self::xmlEscape($title);
        $svg = "<svg xmlns=\"http://www.w3.org/2000/svg\" width=\"{$w}\" height=\"{$svgH}\" viewBox=\"0 0 {$w} {$svgH}\">"
             . "<defs><clipPath id=\"{$clipId}\"><rect x=\"{$padL}\" y=\"{$padT}\" width=\"{$plotW}\" height=\"{$plotH}\"/></clipPath></defs>"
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
                $lbl = self::xmlEscape(self::formatCompact($val) . ($unit !== '' ? ' ' . $unit : ''));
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
                    $tsLbl = self::xmlEscape(date($timeFmt, (int) round($minT + $frac * $spanSecs)));
                    $anchor = $xi === 0 ? 'start' : ($xi === $xSteps ? 'end' : 'middle');
                    $svg .= sprintf('<text x="%.1f" y="%.1f" text-anchor="%s" font-family="sans-serif" font-size="9" fill="%s">%s</text>', $tx, $axisY, $anchor, $fg, $tsLbl);
                }
            }
        }

        $zeroYVal = ($minV < 0.0 && $maxV >= 0.0)
            ? $padT + (1.0 - ((0.0 - $minV) / $spanV)) * $plotH
            : ($padT + $plotH);
        $baseY = sprintf('%.1f', $zeroYVal);
        $svg .= "<g clip-path=\"url(#{$clipId})\">";
        if ($minV < 0.0 && $maxV >= 0.0) {
            $svg .= sprintf('<line x1="%d" y1="%.1f" x2="%d" y2="%.1f" stroke="%s" stroke-width="1"/>', $padL, $zeroYVal, $w - $padR, $zeroYVal, $fg);
        }
        if ($hasHighLimit) {
            $hy = $padT + (1.0 - (($limitHigh - $minV) / $spanV)) * $plotH;
            $svg .= sprintf('<line x1="%d" y1="%.1f" x2="%d" y2="%.1f" stroke="#dc2626" stroke-width="1.2" stroke-dasharray="4 3"/>', $padL, $hy, $w - $padR, $hy);
        }
        if ($hasLowLimit) {
            $ly = $padT + (1.0 - (($limitLow - $minV) / $spanV)) * $plotH;
            $svg .= sprintf('<line x1="%d" y1="%.1f" x2="%d" y2="%.1f" stroke="#1d4ed8" stroke-width="1.2" stroke-dasharray="4 3"/>', $padL, $ly, $w - $padR, $ly);
        }
        $gapThreshold = ($expectedStep !== null && is_finite($expectedStep) && $expectedStep > 0.0)
            ? (2.5 * $expectedStep)
            : null;
        foreach ($seriesList as $sIdx => $s) {
            $rawColor = ($dark && $s['color'] === '#111827') ? '#e6ecff' : $s['color'];
            $escColor = self::xmlEscape($rawColor);
            /** @var list<list<array{0:string, 1:string}>> $segments */
            $segments = [];
            $curSeg = [];
            $prevT = null;
            foreach ($s['points'] as [$t, $v]) {
                if ($gapThreshold !== null && $prevT !== null && ($t - $prevT) > $gapThreshold && $curSeg !== []) {
                    $segments[] = $curSeg;
                    $curSeg = [];
                }
                $x = $padL + (($t - $minT) / $spanT) * $plotW;
                $y = $padT + (1.0 - (($v - $minV) / $spanV)) * $plotH;
                $curSeg[] = [sprintf('%.1f', $x), sprintf('%.1f', $y)];
                $prevT = $t;
            }
            if ($curSeg !== []) {
                $segments[] = $curSeg;
            }
            $shouldFill = $fillArea && ($unit === 'bps' || $sIdx === 0);
            $fillOp = $unit === 'bps' ? '0.60' : ($unit === '%' ? '0.32' : '0.22');
            foreach ($segments as $coords) {
                if (count($coords) === 1) {
                    $svg .= "<circle cx=\"{$coords[0][0]}\" cy=\"{$coords[0][1]}\" r=\"2.5\" fill=\"{$escColor}\"/>";
                    continue;
                }
                $poly = implode(' ', array_map(static fn (array $p): string => $p[0] . ',' . $p[1], $coords));
                if ($shouldFill) {
                    $firstX = $coords[0][0];
                    $lastX = $coords[count($coords) - 1][0];
                    $areaPoly = "{$firstX},{$baseY} {$poly} {$lastX},{$baseY}";
                    $svg .= "<polygon fill=\"{$escColor}\" fill-opacity=\"{$fillOp}\" points=\"{$areaPoly}\"/>";
                }
                $svg .= "<polyline fill=\"none\" stroke=\"{$escColor}\" stroke-width=\"" . ($compact ? '1.4' : '1.8') . "\" points=\"{$poly}\"/>";
            }
        }

        $pctValues = [];
        if ($canShowPercentiles) {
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
        $svg .= '</g>';

        if (! $compact) {
            // Solid RRDtool-style X and Y axis borders
            $axisCol = $dark ? '#64748b' : '#555555';
            $svg .= sprintf('<line x1="%d" y1="%d" x2="%d" y2="%d" stroke="%s" stroke-width="1"/>', $padL, $padT, $padL, $padT + $plotH, $axisCol);
            $svg .= sprintf('<line x1="%d" y1="%d" x2="%d" y2="%d" stroke="%s" stroke-width="1"/>', $padL, $padT + $plotH, $w - $padR, $padT + $plotH, $axisCol);
        }

        if (! $compact && $showLegend) {
            // Vertical monospace tabular legend matching LibreNMS RRDtool (Now / Min / Max / Avg)
            $uSuf = $unit !== '' ? ' ' . $unit : '';
            $narrowLegend = $w < 360;
            $colStep = $w >= 480 ? 58 : 46;
            $colNow = max($padL + 110, min($w - $padR - ($colStep * 3), $padL + ($w >= 480 ? 175 : 135)));
            $colMin = $colNow + $colStep;
            $colMax = $colMin + $colStep;
            $colAvg = $colMax + $colStep;
            $curY = $padT + $plotH + 24;

            $rows = [];
            foreach ($seriesList as $s) {
                if ($s['points'] === []) {
                    continue;
                }
                $isMirrored = (bool) ($s['mirrored'] ?? false);
                $vals = array_map(static fn (array $p): float => $isMirrored ? abs($p[1]) : $p[1], $s['points']);
                $rows[] = [
                    's' => $s,
                    'now' => (float) end($vals),
                    'min' => min($vals),
                    'max' => max($vals),
                    'avg' => array_sum($vals) / count($vals),
                ];
            }
            if (count($rows) > 3) {
                usort($rows, static fn (array $a, array $b): int => $b['avg'] <=> $a['avg']);
            }

            if ($rows !== []) {
                $unitHdr = self::xmlEscape($unit);
                if ($narrowLegend) {
                    $svg .= sprintf(
                        '<text x="%d" y="%d" font-family="monospace" font-size="8.5" fill="%s">%s</text>'
                        . '<text x="%d" y="%d" text-anchor="end" font-family="monospace" font-size="8.5" fill="%s">Now</text>',
                        $padL,
                        $curY,
                        $fg,
                        $unitHdr,
                        $w - $padR,
                        $curY,
                        $fg,
                    );
                } else {
                    $svg .= sprintf(
                        '<text x="%d" y="%d" font-family="monospace" font-size="8.5" fill="%s">%s</text>'
                        . '<text x="%d" y="%d" text-anchor="end" font-family="monospace" font-size="8.5" fill="%s">Now</text>'
                        . '<text x="%d" y="%d" text-anchor="end" font-family="monospace" font-size="8.5" fill="%s">Min</text>'
                        . '<text x="%d" y="%d" text-anchor="end" font-family="monospace" font-size="8.5" fill="%s">Max</text>'
                        . '<text x="%d" y="%d" text-anchor="end" font-family="monospace" font-size="8.5" fill="%s">Avg</text>',
                        $padL,
                        $curY,
                        $fg,
                        $unitHdr,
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
                }
                $curY += 13;

                $maxLblChars = $narrowLegend ? 16 : ($w >= 480 ? 22 : 14);
                foreach (array_slice($rows, 0, $maxLegendItems) as $item) {
                    $s = $item['s'];
                    $rawColor = ($dark && $s['color'] === '#111827') ? '#e6ecff' : $s['color'];
                    $escColor = self::xmlEscape($rawColor);
                    $seriesUnit = (string) ($s['unit'] ?? '');
                    $displayLabel = ($seriesUnit !== '' && $seriesUnit !== $unit)
                        ? $s['label'] . ' (' . $seriesUnit . ')'
                        : $s['label'];
                    $escLbl = self::xmlEscape(mb_substr($displayLabel, 0, $maxLblChars));
                    $svg .= "<rect x=\"{$padL}\" y=\"" . ($curY - 7) . "\" width=\"8\" height=\"8\" rx=\"1\" fill=\"{$escColor}\"/>";
                    $svg .= '<text x="' . ($padL + 11) . "\" y=\"{$curY}\" font-family=\"monospace\" font-size=\"8.5\" fill=\"{$fg}\">{$escLbl}</text>";
                    if ($narrowLegend) {
                        $svg .= sprintf(
                            '<text x="%d" y="%d" text-anchor="end" font-family="monospace" font-size="8.5" fill="%s">%s</text>',
                            $w - $padR,
                            $curY,
                            $fg,
                            self::xmlEscape(self::formatCompact($item['now'])),
                        );
                    } else {
                        $svg .= sprintf(
                            '<text x="%d" y="%d" text-anchor="end" font-family="monospace" font-size="8.5" fill="%s">%s</text>'
                            . '<text x="%d" y="%d" text-anchor="end" font-family="monospace" font-size="8.5" fill="%s">%s</text>'
                            . '<text x="%d" y="%d" text-anchor="end" font-family="monospace" font-size="8.5" fill="%s">%s</text>'
                            . '<text x="%d" y="%d" text-anchor="end" font-family="monospace" font-size="8.5" fill="%s">%s</text>',
                            $colNow,
                            $curY,
                            $fg,
                            self::xmlEscape(self::formatCompact($item['now'])),
                            $colMin,
                            $curY,
                            $fg,
                            self::xmlEscape(self::formatCompact($item['min'])),
                            $colMax,
                            $curY,
                            $fg,
                            self::xmlEscape(self::formatCompact($item['max'])),
                            $colAvg,
                            $curY,
                            $fg,
                            self::xmlEscape(self::formatCompact($item['avg'])),
                        );
                    }
                    $curY += 13;
                }
            }

            foreach ($pctValues as [$pName, $pCol, $pVal]) {
                $escP = self::xmlEscape(sprintf('%-16s %s%s', $pName, self::formatCompact($pVal), $uSuf));
                $svg .= "<rect x=\"{$padL}\" y=\"" . ($curY - 7) . "\" width=\"8\" height=\"8\" rx=\"1\" fill=\"{$pCol}\"/>";
                $svg .= '<text x="' . ($padL + 11) . "\" y=\"{$curY}\" font-family=\"monospace\" font-size=\"8.5\" fill=\"{$fg}\">{$escP}</text>";
                $curY += 12;
            }

            if ($hasLimits) {
                $limX = $padL;
                if ($hasLowLimit) {
                    $txt = self::xmlEscape('low = ' . self::formatCompact($limitLow) . $uSuf);
                    $svg .= "<rect x=\"{$limX}\" y=\"" . ($curY - 7) . '" width="8" height="8" rx="1" fill="#1d4ed8"/>';
                    $svg .= '<text x="' . ($limX + 11) . "\" y=\"{$curY}\" font-family=\"monospace\" font-size=\"8.5\" fill=\"{$fg}\">{$txt}</text>";
                    $limX += 115;
                }
                if ($hasHighLimit) {
                    $txt = self::xmlEscape('high = ' . self::formatCompact($limitHigh) . $uSuf);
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

        foreach (['module', 'sensor_descr', 'descr', 'storage_descr', 'ifName', 'name', 'index'] as $key) {
            if (isset($metric[$key]) && $metric[$key] !== '') {
                return $metric[$key];
            }
        }

        return $fallback;
    }

    /**
     * Chunk regex-escaped label values into bounded alternation strings.
     *
     * @param  list<string>  $values
     * @return list<string>
     */
    private static function chunkRegexValues(array $values, int $maxItems, int $maxBytes): array
    {
        $chunks = [];
        $chunk = [];
        $len = 0;
        foreach ($values as $v) {
            $esc = VictoriaMetricsAnalytics::escapePromRegex($v);
            $add = ($chunk === [] ? 0 : 1) + strlen($esc);
            if ($chunk !== [] && (count($chunk) >= $maxItems || ($len + $add) > $maxBytes)) {
                $chunks[] = implode('|', $chunk);
                $chunk = [$esc];
                $len = strlen($esc);
            } else {
                $chunk[] = $esc;
                $len += $add;
            }
        }
        if ($chunk !== []) {
            $chunks[] = implode('|', $chunk);
        }

        return $chunks;
    }

    private static function xmlEscape(string $value): string
    {
        $clean = preg_replace('/[\x00-\x08\x0B\x0C\x0E-\x1F]/', '', $value) ?? '';

        return htmlspecialchars($clean, ENT_XML1 | ENT_QUOTES, 'UTF-8');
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
        if (! is_finite($v)) {
            return 'N/A';
        }
        $abs = abs($v);
        if ($abs < 1e-9) {
            return '0.0';
        }
        $sign = $v < 0 ? '-' : '';
        if ($abs >= 1_000_000_000_000) {
            return sprintf('%s%.1fT', $sign, $abs / 1_000_000_000_000);
        }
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
