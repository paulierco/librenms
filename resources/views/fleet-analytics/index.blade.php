@extends('layouts.librenmsv1')

@section('title', __('Fleet Analytics & Switch Port Mapper'))

@section('content')
<div class="container-fluid">
    <div class="row">
        <div class="col-md-12">
            <h3 style="margin-top: 0;">
                <i class="fa fa-sitemap fa-fw" aria-hidden="true"></i> {{ __('Fleet Analytics & Switch Port Mapper') }}
            </h3>

            <ul class="nav nav-tabs" style="margin-bottom: 15px;">
                <li class="{{ $tab === 'mapper' ? 'active' : '' }}">
                    <a href="{{ route('fleet-analytics.index', ['tab' => 'mapper']) }}">
                        <i class="fa fa-search fa-fw"></i> {{ __('Switch Port Mapper') }}
                    </a>
                </li>
                <li class="{{ $tab === 'unused' ? 'active' : '' }}">
                    <a href="{{ route('fleet-analytics.index', ['tab' => 'unused', 'days' => $days]) }}">
                        <i class="fa fa-plug fa-fw"></i> {{ __('Unused Switch Ports') }}
                    </a>
                </li>
                <li class="{{ $tab === 'reports' ? 'active' : '' }}">
                    <a href="{{ route('fleet-analytics.index', ['tab' => 'reports', 'report' => $reportType, 'window' => $window]) }}">
                        <i class="fa fa-bar-chart fa-fw"></i> {{ __('VictoriaMetrics Reports') }}
                    </a>
                </li>
                <li class="{{ $tab === 'anomalies' ? 'active' : '' }}">
                    <a href="{{ route('fleet-analytics.index', ['tab' => 'anomalies', 'metric' => $anomalyType, 'baseline' => $baseline, 'z' => $zThreshold]) }}">
                        <i class="fa fa-bolt fa-fw"></i> {{ __('Baseline Anomalies') }}
                    </a>
                </li>
            </ul>

            @if(! empty($backendError))
                <div class="alert alert-warning">
                    <i class="fa fa-exclamation-triangle fa-fw"></i>
                    <strong>{{ __('Metrics backend unavailable:') }}</strong> {{ $backendError }}
                </div>
            @endif

            {{-- TAB 1: UNIFIED SWITCH PORT MAPPER --}}
            @if($tab === 'mapper')
                <div class="panel panel-default">
                    <div class="panel-heading"><strong>{{ __('Unified Search (IP, MAC, Switch, Port, or Alias)') }}</strong></div>
                    <div class="panel-body">
                        <form method="GET" action="{{ route('fleet-analytics.index') }}" class="form-inline" style="margin-bottom: 15px;">
                            <input type="hidden" name="tab" value="mapper">
                            <div class="form-group">
                                <input type="text" name="q" value="{{ $query }}" class="form-control" style="min-width: 340px;"
                                       placeholder="{{ __('e.g. 192.0.2.10, aa:bb:cc:dd:ee:ff, switch0-1, Gi1/0/5') }}" autofocus>
                            </div>
                            <button type="submit" class="btn btn-primary">
                                <i class="fa fa-search"></i> {{ __('Search') }}
                            </button>
                            @if($query !== '')
                                <a href="{{ route('fleet-analytics.index', ['tab' => 'mapper', 'q' => $query, 'limit' => $limit, 'format' => 'json']) }}"
                                   class="btn btn-default" target="_blank">JSON</a>
                            @endif
                        </form>

                        @if($query !== '')
                            <p class="text-muted">
                                {{ __('Detected query type:') }} <span class="label label-info">{{ strtoupper($mapperResult['query_type']) }}</span>
                                &mdash; {{ count($mapperResult['ports']) }} {{ __('matching port(s)') }}
                            </p>

                            <div class="table-responsive">
                                <table class="table table-striped table-hover table-condensed">
                                    <thead>
                                        <tr>
                                            <th>{{ __('Device') }}</th>
                                            <th>{{ __('Port') }}</th>
                                            <th>{{ __('Alias') }}</th>
                                            <th>{{ __('Status') }}</th>
                                            <th>{{ __('Speed') }}</th>
                                            <th>{{ __('VLAN') }}</th>
                                            <th>{{ __('MAC') }}</th>
                                            <th>{{ __('IP') }}</th>
                                            <th>{{ __('Last Active (UTC)') }}</th>
                                        </tr>
                                    </thead>
                                    <tbody>
                                        @forelse($mapperResult['ports'] as $p)
                                            <tr>
                                                <td><a href="{{ url('device/' . $p['device_id']) }}">{{ $p['hostname'] }}</a></td>
                                                <td><a href="{{ url('device/' . $p['device_id'] . '/tab=port/port=' . $p['port_id'] . '/') }}">{{ $p['ifName'] }}</a></td>
                                                <td>{{ $p['ifAlias'] }}</td>
                                                <td>
                                                    <span class="label label-{{ $p['oper_status'] === 'up' ? 'success' : 'danger' }}">{{ $p['oper_status'] }}</span>
                                                </td>
                                                <td>{{ $p['speed_mbps'] > 0 ? $p['speed_mbps'] . ' Mbps' : '—' }}</td>
                                                <td>{{ $p['vlan'] !== '' ? $p['vlan'] : '—' }}</td>
                                                <td><code>{{ $p['mac_address'] !== '' ? $p['mac_address'] : '—' }}</code></td>
                                                <td>{{ $p['ip_address'] !== '' ? $p['ip_address'] : '—' }}</td>
                                                <td>{{ $p['last_active'] }}</td>
                                            </tr>
                                        @empty
                                            <tr><td colspan="9" class="text-muted text-center">{{ __('No matching ports found.') }}</td></tr>
                                        @endforelse
                                    </tbody>
                                </table>
                            </div>

                            @if($mapperResult['mac_history'] !== [])
                                <h4>{{ __('Delta MAC-to-Port History') }}</h4>
                                <div class="table-responsive">
                                    <table class="table table-striped table-condensed">
                                        <thead>
                                            <tr>
                                                <th>{{ __('Device') }}</th>
                                                <th>{{ __('Port') }}</th>
                                                <th>{{ __('VLAN') }}</th>
                                                <th>{{ __('MAC') }}</th>
                                                <th>{{ __('First Seen (UTC)') }}</th>
                                                <th>{{ __('Last Seen (UTC)') }}</th>
                                                <th>{{ __('Active') }}</th>
                                            </tr>
                                        </thead>
                                        <tbody>
                                            @foreach($mapperResult['mac_history'] as $h)
                                                <tr>
                                                    <td>{{ $h['hostname'] }}</td>
                                                    <td>{{ $h['ifName'] }}</td>
                                                    <td>{{ $h['vlan_id'] }}</td>
                                                    <td><code>{{ $h['mac_address'] }}</code></td>
                                                    <td>{{ $h['first_seen'] }}</td>
                                                    <td>{{ $h['last_seen'] }}</td>
                                                    <td>
                                                        <span class="label label-{{ $h['active'] ? 'success' : 'default' }}">
                                                            {{ $h['active'] ? __('Active') : __('Historical') }}
                                                        </span>
                                                    </td>
                                                </tr>
                                            @endforeach
                                        </tbody>
                                    </table>
                                </div>
                            @endif
                        @else
                            <p class="text-muted">{{ __('Enter an IP address, MAC address, device hostname, port name, or description to trace switch ports instantly.') }}</p>
                        @endif
                    </div>
                </div>
            @endif

            {{-- TAB 2: UNUSED SWITCH PORTS --}}
            @if($tab === 'unused')
                <div class="panel panel-default">
                    <div class="panel-heading"><strong>{{ __('Unused Switch Ports Reclamation') }}</strong></div>
                    <div class="panel-body">
                        <form method="GET" action="{{ route('fleet-analytics.index') }}" class="form-inline" style="margin-bottom: 15px;">
                            <input type="hidden" name="tab" value="unused">
                            <div class="form-group">
                                <label for="unused-days">{{ __('Unused for at least:') }}</label>
                                <select id="unused-days" name="days" class="form-control">
                                    @php
                                        $dayPresets = [1, 7, 30, 60, 90, 180, 365];
                                        if (! in_array($days, $dayPresets, true)) {
                                            $dayPresets[] = $days;
                                            sort($dayPresets);
                                        }
                                    @endphp
                                    @foreach($dayPresets as $d)
                                        <option value="{{ $d }}" {{ $days === $d ? 'selected' : '' }}>{{ $d }} {{ __('days') }}</option>
                                    @endforeach
                                </select>
                            </div>
                            <button type="submit" class="btn btn-primary">{{ __('Filter') }}</button>
                            <a href="{{ route('fleet-analytics.index', ['tab' => 'unused', 'days' => $days, 'limit' => $limit, 'format' => 'json']) }}"
                               class="btn btn-default" target="_blank">JSON</a>
                        </form>

                        <div class="table-responsive">
                            <table class="table table-striped table-hover table-condensed">
                                <thead>
                                    <tr>
                                        <th>{{ __('Device') }}</th>
                                        <th>{{ __('Port') }}</th>
                                        <th>{{ __('Alias') }}</th>
                                        <th>{{ __('Status') }}</th>
                                        <th>{{ __('Last Observed (UTC)') }}</th>
                                        <th>{{ __('Unused Days') }}</th>
                                    </tr>
                                </thead>
                                <tbody>
                                    @forelse($unusedPorts as $u)
                                        <tr>
                                            <td><a href="{{ url('device/' . $u['device_id']) }}">{{ $u['hostname'] }}</a></td>
                                            <td><a href="{{ url('device/' . $u['device_id'] . '/tab=port/port=' . $u['port_id'] . '/') }}">{{ $u['ifName'] }}</a></td>
                                            <td>{{ $u['ifAlias'] }}</td>
                                            <td><span class="label label-danger">{{ $u['last_oper_status'] }}</span></td>
                                            <td>{{ ! empty($u['last_observed_at']) ? gmdate('Y-m-d H:i', (int) $u['last_observed_at']) : '—' }}</td>
                                            <td><strong>{{ $u['unused_days'] }}</strong></td>
                                        </tr>
                                    @empty
                                        <tr><td colspan="6" class="text-muted text-center">{{ __('No confirmed unused ports for >= :days days.', ['days' => $days]) }}</td></tr>
                                    @endforelse
                                </tbody>
                            </table>
                        </div>

                        @if(! empty($uncertainPorts))
                            <div class="alert alert-info" style="margin-top: 20px; margin-bottom: 10px;">
                                <i class="fa fa-info-circle fa-fw"></i>
                                <strong>{{ __('Excluded / Uncertain Coverage (:count):', ['count' => count($uncertainPorts)]) }}</strong>
                                {{ __('These ports met the age threshold but were excluded from reclamation recommendations because the device is offline, polling observations are stale, or the interface status is unknown.') }}
                            </div>
                            <div class="table-responsive">
                                <table class="table table-striped table-hover table-condensed">
                                    <thead>
                                        <tr>
                                            <th>{{ __('Device') }}</th>
                                            <th>{{ __('Port') }}</th>
                                            <th>{{ __('Reason') }}</th>
                                            <th>{{ __('Recorded / Current Status') }}</th>
                                            <th>{{ __('Last Observed (UTC)') }}</th>
                                            <th>{{ __('Age (Days)') }}</th>
                                        </tr>
                                    </thead>
                                    <tbody>
                                        @foreach($uncertainPorts as $uc)
                                            <tr>
                                                <td><a href="{{ url('device/' . $uc['device_id']) }}">{{ $uc['hostname'] }}</a></td>
                                                <td><a href="{{ url('device/' . $uc['device_id'] . '/tab=port/port=' . $uc['port_id'] . '/') }}">{{ $uc['ifName'] }}</a></td>
                                                <td><span class="label label-warning">{{ $uc['reason'] }}</span></td>
                                                <td>{{ $uc['last_oper_status'] }} / {{ $uc['current_oper_status'] }}</td>
                                                <td>{{ ! empty($uc['last_observed_at']) ? gmdate('Y-m-d H:i', (int) $uc['last_observed_at']) : '—' }}</td>
                                                <td>{{ $uc['unused_days'] }}</td>
                                            </tr>
                                        @endforeach
                                    </tbody>
                                </table>
                            </div>
                        @endif
                    </div>
                </div>
            @endif

            {{-- TAB 3: VICTORIAMETRICS FLEET REPORTS --}}
            @if($tab === 'reports')
                <div class="panel panel-default">
                    <div class="panel-heading"><strong>{{ __('Sub-Second PromQL Fleet Reports') }}</strong></div>
                    <div class="panel-body">
                        <form method="GET" action="{{ route('fleet-analytics.index') }}" class="form-inline" style="margin-bottom: 15px;">
                            <input type="hidden" name="tab" value="reports">
                            <div class="form-group">
                                <select name="report" class="form-control">
                                    <option value="top-traffic" {{ $reportType === 'top-traffic' ? 'selected' : '' }}>{{ __('Top Traffic Links') }}</option>
                                    <option value="error-hotspots" {{ $reportType === 'error-hotspots' ? 'selected' : '' }}>{{ __('Error & Discard Hotspots') }}</option>
                                    <option value="worst-latency" {{ $reportType === 'worst-latency' ? 'selected' : '' }}>{{ __('Worst ICMP Latency') }}</option>
                                    <option value="packet-loss" {{ $reportType === 'packet-loss' ? 'selected' : '' }}>{{ __('ICMP Packet Loss Hotspots') }}</option>
                                </select>
                            </div>
                            <div class="form-group">
                                <select name="window" class="form-control">
                                    @php
                                        $windowPresets = ['1h', '6h', '24h', '7d', '30d'];
                                        if (! in_array($window, $windowPresets, true)) {
                                            $windowPresets[] = $window;
                                        }
                                    @endphp
                                    @foreach($windowPresets as $w)
                                        <option value="{{ $w }}" {{ $window === $w ? 'selected' : '' }}>{{ $w }}</option>
                                    @endforeach
                                </select>
                            </div>
                            <button type="submit" class="btn btn-primary">{{ __('Run Report') }}</button>
                            <a href="{{ route('fleet-analytics.index', ['tab' => 'reports', 'report' => $reportType, 'window' => $window, 'limit' => $limit, 'format' => 'json']) }}"
                               class="btn btn-default" target="_blank">JSON</a>
                        </form>

                        <div class="table-responsive">
                            <table class="table table-striped table-hover table-condensed">
                                <thead>
                                    <tr>
                                        <th>#</th>
                                        <th>{{ __('Device') }}</th>
                                        <th>{{ __('Interface / Target') }}</th>
                                        <th>{{ __('Value') }}</th>
                                    </tr>
                                </thead>
                                <tbody>
                                    @forelse($reportRows as $idx => $r)
                                        @php
                                            $val = (float) $r['value'];
                                            $unit = (string) $r['unit'];
                                            if ($unit === 'bps') {
                                                if ($val >= 1_000_000_000) {
                                                    $formatted = number_format($val / 1_000_000_000, 2) . ' Gbps';
                                                } elseif ($val >= 1_000_000) {
                                                    $formatted = number_format($val / 1_000_000, 2) . ' Mbps';
                                                } elseif ($val >= 1_000) {
                                                    $formatted = number_format($val / 1_000, 2) . ' kbps';
                                                } else {
                                                    $formatted = number_format($val, 0) . ' bps';
                                                }
                                            } else {
                                                $formatted = number_format($val, 2) . ' ' . $unit;
                                            }
                                        @endphp
                                        <tr>
                                            <td>{{ $idx + 1 }}</td>
                                            <td>{{ $r['hostname'] }}</td>
                                            <td>{{ $r['ifName'] ?? ($r['target'] ?? '—') }}</td>
                                            <td><strong>{{ $formatted }}</strong></td>
                                        </tr>
                                    @empty
                                        <tr><td colspan="4" class="text-muted text-center">{{ __('No VictoriaMetrics data returned for this report window.') }}</td></tr>
                                    @endforelse
                                </tbody>
                            </table>
                        </div>
                    </div>
                </div>
            @endif

            {{-- TAB 4: DYNAMIC BASELINE ANOMALIES --}}
            @if($tab === 'anomalies')
                <div class="panel panel-default">
                    <div class="panel-heading"><strong>{{ __('Dynamic Baseline Anomaly Detection (Rolling Z-Score)') }}</strong></div>
                    <div class="panel-body">
                        <form method="GET" action="{{ route('fleet-analytics.index') }}" class="form-inline" style="margin-bottom: 15px;">
                            <input type="hidden" name="tab" value="anomalies">
                            <div class="form-group">
                                <select name="metric" class="form-control">
                                    <option value="traffic" {{ $anomalyType === 'traffic' ? 'selected' : '' }}>{{ __('Interface Traffic') }}</option>
                                    <option value="latency" {{ $anomalyType === 'latency' ? 'selected' : '' }}>{{ __('ICMP Latency') }}</option>
                                    <option value="cpu" {{ $anomalyType === 'cpu' ? 'selected' : '' }}>{{ __('Processor Utilization') }}</option>
                                </select>
                            </div>
                            <div class="form-group">
                                <label>{{ __('Baseline:') }}</label>
                                <select name="baseline" class="form-control">
                                    @php
                                        $baselinePresets = ['24h', '3d', '7d', '14d', '30d'];
                                        if (! in_array($baseline, $baselinePresets, true)) {
                                            $baselinePresets[] = $baseline;
                                        }
                                    @endphp
                                    @foreach($baselinePresets as $bw)
                                        <option value="{{ $bw }}" {{ $baseline === $bw ? 'selected' : '' }}>{{ $bw }}</option>
                                    @endforeach
                                </select>
                            </div>
                            <div class="form-group">
                                <label>{{ __('Threshold (σ):') }}</label>
                                <select name="z" class="form-control">
                                    @php
                                        $zPresets = [2.0, 2.5, 3.0, 4.0, 5.0];
                                        $hasCustomZ = true;
                                        foreach ($zPresets as $zp) {
                                            if (abs($zThreshold - $zp) < 0.01) {
                                                $hasCustomZ = false;
                                                break;
                                            }
                                        }
                                        if ($hasCustomZ) {
                                            $zPresets[] = round($zThreshold, 2);
                                            sort($zPresets);
                                        }
                                    @endphp
                                    @foreach($zPresets as $zv)
                                        <option value="{{ $zv }}" {{ abs($zThreshold - $zv) < 0.01 ? 'selected' : '' }}>{{ $zv }}σ</option>
                                    @endforeach
                                </select>
                            </div>
                            <button type="submit" class="btn btn-primary">{{ __('Detect Anomalies') }}</button>
                            <a href="{{ route('fleet-analytics.index', ['tab' => 'anomalies', 'metric' => $anomalyType, 'baseline' => $baseline, 'z' => $zThreshold, 'limit' => $limit, 'format' => 'json']) }}"
                               class="btn btn-default" target="_blank">JSON</a>
                        </form>

                        @if(empty($backendError) && ($anomalyMeta['evaluated_series'] ?? 0) > 0)
                            <p class="text-muted" style="margin-bottom: 10px;">
                                {{ __('Evaluated :evaluated series against the :baseline baseline', ['evaluated' => $anomalyMeta['evaluated_series'], 'baseline' => $baseline]) }}
                                @if(($anomalyMeta['missing_baseline_series'] ?? 0) > 0)
                                    ({{ __(':missing skipped without baseline history', ['missing' => $anomalyMeta['missing_baseline_series']]) }})
                                @endif
                            </p>
                        @endif

                        <div class="table-responsive">
                            <table class="table table-striped table-hover table-condensed">
                                <thead>
                                    <tr>
                                        <th>{{ __('Device') }}</th>
                                        <th>{{ __('Entity') }}</th>
                                        <th>{{ __('Direction') }}</th>
                                        <th>{{ __('Current (10m)') }}</th>
                                        <th>{{ __('Baseline Avg') }}</th>
                                        <th>{{ __('Z-Score') }}</th>
                                    </tr>
                                </thead>
                                <tbody>
                                    @php
                                        $formatMetricValue = static function (float $val, string $unit): string {
                                            if ($unit === 'bps') {
                                                if ($val >= 1_000_000_000) {
                                                    return number_format($val / 1_000_000_000, 2) . ' Gbps';
                                                }
                                                if ($val >= 1_000_000) {
                                                    return number_format($val / 1_000_000, 2) . ' Mbps';
                                                }
                                                if ($val >= 1_000) {
                                                    return number_format($val / 1_000, 2) . ' kbps';
                                                }

                                                return number_format($val, 0) . ' bps';
                                            }

                                            return number_format($val, 2) . ' ' . $unit;
                                        };
                                    @endphp
                                    @forelse($anomalyRows as $a)
                                        <tr>
                                            <td>{{ $a['hostname'] }}</td>
                                            <td>{{ $a['entity'] }}</td>
                                            <td>
                                                <span class="label label-{{ $a['direction'] === 'spike' ? 'danger' : 'warning' }}">
                                                    {{ strtoupper($a['direction']) }}
                                                </span>
                                            </td>
                                            <td>{{ $formatMetricValue((float) $a['current'], (string) $a['unit']) }}</td>
                                            <td>{{ $formatMetricValue((float) $a['baseline_avg'], (string) $a['unit']) }}</td>
                                            <td><strong>{{ $a['z_score'] > 0 ? '+' : '' }}{{ $a['z_score'] }}σ</strong></td>
                                        </tr>
                                    @empty
                                        @if(! empty($backendError))
                                            <tr><td colspan="6" class="text-warning text-center">{{ __('Anomaly detection did not complete because the metrics backend is unavailable.') }}</td></tr>
                                        @elseif(($anomalyMeta['status'] ?? 'ok') === 'insufficient_data')
                                            <tr><td colspan="6" class="text-warning text-center">{{ __('Insufficient baseline data to evaluate anomalies over the :b baseline (:current current series, :missing missing baseline).', ['b' => $baseline, 'current' => $anomalyMeta['current_series'] ?? 0, 'missing' => $anomalyMeta['missing_baseline_series'] ?? 0]) }}</td></tr>
                                        @else
                                            <tr><td colspan="6" class="text-muted text-center">{{ __('No anomalies exceeding :zσ across :n evaluated series over the :b baseline.', ['z' => $zThreshold, 'n' => $anomalyMeta['evaluated_series'] ?? 0, 'b' => $baseline]) }}</td></tr>
                                        @endif
                                    @endforelse
                                </tbody>
                            </table>
                        </div>
                    </div>
                </div>
            @endif
        </div>
    </div>
</div>
@endsection
