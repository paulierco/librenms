<?php

declare(strict_types=1);

namespace App\Http\Controllers;

use App\Models\Device;
use Illuminate\Http\JsonResponse;
use Illuminate\Http\Request;
use Illuminate\View\View;
use LibreNMS\Util\PortActivityTracker;
use LibreNMS\Util\VictoriaMetricsAnalytics;
use LibreNMS\Util\VictoriaMetricsAnomalyDetector;

class FleetAnalyticsController extends Controller
{
    public function index(Request $request): View|JsonResponse
    {
        $tab = (string) $request->query('tab', 'mapper');
        if (! in_array($tab, ['mapper', 'unused', 'reports', 'anomalies'], true)) {
            $tab = 'mapper';
        }

        $query = trim((string) $request->query('q', ''));
        $days = max(1, min(3650, (int) $request->query('days', '90')));
        $window = VictoriaMetricsAnalytics::sanitizeWindow((string) $request->query('window', '24h'));
        $reportType = (string) $request->query('report', 'top-traffic');
        if (! in_array($reportType, ['top-traffic', 'error-hotspots', 'worst-latency', 'packet-loss'], true)) {
            $reportType = 'top-traffic';
        }

        $anomalyType = (string) $request->query('metric', 'traffic');
        if (! in_array($anomalyType, ['traffic', 'latency', 'cpu'], true)) {
            $anomalyType = 'traffic';
        }
        $baseline = VictoriaMetricsAnalytics::sanitizeWindow((string) $request->query('baseline', '7d'));
        $zThreshold = max(0.5, min(20.0, (float) $request->query('z', '3.0')));
        $limit = max(1, min(200, (int) $request->query('limit', '50')));

        // Scope results to devices the authenticated user has permission to view
        $user = $request->user();
        $allowedDeviceIds = null;
        $allowedHostnames = null;
        if ($user !== null && ! $user->can('global-read')) {
            $permitted = Device::hasAccess($user)->get(['device_id', 'hostname']);
            $allowedDeviceIds = $permitted->pluck('device_id')->map(static fn (mixed $id): int => (int) $id)->values()->all();
            $allowedHostnames = array_fill_keys(
                $permitted->pluck('hostname')->map(static fn (mixed $h): string => (string) $h)->all(),
                true
            );
        }

        $mapperResult = ['query_type' => 'empty', 'ports' => [], 'mac_history' => []];
        $unusedPorts = [];
        $reportRows = [];
        $anomalyRows = [];
        $backendError = null;

        if ($tab === 'mapper' && $query !== '') {
            $mapperResult = PortActivityTracker::searchSwitchPorts($query, $limit, $allowedDeviceIds);
        } elseif ($tab === 'unused') {
            $unusedPorts = PortActivityTracker::unusedPorts($days, null, $limit, $allowedDeviceIds);
        } elseif ($tab === 'reports') {
            $fetchLimit = $allowedHostnames !== null ? min(500, $limit * 4) : $limit;
            $reportRows = match ($reportType) {
                'error-hotspots' => VictoriaMetricsAnalytics::errorHotspots($window, $fetchLimit),
                'worst-latency' => VictoriaMetricsAnalytics::worstLatency($window, $fetchLimit),
                'packet-loss' => VictoriaMetricsAnalytics::packetLossHotspots($window, $fetchLimit),
                default => VictoriaMetricsAnalytics::topTraffic($window, $fetchLimit),
            };
            $backendError = VictoriaMetricsAnalytics::lastError();
            if ($allowedHostnames !== null) {
                $reportRows = array_slice(
                    array_values(array_filter($reportRows, static fn (array $r): bool => isset($allowedHostnames[$r['hostname']]))),
                    0,
                    $limit
                );
            }
        } elseif ($tab === 'anomalies' && class_exists(VictoriaMetricsAnomalyDetector::class)) {
            $fetchLimit = $allowedHostnames !== null ? min(500, $limit * 4) : $limit;
            $anomalyRows = match ($anomalyType) {
                'latency' => VictoriaMetricsAnomalyDetector::detectLatencyAnomalies($baseline, $zThreshold, $fetchLimit),
                'cpu' => VictoriaMetricsAnomalyDetector::detectCpuAnomalies($baseline, $zThreshold, $fetchLimit),
                default => VictoriaMetricsAnomalyDetector::detectTrafficAnomalies($baseline, $zThreshold, $fetchLimit),
            };
            $backendError = VictoriaMetricsAnomalyDetector::lastError();
            if ($allowedHostnames !== null) {
                $anomalyRows = array_slice(
                    array_values(array_filter($anomalyRows, static fn (array $r): bool => isset($allowedHostnames[$r['hostname']]))),
                    0,
                    $limit
                );
            }
        }

        if ($request->query('format') === 'json') {
            return response()->json([
                'tab' => $tab,
                'status' => $backendError !== null ? 'error' : 'ok',
                'error' => $backendError,
                'mapper' => $mapperResult,
                'unused' => $unusedPorts,
                'reports' => $reportRows,
                'anomalies' => $anomalyRows,
            ]);
        }

        return view('fleet-analytics.index', [
            'tab' => $tab,
            'query' => $query,
            'days' => $days,
            'window' => $window,
            'reportType' => $reportType,
            'anomalyType' => $anomalyType,
            'baseline' => $baseline,
            'zThreshold' => $zThreshold,
            'limit' => $limit,
            'backendError' => $backendError,
            'mapperResult' => $mapperResult,
            'unusedPorts' => $unusedPorts,
            'reportRows' => $reportRows,
            'anomalyRows' => $anomalyRows,
        ]);
    }
}
