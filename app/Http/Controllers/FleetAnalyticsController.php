<?php

declare(strict_types=1);

namespace App\Http\Controllers;

use App\Facades\Permissions;
use App\Models\Device;
use App\Models\Port;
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
        $user = $request->user();
        abort_if($user === null, 403);
        $this->authorize('viewAny', Port::class);

        $queryString = static function (string $key, string $default) use ($request): string {
            $value = $request->query($key, $default);

            return is_string($value) ? $value : $default;
        };

        $tab = $queryString('tab', 'mapper');
        if (! in_array($tab, ['mapper', 'unused', 'reports', 'anomalies'], true)) {
            $tab = 'mapper';
        }

        $query = trim($queryString('q', ''));
        $rawDays = $request->query('days', '90');
        $daysInt = (is_string($rawDays) || is_int($rawDays)) ? filter_var(trim((string) $rawDays), FILTER_VALIDATE_INT) : false;
        $days = ($daysInt !== false && $daysInt >= 1) ? min(3650, $daysInt) : 90;

        $window = VictoriaMetricsAnalytics::sanitizeWindow($queryString('window', '24h'));
        $reportType = $queryString('report', 'top-traffic');
        if (! in_array($reportType, ['top-traffic', 'error-hotspots', 'worst-latency', 'packet-loss'], true)) {
            $reportType = 'top-traffic';
        }

        $anomalyType = $queryString('metric', 'traffic');
        if (! in_array($anomalyType, ['traffic', 'latency', 'cpu'], true)) {
            $anomalyType = 'traffic';
        }
        $baseline = VictoriaMetricsAnalytics::sanitizeWindow($queryString('baseline', '7d'));

        $rawZ = $request->query('z', '3.0');
        $zTrimmed = (is_string($rawZ) || is_int($rawZ) || is_float($rawZ)) ? trim((string) $rawZ) : '';
        $zVal = is_numeric($zTrimmed) ? (float) $zTrimmed : NAN;
        $zThreshold = (is_finite($zVal) && $zVal > 0.0) ? max(0.5, min(20.0, $zVal)) : 3.0;

        $rawLimit = $request->query('limit', '50');
        $limitInt = (is_string($rawLimit) || is_int($rawLimit)) ? filter_var(trim((string) $rawLimit), FILTER_VALIDATE_INT) : false;
        $limit = ($limitInt !== false && $limitInt >= 1) ? min(200, $limitInt) : 50;

        // Scope results to devices the authenticated user has permission to view
        $allowedDeviceIds = null;
        $allowedHostnames = null;
        if (! Permissions::canAccessAllDevices($user)) {
            $permitted = Device::hasAccess($user)->get(['device_id', 'hostname']);
            $allowedDeviceIds = $permitted->pluck('device_id')->map(static fn (mixed $id): int => (int) $id)->values()->all();
            $allowedHostnames = $permitted->pluck('hostname')->map(static fn (mixed $h): string => (string) $h)->values()->all();
        }

        $mapperResult = ['query_type' => 'empty', 'ports' => [], 'mac_history' => []];
        $unusedPorts = [];
        $uncertainPorts = [];
        $reportRows = [];
        $anomalyRows = [];
        $anomalyMeta = [
            'status' => 'ok',
            'current_series' => 0,
            'evaluated_series' => 0,
            'missing_baseline_series' => 0,
        ];
        $backendError = null;

        if ($tab === 'mapper' && $query !== '') {
            $mapperResult = PortActivityTracker::searchSwitchPorts($query, $limit, $allowedDeviceIds);
        } elseif ($tab === 'unused') {
            $unusedPorts = PortActivityTracker::unusedPorts($days, null, $limit, $allowedDeviceIds);
            $uncertainPorts = PortActivityTracker::uncertainPorts($days, null, $limit, $allowedDeviceIds);
        } elseif ($tab === 'reports') {
            if ($allowedHostnames === null || $allowedHostnames !== []) {
                $reportRows = match ($reportType) {
                    'error-hotspots' => VictoriaMetricsAnalytics::errorHotspots($window, $limit, $allowedHostnames),
                    'worst-latency' => VictoriaMetricsAnalytics::worstLatency($window, $limit, $allowedHostnames),
                    'packet-loss' => VictoriaMetricsAnalytics::packetLossHotspots($window, $limit, $allowedHostnames),
                    default => VictoriaMetricsAnalytics::topTraffic($window, $limit, $allowedHostnames),
                };
                $backendError = VictoriaMetricsAnalytics::lastError();
            }
        } elseif ($tab === 'anomalies' && class_exists(VictoriaMetricsAnomalyDetector::class)) {
            if ($allowedHostnames === null || $allowedHostnames !== []) {
                $anomalyRows = match ($anomalyType) {
                    'latency' => VictoriaMetricsAnomalyDetector::detectLatencyAnomalies($baseline, $zThreshold, $limit, $allowedHostnames),
                    'cpu' => VictoriaMetricsAnomalyDetector::detectCpuAnomalies($baseline, $zThreshold, $limit, $allowedHostnames),
                    default => VictoriaMetricsAnomalyDetector::detectTrafficAnomalies($baseline, $zThreshold, $limit, $allowedHostnames),
                };
                $backendError = VictoriaMetricsAnomalyDetector::lastError();
                $anomalyMeta = VictoriaMetricsAnomalyDetector::lastMeta();
            } else {
                $anomalyMeta = [
                    'status' => 'insufficient_data',
                    'current_series' => 0,
                    'evaluated_series' => 0,
                    'missing_baseline_series' => 0,
                ];
            }
        }

        $status = $backendError !== null
            ? 'error'
            : ($tab === 'anomalies' ? $anomalyMeta['status'] : 'ok');

        if ($request->query('format') === 'json') {
            $httpStatus = ($status === 'error' && $backendError !== null) ? 503 : 200;

            return response()->json([
                'tab' => $tab,
                'status' => $status,
                'error' => $backendError,
                'mapper' => $mapperResult,
                'unused' => $unusedPorts,
                'uncertain_unused' => $uncertainPorts,
                'reports' => $reportRows,
                'anomalies' => $anomalyRows,
                'anomaly_meta' => $anomalyMeta,
            ], $httpStatus);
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
            'uncertainPorts' => $uncertainPorts,
            'reportRows' => $reportRows,
            'anomalyRows' => $anomalyRows,
            'anomalyMeta' => $anomalyMeta,
        ]);
    }
}
