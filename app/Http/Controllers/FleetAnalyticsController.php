<?php

declare(strict_types=1);

namespace App\Http\Controllers;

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

        $mapperResult = ['query_type' => 'empty', 'ports' => [], 'mac_history' => []];
        $unusedPorts = [];
        $reportRows = [];
        $anomalyRows = [];

        if ($tab === 'mapper' && $query !== '') {
            $mapperResult = PortActivityTracker::searchSwitchPorts($query, $limit);
        } elseif ($tab === 'unused') {
            $unusedPorts = PortActivityTracker::unusedPorts($days, null, $limit);
        } elseif ($tab === 'reports') {
            $reportRows = match ($reportType) {
                'error-hotspots' => VictoriaMetricsAnalytics::errorHotspots($window, $limit),
                'worst-latency' => VictoriaMetricsAnalytics::worstLatency($window, $limit),
                'packet-loss' => VictoriaMetricsAnalytics::packetLossHotspots($window, $limit),
                default => VictoriaMetricsAnalytics::topTraffic($window, $limit),
            };
        } elseif ($tab === 'anomalies' && class_exists(VictoriaMetricsAnomalyDetector::class)) {
            $anomalyRows = match ($anomalyType) {
                'latency' => VictoriaMetricsAnomalyDetector::detectLatencyAnomalies($baseline, $zThreshold, $limit),
                'cpu' => VictoriaMetricsAnomalyDetector::detectCpuAnomalies($baseline, $zThreshold, $limit),
                default => VictoriaMetricsAnomalyDetector::detectTrafficAnomalies($baseline, $zThreshold, $limit),
            };
        }

        if ($request->query('format') === 'json') {
            return response()->json([
                'tab' => $tab,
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
            'mapperResult' => $mapperResult,
            'unusedPorts' => $unusedPorts,
            'reportRows' => $reportRows,
            'anomalyRows' => $anomalyRows,
        ]);
    }
}
