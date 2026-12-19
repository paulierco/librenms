<?php

declare(strict_types=1);

namespace App\Console\Commands;

use App\Console\LnmsCommand;
use LibreNMS\Util\VictoriaMetricsAnalytics;
use LibreNMS\Util\VictoriaMetricsAnomalyDetector;
use Symfony\Component\Console\Input\InputArgument;
use Symfony\Component\Console\Input\InputOption;

class VictoriaMetricsReport extends LnmsCommand
{
    protected $name = 'victoriametrics:report';

    protected $description = 'Run sub-second fleet-wide PromQL analytics & anomaly reports';

    public function __construct()
    {
        parent::__construct();
        $this->addArgument('type', InputArgument::REQUIRED, 'Report type: top-traffic, error-hotspots, worst-latency, packet-loss, anomalies-traffic, anomalies-latency, or anomalies-cpu');
        $this->addOption('window', 'w', InputOption::VALUE_REQUIRED, 'Lookback/baseline window (e.g. 1h, 24h, 7d, 30d)', '24h');
        $this->addOption('z', null, InputOption::VALUE_REQUIRED, 'Z-score threshold for anomaly reports', '3.0');
        $this->addOption('limit', 'l', InputOption::VALUE_REQUIRED, 'Maximum rows to return', '25');
        $this->addOption('json', null, InputOption::VALUE_NONE, 'Output results as JSON');
    }

    public function handle(): int
    {
        $type = strtolower(trim((string) $this->argument('type')));
        $rawWindow = trim((string) $this->option('window'));
        $windowSecs = VictoriaMetricsAnalytics::windowToSeconds($rawWindow);
        if ($windowSecs === null || $windowSecs <= 0 || $windowSecs > VictoriaMetricsAnalytics::MAX_WINDOW_SECONDS) {
            $this->error("Invalid --window '{$rawWindow}'. Expected a duration between 1s and 90d (e.g. 1h, 24h, 7d, 30d).");

            return self::INVALID;
        }
        $window = $rawWindow;

        $rawZ = (string) $this->option('z');
        if (! is_numeric($rawZ) || ! is_finite((float) $rawZ)) {
            $this->error("Invalid --z threshold '{$rawZ}'. Expected a finite number.");

            return self::INVALID;
        }
        $z = max(0.5, min(20.0, (float) $rawZ));
        $limit = max(1, min(500, (int) $this->option('limit')));

        $isAnomaly = str_starts_with($type, 'anomalies-');
        $rows = match ($type) {
            'top-traffic' => VictoriaMetricsAnalytics::topTraffic($window, $limit),
            'error-hotspots' => VictoriaMetricsAnalytics::errorHotspots($window, $limit),
            'worst-latency' => VictoriaMetricsAnalytics::worstLatency($window, $limit),
            'packet-loss' => VictoriaMetricsAnalytics::packetLossHotspots($window, $limit),
            'anomalies-traffic' => VictoriaMetricsAnomalyDetector::detectTrafficAnomalies($window, $z, $limit),
            'anomalies-latency' => VictoriaMetricsAnomalyDetector::detectLatencyAnomalies($window, $z, $limit),
            'anomalies-cpu' => VictoriaMetricsAnomalyDetector::detectCpuAnomalies($window, $z, $limit),
            default => null,
        };

        if ($rows === null) {
            $this->error("Unknown report type '{$type}'. Expected: top-traffic, error-hotspots, worst-latency, packet-loss, anomalies-traffic, anomalies-latency, or anomalies-cpu.");

            return self::INVALID;
        }

        $queryError = $isAnomaly
            ? VictoriaMetricsAnomalyDetector::lastError()
            : VictoriaMetricsAnalytics::lastError();
        if ($queryError !== null) {
            $this->error($queryError);

            return self::FAILURE;
        }

        $anomalyMeta = $isAnomaly ? VictoriaMetricsAnomalyDetector::lastMeta() : null;

        if ((bool) $this->option('json')) {
            $payload = [
                'report' => $type,
                'window' => $window,
                'count' => count($rows),
                'results' => $rows,
            ];
            if ($anomalyMeta !== null) {
                $payload['status'] = $anomalyMeta['status'];
                $payload['anomaly_meta'] = $anomalyMeta;
            }
            $encoded = json_encode($payload, JSON_PRETTY_PRINT | JSON_INVALID_UTF8_SUBSTITUTE);
            if ($encoded === false) {
                $this->error('Failed to encode JSON output: ' . json_last_error_msg());

                return self::FAILURE;
            }
            $this->line($encoded);

            return self::SUCCESS;
        }

        if ($anomalyMeta !== null && $anomalyMeta['status'] === 'insufficient_data') {
            $this->warn(sprintf(
                'Insufficient baseline data for %s (window=%s, current_series=%d, evaluated_series=%d, missing_baseline_series=%d).',
                $type,
                $window,
                $anomalyMeta['current_series'],
                $anomalyMeta['evaluated_series'],
                $anomalyMeta['missing_baseline_series'],
            ));
        }

        if ($rows === []) {
            $this->info("No data returned for {$type} (window={$window}).");

            return self::SUCCESS;
        }

        $headers = array_keys($rows[0]);
        $this->table($headers, $rows);

        return self::SUCCESS;
    }
}
