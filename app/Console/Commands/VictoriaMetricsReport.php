<?php

declare(strict_types=1);

namespace App\Console\Commands;

use App\Console\LnmsCommand;
use LibreNMS\Util\VictoriaMetricsAnalytics;
use Symfony\Component\Console\Input\InputArgument;
use Symfony\Component\Console\Input\InputOption;

class VictoriaMetricsReport extends LnmsCommand
{
    protected $name = 'victoriametrics:report';

    protected $description = 'Run sub-second fleet-wide PromQL analytics reports (top-traffic, error-hotspots, worst-latency, packet-loss)';

    public function __construct()
    {
        parent::__construct();
        $this->addArgument('type', InputArgument::REQUIRED, 'Report type: top-traffic, error-hotspots, worst-latency, or packet-loss');
        $this->addOption('window', 'w', InputOption::VALUE_REQUIRED, 'Lookback window (e.g. 1h, 24h, 7d, 30d)', '24h');
        $this->addOption('limit', 'l', InputOption::VALUE_REQUIRED, 'Maximum rows to return', '25');
        $this->addOption('json', null, InputOption::VALUE_NONE, 'Output results as JSON');
    }

    public function handle(): int
    {
        $type = strtolower(trim((string) $this->argument('type')));
        $window = VictoriaMetricsAnalytics::sanitizeWindow((string) $this->option('window'));
        $limit = max(1, min(500, (int) $this->option('limit')));

        $rows = match ($type) {
            'top-traffic' => VictoriaMetricsAnalytics::topTraffic($window, $limit),
            'error-hotspots' => VictoriaMetricsAnalytics::errorHotspots($window, $limit),
            'worst-latency' => VictoriaMetricsAnalytics::worstLatency($window, $limit),
            'packet-loss' => VictoriaMetricsAnalytics::packetLossHotspots($window, $limit),
            default => null,
        };

        if ($rows === null) {
            $this->error("Unknown report type '{$type}'. Expected: top-traffic, error-hotspots, worst-latency, or packet-loss.");

            return self::INVALID;
        }

        $queryError = VictoriaMetricsAnalytics::lastError();
        if ($queryError !== null) {
            $this->error($queryError);

            return self::FAILURE;
        }

        if ((bool) $this->option('json')) {
            $this->line((string) json_encode([
                'report' => $type,
                'window' => $window,
                'count' => count($rows),
                'results' => $rows,
            ], JSON_PRETTY_PRINT));

            return self::SUCCESS;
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
