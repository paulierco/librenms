<?php

declare(strict_types=1);

namespace App\Console\Commands;

use App\Console\LnmsCommand;
use LibreNMS\Util\PortActivityTracker;
use Symfony\Component\Console\Input\InputOption;

class UnusedPortsReport extends LnmsCommand
{
    protected $name = 'ports:unused';

    protected $description = 'Report unused switch ports (down with no traffic for N days) or query delta MAC-to-port history';

    public function __construct()
    {
        parent::__construct();
        $this->addOption('days', 'd', InputOption::VALUE_REQUIRED, 'Minimum consecutive unused days', '90');
        $this->addOption('device', null, InputOption::VALUE_REQUIRED, 'Filter by device_id');
        $this->addOption('mac', null, InputOption::VALUE_REQUIRED, 'Look up historical switch-port intervals for a MAC address');
        $this->addOption('limit', 'l', InputOption::VALUE_REQUIRED, 'Maximum rows to return', '200');
        $this->addOption('json', null, InputOption::VALUE_NONE, 'Output results as JSON');
    }

    public function handle(): int
    {
        $limit = max(1, (int) $this->option('limit'));
        $deviceOpt = $this->option('device');
        $deviceId = null;
        if ($deviceOpt !== null && trim((string) $deviceOpt) !== '') {
            $rawDev = trim((string) $deviceOpt);
            if (! ctype_digit($rawDev) || (int) $rawDev <= 0) {
                $this->error("Invalid --device value '{$rawDev}'. Expected a positive integer device_id.");

                return self::INVALID;
            }
            $deviceId = (int) $rawDev;
        }

        $mac = trim((string) ($this->option('mac') ?? ''));

        if ($mac !== '') {
            $rows = PortActivityTracker::findMacHistory($mac, $limit, $deviceId !== null ? [$deviceId] : null);
            if ((bool) $this->option('json')) {
                $this->line((string) json_encode($rows, JSON_PRETTY_PRINT));

                return self::SUCCESS;
            }
            if ($rows === []) {
                $this->info("No MAC history found for {$mac}.");

                return self::SUCCESS;
            }
            $this->table(array_keys($rows[0]), array_map(static fn (array $r): array => [
                ...$r,
                'active' => $r['active'] ? 'yes' : 'no',
            ], $rows));

            return self::SUCCESS;
        }

        $rawDays = trim((string) ($this->option('days') ?? '90'));
        if (! ctype_digit($rawDays) || (int) $rawDays <= 0) {
            $this->error("Invalid --days value '{$rawDays}'. Expected a positive integer.");

            return self::INVALID;
        }
        $days = (int) $rawDays;
        $rows = PortActivityTracker::unusedPorts($days, $deviceId, $limit);

        if ((bool) $this->option('json')) {
            $this->line((string) json_encode($rows, JSON_PRETTY_PRINT));

            return self::SUCCESS;
        }

        if ($rows === []) {
            $this->info("No ports unused for >= {$days} days.");

            return self::SUCCESS;
        }

        $this->table(
            ['Device', 'Port', 'Alias', 'Status', 'Unused Days'],
            array_map(static fn (array $r): array => [
                $r['hostname'],
                $r['ifName'],
                $r['ifAlias'],
                $r['last_oper_status'],
                $r['unused_days'],
            ], $rows)
        );

        return self::SUCCESS;
    }
}
