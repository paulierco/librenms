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
        $this->addOption('include-uncertain', null, InputOption::VALUE_NONE, 'Also list ports excluded due to offline devices, stale observations, or unknown status');
        $this->addOption('json', null, InputOption::VALUE_NONE, 'Output results as JSON');
    }

    public function handle(): int
    {
        $rawLimit = trim((string) ($this->option('limit') ?? '200'));
        if (! ctype_digit($rawLimit) || (int) $rawLimit <= 0) {
            $this->error("Invalid --limit value '{$rawLimit}'. Expected a positive integer.");

            return self::INVALID;
        }
        $limit = (int) $rawLimit;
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
            $normalizedMac = PortActivityTracker::normalizeMac($mac);
            if ($normalizedMac === '') {
                $this->error("Invalid --mac value '{$mac}'. Expected a valid IEEE 802 MAC address.");

                return self::INVALID;
            }
            $rows = PortActivityTracker::findMacHistory($normalizedMac, $limit, $deviceId !== null ? [$deviceId] : null);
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
        $includeUncertain = (bool) $this->option('include-uncertain');
        $rows = PortActivityTracker::unusedPorts($days, $deviceId, $limit);
        $uncertain = $includeUncertain ? PortActivityTracker::uncertainPorts($days, $deviceId, $limit) : [];

        if ((bool) $this->option('json')) {
            $payload = $includeUncertain
                ? ['unused' => $rows, 'uncertain' => $uncertain]
                : $rows;
            $this->line((string) json_encode($payload, JSON_PRETTY_PRINT));

            return self::SUCCESS;
        }

        if ($rows === []) {
            $this->info("No confirmed continuously monitored ports unused for >= {$days} days.");
        } else {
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
        }

        if ($includeUncertain && $uncertain !== []) {
            $this->warn(sprintf('Excluded %d uncertain port(s) lacking recent confirmed-down evidence:', count($uncertain)));
            $this->table(
                ['Device', 'Port', 'Status', 'Current Status', 'Reason', 'Age Days'],
                array_map(static fn (array $u): array => [
                    $u['hostname'],
                    $u['ifName'],
                    $u['last_oper_status'],
                    $u['current_oper_status'],
                    $u['reason'],
                    $u['unused_days'],
                ], $uncertain)
            );
        }

        return self::SUCCESS;
    }
}
