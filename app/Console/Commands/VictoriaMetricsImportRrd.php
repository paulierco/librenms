<?php

declare(strict_types=1);

namespace App\Console\Commands;

use App\Console\LnmsCommand;
use App\Facades\LibrenmsConfig;
use App\Models\Device;
use App\Models\Mempool;
use App\Models\Port;
use App\Models\Processor;
use App\Models\Sensor;
use Illuminate\Support\Facades\Http;
use Symfony\Component\Console\Input\InputOption;

class VictoriaMetricsImportRrd extends LnmsCommand
{
    protected $name = 'victoriametrics:import-rrd';

    protected $description = 'Backfill recent historical RRD data (read-only) into VictoriaMetrics for immediate graph coverage';

    public function __construct()
    {
        parent::__construct();
        $this->addOption('hours', null, InputOption::VALUE_REQUIRED, 'Number of hours of RRD history to import', '48');
        $this->addOption('hostname', null, InputOption::VALUE_REQUIRED, 'Restrict import to a single device hostname');
        $this->addOption('batch-size', null, InputOption::VALUE_REQUIRED, 'Influx line-protocol lines per HTTP write batch', '5000');
        $this->addOption('all', null, InputOption::VALUE_NONE, 'Also backfill extended RRDs (storage, uptime, poller-perf, poller-perf modules)');
        $this->addOption('dry-run', null, InputOption::VALUE_NONE, 'Scan and parse RRD files without writing to VictoriaMetrics');
    }

    public function handle(): int
    {
        $hours = max(1, (int) $this->option('hours'));
        $hostnameFilter = $this->option('hostname');
        $batchSize = max(500, (int) $this->option('batch-size'));
        $includeAll = (bool) $this->option('all');
        $dryRun = (bool) $this->option('dry-run');

        $rrdDir = rtrim((string) LibrenmsConfig::get('rrd_dir', base_path('rrd')), '/');
        $rrdtool = (string) LibrenmsConfig::get('rrdtool', 'rrdtool');
        $vmUrl = rtrim((string) LibrenmsConfig::get('victoriametrics.url', 'http://127.0.0.1:8428'), '/') . '/api/v2/write?precision=s';
        $vmToken = (string) LibrenmsConfig::get('victoriametrics.token', '');
        $timeout = max(5, (int) LibrenmsConfig::get('victoriametrics.timeout', 15));

        $end = time();
        $start = $end - ($hours * 3600);

        $query = Device::query()->where('disabled', 0);
        if (is_string($hostnameFilter) && $hostnameFilter !== '') {
            $query->where('hostname', $hostnameFilter);
        }
        $devices = $query->get(['device_id', 'hostname']);

        if ($devices->isEmpty()) {
            $this->warn('No matching enabled devices found.');

            return self::SUCCESS;
        }

        $this->info(sprintf(
            'Backfilling last %dh of RRD history into VictoriaMetrics (%d devices, %s, read-only on RRD%s)...',
            $hours,
            $devices->count(),
            $includeAll ? 'core+extended' : 'core',
            $dryRun ? ', dry-run' : ''
        ));

        $t0 = microtime(true);
        /** @var list<string> $buffer */
        $buffer = [];
        $filesRead = 0;
        $pointsSent = 0;
        $batchesSent = 0;
        $errors = 0;

        foreach ($devices as $device) {
            $host = (string) $device->hostname;
            $hostDir = $rrdDir . '/' . $host;
            if (! is_dir($hostDir)) {
                continue;
            }
            $hostTag = self::escapeTag($host);

            // 1. ICMP latency
            $icmpFile = $hostDir . '/icmp-perf.rrd';
            if (is_file($icmpFile)) {
                $filesRead++;
                foreach (self::fetchRrd($rrdtool, $icmpFile, $start, $end) as $row) {
                    $avg = $row['values']['avg'] ?? null;
                    $max = $row['values']['max'] ?? null;
                    if ($avg !== null) {
                        $fields = 'avg=' . $avg;
                        if ($max !== null) {
                            $fields .= ',max=' . $max;
                        }
                        $buffer[] = "icmp_perf,hostname={$hostTag} {$fields} {$row['ts']}";
                        if (count($buffer) >= $batchSize) {
                            $this->flushBatch($buffer, $pointsSent, $batchesSent, $errors, $dryRun, $vmUrl, $vmToken, $timeout);
                        }
                    }
                }
            }

            // 2. Ports (RRD DERIVE values are already rates in bytes/sec)
            $ports = Port::query()
                ->where('device_id', $device->device_id)
                ->where('deleted', 0)
                ->get(['port_id', 'ifName', 'ifIndex']);

            foreach ($ports as $port) {
                $file = $hostDir . '/port-id' . $port->port_id . '.rrd';
                if (! is_file($file)) {
                    continue;
                }
                $filesRead++;
                $ifNameTag = self::escapeTag(($port->ifName !== null && $port->ifName !== '') ? (string) $port->ifName : 'if' . $port->ifIndex);
                foreach (self::fetchRrd($rrdtool, $file, $start, $end) as $row) {
                    $inOct = $row['values']['INOCTETS'] ?? null;
                    $outOct = $row['values']['OUTOCTETS'] ?? null;
                    if ($inOct === null && $outOct === null) {
                        continue;
                    }
                    $fields = [];
                    if ($inOct !== null) {
                        $fields[] = 'ifInOctets_rate=' . $inOct;
                    }
                    if ($outOct !== null) {
                        $fields[] = 'ifOutOctets_rate=' . $outOct;
                    }
                    if (isset($row['values']['INERRORS'])) {
                        $fields[] = 'ifInErrors_rate=' . $row['values']['INERRORS'];
                    }
                    if (isset($row['values']['OUTERRORS'])) {
                        $fields[] = 'ifOutErrors_rate=' . $row['values']['OUTERRORS'];
                    }
                    $buffer[] = "ports,hostname={$hostTag},port_id={$port->port_id},ifName={$ifNameTag} " . implode(',', $fields) . " {$row['ts']}";
                    if (count($buffer) >= $batchSize) {
                        $this->flushBatch($buffer, $pointsSent, $batchesSent, $errors, $dryRun, $vmUrl, $vmToken, $timeout);
                    }
                }
            }

            // 3. Processors
            $procs = Processor::query()
                ->where('device_id', $device->device_id)
                ->get(['processor_id', 'processor_type', 'processor_index']);

            foreach ($procs as $proc) {
                $file = $hostDir . '/processor-' . $proc->processor_type . '-' . $proc->processor_index . '.rrd';
                if (! is_file($file)) {
                    continue;
                }
                $filesRead++;
                foreach (self::fetchRrd($rrdtool, $file, $start, $end) as $row) {
                    $usage = $row['values']['usage'] ?? null;
                    if ($usage !== null) {
                        $buffer[] = "processors,hostname={$hostTag},processor_id={$proc->processor_id} usage={$usage} {$row['ts']}";
                        if (count($buffer) >= $batchSize) {
                            $this->flushBatch($buffer, $pointsSent, $batchesSent, $errors, $dryRun, $vmUrl, $vmToken, $timeout);
                        }
                    }
                }
            }

            // 4. Mempools
            $mems = Mempool::query()
                ->where('device_id', $device->device_id)
                ->get(['mempool_id', 'mempool_type', 'mempool_class', 'mempool_index']);

            foreach ($mems as $mp) {
                $cls = (string) ($mp->mempool_class ?? '');
                $file = $cls !== ''
                    ? $hostDir . '/mempool-' . $mp->mempool_type . '-' . $cls . '-' . $mp->mempool_index . '.rrd'
                    : $hostDir . '/mempool-' . $mp->mempool_type . '-' . $mp->mempool_index . '.rrd';
                if (! is_file($file) && $cls !== '') {
                    $file = $hostDir . '/mempool-' . $mp->mempool_type . '-' . $mp->mempool_index . '.rrd';
                }
                if (! is_file($file)) {
                    continue;
                }
                $filesRead++;
                foreach (self::fetchRrd($rrdtool, $file, $start, $end) as $row) {
                    $used = $row['values']['used'] ?? null;
                    $free = $row['values']['free'] ?? null;
                    if ($used === null) {
                        continue;
                    }
                    $total = $used + ($free ?? 0.0);
                    $perc = $total > 0.0 ? round(($used / $total) * 100.0, 2) : 0.0;
                    $freeVal = $free ?? 0.0;
                    $buffer[] = "mempools,hostname={$hostTag},mempool_id={$mp->mempool_id} used={$used},free={$freeVal},perc={$perc} {$row['ts']}";
                    if (count($buffer) >= $batchSize) {
                        $this->flushBatch($buffer, $pointsSent, $batchesSent, $errors, $dryRun, $vmUrl, $vmToken, $timeout);
                    }
                }
            }

            // 5. Sensors
            $sensors = Sensor::query()
                ->where('device_id', $device->device_id)
                ->get(['sensor_id', 'sensor_class', 'sensor_type', 'sensor_index']);

            foreach ($sensors as $sensor) {
                $file = $hostDir . '/sensor-' . $sensor->sensor_class . '-' . $sensor->sensor_type . '-' . $sensor->sensor_index . '.rrd';
                if (! is_file($file)) {
                    continue;
                }
                $filesRead++;
                $sCls = self::escapeTag((string) $sensor->sensor_class);
                $sType = self::escapeTag((string) $sensor->sensor_type);
                $sIdx = self::escapeTag((string) $sensor->sensor_index);
                foreach (self::fetchRrd($rrdtool, $file, $start, $end) as $row) {
                    $val = $row['values']['sensor'] ?? null;
                    if ($val !== null) {
                        $buffer[] = "sensor,hostname={$hostTag},sensor_id={$sensor->sensor_id},sensor_class={$sCls},sensor_type={$sType},sensor_index={$sIdx} sensor={$val} {$row['ts']}";
                        if (count($buffer) >= $batchSize) {
                            $this->flushBatch($buffer, $pointsSent, $batchesSent, $errors, $dryRun, $vmUrl, $vmToken, $timeout);
                        }
                    }
                }
            }

            if ($includeAll) {
                // 6. Uptime
                $uptimeFile = $hostDir . '/uptime.rrd';
                if (is_file($uptimeFile)) {
                    $filesRead++;
                    foreach (self::fetchRrd($rrdtool, $uptimeFile, $start, $end) as $row) {
                        $up = $row['values']['uptime'] ?? null;
                        if ($up !== null) {
                            $buffer[] = "uptime,hostname={$hostTag} uptime={$up} {$row['ts']}";
                            if (count($buffer) >= $batchSize) {
                                $this->flushBatch($buffer, $pointsSent, $batchesSent, $errors, $dryRun, $vmUrl, $vmToken, $timeout);
                            }
                        }
                    }
                }

                // 7. Poller performance (overall + per-module)
                $pollerFile = $hostDir . '/poller-perf.rrd';
                if (is_file($pollerFile)) {
                    $filesRead++;
                    foreach (self::fetchRrd($rrdtool, $pollerFile, $start, $end) as $row) {
                        $val = $row['values']['poller'] ?? null;
                        if ($val !== null) {
                            $buffer[] = "poller-perf,hostname={$hostTag} poller={$val} {$row['ts']}";
                            if (count($buffer) >= $batchSize) {
                                $this->flushBatch($buffer, $pointsSent, $batchesSent, $errors, $dryRun, $vmUrl, $vmToken, $timeout);
                            }
                        }
                    }
                }

                $moduleFiles = glob($hostDir . '/poller-perf-*.rrd') ?: [];
                foreach ($moduleFiles as $modFile) {
                    $base = basename($modFile, '.rrd');
                    $moduleName = substr($base, strlen('poller-perf-'));
                    if ($moduleName === '') {
                        continue;
                    }
                    $filesRead++;
                    $modTag = self::escapeTag($moduleName);
                    foreach (self::fetchRrd($rrdtool, $modFile, $start, $end) as $row) {
                        $val = $row['values']['poller'] ?? null;
                        if ($val !== null) {
                            $buffer[] = "poller-perf,hostname={$hostTag},module={$modTag} poller={$val} {$row['ts']}";
                            if (count($buffer) >= $batchSize) {
                                $this->flushBatch($buffer, $pointsSent, $batchesSent, $errors, $dryRun, $vmUrl, $vmToken, $timeout);
                            }
                        }
                    }
                }

                // 8. Storage
                $storageFiles = glob($hostDir . '/storage-*.rrd') ?: [];
                foreach ($storageFiles as $stFile) {
                    $base = basename($stFile, '.rrd');
                    $stTag = self::escapeTag(substr($base, strlen('storage-')));
                    $filesRead++;
                    foreach (self::fetchRrd($rrdtool, $stFile, $start, $end) as $row) {
                        $used = $row['values']['used'] ?? null;
                        $free = $row['values']['free'] ?? null;
                        if ($used === null) {
                            continue;
                        }
                        $freeVal = $free ?? 0.0;
                        $total = $used + $freeVal;
                        $perc = $total > 0.0 ? round(($used / $total) * 100.0, 2) : 0.0;
                        $buffer[] = "storage,hostname={$hostTag},storage_descr={$stTag} used={$used},free={$freeVal},perc={$perc} {$row['ts']}";
                        if (count($buffer) >= $batchSize) {
                            $this->flushBatch($buffer, $pointsSent, $batchesSent, $errors, $dryRun, $vmUrl, $vmToken, $timeout);
                        }
                    }
                }
            }
        }

        $this->flushBatch($buffer, $pointsSent, $batchesSent, $errors, $dryRun, $vmUrl, $vmToken, $timeout);
        $elapsed = round(microtime(true) - $t0, 2);

        $this->info(sprintf(
            'Completed in %.2fs: files=%d points=%d batches=%d errors=%d',
            $elapsed,
            $filesRead,
            $pointsSent,
            $batchesSent,
            $errors
        ));

        return $errors === 0 ? self::SUCCESS : self::FAILURE;
    }

    /**
     * @param  list<string>  $buffer
     */
    private function flushBatch(
        array &$buffer,
        int &$pointsSent,
        int &$batchesSent,
        int &$errors,
        bool $dryRun,
        string $vmUrl,
        string $vmToken,
        int $timeout,
    ): void {
        if ($buffer === []) {
            return;
        }

        $count = count($buffer);
        $payload = implode("\n", $buffer);
        $buffer = [];

        if ($dryRun) {
            $pointsSent += $count;
            $batchesSent++;

            return;
        }

        $headers = ['Content-Type' => 'text/plain; charset=utf-8'];
        if ($vmToken !== '') {
            $headers['Authorization'] = 'Token ' . $vmToken;
        }

        $gz = function_exists('gzencode') ? gzencode($payload, 1) : false;
        if ($gz !== false) {
            $headers['Content-Encoding'] = 'gzip';
            $body = $gz;
        } else {
            $body = $payload;
        }

        try {
            $resp = Http::timeout($timeout)->withHeaders($headers)->withBody($body, 'text/plain')->post($vmUrl);
            if ($resp->successful()) {
                $pointsSent += $count;
                $batchesSent++;
            } else {
                $errors++;
            }
        } catch (\Throwable) {
            $errors++;
        }
    }

    /**
     * Read numeric AVERAGE samples from an RRD file in read-only mode.
     *
     * @return list<array{ts: int, values: array<string, float>}>
     */
    private static function fetchRrd(string $rrdtool, string $path, int $start, int $end): array
    {
        $cmd = escapeshellcmd($rrdtool)
            . ' fetch ' . escapeshellarg($path)
            . ' AVERAGE -s ' . $start . ' -e ' . $end . ' 2>/dev/null';
        $output = [];
        $rc = 0;
        exec($cmd, $output, $rc);
        if ($rc !== 0 || count($output) < 3) {
            return [];
        }

        $headers = preg_split('/\s+/', trim($output[0])) ?: [];
        if ($headers === []) {
            return [];
        }

        $rows = [];
        $n = count($output);
        for ($i = 2; $i < $n; $i++) {
            $line = trim($output[$i]);
            if ($line === '' || ! str_contains($line, ':')) {
                continue;
            }
            [$tsRaw, $valsRaw] = explode(':', $line, 2);
            $ts = (int) trim($tsRaw);
            if ($ts < $start || $ts > $end) {
                continue;
            }
            $parts = preg_split('/\s+/', trim($valsRaw)) ?: [];
            $values = [];
            foreach ($headers as $idx => $ds) {
                $raw = $parts[$idx] ?? '';
                if ($raw !== '' && ! str_contains(strtolower($raw), 'nan') && is_numeric($raw)) {
                    $values[$ds] = (float) $raw;
                }
            }
            if ($values !== []) {
                $rows[] = ['ts' => $ts, 'values' => $values];
            }
        }

        return $rows;
    }

    private static function escapeTag(string $val): string
    {
        $clean = trim($val);
        if ($clean === '') {
            return '_blank_';
        }

        return str_replace(['\\', ',', '=', ' '], ['\\\\', '\\,', '\\=', '\\ '], $clean);
    }
}
