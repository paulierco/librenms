<?php

declare(strict_types=1);

namespace App\Console\Commands;

use App\Console\LnmsCommand;
use App\Facades\LibrenmsConfig;
use App\Facades\Rrd as RrdFacade;
use App\Models\Device;
use App\Models\Mempool;
use App\Models\Port;
use App\Models\Processor;
use App\Models\Sensor;
use App\Models\Storage;
use Illuminate\Support\Facades\Http;
use LibreNMS\Data\Store\Rrd;
use LibreNMS\RRD\RrdPath;
use LibreNMS\Util\VictoriaMetricsAnalytics;
use Symfony\Component\Console\Input\InputOption;
use Symfony\Component\Process\Process;

class VictoriaMetricsImportRrd extends LnmsCommand
{
    private const int MAX_BATCH_SIZE = 5000;

    private const int MAX_BATCH_BYTES = 2_097_152;

    private const int MAX_WRITE_ATTEMPTS = 3;

    private const int HIGH_RES_SAFETY_MARGIN_SECONDS = 900; // 15m margin inside 48h 5m RRA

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
        $batchSize = max(1, min(self::MAX_BATCH_SIZE, (int) $this->option('batch-size')));
        $includeAll = (bool) $this->option('all');
        $dryRun = (bool) $this->option('dry-run');

        $rrdDir = rtrim((string) LibrenmsConfig::get('rrd_dir', base_path('rrd')), '/');
        $rrdtool = trim((string) LibrenmsConfig::get('rrdtool', 'rrdtool')) ?: 'rrdtool';
        $rrdcached = trim((string) LibrenmsConfig::get('rrdcached', ''));
        $remoteRrdcached = $rrdcached !== '' && ! str_starts_with($rrdcached, 'unix:');
        $vmBaseUrl = VictoriaMetricsAnalytics::resolveBaseUrl();
        if (! $dryRun && $vmBaseUrl === '') {
            $this->error('VictoriaMetrics URL is not configured or invalid.');

            return self::FAILURE;
        }
        $vmUrl = $vmBaseUrl . '/api/v2/write?precision=s';
        $vmToken = (string) LibrenmsConfig::get('victoriametrics.token', '');
        $timeout = max(5, (int) LibrenmsConfig::get('victoriametrics.timeout', 15));

        $rangesBuiltAt = time();
        $ranges = self::buildTieredRanges($rangesBuiltAt - ($hours * 3600), $rangesBuiltAt, self::HIGH_RES_SAFETY_MARGIN_SECONDS);

        $query = Device::query()->where('disabled', 0);
        if (is_string($hostnameFilter) && $hostnameFilter !== '') {
            $query->where('hostname', $hostnameFilter);
        }

        $totalDevices = (clone $query)->count();
        if ($totalDevices === 0) {
            $this->warn('No matching enabled devices found.');

            return self::SUCCESS;
        }

        $this->info(sprintf(
            'Backfilling last %dh of RRD history into VictoriaMetrics (%d devices, %s, read-only on RRD%s)...',
            $hours,
            $totalDevices,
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

        $query->select(['device_id', 'hostname', 'os'])->chunkById(200, function ($devices) use (
            $hours,
            $rrdDir,
            $rrdtool,
            $rrdcached,
            $remoteRrdcached,
            &$ranges,
            &$rangesBuiltAt,
            $includeAll,
            $batchSize,
            $dryRun,
            $vmUrl,
            $vmToken,
            $timeout,
            &$buffer,
            &$filesRead,
            &$pointsSent,
            &$batchesSent,
            &$errors,
        ): void {
            $portFieldMap = [
                'INOCTETS' => 'ifInOctets_rate',
                'OUTOCTETS' => 'ifOutOctets_rate',
                'INERRORS' => 'ifInErrors_rate',
                'OUTERRORS' => 'ifOutErrors_rate',
                'INDISCARDS' => 'ifInDiscards_rate',
                'OUTDISCARDS' => 'ifOutDiscards_rate',
                'INUCASTPKTS' => 'ifInUcastPkts_rate',
                'OUTUCASTPKTS' => 'ifOutUcastPkts_rate',
                'INNUCASTPKTS' => 'ifInNUcastPkts_rate',
                'OUTNUCASTPKTS' => 'ifOutNUcastPkts_rate',
                'INBROADCASTPKTS' => 'ifInBroadcastPkts_rate',
                'OUTBROADCASTPKTS' => 'ifOutBroadcastPkts_rate',
                'INMULTICASTPKTS' => 'ifInMulticastPkts_rate',
                'OUTMULTICASTPKTS' => 'ifOutMulticastPkts_rate',
                'INUNKNOWNPROTOS' => 'ifInUnknownProtos_rate',
            ];

            foreach ($devices as $device) {
                $now = time();
                if ($now - $rangesBuiltAt >= 60) {
                    $rangesBuiltAt = $now;
                    $ranges = self::buildTieredRanges($now - ($hours * 3600), $now, self::HIGH_RES_SAFETY_MARGIN_SECONDS);
                }

                $host = (string) $device->hostname;
                if (! self::isValidHostname($host)) {
                    $errors++;
                    $this->warn("Skipping invalid hostname for RRD import: {$host}");
                    continue;
                }
                $hostPath = RrdPath::make($host);
                if (! $this->isSafePath($rrdDir, $hostPath->relativePath(), $remoteRrdcached)) {
                    $errors++;
                    $this->warn("Skipping unsafe RRD path for hostname: {$host}");
                    continue;
                }
                $hostDir = $rrdDir . '/' . $hostPath->relativePath();
                if (! $remoteRrdcached && ! is_dir($hostDir)) {
                    continue;
                }
                $hostTag = self::escapeTag($host);

                $enqueue = function (string $line) use (
                    &$buffer,
                    $batchSize,
                    &$pointsSent,
                    &$batchesSent,
                    &$errors,
                    $dryRun,
                    $vmUrl,
                    $vmToken,
                    $timeout,
                ): void {
                    $buffer[] = $line;
                    if (count($buffer) >= $batchSize) {
                        $this->flushBatch($buffer, $pointsSent, $batchesSent, $errors, $dryRun, $vmUrl, $vmToken, $timeout);
                    }
                };

                // 1. ICMP latency (canonical `icmp-perf` measurement with all present DS)
                $icmpRrd = RrdPath::make($host, 'icmp-perf.rrd');
                if ($this->rrdExists($rrdDir, $icmpRrd, $remoteRrdcached)) {
                    $filesRead++;
                    foreach ($this->fetchRrdTiered($rrdtool, $rrdDir, $icmpRrd, $ranges, $rrdcached, $errors) as $row) {
                        $fields = [];
                        foreach (['min', 'avg', 'max', 'xmt', 'rcv'] as $ds) {
                            if (isset($row['values'][$ds]) && is_finite($row['values'][$ds])) {
                                $fields[] = $ds . '=' . self::formatNumber($row['values'][$ds]);
                            }
                        }
                        if ($fields !== []) {
                            $enqueue("icmp-perf,hostname={$hostTag} " . implode(',', $fields) . " {$row['ts']}");
                        }
                    }
                }

                // 2. Ports (RRD DERIVE values are already rates in bytes/sec or packets/sec)
                $ports = Port::query()
                    ->where('device_id', $device->device_id)
                    ->where('deleted', 0)
                    ->get(['port_id', 'ifName', 'ifIndex']);

                foreach ($ports as $port) {
                    $portRrd = RrdPath::make($host, 'port-id' . $port->port_id . '.rrd');
                    if (! $this->rrdExists($rrdDir, $portRrd, $remoteRrdcached)) {
                        continue;
                    }
                    $filesRead++;
                    $ifNameTag = self::escapeTag(($port->ifName !== null && $port->ifName !== '') ? (string) $port->ifName : 'if' . $port->ifIndex);
                    foreach ($this->fetchRrdTiered($rrdtool, $rrdDir, $portRrd, $ranges, $rrdcached, $errors) as $row) {
                        $fields = [];
                        foreach ($portFieldMap as $ds => $metricField) {
                            if (isset($row['values'][$ds]) && is_finite($row['values'][$ds])) {
                                $fields[] = $metricField . '=' . self::formatNumber($row['values'][$ds]);
                            }
                        }
                        if ($fields !== []) {
                            $enqueue("ports,hostname={$hostTag},port_id={$port->port_id},ifName={$ifNameTag} " . implode(',', $fields) . " {$row['ts']}");
                        }
                    }
                }

                // 3. Processors (canonical `processor` tags + `processor_id`)
                $procs = Processor::query()
                    ->where('device_id', $device->device_id)
                    ->get(['processor_id', 'processor_type', 'processor_index']);

                foreach ($procs as $proc) {
                    $procRrd = RrdPath::make($host, Rrd::safeName('processor-' . $proc->processor_type . '-' . $proc->processor_index) . '.rrd');
                    if (! $this->rrdExists($rrdDir, $procRrd, $remoteRrdcached)) {
                        continue;
                    }
                    $filesRead++;
                    $pType = self::escapeTag((string) $proc->processor_type);
                    $pIdx = self::escapeTag((string) $proc->processor_index);
                    foreach ($this->fetchRrdTiered($rrdtool, $rrdDir, $procRrd, $ranges, $rrdcached, $errors) as $row) {
                        $usage = $row['values']['usage'] ?? null;
                        if ($usage !== null && is_finite($usage)) {
                            $enqueue("processor,hostname={$hostTag},type={$pType},index={$pIdx},processor_id={$proc->processor_id} usage=" . self::formatNumber($usage) . " {$row['ts']}");
                        }
                    }
                }

                // 4. Mempools (canonical `mempool` measurement + tags)
                $mems = Mempool::query()
                    ->where('device_id', $device->device_id)
                    ->get(['mempool_id', 'mempool_type', 'mempool_class', 'mempool_index']);

                foreach ($mems as $mp) {
                    $cls = (string) ($mp->mempool_class ?? '');
                    $primaryRrd = $cls !== ''
                        ? RrdPath::make($host, Rrd::safeName('mempool-' . $mp->mempool_type . '-' . $cls . '-' . $mp->mempool_index) . '.rrd')
                        : RrdPath::make($host, Rrd::safeName('mempool-' . $mp->mempool_type . '-' . $mp->mempool_index) . '.rrd');
                    $fallbackRrd = $cls !== ''
                        ? RrdPath::make($host, Rrd::safeName('mempool-' . $mp->mempool_type . '-' . $mp->mempool_index) . '.rrd')
                        : null;

                    $rows = [];
                    if ($this->rrdExists($rrdDir, $primaryRrd, $remoteRrdcached)) {
                        $rows = $this->fetchRrdTiered($rrdtool, $rrdDir, $primaryRrd, $ranges, $rrdcached, $errors);
                    }
                    if ($rows === [] && $fallbackRrd instanceof RrdPath && $this->rrdExists($rrdDir, $fallbackRrd, $remoteRrdcached)) {
                        $rows = $this->fetchRrdTiered($rrdtool, $rrdDir, $fallbackRrd, $ranges, $rrdcached, $errors);
                    }
                    if ($rows === []) {
                        continue;
                    }
                    $filesRead++;
                    $mType = self::escapeTag((string) $mp->mempool_type);
                    $mClassTag = $cls !== '' ? ',class=' . self::escapeTag($cls) : '';
                    $mIdx = self::escapeTag((string) $mp->mempool_index);
                    foreach ($rows as $row) {
                        $used = $row['values']['used'] ?? null;
                        $free = $row['values']['free'] ?? null;
                        if ($used === null || ! is_finite($used)) {
                            continue;
                        }
                        $fields = ['used=' . self::formatNumber($used)];
                        if ($free !== null && is_finite($free)) {
                            $total = $used + $free;
                            $perc = $total > 0.0 ? round(($used / $total) * 100.0, 2) : 0.0;
                            $fields[] = 'free=' . self::formatNumber($free);
                            $fields[] = 'perc=' . self::formatNumber($perc);
                        }
                        $enqueue(sprintf(
                            'mempool,hostname=%s,type=%s%s,index=%s,mempool_id=%d %s %d',
                            $hostTag,
                            $mType,
                            $mClassTag,
                            $mIdx,
                            (int) $mp->mempool_id,
                            implode(',', $fields),
                            $row['ts']
                        ));
                    }
                }

                // 5. Sensors (canonical `sensor` tags + `sensor_id`, honoring IPMI & OS `sensor_descr` naming)
                $useOsSensorDescr = (bool) LibrenmsConfig::getOsSetting((string) ($device->os ?? ''), 'sensor_descr', false);
                $sensors = Sensor::query()
                    ->where('device_id', $device->device_id)
                    ->get(['sensor_id', 'sensor_class', 'sensor_type', 'sensor_index', 'sensor_descr', 'poller_type']);

                foreach ($sensors as $sensor) {
                    $usesDescr = $sensor->poller_type === 'ipmi' || $useOsSensorDescr;
                    $primaryKey = $usesDescr ? (string) $sensor->sensor_descr : (string) $sensor->sensor_index;
                    $altKey = $usesDescr ? (string) $sensor->sensor_index : (string) $sensor->sensor_descr;
                    $primaryRrd = RrdPath::make($host, Rrd::safeName('sensor-' . $sensor->sensor_class . '-' . $sensor->sensor_type . '-' . $primaryKey) . '.rrd');
                    $altRrd = $altKey !== $primaryKey
                        ? RrdPath::make($host, Rrd::safeName('sensor-' . $sensor->sensor_class . '-' . $sensor->sensor_type . '-' . $altKey) . '.rrd')
                        : null;

                    $matchedDescr = $usesDescr;
                    $rows = [];
                    if ($this->rrdExists($rrdDir, $primaryRrd, $remoteRrdcached)) {
                        $rows = $this->fetchRrdTiered($rrdtool, $rrdDir, $primaryRrd, $ranges, $rrdcached, $errors);
                    }
                    if ($rows === [] && $altRrd instanceof RrdPath && $this->rrdExists($rrdDir, $altRrd, $remoteRrdcached)) {
                        $rows = $this->fetchRrdTiered($rrdtool, $rrdDir, $altRrd, $ranges, $rrdcached, $errors);
                        if ($rows !== []) {
                            $matchedDescr = ! $usesDescr;
                        }
                    }
                    if ($rows === []) {
                        continue;
                    }
                    $filesRead++;
                    $sCls = self::escapeTag((string) $sensor->sensor_class);
                    $sType = self::escapeTag((string) $sensor->sensor_type);
                    $keyTag = $matchedDescr
                        ? 'descr=' . self::escapeTag((string) $sensor->sensor_descr)
                        : 'index=' . self::escapeTag((string) $sensor->sensor_index);
                    foreach ($rows as $row) {
                        $val = $row['values']['sensor'] ?? null;
                        if ($val !== null && is_finite($val)) {
                            $enqueue(sprintf(
                                'sensor,hostname=%s,class=%s,type=%s,%s,sensor_id=%d sensor=%s %d',
                                $hostTag,
                                $sCls,
                                $sType,
                                $keyTag,
                                (int) $sensor->sensor_id,
                                self::formatNumber($val),
                                $row['ts']
                            ));
                        }
                    }
                }

                if ($includeAll) {
                    // 6. Uptime
                    $uptimeRrd = RrdPath::make($host, 'uptime.rrd');
                    if ($this->rrdExists($rrdDir, $uptimeRrd, $remoteRrdcached)) {
                        $filesRead++;
                        foreach ($this->fetchRrdTiered($rrdtool, $rrdDir, $uptimeRrd, $ranges, $rrdcached, $errors) as $row) {
                            $up = $row['values']['uptime'] ?? null;
                            if ($up !== null && is_finite($up)) {
                                $enqueue("uptime,hostname={$hostTag} uptime=" . self::formatNumber($up) . " {$row['ts']}");
                            }
                        }
                    }

                    // 7. Poller performance (overall `module=ALL` + per-module)
                    $pollerRrd = RrdPath::make($host, 'poller-perf.rrd');
                    if ($this->rrdExists($rrdDir, $pollerRrd, $remoteRrdcached)) {
                        $filesRead++;
                        foreach ($this->fetchRrdTiered($rrdtool, $rrdDir, $pollerRrd, $ranges, $rrdcached, $errors) as $row) {
                            $val = $row['values']['poller'] ?? null;
                            if ($val !== null && is_finite($val)) {
                                $enqueue("poller-perf,hostname={$hostTag},module=ALL poller=" . self::formatNumber($val) . " {$row['ts']}");
                            }
                        }
                    }

                    $moduleFiles = [];
                    if ($remoteRrdcached) {
                        try {
                            $moduleFiles = RrdFacade::getRrdFiles($host, 'poller-perf-');
                        } catch (\Throwable) {
                            $moduleFiles = [];
                        }
                    } elseif (is_dir($hostDir)) {
                        $moduleFiles = glob($hostDir . '/poller-perf-*.rrd') ?: [];
                    }
                    foreach ($moduleFiles as $modFile) {
                        $base = basename($modFile, '.rrd');
                        $moduleName = substr($base, strlen('poller-perf-'));
                        if ($moduleName === '') {
                            continue;
                        }
                        $modRrd = RrdPath::make($host, basename($modFile));
                        $filesRead++;
                        $modTag = self::escapeTag($moduleName);
                        foreach ($this->fetchRrdTiered($rrdtool, $rrdDir, $modRrd, $ranges, $rrdcached, $errors) as $row) {
                            $val = $row['values']['poller'] ?? null;
                            if ($val !== null && is_finite($val)) {
                                $enqueue("poller-perf,hostname={$hostTag},module={$modTag} poller=" . self::formatNumber($val) . " {$row['ts']}");
                            }
                        }
                    }

                    // 8. Storage (canonical `type`, `descr`, `storage_id` tags from Storage model)
                    $storages = Storage::query()
                        ->where('device_id', $device->device_id)
                        ->get(['storage_id', 'type', 'storage_descr']);

                    foreach ($storages as $st) {
                        $primaryStRrd = RrdPath::make($host, Rrd::safeName('storage-' . $st->type . '-' . $st->storage_descr) . '.rrd');
                        $fallbackStRrd = RrdPath::make($host, Rrd::safeName('storage-' . $st->storage_descr) . '.rrd');
                        $rows = [];
                        if ($this->rrdExists($rrdDir, $primaryStRrd, $remoteRrdcached)) {
                            $rows = $this->fetchRrdTiered($rrdtool, $rrdDir, $primaryStRrd, $ranges, $rrdcached, $errors);
                        }
                        if ($rows === [] && $this->rrdExists($rrdDir, $fallbackStRrd, $remoteRrdcached)) {
                            $rows = $this->fetchRrdTiered($rrdtool, $rrdDir, $fallbackStRrd, $ranges, $rrdcached, $errors);
                        }
                        if ($rows === []) {
                            continue;
                        }
                        $filesRead++;
                        $stType = self::escapeTag((string) $st->type);
                        $stDescr = self::escapeTag((string) $st->storage_descr);
                        foreach ($rows as $row) {
                            $used = $row['values']['used'] ?? null;
                            $free = $row['values']['free'] ?? null;
                            if ($used === null || ! is_finite($used)) {
                                continue;
                            }
                            $fields = ['used=' . self::formatNumber($used)];
                            if ($free !== null && is_finite($free)) {
                                $total = $used + $free;
                                $perc = $total > 0.0 ? round(($used / $total) * 100.0, 2) : 0.0;
                                $fields[] = 'free=' . self::formatNumber($free);
                                $fields[] = 'perc=' . self::formatNumber($perc);
                            }
                            $enqueue(sprintf(
                                'storage,hostname=%s,type=%s,descr=%s,storage_id=%d %s %d',
                                $hostTag,
                                $stType,
                                $stDescr,
                                (int) $st->storage_id,
                                implode(',', $fields),
                                $row['ts']
                            ));
                        }
                    }
                }
            }
        }, 'device_id');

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
     * Split long backfill intervals into non-overlapping ranges aligned with LibreNMS RRA tiers
     * (last 48h high-res, 2d-14d medium-res, >14d coarse-res) so `rrdtool fetch` does not
     * downsample the recent window to the coarsest RRA resolution.
     *
     * @return list<array{0: int, 1: int}>
     */
    public static function buildTieredRanges(int $start, int $end, int $safetyMarginSeconds = 0): array
    {
        if ($end <= $start) {
            return [];
        }

        $margin = max(0, $safetyMarginSeconds);
        $cutoffs = [$end - (14 * 86400 - $margin), $end - (48 * 3600 - $margin)];
        $points = [$start];
        foreach ($cutoffs as $c) {
            if ($c > $start && $c < $end) {
                $points[] = $c;
            }
        }
        $points[] = $end;

        $ranges = [];
        $count = count($points);
        for ($i = 0; $i < $count - 1; $i++) {
            $segStart = $i === 0 ? $points[$i] : $points[$i] + 1;
            $segEnd = $points[$i + 1];
            if ($segEnd >= $segStart) {
                $ranges[] = [$segStart, $segEnd];
            }
        }

        return $ranges;
    }

    public static function isValidHostname(string $host): bool
    {
        $trimmed = trim($host);

        return $trimmed !== ''
            && $trimmed !== '.'
            && $trimmed !== '..'
            && ! str_contains($trimmed, '/')
            && ! str_contains($trimmed, '\\')
            && ! str_contains($trimmed, "\0");
    }

    private function isSafePath(string $rrdDir, string $relativePath, bool $remoteRrdcached): bool
    {
        if ($relativePath === '' || str_contains($relativePath, "\0")) {
            return false;
        }
        foreach (explode('/', str_replace('\\', '/', $relativePath)) as $segment) {
            if ($segment === '.' || $segment === '..') {
                return false;
            }
        }
        if ($remoteRrdcached) {
            return true;
        }
        $realBase = realpath($rrdDir);
        if ($realBase === false) {
            return false;
        }
        $candidate = $rrdDir . '/' . $relativePath;
        if (! file_exists($candidate) && ! is_link($candidate)) {
            return true;
        }
        $realCandidate = realpath($candidate);
        if ($realCandidate === false) {
            return false;
        }

        return $realCandidate === $realBase || str_starts_with($realCandidate, $realBase . DIRECTORY_SEPARATOR);
    }

    private function rrdExists(string $rrdDir, RrdPath $path, bool $remoteRrdcached): bool
    {
        $rel = $path->relativePath();
        if (! $this->isSafePath($rrdDir, $rel, $remoteRrdcached)) {
            return false;
        }
        if ($remoteRrdcached) {
            return true;
        }

        return is_file($rrdDir . '/' . $rel);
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

        $lines = $buffer;
        $buffer = [];

        // Split into byte-bounded chunks so payloads stay well under server limits
        $chunks = [];
        $chunk = [];
        $bytes = 0;
        foreach ($lines as $line) {
            $lineBytes = strlen($line) + 1;
            if ($chunk !== [] && ($bytes + $lineBytes) > self::MAX_BATCH_BYTES) {
                $chunks[] = $chunk;
                $chunk = [$line];
                $bytes = $lineBytes;
            } else {
                $chunk[] = $line;
                $bytes += $lineBytes;
            }
        }
        $chunks[] = $chunk;

        foreach ($chunks as $chunkLines) {
            $count = count($chunkLines);
            $payload = implode("\n", $chunkLines);

            if ($dryRun) {
                $pointsSent += $count;
                $batchesSent++;
                continue;
            }

            $headers = ['Content-Type' => 'text/plain; charset=utf-8'];
            if ($vmToken !== '') {
                $headers['Authorization'] = 'Bearer ' . $vmToken;
            }

            $gz = function_exists('gzencode') ? gzencode($payload, 1) : false;
            if ($gz !== false) {
                $headers['Content-Encoding'] = 'gzip';
                $body = $gz;
            } else {
                $body = $payload;
            }

            $sent = false;
            $lastError = '';
            for ($attempt = 1; $attempt <= self::MAX_WRITE_ATTEMPTS; $attempt++) {
                try {
                    $resp = Http::timeout($timeout)
                        ->withoutRedirecting()
                        ->withHeaders($headers)
                        ->withBody($body, 'text/plain')
                        ->post($vmUrl);
                    if ($resp->successful()) {
                        $sent = true;
                        break;
                    }
                    $status = $resp->status();
                    $lastError = sprintf('HTTP %d: %s', $status, substr($resp->body(), 0, 200));
                    if (($status !== 429 && $status < 500) || $attempt === self::MAX_WRITE_ATTEMPTS) {
                        break;
                    }
                } catch (\Throwable $throwable) {
                    $lastError = $throwable->getMessage();
                    if ($attempt === self::MAX_WRITE_ATTEMPTS) {
                        break;
                    }
                }
                usleep(100_000 * $attempt);
            }

            if ($sent) {
                $pointsSent += $count;
                $batchesSent++;
            } else {
                $errors++;
                $this->warn(sprintf('VictoriaMetrics write failed (%d points dropped): %s', $count, $lastError));
            }
        }
    }

    /**
     * @param  list<array{0: int, 1: int}>  $ranges
     * @return list<array{ts: int, values: array<string, float>}>
     */
    private function fetchRrdTiered(
        string $rrdtool,
        string $rrdDir,
        RrdPath $rrdPath,
        array $ranges,
        string $rrdcached,
        int &$errors,
    ): array {
        $seenTs = [];
        $all = [];
        foreach ($ranges as [$segStart, $segEnd]) {
            foreach ($this->fetchRrd($rrdtool, $rrdDir, $rrdPath, $segStart, $segEnd, $rrdcached, $errors) as $row) {
                if (isset($seenTs[$row['ts']])) {
                    continue;
                }
                $seenTs[$row['ts']] = true;
                $all[] = $row;
            }
        }

        return $all;
    }

    /**
     * Read numeric AVERAGE samples from an RRD file in read-only mode via Symfony Process.
     *
     * @return list<array{ts: int, values: array<string, float>}>
     */
    private function fetchRrd(
        string $rrdtool,
        string $rrdDir,
        RrdPath $rrdPath,
        int $start,
        int $end,
        string $rrdcached,
        int &$errors,
    ): array {
        $rel = $rrdPath->relativePath();
        $remoteRrdcached = $rrdcached !== '' && ! str_starts_with($rrdcached, 'unix:');
        if (! $this->isSafePath($rrdDir, $rel, $remoteRrdcached)) {
            $errors++;
            $this->warn("Skipping unsafe RRD path: {$rel}");

            return [];
        }

        $args = [$rrdtool, 'fetch'];
        if ($rrdcached !== '') {
            $args[] = '--daemon';
            $args[] = $rrdcached;
            $args[] = str_starts_with($rel, '-') ? './' . $rel : $rel;
        } else {
            $full = $rrdDir . '/' . $rel;
            $args[] = str_starts_with($full, '-') ? './' . $full : $full;
        }
        $args[] = 'AVERAGE';
        $args[] = '-s';
        $args[] = (string) $start;
        $args[] = '-e';
        $args[] = (string) $end;

        $proc = new Process($args, is_dir($rrdDir) ? $rrdDir : null);
        $proc->setTimeout(60);
        $proc->run();

        if (! $proc->isSuccessful()) {
            $stderr = trim($proc->getErrorOutput());
            // Ignore benign "No such file" when probing remote rrdcached
            if ($rrdcached === '' || ! str_contains(strtolower($stderr), 'no such file')) {
                $errors++;
                $this->warn("rrdtool fetch failed for {$rrdPath->relativePath()}: {$stderr}");
            }

            return [];
        }

        $output = preg_split('/\r?\n/', trim($proc->getOutput())) ?: [];
        if (count($output) < 3) {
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
                    $num = (float) $raw;
                    if (is_finite($num)) {
                        $values[$ds] = $num;
                    }
                }
            }
            if ($values !== []) {
                $rows[] = ['ts' => $ts, 'values' => $values];
            }
        }

        return $rows;
    }

    private static function formatNumber(float $val): string
    {
        return sprintf('%.17g', $val);
    }

    private static function escapeTag(string $val): string
    {
        $clean = str_replace(["\r", "\n"], ' ', $val);
        $clean = preg_replace('/[\x00-\x1F\x7F]/', '', $clean) ?? '';
        $clean = trim($clean);
        if ($clean === '') {
            return '_blank_';
        }

        return str_replace(['\\', ',', '=', ' '], ['\\\\', '\\,', '\\=', '\\ '], $clean);
    }
}
