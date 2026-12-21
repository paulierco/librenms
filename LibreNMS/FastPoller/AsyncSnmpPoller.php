<?php

declare(strict_types=1);

namespace LibreNMS\FastPoller;

final class AsyncSnmpPoller
{
    private const int MAX_WALK_STEPS = 500;

    // Core port columns polled via GETBULK in 3 compact multi-column groups
    private const array PORT_GROUPS = [
        // Group 0: ifXTable 64-bit traffic + high-speed + alias
        [
            '.1.3.6.1.2.1.31.1.1.1.6',  // ifHCInOctets
            '.1.3.6.1.2.1.31.1.1.1.10', // ifHCOutOctets
            '.1.3.6.1.2.1.31.1.1.1.7',  // ifHCInUcastPkts
            '.1.3.6.1.2.1.31.1.1.1.11', // ifHCOutUcastPkts
            '.1.3.6.1.2.1.31.1.1.1.15', // ifHighSpeed
            '.1.3.6.1.2.1.31.1.1.1.18', // ifAlias
        ],
        // Group 1: ifTable status + errors + discards + unknown protos
        [
            '.1.3.6.1.2.1.2.2.1.7',  // ifAdminStatus
            '.1.3.6.1.2.1.2.2.1.8',  // ifOperStatus
            '.1.3.6.1.2.1.2.2.1.13', // ifInDiscards
            '.1.3.6.1.2.1.2.2.1.14', // ifInErrors
            '.1.3.6.1.2.1.2.2.1.15', // ifInUnknownProtos
            '.1.3.6.1.2.1.2.2.1.19', // ifOutDiscards
            '.1.3.6.1.2.1.2.2.1.20', // ifOutErrors
        ],
        // Group 2: ifXTable 64-bit multicast & broadcast packets (Non-Unicast graphs)
        [
            '.1.3.6.1.2.1.31.1.1.1.8',  // ifHCInMulticastPkts
            '.1.3.6.1.2.1.31.1.1.1.9',  // ifHCInBroadcastPkts
            '.1.3.6.1.2.1.31.1.1.1.12', // ifHCOutMulticastPkts
            '.1.3.6.1.2.1.31.1.1.1.13', // ifHCOutBroadcastPkts
        ],
    ];

    private const string OID_IF_SPEED = '.1.3.6.1.2.1.2.2.1.5';
    private const string OID_IF_HIGH_SPEED = '.1.3.6.1.2.1.31.1.1.1.15';
    private const string OID_IF_IN_OCTETS = '.1.3.6.1.2.1.2.2.1.10';
    private const string OID_IF_OUT_OCTETS = '.1.3.6.1.2.1.2.2.1.16';
    private const string OID_IF_HC_IN_OCTETS = '.1.3.6.1.2.1.31.1.1.1.6';
    private const string OID_IF_HC_OUT_OCTETS = '.1.3.6.1.2.1.31.1.1.1.10';
    private const string OID_IF_IN_UCAST_PKTS = '.1.3.6.1.2.1.2.2.1.11';
    private const string OID_IF_OUT_UCAST_PKTS = '.1.3.6.1.2.1.2.2.1.17';
    private const string OID_IF_HC_IN_UCAST_PKTS = '.1.3.6.1.2.1.31.1.1.1.7';
    private const string OID_IF_HC_OUT_UCAST_PKTS = '.1.3.6.1.2.1.31.1.1.1.11';
    private const string OID_IF_IN_MCAST_PKTS = '.1.3.6.1.2.1.31.1.1.1.2';
    private const string OID_IF_IN_BCAST_PKTS = '.1.3.6.1.2.1.31.1.1.1.3';
    private const string OID_IF_OUT_MCAST_PKTS = '.1.3.6.1.2.1.31.1.1.1.4';
    private const string OID_IF_OUT_BCAST_PKTS = '.1.3.6.1.2.1.31.1.1.1.5';
    private const string OID_IF_HC_IN_MCAST_PKTS = '.1.3.6.1.2.1.31.1.1.1.8';
    private const string OID_IF_HC_IN_BCAST_PKTS = '.1.3.6.1.2.1.31.1.1.1.9';
    private const string OID_IF_HC_OUT_MCAST_PKTS = '.1.3.6.1.2.1.31.1.1.1.12';
    private const string OID_IF_HC_OUT_BCAST_PKTS = '.1.3.6.1.2.1.31.1.1.1.13';

    /** @var array<string, string> */
    private const array PORT_OID_TO_COLUMN = [
        self::OID_IF_HC_IN_OCTETS => 'ifHCInOctets',
        self::OID_IF_HC_OUT_OCTETS => 'ifHCOutOctets',
        self::OID_IF_HC_IN_UCAST_PKTS => 'ifHCInUcastPkts',
        self::OID_IF_HC_OUT_UCAST_PKTS => 'ifHCOutUcastPkts',
        self::OID_IF_HIGH_SPEED => 'ifHighSpeed',
        '.1.3.6.1.2.1.31.1.1.1.18' => 'ifAlias',
        '.1.3.6.1.2.1.2.2.1.7' => 'ifAdminStatus',
        '.1.3.6.1.2.1.2.2.1.8' => 'ifOperStatus',
        self::OID_IF_SPEED => 'ifSpeed',
        self::OID_IF_IN_OCTETS => 'ifInOctets',
        self::OID_IF_IN_UCAST_PKTS => 'ifInUcastPkts',
        '.1.3.6.1.2.1.2.2.1.13' => 'ifInDiscards',
        '.1.3.6.1.2.1.2.2.1.14' => 'ifInErrors',
        '.1.3.6.1.2.1.2.2.1.15' => 'ifInUnknownProtos',
        self::OID_IF_OUT_OCTETS => 'ifOutOctets',
        self::OID_IF_OUT_UCAST_PKTS => 'ifOutUcastPkts',
        '.1.3.6.1.2.1.2.2.1.19' => 'ifOutDiscards',
        '.1.3.6.1.2.1.2.2.1.20' => 'ifOutErrors',
        self::OID_IF_IN_MCAST_PKTS => 'ifInMulticastPkts',
        self::OID_IF_IN_BCAST_PKTS => 'ifInBroadcastPkts',
        self::OID_IF_OUT_MCAST_PKTS => 'ifOutMulticastPkts',
        self::OID_IF_OUT_BCAST_PKTS => 'ifOutBroadcastPkts',
        self::OID_IF_HC_IN_MCAST_PKTS => 'ifHCInMulticastPkts',
        self::OID_IF_HC_IN_BCAST_PKTS => 'ifHCInBroadcastPkts',
        self::OID_IF_HC_OUT_MCAST_PKTS => 'ifHCOutMulticastPkts',
        self::OID_IF_HC_OUT_BCAST_PKTS => 'ifHCOutBroadcastPkts',
    ];

    /** @var array<string, string> Wide 64-bit counter OID => narrow 32-bit fallback OID */
    private const array HC_TO_NARROW_OIDS = [
        self::OID_IF_HC_IN_OCTETS => self::OID_IF_IN_OCTETS,
        self::OID_IF_HC_OUT_OCTETS => self::OID_IF_OUT_OCTETS,
        self::OID_IF_HC_IN_UCAST_PKTS => self::OID_IF_IN_UCAST_PKTS,
        self::OID_IF_HC_OUT_UCAST_PKTS => self::OID_IF_OUT_UCAST_PKTS,
        self::OID_IF_HC_IN_MCAST_PKTS => self::OID_IF_IN_MCAST_PKTS,
        self::OID_IF_HC_IN_BCAST_PKTS => self::OID_IF_IN_BCAST_PKTS,
        self::OID_IF_HC_OUT_MCAST_PKTS => self::OID_IF_OUT_MCAST_PKTS,
        self::OID_IF_HC_OUT_BCAST_PKTS => self::OID_IF_OUT_BCAST_PKTS,
    ];

    private const array STATUS_MAP = [
        1 => 'up',
        2 => 'down',
        3 => 'testing',
        4 => 'unknown',
        5 => 'dormant',
        6 => 'notPresent',
        7 => 'lowerLayerDown',
    ];

    /** @var array<string, array{engine_id:string, boots:int, time:int, synced_at:float, synced_mono?:float}> */
    private array $v3EngineCache = [];

    /**
     * Poll all devices concurrently over non-blocking dual-stack IPv4 + IPv6 UDP sockets.
     *
     * @param  array<int, array<string, mixed>>  $devices
     * @param  (callable(): bool)|null  $shouldStop
     * @return array<string, mixed>
     */
    public function pollAll(array $devices, Config $cfg, ?callable $shouldStop = null): array
    {
        // Prune v3EngineCache entries for devices no longer in active inventory
        $activeEngKeys = [];
        foreach ($devices as $dev) {
            if (($dev['version'] ?? 2) === 3 && isset($dev['ip'], $dev['port'])) {
                $target = self::normalizeTargetIp((string) $dev['ip']);
                $keyIp = $target !== null ? $target['ip'] : (string) $dev['ip'];
                $activeEngKeys["{$keyIp}:{$dev['port']}"] = true;
            }
        }
        foreach (array_keys($this->v3EngineCache) as $cachedKey) {
            if (! isset($activeEngKeys[$cachedKey])) {
                unset($this->v3EngineCache[$cachedKey]);
            }
        }
        $concurrency = max(1, (int) $cfg->get('general', 'snmp_concurrency', 256));
        $maxRepInit = max(5, min(64, (int) $cfg->get('polling', 'initial_max_repeaters', 40)));
        $minTimeoutSec = max(0.5, ((int) $cfg->get('polling', 'min_timeout_ms', 1000)) / 1000.0);
        $maxTimeoutSec = max($minTimeoutSec, ((int) $cfg->get('polling', 'max_timeout_ms', 5000)) / 1000.0);
        $maxRetries = max(0, (int) $cfg->get('polling', 'max_retries', 2));
        $maxOidsPerGet = max(1, min(64, (int) $cfg->get('polling', 'max_oids_per_get', 20)));
        $pollPorts = (bool) $cfg->get('polling', 'poll_ports', true);
        $pollProcs = (bool) $cfg->get('polling', 'poll_processors', true);
        $pollMems = (bool) $cfg->get('polling', 'poll_mempools', true);
        $pollSensors = (bool) $cfg->get('polling', 'poll_sensors', false);
        $pollStorage = (bool) $cfg->get('polling', 'poll_storage', false);
        $pollBgp = (bool) $cfg->get('polling', 'poll_bgp', false);
        $bufBytes = max(65536, (int) $cfg->get('general', 'socket_buffer_bytes', 16777216));

        $sock4 = socket_create(AF_INET, SOCK_DGRAM, SOL_UDP);
        if ($sock4 === false) {
            throw new \RuntimeException('socket_create(AF_INET) failed');
        }
        @socket_set_option($sock4, SOL_SOCKET, SO_RCVBUF, $bufBytes);
        @socket_set_option($sock4, SOL_SOCKET, SO_SNDBUF, $bufBytes);
        socket_bind($sock4, '0.0.0.0', 0);
        socket_set_nonblock($sock4);

        $sock6 = null;
        if (defined('AF_INET6')) {
            $s6 = @socket_create(AF_INET6, SOCK_DGRAM, SOL_UDP);
            if ($s6 !== false) {
                @socket_set_option($s6, SOL_SOCKET, SO_RCVBUF, $bufBytes);
                @socket_set_option($s6, SOL_SOCKET, SO_SNDBUF, $bufBytes);
                if (@socket_bind($s6, '::', 0)) {
                    socket_set_nonblock($s6);
                    $sock6 = $s6;
                } else {
                    socket_close($s6);
                }
            }
        }
        $activeSocks = array_values(array_filter([$sock4, $sock6], static fn (?\Socket $s): bool => $s instanceof \Socket));

        $queue = array_values($devices);
        $qIdx = 0;
        $qCount = count($queue);

        /** @var array<int, array<string, mixed>> $inflightByReq */
        $inflightByReq = [];
        $activeCount = 0;

        $okDevices = 0;
        $partialDevices = 0;
        $errDevices = 0;
        $attemptedDevices = 0;
        $skippedDevices = 0;
        $succeededModules = 0;
        $packetsSent = 0;
        $retriesTotal = 0;
        $portsPolled = 0;
        $procsPolled = 0;
        $memsPolled = 0;
        $sensorsPolled = 0;
        $storagesPolled = 0;
        $bgpPolled = 0;

        $portUpdates = [];
        $portCounters = [];
        $procUpdates = [];
        $memUpdates = [];
        $sensorUpdates = [];
        $storageUpdates = [];
        $bgpUpdates = [];
        $rrdLines = [];
        $rrdItems = [];
        $tsdbLines = [];
        $redisStates = [];

        $rrdEnabled = (bool) $cfg->get('rrdcached', 'enabled', false);
        // Local RRD storage can be active even when rrdcached is disabled (e.g. rrd.enable=true without rrdcached)
        $rrdActive = $rrdEnabled || (bool) $cfg->get('rrdcached', 'rrd_enabled', false);
        $rrdDir = rtrim((string) $cfg->get('rrdcached', 'rrd_dir', '/opt/librenms/rrd'), '/');
        $rrdOnlyExisting = (bool) $cfg->get('rrdcached', 'only_existing_files', true);
        $tsdbEnabled = (bool) $cfg->get('tsdb', 'enabled', false);
        $metaOnly = (bool) $cfg->get('database', 'metadata_changes_only', true);

        $finishDevice = function (array $st, bool $ok) use (
            &$okDevices, &$partialDevices, &$errDevices, &$attemptedDevices, &$skippedDevices, &$succeededModules,
            &$portsPolled, &$procsPolled, &$memsPolled, &$sensorsPolled, &$storagesPolled, &$bgpPolled,
            &$portUpdates, &$portCounters, &$procUpdates, &$memUpdates, &$sensorUpdates, &$storageUpdates, &$bgpUpdates, &$rrdLines, &$rrdItems, &$tsdbLines, &$redisStates,
            $rrdEnabled, $rrdActive, $rrdDir, $rrdOnlyExisting, $tsdbEnabled, $metaOnly, $pollPorts, $pollProcs, $pollMems, $pollSensors, $pollStorage, $pollBgp
        ): void {
            $devTs = time();
            $dev = $st['dev'];
            $did = $dev['device_id'];
            $portsAttempted = $pollPorts && ($dev['ports_eligible'] ?? true) && $dev['version'] !== 1 && count($dev['ports']) > 0;
            $procsAttempted = $pollProcs && ($dev['processors_complete'] ?? true) && count($dev['processors']) > 0;
            $memsAttempted = $pollMems && ($dev['mempools_complete'] ?? true) && count($dev['mempools']) > 0;
            $sensorsAttempted = $pollSensors && ($dev['sensors_complete'] ?? false) && count($dev['sensors'] ?? []) > 0;
            $storageAttempted = $pollStorage && ($dev['storage_complete'] ?? false) && count($dev['storages'] ?? []) > 0;
            $bgpAttempted = $pollBgp && ($dev['bgp_complete'] ?? false) && count($dev['bgp_peers'] ?? []) > 0;

            $anyModuleAttempted = $portsAttempted || $procsAttempted || $memsAttempted || $sensorsAttempted || $storageAttempted || $bgpAttempted;
            if (! $anyModuleAttempted) {
                $skippedDevices++;
                $redisStates[] = [
                    'device_id' => $did,
                    'ts' => $devTs,
                    'ports_ok' => ($pollPorts && ! ($dev['ports_eligible'] ?? true)) ? false : null,
                    'procs_ok' => ($pollProcs && ! ($dev['processors_complete'] ?? true)) ? false : null,
                    'mems_ok' => ($pollMems && ! ($dev['mempools_complete'] ?? true)) ? false : null,
                    'sensors_ok' => ($pollSensors && ! ($dev['sensors_complete'] ?? false)) ? false : null,
                    'storage_ok' => ($pollStorage && ! ($dev['storage_complete'] ?? false)) ? false : null,
                    'bgp_ok' => ($pollBgp && ! ($dev['bgp_complete'] ?? false)) ? false : null,
                ];

                return;
            }

            $attemptedDevices++;
            if (! $ok) {
                $errDevices++;
                $redisStates[] = [
                    'device_id' => $did,
                    'ts' => $devTs,
                    'ports_ok' => $portsAttempted ? false : ($pollPorts && ! ($dev['ports_eligible'] ?? true) ? false : null),
                    'procs_ok' => $procsAttempted ? false : ($pollProcs && ! ($dev['processors_complete'] ?? true) ? false : null),
                    'mems_ok' => $memsAttempted ? false : ($pollMems && ! ($dev['mempools_complete'] ?? true) ? false : null),
                    'sensors_ok' => $sensorsAttempted ? false : ($pollSensors && ! ($dev['sensors_complete'] ?? false) ? false : null),
                    'storage_ok' => $storageAttempted ? false : ($pollStorage && ! ($dev['storage_complete'] ?? false) ? false : null),
                    'bgp_ok' => $bgpAttempted ? false : ($pollBgp && ! ($dev['bgp_complete'] ?? false) ? false : null),
                ];

                return;
            }
            $host = (string) $dev['hostname'];
            $safeHost = self::safeRrdName(trim($host, '[]'));
            $hostTag = Sinks::escapeTag($host);

            $pOk = $portsAttempted ? false : ($pollPorts && ! ($dev['ports_eligible'] ?? true) ? false : null);
            if ($portsAttempted && empty($st['ports_error'])) {
                $portBatch = self::formatPortSamples(
                    deviceId: $did,
                    hostname: $host,
                    portsInventory: $dev['ports'],
                    portData: $st['port_data'],
                    devTs: $devTs,
                    rrdEnabled: $rrdEnabled,
                    rrdActive: $rrdActive,
                    rrdDir: $rrdDir,
                    rrdOnlyExisting: $rrdOnlyExisting,
                    tsdbEnabled: $tsdbEnabled,
                    metaOnly: $metaOnly,
                    excludedColumns: is_array($dev['port_excluded_columns'] ?? null) ? $dev['port_excluded_columns'] : [],
                    discoveredColumns: is_array($dev['port_discovered_columns'] ?? null) ? $dev['port_discovered_columns'] : null,
                    narrowCountersChecked: (bool) ($st['narrow_checked'] ?? false),
                );
                $pOk = $portBatch['ports_ok'];
                if ($pOk) {
                    $portsPolled += $portBatch['complete_ports'];
                    array_push($portUpdates, ...$portBatch['port_updates']);
                    array_push($portCounters, ...$portBatch['port_counters']);
                    foreach ($portBatch['rrd_lines'] as $line) {
                        $rrdLines[] = $line;
                        $rrdItems[] = ['line' => $line, 'device_id' => $did, 'module' => 'ports'];
                    }
                    array_push($tsdbLines, ...$portBatch['tsdb_lines']);
                }
            }

            $prOk = $procsAttempted ? false : ($pollProcs && ! ($dev['processors_complete'] ?? true) ? false : null);
            $expectedProcs = count($dev['processors']);
            $devProcsOk = 0;
            $missingProcRrds = 0;
            $devProcUpdates = [];
            $devProcRrd = [];
            $devProcTsdb = [];
            if ($procsAttempted && empty($st['scalar_error'])) {
                foreach ($dev['processors'] as $pr) {
                    $oid = '.' . ltrim($pr['oid'], '.');
                    $rawNum = self::extractNumber($st['scalar_data'][$oid] ?? null);
                    if ($rawNum !== null) {
                        $devProcsOk++;
                        $prec = (int) $pr['precision'];
                        if ($prec === 0) {
                            $prec = 1;
                        }
                        $base = $prec < 0 ? 100.0 : 0.0;
                        // Match stock Processor model / Modules\Processors precision (fractional, unclamped >100%)
                        $usage = round($base + ($rawNum / $prec), 2);
                        $devProcUpdates[] = ['device_id' => $did, 'id' => $pr['processor_id'], 'usage' => $usage, 'sample_ts' => $devTs];
                        if ($rrdEnabled) {
                            $safeType = self::safeRrdName((string) $pr['type']);
                            $safeIdx = self::safeRrdName((string) $pr['index']);
                            $rel = "{$safeHost}/processor-{$safeType}-{$safeIdx}.rrd";
                            if ($rrdOnlyExisting && ! is_file("{$rrdDir}/{$rel}")) {
                                $missingProcRrds++;
                            } else {
                                $devProcRrd[] = "UPDATE {$rel} {$devTs}:{$usage}";
                            }
                        }
                        if ($tsdbEnabled) {
                            $ptTag = Sinks::escapeTag((string) $pr['type']);
                            $piTag = Sinks::escapeTag((string) $pr['index']);
                            $devProcTsdb[] = "processors,hostname={$hostTag},processor_id={$pr['processor_id']},processor_type={$ptTag},processor_index={$piTag} usage={$usage} {$devTs}";
                        }
                    }
                }
                $prOk = $devProcsOk === $expectedProcs && $missingProcRrds === 0;
                if ($prOk) {
                    $procsPolled += $devProcsOk;
                    array_push($procUpdates, ...$devProcUpdates);
                    foreach ($devProcRrd as $line) {
                        $rrdLines[] = $line;
                        $rrdItems[] = ['line' => $line, 'device_id' => $did, 'module' => 'processors'];
                    }
                    array_push($tsdbLines, ...$devProcTsdb);
                }
            }

            $mOk = $memsAttempted ? false : ($pollMems && ! ($dev['mempools_complete'] ?? true) ? false : null);
            $expectedMems = count($dev['mempools']);
            $devMemsOk = 0;
            $missingMemRrds = 0;
            $devMemUpdates = [];
            $devMemRrd = [];
            $devMemTsdb = [];
            if ($memsAttempted && empty($st['scalar_error'])) {
                foreach ($dev['mempools'] as $mp) {
                    $prec = max(1, (int) $mp['precision']);
                    $rawTotalVal = $mp['total_oid'] !== '' ? self::extractNumber($st['scalar_data'][$mp['total_oid']] ?? null) : null;
                    $rawUsedVal = $mp['used_oid'] !== '' ? self::extractNumber($st['scalar_data'][$mp['used_oid']] ?? null) : null;
                    $rawFreeVal = $mp['free_oid'] !== '' ? self::extractNumber($st['scalar_data'][$mp['free_oid']] ?? null) : null;
                    $rawPerc = $mp['perc_oid'] !== '' ? self::extractNumber($st['scalar_data'][$mp['perc_oid']] ?? null) : null;

                    // Reject HOST-RESOURCES-MIB -1 unknown sentinels instead of wrapping to 16 TiB
                    if ($rawTotalVal === -1.0 || $rawUsedVal === -1.0 || $rawFreeVal === -1.0) {
                        continue;
                    }
                    $rawTotal = self::correctSigned32Overflow($rawTotalVal);
                    $staticTotalUnits = $prec > 0 ? ((int) ($mp['total_static'] ?? 0)) / $prec : 0.0;
                    $maxUnits = $rawTotal ?? ($staticTotalUnits > 0.0 ? $staticTotalUnits : null);
                    $rawUsed = self::correctSigned32Overflow($rawUsedVal, $maxUnits);
                    $rawFree = self::correctSigned32Overflow($rawFreeVal, $maxUnits);
                    if (($mp['used_oid'] !== '' && $rawUsedVal !== null && $rawUsed === null) || ($mp['free_oid'] !== '' && $rawFreeVal !== null && $rawFree === null)) {
                        continue;
                    }

                    $total = $rawTotal !== null
                        ? (int) round($rawTotal * $prec)
                        : ($rawUsed !== null && $rawFree !== null
                            ? (int) round(($rawUsed + $rawFree) * $prec)
                            : (int) ($mp['total_static'] ?? 0));
                    if ($total <= 0) {
                        continue;
                    }

                    // Normalize/reject out-of-range perc OIDs (>100, e.g. tenths of percent handled by PHP)
                    if ($rawPerc !== null && ($rawPerc < 0.0 || $rawPerc > 100.0)) {
                        if ($rawUsed === null && $rawFree === null) {
                            continue;
                        }
                        $rawPerc = null;
                    }

                    if ($rawUsed !== null) {
                        $used = max(0, (int) round($rawUsed * $prec));
                        $free = $rawFree !== null ? max(0, (int) round($rawFree * $prec)) : max(0, $total - $used);
                    } elseif ($rawFree !== null) {
                        $free = max(0, (int) round($rawFree * $prec));
                        $used = max(0, $total - $free);
                    } elseif ($rawPerc !== null) {
                        $used = max(0, (int) round($total * ($rawPerc / 100.0)));
                        $free = max(0, $total - $used);
                    } else {
                        continue;
                    }

                    $devMemsOk++;
                    $perc = $rawPerc !== null
                        ? (int) round($rawPerc)
                        : (int) round(max(0.0, min(100.0, ($used / $total) * 100.0)));
                    $devMemUpdates[] = ['device_id' => $did, 'id' => $mp['mempool_id'], 'perc' => $perc, 'used' => $used, 'total' => $total, 'free' => $free, 'sample_ts' => $devTs];
                    if ($rrdEnabled) {
                        $mpClass = (string) ($mp['class'] ?? '');
                        $safeType = self::safeRrdName((string) $mp['type']);
                        $safeClass = self::safeRrdName($mpClass);
                        $safeIdx = self::safeRrdName((string) $mp['index']);
                        $rel = $mpClass !== ''
                            ? "{$safeHost}/mempool-{$safeType}-{$safeClass}-{$safeIdx}.rrd"
                            : "{$safeHost}/mempool-{$safeType}-{$safeIdx}.rrd";
                        if ($rrdOnlyExisting && ! is_file("{$rrdDir}/{$rel}") && $mpClass !== '') {
                            $rel = "{$safeHost}/mempool-{$safeType}-{$safeIdx}.rrd";
                        }
                        if ($rrdOnlyExisting && ! is_file("{$rrdDir}/{$rel}")) {
                            $missingMemRrds++;
                        } else {
                            $devMemRrd[] = "UPDATE {$rel} {$devTs}:{$used}:{$free}";
                        }
                    }
                    if ($tsdbEnabled) {
                        $mtTag = Sinks::escapeTag((string) $mp['type']);
                        $mcTag = Sinks::escapeTag((string) ($mp['class'] ?: 'system'));
                        $miTag = Sinks::escapeTag((string) $mp['index']);
                        $devMemTsdb[] = "mempool,hostname={$hostTag},mempool_id={$mp['mempool_id']},mempool_type={$mtTag},mempool_class={$mcTag},mempool_index={$miTag} used={$used},free={$free},perc={$perc} {$devTs}";
                    }
                }
                $mOk = $devMemsOk === $expectedMems && $missingMemRrds === 0;
                if ($mOk) {
                    $memsPolled += $devMemsOk;
                    array_push($memUpdates, ...$devMemUpdates);
                    foreach ($devMemRrd as $line) {
                        $rrdLines[] = $line;
                        $rrdItems[] = ['line' => $line, 'device_id' => $did, 'module' => 'mempools'];
                    }
                    array_push($tsdbLines, ...$devMemTsdb);
                }
            }

            $sOk = $sensorsAttempted ? false : ($pollSensors && ! ($dev['sensors_complete'] ?? false) ? false : null);
            $devSensors = $dev['sensors'] ?? [];
            if ($sensorsAttempted && empty($st['scalar_error'])) {
                $devSensorsOk = 0;
                $missingSensorRrds = 0;
                $devSensorUpdates = [];
                $devSensorRrd = [];
                $devSensorTsdb = [];
                foreach ($devSensors as $sn) {
                    $rawNum = self::extractNumber($st['scalar_data'][$sn['oid']] ?? null);
                    $divisor = (float) ($sn['divisor'] ?? 1.0);
                    $multiplier = (float) ($sn['multiplier'] ?? 1.0);
                    // Reject LibreNMS invalid sentinel (-32768), zero divisor, and non-finite raw/scaled numbers
                    if ($rawNum !== null && is_finite($rawNum) && $rawNum !== -32768.0 && $divisor !== 0.0 && is_finite($divisor) && is_finite($multiplier)) {
                        // Preserve full precision for high-divisor sensors (e.g. micro/pico optical power)
                        $val = ($rawNum * $multiplier) / $divisor;
                        if (! is_finite($val)) {
                            continue;
                        }
                        $devSensorsOk++;
                        $valFmt = sprintf('%.17g', $val);
                        $devSensorUpdates[] = ['device_id' => $did, 'id' => $sn['sensor_id'], 'val' => $val, 'sample_ts' => $devTs];
                        $sensorDescr = (string) ($sn['sensor_descr'] ?? '');
                        if ($rrdEnabled) {
                            $safeClass = self::safeRrdName((string) $sn['class']);
                            $safeType = self::safeRrdName((string) $sn['type']);
                            $rrdId = (($sn['use_sensor_descr'] ?? false) && $sensorDescr !== '')
                                ? self::safeRrdName($sensorDescr)
                                : self::safeRrdName((string) $sn['index']);
                            $rel = "{$safeHost}/sensor-{$safeClass}-{$safeType}-{$rrdId}.rrd";
                            if ($rrdOnlyExisting && ! is_file("{$rrdDir}/{$rel}")) {
                                $missingSensorRrds++;
                            } else {
                                $devSensorRrd[] = "UPDATE {$rel} {$devTs}:{$valFmt}";
                            }
                        }
                        if ($tsdbEnabled) {
                            $cTag = Sinks::escapeTag((string) $sn['class']);
                            $tTag = Sinks::escapeTag((string) $sn['type']);
                            $iTag = Sinks::escapeTag((string) $sn['index']);
                            $descrPart = $sensorDescr !== '' ? ',sensor_descr=' . Sinks::escapeTag($sensorDescr) : '';
                            $devSensorTsdb[] = "sensor,hostname={$hostTag},sensor_id={$sn['sensor_id']},sensor_class={$cTag},sensor_type={$tTag},sensor_index={$iTag}{$descrPart} sensor={$valFmt} {$devTs}";
                        }
                    }
                }
                $sOk = $devSensorsOk === count($devSensors) && $missingSensorRrds === 0;
                if ($sOk) {
                    $sensorsPolled += $devSensorsOk;
                    array_push($sensorUpdates, ...$devSensorUpdates);
                    foreach ($devSensorRrd as $line) {
                        $rrdLines[] = $line;
                        $rrdItems[] = ['line' => $line, 'device_id' => $did, 'module' => 'sensors'];
                    }
                    array_push($tsdbLines, ...$devSensorTsdb);
                }
            }

            // Storage offload via StorageBgpOffload
            $stOk = $storageAttempted ? false : ($pollStorage && ! ($dev['storage_complete'] ?? false) ? false : null);
            $devStorages = $dev['storages'] ?? [];
            if ($storageAttempted && empty($st['scalar_error'])) {
                $numericScalars = [];
                foreach ($st['scalar_data'] as $k => $v) {
                    $num = self::extractNumber($v);
                    if ($num !== null) {
                        $numericScalars[$k] = $num;
                    }
                }
                $devStorageOk = 0;
                $missingStRrds = 0;
                $devStUpdates = [];
                $devStRrd = [];
                $devStTsdb = [];
                foreach ($devStorages as $sr) {
                    $computed = StorageBgpOffload::computeStorageRow($sr, $numericScalars);
                    if ($computed === null) {
                        continue;
                    }
                    $devStorageOk++;
                    $computed['device_id'] = $did;
                    $computed['sample_ts'] = $devTs;
                    $devStUpdates[] = $computed;
                    if ($rrdEnabled) {
                        $safeType = self::safeRrdName((string) ($sr['type'] ?? ''));
                        $safeDescr = self::safeRrdName((string) ($sr['storage_descr'] ?? ''));
                        $rel = "{$safeHost}/storage-{$safeType}-{$safeDescr}.rrd";
                        if ($rrdOnlyExisting && ! is_file("{$rrdDir}/{$rel}")) {
                            $missingStRrds++;
                        } else {
                            $devStRrd[] = "UPDATE {$rel} {$devTs}:{$computed['storage_used']}:{$computed['storage_free']}";
                        }
                    }
                    if ($tsdbEnabled) {
                        $typeTag = Sinks::escapeTag((string) ($sr['type'] ?? ''));
                        $descrTag = Sinks::escapeTag((string) ($sr['storage_descr'] ?? ''));
                        $devStTsdb[] = "storage,hostname={$hostTag},type={$typeTag},descr={$descrTag} used={$computed['storage_used']},free={$computed['storage_free']},perc={$computed['storage_perc']} {$devTs}";
                    }
                }
                $stOk = $devStorageOk === count($devStorages) && $missingStRrds === 0;
                if ($stOk) {
                    $storagesPolled += $devStorageOk;
                    array_push($storageUpdates, ...$devStUpdates);
                    foreach ($devStRrd as $line) {
                        $rrdLines[] = $line;
                        $rrdItems[] = ['line' => $line, 'device_id' => $did, 'module' => 'storage'];
                    }
                    array_push($tsdbLines, ...$devStTsdb);
                }
            }

            // BGP peers offload via StorageBgpOffload
            $bOk = $bgpAttempted ? false : ($pollBgp && ! ($dev['bgp_complete'] ?? false) ? false : null);
            $devPeers = $dev['bgp_peers'] ?? [];
            if ($bgpAttempted && empty($st['scalar_error'])) {
                $numericScalars = [];
                foreach ($st['scalar_data'] as $k => $v) {
                    $num = self::extractNumber($v);
                    if ($num !== null) {
                        $numericScalars[$k] = $num;
                    }
                }
                $devBgpOk = 0;
                $missingBgpRrds = 0;
                $devBgpUpdates = [];
                $devBgpRrd = [];
                $devBgpTsdb = [];
                foreach ($devPeers as $peer) {
                    $computed = StorageBgpOffload::computeBgpPeerRow($peer, $numericScalars, $host, $devTs);
                    if ($computed === null) {
                        continue;
                    }
                    $devBgpOk++;
                    $tsdbLine = $computed['tsdb_line'];
                    unset($computed['tsdb_line']);
                    $computed['device_id'] = $did;
                    $computed['sample_ts'] = $devTs;
                    $devBgpUpdates[] = $computed;
                    if ($rrdEnabled) {
                        $safePeer = self::safeRrdName((string) $peer['bgpPeerIdentifier']);
                        $rel = "{$safeHost}/bgp-{$safePeer}.rrd";
                        if ($rrdOnlyExisting && ! is_file("{$rrdDir}/{$rel}")) {
                            $missingBgpRrds++;
                        } else {
                            $devBgpRrd[] = "UPDATE {$rel} {$devTs}:{$computed['bgpPeerOutUpdates']}:{$computed['bgpPeerInUpdates']}:{$computed['bgpPeerOutTotalMessages']}:{$computed['bgpPeerInTotalMessages']}:{$computed['bgpPeerFsmEstablishedTime']}";
                        }
                    }
                    if ($tsdbEnabled) {
                        $devBgpTsdb[] = $tsdbLine;
                    }
                }
                $bOk = $devBgpOk === count($devPeers) && $missingBgpRrds === 0;
                if ($bOk) {
                    $bgpPolled += $devBgpOk;
                    array_push($bgpUpdates, ...$devBgpUpdates);
                    foreach ($devBgpRrd as $line) {
                        $rrdLines[] = $line;
                        $rrdItems[] = ['line' => $line, 'device_id' => $did, 'module' => 'bgp-peers'];
                    }
                    array_push($tsdbLines, ...$devBgpTsdb);
                }
            }

            $deviceSucceededModules = ($portsAttempted && $pOk === true ? 1 : 0)
                + ($procsAttempted && $prOk === true ? 1 : 0)
                + ($memsAttempted && $mOk === true ? 1 : 0)
                + ($sensorsAttempted && $sOk === true ? 1 : 0)
                + ($storageAttempted && $stOk === true ? 1 : 0)
                + ($bgpAttempted && $bOk === true ? 1 : 0);
            $succeededModules += $deviceSucceededModules;

            $anyAttemptedFailed = ($portsAttempted && $pOk !== true)
                || ($procsAttempted && $prOk !== true)
                || ($memsAttempted && $mOk !== true)
                || ($sensorsAttempted && $sOk !== true)
                || ($storageAttempted && $stOk !== true)
                || ($bgpAttempted && $bOk !== true);

            if ($deviceSucceededModules === 0) {
                $errDevices++;
            } elseif (! empty($st['ports_error']) || ! empty($st['scalar_error']) || $anyAttemptedFailed) {
                $partialDevices++;
            } else {
                $okDevices++;
            }

            $redisStates[] = [
                'device_id' => $did,
                'ts' => $devTs,
                'ports_ok' => $pOk,
                'procs_ok' => $prOk,
                'mems_ok' => $mOk,
                'sensors_ok' => $sOk,
                'storage_ok' => $stOk,
                'bgp_ok' => $bOk,
            ];
        };

        $sendStep = function (array $st) use (&$inflightByReq, &$packetsSent, &$activeCount, $sock4, $sock6, $minTimeoutSec, $maxTimeoutSec, $finishDevice): void {
            // Cryptographically random per-request ID prevents off-path sequence prediction
            do {
                $reqId = random_int(1000, 2_000_000_000);
            } while (isset($inflightByReq[$reqId]));
            $st['req_id'] = $reqId;
            $dev = $st['dev'];
            $target = self::normalizeTargetIp((string) $dev['ip']);
            if ($target === null) {
                $activeCount--;
                $finishDevice($st, false);

                return;
            }
            $sock = $target['is_v6'] ? $sock6 : $sock4;
            if (! $sock instanceof \Socket) {
                $activeCount--;
                $finishDevice($st, false);

                return;
            }
            $engKey = (string) ($st['eng_key'] ?? "{$target['ip']}:{$dev['port']}");

            try {
                if ($st['phase'] === 'v3_disc') {
                    $pkt = SnmpV3::buildDiscovery($reqId, $reqId);
                } else {
                    if ($dev['version'] === 3) {
                        if (! isset($this->v3EngineCache[$engKey])) {
                            $st['resume_phase'] = $st['phase'];
                            $st['phase'] = 'v3_disc';
                            $pkt = SnmpV3::buildDiscovery($reqId, $reqId);
                        } else {
                            if ($st['phase'] === 'ports') {
                                $oids = $st['cursors'];
                                $perColRep = max(1, intdiv($st['max_rep'], max(1, count($oids))));
                                $pdu = Ber::buildGetBulkPdu($reqId, $perColRep, $oids);
                            } else {
                                $pdu = Ber::buildGetPdu($reqId, $st['get_oids']);
                            }
                            $pkt = SnmpV3::buildAuthenticated($reqId, $pdu, $dev['v3'], $this->v3EngineCache[$engKey]);
                        }
                    } else {
                        if ($st['phase'] === 'ports') {
                            $oids = $st['cursors'];
                            $perColRep = max(1, intdiv($st['max_rep'], max(1, count($oids))));
                            $pdu = Ber::buildGetBulkPdu($reqId, $perColRep, $oids);
                        } else {
                            $pdu = Ber::buildGetPdu($reqId, $st['get_oids']);
                        }
                        $pkt = Ber::wrapV2c($dev['community'], $pdu, $dev['version'] === 1 ? 0 : 1);
                    }
                }
            } catch (\Throwable) {
                $activeCount--;
                $finishDevice($st, false);

                return;
            }

            $sent = @socket_sendto($sock, $pkt, strlen($pkt), 0, $target['ip'], $dev['port']);
            if ($sent === false) {
                $errno = socket_last_error($sock);
                socket_clear_error($sock);
                $hard = (defined('SOCKET_EMSGSIZE') && $errno === SOCKET_EMSGSIZE)
                    || (defined('SOCKET_ENETUNREACH') && $errno === SOCKET_ENETUNREACH)
                    || (defined('SOCKET_EHOSTUNREACH') && $errno === SOCKET_EHOSTUNREACH)
                    || (defined('SOCKET_EINVAL') && $errno === SOCKET_EINVAL);
                if ($hard) {
                    $activeCount--;
                    $finishDevice($st, false);

                    return;
                }
                $transient = (defined('SOCKET_EAGAIN') && $errno === SOCKET_EAGAIN)
                    || (defined('SOCKET_EWOULDBLOCK') && $errno === SOCKET_EWOULDBLOCK)
                    || (defined('SOCKET_ENOBUFS') && $errno === SOCKET_ENOBUFS);
                if ($transient) {
                    $sent = @socket_sendto($sock, $pkt, strlen($pkt), 0, $target['ip'], $dev['port']);
                    if ($sent === false) {
                        socket_clear_error($sock);
                    }
                }
            }
            if ($sent !== false) {
                $packetsSent++;
            }

            // Adaptive retry backoff bounded between min_timeout_ms and max_timeout_ms
            $stepTimeout = min($maxTimeoutSec, $minTimeoutSec * (1 + (int) $st['retries']));
            $st['deadline'] = microtime(true) + $stepTimeout;
            $inflightByReq[$reqId] = $st;
        };

        $collectScalarOids = static function (array $dev) use ($pollProcs, $pollMems, $pollSensors, $pollStorage, $pollBgp): array {
            $oids = [];
            if ($pollProcs && ($dev['processors_complete'] ?? true)) {
                foreach ($dev['processors'] as $pr) {
                    if ($pr['oid'] !== '') {
                        $oids[] = '.' . ltrim($pr['oid'], '.');
                    }
                }
            }
            if ($pollMems && ($dev['mempools_complete'] ?? true)) {
                foreach ($dev['mempools'] as $mp) {
                    foreach (['used_oid', 'free_oid', 'total_oid', 'perc_oid'] as $k) {
                        if (! empty($mp[$k])) {
                            $oids[] = '.' . ltrim((string) $mp[$k], '.');
                        }
                    }
                }
            }
            if ($pollSensors && ($dev['sensors_complete'] ?? false)) {
                foreach ($dev['sensors'] ?? [] as $sn) {
                    $oids[] = $sn['oid'];
                }
            }
            if ($pollStorage && ($dev['storage_complete'] ?? false)) {
                array_push($oids, ...StorageBgpOffload::buildStorageOids($dev['storages'] ?? []));
            }
            if ($pollBgp && ($dev['bgp_complete'] ?? false)) {
                array_push($oids, ...StorageBgpOffload::buildBgpPeerOids($dev['bgp_peers'] ?? []));
            }

            return array_values(array_unique($oids));
        };

        $advanceScalarOrFinish = function (array $st) use (&$activeCount, $sendStep, $finishDevice, $collectScalarOids, $maxOidsPerGet): void {
            $oids = $collectScalarOids($st['dev']);
            if ($oids !== []) {
                $st['phase'] = 'scalar_get';
                $st['get_oids'] = array_slice($oids, 0, $maxOidsPerGet);
                $st['get_rem'] = array_slice($oids, $maxOidsPerGet);
                $st['retries'] = 0;
                $sendStep($st);
            } else {
                $activeCount--;
                $finishDevice($st, true);
            }
        };

        $advancePortsFallbackOrScalar = function (array $st) use ($sendStep, $advanceScalarOrFinish, $maxOidsPerGet): void {
            $fallback = self::collectSuspectFallbackOids(
                $st['dev'],
                $st['port_data'],
                $st['port_groups'] ?? self::PORT_GROUPS,
            );
            if ($fallback['oids'] === []) {
                $st['narrow_checked'] = true;
                $advanceScalarOrFinish($st);

                return;
            }
            $st['phase'] = 'ports_fallback_get';
            $st['fallback_oid_map'] = $fallback['map'];
            $st['get_oids'] = array_slice($fallback['oids'], 0, $maxOidsPerGet);
            $st['get_rem'] = array_slice($fallback['oids'], $maxOidsPerGet);
            $st['retries'] = 0;
            $sendStep($st);
        };

        $startDevice = function (array $dev) use (&$activeCount, $maxRepInit, $pollPorts, $sendStep, $collectScalarOids, $advanceScalarOrFinish, $finishDevice): void {
            $activeCount++;
            $target = self::normalizeTargetIp((string) ($dev['ip'] ?? ''));
            $engKey = $target !== null ? "{$target['ip']}:{$dev['port']}" : "{$dev['ip']}:{$dev['port']}";
            $portGroups = self::buildPortWalkGroups($dev);
            $st = [
                'dev' => $dev,
                'eng_key' => $engKey,
                'phase' => 'ports',
                'resume_phase' => 'ports',
                'group_idx' => 0,
                'port_groups' => $portGroups,
                'bases' => $portGroups[0] ?? [],
                'cursors' => $portGroups[0] ?? [],
                'pending_col_batches' => [],
                'walk_steps' => 0,
                'max_rep' => $maxRepInit,
                'retries' => 0,
                'v3_resyncs' => 0,
                'port_data' => [],
                'narrow_checked' => false,
                'fallback_oid_map' => [],
                'scalar_data' => [],
                'ports_error' => false,
                'scalar_error' => false,
                'get_oids' => [],
                'get_rem' => [],
                'req_id' => 0,
                'deadline' => 0.0,
            ];
            $portsAttempted = $pollPorts && ($dev['ports_eligible'] ?? true) && $dev['version'] !== 1 && $dev['ports'] !== [];
            $hasPortsWork = $portsAttempted && $portGroups !== [];
            $scalarOids = $collectScalarOids($dev);
            if (! $hasPortsWork && $scalarOids === []) {
                if ($portsAttempted && $portGroups === []) {
                    $st['ports_error'] = true;
                }
                $activeCount--;
                $finishDevice($st, true);

                return;
            }
            if ($target === null) {
                $activeCount--;
                $finishDevice($st, false);

                return;
            }
            if ($dev['version'] === 3) {
                if (! is_array($dev['v3'])) {
                    $activeCount--;
                    $finishDevice($st, false);

                    return;
                }
                if (! isset($this->v3EngineCache[$engKey])) {
                    $st['resume_phase'] = 'ports';
                    $st['phase'] = 'v3_disc';
                    $sendStep($st);

                    return;
                }
            }
            if ($hasPortsWork) {
                $sendStep($st);
            } else {
                $advanceScalarOrFinish($st);
            }
        };

        try {
            // Main non-blocking event loop
            while ($qIdx < $qCount || $activeCount > 0) {
                if ($shouldStop !== null && $shouldStop()) {
                    foreach ($inflightByReq as $st) {
                        $activeCount--;
                        $finishDevice($st, false);
                    }
                    $inflightByReq = [];
                    break;
                }
                while ($activeCount < $concurrency && $qIdx < $qCount) {
                    $startDevice($queue[$qIdx++]);
                }

                if ($activeCount === 0) {
                    break;
                }

                $read = $activeSocks;
                $w = null;
                $e = null;
                $n = @socket_select($read, $w, $e, 0, 5000);

                if ($n !== false && $n > 0) {
                    foreach ($read as $sock) {
                        for ($d = 0; $d < 512; $d++) {
                            $buf = '';
                            $fromIp = '';
                            $fromPort = 0;
                            $bytes = @socket_recvfrom($sock, $buf, 65535, MSG_DONTWAIT, $fromIp, $fromPort);
                            if ($bytes === false || $bytes <= 0) {
                                break;
                            }
                            $outer = Ber::decTlv($buf, 0, $bytes);
                            if ($outer === null || $outer[0] !== Ber::TAG_SEQ) {
                                continue;
                            }
                            $mEnd = $outer[1] + $outer[2];
                            $verTlv = Ber::decTlv($buf, $outer[1], $mEnd);
                            if ($verTlv === null || $verTlv[0] !== Ber::TAG_INT) {
                                continue;
                            }
                            $ver = Ber::decIntStrict($buf, $verTlv[1], $verTlv[2], 5);
                            if ($ver === null) {
                                continue;
                            }

                            if ($ver === 3) {
                                $hdrPeek = Ber::decTlv($buf, $verTlv[3], $mEnd);
                                if ($hdrPeek === null || $hdrPeek[0] !== Ber::TAG_SEQ) {
                                    continue;
                                }
                                $midPeek = Ber::decTlv($buf, $hdrPeek[1], $hdrPeek[1] + $hdrPeek[2]);
                                if ($midPeek === null || $midPeek[0] !== Ber::TAG_INT) {
                                    continue;
                                }
                                $msgId = Ber::decIntStrict($buf, $midPeek[1], $midPeek[2], 5);
                                if ($msgId === null || ! isset($inflightByReq[$msgId])) {
                                    continue;
                                }
                                $st = $inflightByReq[$msgId];
                                // Strictly bind incoming SNMPv3 packet to an SNMPv3 device with valid credentials
                                if (
                                    $st['dev']['version'] !== 3
                                    || ! is_array($st['dev']['v3'])
                                    || ! self::matchesPeer($fromIp, $fromPort, $st['dev']['ip'], $st['dev']['port'])
                                ) {
                                    continue;
                                }
                                $isDisc = $st['phase'] === 'v3_disc';
                                $engKey = (string) $st['eng_key'];
                                $expectedEng = $isDisc ? null : ($this->v3EngineCache[$engKey] ?? null);
                                $parsed = SnmpV3::parseResponse($buf, $verTlv[3], $mEnd, $st['dev']['v3'], allowUnauthReport: $isDisc, expectedEngine: $expectedEng);
                                if ($parsed === null && ! $isDisc && $st['v3_resyncs'] < 2) {
                                    // RFC 3414: agents send unauthenticated usmStatsUnknownEngineIDs Reports after reboot
                                    $unauthReport = SnmpV3::parseResponse($buf, $verTlv[3], $mEnd, $st['dev']['v3'], allowUnauthReport: true);
                                    if ($unauthReport !== null && $unauthReport['is_report']) {
                                        $hasUnknownEngineOid = false;
                                        foreach ($unauthReport['pdu']['varbinds'] as [$rOid]) {
                                            if ($rOid === '.1.3.6.1.6.3.15.1.1.4.0') {
                                                $hasUnknownEngineOid = true;
                                                break;
                                            }
                                        }
                                        if ($hasUnknownEngineOid) {
                                            unset($inflightByReq[$msgId], $this->v3EngineCache[$engKey]);
                                            $st['v3_resyncs']++;
                                            if ($st['phase'] !== 'v3_disc') {
                                                $st['resume_phase'] = $st['phase'];
                                                $st['phase'] = 'v3_disc';
                                            }
                                            $sendStep($st);
                                            continue;
                                        }
                                    }
                                }
                                if ($parsed === null) {
                                    // Invalid/spoofed packet: keep in-flight request intact until genuine reply or timeout
                                    continue;
                                }
                                unset($inflightByReq[$msgId]);

                                if ($isDisc) {
                                    if ($parsed['engine_id'] === '') {
                                        $activeCount--;
                                        $finishDevice($st, false);
                                        continue;
                                    }
                                    $latched = $parsed['boots'] >= 2147483647;
                                    $this->v3EngineCache[$engKey] = [
                                        'engine_id' => $parsed['engine_id'],
                                        'boots' => $latched ? 2147483647 : $parsed['boots'],
                                        'time' => $latched ? 0 : $parsed['time'],
                                        'synced_at' => microtime(true),
                                        'synced_mono' => hrtime(true) / 1e9,
                                    ];
                                    $resume = (string) ($st['resume_phase'] ?? 'ports');
                                    $st['retries'] = 0;
                                    if ($resume === 'scalar_get') {
                                        $st['phase'] = 'scalar_get';
                                        if ($st['get_oids'] !== []) {
                                            $sendStep($st);
                                        } else {
                                            $activeCount--;
                                            $finishDevice($st, true);
                                        }
                                    } elseif ($resume === 'ports_fallback_get') {
                                        $st['phase'] = 'ports_fallback_get';
                                        if ($st['get_oids'] !== []) {
                                            $sendStep($st);
                                        } else {
                                            $st['narrow_checked'] = true;
                                            $advanceScalarOrFinish($st);
                                        }
                                    } else {
                                        $st['phase'] = 'ports';
                                        if ($pollPorts && ($st['dev']['ports_eligible'] ?? true) && $st['dev']['ports'] !== []) {
                                            if (($st['port_groups'] ?? []) === []) {
                                                $st['ports_error'] = true;
                                                $advanceScalarOrFinish($st);
                                            } else {
                                                $sendStep($st);
                                            }
                                        } else {
                                            $advanceScalarOrFinish($st);
                                        }
                                    }
                                    continue;
                                }

                                // Update cached engine boots/time monotonically per RFC 3414 §3.2.7a; latch boots === 2147483647
                                if ($parsed['engine_id'] !== '') {
                                    $cached = $this->v3EngineCache[$engKey] ?? null;
                                    $newBoots = $parsed['boots'];
                                    $newTime = $parsed['time'];
                                    if ($cached !== null && $cached['engine_id'] === $parsed['engine_id']) {
                                        if ($cached['boots'] >= 2147483647 || $newBoots >= 2147483647) {
                                            $this->v3EngineCache[$engKey] = [
                                                'engine_id' => $parsed['engine_id'],
                                                'boots' => 2147483647,
                                                'time' => 0,
                                                'synced_at' => microtime(true),
                                                'synced_mono' => hrtime(true) / 1e9,
                                            ];
                                        } elseif ($newBoots > $cached['boots'] || ($newBoots === $cached['boots'] && $newTime > $cached['time'])) {
                                            $this->v3EngineCache[$engKey] = [
                                                'engine_id' => $parsed['engine_id'],
                                                'boots' => $newBoots,
                                                'time' => $newTime,
                                                'synced_at' => microtime(true),
                                                'synced_mono' => hrtime(true) / 1e9,
                                            ];
                                        }
                                    } else {
                                        $latched = $newBoots >= 2147483647;
                                        $this->v3EngineCache[$engKey] = [
                                            'engine_id' => $parsed['engine_id'],
                                            'boots' => $latched ? 2147483647 : $newBoots,
                                            'time' => $latched ? 0 : $newTime,
                                            'synced_at' => microtime(true),
                                            'synced_mono' => hrtime(true) / 1e9,
                                        ];
                                    }
                                }

                                // Only retry authenticated usmStatsNotInTimeWindows Reports; fail fast on permanent USM errors
                                if ($parsed['is_report']) {
                                    $reportOid = $parsed['report_oid'] ?? ($parsed['pdu']['varbinds'][0][0] ?? null);
                                    $isTimeWindow = $reportOid === '.1.3.6.1.6.3.15.1.1.2.0';
                                    if ($isTimeWindow && $st['v3_resyncs'] < 2 && $parsed['engine_id'] !== '' && $parsed['boots'] < 2147483647) {
                                        $st['v3_resyncs']++;
                                        $sendStep($st);
                                    } else {
                                        if (! $isTimeWindow || $parsed['boots'] < 2147483647) {
                                            unset($this->v3EngineCache[$engKey]);
                                        }
                                        $activeCount--;
                                        $finishDevice($st, false);
                                    }
                                    continue;
                                }
                                $pdu = $parsed['pdu'];
                                if ($pdu['tag'] !== Ber::PDU_RESPONSE) {
                                    continue;
                                }
                            } else {
                                $commTlv = Ber::decTlv($buf, $verTlv[3], $mEnd);
                                if ($commTlv === null || $commTlv[0] !== Ber::TAG_OCTET) {
                                    continue;
                                }
                                $respComm = substr($buf, $commTlv[1], $commTlv[2]);
                                // Peek req_id and verify in-flight request, version, peer, and community BEFORE parsing varbinds
                                $reqId = Ber::peekPduReqId($buf, $commTlv[3], $mEnd);
                                if ($reqId === null || ! isset($inflightByReq[$reqId])) {
                                    continue;
                                }
                                $st = $inflightByReq[$reqId];
                                $expectedVer = $st['dev']['version'] === 1 ? 0 : 1;
                                if (
                                    $st['dev']['version'] === 3
                                    || $ver !== $expectedVer
                                    || ! self::matchesPeer($fromIp, $fromPort, $st['dev']['ip'], $st['dev']['port'])
                                    || ! hash_equals((string) $st['dev']['community'], $respComm)
                                ) {
                                    continue;
                                }
                                $pdu = Ber::parsePdu($buf, $commTlv[3], $mEnd);
                                if ($pdu === null || $pdu['tag'] !== Ber::PDU_RESPONSE || $pdu['req_id'] !== $reqId) {
                                    continue;
                                }
                                unset($inflightByReq[$reqId]);
                            }

                            $errStatus = array_key_exists('err_status', $pdu) ? (int) $pdu['err_status'] : -1;
                            if ($st['phase'] === 'ports') {
                                if ($errStatus !== 0) {
                                    if ($errStatus === 1) {
                                        $nCols = max(1, count($st['bases']));
                                        $curPerCol = max(1, intdiv($st['max_rep'], $nCols));
                                        $newMaxRep = max($nCols, intdiv($st['max_rep'], 2));
                                        $newPerCol = max(1, intdiv($newMaxRep, $nCols));
                                        if ($newPerCol < $curPerCol) {
                                            $st['max_rep'] = $newMaxRep;
                                            $sendStep($st);
                                            continue;
                                        }
                                        if ($nCols > 1) {
                                            $half = max(1, intdiv($nCols, 2));
                                            $st['pending_col_batches'][] = [
                                                'bases' => array_slice($st['bases'], $half),
                                                'cursors' => array_slice($st['cursors'], $half),
                                            ];
                                            $st['bases'] = array_slice($st['bases'], 0, $half);
                                            $st['cursors'] = array_slice($st['cursors'], 0, $half);
                                            $st['max_rep'] = $half;
                                            $st['retries'] = 0;
                                            $sendStep($st);
                                            continue;
                                        }
                                    }
                                    $st['ports_error'] = true;
                                    $advanceScalarOrFinish($st);
                                    continue;
                                }
                                $bases = $st['bases'];
                                $nCols = count($bases);
                                if ($pdu['varbinds'] !== [] && count($pdu['varbinds']) < $nCols) {
                                    $st['ports_error'] = true;
                                    $advanceScalarOrFinish($st);
                                    continue;
                                }
                                $newCursors = [];
                                $newBases = [];
                                $lastOidPerCol = array_fill(0, $nCols, null);
                                $stillInSubtree = array_fill(0, $nCols, false);
                                $leftSubtree = array_fill(0, $nCols, false);

                                foreach ($pdu['varbinds'] as $vbIdx => [$oid, $vTag, $val]) {
                                    $colIdx = $vbIdx % $nCols;
                                    if ($leftSubtree[$colIdx]) {
                                        continue;
                                    }
                                    $base = $bases[$colIdx];
                                    if ($vTag === Ber::TAG_END_OF_MIB || $vTag === Ber::TAG_NO_SUCH_OBJ) {
                                        $leftSubtree[$colIdx] = true;
                                        $stillInSubtree[$colIdx] = false;
                                        continue;
                                    }
                                    $prefix = $base . '.';
                                    if (str_starts_with($oid, $prefix)) {
                                        $suffix = substr($oid, strlen($prefix));
                                        if ($suffix === '' || ! ctype_digit($suffix)) {
                                            $leftSubtree[$colIdx] = true;
                                            $stillInSubtree[$colIdx] = false;
                                            continue;
                                        }
                                        $ifIdx = (int) $suffix;
                                        if ($vTag !== Ber::TAG_NO_SUCH_INST && $val !== null) {
                                            $st['port_data'][$ifIdx][$base] = $val;
                                        }
                                        $lastOidPerCol[$colIdx] = $oid;
                                        $stillInSubtree[$colIdx] = true;
                                    } else {
                                        $leftSubtree[$colIdx] = true;
                                        $stillInSubtree[$colIdx] = false;
                                    }
                                }

                                for ($c = 0; $c < $nCols; $c++) {
                                    if (
                                        $stillInSubtree[$c]
                                        && $lastOidPerCol[$c] !== null
                                        && Ber::compareOids($lastOidPerCol[$c], $st['cursors'][$c]) > 0
                                    ) {
                                        $newBases[] = $bases[$c];
                                        $newCursors[] = $lastOidPerCol[$c];
                                    }
                                }

                                $st['walk_steps']++;
                                if ($newCursors !== [] && $st['walk_steps'] < self::MAX_WALK_STEPS) {
                                    $st['bases'] = $newBases;
                                    $st['cursors'] = $newCursors;
                                    $st['retries'] = 0;
                                    $sendStep($st);
                                } elseif ($newCursors !== [] && $st['walk_steps'] >= self::MAX_WALK_STEPS) {
                                    $st['ports_error'] = true;
                                    $advanceScalarOrFinish($st);
                                } elseif (! empty($st['pending_col_batches'])) {
                                    if ($st['walk_steps'] >= self::MAX_WALK_STEPS) {
                                        $st['ports_error'] = true;
                                        $advanceScalarOrFinish($st);
                                        continue;
                                    }
                                    $nextBatch = array_pop($st['pending_col_batches']);
                                    $st['bases'] = $nextBatch['bases'];
                                    $st['cursors'] = $nextBatch['cursors'];
                                    $st['max_rep'] = max(count($nextBatch['bases']), $st['max_rep']);
                                    $st['retries'] = 0;
                                    $sendStep($st);
                                } else {
                                    $st['group_idx']++;
                                    $devGroups = $st['port_groups'] ?? self::PORT_GROUPS;
                                    if ($st['group_idx'] < count($devGroups)) {
                                        $st['bases'] = $devGroups[$st['group_idx']];
                                        $st['cursors'] = $devGroups[$st['group_idx']];
                                        $st['pending_col_batches'] = [];
                                        $st['max_rep'] = max(count($st['bases']), $st['max_rep']);
                                        $st['walk_steps'] = 0;
                                        $st['retries'] = 0;
                                        $sendStep($st);
                                    } else {
                                        $advancePortsFallbackOrScalar($st);
                                    }
                                }
                            } elseif ($st['phase'] === 'ports_fallback_get') {
                                if ($errStatus !== 0) {
                                    $oidCount = count($st['get_oids']);
                                    if ($errStatus === 1 && $oidCount > 1) {
                                        $half = max(1, intdiv($oidCount, 2));
                                        $head = array_slice($st['get_oids'], 0, $half);
                                        $tail = array_slice($st['get_oids'], $half);
                                        $st['get_oids'] = $head;
                                        array_unshift($st['get_rem'], ...$tail);
                                        $st['retries'] = 0;
                                        $sendStep($st);
                                        continue;
                                    }
                                    $st['ports_error'] = true;
                                    $advanceScalarOrFinish($st);
                                    continue;
                                }
                                foreach ($pdu['varbinds'] as [$oid, $vTag, $val]) {
                                    if (
                                        $val !== null
                                        && $vTag !== Ber::TAG_NO_SUCH_OBJ
                                        && $vTag !== Ber::TAG_NO_SUCH_INST
                                        && $vTag !== Ber::TAG_END_OF_MIB
                                        && isset($st['fallback_oid_map'][$oid])
                                    ) {
                                        [$fbIfIdx, $fbBaseOid] = $st['fallback_oid_map'][$oid];
                                        $st['port_data'][$fbIfIdx][$fbBaseOid] = $val;
                                    }
                                }
                                if ($st['get_rem'] !== []) {
                                    $st['get_oids'] = array_slice($st['get_rem'], 0, $maxOidsPerGet);
                                    $st['get_rem'] = array_slice($st['get_rem'], $maxOidsPerGet);
                                    $st['retries'] = 0;
                                    $sendStep($st);
                                } else {
                                    $st['narrow_checked'] = true;
                                    $advanceScalarOrFinish($st);
                                }
                            } else {
                                if ($errStatus !== 0) {
                                    $oidCount = count($st['get_oids']);
                                    $errIndex = (int) ($pdu['err_index'] ?? 0);
                                    if ($errStatus === 1 && $oidCount > 1) {
                                        $half = max(1, intdiv($oidCount, 2));
                                        $head = array_slice($st['get_oids'], 0, $half);
                                        $tail = array_slice($st['get_oids'], $half);
                                        $st['get_oids'] = $head;
                                        array_unshift($st['get_rem'], ...$tail);
                                        $st['retries'] = 0;
                                        $sendStep($st);
                                        continue;
                                    }
                                    if ($errStatus === 2 && $st['dev']['version'] === 1 && $errIndex >= 1 && $errIndex <= $oidCount) {
                                        array_splice($st['get_oids'], $errIndex - 1, 1);
                                        if ($st['get_oids'] !== []) {
                                            $st['retries'] = 0;
                                            $sendStep($st);
                                            continue;
                                        }
                                        if ($st['get_rem'] !== []) {
                                            $st['get_oids'] = array_slice($st['get_rem'], 0, $maxOidsPerGet);
                                            $st['get_rem'] = array_slice($st['get_rem'], $maxOidsPerGet);
                                            $st['retries'] = 0;
                                            $sendStep($st);
                                            continue;
                                        }
                                        $activeCount--;
                                        $finishDevice($st, true);
                                        continue;
                                    }
                                    $st['scalar_error'] = true;
                                    $activeCount--;
                                    $finishDevice($st, true);
                                    continue;
                                }
                                foreach ($pdu['varbinds'] as [$oid, $vTag, $val]) {
                                    if ($val !== null && $vTag !== Ber::TAG_NO_SUCH_OBJ && $vTag !== Ber::TAG_NO_SUCH_INST && $vTag !== Ber::TAG_END_OF_MIB) {
                                        $st['scalar_data'][$oid] = $val;
                                    }
                                }
                                if ($st['get_rem'] !== []) {
                                    $st['get_oids'] = array_slice($st['get_rem'], 0, $maxOidsPerGet);
                                    $st['get_rem'] = array_slice($st['get_rem'], $maxOidsPerGet);
                                    $st['retries'] = 0;
                                    $sendStep($st);
                                } else {
                                    $activeCount--;
                                    $finishDevice($st, true);
                                }
                            }
                        }
                    }
                }

                // Check timeouts
                $now = microtime(true);
                $timedOut = [];
                foreach ($inflightByReq as $rid => $st) {
                    if ($now >= $st['deadline']) {
                        $timedOut[] = $rid;
                    }
                }
                foreach ($timedOut as $rid) {
                    $st = $inflightByReq[$rid];
                    unset($inflightByReq[$rid]);
                    if ($st['retries'] < $maxRetries) {
                        $st['retries']++;
                        $retriesTotal++;
                        $sendStep($st);
                    } else {
                        if ($st['dev']['version'] === 3) {
                            unset($this->v3EngineCache[(string) ($st['eng_key'] ?? "{$st['dev']['ip']}:{$st['dev']['port']}")]);
                        }
                        $activeCount--;
                        $finishDevice($st, false);
                    }
                }
            }
        } finally {
            foreach ($activeSocks as $s) {
                socket_close($s);
            }
        }

        return [
            'ok_devices' => $okDevices,
            'partial_devices' => $partialDevices,
            'err_devices' => $errDevices,
            'attempted_devices' => $attemptedDevices,
            'skipped_devices' => $skippedDevices,
            'succeeded_modules' => $succeededModules,
            'ports_polled' => $portsPolled,
            'processors_polled' => $procsPolled,
            'mempools_polled' => $memsPolled,
            'sensors_polled' => $sensorsPolled,
            'storages_polled' => $storagesPolled,
            'bgp_polled' => $bgpPolled,
            'snmp_packets' => $packetsSent,
            'snmp_retries' => $retriesTotal,
            'port_updates' => $portUpdates,
            'port_counters' => $portCounters,
            'proc_updates' => $procUpdates,
            'mem_updates' => $memUpdates,
            'sensor_updates' => $sensorUpdates,
            'storage_updates' => $storageUpdates,
            'bgp_updates' => $bgpUpdates,
            'rrd_lines' => $rrdLines,
            'rrd_items' => $rrdItems,
            'tsdb_lines' => $tsdbLines,
            'redis_states' => $redisStates,
            'ts' => time(),
        ];
    }

    /** @return array{ip:string, is_v6:bool}|null */
    private static function normalizeTargetIp(string $ip): ?array
    {
        $trimmed = trim($ip);
        if ($trimmed === '') {
            return null;
        }
        if (str_starts_with($trimmed, '[') && str_ends_with($trimmed, ']')) {
            $trimmed = substr($trimmed, 1, -1);
        }
        if (str_contains($trimmed, '%')) {
            return null;
        }
        if (filter_var($trimmed, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4) !== false) {
            return ['ip' => $trimmed, 'is_v6' => false];
        }
        if (filter_var($trimmed, FILTER_VALIDATE_IP, FILTER_FLAG_IPV6) !== false) {
            return ['ip' => $trimmed, 'is_v6' => true];
        }

        return null;
    }

    private static function matchesPeer(string $fromIp, int $fromPort, string $expectedIp, int $expectedPort): bool
    {
        if ($fromPort !== $expectedPort) {
            return false;
        }
        $fromNorm = self::normalizeTargetIp($fromIp);
        $expNorm = self::normalizeTargetIp($expectedIp);
        if ($fromNorm === null || $expNorm === null) {
            return false;
        }
        if ($fromNorm['ip'] === $expNorm['ip']) {
            return true;
        }
        $a = @inet_pton($fromNorm['ip']);
        $b = @inet_pton($expNorm['ip']);

        return $a !== false && $b !== false && $a === $b;
    }

    private static function safeRrdName(string $name): string
    {
        $sanitized = preg_replace('/[^a-zA-Z0-9,._\-]/', '_', $name);
        if (in_array($sanitized, [null, '', '.', '..'], true)) {
            return '_';
        }

        return $sanitized;
    }

    private static function sanitizeUtf8(string $value, int $maxBytes): string
    {
        $clean = str_replace("\0", '', $value);
        if (function_exists('mb_scrub')) {
            $clean = mb_scrub($clean, 'UTF-8');
        }
        if (function_exists('mb_strcut')) {
            return mb_strcut($clean, 0, $maxBytes, 'UTF-8');
        }

        return substr($clean, 0, $maxBytes);
    }

    private static function parseCounterValue(mixed $val): ?string
    {
        if (is_int($val)) {
            return $val >= 0 ? (string) $val : null;
        }
        if (! is_string($val)) {
            return null;
        }
        $s = trim($val);
        if ($s === '' || ! ctype_digit($s)) {
            return null;
        }

        return ltrim($s, '0') ?: '0';
    }

    private static function isNonZeroCounter(mixed $val): bool
    {
        $parsed = self::parseCounterValue($val);

        return $parsed !== null && $parsed !== '0';
    }

    /**
     * Build per-device GETBULK port walk groups honoring OS `ports.ifXTable.unsupported_columns`
     * and discovered `ports_if_mib_columns`, substituting 32-bit narrow counters when 64-bit
     * counters are excluded or omitted by discovery.
     *
     * @param  array<string, mixed>  $dev
     * @return list<list<string>>
     */
    public static function buildPortWalkGroups(array $dev): array
    {
        $excluded = array_fill_keys(
            array_values(array_filter(
                is_array($dev['port_excluded_columns'] ?? null) ? $dev['port_excluded_columns'] : [],
                is_string(...)
            )),
            true
        );
        $discoveredRaw = is_array($dev['port_discovered_columns'] ?? null) ? $dev['port_discovered_columns'] : null;
        $discovered = null;
        if ($discoveredRaw !== null && $discoveredRaw !== []) {
            $discovered = array_fill_keys(
                array_merge(['ifName', 'ifDescr', 'ifAlias'], array_values(array_filter($discoveredRaw, is_string(...)))),
                true
            );
        }

        $isAllowed = static function (string $oid) use ($excluded, $discovered): bool {
            $col = self::PORT_OID_TO_COLUMN[$oid] ?? null;
            if ($col === null) {
                return true;
            }
            if (isset($excluded[$col])) {
                return false;
            }

            return $discovered === null || isset($discovered[$col]);
        };

        $groups = [];
        /** @var array<string, bool> $walked */
        $walked = [];
        foreach (self::PORT_GROUPS as $group) {
            $filtered = [];
            foreach ($group as $oid) {
                if ($isAllowed($oid)) {
                    $filtered[] = $oid;
                    $walked[$oid] = true;
                }
            }
            if ($filtered !== []) {
                $groups[] = $filtered;
            }
        }

        // Include narrow 32-bit fallbacks directly in initial walk when their 64-bit counterpart is excluded/undiscovered
        // or when discovery explicitly recorded the 32-bit column as active for this device.
        $extraNarrow = [];
        foreach (self::HC_TO_NARROW_OIDS as $hcOid => $narrowOid) {
            $narrowCol = self::PORT_OID_TO_COLUMN[$narrowOid];
            if (isset($excluded[$narrowCol]) || isset($walked[$narrowOid])) {
                continue;
            }
            $hcMissing = ! isset($walked[$hcOid]);
            $narrowDiscovered = $discovered !== null && isset($discovered[$narrowCol]);
            if (($hcMissing && ($discovered === null || isset($discovered[$narrowCol]))) || $narrowDiscovered) {
                $extraNarrow[] = $narrowOid;
                $walked[$narrowOid] = true;
            }
        }
        // Include 32-bit ifSpeed if ifHighSpeed is excluded/undiscovered or ifSpeed was explicitly discovered
        if (
            ! isset($excluded['ifSpeed'])
            && ! isset($walked[self::OID_IF_SPEED])
            && ((! isset($walked[self::OID_IF_HIGH_SPEED]) && ($discovered === null || isset($discovered['ifSpeed'])))
                || ($discovered !== null && isset($discovered['ifSpeed'])))
        ) {
            $extraNarrow[] = self::OID_IF_SPEED;
        }
        if ($extraNarrow !== []) {
            $groups[] = $extraNarrow;
        }

        return $groups;
    }

    /**
     * Identify suspect ports whose 64-bit counter is missing or zero and whose 32-bit narrow
     * counterpart was not yet fetched, matching Ports v2 (`IfMib::fetchPorts()`).
     *
     * @param  array<string, mixed>  $dev
     * @param  array<int, array<string, mixed>>  $portData
     * @param  list<list<string>>  $walkedGroups
     * @return array{oids: list<string>, map: array<string, array{0: int, 1: string}>}
     */
    public static function collectSuspectFallbackOids(array $dev, array $portData, array $walkedGroups): array
    {
        $walked = [];
        foreach ($walkedGroups as $group) {
            foreach ($group as $oid) {
                $walked[$oid] = true;
            }
        }
        $excluded = array_fill_keys(
            array_values(array_filter(
                is_array($dev['port_excluded_columns'] ?? null) ? $dev['port_excluded_columns'] : [],
                is_string(...)
            )),
            true
        );

        $oids = [];
        $map = [];
        $seen = [];
        foreach ($dev['ports'] ?? [] as $ifIdx => $inv) {
            $idx = (int) $ifIdx;
            if ($idx <= 0 || $idx > 2147483647) {
                continue;
            }
            $cols = $portData[$idx] ?? [];
            foreach (self::HC_TO_NARROW_OIDS as $hcOid => $narrowOid) {
                $narrowCol = self::PORT_OID_TO_COLUMN[$narrowOid];
                if (isset($excluded[$narrowCol]) || isset($walked[$narrowOid])) {
                    continue;
                }
                $isOctetPair = $hcOid === self::OID_IF_HC_IN_OCTETS || $hcOid === self::OID_IF_HC_OUT_OCTETS;
                if (! $isOctetPair && ! isset($walked[$hcOid])) {
                    continue;
                }
                if (! self::isNonZeroCounter($cols[$hcOid] ?? null)) {
                    $fullOid = "{$narrowOid}.{$idx}";
                    if (! isset($seen[$fullOid])) {
                        $seen[$fullOid] = true;
                        $oids[] = $fullOid;
                        $map[$fullOid] = [$idx, $narrowOid];
                    }
                }
            }
            if (
                ! isset($excluded['ifSpeed'])
                && ! isset($walked[self::OID_IF_SPEED])
                && (
                    ! isset($cols[self::OID_IF_HIGH_SPEED])
                    || ((int) $cols[self::OID_IF_HIGH_SPEED] <= 0 && (int) ($cols['.1.3.6.1.2.1.2.2.1.8'] ?? 0) === 1)
                )
            ) {
                $fullOid = self::OID_IF_SPEED . ".{$idx}";
                if (! isset($seen[$fullOid])) {
                    $seen[$fullOid] = true;
                    $oids[] = $fullOid;
                    $map[$fullOid] = [$idx, self::OID_IF_SPEED];
                }
            }
        }

        return ['oids' => $oids, 'map' => $map];
    }

    /**
     * Ports v2 counter selection (`IfMibParser::toSample()`): prefer a non-zero 64-bit counter,
     * fall back to the 32-bit counter when 64-bit is missing, excluded, or stuck at 0, and flag
     * unverified zero 64-bit readings when the narrow counter was never checked.
     *
     * @param  array<string, mixed>  $cols
     * @return array{value: ?string, bits: int, suspect_zero: bool}
     */
    public static function selectPortCounter(
        array $cols,
        string $hcOid,
        string $narrowOid,
        bool $hcAllowed,
        bool $narrowAllowed,
        bool $narrowChecked,
    ): array {
        $hcVal = ($hcAllowed && array_key_exists($hcOid, $cols)) ? self::parseCounterValue($cols[$hcOid]) : null;
        $narrowVal = ($narrowAllowed && array_key_exists($narrowOid, $cols)) ? self::parseCounterValue($cols[$narrowOid]) : null;

        if ($hcVal !== null && $hcVal !== '0') {
            return ['value' => $hcVal, 'bits' => 64, 'suspect_zero' => false];
        }
        if ($narrowVal !== null) {
            return ['value' => $narrowVal, 'bits' => 32, 'suspect_zero' => false];
        }
        if ($hcVal === '0') {
            return ['value' => '0', 'bits' => 64, 'suspect_zero' => $narrowAllowed && ! $narrowChecked];
        }

        return ['value' => null, 'bits' => 64, 'suspect_zero' => false];
    }

    /**
     * Format polled SNMP port columns into SQL updates, counter baselines, RRD lines, and TSDB lines.
     *
     * Requires BOTH multicast and broadcast counters per direction before publishing combined
     * `INNUCASTPKTS`/`OUTNUCASTPKTS` totals (preventing false counter spikes when one OID is absent),
     * mirrors Ports v2 64-bit/32-bit counter selection and `_prev` link-state settling, and defers
     * port speed increases to PHP whenever RRD storage is active (even without `rrdcached`) so
     * `PortRrd::tune()` can raise local RRD ceiling limits.
     *
     * @param  array<int, array<string, mixed>>  $portsInventory
     * @param  array<int, array<string, mixed>>  $portData
     * @param  list<string>  $excludedColumns
     * @param  list<string>|null  $discoveredColumns
     * @return array{
     *     ports_ok: bool,
     *     needs_php_tune: bool,
     *     complete_ports: int,
     *     missing_port_rrds: int,
     *     port_updates: list<array<string, mixed>>,
     *     port_counters: list<array<string, mixed>>,
     *     rrd_lines: list<string>,
     *     tsdb_lines: list<string>
     * }
     */
    public static function formatPortSamples(
        int $deviceId,
        string $hostname,
        array $portsInventory,
        array $portData,
        int $devTs,
        bool $rrdEnabled,
        bool $rrdActive,
        string $rrdDir,
        bool $rrdOnlyExisting,
        bool $tsdbEnabled,
        bool $metaOnly,
        array $excludedColumns = [],
        ?array $discoveredColumns = null,
        bool $narrowCountersChecked = false,
    ): array {
        $safeHost = self::safeRrdName(trim($hostname, '[]'));
        $hostTag = Sinks::escapeTag($hostname);
        $expectedPorts = count($portsInventory);
        $completePorts = 0;
        $missingPortRrds = 0;
        $needsPhpTune = false;
        $devPortUpdates = [];
        $devPortCounters = [];
        $devPortRrd = [];
        $devPortTsdb = [];

        $excludedSet = array_fill_keys($excludedColumns, true);
        $discoveredSet = ($discoveredColumns !== null && $discoveredColumns !== [])
            ? array_fill_keys(array_merge(['ifName', 'ifDescr', 'ifAlias'], $discoveredColumns), true)
            : null;
        $colAllowed = static fn (string $col): bool => ! isset($excludedSet[$col]) && ($discoveredSet === null || isset($discoveredSet[$col]));

        $hcInOctAllowed = $colAllowed('ifHCInOctets');
        $hcOutOctAllowed = $colAllowed('ifHCOutOctets');
        $narrowInOctAllowed = ! isset($excludedSet['ifInOctets']);
        $narrowOutOctAllowed = ! isset($excludedSet['ifOutOctets']);

        foreach ($portsInventory as $ifIdx => $inv) {
            $cols = $portData[$ifIdx] ?? null;
            if (! is_array($cols)) {
                continue;
            }
            if (! isset($cols['.1.3.6.1.2.1.2.2.1.7'], $cols['.1.3.6.1.2.1.2.2.1.8'])) {
                continue;
            }
            $adminCode = (int) $cols['.1.3.6.1.2.1.2.2.1.7'];
            $operCode = (int) $cols['.1.3.6.1.2.1.2.2.1.8'];
            if (! isset(self::STATUS_MAP[$adminCode], self::STATUS_MAP[$operCode])) {
                continue;
            }

            $inOctSel = self::selectPortCounter($cols, self::OID_IF_HC_IN_OCTETS, self::OID_IF_IN_OCTETS, $hcInOctAllowed, $narrowInOctAllowed, $narrowCountersChecked);
            $outOctSel = self::selectPortCounter($cols, self::OID_IF_HC_OUT_OCTETS, self::OID_IF_OUT_OCTETS, $hcOutOctAllowed, $narrowOutOctAllowed, $narrowCountersChecked);
            if ($inOctSel['value'] === null || $outOctSel['value'] === null || $inOctSel['suspect_zero'] || $outOctSel['suspect_zero']) {
                // On real chassis switches (e.g. Cisco Catalyst C9300-C9600/4506E, Ciena SAOS, Nokia ISAM, F5OS),
                // virtual/Null0/stack interfaces expose ifAdminStatus/ifOperStatus with no octet counters at all.
                // Once narrow 32-bit fallback GETs have been checked, exclude genuinely counterless interfaces
                // from expectedPorts so the remaining real ports still benefit from FastPoller (while keeping
                // completePorts > 0 required so broken devices still fall back to core PHP).
                $genuinelyCounterless = $narrowCountersChecked
                    && ! $inOctSel['suspect_zero']
                    && ! $outOctSel['suspect_zero']
                    && ! isset($cols[self::OID_IF_HC_IN_OCTETS])
                    && ! isset($cols[self::OID_IF_IN_OCTETS])
                    && ! isset($cols[self::OID_IF_HC_OUT_OCTETS])
                    && ! isset($cols[self::OID_IF_OUT_OCTETS]);
                if ($genuinelyCounterless) {
                    $expectedPorts--;
                }
                continue;
            }

            $completePorts++;
            $inOct = $inOctSel['value'];
            $outOct = $outOctSel['value'];
            $inPktSel = self::selectPortCounter($cols, self::OID_IF_HC_IN_UCAST_PKTS, self::OID_IF_IN_UCAST_PKTS, $colAllowed('ifHCInUcastPkts'), ! isset($excludedSet['ifInUcastPkts']), $narrowCountersChecked);
            $outPktSel = self::selectPortCounter($cols, self::OID_IF_HC_OUT_UCAST_PKTS, self::OID_IF_OUT_UCAST_PKTS, $colAllowed('ifHCOutUcastPkts'), ! isset($excludedSet['ifOutUcastPkts']), $narrowCountersChecked);
            $inPkt = $inPktSel['suspect_zero'] ? null : $inPktSel['value'];
            $outPkt = $outPktSel['suspect_zero'] ? null : $outPktSel['value'];
            $inErr = isset($cols['.1.3.6.1.2.1.2.2.1.14']) ? self::parseCounterValue($cols['.1.3.6.1.2.1.2.2.1.14']) : null;
            $outErr = isset($cols['.1.3.6.1.2.1.2.2.1.20']) ? self::parseCounterValue($cols['.1.3.6.1.2.1.2.2.1.20']) : null;
            $inDisc = isset($cols['.1.3.6.1.2.1.2.2.1.13']) ? self::parseCounterValue($cols['.1.3.6.1.2.1.2.2.1.13']) : null;
            $outDisc = isset($cols['.1.3.6.1.2.1.2.2.1.19']) ? self::parseCounterValue($cols['.1.3.6.1.2.1.2.2.1.19']) : null;
            $inUnkProto = isset($cols['.1.3.6.1.2.1.2.2.1.15']) ? self::parseCounterValue($cols['.1.3.6.1.2.1.2.2.1.15']) : null;
            $inMcastSel = self::selectPortCounter($cols, self::OID_IF_HC_IN_MCAST_PKTS, self::OID_IF_IN_MCAST_PKTS, $colAllowed('ifHCInMulticastPkts'), ! isset($excludedSet['ifInMulticastPkts']), $narrowCountersChecked);
            $inBcastSel = self::selectPortCounter($cols, self::OID_IF_HC_IN_BCAST_PKTS, self::OID_IF_IN_BCAST_PKTS, $colAllowed('ifHCInBroadcastPkts'), ! isset($excludedSet['ifInBroadcastPkts']), $narrowCountersChecked);
            $outMcastSel = self::selectPortCounter($cols, self::OID_IF_HC_OUT_MCAST_PKTS, self::OID_IF_OUT_MCAST_PKTS, $colAllowed('ifHCOutMulticastPkts'), ! isset($excludedSet['ifOutMulticastPkts']), $narrowCountersChecked);
            $outBcastSel = self::selectPortCounter($cols, self::OID_IF_HC_OUT_BCAST_PKTS, self::OID_IF_OUT_BCAST_PKTS, $colAllowed('ifHCOutBroadcastPkts'), ! isset($excludedSet['ifOutBroadcastPkts']), $narrowCountersChecked);
            $inMcast = $inMcastSel['suspect_zero'] ? null : $inMcastSel['value'];
            $inBcast = $inBcastSel['suspect_zero'] ? null : $inBcastSel['value'];
            $outMcast = $outMcastSel['suspect_zero'] ? null : $outMcastSel['value'];
            $outBcast = $outBcastSel['suspect_zero'] ? null : $outBcastSel['value'];
            $inNucast = self::computeNonUnicastCounter($inMcast, $inBcast);
            $outNucast = self::computeNonUnicastCounter($outMcast, $outBcast);

            // Honor speed overrides; prefer valid ifHighSpeed, fall back to ifSpeed (matching IfMibParser::parseSpeed()), else preserve stored ifSpeed.
            // Guard ifHighSpeed > 2147483647 (matches Ports v2 workaround for broken devices).
            if (isset($inv['speed_override'])) {
                $hs = (int) $inv['speed_override'];
            } elseif (
                $colAllowed('ifHighSpeed')
                && isset($cols[self::OID_IF_HIGH_SPEED])
                && (int) $cols[self::OID_IF_HIGH_SPEED] > 0
                && (int) $cols[self::OID_IF_HIGH_SPEED] <= 2147483647
            ) {
                $hs = ((int) $cols[self::OID_IF_HIGH_SPEED]) * 1000000;
            } elseif (
                ! isset($excludedSet['ifSpeed'])
                && isset($cols[self::OID_IF_SPEED])
                && (int) $cols[self::OID_IF_SPEED] > 0
                && (int) $cols[self::OID_IF_SPEED] < 4294967295
            ) {
                $hs = (int) $cols[self::OID_IF_SPEED];
            } else {
                $hs = (int) $inv['ifSpeed'];
            }

            // Honor alias override and match port_fill_missing_and_trim() (fall back to ifDescr when SNMP ifAlias is empty)
            if (isset($inv['alias_override'])) {
                $alias = $inv['alias_override'] === '1' ? (string) $inv['ifAlias'] : (string) $inv['alias_override'];
            } elseif (! isset($excludedSet['ifAlias']) && isset($cols['.1.3.6.1.2.1.31.1.1.1.18'])) {
                $rawAlias = trim((string) $cols['.1.3.6.1.2.1.31.1.1.1.18']);
                $alias = $rawAlias !== '' ? $rawAlias : ((string) ($inv['ifDescr'] ?? '') !== '' ? (string) $inv['ifDescr'] : (string) $inv['ifAlias']);
            } else {
                $alias = (string) $inv['ifAlias'];
            }
            $alias = self::sanitizeUtf8($alias, 255);

            // Defer speed upgrades to PHP whenever RRD storage is active (with or without rrdcached) so PortRrd::tune() runs
            if ($rrdActive && $hs > (int) $inv['ifSpeed']) {
                $needsPhpTune = true;
                break;
            }

            $admin = self::STATUS_MAP[$adminCode];
            $oper = self::STATUS_MAP[$operCode];

            // Include rows whose previous link state still differs from current so `_prev` settles on the next poll
            // (matching Ports v2 `PortRecorder::updatePortState()`).
            $operPrev = array_key_exists('ifOperStatus_prev', $inv) ? $inv['ifOperStatus_prev'] : $inv['ifOperStatus'];
            $adminPrev = array_key_exists('ifAdminStatus_prev', $inv) ? $inv['ifAdminStatus_prev'] : $inv['ifAdminStatus'];
            $speedPrev = array_key_exists('ifSpeed_prev', $inv) ? $inv['ifSpeed_prev'] : (int) $inv['ifSpeed'];
            $prevUnsettled = ($operPrev === null || (string) $operPrev !== (string) $inv['ifOperStatus'])
                || ($adminPrev === null || (string) $adminPrev !== (string) $inv['ifAdminStatus'])
                || ($speedPrev === null || (int) $speedPrev !== (int) $inv['ifSpeed']);

            $dirty = ! $metaOnly
                || $oper !== $inv['ifOperStatus']
                || $admin !== $inv['ifAdminStatus']
                || $hs !== (int) $inv['ifSpeed']
                || $alias !== $inv['ifAlias']
                || $prevUnsettled;
            if ($dirty) {
                $devPortUpdates[] = [
                    'device_id' => $deviceId,
                    'port_id' => $inv['port_id'],
                    'ifName' => $inv['ifName'] !== '' ? $inv['ifName'] : "if{$ifIdx}",
                    'oper' => $oper,
                    'prev_oper' => $inv['ifOperStatus'],
                    'admin' => $admin,
                    'prev_admin' => $inv['ifAdminStatus'],
                    'speed' => $hs,
                    'prev_speed' => (int) $inv['ifSpeed'],
                    'alias' => $alias,
                    'sample_ts' => $devTs,
                ];
            }
            $devPortCounters[] = [
                'device_id' => $deviceId,
                'port_id' => $inv['port_id'],
                'oper_status' => $oper,
                'ts' => $devTs,
                'in_oct' => $inOct,
                'out_oct' => $outOct,
                'in_oct_bits' => $inOctSel['bits'],
                'out_oct_bits' => $outOctSel['bits'],
                'in_pkt' => $inPkt,
                'out_pkt' => $outPkt,
                'in_pkt_bits' => $inPktSel['bits'],
                'out_pkt_bits' => $outPktSel['bits'],
                'in_err' => $inErr,
                'out_err' => $outErr,
            ];
            if ($rrdEnabled) {
                $rel = "{$safeHost}/port-id{$inv['port_id']}.rrd";
                if ($rrdOnlyExisting && ! is_file("{$rrdDir}/{$rel}")) {
                    $missingPortRrds++;
                } else {
                    $inErrStr = $inErr ?? 'U';
                    $outErrStr = $outErr ?? 'U';
                    $inPktStr = $inPkt ?? 'U';
                    $outPktStr = $outPkt ?? 'U';
                    $inNucastStr = $inNucast ?? 'U';
                    $outNucastStr = $outNucast ?? 'U';
                    $inDiscStr = $inDisc ?? 'U';
                    $outDiscStr = $outDisc ?? 'U';
                    $inUnkProtoStr = $inUnkProto ?? 'U';
                    $inBcastStr = $inBcast ?? 'U';
                    $outBcastStr = $outBcast ?? 'U';
                    $inMcastStr = $inMcast ?? 'U';
                    $outMcastStr = $outMcast ?? 'U';
                    $devPortRrd[] = "UPDATE {$rel} {$devTs}:{$inOct}:{$outOct}:{$inErrStr}:{$outErrStr}:{$inPktStr}:{$outPktStr}:{$inNucastStr}:{$outNucastStr}:{$inDiscStr}:{$outDiscStr}:{$inUnkProtoStr}:{$inBcastStr}:{$outBcastStr}:{$inMcastStr}:{$outMcastStr}";
                }
            }
            if ($tsdbEnabled) {
                $ifNameTag = Sinks::escapeTag($inv['ifName'] !== '' ? $inv['ifName'] : "if{$ifIdx}");
                $fields = ["ifInOctets={$inOct}", "ifOutOctets={$outOct}"];
                if ($inPkt !== null) {
                    $fields[] = "ifInUcastPkts={$inPkt}";
                }
                if ($outPkt !== null) {
                    $fields[] = "ifOutUcastPkts={$outPkt}";
                }
                if ($inNucast !== null) {
                    $fields[] = "ifInNUcastPkts={$inNucast}";
                }
                if ($outNucast !== null) {
                    $fields[] = "ifOutNUcastPkts={$outNucast}";
                }
                if ($inErr !== null) {
                    $fields[] = "ifInErrors={$inErr}";
                }
                if ($outErr !== null) {
                    $fields[] = "ifOutErrors={$outErr}";
                }
                if ($inDisc !== null) {
                    $fields[] = "ifInDiscards={$inDisc}";
                }
                if ($outDisc !== null) {
                    $fields[] = "ifOutDiscards={$outDisc}";
                }
                if ($inUnkProto !== null) {
                    $fields[] = "ifInUnknownProtos={$inUnkProto}";
                }
                if ($inBcast !== null) {
                    $fields[] = "ifInBroadcastPkts={$inBcast}";
                }
                if ($outBcast !== null) {
                    $fields[] = "ifOutBroadcastPkts={$outBcast}";
                }
                if ($inMcast !== null) {
                    $fields[] = "ifInMulticastPkts={$inMcast}";
                }
                if ($outMcast !== null) {
                    $fields[] = "ifOutMulticastPkts={$outMcast}";
                }
                $devPortTsdb[] = "ports,hostname={$hostTag},port_id={$inv['port_id']},ifName={$ifNameTag} " . implode(',', $fields) . " {$devTs}";
            }
        }

        $portsOk = ! $needsPhpTune && $completePorts > 0 && $completePorts === $expectedPorts && $missingPortRrds === 0;

        return [
            'ports_ok' => $portsOk,
            'needs_php_tune' => $needsPhpTune,
            'complete_ports' => $completePorts,
            'missing_port_rrds' => $missingPortRrds,
            'port_updates' => $portsOk ? $devPortUpdates : [],
            'port_counters' => $portsOk ? $devPortCounters : [],
            'rrd_lines' => $portsOk ? $devPortRrd : [],
            'tsdb_lines' => $portsOk ? $devPortTsdb : [],
        ];
    }

    /**
     * Combine multicast + broadcast packet counters only when BOTH components are present.
     * Substituting 0 for a missing component collapses the cumulative series and creates a false spike on recovery.
     */
    public static function computeNonUnicastCounter(?string $multicast, ?string $broadcast): ?string
    {
        if ($multicast === null || $broadcast === null) {
            return null;
        }

        return self::sumCounters($multicast, $broadcast);
    }

    private static function sumCounters(string $a, string $b): string
    {
        if (function_exists('bcadd')) {
            return bcadd($a, $b, 0);
        }

        // Exact arbitrary-precision decimal addition (safe for 64-bit Counter64 values beyond PHP_INT_MAX)
        $la = strlen($a);
        $lb = strlen($b);
        $max = max($la, $lb);
        $carry = 0;
        $out = '';
        for ($i = 1; $i <= $max; $i++) {
            $da = $i <= $la ? (int) $a[$la - $i] : 0;
            $db = $i <= $lb ? (int) $b[$lb - $i] : 0;
            $sum = $da + $db + $carry;
            $out = ($sum % 10) . $out;
            $carry = intdiv($sum, 10);
        }
        if ($carry > 0) {
            $out = $carry . $out;
        }

        return ltrim($out, '0') ?: '0';
    }

    private static function extractNumber(mixed $raw): ?float
    {
        if ($raw === null) {
            return null;
        }
        if (is_int($raw) || is_float($raw)) {
            $f = (float) $raw;

            return is_finite($f) ? $f : null;
        }
        if (! is_string($raw)) {
            return null;
        }
        if (preg_match('/[\x00-\x08\x0B\x0C\x0E-\x1F\x7F-\xFF]/', $raw) === 1) {
            return null;
        }
        $s = trim($raw);
        if (is_numeric($s)) {
            $f = (float) $s;

            return is_finite($f) ? $f : null;
        }
        if (preg_match('/-?\d+(?:\.\d+)?/', $s, $m) === 1) {
            $f = (float) $m[0];

            return is_finite($f) ? $f : null;
        }

        return null;
    }

    private static function correctSigned32Overflow(?float $val, ?float $maxCapacity = null): ?float
    {
        if ($val === null || ! is_finite($val)) {
            return null;
        }
        // Reject HOST-RESOURCES-MIB -1 unknown sentinel and values outside signed 32-bit range
        if ($val === -1.0 || $val < -2147483648.0) {
            return null;
        }
        if ($val < 0.0) {
            $wrapped = $val + 4294967296.0;
            if ($maxCapacity !== null && $maxCapacity > 0.0 && $wrapped > $maxCapacity) {
                return null;
            }

            return $wrapped;
        }

        return $val;
    }
}
