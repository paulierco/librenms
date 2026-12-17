<?php

declare(strict_types=1);

namespace LibreNMS\FastPoller;

final class AsyncSnmpPoller
{
    // Core port columns polled via GETBULK in 3 compact multi-column groups (same OIDs as Rust/Python fast-poller)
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
        // Group 1: ifTable status + errors + discards
        [
            '.1.3.6.1.2.1.2.2.1.7',  // ifAdminStatus
            '.1.3.6.1.2.1.2.2.1.8',  // ifOperStatus
            '.1.3.6.1.2.1.2.2.1.13', // ifInDiscards
            '.1.3.6.1.2.1.2.2.1.14', // ifInErrors
            '.1.3.6.1.2.1.2.2.1.19', // ifOutDiscards
            '.1.3.6.1.2.1.2.2.1.20', // ifOutErrors
        ],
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

    /** @var array<string, array{engine_id:string, boots:int, time:int, synced_at:float}> */
    private array $v3EngineCache = [];

    /**
     * Poll all devices concurrently over a single non-blocking UDP socket (zero FD_SETSIZE/ulimit limit!).
     *
     * @param  array<int, array<string, mixed>>  $devices
     * @return array<string, mixed>
     */
    public function pollAll(array $devices, Config $cfg): array
    {
        $concurrency = max(1, (int) $cfg->get('general', 'snmp_concurrency', 256));
        $maxRepInit = max(5, min(64, (int) $cfg->get('polling', 'initial_max_repeaters', 40)));
        $timeoutSec = max(0.25, ((int) $cfg->get('polling', 'min_timeout_ms', 1000)) / 1000.0);
        $maxRetries = max(0, (int) $cfg->get('polling', 'max_retries', 2));
        $pollPorts = (bool) $cfg->get('polling', 'poll_ports', true);
        $pollProcs = (bool) $cfg->get('polling', 'poll_processors', true);
        $pollMems = (bool) $cfg->get('polling', 'poll_mempools', true);
        $pollSensors = (bool) $cfg->get('polling', 'poll_sensors', false);
        $bufBytes = (int) $cfg->get('general', 'socket_buffer_bytes', 16777216);

        $sock = socket_create(AF_INET, SOCK_DGRAM, SOL_UDP);
        if ($sock === false) {
            throw new \RuntimeException('socket_create failed');
        }
        @socket_set_option($sock, SOL_SOCKET, SO_RCVBUF, $bufBytes);
        @socket_set_option($sock, SOL_SOCKET, SO_SNDBUF, $bufBytes);
        socket_bind($sock, '0.0.0.0', 0);
        socket_set_nonblock($sock);

        $queue = array_values($devices);
        $qIdx = 0;
        $qCount = count($queue);

        // Active device state machines indexed by reqId (unique 31-bit int per in-flight packet!)
        /** @var array<int, array<string, mixed>> $inflightByReq */
        $inflightByReq = [];
        $activeCount = 0;
        $nextReqId = 1000;

        $okDevices = 0;
        $partialDevices = 0;
        $errDevices = 0;
        $packetsSent = 0;
        $retriesTotal = 0;
        $portsPolled = 0;
        $procsPolled = 0;
        $memsPolled = 0;
        $sensorsPolled = 0;

        $ts = time();
        $portUpdates = [];
        $portCounters = [];
        $procUpdates = [];
        $memUpdates = [];
        $sensorUpdates = [];
        $rrdLines = [];
        $rrdItems = [];
        $tsdbLines = [];
        $redisStates = [];

        $rrdEnabled = (bool) $cfg->get('rrdcached', 'enabled', false);
        $rrdDir = rtrim((string) $cfg->get('rrdcached', 'rrd_dir', '/opt/librenms/rrd'), '/');
        $rrdOnlyExisting = (bool) $cfg->get('rrdcached', 'only_existing_files', true);
        $tsdbEnabled = (bool) $cfg->get('tsdb', 'enabled', false);
        $metaOnly = (bool) $cfg->get('database', 'metadata_changes_only', true);

        $sendStep = function (array $st) use (&$inflightByReq, &$nextReqId, &$packetsSent, $sock, $timeoutSec): void {
            $reqId = $nextReqId++;
            if ($nextReqId > 2000000000) {
                $nextReqId = 1000;
            }
            $st['req_id'] = $reqId;
            $dev = $st['dev'];

            if ($st['phase'] === 'v3_disc') {
                $pkt = SnmpV3::buildDiscovery($reqId, $reqId);
            } else {
                if ($st['phase'] === 'ports') {
                    $oids = $st['cursors'];
                    $perColRep = max(1, intdiv($st['max_rep'], max(1, count($oids))));
                    $pdu = Ber::buildGetBulkPdu($reqId, $perColRep, $oids);
                } else {
                    // phase === "scalar_get" (processors + mempools packed into GET)
                    $pdu = Ber::buildGetPdu($reqId, $st['get_oids']);
                }

                if ($dev['version'] === 3) {
                    $eng = $this->v3EngineCache[$dev['ip']];
                    $pkt = SnmpV3::buildAuthenticated($reqId, $pdu, $dev['v3'], $eng);
                } else {
                    $pkt = Ber::wrapV2c($dev['community'], $pdu, $dev['version'] === 1 ? 0 : 1);
                }
            }

            @socket_sendto($sock, $pkt, strlen($pkt), 0, $dev['ip'], $dev['port']);
            $packetsSent++;
            $st['deadline'] = microtime(true) + $timeoutSec;
            $inflightByReq[$reqId] = $st;
        };

        $finishDevice = function (array $st, bool $ok) use (
            &$okDevices, &$partialDevices, &$errDevices, &$portsPolled, &$procsPolled, &$memsPolled, &$sensorsPolled,
            &$portUpdates, &$portCounters, &$procUpdates, &$memUpdates, &$sensorUpdates, &$rrdLines, &$rrdItems, &$tsdbLines, &$redisStates,
            $ts, $rrdEnabled, $rrdDir, $rrdOnlyExisting, $tsdbEnabled, $metaOnly, $pollPorts, $pollProcs, $pollMems, $pollSensors
        ): void {
            $dev = $st['dev'];
            $did = $dev['device_id'];
            $portsAttempted = $pollPorts && $dev['version'] !== 1 && count($dev['ports']) > 0;
            $procsAttempted = $pollProcs && count($dev['processors']) > 0;
            $memsAttempted = $pollMems && count($dev['mempools']) > 0;
            $sensorsAttempted = $pollSensors && ($dev['sensors_complete'] ?? false) && count($dev['sensors'] ?? []) > 0;

            if (! $ok) {
                $errDevices++;
                $redisStates[] = [
                    'device_id' => $did,
                    'ts' => $ts,
                    'ports_ok' => $portsAttempted ? false : null,
                    'procs_ok' => $procsAttempted ? false : null,
                    'mems_ok' => $memsAttempted ? false : null,
                    'sensors_ok' => $sensorsAttempted ? false : null,
                ];

                return;
            }
            if (! empty($st['ports_error']) || ! empty($st['scalar_error'])) {
                $partialDevices++;
            } else {
                $okDevices++;
            }
            $host = $dev['hostname'];
            $hostTag = Sinks::escapeTag($host);

            $expectedPorts = count($dev['ports']);
            $completePorts = 0;
            $missingPortRrds = 0;
            $needsPhpTune = false;
            $devPortUpdates = [];
            $devPortCounters = [];
            $devPortRrd = [];
            $devPortTsdb = [];
            if ($portsAttempted && empty($st['ports_error'])) {
                foreach ($dev['ports'] as $ifIdx => $inv) {
                    $cols = $st['port_data'][$ifIdx] ?? null;
                    if (! is_array($cols)) {
                        continue;
                    }
                    // Require mandatory 64-bit counters and admin/oper status so partial responses never invent 0 or "up"
                    if (
                        ! isset($cols['.1.3.6.1.2.1.31.1.1.1.6'], $cols['.1.3.6.1.2.1.31.1.1.1.10'], $cols['.1.3.6.1.2.1.2.2.1.7'], $cols['.1.3.6.1.2.1.2.2.1.8'])
                    ) {
                        continue;
                    }
                    $adminCode = (int) $cols['.1.3.6.1.2.1.2.2.1.7'];
                    $operCode = (int) $cols['.1.3.6.1.2.1.2.2.1.8'];
                    if (! isset(self::STATUS_MAP[$adminCode], self::STATUS_MAP[$operCode])) {
                        continue;
                    }

                    $completePorts++;
                    $inOct = (int) $cols['.1.3.6.1.2.1.31.1.1.1.6'];
                    $outOct = (int) $cols['.1.3.6.1.2.1.31.1.1.1.10'];
                    $inPkt = isset($cols['.1.3.6.1.2.1.31.1.1.1.7']) ? (int) $cols['.1.3.6.1.2.1.31.1.1.1.7'] : null;
                    $outPkt = isset($cols['.1.3.6.1.2.1.31.1.1.1.11']) ? (int) $cols['.1.3.6.1.2.1.31.1.1.1.11'] : null;
                    $inErr = isset($cols['.1.3.6.1.2.1.2.2.1.14']) ? (int) $cols['.1.3.6.1.2.1.2.2.1.14'] : null;
                    $outErr = isset($cols['.1.3.6.1.2.1.2.2.1.20']) ? (int) $cols['.1.3.6.1.2.1.2.2.1.20'] : null;
                    $inDisc = isset($cols['.1.3.6.1.2.1.2.2.1.13']) ? (int) $cols['.1.3.6.1.2.1.2.2.1.13'] : null;
                    $outDisc = isset($cols['.1.3.6.1.2.1.2.2.1.19']) ? (int) $cols['.1.3.6.1.2.1.2.2.1.19'] : null;

                    // Honor LibreNMS per-port speed & alias overrides (`devices_attribs`)
                    $hs = isset($inv['speed_override'])
                        ? (int) $inv['speed_override']
                        : (isset($cols['.1.3.6.1.2.1.31.1.1.1.15']) ? ((int) $cols['.1.3.6.1.2.1.31.1.1.1.15']) * 1000000 : $inv['ifSpeed']);
                    if (isset($inv['alias_override'])) {
                        $alias = $inv['alias_override'] === '1' ? $inv['ifAlias'] : (string) $inv['alias_override'];
                    } else {
                        $alias = isset($cols['.1.3.6.1.2.1.31.1.1.1.18']) ? (string) $cols['.1.3.6.1.2.1.31.1.1.1.18'] : $inv['ifAlias'];
                    }

                    // Defer to standard PHP on a speed increase so `rrdtool tune` raises RRD max limits cleanly
                    if ($rrdEnabled && $inv['ifSpeed'] > 0 && $hs > $inv['ifSpeed']) {
                        $needsPhpTune = true;
                        break;
                    }

                    $admin = self::STATUS_MAP[$adminCode];
                    $oper = self::STATUS_MAP[$operCode];

                    $dirty = ! $metaOnly || $oper !== $inv['ifOperStatus'] || $admin !== $inv['ifAdminStatus'] || $hs !== $inv['ifSpeed'] || $alias !== $inv['ifAlias'];
                    if ($dirty) {
                        $devPortUpdates[] = [
                            'device_id' => $did,
                            'port_id' => $inv['port_id'],
                            'ifName' => $inv['ifName'] !== '' ? $inv['ifName'] : "if{$ifIdx}",
                            'oper' => $oper,
                            'prev_oper' => $inv['ifOperStatus'],
                            'admin' => $admin,
                            'prev_admin' => $inv['ifAdminStatus'],
                            'speed' => $hs,
                            'prev_speed' => $inv['ifSpeed'],
                            'alias' => substr($alias, 0, 255),
                        ];
                    }
                    // Preserve unknown optional counters as null so missing columns never become zero baselines
                    $devPortCounters[] = [
                        'device_id' => $did,
                        'port_id' => $inv['port_id'],
                        'ts' => $ts,
                        'in_oct' => $inOct,
                        'out_oct' => $outOct,
                        'in_pkt' => $inPkt,
                        'out_pkt' => $outPkt,
                        'in_err' => $inErr,
                        'out_err' => $outErr,
                    ];
                    if ($rrdEnabled) {
                        $rel = "{$host}/port-id{$inv['port_id']}.rrd";
                        if ($rrdOnlyExisting && ! is_file("{$rrdDir}/{$rel}")) {
                            $missingPortRrds++;
                        } else {
                            $inErrStr = $inErr !== null ? (string) $inErr : 'U';
                            $outErrStr = $outErr !== null ? (string) $outErr : 'U';
                            $inPktStr = $inPkt !== null ? (string) $inPkt : 'U';
                            $outPktStr = $outPkt !== null ? (string) $outPkt : 'U';
                            $inDiscStr = $inDisc !== null ? (string) $inDisc : 'U';
                            $outDiscStr = $outDisc !== null ? (string) $outDisc : 'U';
                            $devPortRrd[] = "UPDATE {$rel} {$ts}:{$inOct}:{$outOct}:{$inErrStr}:{$outErrStr}:{$inPktStr}:{$outPktStr}:U:U:{$inDiscStr}:{$outDiscStr}:U:U:U:U:U";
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
                        if ($inErr !== null) {
                            $fields[] = "ifInErrors={$inErr}";
                        }
                        if ($outErr !== null) {
                            $fields[] = "ifOutErrors={$outErr}";
                        }
                        $devPortTsdb[] = "ports,hostname={$hostTag},port_id={$inv['port_id']},ifName={$ifNameTag} " . implode(',', $fields) . " {$ts}";
                    }
                }
            }
            $pOk = $portsAttempted ? (! $needsPhpTune && $completePorts === $expectedPorts && $missingPortRrds === 0) : null;
            if ($pOk === true) {
                $portsPolled += $completePorts;
                array_push($portUpdates, ...$devPortUpdates);
                array_push($portCounters, ...$devPortCounters);
                foreach ($devPortRrd as $line) {
                    $rrdLines[] = $line;
                    $rrdItems[] = ['line' => $line, 'device_id' => $did, 'module' => 'ports'];
                }
                array_push($tsdbLines, ...$devPortTsdb);
            }

            $prOk = $procsAttempted ? false : null;
            $expectedProcs = count($dev['processors']);
            $devProcsOk = 0;
            $missingProcRrds = 0;
            $devProcUpdates = [];
            $devProcRrd = [];
            $devProcTsdb = [];
            if ($procsAttempted && empty($st['scalar_error'])) {
                foreach ($dev['processors'] as $pr) {
                    $oid = '.' . ltrim($pr['oid'], '.');
                    if (isset($st['scalar_data'][$oid]) && is_numeric($st['scalar_data'][$oid])) {
                        $devProcsOk++;
                        $usage = (int) round(((float) $st['scalar_data'][$oid]) / $pr['precision']);
                        $devProcUpdates[] = ['device_id' => $did, 'id' => $pr['processor_id'], 'usage' => $usage];
                        if ($rrdEnabled) {
                            $rel = "{$host}/processor-{$pr['type']}-{$pr['index']}.rrd";
                            if ($rrdOnlyExisting && ! is_file("{$rrdDir}/{$rel}")) {
                                $missingProcRrds++;
                            } else {
                                $devProcRrd[] = "UPDATE {$rel} {$ts}:{$usage}";
                            }
                        }
                        if ($tsdbEnabled) {
                            $devProcTsdb[] = "processors,hostname={$hostTag},processor_id={$pr['processor_id']} usage={$usage} {$ts}";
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

            $mOk = $memsAttempted ? false : null;
            $expectedMems = count($dev['mempools']);
            $devMemsOk = 0;
            $missingMemRrds = 0;
            $devMemUpdates = [];
            $devMemRrd = [];
            $devMemTsdb = [];
            if ($memsAttempted && empty($st['scalar_error'])) {
                foreach ($dev['mempools'] as $mp) {
                    $uOid = $mp['used_oid'] !== '' ? '.' . ltrim($mp['used_oid'], '.') : ".1.3.6.1.2.1.25.2.3.1.6.{$mp['index']}";
                    $tOid = $mp['total_oid'] !== '' ? '.' . ltrim($mp['total_oid'], '.') : ".1.3.6.1.2.1.25.2.3.1.5.{$mp['index']}";
                    if (isset($st['scalar_data'][$uOid], $st['scalar_data'][$tOid]) && is_numeric($st['scalar_data'][$uOid]) && is_numeric($st['scalar_data'][$tOid])) {
                        $used = ((int) $st['scalar_data'][$uOid]) * $mp['precision'];
                        $total = ((int) $st['scalar_data'][$tOid]) * $mp['precision'];
                        if ($total <= 0) {
                            continue;
                        }
                        $devMemsOk++;
                        $free = max(0, $total - $used);
                        $perc = (int) round(($used / $total) * 100.0);
                        $devMemUpdates[] = ['device_id' => $did, 'id' => $mp['mempool_id'], 'perc' => $perc, 'used' => $used, 'total' => $total, 'free' => $free];
                        if ($rrdEnabled) {
                            $mpClass = $mp['class'] ?? '';
                            $rel = $mpClass !== ''
                                ? "{$host}/mempool-{$mp['type']}-{$mpClass}-{$mp['index']}.rrd"
                                : "{$host}/mempool-{$mp['type']}-{$mp['index']}.rrd";
                            if ($rrdOnlyExisting && ! is_file("{$rrdDir}/{$rel}") && $mpClass !== '') {
                                $rel = "{$host}/mempool-{$mp['type']}-{$mp['index']}.rrd";
                            }
                            if ($rrdOnlyExisting && ! is_file("{$rrdDir}/{$rel}")) {
                                $missingMemRrds++;
                            } else {
                                $devMemRrd[] = "UPDATE {$rel} {$ts}:{$used}:{$free}";
                            }
                        }
                        if ($tsdbEnabled) {
                            $devMemTsdb[] = "mempools,hostname={$hostTag},mempool_id={$mp['mempool_id']} used={$used},free={$free},perc={$perc} {$ts}";
                        }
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

            $sOk = $sensorsAttempted ? false : null;
            $devSensors = $dev['sensors'] ?? [];
            if ($sensorsAttempted && empty($st['scalar_error'])) {
                $devSensorsOk = 0;
                $missingSensorRrds = 0;
                $devSensorUpdates = [];
                $devSensorRrd = [];
                $devSensorTsdb = [];
                foreach ($devSensors as $sn) {
                    $sOid = $sn['oid'];
                    if (isset($st['scalar_data'][$sOid]) && is_numeric($st['scalar_data'][$sOid])) {
                        $devSensorsOk++;
                        $val = round((((float) $st['scalar_data'][$sOid]) * $sn['multiplier']) / $sn['divisor'], 4);
                        $devSensorUpdates[] = ['device_id' => $did, 'id' => $sn['sensor_id'], 'val' => $val];
                        if ($rrdEnabled) {
                            $safeClass = preg_replace('/[^a-zA-Z0-9,._\\-]/', '_', $sn['class']) ?: $sn['class'];
                            $safeType = preg_replace('/[^a-zA-Z0-9,._\\-]/', '_', $sn['type']) ?: $sn['type'];
                            $safeIdx = preg_replace('/[^a-zA-Z0-9,._\\-]/', '_', $sn['index']) ?: $sn['index'];
                            $rel = "{$host}/sensor-{$safeClass}-{$safeType}-{$safeIdx}.rrd";
                            if ($rrdOnlyExisting && ! is_file("{$rrdDir}/{$rel}")) {
                                $missingSensorRrds++;
                            } else {
                                $devSensorRrd[] = "UPDATE {$rel} {$ts}:{$val}";
                            }
                        }
                        if ($tsdbEnabled) {
                            $cTag = Sinks::escapeTag($sn['class']);
                            $tTag = Sinks::escapeTag($sn['type']);
                            $iTag = Sinks::escapeTag($sn['index']);
                            $devSensorTsdb[] = "sensor,hostname={$hostTag},sensor_class={$cTag},sensor_type={$tTag},sensor_index={$iTag} sensor={$val} {$ts}";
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

            $redisStates[] = [
                'device_id' => $did,
                'ts' => $ts,
                'ports_ok' => $pOk,
                'procs_ok' => $prOk,
                'mems_ok' => $mOk,
                'sensors_ok' => $sOk,
            ];
        };

        $advanceScalarOrFinish = function (array $st) use (&$activeCount, $sendStep, $finishDevice, $pollProcs, $pollMems, $pollSensors): void {
            $dev = $st['dev'];
            $oids = [];
            if ($pollProcs) {
                foreach ($dev['processors'] as $pr) {
                    if ($pr['oid'] !== '') {
                        $oids[] = '.' . ltrim($pr['oid'], '.');
                    }
                }
            }
            if ($pollMems) {
                foreach ($dev['mempools'] as $mp) {
                    $uOid = $mp['used_oid'] !== '' ? '.' . ltrim($mp['used_oid'], '.') : ".1.3.6.1.2.1.25.2.3.1.6.{$mp['index']}";
                    $tOid = $mp['total_oid'] !== '' ? '.' . ltrim($mp['total_oid'], '.') : ".1.3.6.1.2.1.25.2.3.1.5.{$mp['index']}";
                    $oids[] = $uOid;
                    $oids[] = $tOid;
                }
            }
            if ($pollSensors && ($dev['sensors_complete'] ?? false)) {
                foreach ($dev['sensors'] ?? [] as $sn) {
                    $oids[] = $sn['oid'];
                }
            }
            $oids = array_values(array_unique($oids));
            if ($oids !== []) {
                $st['phase'] = 'scalar_get';
                $st['get_oids'] = array_slice($oids, 0, 20);
                $st['get_rem'] = array_slice($oids, 20);
                $st['retries'] = 0;
                $sendStep($st);
            } else {
                $activeCount--;
                $finishDevice($st, true);
            }
        };

        $startDevice = function (array $dev) use (&$activeCount, $maxRepInit, $pollPorts, $sendStep, $advanceScalarOrFinish, $finishDevice): void {
            $activeCount++;
            $st = [
                'dev' => $dev,
                'phase' => 'ports',
                'group_idx' => 0,
                'bases' => self::PORT_GROUPS[0],
                'cursors' => self::PORT_GROUPS[0],
                'max_rep' => $maxRepInit,
                'retries' => 0,
                'port_data' => [],
                'scalar_data' => [],
                'ports_error' => false,
                'scalar_error' => false,
                'get_oids' => [],
                'get_rem' => [],
                'req_id' => 0,
                'deadline' => 0.0,
            ];
            if ($dev['version'] === 3 && ! isset($this->v3EngineCache[$dev['ip']])) {
                if ($dev['v3'] === null) {
                    $activeCount--;
                    $finishDevice($st, false);

                    return;
                }
                $st['phase'] = 'v3_disc';
                $sendStep($st);

                return;
            }
            // SNMPv1 does not support GETBULK (RFC 1157); defer v1 port walks to standard PHP
            if ($pollPorts && $dev['version'] !== 1 && $dev['ports'] !== []) {
                $sendStep($st);
            } else {
                $advanceScalarOrFinish($st);
            }
        };

        // Main non-blocking event loop
        while ($qIdx < $qCount || $activeCount > 0) {
            while ($activeCount < $concurrency && $qIdx < $qCount) {
                $startDevice($queue[$qIdx++]);
            }

            if ($activeCount === 0) {
                break;
            }

            $read = [$sock];
            $w = null;
            $e = null;
            $n = @socket_select($read, $w, $e, 0, 5000); // 5ms tick

            if ($n !== false && $n > 0) {
                // Drain up to 512 packets per tick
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
                    if ($verTlv === null) {
                        continue;
                    }
                    $ver = Ber::decInt($buf, $verTlv[1], $verTlv[2]);

                    if ($ver === 3) {
                        // Peek msg_id first to find state & credentials
                        $hdrPeek = Ber::decTlv($buf, $verTlv[3], $mEnd);
                        if ($hdrPeek === null) {
                            continue;
                        }
                        $midPeek = Ber::decTlv($buf, $hdrPeek[1], $hdrPeek[1] + $hdrPeek[2]);
                        if ($midPeek === null) {
                            continue;
                        }
                        $msgId = Ber::decInt($buf, $midPeek[1], $midPeek[2]);
                        if (! isset($inflightByReq[$msgId])) {
                            continue;
                        }
                        $st = $inflightByReq[$msgId];
                        unset($inflightByReq[$msgId]);
                        $parsed = SnmpV3::parseResponse($buf, $verTlv[3], $mEnd, $st['dev']['v3']);
                        if ($parsed === null) {
                            $activeCount--;
                            $finishDevice($st, false);
                            continue;
                        }
                        if ($st['phase'] === 'v3_disc') {
                            $this->v3EngineCache[$st['dev']['ip']] = [
                                'engine_id' => $parsed['engine_id'],
                                'boots' => $parsed['boots'],
                                'time' => $parsed['time'],
                                'synced_at' => microtime(true),
                            ];
                            $st['phase'] = 'ports';
                            $st['retries'] = 0;
                            if ($pollPorts && $st['dev']['ports'] !== []) {
                                $sendStep($st);
                            } else {
                                $advanceScalarOrFinish($st);
                            }
                            continue;
                        }
                        $pdu = $parsed['pdu'];
                    } else {
                        $commTlv = Ber::decTlv($buf, $verTlv[3], $mEnd);
                        if ($commTlv === null) {
                            continue;
                        }
                        $pdu = Ber::parsePdu($buf, $commTlv[3], $mEnd);
                        if ($pdu === null) {
                            continue;
                        }
                        $reqId = $pdu['req_id'];
                        if (! isset($inflightByReq[$reqId])) {
                            continue;
                        }
                        $st = $inflightByReq[$reqId];
                        unset($inflightByReq[$reqId]);
                    }

                    // Handle PDU: Ber::parsePdu returns `err_status`; reject missing or nonzero status
                    $errStatus = array_key_exists('err_status', $pdu) ? (int) $pdu['err_status'] : -1;
                    if ($st['phase'] === 'ports') {
                        if ($errStatus !== 0) {
                            if ($errStatus === 1 && $st['max_rep'] > 5) {
                                // tooBig (1): halve repeaters and retry the same step
                                $st['max_rep'] = max(5, intdiv($st['max_rep'], 2));
                                $sendStep($st);
                                continue;
                            }
                            $st['ports_error'] = true;
                            $advanceScalarOrFinish($st);
                            continue;
                        }
                        $bases = $st['bases'];
                        $nCols = count($bases);
                        $newCursors = [];
                        $newBases = [];
                        $lastOidPerCol = array_fill(0, $nCols, null);
                        $stillInSubtree = array_fill(0, $nCols, false);

                        foreach ($pdu['varbinds'] as $vbIdx => [$oid, $vTag, $val]) {
                            $colIdx = $vbIdx % $nCols;
                            $base = $bases[$colIdx];
                            if ($vTag === Ber::TAG_END_OF_MIB || $val === null) {
                                continue;
                            }
                            $prefix = $base . '.';
                            if (str_starts_with($oid, $prefix)) {
                                $ifIdx = (int) substr($oid, strlen($prefix));
                                $st['port_data'][$ifIdx][$base] = $val;
                                $lastOidPerCol[$colIdx] = $oid;
                                $stillInSubtree[$colIdx] = true;
                            }
                        }

                        for ($c = 0; $c < $nCols; $c++) {
                            if ($stillInSubtree[$c] && $lastOidPerCol[$c] !== null && $lastOidPerCol[$c] !== $st['cursors'][$c]) {
                                $newBases[] = $bases[$c];
                                $newCursors[] = $lastOidPerCol[$c];
                            }
                        }

                        if ($newCursors !== []) {
                            $st['bases'] = $newBases;
                            $st['cursors'] = $newCursors;
                            $st['retries'] = 0;
                            $sendStep($st);
                        } else {
                            $st['group_idx']++;
                            if ($st['group_idx'] < count(self::PORT_GROUPS)) {
                                $st['bases'] = self::PORT_GROUPS[$st['group_idx']];
                                $st['cursors'] = self::PORT_GROUPS[$st['group_idx']];
                                $st['retries'] = 0;
                                $sendStep($st);
                            } else {
                                $advanceScalarOrFinish($st);
                            }
                        }
                    } else {
                        // phase === "scalar_get"
                        if ($errStatus !== 0) {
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
                            $st['get_oids'] = array_slice($st['get_rem'], 0, 20);
                            $st['get_rem'] = array_slice($st['get_rem'], 20);
                            $st['retries'] = 0;
                            $sendStep($st);
                        } else {
                            $activeCount--;
                            $finishDevice($st, true);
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
                    $activeCount--;
                    $finishDevice($st, false);
                }
            }
        }

        socket_close($sock);

        return [
            'ok_devices' => $okDevices,
            'partial_devices' => $partialDevices,
            'err_devices' => $errDevices,
            'ports_polled' => $portsPolled,
            'processors_polled' => $procsPolled,
            'mempools_polled' => $memsPolled,
            'sensors_polled' => $sensorsPolled,
            'snmp_packets' => $packetsSent,
            'snmp_retries' => $retriesTotal,
            'port_updates' => $portUpdates,
            'port_counters' => $portCounters,
            'proc_updates' => $procUpdates,
            'mem_updates' => $memUpdates,
            'sensor_updates' => $sensorUpdates,
            'rrd_lines' => $rrdLines,
            'rrd_items' => $rrdItems,
            'tsdb_lines' => $tsdbLines,
            'redis_states' => $redisStates,
            'ts' => $ts,
        ];
    }
}
