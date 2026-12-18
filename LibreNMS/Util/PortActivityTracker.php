<?php

declare(strict_types=1);

namespace LibreNMS\Util;

use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Log;
use Illuminate\Support\Facades\Schema;

/**
 * Change-only port activity ("Unused Switch Ports") and delta MAC-to-port history engine.
 *
 * Avoids steady-state SQL write amplification by only emitting upserts when a port's
 * operational status changes or when an active port's heartbeat timestamp exceeds
 * `$refreshIntervalSecs` (default 3600s).
 */
final class PortActivityTracker
{
    private static ?bool $hasPortActivityTable = null;
    private static ?bool $hasMacHistoryTable = null;

    public static function resetSchemaCache(): void
    {
        self::$hasPortActivityTable = null;
        self::$hasMacHistoryTable = null;
    }

    public static function normalizeMac(string $raw): string
    {
        $hex = strtolower((string) preg_replace('/[^0-9a-fA-F]/', '', $raw));
        if (strlen($hex) !== 12) {
            return '';
        }

        return implode(':', str_split($hex, 2));
    }

    /**
     * Compute minimal change-only upsert rows for `port_activity`.
     *
     * @param  list<array{port_id:int, device_id:int, oper_status:string, has_traffic:bool}>  $observed
     * @param  array<int, array{last_oper_status:string, first_seen_at?:int, last_up_at:?int, last_traffic_at:?int, state_changes:int, updated_at:int}>  $existing
     * @return list<array{port_id:int, device_id:int, last_oper_status:string, first_seen_at:int, last_up_at:?int, last_traffic_at:?int, state_changes:int, updated_at:int}>
     */
    public static function computeActivityDelta(
        array $observed,
        array $existing,
        int $nowTs,
        int $refreshIntervalSecs = 3600,
    ): array {
        $upserts = [];
        $refreshIntervalSecs = max(60, $refreshIntervalSecs);

        foreach ($observed as $row) {
            $pid = $row['port_id'];
            $status = substr(strtolower(trim($row['oper_status'])), 0, 16) ?: 'down';
            $isUp = $status === 'up';
            $hasTraffic = $row['has_traffic'];
            $prev = $existing[$pid] ?? null;

            if ($prev === null) {
                $upserts[] = [
                    'port_id' => $pid,
                    'device_id' => $row['device_id'],
                    'last_oper_status' => $status,
                    'first_seen_at' => $nowTs,
                    'last_up_at' => $isUp ? $nowTs : null,
                    'last_traffic_at' => $hasTraffic ? $nowTs : null,
                    'state_changes' => 0,
                    'updated_at' => $nowTs,
                ];

                continue;
            }

            $statusChanged = $prev['last_oper_status'] !== $status;
            $upNeedsRefresh = $isUp && ($prev['last_up_at'] === null || ($nowTs - $prev['last_up_at']) >= $refreshIntervalSecs);
            $trafficNeedsRefresh = $hasTraffic && ($prev['last_traffic_at'] === null || ($nowTs - $prev['last_traffic_at']) >= $refreshIntervalSecs);

            if (! $statusChanged && ! $upNeedsRefresh && ! $trafficNeedsRefresh) {
                continue;
            }

            $upserts[] = [
                'port_id' => $pid,
                'device_id' => $row['device_id'],
                'last_oper_status' => $status,
                'first_seen_at' => $prev['first_seen_at'] ?? $nowTs,
                'last_up_at' => $isUp ? $nowTs : $prev['last_up_at'],
                'last_traffic_at' => $hasTraffic ? $nowTs : $prev['last_traffic_at'],
                'state_changes' => $prev['state_changes'] + ($statusChanged ? 1 : 0),
                'updated_at' => $nowTs,
            ];
        }

        return $upserts;
    }

    /**
     * Persist change-only port activity updates for a polled device.
     *
     * @param  list<array{port_id:int, device_id:int, oper_status:string, has_traffic:bool}>  $observed
     */
    public static function recordPortActivity(int $deviceId, array $observed, ?int $nowTs = null, int $refreshIntervalSecs = 3600): void
    {
        if ($deviceId <= 0 || $observed === [] || ! self::hasPortActivityTable()) {
            return;
        }

        $ts = $nowTs ?? time();
        try {
            $existing = [];
            foreach (DB::table('port_activity')
                ->where('device_id', $deviceId)
                ->get(['port_id', 'last_oper_status', 'first_seen_at', 'last_up_at', 'last_traffic_at', 'state_changes', 'updated_at']) as $row) {
                $existing[(int) $row->port_id] = [
                    'last_oper_status' => (string) $row->last_oper_status,
                    'first_seen_at' => (int) $row->first_seen_at,
                    'last_up_at' => $row->last_up_at !== null ? (int) $row->last_up_at : null,
                    'last_traffic_at' => $row->last_traffic_at !== null ? (int) $row->last_traffic_at : null,
                    'state_changes' => (int) $row->state_changes,
                    'updated_at' => (int) $row->updated_at,
                ];
            }

            $upserts = self::computeActivityDelta($observed, $existing, $ts, $refreshIntervalSecs);
            if ($upserts === []) {
                return;
            }

            foreach (array_chunk($upserts, 500) as $chunk) {
                DB::table('port_activity')->upsert(
                    $chunk,
                    ['port_id'],
                    ['device_id', 'last_oper_status', 'last_up_at', 'last_traffic_at', 'state_changes', 'updated_at'],
                );
            }
        } catch (\Throwable $throwable) {
            Log::debug('PortActivityTracker::recordPortActivity failed: ' . $throwable->getMessage());
        }
    }

    /**
     * Compute delta-only MAC-on-port interval transitions (insert new, close disappeared/moved).
     *
     * @param  list<array{device_id:int, port_id:int, mac_address:string, vlan_id:int}>  $observed
     * @param  list<array{id:int, device_id:int, port_id:int, mac_address:string, vlan_id:int, last_seen_at:int}>  $activeIntervals
     * @param  list<string>  $unresolvedMacs  MACs present in an incomplete bridge walk whose port mapping was unresolved (suppresses false disconnect closures)
     * @return array{insert:list<array{device_id:int, port_id:int, mac_address:string, vlan_id:int, first_seen_at:int, last_seen_at:int, active:bool}>, close:list<int>, touch:list<int>}
     */
    public static function computeMacDelta(
        array $observed,
        array $activeIntervals,
        int $nowTs,
        int $touchIntervalSecs = 3600,
        array $unresolvedMacs = [],
    ): array {
        $activeByKey = [];
        foreach ($activeIntervals as $row) {
            $mac = self::normalizeMac($row['mac_address']);
            if ($mac === '') {
                continue;
            }
            $key = "{$row['device_id']}:{$row['port_id']}:{$row['vlan_id']}:{$mac}";
            $activeByKey[$key] = $row;
        }

        $seenKeys = [];
        $insert = [];
        $touch = [];

        foreach ($observed as $obs) {
            $mac = self::normalizeMac($obs['mac_address']);
            if ($mac === '') {
                continue;
            }
            $key = "{$obs['device_id']}:{$obs['port_id']}:{$obs['vlan_id']}:{$mac}";
            if (isset($seenKeys[$key])) {
                continue;
            }
            $seenKeys[$key] = true;

            if (! isset($activeByKey[$key])) {
                $insert[] = [
                    'device_id' => $obs['device_id'],
                    'port_id' => $obs['port_id'],
                    'mac_address' => $mac,
                    'vlan_id' => $obs['vlan_id'],
                    'first_seen_at' => $nowTs,
                    'last_seen_at' => $nowTs,
                    'active' => true,
                ];
            } elseif (($nowTs - $activeByKey[$key]['last_seen_at']) >= $touchIntervalSecs) {
                $touch[] = $activeByKey[$key]['id'];
            }
        }

        $unresolvedSet = [];
        foreach ($unresolvedMacs as $um) {
            $norm = self::normalizeMac($um);
            if ($norm !== '') {
                $unresolvedSet[$norm] = true;
            }
        }

        $close = [];
        foreach ($activeByKey as $key => $row) {
            if (! isset($seenKeys[$key])) {
                $normActiveMac = self::normalizeMac($row['mac_address']);
                if ($normActiveMac !== '' && isset($unresolvedSet[$normActiveMac])) {
                    continue;
                }
                $close[] = $row['id'];
            }
        }

        return [
            'insert' => $insert,
            'close' => $close,
            'touch' => $touch,
        ];
    }

    /**
     * Persist delta-only MAC-on-port intervals for a device's observed FDB table.
     *
     * @param  list<array{device_id:int, port_id:int, mac_address:string, vlan_id:int}>  $observed
     * @param  list<string>  $unresolvedMacs
     */
    public static function recordMacObservations(
        int $deviceId,
        array $observed,
        ?int $nowTs = null,
        int $touchIntervalSecs = 3600,
        array $unresolvedMacs = [],
    ): void {
        if ($deviceId <= 0 || ! self::hasMacHistoryTable()) {
            return;
        }

        $ts = $nowTs ?? time();
        try {
            $active = [];
            foreach (DB::table('mac_port_history')
                ->where('device_id', $deviceId)
                ->where('active', true)
                ->get(['id', 'device_id', 'port_id', 'mac_address', 'vlan_id', 'last_seen_at']) as $row) {
                $active[] = [
                    'id' => (int) $row->id,
                    'device_id' => (int) $row->device_id,
                    'port_id' => (int) $row->port_id,
                    'mac_address' => (string) $row->mac_address,
                    'vlan_id' => (int) $row->vlan_id,
                    'last_seen_at' => (int) $row->last_seen_at,
                ];
            }

            $delta = self::computeMacDelta($observed, $active, $ts, $touchIntervalSecs, $unresolvedMacs);

            if ($delta['close'] !== []) {
                foreach (array_chunk($delta['close'], 500) as $ids) {
                    DB::table('mac_port_history')->whereIntegerInRaw('id', $ids)->update(['active' => false]);
                }
            }
            if ($delta['touch'] !== []) {
                foreach (array_chunk($delta['touch'], 500) as $ids) {
                    DB::table('mac_port_history')->whereIntegerInRaw('id', $ids)->update(['last_seen_at' => $ts]);
                }
            }
            if ($delta['insert'] !== []) {
                foreach (array_chunk($delta['insert'], 500) as $chunk) {
                    DB::table('mac_port_history')->insert($chunk);
                }
            }
        } catch (\Throwable $throwable) {
            Log::debug('PortActivityTracker::recordMacObservations failed: ' . $throwable->getMessage());
        }
    }

    /**
     * Query switch ports that have been operationally down with no traffic for at least `$days`.
     *
     * @param  list<int>|null  $allowedDeviceIds
     * @return list<array{device_id:int, hostname:string, port_id:int, ifName:string, ifAlias:string, last_oper_status:string, last_up_at:?int, last_traffic_at:?int, unused_days:int}>
     */
    public static function unusedPorts(int $days = 90, ?int $deviceId = null, int $limit = 200, ?array $allowedDeviceIds = null): array
    {
        if (! self::hasPortActivityTable()) {
            return [];
        }
        if ($allowedDeviceIds !== null && $allowedDeviceIds === []) {
            return [];
        }

        $nowTs = time();
        $cutoff = $nowTs - (max(1, $days) * 86400);

        $query = DB::table('port_activity as pa')
            ->join('ports as p', 'p.port_id', '=', 'pa.port_id')
            ->join('devices as d', 'd.device_id', '=', 'pa.device_id')
            ->where('d.disabled', 0)
            ->where('pa.last_oper_status', '!=', 'up')
            ->where('p.ifOperStatus', '!=', 'up')
            ->where('p.deleted', 0)
            ->where('p.disabled', 0)
            ->where('pa.first_seen_at', '>', 0)
            ->where('pa.first_seen_at', '<=', $cutoff)
            ->where(static function ($q) use ($cutoff): void {
                $q->whereNull('pa.last_up_at')->orWhere('pa.last_up_at', '<=', $cutoff);
            })
            ->where(static function ($q) use ($cutoff): void {
                $q->whereNull('pa.last_traffic_at')->orWhere('pa.last_traffic_at', '<=', $cutoff);
            });

        if ($allowedDeviceIds !== null) {
            $query->whereIn('pa.device_id', $allowedDeviceIds);
        }

        if ($deviceId !== null && $deviceId > 0) {
            $query->where('pa.device_id', $deviceId);
        }

        $rows = $query
            ->select([
                'pa.device_id',
                'd.hostname',
                'pa.port_id',
                'p.ifName',
                'p.ifAlias',
                'pa.last_oper_status',
                'pa.first_seen_at',
                'pa.last_up_at',
                'pa.last_traffic_at',
                'pa.updated_at',
            ])
            ->orderByRaw('COALESCE(pa.last_up_at, pa.first_seen_at) ASC')
            ->limit(max(1, min(2000, $limit)))
            ->get();

        $out = [];
        foreach ($rows as $r) {
            $lastActive = max((int) ($r->last_up_at ?? 0), (int) ($r->last_traffic_at ?? 0));
            $referenceTs = $lastActive > 0 ? $lastActive : (int) ($r->first_seen_at ?? 0);
            $unusedDays = $referenceTs > 0 ? max(0, (int) floor(($nowTs - $referenceTs) / 86400)) : $days;
            $out[] = [
                'device_id' => (int) $r->device_id,
                'hostname' => (string) $r->hostname,
                'port_id' => (int) $r->port_id,
                'ifName' => (string) ($r->ifName ?? ''),
                'ifAlias' => (string) ($r->ifAlias ?? ''),
                'last_oper_status' => (string) $r->last_oper_status,
                'last_up_at' => $r->last_up_at !== null ? (int) $r->last_up_at : null,
                'last_traffic_at' => $r->last_traffic_at !== null ? (int) $r->last_traffic_at : null,
                'unused_days' => $unusedDays,
            ];
        }

        return $out;
    }

    /**
     * Look up historical switch-port intervals for a MAC address.
     *
     * @param  list<int>|null  $allowedDeviceIds
     * @return list<array{hostname:string, ifName:string, vlan_id:int, mac_address:string, first_seen:string, last_seen:string, active:bool}>
     */
    public static function findMacHistory(string $mac, int $limit = 50, ?array $allowedDeviceIds = null): array
    {
        $normalized = self::normalizeMac($mac);
        if ($normalized === '' || ! self::hasMacHistoryTable()) {
            return [];
        }
        if ($allowedDeviceIds !== null && $allowedDeviceIds === []) {
            return [];
        }

        $query = DB::table('mac_port_history as m')
            ->join('ports as p', 'p.port_id', '=', 'm.port_id')
            ->join('devices as d', 'd.device_id', '=', 'm.device_id')
            ->where('m.mac_address', $normalized);

        if ($allowedDeviceIds !== null) {
            $query->whereIn('m.device_id', $allowedDeviceIds);
        }

        $rows = $query
            ->select([
                'd.hostname',
                'p.ifName',
                'm.vlan_id',
                'm.mac_address',
                'm.first_seen_at',
                'm.last_seen_at',
                'm.active',
            ])
            ->orderByDesc('m.last_seen_at')
            ->limit(max(1, min(500, $limit)))
            ->get();

        $out = [];
        foreach ($rows as $r) {
            $out[] = [
                'hostname' => (string) $r->hostname,
                'ifName' => (string) ($r->ifName ?? ''),
                'vlan_id' => (int) $r->vlan_id,
                'mac_address' => (string) $r->mac_address,
                'first_seen' => gmdate('Y-m-d H:i:s', (int) $r->first_seen_at),
                'last_seen' => gmdate('Y-m-d H:i:s', (int) $r->last_seen_at),
                'active' => (bool) $r->active,
            ];
        }

        return $out;
    }

    /**
     * Batch change-only `port_activity` upsert across multiple devices (used by FastPollerRunner).
     * Steady-state ports generate zero SQL writes until status flips or `$refreshIntervalSecs` elapses.
     *
     * @param  list<array{port_id:int, device_id:int, oper_status:string, has_traffic:bool}>  $observed
     */
    public static function flushBatchActivity(array $observed, ?int $nowTs = null, int $refreshIntervalSecs = 3600): int
    {
        if ($observed === [] || ! self::hasPortActivityTable()) {
            return 0;
        }

        $now = $nowTs ?? time();
        $written = 0;

        try {
            foreach (array_chunk($observed, 500) as $chunk) {
                $portIds = array_values(array_unique(array_map(static fn (array $r): int => $r['port_id'], $chunk)));
                $existingRows = DB::table('port_activity')
                    ->whereIn('port_id', $portIds)
                    ->get(['port_id', 'last_oper_status', 'last_up_at', 'last_traffic_at', 'state_changes', 'updated_at']);

                $existing = [];
                foreach ($existingRows as $r) {
                    $existing[(int) $r->port_id] = [
                        'last_oper_status' => (string) $r->last_oper_status,
                        'last_up_at' => $r->last_up_at !== null ? (int) $r->last_up_at : null,
                        'last_traffic_at' => $r->last_traffic_at !== null ? (int) $r->last_traffic_at : null,
                        'state_changes' => (int) $r->state_changes,
                        'updated_at' => (int) $r->updated_at,
                    ];
                }

                $delta = self::computeActivityDelta($chunk, $existing, $now, $refreshIntervalSecs);
                if ($delta !== []) {
                    DB::table('port_activity')->upsert(
                        $delta,
                        ['port_id'],
                        ['device_id', 'last_oper_status', 'last_up_at', 'last_traffic_at', 'state_changes', 'updated_at']
                    );
                    $written += count($delta);
                }
            }
        } catch (\Throwable) {
            return $written;
        }

        return $written;
    }

    /**
     * Classify a unified Switch Port Mapper search query as `ip`, `mac`, or `text`.
     */
    public static function classifySearchQuery(string $query): string
    {
        $q = trim($query);
        if ($q === '') {
            return 'empty';
        }
        if (filter_var($q, FILTER_VALIDATE_IP) !== false) {
            return 'ip';
        }
        if (self::normalizeMac($q) !== '') {
            return 'mac';
        }

        return 'text';
    }

    /**
     * Unified Switch Port Mapper search across IPv4, IPv6, MAC, hostname, port name, and port alias.
     *
     * @param  list<int>|null  $allowedDeviceIds
     * @return array{query_type:string, ports:list<array{device_id:int, hostname:string, port_id:int, ifName:string, ifAlias:string, oper_status:string, speed_mbps:int, vlan:string, mac_address:string, ip_address:string, last_active:string}>, mac_history:list<array{hostname:string, ifName:string, vlan_id:int, mac_address:string, first_seen:string, last_seen:string, active:bool}>}
     */
    public static function searchSwitchPorts(string $query, int $limit = 100, ?array $allowedDeviceIds = null): array
    {
        $q = trim($query);
        $type = self::classifySearchQuery($q);
        $limit = max(1, min(500, $limit));

        if ($type === 'empty' || ($allowedDeviceIds !== null && $allowedDeviceIds === [])) {
            return ['query_type' => $type, 'ports' => [], 'mac_history' => []];
        }

        $macHistory = [];
        $matchedPortIds = [];
        $portMacs = [];
        $portIps = [];
        $portVlans = [];

        if ($type === 'ip') {
            $isV6 = filter_var($q, FILTER_VALIDATE_IP, FILTER_FLAG_IPV6) !== false;
            $neighborRows = [];

            if ($isV6) {
                $bin = @inet_pton($q);
                $candidates = [$q];
                if ($bin !== false) {
                    $compressed = @inet_ntop($bin);
                    $expanded = implode(':', str_split(bin2hex($bin), 4));
                    if (is_string($compressed)) {
                        $candidates[] = $compressed;
                    }
                    $candidates[] = $expanded;
                }
                $candidates = array_values(array_unique($candidates));
                if (Schema::hasTable('ipv6_nd')) {
                    foreach (DB::table('ipv6_nd')
                        ->whereIn('ipv6_address', $candidates)
                        ->limit($limit)
                        ->get(['port_id', 'mac_address', 'ipv6_address']) as $r) {
                        $neighborRows[] = [
                            'port_id' => (int) $r->port_id,
                            'mac_address' => (string) $r->mac_address,
                            'ip_address' => (string) $r->ipv6_address,
                        ];
                    }
                }
            } else {
                foreach (DB::table('ipv4_mac')
                    ->where('ipv4_address', $q)
                    ->limit($limit)
                    ->get(['port_id', 'mac_address', 'ipv4_address']) as $r) {
                    $neighborRows[] = [
                        'port_id' => (int) $r->port_id,
                        'mac_address' => (string) $r->mac_address,
                        'ip_address' => (string) $r->ipv4_address,
                    ];
                }
            }

            foreach ($neighborRows as $r) {
                $pid = $r['port_id'];
                $mac = self::normalizeMac($r['mac_address']);
                if ($pid > 0) {
                    $matchedPortIds[$pid] = true;
                    $portIps[$pid] = $r['ip_address'];
                    if ($mac !== '') {
                        $portMacs[$pid] = $mac;
                    }
                }
                if ($mac !== '') {
                    $rawMac = str_replace(':', '', $mac);
                    $fdbRows = DB::table('ports_fdb')->where('mac_address', $rawMac)->limit(20)->get(['port_id', 'vlan']);
                    foreach ($fdbRows as $f) {
                        $fpid = (int) $f->port_id;
                        if ($fpid > 0) {
                            $matchedPortIds[$fpid] = true;
                            $portMacs[$fpid] = $mac;
                            $portIps[$fpid] = $r['ip_address'];
                            $portVlans[$fpid] = (string) ($f->vlan ?? '');
                        }
                    }
                    $macHistory = array_merge($macHistory, self::findMacHistory($mac, 20, $allowedDeviceIds));
                }
            }
        } elseif ($type === 'mac') {
            $normMac = self::normalizeMac($q);
            $rawMac = str_replace(':', '', $normMac);
            $macHistory = self::findMacHistory($normMac, 50, $allowedDeviceIds);

            $fdbRows = DB::table('ports_fdb')->where('mac_address', $rawMac)->limit($limit)->get(['port_id', 'vlan']);
            foreach ($fdbRows as $f) {
                $pid = (int) $f->port_id;
                if ($pid > 0) {
                    $matchedPortIds[$pid] = true;
                    $portMacs[$pid] = $normMac;
                    $portVlans[$pid] = (string) ($f->vlan ?? '');
                }
            }

            $arpRows = DB::table('ipv4_mac')->where('mac_address', $rawMac)->limit($limit)->get(['port_id', 'ipv4_address']);
            foreach ($arpRows as $a) {
                $pid = (int) $a->port_id;
                if ($pid > 0) {
                    $matchedPortIds[$pid] = true;
                    $portMacs[$pid] = $normMac;
                    $portIps[$pid] = (string) $a->ipv4_address;
                }
            }
        }

        $portQuery = DB::table('ports as p')
            ->join('devices as d', 'd.device_id', '=', 'p.device_id')
            ->where('p.deleted', 0);

        if ($allowedDeviceIds !== null) {
            $portQuery->whereIn('d.device_id', $allowedDeviceIds);
        }

        if (self::hasPortActivityTable()) {
            $portQuery->leftJoin('port_activity as pa', 'pa.port_id', '=', 'p.port_id');
        }

        if ($type === 'ip' || $type === 'mac') {
            if ($matchedPortIds === []) {
                return ['query_type' => $type, 'ports' => [], 'mac_history' => $macHistory];
            }
            $portQuery->whereIn('p.port_id', array_keys($matchedPortIds));
        } else {
            $like = '%' . $q . '%';
            $portQuery->where(static function ($sub) use ($like): void {
                $sub->where('d.hostname', 'like', $like)
                    ->orWhere('p.ifName', 'like', $like)
                    ->orWhere('p.ifAlias', 'like', $like)
                    ->orWhere('p.ifDescr', 'like', $like);
            });
        }

        $selectCols = [
            'd.device_id',
            'd.hostname',
            'p.port_id',
            'p.ifName',
            'p.ifAlias',
            'p.ifOperStatus',
            'p.ifSpeed',
            'p.ifVlan',
        ];
        if (self::hasPortActivityTable()) {
            $selectCols[] = 'pa.last_up_at';
            $selectCols[] = 'pa.last_traffic_at';
        }

        $rows = $portQuery->select($selectCols)->orderBy('d.hostname')->orderBy('p.ifName')->limit($limit)->get();

        $ports = [];
        foreach ($rows as $r) {
            $pid = (int) $r->port_id;
            $lastTs = max((int) ($r->last_up_at ?? 0), (int) ($r->last_traffic_at ?? 0));
            $ports[] = [
                'device_id' => (int) $r->device_id,
                'hostname' => (string) $r->hostname,
                'port_id' => $pid,
                'ifName' => (string) ($r->ifName ?? ''),
                'ifAlias' => (string) ($r->ifAlias ?? ''),
                'oper_status' => (string) ($r->ifOperStatus ?? 'unknown'),
                'speed_mbps' => (int) round(((int) ($r->ifSpeed ?? 0)) / 1_000_000),
                'vlan' => $portVlans[$pid] ?? (string) ($r->ifVlan ?? ''),
                'mac_address' => $portMacs[$pid] ?? '',
                'ip_address' => $portIps[$pid] ?? '',
                'last_active' => $lastTs > 0 ? gmdate('Y-m-d H:i', $lastTs) : '—',
            ];
        }

        return [
            'query_type' => $type,
            'ports' => $ports,
            'mac_history' => $macHistory,
        ];
    }

    private static function hasPortActivityTable(): bool
    {
        if (self::$hasPortActivityTable !== null) {
            return self::$hasPortActivityTable;
        }

        try {
            return self::$hasPortActivityTable = Schema::hasTable('port_activity');
        } catch (\Throwable) {
            return false;
        }
    }

    private static function hasMacHistoryTable(): bool
    {
        if (self::$hasMacHistoryTable !== null) {
            return self::$hasMacHistoryTable;
        }

        try {
            return self::$hasMacHistoryTable = Schema::hasTable('mac_port_history');
        } catch (\Throwable) {
            return false;
        }
    }
}
