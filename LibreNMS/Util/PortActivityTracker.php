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
    /** @var list<string> Lowercase confirmed-down operational statuses stored in `port_activity.last_oper_status` */
    public const array EXPLICIT_DOWN_STATUSES = ['down', 'notpresent', 'lowerlayerdown'];

    /** @var list<string> Confirmed-down RFC 2863 `ports.ifOperStatus` values (handles both SNMP camelCase and lowercase; excludes up, unknown, testing, null) */
    public const array PORT_EXPLICIT_DOWN_STATUSES = ['down', 'notPresent', 'notpresent', 'lowerLayerDown', 'lowerlayerdown'];

    /** Low-frequency observation heartbeat for steady down ports (1 write/day proves continued monitoring) */
    public const int OBSERVATION_REFRESH_SECS = 86400;

    /** Monitoring gaps longer than this restart the continuous inactivity window and disqualify stale rows */
    public const int MAX_MONITORING_GAP_SECS = 172800;

    /** Seconds before re-checking Schema::hasTable() when a table was previously missing */
    private const int MISSING_TABLE_RETRY_SECS = 60;

    /** @var array<string, true> */
    private static array $existingTables = [];

    /** @var array<string, int> */
    private static array $missingTableCheckedAt = [];

    public static function resetSchemaCache(): void
    {
        self::$existingTables = [];
        self::$missingTableCheckedAt = [];
    }

    /**
     * Strictly normalize IEEE 802 MAC addresses (colon, hyphen, Cisco dotted, bare 12-hex,
     * and short-octet colon/hyphen forms like `0:a:1f:2:3:4`), rejecting non-MAC hostnames/strings.
     */
    public static function normalizeMac(string $raw): string
    {
        $trimmed = trim($raw);
        if ($trimmed === '') {
            return '';
        }

        // Bare 12-hex: aabbccddeeff
        if (preg_match('/^[0-9a-f]{12}$/i', $trimmed) === 1) {
            return implode(':', str_split(strtolower($trimmed), 2));
        }

        // Cisco dotted 3-group format: aabb.ccdd.eeff
        if (preg_match('/^([0-9a-f]{4})\.([0-9a-f]{4})\.([0-9a-f]{4})$/i', $trimmed, $m) === 1) {
            return implode(':', str_split(strtolower($m[1] . $m[2] . $m[3]), 2));
        }

        // Colon or hyphen delimited 6 octets (1-2 hex digits each, consistent delimiter)
        if (preg_match('/^([0-9a-f]{1,2})([:-])([0-9a-f]{1,2})\2([0-9a-f]{1,2})\2([0-9a-f]{1,2})\2([0-9a-f]{1,2})\2([0-9a-f]{1,2})$/i', $trimmed, $m) === 1) {
            $octets = [$m[1], $m[3], $m[4], $m[5], $m[6], $m[7]];

            return implode(':', array_map(static fn (string $o): string => str_pad(strtolower($o), 2, '0', STR_PAD_LEFT), $octets));
        }

        return '';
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
        int $observationRefreshSecs = self::OBSERVATION_REFRESH_SECS,
        int $maxMonitoringGapSecs = self::MAX_MONITORING_GAP_SECS,
    ): array {
        $upserts = [];
        $refreshIntervalSecs = max(60, $refreshIntervalSecs);
        $observationRefreshSecs = max(3600, $observationRefreshSecs);
        $maxMonitoringGapSecs = max($observationRefreshSecs, $maxMonitoringGapSecs);

        foreach ($observed as $row) {
            $pid = $row['port_id'];
            $status = substr(strtolower(trim($row['oper_status'])), 0, 16) ?: 'unknown';
            $isUp = $status === 'up';
            $hasTraffic = $row['has_traffic'];
            $prev = $existing[$pid] ?? null;

            if ($prev === null) {
                $entry = [
                    'port_id' => $pid,
                    'device_id' => $row['device_id'],
                    'last_oper_status' => $status,
                    'first_seen_at' => $nowTs,
                    'last_up_at' => $isUp ? $nowTs : null,
                    'last_traffic_at' => $hasTraffic ? $nowTs : null,
                    'state_changes' => 0,
                    'updated_at' => $nowTs,
                ];
                $upserts[$pid] = $entry;
                $existing[$pid] = $entry;

                continue;
            }

            $prevUpdatedAt = (int) ($prev['updated_at'] ?? 0);
            $ageSinceObservation = $prevUpdatedAt > 0 ? ($nowTs - $prevUpdatedAt) : 0;
            $monitoringGap = $prevUpdatedAt > 0 && $ageSinceObservation > $maxMonitoringGapSecs;
            $observationNeedsRefresh = $prevUpdatedAt > 0 && $ageSinceObservation >= $observationRefreshSecs;

            $statusChanged = $prev['last_oper_status'] !== $status;
            $upNeedsRefresh = $isUp && ($prev['last_up_at'] === null || ($nowTs - $prev['last_up_at']) >= $refreshIntervalSecs);
            $trafficNeedsRefresh = $hasTraffic && ($prev['last_traffic_at'] === null || ($nowTs - $prev['last_traffic_at']) >= $refreshIntervalSecs);

            if (! $statusChanged && ! $upNeedsRefresh && ! $trafficNeedsRefresh && ! $observationNeedsRefresh) {
                continue;
            }

            // Restart the continuous observation baseline after a material monitoring gap (or invalid <= 0 value)
            // so unobserved intervals cannot be counted toward or hide rows from consecutive inactivity queries.
            $prevFirstSeen = (int) ($prev['first_seen_at'] ?? 0);
            $firstSeenAt = ($monitoringGap || $prevFirstSeen <= 0) ? $nowTs : $prevFirstSeen;
            $nextLastUp = $isUp
                ? ($prev['last_up_at'] !== null ? max($prev['last_up_at'], $nowTs) : $nowTs)
                : $prev['last_up_at'];
            $nextLastTraffic = $hasTraffic
                ? ($prev['last_traffic_at'] !== null ? max($prev['last_traffic_at'], $nowTs) : $nowTs)
                : $prev['last_traffic_at'];

            $entry = [
                'port_id' => $pid,
                'device_id' => $row['device_id'],
                'last_oper_status' => $status,
                'first_seen_at' => $firstSeenAt,
                'last_up_at' => $nextLastUp,
                'last_traffic_at' => $nextLastTraffic,
                'state_changes' => $prev['state_changes'] + ($statusChanged ? 1 : 0),
                'updated_at' => $nowTs,
            ];
            $upserts[$pid] = $entry;
            $existing[$pid] = $entry;
        }

        return array_values($upserts);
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
        $grouped = self::groupObservedByPortId($observed);
        try {
            foreach (array_chunk($grouped, 500, true) as $chunkGroups) {
                $chunk = self::flattenGroupedRows($chunkGroups);
                self::upsertActivityChunk(array_keys($chunkGroups), $chunk, $ts, $refreshIntervalSecs);
            }
        } catch (\Throwable $throwable) {
            Log::warning('PortActivityTracker::recordPortActivity failed: ' . $throwable->getMessage());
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
        $close = [];
        foreach ($activeIntervals as $row) {
            $mac = self::normalizeMac($row['mac_address']);
            if ($mac === '') {
                continue;
            }
            $key = "{$row['device_id']}:{$row['port_id']}:{$row['vlan_id']}:{$mac}";
            // Self-heal duplicate active rows for the exact same (device, port, vlan, mac): keep newest, close older duplicates
            if (isset($activeByKey[$key])) {
                if ($row['last_seen_at'] >= $activeByKey[$key]['last_seen_at']) {
                    $close[] = $activeByKey[$key]['id'];
                    $activeByKey[$key] = $row;
                } else {
                    $close[] = $row['id'];
                }
                continue;
            }
            $activeByKey[$key] = $row;
        }

        $seenKeys = [];
        $seenDeviceVlanMac = [];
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
            $seenDeviceVlanMac["{$obs['device_id']}:{$obs['vlan_id']}:{$mac}"] = true;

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

        // Support both VLAN-scoped `"{vlan}:{mac}"` entries and legacy bare MAC entries in `$unresolvedMacs`
        $unresolvedAnyVlan = [];
        $unresolvedScoped = [];
        foreach ($unresolvedMacs as $um) {
            if (preg_match('/^(\d+):(.+)$/', trim($um), $m) === 1 && self::normalizeMac($m[2]) !== '') {
                $unresolvedScoped[((int) $m[1]) . ':' . self::normalizeMac($m[2])] = true;
            } else {
                $norm = self::normalizeMac($um);
                if ($norm !== '') {
                    $unresolvedAnyVlan[$norm] = true;
                }
            }
        }

        foreach ($activeByKey as $key => $row) {
            if (! isset($seenKeys[$key])) {
                $normActiveMac = self::normalizeMac($row['mac_address']);
                $devVlanMac = "{$row['device_id']}:{$row['vlan_id']}:{$normActiveMac}";
                $vlanMac = "{$row['vlan_id']}:{$normActiveMac}";
                // Suppress closure only when no resolved port was observed for this (device, vlan, mac)
                if (
                    $normActiveMac !== ''
                    && ! isset($seenDeviceVlanMac[$devVlanMac])
                    && (isset($unresolvedScoped[$vlanMac]) || isset($unresolvedAnyVlan[$normActiveMac]))
                ) {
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
            DB::transaction(static function () use ($deviceId, $observed, $ts, $touchIntervalSecs, $unresolvedMacs): void {
                $active = [];
                foreach (DB::table('mac_port_history')
                    ->where('device_id', $deviceId)
                    ->where('active', true)
                    ->orderBy('id')
                    ->lockForUpdate()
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
                        DB::table('mac_port_history')
                            ->whereIntegerInRaw('id', $ids)
                            ->where('last_seen_at', '<', $ts)
                            ->update(['last_seen_at' => $ts]);
                    }
                }
                if ($delta['insert'] !== []) {
                    foreach (array_chunk($delta['insert'], 500) as $chunk) {
                        DB::table('mac_port_history')->insert($chunk);
                    }
                }
            });
        } catch (\Throwable $throwable) {
            Log::warning('PortActivityTracker::recordMacObservations failed: ' . $throwable->getMessage());
        }
    }

    /**
     * Query switch ports with confirmed continuous monitoring showing an explicit down status
     * and zero traffic for at least `$days` on an online device.
     *
     * Excludes offline devices (`devices.status != 1`), unknown/null statuses, and rows without
     * a recent successful observation (`updated_at < now - maxObservationAgeSecs`); those appear
     * separately via `uncertainPorts()`.
     *
     * @param  list<int>|null  $allowedDeviceIds
     * @return list<array{device_id:int, hostname:string, port_id:int, ifName:string, ifAlias:string, ifAdminStatus:string, last_oper_status:string, last_up_at:?int, last_traffic_at:?int, last_observed_at:int, unused_days:int}>
     */
    public static function unusedPorts(
        int $days = 90,
        ?int $deviceId = null,
        int $limit = 200,
        ?array $allowedDeviceIds = null,
        ?int $nowTs = null,
        int $maxObservationAgeSecs = self::MAX_MONITORING_GAP_SECS,
    ): array {
        if (! self::hasPortActivityTable()) {
            return [];
        }
        if ($allowedDeviceIds !== null && $allowedDeviceIds === []) {
            return [];
        }

        $now = $nowTs ?? time();
        $cutoff = $now - (max(1, $days) * 86400);
        $obsCutoff = $now - max(3600, $maxObservationAgeSecs);

        $query = DB::table('port_activity as pa')
            ->join('ports as p', 'p.port_id', '=', 'pa.port_id')
            ->join('devices as d', 'd.device_id', '=', 'pa.device_id')
            ->where('d.disabled', 0)
            ->where('d.status', 1)
            ->whereIn('pa.last_oper_status', self::EXPLICIT_DOWN_STATUSES)
            ->whereIn('p.ifOperStatus', self::PORT_EXPLICIT_DOWN_STATUSES)
            ->where('p.deleted', 0)
            ->where('p.disabled', 0)
            ->where('pa.updated_at', '>=', $obsCutoff)
            ->where('pa.first_seen_at', '>', 0)
            ->where('pa.first_seen_at', '<=', $cutoff)
            ->where(static function ($q) use ($cutoff): void {
                $q->whereNull('pa.last_up_at')->orWhere('pa.last_up_at', '<=', $cutoff);
            })
            ->where(static function ($q) use ($cutoff): void {
                $q->whereNull('pa.last_traffic_at')->orWhere('pa.last_traffic_at', '<=', $cutoff);
            });

        if ($allowedDeviceIds !== null) {
            $query->whereIntegerInRaw('pa.device_id', $allowedDeviceIds);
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
                'p.ifAdminStatus',
                'pa.last_oper_status',
                'pa.first_seen_at',
                'pa.last_up_at',
                'pa.last_traffic_at',
                'pa.updated_at',
            ])
            ->orderByRaw('CASE WHEN COALESCE(pa.last_up_at, 0) >= COALESCE(pa.last_traffic_at, 0) AND COALESCE(pa.last_up_at, 0) >= pa.first_seen_at THEN pa.last_up_at WHEN COALESCE(pa.last_traffic_at, 0) >= pa.first_seen_at THEN pa.last_traffic_at ELSE pa.first_seen_at END ASC')
            ->limit(max(1, min(2000, $limit)))
            ->get();

        $out = [];
        foreach ($rows as $r) {
            $referenceTs = max((int) ($r->last_up_at ?? 0), (int) ($r->last_traffic_at ?? 0), (int) ($r->first_seen_at ?? 0));
            $unusedDays = $referenceTs > 0 ? max(0, (int) floor(($now - $referenceTs) / 86400)) : $days;
            $out[] = [
                'device_id' => (int) $r->device_id,
                'hostname' => (string) $r->hostname,
                'port_id' => (int) $r->port_id,
                'ifName' => (string) ($r->ifName ?? ''),
                'ifAlias' => (string) ($r->ifAlias ?? ''),
                'ifAdminStatus' => (string) ($r->ifAdminStatus ?? ''),
                'last_oper_status' => (string) $r->last_oper_status,
                'last_up_at' => $r->last_up_at !== null ? (int) $r->last_up_at : null,
                'last_traffic_at' => $r->last_traffic_at !== null ? (int) $r->last_traffic_at : null,
                'last_observed_at' => (int) $r->updated_at,
                'unused_days' => $unusedDays,
            ];
        }

        return $out;
    }

    /**
     * Query ports that meet the inactivity age window (`>= $days`) on enabled devices,
     * but lack sufficient monitoring evidence to recommend safe reclamation
     * (`device_offline`, `stale_observation`, or `unknown_status`).
     *
     * @param  list<int>|null  $allowedDeviceIds
     * @return list<array{device_id:int, hostname:string, port_id:int, ifName:string, ifAlias:string, last_oper_status:string, current_oper_status:string, last_observed_at:int, reason:string, unused_days:int}>
     */
    public static function uncertainPorts(
        int $days = 90,
        ?int $deviceId = null,
        int $limit = 200,
        ?array $allowedDeviceIds = null,
        ?int $nowTs = null,
        int $maxObservationAgeSecs = self::MAX_MONITORING_GAP_SECS,
    ): array {
        if (! self::hasPortActivityTable()) {
            return [];
        }
        if ($allowedDeviceIds !== null && $allowedDeviceIds === []) {
            return [];
        }

        $now = $nowTs ?? time();
        $cutoff = $now - (max(1, $days) * 86400);
        $obsCutoff = $now - max(3600, $maxObservationAgeSecs);

        $query = DB::table('port_activity as pa')
            ->join('ports as p', 'p.port_id', '=', 'pa.port_id')
            ->join('devices as d', 'd.device_id', '=', 'pa.device_id')
            ->where('d.disabled', 0)
            ->where('pa.last_oper_status', '!=', 'up')
            ->where(static function ($q): void {
                $q->whereNull('p.ifOperStatus')->orWhere('p.ifOperStatus', '!=', 'up');
            })
            ->where('p.deleted', 0)
            ->where('p.disabled', 0)
            ->where('pa.first_seen_at', '>', 0)
            ->where('pa.first_seen_at', '<=', $cutoff)
            ->where(static function ($q) use ($cutoff): void {
                $q->whereNull('pa.last_up_at')->orWhere('pa.last_up_at', '<=', $cutoff);
            })
            ->where(static function ($q) use ($cutoff): void {
                $q->whereNull('pa.last_traffic_at')->orWhere('pa.last_traffic_at', '<=', $cutoff);
            })
            ->where(static function ($q) use ($obsCutoff): void {
                $q->where('d.status', '!=', 1)
                    ->orWhere('pa.updated_at', '<', $obsCutoff)
                    ->orWhereNull('p.ifOperStatus')
                    ->orWhereNotIn('p.ifOperStatus', self::PORT_EXPLICIT_DOWN_STATUSES)
                    ->orWhereNotIn('pa.last_oper_status', self::EXPLICIT_DOWN_STATUSES);
            });

        if ($allowedDeviceIds !== null) {
            $query->whereIntegerInRaw('pa.device_id', $allowedDeviceIds);
        }

        if ($deviceId !== null && $deviceId > 0) {
            $query->where('pa.device_id', $deviceId);
        }

        $rows = $query
            ->select([
                'pa.device_id',
                'd.hostname',
                'd.status as device_status',
                'pa.port_id',
                'p.ifName',
                'p.ifAlias',
                'p.ifOperStatus',
                'pa.last_oper_status',
                'pa.first_seen_at',
                'pa.last_up_at',
                'pa.last_traffic_at',
                'pa.updated_at',
            ])
            ->orderBy('pa.updated_at')
            ->limit(max(1, min(2000, $limit)))
            ->get();

        $out = [];
        foreach ($rows as $r) {
            $referenceTs = max((int) ($r->last_up_at ?? 0), (int) ($r->last_traffic_at ?? 0), (int) ($r->first_seen_at ?? 0));
            $unusedDays = $referenceTs > 0 ? max(0, (int) floor(($now - $referenceTs) / 86400)) : $days;
            $curStatus = $r->ifOperStatus !== null ? (string) $r->ifOperStatus : 'null';

            if ((int) $r->device_status !== 1) {
                $reason = 'device_offline';
            } elseif ((int) $r->updated_at < $obsCutoff) {
                $reason = 'stale_observation';
            } else {
                $reason = 'unknown_status';
            }

            $out[] = [
                'device_id' => (int) $r->device_id,
                'hostname' => (string) $r->hostname,
                'port_id' => (int) $r->port_id,
                'ifName' => (string) ($r->ifName ?? ''),
                'ifAlias' => (string) ($r->ifAlias ?? ''),
                'ifAdminStatus' => (string) ($r->ifAdminStatus ?? ''),
                'last_oper_status' => (string) $r->last_oper_status,
                'current_oper_status' => $curStatus,
                'last_observed_at' => (int) $r->updated_at,
                'reason' => $reason,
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
            $query->whereIntegerInRaw('m.device_id', $allowedDeviceIds);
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
        $grouped = self::groupObservedByPortId($observed);

        foreach (array_chunk($grouped, 500, true) as $chunkGroups) {
            $chunk = self::flattenGroupedRows($chunkGroups);
            $portIds = array_keys($chunkGroups);

            try {
                $written += self::upsertActivityChunk($portIds, $chunk, $now, $refreshIntervalSecs);
            } catch (\Throwable $throwable) {
                if (! self::isLostConnection($throwable)) {
                    Log::warning('PortActivityTracker::flushBatchActivity failed: ' . $throwable->getMessage());

                    return $written;
                }

                try {
                    DB::reconnect();
                    $written += self::upsertActivityChunk($portIds, $chunk, $now, $refreshIntervalSecs);
                } catch (\Throwable $retryThrowable) {
                    Log::warning('PortActivityTracker::flushBatchActivity failed: ' . $retryThrowable->getMessage());

                    return $written;
                }
            }
        }

        return $written;
    }

    /**
     * Group observed activity rows by `port_id` sorted ascending to keep duplicate observations
     * together and establish deterministic lock ordering across overlapping poll batches.
     *
     * @param  list<array{port_id:int, device_id:int, oper_status:string, has_traffic:bool}>  $observed
     * @return array<int, list<array{port_id:int, device_id:int, oper_status:string, has_traffic:bool}>>
     */
    private static function groupObservedByPortId(array $observed): array
    {
        $grouped = [];
        foreach ($observed as $row) {
            $grouped[$row['port_id']][] = $row;
        }
        ksort($grouped);

        return $grouped;
    }

    /**
     * @param  array<int, list<array{port_id:int, device_id:int, oper_status:string, has_traffic:bool}>>  $chunkGroups
     * @return list<array{port_id:int, device_id:int, oper_status:string, has_traffic:bool}>
     */
    private static function flattenGroupedRows(array $chunkGroups): array
    {
        $chunk = [];
        foreach ($chunkGroups as $rows) {
            foreach ($rows as $row) {
                $chunk[] = $row;
            }
        }

        return $chunk;
    }

    /**
     * Transactionally lock existing rows for `$portIds`, compute deltas, guard monotonic timestamps, and upsert.
     *
     * @param  list<int>  $portIds
     * @param  list<array{port_id:int, device_id:int, oper_status:string, has_traffic:bool}>  $chunk
     */
    private static function upsertActivityChunk(array $portIds, array $chunk, int $now, int $refreshIntervalSecs): int
    {
        return DB::transaction(static function () use ($portIds, $chunk, $now, $refreshIntervalSecs): int {
            $existingRows = DB::table('port_activity')
                ->whereIntegerInRaw('port_id', $portIds)
                ->orderBy('port_id')
                ->lockForUpdate()
                ->get(['port_id', 'last_oper_status', 'first_seen_at', 'last_up_at', 'last_traffic_at', 'state_changes', 'updated_at']);

            $existing = [];
            foreach ($existingRows as $r) {
                $existing[(int) $r->port_id] = [
                    'last_oper_status' => (string) $r->last_oper_status,
                    'first_seen_at' => (int) $r->first_seen_at,
                    'last_up_at' => $r->last_up_at !== null ? (int) $r->last_up_at : null,
                    'last_traffic_at' => $r->last_traffic_at !== null ? (int) $r->last_traffic_at : null,
                    'state_changes' => (int) $r->state_changes,
                    'updated_at' => (int) $r->updated_at,
                ];
            }

            $delta = self::computeActivityDelta($chunk, $existing, $now, $refreshIntervalSecs);
            $guarded = [];
            foreach ($delta as $row) {
                $prev = $existing[$row['port_id']] ?? null;
                if ($prev !== null) {
                    if ($prev['updated_at'] > $row['updated_at']) {
                        continue;
                    }
                    if ($prev['last_up_at'] !== null) {
                        $row['last_up_at'] = $row['last_up_at'] !== null
                            ? max($prev['last_up_at'], $row['last_up_at'])
                            : $prev['last_up_at'];
                    }
                    if ($prev['last_traffic_at'] !== null) {
                        $row['last_traffic_at'] = $row['last_traffic_at'] !== null
                            ? max($prev['last_traffic_at'], $row['last_traffic_at'])
                            : $prev['last_traffic_at'];
                    }
                }
                $guarded[] = $row;
            }

            if ($guarded === []) {
                return 0;
            }

            DB::table('port_activity')->upsert(
                $guarded,
                ['port_id'],
                ['device_id', 'last_oper_status', 'first_seen_at', 'last_up_at', 'last_traffic_at', 'state_changes', 'updated_at'],
            );

            return count($guarded);
        });
    }

    private static function isLostConnection(\Throwable $throwable): bool
    {
        $msg = $throwable->getMessage();

        return str_contains($msg, '2006')
            || str_contains($msg, '2013')
            || stripos($msg, 'gone away') !== false
            || stripos($msg, 'Lost connection') !== false;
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
        /** @var array<int, array<string, true>> $portMacSets */
        $portMacSets = [];
        /** @var array<int, array<string, true>> $portIpSets */
        $portIpSets = [];
        /** @var array<int, array<string, true>> $portVlanSets */
        $portVlanSets = [];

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
                if (self::hasIpv6NdTable()) {
                    $ndQuery = DB::table('ipv6_nd as nd')
                        ->join('ports as mp', 'mp.port_id', '=', 'nd.port_id')
                        ->where('mp.deleted', 0)
                        ->whereIn('nd.ipv6_address', $candidates);
                    if ($allowedDeviceIds !== null) {
                        $ndQuery->whereIntegerInRaw('mp.device_id', $allowedDeviceIds);
                    }
                    foreach ($ndQuery->limit($limit)->get(['nd.port_id', 'nd.mac_address', 'nd.ipv6_address']) as $r) {
                        $neighborRows[] = [
                            'port_id' => (int) $r->port_id,
                            'mac_address' => (string) $r->mac_address,
                            'ip_address' => (string) $r->ipv6_address,
                        ];
                    }
                }
            } else {
                $arpQuery = DB::table('ipv4_mac as m')
                    ->join('ports as mp', 'mp.port_id', '=', 'm.port_id')
                    ->where('mp.deleted', 0)
                    ->where('m.ipv4_address', $q);
                if ($allowedDeviceIds !== null) {
                    $arpQuery->whereIntegerInRaw('mp.device_id', $allowedDeviceIds);
                }
                foreach ($arpQuery->limit($limit)->get(['m.port_id', 'm.mac_address', 'm.ipv4_address']) as $r) {
                    $neighborRows[] = [
                        'port_id' => (int) $r->port_id,
                        'mac_address' => (string) $r->mac_address,
                        'ip_address' => (string) $r->ipv4_address,
                    ];
                }
            }

            /** @var array<string, string> $rawMacToNorm */
            $rawMacToNorm = [];
            /** @var array<string, array<string, true>> $normMacToIps */
            $normMacToIps = [];
            foreach ($neighborRows as $r) {
                $pid = $r['port_id'];
                $mac = self::normalizeMac($r['mac_address']);
                if ($pid > 0) {
                    $matchedPortIds[$pid] = true;
                    if ($r['ip_address'] !== '') {
                        $portIpSets[$pid][$r['ip_address']] = true;
                    }
                    if ($mac !== '') {
                        $portMacSets[$pid][$mac] = true;
                    }
                }
                if ($mac !== '') {
                    $rawMacToNorm[str_replace(':', '', $mac)] = $mac;
                    if ($r['ip_address'] !== '') {
                        $normMacToIps[$mac][$r['ip_address']] = true;
                    }
                }
            }

            // Batch FDB + MAC history lookups for all resolved MACs (eliminates N+1 queries and duplicate history)
            if ($rawMacToNorm !== []) {
                $fdbQuery = DB::table('ports_fdb as f')
                    ->join('ports as fp', 'fp.port_id', '=', 'f.port_id')
                    ->where('fp.deleted', 0)
                    ->whereIn('f.mac_address', array_keys($rawMacToNorm));
                if ($allowedDeviceIds !== null) {
                    $fdbQuery->whereIntegerInRaw('fp.device_id', $allowedDeviceIds);
                }
                foreach ($fdbQuery->limit($limit)->get(['f.port_id', 'f.mac_address', 'f.vlan']) as $f) {
                    $fpid = (int) $f->port_id;
                    $normMac = $rawMacToNorm[strtolower((string) $f->mac_address)] ?? self::normalizeMac((string) $f->mac_address);
                    if ($fpid > 0 && $normMac !== '') {
                        $matchedPortIds[$fpid] = true;
                        $portMacSets[$fpid][$normMac] = true;
                        foreach (array_keys($normMacToIps[$normMac] ?? []) as $ipVal) {
                            $portIpSets[$fpid][$ipVal] = true;
                        }
                        if ($f->vlan !== null && (int) $f->vlan > 0) {
                            $portVlanSets[$fpid][(string) (int) $f->vlan] = true;
                        }
                    }
                }
                $macHistory = self::findMacHistoryBatch(array_values($rawMacToNorm), $limit, $allowedDeviceIds);
            }
        } elseif ($type === 'mac') {
            $normMac = self::normalizeMac($q);
            $rawMac = str_replace(':', '', $normMac);
            $macHistory = self::findMacHistory($normMac, $limit, $allowedDeviceIds);
            $fdbPortIds = [];

            $fdbQuery = DB::table('ports_fdb as f')
                ->join('ports as fp', 'fp.port_id', '=', 'f.port_id')
                ->where('fp.deleted', 0)
                ->where('f.mac_address', $rawMac);
            if ($allowedDeviceIds !== null) {
                $fdbQuery->whereIntegerInRaw('fp.device_id', $allowedDeviceIds);
            }
            foreach ($fdbQuery->limit($limit)->get(['f.port_id', 'f.vlan']) as $f) {
                $pid = (int) $f->port_id;
                if ($pid > 0) {
                    $matchedPortIds[$pid] = true;
                    $fdbPortIds[$pid] = true;
                    $portMacSets[$pid][$normMac] = true;
                    if ($f->vlan !== null && (int) $f->vlan > 0) {
                        $portVlanSets[$pid][(string) (int) $f->vlan] = true;
                    }
                }
            }

            $resolvedIps = [];
            $arpQuery = DB::table('ipv4_mac as m')
                ->join('ports as mp', 'mp.port_id', '=', 'm.port_id')
                ->where('mp.deleted', 0)
                ->where('m.mac_address', $rawMac);
            if ($allowedDeviceIds !== null) {
                $arpQuery->whereIntegerInRaw('mp.device_id', $allowedDeviceIds);
            }
            foreach ($arpQuery->limit($limit)->get(['m.port_id', 'm.ipv4_address']) as $a) {
                $pid = (int) $a->port_id;
                $ipStr = (string) $a->ipv4_address;
                if ($ipStr !== '') {
                    $resolvedIps[$ipStr] = true;
                }
                if ($pid > 0) {
                    $matchedPortIds[$pid] = true;
                    $portMacSets[$pid][$normMac] = true;
                    if ($ipStr !== '') {
                        $portIpSets[$pid][$ipStr] = true;
                    }
                }
            }

            if (self::hasIpv6NdTable()) {
                $ndQuery = DB::table('ipv6_nd as nd')
                    ->join('ports as mp', 'mp.port_id', '=', 'nd.port_id')
                    ->where('mp.deleted', 0)
                    ->whereIn('nd.mac_address', [$rawMac, $normMac]);
                if ($allowedDeviceIds !== null) {
                    $ndQuery->whereIntegerInRaw('mp.device_id', $allowedDeviceIds);
                }
                foreach ($ndQuery->limit($limit)->get(['nd.port_id', 'nd.ipv6_address']) as $nd) {
                    $pid = (int) $nd->port_id;
                    $ipStr = (string) $nd->ipv6_address;
                    if ($ipStr !== '') {
                        $resolvedIps[$ipStr] = true;
                    }
                    if ($pid > 0) {
                        $matchedPortIds[$pid] = true;
                        $portMacSets[$pid][$normMac] = true;
                        if ($ipStr !== '') {
                            $portIpSets[$pid][$ipStr] = true;
                        }
                    }
                }
            }

            // Propagate resolved IP(s) from L3 ARP/ND tables onto L2 access-switch FDB ports
            if ($resolvedIps !== []) {
                $ipList = array_slice(array_keys($resolvedIps), 0, 3);
                foreach (array_keys($fdbPortIds) as $fpid) {
                    if (! isset($portIpSets[$fpid]) || $portIpSets[$fpid] === []) {
                        foreach ($ipList as $ipVal) {
                            $portIpSets[$fpid][$ipVal] = true;
                        }
                    }
                }
            }
        }

        $portQuery = DB::table('ports as p')
            ->join('devices as d', 'd.device_id', '=', 'p.device_id')
            ->where('p.deleted', 0);

        if ($allowedDeviceIds !== null) {
            $portQuery->whereIntegerInRaw('d.device_id', $allowedDeviceIds);
        }

        if (self::hasPortActivityTable()) {
            $portQuery->leftJoin('port_activity as pa', 'pa.port_id', '=', 'p.port_id');
        }

        if ($type === 'ip' || $type === 'mac') {
            if ($matchedPortIds === []) {
                return ['query_type' => $type, 'ports' => [], 'mac_history' => $macHistory];
            }
            $portQuery->whereIntegerInRaw('p.port_id', array_keys($matchedPortIds));
        } else {
            $escaped = str_replace(['\\', '%', '_'], ['\\\\', '\\%', '\\_'], $q);
            $like = '%' . $escaped . '%';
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
                'vlan' => isset($portVlanSets[$pid]) ? implode(', ', array_keys($portVlanSets[$pid])) : (string) ($r->ifVlan ?? ''),
                'mac_address' => isset($portMacSets[$pid]) ? implode(', ', array_keys($portMacSets[$pid])) : '',
                'ip_address' => isset($portIpSets[$pid]) ? implode(', ', array_keys($portIpSets[$pid])) : '',
                'last_active' => $lastTs > 0 ? gmdate('Y-m-d H:i', $lastTs) : '—',
            ];
        }

        return [
            'query_type' => $type,
            'ports' => $ports,
            'mac_history' => $macHistory,
        ];
    }

    /**
     * Batched MAC history lookup across multiple normalized MAC addresses (deduplicated).
     *
     * @param  list<string>  $normalizedMacs
     * @param  list<int>|null  $allowedDeviceIds
     * @return list<array{hostname:string, ifName:string, vlan_id:int, mac_address:string, first_seen:string, last_seen:string, active:bool}>
     */
    private static function findMacHistoryBatch(array $normalizedMacs, int $limit = 50, ?array $allowedDeviceIds = null): array
    {
        $unique = array_values(array_unique(array_filter($normalizedMacs, static fn (string $m): bool => $m !== '')));
        if ($unique === [] || ! self::hasMacHistoryTable()) {
            return [];
        }
        if ($allowedDeviceIds !== null && $allowedDeviceIds === []) {
            return [];
        }

        $query = DB::table('mac_port_history as m')
            ->join('ports as p', 'p.port_id', '=', 'm.port_id')
            ->join('devices as d', 'd.device_id', '=', 'm.device_id')
            ->whereIn('m.mac_address', $unique);

        if ($allowedDeviceIds !== null) {
            $query->whereIntegerInRaw('m.device_id', $allowedDeviceIds);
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

    private static function hasTableCached(string $table): bool
    {
        if (isset(self::$existingTables[$table])) {
            return true;
        }

        $now = time();
        if (isset(self::$missingTableCheckedAt[$table]) && ($now - self::$missingTableCheckedAt[$table]) < self::MISSING_TABLE_RETRY_SECS) {
            return false;
        }

        try {
            if (Schema::hasTable($table)) {
                self::$existingTables[$table] = true;
                unset(self::$missingTableCheckedAt[$table]);

                return true;
            }
            self::$missingTableCheckedAt[$table] = $now;

            return false;
        } catch (\Throwable) {
            return false;
        }
    }

    private static function hasIpv6NdTable(): bool
    {
        return self::hasTableCached('ipv6_nd');
    }

    private static function hasPortActivityTable(): bool
    {
        return self::hasTableCached('port_activity');
    }

    private static function hasMacHistoryTable(): bool
    {
        return self::hasTableCached('mac_port_history');
    }
}
