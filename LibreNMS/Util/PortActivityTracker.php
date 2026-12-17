<?php

declare(strict_types=1);

namespace LibreNMS\Util;

use Illuminate\Support\Facades\DB;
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
     * @param  array<int, array{last_oper_status:string, last_up_at:?int, last_traffic_at:?int, state_changes:int, updated_at:int}>  $existing
     * @return list<array{port_id:int, device_id:int, last_oper_status:string, last_up_at:?int, last_traffic_at:?int, state_changes:int, updated_at:int}>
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
            $status = strtolower(trim($row['oper_status']));
            $isUp = $status === 'up';
            $hasTraffic = $row['has_traffic'];
            $prev = $existing[$pid] ?? null;

            if ($prev === null) {
                $upserts[] = [
                    'port_id' => $pid,
                    'device_id' => $row['device_id'],
                    'last_oper_status' => $status,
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
                'last_up_at' => $isUp ? $nowTs : $prev['last_up_at'],
                'last_traffic_at' => $hasTraffic ? $nowTs : $prev['last_traffic_at'],
                'state_changes' => $prev['state_changes'] + ($statusChanged ? 1 : 0),
                'updated_at' => $nowTs,
            ];
        }

        return $upserts;
    }

    /**
     * Compute delta-only MAC-on-port interval transitions (insert new, close disappeared/moved).
     *
     * @param  list<array{device_id:int, port_id:int, mac_address:string, vlan_id:int}>  $observed
     * @param  list<array{id:int, device_id:int, port_id:int, mac_address:string, vlan_id:int, last_seen_at:int}>  $activeIntervals
     * @return array{insert:list<array{device_id:int, port_id:int, mac_address:string, vlan_id:int, first_seen_at:int, last_seen_at:int, active:bool}>, close:list<int>, touch:list<int>}
     */
    public static function computeMacDelta(
        array $observed,
        array $activeIntervals,
        int $nowTs,
        int $touchIntervalSecs = 3600,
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

        $close = [];
        foreach ($activeByKey as $key => $row) {
            if (! isset($seenKeys[$key])) {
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
     * Query switch ports that have been operationally down with no traffic for at least `$days`.
     *
     * @return list<array{device_id:int, hostname:string, port_id:int, ifName:string, ifAlias:string, last_oper_status:string, last_up_at:?int, last_traffic_at:?int, unused_days:int}>
     */
    public static function unusedPorts(int $days = 90, ?int $deviceId = null, int $limit = 200): array
    {
        if (! Schema::hasTable('port_activity')) {
            return [];
        }

        $nowTs = time();
        $cutoff = $nowTs - (max(1, $days) * 86400);

        $query = DB::table('port_activity as pa')
            ->join('ports as p', 'p.port_id', '=', 'pa.port_id')
            ->join('devices as d', 'd.device_id', '=', 'pa.device_id')
            ->where('pa.last_oper_status', '!=', 'up')
            ->where('p.deleted', 0)
            ->where('p.disabled', 0)
            ->where(static function ($q) use ($cutoff): void {
                $q->whereNull('pa.last_up_at')->orWhere('pa.last_up_at', '<=', $cutoff);
            })
            ->where(static function ($q) use ($cutoff): void {
                $q->whereNull('pa.last_traffic_at')->orWhere('pa.last_traffic_at', '<=', $cutoff);
            });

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
                'pa.last_up_at',
                'pa.last_traffic_at',
                'pa.updated_at',
            ])
            ->orderByRaw('COALESCE(pa.last_up_at, 0) ASC')
            ->limit(max(1, min(2000, $limit)))
            ->get();

        $out = [];
        foreach ($rows as $r) {
            $lastActive = max((int) ($r->last_up_at ?? 0), (int) ($r->last_traffic_at ?? 0));
            $unusedDays = $lastActive > 0 ? (int) floor(($nowTs - $lastActive) / 86400) : $days;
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
     * @return list<array{hostname:string, ifName:string, vlan_id:int, mac_address:string, first_seen:string, last_seen:string, active:bool}>
     */
    public static function findMacHistory(string $mac, int $limit = 50): array
    {
        $normalized = self::normalizeMac($mac);
        if ($normalized === '' || ! Schema::hasTable('mac_port_history')) {
            return [];
        }

        $rows = DB::table('mac_port_history as m')
            ->join('ports as p', 'p.port_id', '=', 'm.port_id')
            ->join('devices as d', 'd.device_id', '=', 'm.device_id')
            ->where('m.mac_address', $normalized)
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
}
