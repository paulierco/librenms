<?php

declare(strict_types=1);

namespace LibreNMS\FastPoller;

/**
 * Zero-MIB numeric SNMP OID builder and value normalizer for offloading `storage`
 * (HOST-RESOURCES-MIB / custom numeric storage OIDs) and `bgp-peers` (RFC 4273 BGP4-MIB)
 * in the Pure-PHP async fast poller.
 */
final class StorageBgpOffload
{
    public const string OID_BGP_PEER_STATE = '.1.3.6.1.2.1.15.3.1.2';
    public const string OID_BGP_PEER_ADMIN_STATUS = '.1.3.6.1.2.1.15.3.1.3';
    public const string OID_BGP_PEER_IN_UPDATES = '.1.3.6.1.2.1.15.3.1.10';
    public const string OID_BGP_PEER_OUT_UPDATES = '.1.3.6.1.2.1.15.3.1.11';
    public const string OID_BGP_PEER_IN_TOTAL = '.1.3.6.1.2.1.15.3.1.12';
    public const string OID_BGP_PEER_OUT_TOTAL = '.1.3.6.1.2.1.15.3.1.13';
    public const string OID_BGP_PEER_ESTABLISHED_TIME = '.1.3.6.1.2.1.15.3.1.16';
    private const int UINT32_MAX = 4_294_967_295;
    private const float INT64_OVERFLOW_BOUND = 9_223_372_036_854_775_808.0; // 2^63

    /** @var array<int, string> */
    private const array BGP_STATES = [
        1 => 'idle',
        2 => 'connect',
        3 => 'active',
        4 => 'opensent',
        5 => 'openconfirm',
        6 => 'established',
    ];

    /** @var array<int, string> */
    private const array BGP_ADMIN_STATUS = [
        1 => 'stop',
        2 => 'start',
    ];

    /**
     * Collect unique numeric OIDs required to poll a device's storage entries.
     *
     * @param  list<array{storage_id:int, storage_size_oid:?string, storage_used_oid:?string, storage_free_oid:?string, storage_perc_oid:?string, storage_units:int, storage_size:int}>  $storages
     * @return list<string>
     */
    public static function buildStorageOids(array $storages): array
    {
        $oids = [];
        foreach ($storages as $s) {
            foreach (['storage_size_oid', 'storage_used_oid', 'storage_free_oid', 'storage_perc_oid'] as $col) {
                $oid = trim((string) ($s[$col] ?? ''));
                if ($oid !== '' && preg_match('/^\.?\d+(?:\.\d+)+$/', $oid) === 1) {
                    $norm = str_starts_with($oid, '.') ? $oid : '.' . $oid;
                    $oids[$norm] = true;
                }
            }
        }

        return array_keys($oids);
    }

    /**
     * Compute normalized byte counters and percentage utilization for a storage row.
     *
     * @param  array{storage_id:int, type?:string, storage_size_oid:?string, storage_used_oid:?string, storage_free_oid:?string, storage_perc_oid:?string, storage_units:int, storage_size:int}  $storage
     * @param  array<string, int|float>  $oidValues
     * @return array{storage_id:int, storage_size:int, storage_used:int, storage_free:int, storage_perc:int}|null
     */
    public static function computeStorageRow(array $storage, array $oidValues): ?array
    {
        $units = max(1, (int) ($storage['storage_units'] ?? 1));
        $isHrStorage = strtolower((string) ($storage['type'] ?? '')) === 'hrstorage';
        $lookup = static function (?string $oid) use ($oidValues): ?float {
            if ($oid === null || trim($oid) === '') {
                return null;
            }
            $norm = str_starts_with(trim($oid), '.') ? trim($oid) : '.' . trim($oid);

            return array_key_exists($norm, $oidValues) ? (float) $oidValues[$norm] : null;
        };

        $rawSizeVal = $lookup($storage['storage_size_oid'] ?? null);
        if ($rawSizeVal !== null && is_finite($rawSizeVal) && $rawSizeVal >= 0.0) {
            $size = self::safeNonNegInt($rawSizeVal * $units);
            if ($size === null) {
                return null;
            }
        } else {
            // Reject negative / non-finite storage_size_oid values and fall back to stored storage_size
            $size = (int) ($storage['storage_size'] ?? 0);
        }

        // Byte-based updates require a positive total size (never emit size=0, used>0, perc>0)
        if ($size <= 0) {
            return null;
        }
        $maxUnits = $size / $units;

        $correctOverflow = static function (?float $val) use ($isHrStorage, $maxUnits): ?float {
            if ($val === null || ! is_finite($val)) {
                return null;
            }
            // -1 is the standard HOST-RESOURCES-MIB unknown/unavailable sentinel
            if ($val === -1.0) {
                return null;
            }
            // RFC 2790 hrStorage uses signed 32-bit Integer32; wrap negative overflow ONLY for hrstorage and bounded by capacity
            if ($isHrStorage && $maxUnits > 0.0 && $val < -1.0 && $val >= -2147483648.0) {
                $wrapped = $val + 4294967296.0;

                return $wrapped <= $maxUnits ? $wrapped : null;
            }
            if ($val < 0.0) {
                return null;
            }

            return $val;
        };

        $rawUsed = $correctOverflow($lookup($storage['storage_used_oid'] ?? null));
        $rawFree = $correctOverflow($lookup($storage['storage_free_oid'] ?? null));
        $rawPerc = $lookup($storage['storage_perc_oid'] ?? null);
        if ($rawPerc !== null && (! is_finite($rawPerc) || $rawPerc < 0.0 || $rawPerc > 100.0)) {
            $rawPerc = null;
        }

        if ($rawUsed !== null) {
            if (($rawUsed * $units) > ($size * 1.05)) {
                return null;
            }
            $used = self::safeNonNegInt($rawUsed * $units);
            if ($used === null) {
                return null;
            }
            if ($rawFree !== null) {
                $free = self::safeNonNegInt($rawFree * $units);
                if ($free === null) {
                    return null;
                }
            } else {
                $free = max(0, $size - $used);
            }
        } elseif ($rawFree !== null) {
            if (($rawFree * $units) > ($size * 1.05)) {
                return null;
            }
            $free = self::safeNonNegInt($rawFree * $units);
            if ($free === null) {
                return null;
            }
            $used = max(0, $size - $free);
        } elseif ($rawPerc !== null) {
            $used = self::safeNonNegInt($size * ($rawPerc / 100.0));
            if ($used === null) {
                return null;
            }
            $free = max(0, $size - $used);
        } else {
            return null;
        }

        $perc = $rawPerc !== null
            ? (int) round(max(0.0, min(100.0, $rawPerc)))
            : (int) round(max(0.0, min(100.0, ($used / $size) * 100.0)));

        return [
            'storage_id' => (int) $storage['storage_id'],
            'storage_size' => $size,
            'storage_used' => $used,
            'storage_free' => $free,
            'storage_perc' => $perc,
        ];
    }

    private static function safeNonNegInt(float $val): ?int
    {
        if (! is_finite($val) || $val < 0.0) {
            return null;
        }
        $rounded = round($val);
        if (! is_finite($rounded) || $rounded < 0.0 || $rounded >= self::INT64_OVERFLOW_BOUND) {
            return null;
        }

        return (int) $rounded;
    }

    /**
     * Build direct numeric RFC 4273 OIDs for IPv4 BGP peers on a device.
     *
     * @param  list<array{bgpPeer_id:int, bgpPeerIdentifier:string}>  $peers
     * @return list<string>
     */
    public static function buildBgpPeerOids(array $peers): array
    {
        $oids = [];
        foreach ($peers as $p) {
            $ip = trim($p['bgpPeerIdentifier']);
            if (filter_var($ip, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4) === false) {
                continue;
            }
            $oids[] = self::OID_BGP_PEER_STATE . '.' . $ip;
            $oids[] = self::OID_BGP_PEER_ADMIN_STATUS . '.' . $ip;
            $oids[] = self::OID_BGP_PEER_IN_UPDATES . '.' . $ip;
            $oids[] = self::OID_BGP_PEER_OUT_UPDATES . '.' . $ip;
            $oids[] = self::OID_BGP_PEER_IN_TOTAL . '.' . $ip;
            $oids[] = self::OID_BGP_PEER_OUT_TOTAL . '.' . $ip;
            $oids[] = self::OID_BGP_PEER_ESTABLISHED_TIME . '.' . $ip;
        }

        return $oids;
    }

    public static function decodeBgpState(int $code): ?string
    {
        return self::BGP_STATES[$code] ?? null;
    }

    public static function decodeBgpAdminStatus(int $code): ?string
    {
        return self::BGP_ADMIN_STATUS[$code] ?? null;
    }

    private static function decodeUint32Counter(int|float $val): ?int
    {
        if (! is_finite((float) $val) || $val < 0 || $val > self::UINT32_MAX) {
            return null;
        }
        if (is_float($val) && floor($val) !== $val) {
            return null;
        }

        return (int) $val;
    }

    /**
     * Decode polled BGP4-MIB numeric OID values into a DB update row + VictoriaMetrics line.
     *
     * @param  array{bgpPeer_id:int, bgpPeerIdentifier:string}  $peer
     * @param  array<string, int|float>  $oidValues
     * @return array{bgpPeer_id:int, bgpPeerState:string, bgpPeerAdminStatus:string, bgpPeerInUpdates:int, bgpPeerOutUpdates:int, bgpPeerInTotalMessages:int, bgpPeerOutTotalMessages:int, bgpPeerFsmEstablishedTime:int, tsdb_line:string}|null
     */
    public static function computeBgpPeerRow(array $peer, array $oidValues, string $hostname, int $timestamp): ?array
    {
        $ip = trim($peer['bgpPeerIdentifier']);
        $stateKey = self::OID_BGP_PEER_STATE . '.' . $ip;
        $adminKey = self::OID_BGP_PEER_ADMIN_STATUS . '.' . $ip;
        $inUpdKey = self::OID_BGP_PEER_IN_UPDATES . '.' . $ip;
        $outUpdKey = self::OID_BGP_PEER_OUT_UPDATES . '.' . $ip;
        $inTotKey = self::OID_BGP_PEER_IN_TOTAL . '.' . $ip;
        $outTotKey = self::OID_BGP_PEER_OUT_TOTAL . '.' . $ip;
        $estTimeKey = self::OID_BGP_PEER_ESTABLISHED_TIME . '.' . $ip;

        // Require all RFC 4273 peer OIDs so partial responses never overwrite admin status or zero monotonic counters
        if (
            ! array_key_exists($stateKey, $oidValues)
            || ! array_key_exists($adminKey, $oidValues)
            || ! array_key_exists($inUpdKey, $oidValues)
            || ! array_key_exists($outUpdKey, $oidValues)
            || ! array_key_exists($inTotKey, $oidValues)
            || ! array_key_exists($outTotKey, $oidValues)
            || ! array_key_exists($estTimeKey, $oidValues)
        ) {
            return null;
        }

        $stateCode = self::decodeUint32Counter($oidValues[$stateKey]);
        $adminCode = self::decodeUint32Counter($oidValues[$adminKey]);
        $state = $stateCode !== null ? self::decodeBgpState($stateCode) : null;
        $admin = $adminCode !== null ? self::decodeBgpAdminStatus($adminCode) : null;
        $inUpd = self::decodeUint32Counter($oidValues[$inUpdKey]);
        $outUpd = self::decodeUint32Counter($oidValues[$outUpdKey]);
        $inTot = self::decodeUint32Counter($oidValues[$inTotKey]);
        $outTot = self::decodeUint32Counter($oidValues[$outTotKey]);
        $estTime = self::decodeUint32Counter($oidValues[$estTimeKey]);

        if (
            $state === null
            || $admin === null
            || $inUpd === null
            || $outUpd === null
            || $inTot === null
            || $outTot === null
            || $estTime === null
        ) {
            return null;
        }

        $tsdbLine = sprintf(
            'bgp,hostname=%s,bgpPeerIdentifier=%s bgpPeerOutUpdates=%di,bgpPeerInUpdates=%di,bgpPeerOutTotal=%di,bgpPeerInTotal=%di,bgpPeerEstablished=%di %d',
            Sinks::escapeTag($hostname),
            Sinks::escapeTag($ip),
            $outUpd,
            $inUpd,
            $outTot,
            $inTot,
            $estTime,
            $timestamp
        );

        return [
            'bgpPeer_id' => (int) $peer['bgpPeer_id'],
            'bgpPeerState' => $state,
            'bgpPeerAdminStatus' => $admin,
            'bgpPeerInUpdates' => $inUpd,
            'bgpPeerOutUpdates' => $outUpd,
            'bgpPeerInTotalMessages' => $inTot,
            'bgpPeerOutTotalMessages' => $outTot,
            'bgpPeerFsmEstablishedTime' => $estTime,
            'tsdb_line' => $tsdbLine,
        ];
    }
}
