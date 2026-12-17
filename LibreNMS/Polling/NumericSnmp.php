<?php

declare(strict_types=1);

namespace LibreNMS\Polling;

use App\Facades\LibrenmsConfig;
use LibreNMS\Data\Source\Snmp\SnmpQueryInterface;

/**
 * Helper for opt-in zero-MIB numeric OID polling (`-m "" -On`) in hot-path modules.
 */
final class NumericSnmp
{
    public static function isEnabled(): bool
    {
        return (bool) LibrenmsConfig::get('snmp.zero_mib_numeric', false);
    }

    /**
     * Check whether every OID in the list is strictly numeric (e.g. `.1.3.6.1.2.1.25.3.3.1.2.1`).
     *
     * @param  array<int|string, mixed>  $oids
     */
    public static function allNumeric(array $oids): bool
    {
        return $oids !== [] && array_all(
            $oids,
            static fn (mixed $oid): bool => is_string($oid) && preg_match('/^\.?\d+(?:\.\d+)+$/', $oid) === 1
        );
    }

    /**
     * Check whether zero-MIB numeric polling is enabled and every requested OID is strictly numeric.
     *
     * @param  array<int|string, mixed>  $oids
     */
    public static function shouldUseZeroMib(array $oids): bool
    {
        return self::isEnabled() && self::allNumeric($oids);
    }

    /**
     * Strip MIB loading from a numeric `SnmpQuery` when zero-MIB polling is enabled
     * and every requested OID is strictly numeric.
     *
     * @param  array<int|string, mixed>  $oids
     */
    public static function optimizeQuery(SnmpQueryInterface $query, array $oids): SnmpQueryInterface
    {
        if (self::shouldUseZeroMib($oids)) {
            $query->noMibs();
        }

        return $query;
    }
}
