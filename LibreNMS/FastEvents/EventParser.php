<?php

declare(strict_types=1);

namespace LibreNMS\FastEvents;

use LibreNMS\FastPoller\Ber;

/**
 * High-speed parser for RFC 3164/5424 syslog datagrams and SNMPv2c Trap PDUs.
 *
 * Classifies network state-change messages (link up/down, BGP adjacency changes,
 * device reloads, config changes) into immediate targeted poller refresh triggers.
 */
final class EventParser
{
    public const int PDU_TRAP_V2 = 0xA7;
    public const string OID_SNMP_TRAP_OID = '.1.3.6.1.6.3.1.1.4.1.0';

    /** @var array<string, list<string>> */
    private const array TRAP_OID_TRIGGERS = [
        '.1.3.6.1.6.3.1.1.5.1' => ['discovery', 'core'],      // coldStart
        '.1.3.6.1.6.3.1.1.5.2' => ['discovery', 'core'],      // warmStart
        '.1.3.6.1.6.3.1.1.5.3' => ['ports'],                  // linkDown
        '.1.3.6.1.6.3.1.1.5.4' => ['ports'],                  // linkUp
        '.1.3.6.1.2.1.15.7.1' => ['bgp-peers'],               // bgpEstablished
        '.1.3.6.1.2.1.15.7.2' => ['bgp-peers'],               // bgpBackwardTransition
    ];

    /**
     * Parse an RFC 3164 or RFC 5424 UDP syslog packet.
     *
     * @return array{source_ip:string, facility:int, severity:int, program:string, message:string, trigger_modules:list<string>}
     */
    public static function parseSyslog(string $raw, string $sourceIp): array
    {
        $text = trim($raw);
        $facility = 1; // user-level
        $severity = 6; // info

        if (preg_match('/^<(\d{1,3})>(.*)$/s', $text, $m) === 1) {
            $pri = (int) $m[1];
            $facility = $pri >> 3;
            $severity = $pri & 7;
            $text = ltrim($m[2]);
        }

        $program = 'syslog';
        $message = $text;

        // RFC 5424: VERSION SP TIMESTAMP SP HOSTNAME SP APP-NAME SP PROCID SP MSGID SP SD SP MSG
        if (preg_match('/^1\s+\S+\s+\S+\s+(\S+)\s+\S+\s+\S+\s+(?:\[.*?\]|-)\s*(.*)$/s', $text, $m5424) === 1) {
            $program = $m5424[1] !== '-' ? $m5424[1] : 'syslog';
            $message = trim($m5424[2]);
        } elseif (preg_match('/^(?:[A-Z][a-z]{2}\s+\d+\s+\d{2}:\d{2}:\d{2}\s+)?(?:\S+\s+)?([A-Za-z0-9_.\/-]+)(?:\[\d+\])?:\s*(.*)$/s', $text, $m3164) === 1) {
            $program = $m3164[1];
            $message = trim($m3164[2]);
        }

        return [
            'source_ip' => $sourceIp,
            'facility' => $facility,
            'severity' => $severity,
            'program' => substr($program, 0, 32),
            'message' => substr($message, 0, 1024),
            'trigger_modules' => self::classifySyslogTriggers($message),
        ];
    }

    /**
     * Parse a raw SNMPv2c Trap PDU (tag 0xA7) using the zero-dependency BER decoder.
     *
     * @return array{source_ip:string, community:string, trap_oid:string, varbinds:array<string, mixed>, trigger_modules:list<string>}|null
     */
    public static function parseSnmpTrap(string $raw, string $sourceIp): ?array
    {
        try {
            $off = 0;
            [$tag, $seq] = Ber::decTlv($raw, $off);
            if ($tag !== Ber::TAG_SEQ || ! is_string($seq)) {
                return null;
            }

            $so = 0;
            [$vTag, $vVal] = Ber::decTlv($seq, $so);
            [$cTag, $cVal] = Ber::decTlv($seq, $so);
            [$pTag, $pdu] = Ber::decTlv($seq, $so);

            if ($vTag !== Ber::TAG_INT || $cTag !== Ber::TAG_OCTET || $pTag !== self::PDU_TRAP_V2) {
                return null;
            }
            if (Ber::decInt($vVal) !== 1) {
                return null; // Only SNMPv2c (version=1)
            }

            $po = 0;
            Ber::decTlv($pdu, $po); // request-id
            Ber::decTlv($pdu, $po); // error-status
            Ber::decTlv($pdu, $po); // error-index
            [$vbTag, $vbl] = Ber::decTlv($pdu, $po);
            if ($vbTag !== Ber::TAG_SEQ) {
                return null;
            }

            $varbinds = [];
            $trapOid = '';
            $vo = 0;
            $vblLen = strlen($vbl);
            while ($vo < $vblLen) {
                [$itTag, $itVal] = Ber::decTlv($vbl, $vo);
                if ($itTag !== Ber::TAG_SEQ) {
                    continue;
                }
                $io = 0;
                [$oidTag, $oidBytes] = Ber::decTlv($itVal, $io);
                [$valTag, $valBytes] = Ber::decTlv($itVal, $io);
                if ($oidTag !== Ber::TAG_OID) {
                    continue;
                }
                $oid = Ber::decOid($oidBytes);
                $decoded = match ($valTag) {
                    Ber::TAG_OID => Ber::decOid($valBytes),
                    Ber::TAG_INT, Ber::TAG_COUNTER32, Ber::TAG_GAUGE32, Ber::TAG_TIMETICKS, Ber::TAG_COUNTER64 => Ber::decInt($valBytes),
                    default => $valBytes,
                };
                $varbinds[$oid] = $decoded;
                if ($oid === self::OID_SNMP_TRAP_OID && is_string($decoded)) {
                    $trapOid = $decoded;
                }
            }

            if ($trapOid === '') {
                return null;
            }

            return [
                'source_ip' => $sourceIp,
                'community' => $cVal,
                'trap_oid' => $trapOid,
                'varbinds' => $varbinds,
                'trigger_modules' => self::TRAP_OID_TRIGGERS[$trapOid] ?? [],
            ];
        } catch (\Throwable) {
            return null;
        }
    }

    /**
     * Classify common network-OS syslog events into immediate poller module triggers.
     *
     * @return list<string>
     */
    public static function classifySyslogTriggers(string $message): array
    {
        $upper = strtoupper($message);
        $triggers = [];

        if (
            str_contains($upper, 'LINK-3-UPDOWN')
            || str_contains($upper, 'LINEPROTO-5-UPDOWN')
            || str_contains($upper, 'SNMP_TRAP_LINK_DOWN')
            || str_contains($upper, 'SNMP_TRAP_LINK_UP')
            || str_contains($upper, 'IF_STATE')
        ) {
            $triggers[] = 'ports';
        }

        if (
            str_contains($upper, 'BGP-5-ADJCHANGE')
            || str_contains($upper, 'BGP_PREFIX')
            || str_contains($upper, 'RPD_BGP_NEIGHBOR_STATE_CHANGED')
        ) {
            $triggers[] = 'bgp-peers';
        }

        if (
            str_contains($upper, 'SYS-5-CONFIG_I')
            || str_contains($upper, 'SYS-5-RELOAD')
            || str_contains($upper, 'COLDSTART')
            || str_contains($upper, 'UI_COMMIT_COMPLETED')
        ) {
            $triggers[] = 'discovery';
        }

        return array_values(array_unique($triggers));
    }
}
