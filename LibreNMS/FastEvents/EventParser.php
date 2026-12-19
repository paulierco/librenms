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

    /** @var array<int, string> */
    private const array FACILITY_NAMES = [
        0 => 'kern',
        1 => 'user',
        2 => 'mail',
        3 => 'daemon',
        4 => 'auth',
        5 => 'syslog',
        6 => 'lpr',
        7 => 'news',
        8 => 'uucp',
        9 => 'cron',
        10 => 'authpriv',
        11 => 'ftp',
        12 => 'ntp',
        13 => 'security',
        14 => 'console',
        15 => 'clock',
        16 => 'local0',
        17 => 'local1',
        18 => 'local2',
        19 => 'local3',
        20 => 'local4',
        21 => 'local5',
        22 => 'local6',
        23 => 'local7',
    ];

    /** @var array<int, string> */
    private const array SEVERITY_NAMES = [
        0 => 'emerg',
        1 => 'alert',
        2 => 'crit',
        3 => 'err',
        4 => 'warning',
        5 => 'notice',
        6 => 'info',
        7 => 'debug',
    ];

    /** @var array<string, list<string>> */
    private const array TRAP_OID_TRIGGERS = [
        '.1.3.6.1.6.3.1.1.5.1' => ['discovery', 'core'],      // coldStart
        '.1.3.6.1.6.3.1.1.5.2' => ['discovery', 'core'],      // warmStart
        '.1.3.6.1.6.3.1.1.5.3' => ['ports'],                  // linkDown
        '.1.3.6.1.6.3.1.1.5.4' => ['ports'],                  // linkUp
        '.1.3.6.1.2.1.15.0.1' => ['bgp-peers'],               // RFC 4273 bgpEstablished
        '.1.3.6.1.2.1.15.0.2' => ['bgp-peers'],               // RFC 4273 bgpBackwardTransition
        '.1.3.6.1.2.1.15.7.1' => ['bgp-peers'],               // bgpTraps legacy bgpEstablished
        '.1.3.6.1.2.1.15.7.2' => ['bgp-peers'],               // bgpTraps legacy bgpBackwardTransition
    ];

    public static function facilityName(int $facility): string
    {
        return self::utf8ByteCut(self::FACILITY_NAMES[$facility] ?? 'user', 10);
    }

    public static function severityName(int $severity): string
    {
        return self::utf8ByteCut(self::SEVERITY_NAMES[$severity] ?? 'info', 10);
    }

    /**
     * Parse an RFC 3164 or RFC 5424 UDP syslog packet.
     *
     * @return array{source_ip:string, facility:int, severity:int, facility_name:string, severity_name:string, program:string, tag:string, message:string, trigger_modules:list<string>}
     */
    public static function parseSyslog(string $raw, string $sourceIp): array
    {
        $clean = function_exists('mb_scrub') ? mb_scrub($raw, 'UTF-8') : $raw;
        $text = trim(str_replace("\0", '', $clean));
        $facility = 1; // user-level
        $severity = 6; // info

        if (preg_match('/^<(\d{1,3})>(.*)$/s', $text, $m) === 1) {
            $pri = (int) $m[1];
            if ($pri >= 0 && $pri <= 191) {
                $facility = $pri >> 3;
                $severity = $pri & 7;
            }
            $text = ltrim($m[2]);
        }

        $program = 'syslog';
        $message = $text;

        // RFC 5424: VERSION SP TIMESTAMP SP HOSTNAME SP APP-NAME SP PROCID SP MSGID SP SD SP MSG
        // Supports one or more [SD-ID k="v"] elements or "-"
        if (preg_match('/^1\s+\S+\s+\S+\s+(\S+)\s+\S+\s+\S+\s+(?:(?:\[(?:\\\\.|[^\]\\\\])*+\])++|-)\s*(.*)$/s', $text, $m5424) === 1) {
            $program = $m5424[1] !== '-' ? $m5424[1] : 'syslog';
            $message = trim($m5424[2]);
        } elseif (preg_match('/^(?:[A-Z][a-z]{2}\s+\d+\s+\d{2}:\d{2}:\d{2}\s+)?(?:\S+\s+)?([A-Za-z0-9_.\/%-]+)(?:\[\d+\])?:\s*(.*)$/s', $text, $m3164) === 1) {
            $program = $m3164[1];
            $message = trim($m3164[2]);
        }

        $programCut = self::utf8ByteCut($program, 32);
        $tagCut = self::utf8ByteCut($program, 10);
        $messageCut = self::utf8ByteCut($message, 1024);

        return [
            'source_ip' => $sourceIp,
            'facility' => $facility,
            'severity' => $severity,
            'facility_name' => self::facilityName($facility),
            'severity_name' => self::severityName($severity),
            'program' => $programCut,
            'tag' => $tagCut,
            'message' => $messageCut,
            // Classify across both program (e.g. Cisco `%LINK-3-UPDOWN`) and message body
            'trigger_modules' => self::classifySyslogTriggers($program . ' ' . $message),
        ];
    }

    /**
     * Parse a raw SNMPv2c Trap PDU (tag 0xA7) using the zero-dependency BER decoder.
     *
     * @return array{source_ip:string, community:string, trap_oid:string, varbinds:array<string, mixed>, trigger_modules:list<string>}|null
     */
    public static function parseSnmpTrap(string $raw, string $sourceIp): ?array
    {
        $len = strlen($raw);
        $top = Ber::decTlv($raw, 0, $len);
        if ($top === null || $top[0] !== Ber::TAG_SEQ) {
            return null;
        }

        $seqEnd = $top[1] + $top[2];
        $vTlv = Ber::decTlv($raw, $top[1], $seqEnd);
        if ($vTlv === null || $vTlv[0] !== Ber::TAG_INT || $vTlv[2] !== 1 || Ber::decInt($raw, $vTlv[1], $vTlv[2]) !== 1) {
            return null; // Only SNMPv2c (version=1)
        }

        $cTlv = Ber::decTlv($raw, $vTlv[3], $seqEnd);
        if ($cTlv === null || $cTlv[0] !== Ber::TAG_OCTET) {
            return null;
        }
        $community = substr($raw, $cTlv[1], $cTlv[2]);

        $pdu = Ber::parsePdu($raw, $cTlv[3], $seqEnd);
        if ($pdu === null || $pdu['tag'] !== self::PDU_TRAP_V2) {
            return null;
        }

        $varbinds = [];
        $trapOid = '';
        foreach ($pdu['varbinds'] as [$oid, $tag, $val]) {
            $varbinds[$oid] = $val;
            if ($oid === self::OID_SNMP_TRAP_OID && is_string($val)) {
                $trapOid = $val;
            }
        }

        if ($trapOid === '') {
            return null;
        }

        return [
            'source_ip' => $sourceIp,
            'community' => $community,
            'trap_oid' => $trapOid,
            'varbinds' => $varbinds,
            'trigger_modules' => self::TRAP_OID_TRIGGERS[$trapOid] ?? [],
        ];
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

    private static function utf8ByteCut(string $value, int $maxBytes): string
    {
        if (function_exists('mb_strcut')) {
            return mb_strcut($value, 0, $maxBytes, 'UTF-8');
        }

        return substr($value, 0, $maxBytes);
    }
}
