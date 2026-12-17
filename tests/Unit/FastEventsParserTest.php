<?php

declare(strict_types=1);

namespace LibreNMS\Tests\Unit;

use LibreNMS\FastEvents\EventParser;
use LibreNMS\FastPoller\Ber;
use LibreNMS\Tests\TestCase;

final class FastEventsParserTest extends TestCase
{
    public function test_parse_rfc3164_cisco_link_down_syslog(): void
    {
        $raw = '<187>Dec 17 21:00:01 sw01 %LINK-3-UPDOWN: Interface GigabitEthernet1/0/5, changed state to down';
        $parsed = EventParser::parseSyslog($raw, '192.0.2.10');

        $this->assertSame('192.0.2.10', $parsed['source_ip']);
        $this->assertSame(23, $parsed['facility']); // local7
        $this->assertSame(3, $parsed['severity']);  // err
        $this->assertContains('ports', $parsed['trigger_modules']);
    }

    public function test_parse_rfc5424_bgp_and_config_triggers(): void
    {
        $bgp = '<189>1 2026-12-17T21:00:00Z rtr01 bgpd 1234 - - %BGP-5-ADJCHANGE: neighbor 198.51.100.1 Down';
        $parsedBgp = EventParser::parseSyslog($bgp, '192.0.2.20');
        $this->assertSame('bgpd', $parsedBgp['program']);
        $this->assertSame(['bgp-peers'], $parsedBgp['trigger_modules']);

        $cfg = '<189>Dec 17 21:01:00 rtr01 %SYS-5-CONFIG_I: Configured from console by admin';
        $parsedCfg = EventParser::parseSyslog($cfg, '192.0.2.20');
        $this->assertSame(['discovery'], $parsedCfg['trigger_modules']);
    }

    public function test_parse_snmpv2c_link_down_trap_pdu(): void
    {
        // Build a real BER-encoded SNMPv2c Trap PDU (0xA7) for linkDown (.1.3.6.1.6.3.1.1.5.3)
        $vb1 = Ber::encSeq(Ber::encOid('.1.3.6.1.2.1.1.3.0') . Ber::encTlv(Ber::TAG_TIMETICKS, "\x01\x02"));
        $vb2 = Ber::encSeq(Ber::encOid(EventParser::OID_SNMP_TRAP_OID) . Ber::encOid('.1.3.6.1.6.3.1.1.5.3'));
        $vb3 = Ber::encSeq(Ber::encOid('.1.3.6.1.2.1.2.2.1.1.7') . Ber::encInt(7));

        $pduBody = Ber::encInt(99) . Ber::encInt(0) . Ber::encInt(0) . Ber::encSeq($vb1 . $vb2 . $vb3);
        $pkt = Ber::encSeq(
            Ber::encInt(1)
            . Ber::encOctet('public')
            . Ber::encTlv(EventParser::PDU_TRAP_V2, $pduBody)
        );

        $trap = EventParser::parseSnmpTrap($pkt, '192.0.2.30');
        $this->assertNotNull($trap);
        $this->assertSame('public', $trap['community']);
        $this->assertSame('.1.3.6.1.6.3.1.1.5.3', $trap['trap_oid']);
        $this->assertSame(['ports'], $trap['trigger_modules']);
        $this->assertSame(7, $trap['varbinds']['.1.3.6.1.2.1.2.2.1.1.7']);
    }
}
