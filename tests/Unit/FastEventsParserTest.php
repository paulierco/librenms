<?php

declare(strict_types=1);

namespace LibreNMS\Tests\Unit;

use LibreNMS\FastEvents\AsyncEventReceiver;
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
        $vb1 = Ber::encTlv(Ber::TAG_SEQ, Ber::encOid('.1.3.6.1.2.1.1.3.0') . Ber::encTlv(Ber::TAG_TIMETICKS, "\x01\x02"));
        $vb2 = Ber::encTlv(Ber::TAG_SEQ, Ber::encOid(EventParser::OID_SNMP_TRAP_OID) . Ber::encOid('.1.3.6.1.6.3.1.1.5.3'));
        $vb3 = Ber::encTlv(Ber::TAG_SEQ, Ber::encOid('.1.3.6.1.2.1.2.2.1.1.7') . Ber::encInt(7));

        $pduBody = Ber::encInt(99) . Ber::encInt(0) . Ber::encInt(0) . Ber::encTlv(Ber::TAG_SEQ, $vb1 . $vb2 . $vb3);
        $pkt = Ber::wrapV2c('public', Ber::encTlv(EventParser::PDU_TRAP_V2, $pduBody));

        $trap = EventParser::parseSnmpTrap($pkt, '192.0.2.30');
        $this->assertNotNull($trap);
        $this->assertSame('public', $trap['community']);
        $this->assertSame('.1.3.6.1.6.3.1.1.5.3', $trap['trap_oid']);
        $this->assertSame(['ports'], $trap['trigger_modules']);
        $this->assertSame(7, $trap['varbinds']['.1.3.6.1.2.1.2.2.1.1.7']);
    }

    public function test_cisco_program_tag_truncation_multi_sd_and_rfc4273_bgp_trap(): void
    {
        // Cisco %LINK-3-UPDOWN extracts program, truncates tag <= 10 bytes, maps facility/severity names, and triggers ports
        $cisco = EventParser::parseSyslog('<187>Dec 17 21:00:01 sw01 %LINK-3-UPDOWN: Interface Gi1/0/5 down', '192.0.2.10');
        $this->assertSame('%LINK-3-UPDOWN', $cisco['program']);
        $this->assertLessThanOrEqual(10, strlen($cisco['tag']));
        $this->assertSame('local7', $cisco['facility_name']);
        $this->assertSame('err', $cisco['severity_name']);
        $this->assertContains('ports', $cisco['trigger_modules']);

        // Multi-SD-ELEMENT RFC 5424 and out-of-range <PRI>
        $multiSd = EventParser::parseSyslog('<999>1 2026-12-17T21:00:00Z rtr01 verylongdaemonname 123 - [meta a="1"][extra b="2"] %BGP-5-ADJCHANGE: Down', '192.0.2.20');
        $this->assertSame(1, $multiSd['facility']); // invalid PRI ignored -> default user(1)
        $this->assertSame(6, $multiSd['severity']); // default info(6)
        $this->assertSame('verylongdaemonname', $multiSd['program']);
        $this->assertSame('verylongda', $multiSd['tag']);
        $this->assertSame('%BGP-5-ADJCHANGE: Down', $multiSd['message']);
        $this->assertSame(['bgp-peers'], $multiSd['trigger_modules']);

        // RFC 4273 bgpEstablished (.1.3.6.1.2.1.15.0.1)
        $vb = Ber::encTlv(Ber::TAG_SEQ, Ber::encOid(EventParser::OID_SNMP_TRAP_OID) . Ber::encOid('.1.3.6.1.2.1.15.0.1'));
        $pduBody = Ber::encInt(1) . Ber::encInt(0) . Ber::encInt(0) . Ber::encTlv(Ber::TAG_SEQ, $vb);
        $pkt = Ber::wrapV2c('public', Ber::encTlv(EventParser::PDU_TRAP_V2, $pduBody));
        $trap = EventParser::parseSnmpTrap($pkt, '192.0.2.30');
        $this->assertNotNull($trap);
        $this->assertSame(['bgp-peers'], $trap['trigger_modules']);
    }

    public function test_facility_width_trap_community_fail_closed_and_secondary_ip_filter(): void
    {
        // All syslog facility and severity names fit MariaDB syslog.facility/priority/level varchar(10)
        $this->assertSame('clock', EventParser::facilityName(15));
        for ($f = 0; $f <= 23; $f++) {
            $this->assertLessThanOrEqual(10, strlen(EventParser::facilityName($f)));
        }
        for ($s = 0; $s <= 7; $s++) {
            $this->assertLessThanOrEqual(10, strlen(EventParser::severityName($s)));
        }

        // SNMPv2c trap community validation must fail closed when no v2c community is configured
        $this->assertFalse(AsyncEventReceiver::isValidTrapCommunity(null, 'public'));
        $this->assertFalse(AsyncEventReceiver::isValidTrapCommunity('', 'public'));
        $this->assertFalse(AsyncEventReceiver::isValidTrapCommunity('secret', 'public'));
        $this->assertTrue(AsyncEventReceiver::isValidTrapCommunity('secret', 'secret'));

        // Loopback, link-local, unspecified, and multicast secondary IPs are excluded from reverse IP maps
        $this->assertFalse(AsyncEventReceiver::isUsableSecondaryIp('127.0.0.1'));
        $this->assertFalse(AsyncEventReceiver::isUsableSecondaryIp('169.254.1.10'));
        $this->assertFalse(AsyncEventReceiver::isUsableSecondaryIp('0.0.0.0'));
        $this->assertFalse(AsyncEventReceiver::isUsableSecondaryIp('224.0.0.5'));
        $this->assertFalse(AsyncEventReceiver::isUsableSecondaryIp('::1'));
        $this->assertFalse(AsyncEventReceiver::isUsableSecondaryIp('fe80::1'));
        $this->assertFalse(AsyncEventReceiver::isUsableSecondaryIp('::'));
        $this->assertTrue(AsyncEventReceiver::isUsableSecondaryIp('10.10.1.5'));
        $this->assertTrue(AsyncEventReceiver::isUsableSecondaryIp('2001:db8::5'));
    }

    public function test_rfc5424_redos_resistance_and_escaped_sd_elements(): void
    {
        $t0 = microtime(true);
        $evil = '1 - - - - - [' . str_repeat('\\', 40);
        $parsedEvil = EventParser::parseSyslog($evil, '192.0.2.50');
        $elapsed = microtime(true) - $t0;

        $this->assertSame(PREG_NO_ERROR, preg_last_error());
        $this->assertLessThan(0.25, $elapsed);
        $this->assertSame('syslog', $parsedEvil['program']);

        $escaped = '<190>1 2026-12-17T21:00:00Z sw01 netconf 42 - [meta a="x\\"y\\\\z" b="ok"][extra c="v\\]w"] %LINK-3-UPDOWN: Port Gi0/1 up';
        $parsedEsc = EventParser::parseSyslog($escaped, '192.0.2.50');
        $this->assertSame(PREG_NO_ERROR, preg_last_error());
        $this->assertSame('netconf', $parsedEsc['program']);
        $this->assertSame('%LINK-3-UPDOWN: Port Gi0/1 up', $parsedEsc['message']);
        $this->assertSame(['ports'], $parsedEsc['trigger_modules']);
    }

    public function test_parse_snmpv2c_rejects_overlong_version_integer(): void
    {
        $vb = Ber::encTlv(Ber::TAG_SEQ, Ber::encOid(EventParser::OID_SNMP_TRAP_OID) . Ber::encOid('.1.3.6.1.6.3.1.1.5.3'));
        $pdu = Ber::encTlv(EventParser::PDU_TRAP_V2, Ber::encInt(1) . Ber::encInt(0) . Ber::encInt(0) . Ber::encTlv(Ber::TAG_SEQ, $vb));

        // Non-minimal 2-byte version=1
        $pkt2 = Ber::encTlv(Ber::TAG_SEQ, "\x02\x02\x00\x01" . Ber::encTlv(Ber::TAG_OCTET, 'public') . $pdu);
        $this->assertNull(EventParser::parseSnmpTrap($pkt2, '192.0.2.30'));

        // Overlong 10-byte version=1
        $pkt10 = Ber::encTlv(Ber::TAG_SEQ, "\x02\x0A" . str_repeat("\x00", 9) . "\x01" . Ber::encTlv(Ber::TAG_OCTET, 'public') . $pdu);
        $this->assertNull(EventParser::parseSnmpTrap($pkt10, '192.0.2.30'));
    }
}
