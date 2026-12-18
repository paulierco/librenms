<?php

declare(strict_types=1);

namespace LibreNMS\Tests\Unit;

use LibreNMS\FastPoller\Ber;
use LibreNMS\FastPoller\Config;
use LibreNMS\FastPoller\Db;
use LibreNMS\FastPoller\HotPathEngine;
use LibreNMS\FastPoller\Sinks;
use LibreNMS\FastPoller\SnmpV3;
use LibreNMS\FastPoller\StorageBgpOffload;
use PHPUnit\Framework\TestCase;

final class FastPollerEngineTest extends TestCase
{
    public function testTomlParserAndFromToml(): void
    {
        $cfg = Config::fromToml(
            "[general]\nsnmp_concurrency = 256\npoller_groups = [1, 2]\ndry_run = false\n[database]\nurl = \"mysql://u:p@127.0.0.1/db\" # inline comment\n"
        );

        $this->assertSame(256, $cfg->get('general', 'snmp_concurrency'));
        $this->assertSame([1, 2], $cfg->get('general', 'poller_groups'));
        $this->assertFalse($cfg->get('general', 'dry_run'));
        $this->assertSame('mysql://u:p@127.0.0.1/db', $cfg->get('database', 'url'));
    }

    public function testBerOidPduAndNonZeroErrStatusDecoding(): void
    {
        $pdu = Ber::buildGetBulkPdu(4242, 10, ['.1.3.6.1.2.1.31.1.1.1.6']);
        $pkt = Ber::wrapV2c('public', $pdu);
        $outer = Ber::decTlv($pkt, 0, strlen($pkt));
        $this->assertNotNull($outer);
        $this->assertSame(Ber::TAG_SEQ, $outer[0]);

        $ver = Ber::decTlv($pkt, $outer[1], $outer[1] + $outer[2]);
        $this->assertNotNull($ver);
        $comm = Ber::decTlv($pkt, $ver[3], $outer[1] + $outer[2]);
        $this->assertNotNull($comm);
        $parsed = Ber::parsePdu($pkt, $comm[3], $outer[1] + $outer[2]);
        $this->assertNotNull($parsed);
        $this->assertSame(4242, $parsed['req_id']);
        $this->assertSame(0, $parsed['err_status']);
        $this->assertSame(10, $parsed['err_index']);
        $this->assertSame('.1.3.6.1.2.1.31.1.1.1.6', $parsed['varbinds'][0][0]);

        $errBody = Ber::encInt(9001) . Ber::encInt(2) . Ber::encInt(1) . chr(Ber::TAG_SEQ) . "\x00";
        $errPdu = "\xa2" . Ber::encLen(strlen($errBody)) . $errBody;
        $parsedErr = Ber::parsePdu($errPdu, 0, strlen($errPdu));
        $this->assertNotNull($parsedErr);
        $this->assertSame(2, $parsedErr['err_status']);
    }

    public function testSnmpV3AuthPrivRoundTrip(): void
    {
        $ku = SnmpV3::passwordToKu('AuthPass123456', 'sha256');
        $this->assertSame(32, strlen($ku));

        $creds = [
            'username' => 'benchv3',
            'auth_level' => 'authPriv',
            'auth_algo' => 'SHA-256',
            'auth_pass' => 'AuthPass123456',
            'priv_algo' => 'AES',
            'priv_pass' => 'PrivPass123456',
            'context_name' => '',
        ];
        $eng = [
            'engine_id' => (string) hex2bin('80001f880462656e63683031'),
            'boots' => 1,
            'time' => 500,
            'synced_at' => microtime(true),
        ];

        $v3pkt = SnmpV3::buildAuthenticated(777, Ber::buildGetPdu(777, ['.1.3.6.1.2.1.1.5.0']), $creds, $eng);
        $o3 = Ber::decTlv($v3pkt, 0, strlen($v3pkt));
        $this->assertNotNull($o3);
        $v3ver = Ber::decTlv($v3pkt, $o3[1], $o3[1] + $o3[2]);
        $this->assertNotNull($v3ver);
        $p3 = SnmpV3::parseResponse($v3pkt, $v3ver[3], $o3[1] + $o3[2], $creds);
        $this->assertNotNull($p3);
        $this->assertSame(777, $p3['msg_id']);
        $this->assertSame('.1.3.6.1.2.1.1.5.0', $p3['pdu']['varbinds'][0][0]);
    }

    public function testLaravelSecretDecryptionAndTagEscaping(): void
    {
        $keyRaw = random_bytes(32);
        $iv = random_bytes(16);
        $plain = serialize(json_encode(['community' => 'secret_comm']));
        $cipher = (string) openssl_encrypt($plain, 'aes-256-cbc', $keyRaw, OPENSSL_RAW_DATA, $iv);
        $ivB64 = base64_encode($iv);
        $valB64 = base64_encode($cipher);
        $mac = hash_hmac('sha256', $ivB64 . $valB64, $keyRaw);
        $payload = base64_encode((string) json_encode(['iv' => $ivB64, 'value' => $valB64, 'mac' => $mac]));

        $dec = Db::decryptLaravelSecret($payload, $keyRaw);
        $this->assertNotNull($dec);
        $this->assertSame('secret_comm', $dec['community']);

        $this->assertSame('_blank_', Sinks::escapeTag(''));
        $this->assertSame('Gi\\ 0/1\\=a\\,b', Sinks::escapeTag('Gi 0/1=a,b'));
    }

    public function testHotPathEngineScalingFlushAndAlerts(): void
    {
        $this->assertEqualsWithDelta(42.5, HotPathEngine::scaleSensorValue(425.0, 10, 1), 0.0001);

        $hp = new HotPathEngine();
        $this->assertFalse($hp->shouldFlushTelemetrySql(1000, 0));
        $this->assertTrue($hp->shouldFlushTelemetrySql(1000, 300));
        $this->assertFalse($hp->shouldFlushTelemetrySql(1200, 300));
        $this->assertTrue($hp->shouldFlushTelemetrySql(1300, 300));

        $this->assertSame([], $hp->detectDiscoveryEvents(1, 10000, 24, 1000));
        $events = $hp->detectDiscoveryEvents(1, 500, 26, 1060);
        $this->assertCount(2, $events);
        $this->assertSame('reboot_detected', $events[0]['reason']);
        $this->assertSame('if_number_changed', $events[1]['reason']);

        $sensor = ['sensor_id' => 9, 'descr' => 'CPU Temp', 'limit_high' => 75.0, 'limit_low' => 5.0];
        $alert = $hp->evaluateSensorAlert(1, $sensor, 81.2, 1000, 300);
        $this->assertNotNull($alert);
        $this->assertSame('critical', $alert['severity']);
        $this->assertNull($hp->evaluateSensorAlert(1, $sensor, 82.0, 1100, 300));
    }

    public function testBerCounter64ExactHighBitOidArc2AndIpAddr(): void
    {
        // Counter64 = 2^64 - 1 (must not overflow signed PHP int)
        $maxU64 = "\x00\xFF\xFF\xFF\xFF\xFF\xFF\xFF\xFF";
        $this->assertSame('18446744073709551615', Ber::decUintExact($maxU64, 0, strlen($maxU64)));
        $twoPow63 = "\x00\x80\x00\x00\x00\x00\x00\x00\x00";
        $this->assertSame('9223372036854775808', Ber::decUintExact($twoPow63, 0, strlen($twoPow63)));

        // OID starting with 2.100.3 (first arc base-128 VLQ: 80 + 100 = 180 >= 128)
        $enc = Ber::encOid('.2.100.3');
        $tlv = Ber::decTlv($enc, 0, strlen($enc));
        $this->assertNotNull($tlv);
        $this->assertSame('.2.100.3', Ber::decOid($enc, $tlv[1], $tlv[2]));

        // Lexicographical numeric OID comparison (arc 10 > arc 2)
        $this->assertGreaterThan(0, Ber::compareOids('.1.3.6.1.2.1.2.2.1.10', '.1.3.6.1.2.1.2.2.1.2'));

        // TAG_IPADDR (0x40) decodes to dotted IPv4 string
        $vb = Ber::encTlv(Ber::TAG_SEQ, Ber::encOid('.1.3.6.1.2.1.4.20.1.1') . Ber::encTlv(Ber::TAG_IPADDR, "\xC0\x00\x02\x0A"));
        $pdu = Ber::encTlv(Ber::PDU_RESPONSE, Ber::encInt(1) . Ber::encInt(0) . Ber::encInt(0) . Ber::encTlv(Ber::TAG_SEQ, $vb));
        $parsed = Ber::parsePdu($pdu, 0, strlen($pdu));
        $this->assertNotNull($parsed);
        $this->assertSame('192.0.2.10', $parsed['varbinds'][0][2]);
    }

    public function testSnmpV3EmptyPasswordNoHangAndRejectsTamperedOrDowngradedPacket(): void
    {
        // Empty password must fail fast rather than looping infinitely
        try {
            SnmpV3::passwordToKu('', 'SHA');
            $this->fail('Expected InvalidArgumentException for empty SNMPv3 password');
        } catch (\InvalidArgumentException) {
            $this->addToAssertionCount(1);
        }

        $creds = [
            'auth_level' => 'authNoPriv',
            'username' => 'monuser',
            'auth_algo' => 'SHA',
            'auth_pass' => 'AuthSecret123',
            'priv_algo' => '',
            'priv_pass' => '',
            'context_name' => '',
        ];
        $engine = [
            'engine_id' => "\x80\x00\x1f\x88\x80\x01\x02\x03",
            'boots' => 3,
            'time' => 1200,
            'synced_at' => microtime(true),
        ];
        $pdu = Ber::encTlv(
            Ber::PDU_RESPONSE,
            Ber::encInt(55) . Ber::encInt(0) . Ber::encInt(0) . Ber::encTlv(
                Ber::TAG_SEQ,
                Ber::encTlv(Ber::TAG_SEQ, Ber::encOid('.1.3.6.1.2.1.1.5.0') . Ber::encTlv(Ber::TAG_OCTET, 'core-rtr'))
            )
        );
        $pkt = SnmpV3::buildAuthenticated(888, $pdu, $creds, $engine);
        $top = Ber::decTlv($pkt, 0, strlen($pkt));
        $this->assertNotNull($top);
        $ver = Ber::decTlv($pkt, $top[1], $top[1] + $top[2]);
        $this->assertNotNull($ver);

        // Valid packet verifies cleanly
        $ok = SnmpV3::parseResponse($pkt, $ver[3], $top[1] + $top[2], $creds);
        $this->assertNotNull($ok);
        $this->assertTrue($ok['has_auth']);

        // Flip a byte in the PDU payload -> HMAC verification must reject
        $tampered = $pkt;
        $tampered[strlen($tampered) - 2] = chr(ord($tampered[strlen($tampered) - 2]) ^ 0xFF);
        $this->assertNull(SnmpV3::parseResponse($tampered, $ver[3], $top[1] + $top[2], $creds));

        // Security-level downgrade (noAuthNoPriv packet against authNoPriv creds) must be rejected
        $downgraded = SnmpV3::buildAuthenticated(889, $pdu, [...$creds, 'auth_level' => 'noAuthNoPriv'], $engine);
        $dTop = Ber::decTlv($downgraded, 0, strlen($downgraded));
        $this->assertNotNull($dTop);
        $dVer = Ber::decTlv($downgraded, $dTop[1], $dTop[1] + $dTop[2]);
        $this->assertNotNull($dVer);
        $this->assertNull(SnmpV3::parseResponse($downgraded, $dVer[3], $dTop[1] + $dTop[2], $creds));
    }

    public function testTomlLiteralStringsAndQuotedArraySplittingAndStorageBgpGuards(): void
    {
        $parsed = Config::parseToml(
            "[section]\n"
            . "literal = 'C:\\Users\\admin\\n'\n"
            . "items = ['a,b', 'c']\n"
        );
        $this->assertSame('C:\\Users\\admin\\n', $parsed['section']['literal']);
        $this->assertSame(['a,b', 'c'], $parsed['section']['items']);

        // Signed 32-bit hrStorage overflow wraps to unsigned 32-bit
        $st = StorageBgpOffload::computeStorageRow(
            [
                'storage_id' => 1,
                'storage_units' => 4096,
                'storage_size' => 0,
                'storage_size_oid' => '.1.3.6.1.2.1.25.2.3.1.5.1',
                'storage_used_oid' => '.1.3.6.1.2.1.25.2.3.1.6.1',
                'storage_free_oid' => null,
                'storage_perc_oid' => null,
            ],
            [
                '.1.3.6.1.2.1.25.2.3.1.5.1' => -2147483648,
                '.1.3.6.1.2.1.25.2.3.1.6.1' => -2147483648,
            ]
        );
        $this->assertNotNull($st);
        $this->assertSame(2147483648 * 4096, $st['storage_size']);

        // Partial BGP response must return null rather than zeroing counters or writing 'unknown'
        $this->assertNull(StorageBgpOffload::computeBgpPeerRow(
            ['bgpPeer_id' => 1, 'bgpPeerIdentifier' => '198.51.100.1'],
            ['.1.3.6.1.2.1.15.3.1.2.198.51.100.1' => 6],
            'edge-rtr01',
            1_750_000_000
        ));
    }

    public function testBerLengthCapPeekReqIdSnmpV3NullCredsAndSectionComment(): void
    {
        // Reject oversized DoS unsigned integers (>4 sig bytes for 32-bit, >8 sig bytes for Counter64)
        $oversized64 = str_repeat("\xFF", 16);
        $this->assertNull(Ber::decUintExact($oversized64, 0, strlen($oversized64), 8));
        $oversized32 = "\x01\x00\x00\x00\x00"; // 5 significant bytes > 4
        $this->assertNull(Ber::decUintExact($oversized32, 0, strlen($oversized32), 4));
        // Valid 9-byte Counter64 with leading 0x00 sign byte (2^64 - 1) succeeds
        $maxU64 = "\x00" . str_repeat("\xFF", 8);
        $this->assertSame('18446744073709551615', Ber::decUintExact($maxU64, 0, strlen($maxU64), 8));

        // peekPduReqId extracts request-id without parsing varbinds
        $pdu = Ber::buildGetPdu(424242, ['.1.3.6.1.2.1.1.3.0']);
        $this->assertSame(424242, Ber::peekPduReqId($pdu, 0, strlen($pdu)));

        // SnmpV3::parseResponse rejects null credentials on non-Report PDUs and disallowed reports
        $engine = [
            'engine_id' => "\x80\x00\x1f\x88\x01\x02\x03\x04",
            'boots' => 1,
            'time' => 10,
            'synced_at' => microtime(true),
        ];
        $creds = [
            'username' => 'monitor',
            'auth_level' => 'noAuthNoPriv',
            'auth_algo' => 'SHA',
            'auth_pass' => '',
            'priv_algo' => '',
            'priv_pass' => '',
            'context_name' => '',
        ];
        $v3Pkt = SnmpV3::buildAuthenticated(777, $pdu, $creds, $engine);
        $top = Ber::decTlv($v3Pkt, 0, strlen($v3Pkt));
        $this->assertNotNull($top);
        $ver = Ber::decTlv($v3Pkt, $top[1], $top[1] + $top[2]);
        $this->assertNotNull($ver);
        $this->assertNull(SnmpV3::parseResponse($v3Pkt, $ver[3], $top[1] + $top[2], null));

        // Config::parseToml supports inline comments on [section] headers
        $cfg = Config::parseToml("[poller] # runtime section\ninterval = 60\n");
        $this->assertSame(60, $cfg['poller']['interval'] ?? null);
    }
}
