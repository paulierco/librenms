<?php

declare(strict_types=1);

namespace LibreNMS\Tests\Unit;

use LibreNMS\FastPoller\AsyncSnmpPoller;
use LibreNMS\FastPoller\Ber;
use LibreNMS\FastPoller\Config;
use LibreNMS\FastPoller\Db;
use LibreNMS\FastPoller\FastPollerRunner;
use LibreNMS\FastPoller\HotPathEngine;
use LibreNMS\FastPoller\Sinks;
use LibreNMS\FastPoller\SnmpV3;
use LibreNMS\FastPoller\StorageBgpOffload;
use PHPUnit\Framework\TestCase;

final class FastPollerEngineTest extends TestCase
{
    protected function tearDown(): void
    {
        Sinks::setTestLeaseHandler(null);
        parent::tearDown();
    }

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

        $respPdu = Ber::encTlv(
            Ber::PDU_RESPONSE,
            Ber::encInt(777) . Ber::encInt(0) . Ber::encInt(0) . Ber::encTlv(
                Ber::TAG_SEQ,
                Ber::encTlv(Ber::TAG_SEQ, Ber::encOid('.1.3.6.1.2.1.1.5.0') . Ber::encTlv(Ber::TAG_OCTET, 'core-rtr'))
            )
        );
        $v3pkt = SnmpV3::buildAuthenticated(777, $respPdu, $creds, $eng);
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

        // Signed 32-bit hrStorage overflow on used OID wraps to unsigned 32-bit when bounded by capacity and type=hrstorage
        $st = StorageBgpOffload::computeStorageRow(
            [
                'storage_id' => 1,
                'type' => 'hrstorage',
                'storage_units' => 4096,
                'storage_size' => 2147483648 * 4096,
                'storage_size_oid' => '.1.3.6.1.2.1.25.2.3.1.5.1',
                'storage_used_oid' => '.1.3.6.1.2.1.25.2.3.1.6.1',
                'storage_free_oid' => null,
                'storage_perc_oid' => null,
            ],
            [
                '.1.3.6.1.2.1.25.2.3.1.5.1' => 2147483648,
                '.1.3.6.1.2.1.25.2.3.1.6.1' => -2147483648,
            ]
        );
        $this->assertNotNull($st);
        $this->assertSame(2147483648 * 4096, $st['storage_size']);
        $this->assertSame(2147483648 * 4096, $st['storage_used']);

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

    public function testPortNonUnicastRequiresBothMulticastAndBroadcastAndSpeedUpgradeDefersWhenLocalRrdActive(): void
    {
        // Exact 64-bit non-unicast addition and strict null propagation when either component is missing
        $this->assertSame('901000', AsyncSnmpPoller::computeNonUnicastCounter('1000', '900000'));
        $this->assertSame('500', AsyncSnmpPoller::computeNonUnicastCounter('0', '500'));
        $this->assertSame('0', AsyncSnmpPoller::computeNonUnicastCounter('0', '0'));
        $this->assertSame('9223372036854775818', AsyncSnmpPoller::computeNonUnicastCounter('9223372036854775808', '10'));
        $this->assertNull(AsyncSnmpPoller::computeNonUnicastCounter('1010', null));
        $this->assertNull(AsyncSnmpPoller::computeNonUnicastCounter(null, '900000'));
        $this->assertNull(AsyncSnmpPoller::computeNonUnicastCounter(null, null));

        $inv = [
            1 => [
                'port_id' => 101,
                'ifName' => 'Gi1/0/1',
                'ifDescr' => 'GigabitEthernet1/0/1',
                'ifAlias' => 'Uplink',
                'ifOperStatus' => 'up',
                'ifAdminStatus' => 'up',
                'ifSpeed' => 1_000_000_000,
            ],
        ];
        $baseCols = [
            '.1.3.6.1.2.1.31.1.1.1.6' => '100000',
            '.1.3.6.1.2.1.31.1.1.1.10' => '200000',
            '.1.3.6.1.2.1.2.2.1.7' => 1,
            '.1.3.6.1.2.1.2.2.1.8' => 1,
            '.1.3.6.1.2.1.31.1.1.1.15' => 1000,
        ];

        // Observation A: both multicast and broadcast present -> combined NUcast written to RRD & VM
        $obsA = AsyncSnmpPoller::formatPortSamples(
            deviceId: 10,
            hostname: 'sw01.example.test',
            portsInventory: $inv,
            portData: [1 => [
                ...$baseCols,
                '.1.3.6.1.2.1.31.1.1.1.8' => '1000',
                '.1.3.6.1.2.1.31.1.1.1.9' => '900000',
                '.1.3.6.1.2.1.31.1.1.1.12' => '500',
                '.1.3.6.1.2.1.31.1.1.1.13' => '400000',
            ]],
            devTs: 1_750_000_000,
            rrdEnabled: true,
            rrdActive: true,
            rrdDir: '/tmp',
            rrdOnlyExisting: false,
            tsdbEnabled: true,
            metaOnly: true,
        );
        $this->assertTrue($obsA['ports_ok']);
        $this->assertStringContainsString(':901000:400500:', $obsA['rrd_lines'][0]);
        $this->assertStringContainsString('ifInNUcastPkts=901000', $obsA['tsdb_lines'][0]);
        $this->assertStringContainsString('ifOutNUcastPkts=400500', $obsA['tsdb_lines'][0]);

        // Observation B: broadcast OID missing -> MUST emit U in RRD and omit combined NUcast in VM (no false wrap spike)
        $obsB = AsyncSnmpPoller::formatPortSamples(
            deviceId: 10,
            hostname: 'sw01.example.test',
            portsInventory: $inv,
            portData: [1 => [
                ...$baseCols,
                '.1.3.6.1.2.1.31.1.1.1.8' => '1010',
                '.1.3.6.1.2.1.31.1.1.1.12' => '510',
            ]],
            devTs: 1_750_000_060,
            rrdEnabled: true,
            rrdActive: true,
            rrdDir: '/tmp',
            rrdOnlyExisting: false,
            tsdbEnabled: true,
            metaOnly: true,
        );
        $this->assertTrue($obsB['ports_ok']);
        $rrdPartsB = explode(':', explode(' ', $obsB['rrd_lines'][0])[2]);
        // DS 7/8 = INNUCASTPKTS/OUTNUCASTPKTS (must be U), DS 12/13 = broadcast (U), DS 14/15 = multicast (preserved)
        $this->assertSame('U', $rrdPartsB[7]);
        $this->assertSame('U', $rrdPartsB[8]);
        $this->assertSame('U', $rrdPartsB[12]);
        $this->assertSame('U', $rrdPartsB[13]);
        $this->assertSame('1010', $rrdPartsB[14]);
        $this->assertSame('510', $rrdPartsB[15]);
        $this->assertStringNotContainsString('ifInNUcastPkts=', $obsB['tsdb_lines'][0]);
        $this->assertStringNotContainsString('ifOutNUcastPkts=', $obsB['tsdb_lines'][0]);
        $this->assertStringContainsString('ifInMulticastPkts=1010', $obsB['tsdb_lines'][0]);
        $this->assertStringContainsString('ifOutMulticastPkts=510', $obsB['tsdb_lines'][0]);

        // Observation C: broadcast returns -> combined NUcast resumes cleanly at 901040 / 400540
        $obsC = AsyncSnmpPoller::formatPortSamples(
            deviceId: 10,
            hostname: 'sw01.example.test',
            portsInventory: $inv,
            portData: [1 => [
                ...$baseCols,
                '.1.3.6.1.2.1.31.1.1.1.8' => '1020',
                '.1.3.6.1.2.1.31.1.1.1.9' => '900020',
                '.1.3.6.1.2.1.31.1.1.1.12' => '520',
                '.1.3.6.1.2.1.31.1.1.1.13' => '400020',
            ]],
            devTs: 1_750_000_120,
            rrdEnabled: true,
            rrdActive: true,
            rrdDir: '/tmp',
            rrdOnlyExisting: false,
            tsdbEnabled: true,
            metaOnly: true,
        );
        $this->assertStringContainsString(':901040:400540:', $obsC['rrd_lines'][0]);
        $this->assertStringContainsString('ifInNUcastPkts=901040', $obsC['tsdb_lines'][0]);

        // Local-RRD + VM pilot (rrdcached disabled -> rrdEnabled=false, but rrdActive=true): 1G->10G MUST defer to PHP tune
        $upgradePilot = AsyncSnmpPoller::formatPortSamples(
            deviceId: 10,
            hostname: 'sw01.example.test',
            portsInventory: $inv,
            portData: [1 => [...$baseCols, '.1.3.6.1.2.1.31.1.1.1.15' => 10_000]],
            devTs: 1_750_000_180,
            rrdEnabled: false,
            rrdActive: true,
            rrdDir: '/tmp',
            rrdOnlyExisting: false,
            tsdbEnabled: true,
            metaOnly: true,
        );
        $this->assertTrue($upgradePilot['needs_php_tune']);
        $this->assertFalse($upgradePilot['ports_ok']);
        $this->assertSame([], $upgradePilot['port_updates']);

        // Pure VM-only (rrd.enable=false -> rrdActive=false): speed increase updates immediately
        $upgradeVmOnly = AsyncSnmpPoller::formatPortSamples(
            deviceId: 10,
            hostname: 'sw01.example.test',
            portsInventory: $inv,
            portData: [1 => [...$baseCols, '.1.3.6.1.2.1.31.1.1.1.15' => 10_000]],
            devTs: 1_750_000_180,
            rrdEnabled: false,
            rrdActive: false,
            rrdDir: '/tmp',
            rrdOnlyExisting: false,
            tsdbEnabled: true,
            metaOnly: true,
        );
        $this->assertFalse($upgradeVmOnly['needs_php_tune']);
        $this->assertTrue($upgradeVmOnly['ports_ok']);
        $this->assertSame(10_000_000_000, $upgradeVmOnly['port_updates'][0]['speed']);
    }

    public function testEvaluateCycleSuccessHandlesTimeoutsSkippedInventoryAndSinkFailures(): void
    {
        // All attempted devices timed out -> MUST fail (non-zero exit in --once), even in dry-run
        $allTimeout = ['attempted_devices' => 2, 'skipped_devices' => 0, 'ok_devices' => 0, 'partial_devices' => 0, 'err_devices' => 2, 'succeeded_modules' => 0];
        $this->assertFalse(FastPollerRunner::evaluateCycleSuccess($allTimeout, false, true, true, true, true, true, [], true));
        $this->assertFalse(FastPollerRunner::evaluateCycleSuccess($allTimeout, true, true, true, true, true, true, [], true));

        // Empty poller group or ineligible-only inventory -> healthy no-op
        $emptyGroup = ['attempted_devices' => 0, 'skipped_devices' => 0, 'ok_devices' => 0, 'partial_devices' => 0, 'err_devices' => 0, 'succeeded_modules' => 0];
        $skippedOnly = ['attempted_devices' => 0, 'skipped_devices' => 3, 'ok_devices' => 0, 'partial_devices' => 0, 'err_devices' => 0, 'succeeded_modules' => 0];
        $this->assertTrue(FastPollerRunner::evaluateCycleSuccess($emptyGroup, false, true, true, true, true, true, [], true));
        $this->assertTrue(FastPollerRunner::evaluateCycleSuccess($skippedOnly, false, true, true, true, true, true, [], true));

        // Mixed fleet where at least one module succeeded -> true when sinks succeed, false on sink or RRD error
        $mixed = ['attempted_devices' => 2, 'skipped_devices' => 1, 'ok_devices' => 1, 'partial_devices' => 0, 'err_devices' => 1, 'succeeded_modules' => 1];
        $this->assertTrue(FastPollerRunner::evaluateCycleSuccess($mixed, false, true, true, true, true, true, [], true));
        $this->assertFalse(FastPollerRunner::evaluateCycleSuccess($mixed, false, true, true, false, true, true, [], true));
        $this->assertFalse(FastPollerRunner::evaluateCycleSuccess($mixed, false, true, true, true, true, true, ['1:ports' => true], true));
        $this->assertFalse(FastPollerRunner::evaluateCycleSuccess($mixed, false, true, false, true, true, true, [], true));
    }

    public function testBerStrictIntMalformedVarbindOpaqueAndOidBounds(): void
    {
        // decIntStrict rejects empty, oversized, and non-minimal BER integers
        $this->assertNull(Ber::decIntStrict('', 0, 0));
        $this->assertNull(Ber::decIntStrict("\x00\x01", 0, 2, 5));
        $this->assertNull(Ber::decIntStrict("\xFF\x80", 0, 2, 5));
        $this->assertNull(Ber::decIntStrict("\x01\x02\x03\x04\x05\x06", 0, 6, 5));
        $this->assertSame(128, Ber::decIntStrict("\x00\x80", 0, 2, 5));
        $this->assertSame(-1, Ber::decIntStrict("\xFF", 0, 1, 5));
        $this->assertSame(42, Ber::decIntStrict("\x2A", 0, 1, 5));

        // Malformed varbind returns null instead of truncating/skipping entries
        $badVb = Ber::encTlv(Ber::TAG_SEQ, Ber::encInt(1) . Ber::encInt(0));
        $badPdu = Ber::encTlv(Ber::PDU_RESPONSE, Ber::encInt(1) . Ber::encInt(0) . Ber::encInt(0) . Ber::encTlv(Ber::TAG_SEQ, $badVb));
        $this->assertNull(Ber::parsePdu($badPdu, 0, strlen($badPdu)));

        $goodVb = Ber::encTlv(Ber::TAG_SEQ, Ber::encOid('.1.3.6.1.2.1.1.5.0') . Ber::encTlv(Ber::TAG_OCTET, 'ok'));
        $mixedPdu = Ber::encTlv(Ber::PDU_RESPONSE, Ber::encInt(2) . Ber::encInt(0) . Ber::encInt(0) . Ber::encTlv(Ber::TAG_SEQ, $goodVb . $badVb));
        $this->assertNull(Ber::parsePdu($mixedPdu, 0, strlen($mixedPdu)));

        // Non-canonical req_id rejected by peekPduReqId & parsePdu
        $nonMinPdu = Ber::encTlv(Ber::PDU_RESPONSE, "\x02\x02\x00\x01" . Ber::encInt(0) . Ber::encInt(0) . Ber::encTlv(Ber::TAG_SEQ, ''));
        $this->assertNull(Ber::peekPduReqId($nonMinPdu, 0, strlen($nonMinPdu)));
        $this->assertNull(Ber::parsePdu($nonMinPdu, 0, strlen($nonMinPdu)));

        // Net-SNMP Opaque IEEE-754 Float and Double decode; unknown opaque returns null
        $opaqueFloat = "\x9f\x78\x04" . pack('G', 42.5);
        $opaqueDouble = "\x9f\x79\x08" . pack('E', 123.456789);
        $opaqueUnknown = "\x01\x02\x03\x39";
        $vbl = Ber::encTlv(Ber::TAG_SEQ, Ber::encOid('.1.3.6.1.4.1.1.1') . Ber::encTlv(Ber::TAG_OPAQUE, $opaqueFloat))
            . Ber::encTlv(Ber::TAG_SEQ, Ber::encOid('.1.3.6.1.4.1.1.2') . Ber::encTlv(Ber::TAG_OPAQUE, $opaqueDouble))
            . Ber::encTlv(Ber::TAG_SEQ, Ber::encOid('.1.3.6.1.4.1.1.3') . Ber::encTlv(Ber::TAG_OPAQUE, $opaqueUnknown));
        $opPdu = Ber::encTlv(Ber::PDU_RESPONSE, Ber::encInt(10) . Ber::encInt(0) . Ber::encInt(0) . Ber::encTlv(Ber::TAG_SEQ, $vbl));
        $parsedOp = Ber::parsePdu($opPdu, 0, strlen($opPdu));
        $this->assertNotNull($parsedOp);
        $this->assertEqualsWithDelta(42.5, $parsedOp['varbinds'][0][2], 0.0001);
        $this->assertEqualsWithDelta(123.456789, $parsedOp['varbinds'][1][2], 0.0000001);
        $this->assertNull($parsedOp['varbinds'][2][2]);

        // decOid rejects overlong leading 0x80 VLQ bytes (X.690 §8.19.2)
        $this->assertSame('', Ber::decOid("\x80\x2B\x06\x01", 0, 4));
        $this->assertSame('', Ber::decOid("\x2B\x80\x06\x01", 0, 4));
        $this->assertSame('.1.3.0.1', Ber::decOid("\x2B\x00\x01", 0, 3));

        // encOid rejects arcs overflowing signed 64-bit integer and arc0*40 + arc1 overflow
        foreach (['.1.3.9223372036854775808', '.2.9223372036854775807', '.2.9223372036854775728'] as $badOid) {
            try {
                Ber::encOid($badOid);
                $this->fail("Expected InvalidArgumentException for {$badOid}");
            } catch (\InvalidArgumentException) {
                $this->addToAssertionCount(1);
            }
        }
    }

    public function testSnmpV3AlgoValidationKeyCacheCollisionRolloverAndTimeliness(): void
    {
        $this->assertSame('sha256', SnmpV3::authSpec('HMAC_SHA_256')['hash']);
        $this->assertSame('aes-128-cfb', SnmpV3::privSpec('AES-128')['cipher']);
        $this->assertSame('aes-256-cfb', SnmpV3::privSpec('AES_256_C')['cipher']);

        foreach (['UNKNOWN', ''] as $badAuth) {
            try {
                SnmpV3::authSpec($badAuth);
                $this->fail("Expected InvalidArgumentException for auth algo '{$badAuth}'");
            } catch (\InvalidArgumentException) {
                $this->addToAssertionCount(1);
            }
        }
        foreach (['BLOWFISH', ''] as $badPriv) {
            try {
                SnmpV3::privSpec($badPriv);
                $this->fail("Expected InvalidArgumentException for priv algo '{$badPriv}'");
            } catch (\InvalidArgumentException) {
                $this->addToAssertionCount(1);
            }
        }

        // Delimiter collision in localizeKey cache key must not collide
        $k1 = SnmpV3::localizeKey('a|b', 'sha256', 'c');
        $k2 = SnmpV3::localizeKey('a', 'sha256', 'b|c');
        $this->assertNotSame($k1, $k2);

        $creds = [
            'username' => 'ops',
            'auth_level' => 'authPriv',
            'auth_algo' => 'SHA_256',
            'auth_pass' => 'AuthPass123456',
            'priv_algo' => 'AES-128',
            'priv_pass' => 'PrivPass123456',
            'context_name' => 'vrf1',
        ];
        $engId = "\x80\x00\x1f\x88\x01\x02\x03\x04";
        $mono = hrtime(true) / 1e9;
        $eng = ['engine_id' => $engId, 'boots' => 5, 'time' => 200, 'synced_at' => microtime(true), 'synced_mono' => $mono];
        $respPdu = Ber::encTlv(
            Ber::PDU_RESPONSE,
            Ber::encInt(100) . Ber::encInt(0) . Ber::encInt(0) . Ber::encTlv(
                Ber::TAG_SEQ,
                Ber::encTlv(Ber::TAG_SEQ, Ber::encOid('.1.3.6.1.2.1.1.5.0') . Ber::encTlv(Ber::TAG_OCTET, 'rtr'))
            )
        );
        $pkt = SnmpV3::buildAuthenticated(100, $respPdu, $creds, $eng);
        $top = Ber::decTlv($pkt, 0, strlen($pkt));
        $this->assertNotNull($top);
        $ver = Ber::decTlv($pkt, $top[1], $top[1] + $top[2]);
        $this->assertNotNull($ver);

        // Matching expectedEngine and context_name succeeds
        $ok = SnmpV3::parseResponse($pkt, $ver[3], $top[1] + $top[2], $creds, false, $eng);
        $this->assertNotNull($ok);
        $this->assertSame('vrf1', $ok['context_name']);

        // Mismatched context_name rejected
        $this->assertNull(SnmpV3::parseResponse($pkt, $ver[3], $top[1] + $top[2], [...$creds, 'context_name' => 'other'], false, $eng));
        // Mismatched engine_id rejected
        $this->assertNull(SnmpV3::parseResponse($pkt, $ver[3], $top[1] + $top[2], $creds, false, [...$eng, 'engine_id' => "\x80\x00\x1f\x88\xFF\xFF\xFF\xFF"]));
        // Clock delta > 150s rejected
        $this->assertNull(SnmpV3::parseResponse($pkt, $ver[3], $top[1] + $top[2], $creds, false, [...$eng, 'time' => 400]));

        // Reject PDU_GET in parseResponse
        $getPkt = SnmpV3::buildAuthenticated(101, Ber::buildGetPdu(101, ['.1.3.6.1.2.1.1.5.0']), $creds, $eng);
        $gTop = Ber::decTlv($getPkt, 0, strlen($getPkt));
        $this->assertNotNull($gTop);
        $gVer = Ber::decTlv($getPkt, $gTop[1], $gTop[1] + $gTop[2]);
        $this->assertNotNull($gVer);
        $this->assertNull(SnmpV3::parseResponse($getPkt, $gVer[3], $gTop[1] + $gTop[2], $creds));

        // Reject !hasAuth && hasPriv (RFC 3414 §3.2.5)
        $badHdr = Ber::encTlv(Ber::TAG_SEQ, Ber::encInt(102) . Ber::encInt(65507) . Ber::encTlv(Ber::TAG_OCTET, "\x02") . Ber::encInt(3));
        $badUsm = Ber::encTlv(Ber::TAG_SEQ, Ber::encTlv(Ber::TAG_OCTET, $engId) . Ber::encInt(1) . Ber::encInt(1) . Ber::encTlv(Ber::TAG_OCTET, 'ops') . Ber::encTlv(Ber::TAG_OCTET, '') . Ber::encTlv(Ber::TAG_OCTET, str_repeat("\x01", 8)));
        $badMsg = Ber::encTlv(Ber::TAG_SEQ, Ber::encInt(3) . $badHdr . Ber::encTlv(Ber::TAG_OCTET, $badUsm) . Ber::encTlv(Ber::TAG_OCTET, '12345678'));
        $bTop = Ber::decTlv($badMsg, 0, strlen($badMsg));
        $this->assertNotNull($bTop);
        $bVer = Ber::decTlv($badMsg, $bTop[1], $bTop[1] + $bTop[2]);
        $this->assertNotNull($bVer);
        $this->assertNull(SnmpV3::parseResponse($badMsg, $bVer[3], $bTop[1] + $bTop[2], $creds));

        // Authenticated usmStatsNotInTimeWindows Report is allowed even outside the 150s window
        $repPdu = Ber::encTlv(
            Ber::PDU_REPORT,
            Ber::encInt(103) . Ber::encInt(0) . Ber::encInt(0) . Ber::encTlv(
                Ber::TAG_SEQ,
                Ber::encTlv(Ber::TAG_SEQ, Ber::encOid('.1.3.6.1.6.3.15.1.1.2.0') . Ber::encTlv(Ber::TAG_COUNTER32, "\x01"))
            )
        );
        $repPkt = SnmpV3::buildAuthenticated(103, $repPdu, [...$creds, 'auth_level' => 'authNoPriv'], [...$eng, 'time' => 900]);
        $rTop = Ber::decTlv($repPkt, 0, strlen($repPkt));
        $this->assertNotNull($rTop);
        $rVer = Ber::decTlv($repPkt, $rTop[1], $rTop[1] + $rTop[2]);
        $this->assertNotNull($rVer);
        $parsedRep = SnmpV3::parseResponse($repPkt, $rVer[3], $rTop[1] + $rTop[2], $creds, false, $eng);
        $this->assertNotNull($parsedRep);
        $this->assertTrue($parsedRep['is_report']);
        $this->assertSame('.1.3.6.1.6.3.15.1.1.2.0', $parsedRep['report_oid']);

        // RFC 3414 rollover & boot latching at 2147483647
        $latchPkt = SnmpV3::buildAuthenticated(104, $respPdu, [...$creds, 'auth_level' => 'noAuthNoPriv', 'auth_algo' => ''], ['engine_id' => $engId, 'boots' => 2147483646, 'time' => 2147483647, 'synced_at' => microtime(true) - 5.0]);
        $lTop = Ber::decTlv($latchPkt, 0, strlen($latchPkt));
        $this->assertNotNull($lTop);
        $lVer = Ber::decTlv($latchPkt, $lTop[1], $lTop[1] + $lTop[2]);
        $this->assertNotNull($lVer);
        $parsedLatch = SnmpV3::parseResponse($latchPkt, $lVer[3], $lTop[1] + $lTop[2], [...$creds, 'auth_level' => 'noAuthNoPriv', 'auth_algo' => '']);
        $this->assertNotNull($parsedLatch);
        $this->assertSame(2147483647, $parsedLatch['boots']);
        $this->assertSame(0, $parsedLatch['time']);
    }

    public function testConfigTomlEscapesQuotedDottedKeysIntsAndNestedArrays(): void
    {
        $cfg = Config::fromToml(
            "polling.max_retries = 3\n"
            . "[section]\n"
            . "\"a=b\" = \"val=1\\n\\t\\u0041\\U0001F600\"\n"
            . "\"c.d\" = 2\n"
            . "plus = +42\n"
            . "big = 1_000_000\n"
            . "hex = 0x1F_00\n"
            . "oct = 0o7_5_5\n"
            . "bin = 0b1010_0101\n"
            . "min_i = -9223372036854775808\n"
            . "nested = [[1, 2], ['a,b', 'c]d']]\n"
        );
        $this->assertSame(3, $cfg->data['general']['polling']['max_retries']);
        $this->assertSame(3, $cfg->get('general', 'polling.max_retries'));
        $this->assertSame("val=1\n\tA\u{1F600}", $cfg->get('section', 'a=b'));
        $this->assertSame(2, $cfg->get('section', 'c.d'));
        $this->assertSame(42, $cfg->get('section', 'plus'));
        $this->assertSame(1_000_000, $cfg->get('section', 'big'));
        $this->assertSame(0x1F00, $cfg->get('section', 'hex'));
        $this->assertSame(0755, $cfg->get('section', 'oct'));
        $this->assertSame(0b10100101, $cfg->get('section', 'bin'));
        $this->assertSame(PHP_INT_MIN, $cfg->get('section', 'min_i'));
        $this->assertSame([[1, 2], ['a,b', 'c]d']], $cfg->get('section', 'nested'));

        foreach ([
            "x = \"bad\\q\"\n",
            "x = \"surr\\uD800\"\n",
            "x = \"ok\" trailing\n",
            "x = 'ok' trailing\n",
            "x = 9223372036854775808\n",
            "x = 0x8000000000000000\n",
            "x = [[1, 2], [3]\n",
        ] as $invalidToml) {
            try {
                Config::parseToml($invalidToml);
                $this->fail("Expected InvalidArgumentException for TOML: {$invalidToml}");
            } catch (\InvalidArgumentException) {
                $this->addToAssertionCount(1);
            }
        }

        // Config::load() guards scalar section values when applying env overrides
        $tmpCfg = tempnam(sys_get_temp_dir(), 'fp_cfg_');
        $this->assertNotFalse($tmpCfg);
        $prevEnv = getenv('LIBRENMS_DB_URL');
        file_put_contents($tmpCfg, "[general]\nname = 'test'\n");
        putenv('LIBRENMS_DB_URL=mysql://env/db');
        try {
            $loaded = Config::load($tmpCfg);
            $this->assertSame('mysql://env/db', $loaded->get('database', 'url'));
        } finally {
            putenv($prevEnv === false ? 'LIBRENMS_DB_URL' : "LIBRENMS_DB_URL={$prevEnv}");
            @unlink($tmpCfg);
        }
    }

    public function testAsyncPollerV3RediscoveryV1NoSuchNameSensorDescrAndGuards(): void
    {
        // 1. Sensor RRD name uses sensor_descr when use_sensor_descr=true, TSDB includes sensor_descr tag,
        //    binary OCTET STRING rejected, zero-divisor / overflow skipped, high ifHighSpeed rejected, zone ID fails cleanly
        $srv = socket_create(AF_INET, SOCK_DGRAM, SOL_UDP);
        $this->assertNotFalse($srv);
        $this->assertTrue(socket_bind($srv, '127.0.0.1', 0));
        socket_set_nonblock($srv);
        $srvPort = 0;
        $srvIp = '';
        socket_getsockname($srv, $srvIp, $srvPort);

        $this->assertSame(
            0,
            new AsyncSnmpPoller()->pollAll(
                [[
                    'device_id' => 99,
                    'hostname' => 'zone-dev',
                    'ip' => '[fe80::1%eth0]',
                    'port' => 161,
                    'version' => 2,
                    'community' => 'public',
                    'v3' => null,
                    'ports_eligible' => false,
                    'ports' => [],
                    'processors' => [['processor_id' => 1, 'oid' => '.1.3.6.1.2.1.25.3.3.1.2.1', 'index' => '1', 'type' => 'hr', 'precision' => 1]],
                    'processors_complete' => true,
                    'mempools' => [],
                    'mempools_complete' => true,
                    'sensors' => [],
                    'sensors_complete' => false,
                    'storages' => [],
                    'storage_complete' => false,
                    'bgp_peers' => [],
                    'bgp_complete' => false,
                ]],
                Config::fromToml("[polling]\nmin_timeout_ms = 500\nmax_retries = 0\n")
            )['ok_devices']
        );

        socket_close($srv);

        // ifHighSpeed > 2147483647 must be ignored (preserve previous ifSpeed)
        $badHs = AsyncSnmpPoller::formatPortSamples(
            deviceId: 10,
            hostname: '..',
            portsInventory: [1 => ['port_id' => 1, 'ifName' => 'eth0', 'ifDescr' => 'eth0', 'ifAlias' => '', 'ifOperStatus' => 'up', 'ifAdminStatus' => 'up', 'ifSpeed' => 1_000_000_000]],
            portData: [1 => [
                '.1.3.6.1.2.1.31.1.1.1.6' => '100',
                '.1.3.6.1.2.1.31.1.1.1.10' => '200',
                '.1.3.6.1.2.1.2.2.1.7' => 1,
                '.1.3.6.1.2.1.2.2.1.8' => 1,
                '.1.3.6.1.2.1.31.1.1.1.15' => 4_294_967_295,
            ]],
            devTs: 1_750_000_000,
            rrdEnabled: true,
            rrdActive: false,
            rrdDir: '/tmp',
            rrdOnlyExisting: false,
            tsdbEnabled: false,
            metaOnly: false,
        );
        $this->assertTrue($badHs['ports_ok']);
        $this->assertSame(1_000_000_000, $badHs['port_updates'][0]['speed']);
        $this->assertStringStartsWith('UPDATE _/port-id1.rrd ', $badHs['rrd_lines'][0]);

        // End-to-end sensor_descr, binary rejection, and SNMPv1 noSuchName retry via loopback child responder
        $tmpScript = tempnam(sys_get_temp_dir(), 'fp_mock_');
        $this->assertNotFalse($tmpScript);
        $readyFile = $tmpScript . '.port';
        $mockPhp = <<<'PHP'
<?php
require $argv[1];
use LibreNMS\FastPoller\Ber;
use LibreNMS\FastPoller\SnmpV3;

$sock = socket_create(AF_INET, SOCK_DGRAM, SOL_UDP);
socket_bind($sock, '127.0.0.1', 0);
socket_getsockname($sock, $ip, $port);
file_put_contents($argv[2], (string) $port);
$creds = [
    'username' => 'u',
    'auth_level' => 'authNoPriv',
    'auth_algo' => 'SHA256',
    'auth_pass' => 'AuthPass123456',
    'priv_algo' => '',
    'priv_pass' => '',
    'context_name' => '',
];
$engId = "\x80\x00\x1f\x88\x01\x02\x03\x04";
$deadline = microtime(true) + 5.0;
$v3Count = 0;
while (microtime(true) < $deadline) {
    $r = [$sock]; $w = null; $e = null;
    if (@socket_select($r, $w, $e, 0, 100000) <= 0) {
        continue;
    }
    $buf = ''; $fi = ''; $fp = 0;
    $n = @socket_recvfrom($sock, $buf, 65535, 0, $fi, $fp);
    if ($n === false || $n <= 0) {
        continue;
    }
    $o = Ber::decTlv($buf, 0, $n);
    $v = Ber::decTlv($buf, $o[1], $o[1] + $o[2]);
    $ver = Ber::decInt($buf, $v[1], $v[2]);
    if ($ver === 0) {
        $c = Ber::decTlv($buf, $v[3], $o[1] + $o[2]);
        $p = Ber::parsePdu($buf, $c[3], $o[1] + $o[2]);
        $oids = array_column($p['varbinds'], 0);
        if (count($oids) === 2) {
            // Return noSuchName on index 2 (missing OID)
            $resp = Ber::encTlv(Ber::PDU_RESPONSE, Ber::encInt($p['req_id']) . Ber::encInt(2) . Ber::encInt(2) . Ber::encTlv(Ber::TAG_SEQ, ''));
        } else {
            $vb = Ber::encTlv(Ber::TAG_SEQ, Ber::encOid($oids[0]) . Ber::encInt(255));
            $resp = Ber::encTlv(Ber::PDU_RESPONSE, Ber::encInt($p['req_id']) . Ber::encInt(0) . Ber::encInt(0) . Ber::encTlv(Ber::TAG_SEQ, $vb));
        }
        $pkt = Ber::wrapV2c('public', $resp, 0);
        socket_sendto($sock, $pkt, strlen($pkt), 0, $fi, $fp);
    } elseif ($ver === 3) {
        $h = Ber::decTlv($buf, $v[3], $o[1] + $o[2]);
        $m = Ber::decTlv($buf, $h[1], $h[1] + $h[2]);
        $msgId = Ber::decInt($buf, $m[1], $m[2]);
        $sec = Ber::decTlv($buf, $h[3], $o[1] + $o[2]);
        $usm = Ber::decTlv($buf, $sec[1], $sec[1] + $sec[2]);
        $uEng = Ber::decTlv($buf, $usm[1], $usm[1] + $usm[2]);
        $scoped = Ber::decTlv($buf, $sec[3], $o[1] + $o[2]);
        $ce = Ber::decTlv($buf, $scoped[1], $scoped[1] + $scoped[2]);
        $cn = Ber::decTlv($buf, $ce[3], $scoped[1] + $scoped[2]);
        $p = Ber::parsePdu($buf, $cn[3], $scoped[1] + $scoped[2]);
        $v3Count++;
        if ($uEng[2] === 0 && $v3Count === 1) {
            // Initial discovery reply
            $rep = Ber::encTlv(Ber::PDU_REPORT, Ber::encInt($p['req_id']) . Ber::encInt(0) . Ber::encInt(0) . Ber::encTlv(Ber::TAG_SEQ, Ber::encTlv(Ber::TAG_SEQ, Ber::encOid('.1.3.6.1.6.3.15.1.1.4.0') . Ber::encTlv(Ber::TAG_COUNTER32, "\x01"))));
            $pkt = SnmpV3::buildAuthenticated($msgId, $rep, [...$creds, 'auth_level' => 'noAuthNoPriv', 'auth_algo' => ''], ['engine_id' => $engId, 'boots' => 2, 'time' => 50, 'synced_at' => microtime(true)]);
        } elseif ($v3Count === 2) {
            // First authenticated request triggers unauthenticated usmStatsUnknownEngineIDs rediscovery
            $rep = Ber::encTlv(Ber::PDU_REPORT, Ber::encInt($p['req_id']) . Ber::encInt(0) . Ber::encInt(0) . Ber::encTlv(Ber::TAG_SEQ, Ber::encTlv(Ber::TAG_SEQ, Ber::encOid('.1.3.6.1.6.3.15.1.1.4.0') . Ber::encTlv(Ber::TAG_COUNTER32, "\x02"))));
            $pkt = SnmpV3::buildAuthenticated($msgId, $rep, [...$creds, 'auth_level' => 'noAuthNoPriv', 'auth_algo' => ''], ['engine_id' => $engId, 'boots' => 3, 'time' => 60, 'synced_at' => microtime(true)]);
        } elseif ($uEng[2] === 0) {
            // Subsequent discovery reply with bumped boots
            $rep = Ber::encTlv(Ber::PDU_REPORT, Ber::encInt($p['req_id']) . Ber::encInt(0) . Ber::encInt(0) . Ber::encTlv(Ber::TAG_SEQ, Ber::encTlv(Ber::TAG_SEQ, Ber::encOid('.1.3.6.1.6.3.15.1.1.4.0') . Ber::encTlv(Ber::TAG_COUNTER32, "\x02"))));
            $pkt = SnmpV3::buildAuthenticated($msgId, $rep, [...$creds, 'auth_level' => 'noAuthNoPriv', 'auth_algo' => ''], ['engine_id' => $engId, 'boots' => 3, 'time' => 60, 'synced_at' => microtime(true)]);
        } else {
            // Real scalar_get response
            $oids = array_column($p['varbinds'], 0);
            $vbl = '';
            foreach ($oids as $oStr) {
                $valTlv = $oStr === '.1.3.6.1.4.1.9999.2.2'
                    ? Ber::encTlv(Ber::TAG_OCTET, "\x00\x35\x99")
                    : Ber::encTlv(Ber::TAG_OCTET, '42.5 C');
                $vbl .= Ber::encTlv(Ber::TAG_SEQ, Ber::encOid($oStr) . $valTlv);
            }
            $resp = Ber::encTlv(Ber::PDU_RESPONSE, Ber::encInt($p['req_id']) . Ber::encInt(0) . Ber::encInt(0) . Ber::encTlv(Ber::TAG_SEQ, $vbl));
            $pkt = SnmpV3::buildAuthenticated($msgId, $resp, $creds, ['engine_id' => $engId, 'boots' => 3, 'time' => 61, 'synced_at' => microtime(true)]);
        }
        socket_sendto($sock, $pkt, strlen($pkt), 0, $fi, $fp);
    }
}
socket_close($sock);
PHP;
        file_put_contents($tmpScript, $mockPhp);
        $autoload = dirname(__DIR__, 2) . '/vendor/autoload.php';
        $proc = proc_open([PHP_BINARY, $tmpScript, $autoload, $readyFile], [['pipe', 'r'], ['pipe', 'w'], ['pipe', 'w']], $pipes);
        $this->assertIsResource($proc);
        try {
            $mockPort = 0;
            for ($i = 0; $i < 50; $i++) {
                if (is_file($readyFile) && (int) file_get_contents($readyFile) > 0) {
                    $mockPort = (int) file_get_contents($readyFile);
                    break;
                }
                usleep(20000);
            }
            $this->assertGreaterThan(0, $mockPort);

            $cfg = Config::fromToml(
                "[general]\nsnmp_concurrency = 4\n"
                . "[polling]\npoll_ports = false\npoll_processors = true\npoll_mempools = false\npoll_sensors = true\nmin_timeout_ms = 1000\nmax_retries = 0\n"
                . "[rrdcached]\nenabled = true\nonly_existing_files = false\n"
                . "[tsdb]\nenabled = true\n"
            );
            $res = new AsyncSnmpPoller()->pollAll([
                [
                    'device_id' => 1,
                    'hostname' => 'v1-dev',
                    'ip' => '127.0.0.1',
                    'port' => $mockPort,
                    'version' => 1,
                    'community' => 'public',
                    'v3' => null,
                    'ports_eligible' => false,
                    'ports' => [],
                    'processors' => [],
                    'processors_complete' => true,
                    'mempools' => [],
                    'mempools_complete' => true,
                    'sensors' => [
                        ['sensor_id' => 11, 'class' => 'temperature', 'type' => 'lm', 'index' => '1', 'sensor_descr' => 'Intake Temp', 'use_sensor_descr' => true, 'oid' => '.1.3.6.1.4.1.9999.1.1', 'divisor' => 10.0, 'multiplier' => 1.0],
                        ['sensor_id' => 12, 'class' => 'temperature', 'type' => 'lm', 'index' => '2', 'sensor_descr' => 'Missing', 'use_sensor_descr' => false, 'oid' => '.1.3.6.1.4.1.9999.1.2', 'divisor' => 1.0, 'multiplier' => 1.0],
                    ],
                    'sensors_complete' => true,
                    'storages' => [],
                    'storage_complete' => false,
                    'bgp_peers' => [],
                    'bgp_complete' => false,
                ],
                [
                    'device_id' => 2,
                    'hostname' => 'v3-dev',
                    'ip' => '127.0.0.1',
                    'port' => $mockPort,
                    'version' => 3,
                    'community' => '',
                    'v3' => [
                        'username' => 'u',
                        'auth_level' => 'authNoPriv',
                        'auth_algo' => 'SHA256',
                        'auth_pass' => 'AuthPass123456',
                        'priv_algo' => '',
                        'priv_pass' => '',
                        'context_name' => '',
                    ],
                    'ports_eligible' => false,
                    'ports' => [],
                    'processors' => [],
                    'processors_complete' => true,
                    'mempools' => [],
                    'mempools_complete' => true,
                    'sensors' => [
                        ['sensor_id' => 21, 'class' => 'temperature', 'type' => 'lm', 'index' => '1', 'sensor_descr' => 'CPU Temp', 'use_sensor_descr' => true, 'oid' => '.1.3.6.1.4.1.9999.2.1', 'divisor' => 1.0, 'multiplier' => 1.0],
                    ],
                    'sensors_complete' => true,
                    'storages' => [],
                    'storage_complete' => false,
                    'bgp_peers' => [],
                    'bgp_complete' => false,
                ],
            ], $cfg);

            // v3 device completed rediscovery and resumed scalar_get cleanly with sensor_descr contract;
            // v1 device retried after noSuchName (2 packets) + v3 device sent 4 packets = 6 packets total
            $this->assertSame(6, $res['snmp_packets']);
            $this->assertSame(1, $res['ok_devices']);
            $this->assertSame(1, $res['sensors_polled']);
            $this->assertEqualsWithDelta(42.5, $res['sensor_updates'][0]['val'], 0.001);
            $this->assertStringStartsWith('UPDATE v3-dev/sensor-temperature-lm-CPU_Temp.rrd ', $res['rrd_lines'][0]);
            $this->assertStringContainsString('sensor_descr=CPU\\ Temp', $res['tsdb_lines'][0]);

            // Binary OCTET STRING must be rejected by extractNumber() rather than scraping digits
            $binRes = new AsyncSnmpPoller()->pollAll([
                [
                    'device_id' => 3,
                    'hostname' => 'bin-dev',
                    'ip' => '127.0.0.1',
                    'port' => $mockPort,
                    'version' => 3,
                    'community' => '',
                    'v3' => [
                        'username' => 'u',
                        'auth_level' => 'authNoPriv',
                        'auth_algo' => 'SHA256',
                        'auth_pass' => 'AuthPass123456',
                        'priv_algo' => '',
                        'priv_pass' => '',
                        'context_name' => '',
                    ],
                    'ports_eligible' => false,
                    'ports' => [],
                    'processors' => [],
                    'processors_complete' => true,
                    'mempools' => [],
                    'mempools_complete' => true,
                    'sensors' => [
                        ['sensor_id' => 31, 'class' => 'temperature', 'type' => 'lm', 'index' => '1', 'sensor_descr' => 'Bin', 'use_sensor_descr' => false, 'oid' => '.1.3.6.1.4.1.9999.2.2', 'divisor' => 1.0, 'multiplier' => 1.0],
                        ['sensor_id' => 32, 'class' => 'temperature', 'type' => 'lm', 'index' => '2', 'sensor_descr' => 'ZeroDiv', 'use_sensor_descr' => false, 'oid' => '.1.3.6.1.4.1.9999.2.1', 'divisor' => 0.0, 'multiplier' => 1.0],
                        ['sensor_id' => 33, 'class' => 'temperature', 'type' => 'lm', 'index' => '3', 'sensor_descr' => 'Overflow', 'use_sensor_descr' => false, 'oid' => '.1.3.6.1.4.1.9999.2.1', 'divisor' => 1e-308, 'multiplier' => 1e10],
                    ],
                    'sensors_complete' => true,
                    'storages' => [],
                    'storage_complete' => false,
                    'bgp_peers' => [],
                    'bgp_complete' => false,
                ],
            ], $cfg);
            // Binary OCTET STRING, zero divisor, and post-scaling overflow must all be rejected
            $this->assertSame(0, $binRes['ok_devices']);
            $this->assertSame(0, $binRes['sensors_polled']);
            $this->assertSame([], $binRes['sensor_updates']);
            $this->assertSame(2, $binRes['snmp_packets']);
        } finally {
            foreach ($pipes as $p) {
                fclose($p);
            }
            proc_terminate($proc);
            proc_close($proc);
            @unlink($tmpScript);
            @unlink($readyFile);
        }
    }

    public function testAsyncPollerGetBulkTooBigSplitNoSuchInstAndPermanentUsmError(): void
    {
        $tmpScript = tempnam(sys_get_temp_dir(), 'fp_bulk_');
        $this->assertNotFalse($tmpScript);
        $readyFile = $tmpScript . '.port';
        $mockPhp = <<<'PHP'
<?php
require $argv[1];
use LibreNMS\FastPoller\Ber;
use LibreNMS\FastPoller\SnmpV3;

$sock = socket_create(AF_INET, SOCK_DGRAM, SOL_UDP);
socket_bind($sock, '127.0.0.1', 0);
socket_getsockname($sock, $ip, $port);
file_put_contents($argv[2], (string) $port);
$creds = [
    'username' => 'u',
    'auth_level' => 'authNoPriv',
    'auth_algo' => 'SHA256',
    'auth_pass' => 'AuthPass123456',
    'priv_algo' => '',
    'priv_pass' => '',
    'context_name' => '',
];
$engId = "\x80\x00\x1f\x88\x01\x02\x03\x05";
$deadline = microtime(true) + 5.0;
while (microtime(true) < $deadline) {
    $r = [$sock]; $w = null; $e = null;
    if (@socket_select($r, $w, $e, 0, 100000) <= 0) {
        continue;
    }
    $buf = ''; $fi = ''; $fp = 0;
    $n = @socket_recvfrom($sock, $buf, 65535, 0, $fi, $fp);
    if ($n === false || $n <= 0) {
        continue;
    }
    $o = Ber::decTlv($buf, 0, $n);
    $v = Ber::decTlv($buf, $o[1], $o[1] + $o[2]);
    $ver = Ber::decInt($buf, $v[1], $v[2]);
    if ($ver === 1) {
        $c = Ber::decTlv($buf, $v[3], $o[1] + $o[2]);
        $p = Ber::parsePdu($buf, $c[3], $o[1] + $o[2]);
        $oids = array_column($p['varbinds'], 0);
        // Force tooBig until columns are split to <= 3
        if (count($oids) > 3) {
            $resp = Ber::encTlv(Ber::PDU_RESPONSE, Ber::encInt($p['req_id']) . Ber::encInt(1) . Ber::encInt(0) . Ber::encTlv(Ber::TAG_SEQ, ''));
        } else {
            $vbl = '';
            foreach ($oids as $oid) {
                if (preg_match('/^(.+)\.(\d+)$/', $oid, $m) === 1 && in_array((int) $m[2], [1, 2], true) && ! str_ends_with($m[1], '.1.1.1')) {
                    $idx = (int) $m[2];
                } else {
                    $idx = 0;
                }
                if (str_ends_with($oid, '.1')) {
                    // After row 1, return row 2
                    $nextOid = preg_replace('/\.1$/', '.2', $oid);
                    $val = (str_contains($nextOid, '.2.2.1.7') || str_contains($nextOid, '.2.2.1.8')) ? Ber::encInt(1) : Ber::encTlv(Ber::TAG_COUNTER64, "\x20");
                    $vbl .= Ber::encTlv(Ber::TAG_SEQ, Ber::encOid($nextOid) . $val);
                } elseif (str_ends_with($oid, '.2')) {
                    // Non-digit multi-arc suffix ends subtree without corrupting ifIndex=2
                    $vbl .= Ber::encTlv(Ber::TAG_SEQ, Ber::encOid($oid . '.99') . Ber::encInt(999));
                } else {
                    // On initial walk return noSuchInstance at .1 on ifHCInOctets, valid data otherwise
                    if ($oid === '.1.3.6.1.2.1.31.1.1.1.6') {
                        $vbl .= Ber::encTlv(Ber::TAG_SEQ, Ber::encOid($oid . '.1') . Ber::encTlv(Ber::TAG_NO_SUCH_INST, ''));
                    } else {
                        $val = (str_contains($oid, '.2.2.1.7') || str_contains($oid, '.2.2.1.8')) ? Ber::encInt(1) : Ber::encTlv(Ber::TAG_COUNTER64, "\x10");
                        $vbl .= Ber::encTlv(Ber::TAG_SEQ, Ber::encOid($oid . '.1') . $val);
                    }
                }
            }
            $resp = Ber::encTlv(Ber::PDU_RESPONSE, Ber::encInt($p['req_id']) . Ber::encInt(0) . Ber::encInt(0) . Ber::encTlv(Ber::TAG_SEQ, $vbl));
        }
        $pkt = Ber::wrapV2c('public', $resp, 1);
        socket_sendto($sock, $pkt, strlen($pkt), 0, $fi, $fp);
    } elseif ($ver === 3) {
        $h = Ber::decTlv($buf, $v[3], $o[1] + $o[2]);
        $m = Ber::decTlv($buf, $h[1], $h[1] + $h[2]);
        $msgId = Ber::decInt($buf, $m[1], $m[2]);
        $sec = Ber::decTlv($buf, $h[3], $o[1] + $o[2]);
        $usm = Ber::decTlv($buf, $sec[1], $sec[1] + $sec[2]);
        $uEng = Ber::decTlv($buf, $usm[1], $usm[1] + $usm[2]);
        $scoped = Ber::decTlv($buf, $sec[3], $o[1] + $o[2]);
        $ce = Ber::decTlv($buf, $scoped[1], $scoped[1] + $scoped[2]);
        $cn = Ber::decTlv($buf, $ce[3], $scoped[1] + $scoped[2]);
        $p = Ber::parsePdu($buf, $cn[3], $scoped[1] + $scoped[2]);
        if ($uEng[2] === 0) {
            $rep = Ber::encTlv(Ber::PDU_REPORT, Ber::encInt($p['req_id']) . Ber::encInt(0) . Ber::encInt(0) . Ber::encTlv(Ber::TAG_SEQ, Ber::encTlv(Ber::TAG_SEQ, Ber::encOid('.1.3.6.1.6.3.15.1.1.4.0') . Ber::encTlv(Ber::TAG_COUNTER32, "\x01"))));
            $pkt = SnmpV3::buildAuthenticated($msgId, $rep, [...$creds, 'auth_level' => 'noAuthNoPriv', 'auth_algo' => ''], ['engine_id' => $engId, 'boots' => 1, 'time' => 10, 'synced_at' => microtime(true)]);
        } else {
            // Permanent USM error: usmStatsWrongDigests (.1.3.6.1.6.3.15.1.1.5.0)
            $rep = Ber::encTlv(Ber::PDU_REPORT, Ber::encInt($p['req_id']) . Ber::encInt(0) . Ber::encInt(0) . Ber::encTlv(Ber::TAG_SEQ, Ber::encTlv(Ber::TAG_SEQ, Ber::encOid('.1.3.6.1.6.3.15.1.1.5.0') . Ber::encTlv(Ber::TAG_COUNTER32, "\x01"))));
            $pkt = SnmpV3::buildAuthenticated($msgId, $rep, $creds, ['engine_id' => $engId, 'boots' => 1, 'time' => 10, 'synced_at' => microtime(true)]);
        }
        socket_sendto($sock, $pkt, strlen($pkt), 0, $fi, $fp);
    }
}
socket_close($sock);
PHP;
        file_put_contents($tmpScript, $mockPhp);
        $autoload = dirname(__DIR__, 2) . '/vendor/autoload.php';
        $proc = proc_open([PHP_BINARY, $tmpScript, $autoload, $readyFile], [['pipe', 'r'], ['pipe', 'w'], ['pipe', 'w']], $pipes);
        $this->assertIsResource($proc);
        try {
            $mockPort = 0;
            for ($i = 0; $i < 50; $i++) {
                if (is_file($readyFile) && (int) file_get_contents($readyFile) > 0) {
                    $mockPort = (int) file_get_contents($readyFile);
                    break;
                }
                usleep(20000);
            }
            $this->assertGreaterThan(0, $mockPort);

            $cfg = Config::fromToml("[polling]\npoll_ports = true\npoll_processors = false\npoll_mempools = false\npoll_sensors = false\ninitial_max_repeaters = 10\nmin_timeout_ms = 1000\nmax_retries = 0\n");
            $bulkRes = new AsyncSnmpPoller()->pollAll([[
                'device_id' => 10,
                'hostname' => 'bulk-dev',
                'ip' => '127.0.0.1',
                'port' => $mockPort,
                'version' => 2,
                'community' => 'public',
                'v3' => null,
                'ports_eligible' => true,
                'ports' => [
                    2 => ['port_id' => 2, 'ifName' => 'eth2', 'ifDescr' => 'eth2', 'ifAlias' => '', 'ifOperStatus' => 'up', 'ifAdminStatus' => 'up', 'ifSpeed' => 1_000_000_000],
                ],
                'processors' => [],
                'processors_complete' => true,
                'mempools' => [],
                'mempools_complete' => true,
                'sensors' => [],
                'sensors_complete' => false,
                'storages' => [],
                'storage_complete' => false,
                'bgp_peers' => [],
                'bgp_complete' => false,
            ]], $cfg);
            // Must succeed for port 2 after tooBig column splitting AND advancing past TAG_NO_SUCH_INST on row 1,
            // without corrupting ifHCInOctets from non-digit suffix ".2.99" (counter stays 32, not 999)
            $this->assertSame(1, $bulkRes['ok_devices']);
            $this->assertSame(1, $bulkRes['ports_polled']);
            $this->assertSame('32', $bulkRes['port_counters'][0]['in_oct']);

            // Permanent USM error (wrongDigests) must fail fast with 2 packets (discovery + 1 request, no retries)
            $v3ErrRes = new AsyncSnmpPoller()->pollAll([[
                'device_id' => 11,
                'hostname' => 'v3-err',
                'ip' => '127.0.0.1',
                'port' => $mockPort,
                'version' => 3,
                'community' => '',
                'v3' => [
                    'username' => 'u',
                    'auth_level' => 'authNoPriv',
                    'auth_algo' => 'SHA256',
                    'auth_pass' => 'AuthPass123456',
                    'priv_algo' => '',
                    'priv_pass' => '',
                    'context_name' => '',
                ],
                'ports_eligible' => false,
                'ports' => [],
                'processors' => [],
                'processors_complete' => true,
                'mempools' => [],
                'mempools_complete' => true,
                'sensors' => [['sensor_id' => 1, 'class' => 'temperature', 'type' => 'lm', 'index' => '1', 'oid' => '.1.3.6.1.4.1.9999.3.1', 'divisor' => 1.0, 'multiplier' => 1.0]],
                'sensors_complete' => true,
                'storages' => [],
                'storage_complete' => false,
                'bgp_peers' => [],
                'bgp_complete' => false,
            ]], Config::fromToml("[polling]\npoll_ports = false\npoll_sensors = true\nmin_timeout_ms = 1000\nmax_retries = 0\n"));
            $this->assertSame(1, $v3ErrRes['err_devices']);
            $this->assertSame(2, $v3ErrRes['snmp_packets']);
        } finally {
            foreach ($pipes as $p) {
                fclose($p);
            }
            proc_terminate($proc);
            proc_close($proc);
            @unlink($tmpScript);
            @unlink($readyFile);
        }
    }

    public function testPortNarrowCounterFallbackZeroHcControlWalkGroupsAndEndToEndUdpFallback(): void
    {
        // 1. Direct formatPortSamples + runner rate math:
        //    Port 1 has stuck ifHCInOctets=0 while 32-bit ifInOctets advances 100,000 -> 160,000 over 60s (1,000 B/s).
        //    Port 2 is a genuinely idle control (0 on both 64-bit and 32-bit counters -> 0 B/s).
        $inv = [
            1 => [
                'port_id' => 101,
                'ifName' => 'Gi1/0/1',
                'ifDescr' => 'Gi1/0/1',
                'ifAlias' => 'Busy',
                'ifOperStatus' => 'up',
                'ifOperStatus_prev' => 'up',
                'ifAdminStatus' => 'up',
                'ifAdminStatus_prev' => 'up',
                'ifSpeed' => 1_000_000_000,
                'ifSpeed_prev' => 1_000_000_000,
            ],
            2 => [
                'port_id' => 102,
                'ifName' => 'Gi1/0/2',
                'ifDescr' => 'Gi1/0/2',
                'ifAlias' => 'Idle',
                'ifOperStatus' => 'up',
                'ifOperStatus_prev' => 'up',
                'ifAdminStatus' => 'up',
                'ifAdminStatus_prev' => 'up',
                'ifSpeed' => 1_000_000_000,
                'ifSpeed_prev' => 1_000_000_000,
            ],
        ];

        $poll1 = AsyncSnmpPoller::formatPortSamples(
            deviceId: 10,
            hostname: 'sw-fallback',
            portsInventory: $inv,
            portData: [
                1 => [
                    '.1.3.6.1.2.1.31.1.1.1.6' => '0',
                    '.1.3.6.1.2.1.31.1.1.1.10' => '0',
                    '.1.3.6.1.2.1.2.2.1.10' => '100000',
                    '.1.3.6.1.2.1.2.2.1.16' => '50000',
                    '.1.3.6.1.2.1.2.2.1.7' => 1,
                    '.1.3.6.1.2.1.2.2.1.8' => 1,
                    '.1.3.6.1.2.1.31.1.1.1.15' => 1000,
                ],
                2 => [
                    '.1.3.6.1.2.1.31.1.1.1.6' => '0',
                    '.1.3.6.1.2.1.31.1.1.1.10' => '0',
                    '.1.3.6.1.2.1.2.2.1.10' => '0',
                    '.1.3.6.1.2.1.2.2.1.16' => '0',
                    '.1.3.6.1.2.1.2.2.1.7' => 1,
                    '.1.3.6.1.2.1.2.2.1.8' => 1,
                    '.1.3.6.1.2.1.31.1.1.1.15' => 1000,
                ],
            ],
            devTs: 1_750_000_000,
            rrdEnabled: true,
            rrdActive: true,
            rrdDir: '/tmp',
            rrdOnlyExisting: false,
            tsdbEnabled: false,
            metaOnly: true,
        );
        $this->assertTrue($poll1['ports_ok']);
        $this->assertStringContainsString('1750000000:100000:50000:', $poll1['rrd_lines'][0]);
        $this->assertStringContainsString('1750000000:0:0:', $poll1['rrd_lines'][1]);
        $this->assertSame(32, $poll1['port_counters'][0]['in_oct_bits']);

        $poll2 = AsyncSnmpPoller::formatPortSamples(
            deviceId: 10,
            hostname: 'sw-fallback',
            portsInventory: $inv,
            portData: [
                1 => [
                    '.1.3.6.1.2.1.31.1.1.1.6' => '0',
                    '.1.3.6.1.2.1.31.1.1.1.10' => '0',
                    '.1.3.6.1.2.1.2.2.1.10' => '160000',
                    '.1.3.6.1.2.1.2.2.1.16' => '80000',
                    '.1.3.6.1.2.1.2.2.1.7' => 1,
                    '.1.3.6.1.2.1.2.2.1.8' => 1,
                    '.1.3.6.1.2.1.31.1.1.1.15' => 1000,
                ],
                2 => [
                    '.1.3.6.1.2.1.31.1.1.1.6' => '0',
                    '.1.3.6.1.2.1.31.1.1.1.10' => '0',
                    '.1.3.6.1.2.1.2.2.1.10' => '0',
                    '.1.3.6.1.2.1.2.2.1.16' => '0',
                    '.1.3.6.1.2.1.2.2.1.7' => 1,
                    '.1.3.6.1.2.1.2.2.1.8' => 1,
                    '.1.3.6.1.2.1.31.1.1.1.15' => 1000,
                ],
            ],
            devTs: 1_750_000_060,
            rrdEnabled: true,
            rrdActive: true,
            rrdDir: '/tmp',
            rrdOnlyExisting: false,
            tsdbEnabled: false,
            metaOnly: true,
        );
        $this->assertTrue($poll2['ports_ok']);
        $this->assertStringContainsString('1750000060:160000:80000:', $poll2['rrd_lines'][0]);
        $this->assertSame(1000, FastPollerRunner::calculateCounterRate($poll2['port_counters'][0]['in_oct'], $poll1['port_counters'][0]['in_oct'], 60, 32));
        $this->assertSame(500, FastPollerRunner::calculateCounterRate($poll2['port_counters'][0]['out_oct'], $poll1['port_counters'][0]['out_oct'], 60, 32));
        $this->assertSame(0, FastPollerRunner::calculateCounterRate($poll2['port_counters'][1]['in_oct'], $poll1['port_counters'][1]['in_oct'], 60, 32));

        // 2. Unverified zero on ifHCInOctets (narrow counter missing and never checked) MUST defer instead of publishing 0
        $unverified = AsyncSnmpPoller::formatPortSamples(
            deviceId: 10,
            hostname: 'sw-fallback',
            portsInventory: [1 => $inv[1]],
            portData: [
                1 => [
                    '.1.3.6.1.2.1.31.1.1.1.6' => '0',
                    '.1.3.6.1.2.1.31.1.1.1.10' => '0',
                    '.1.3.6.1.2.1.2.2.1.7' => 1,
                    '.1.3.6.1.2.1.2.2.1.8' => 1,
                    '.1.3.6.1.2.1.31.1.1.1.15' => 1000,
                ],
            ],
            devTs: 1_750_000_060,
            rrdEnabled: true,
            rrdActive: true,
            rrdDir: '/tmp',
            rrdOnlyExisting: false,
            tsdbEnabled: false,
            metaOnly: true,
            narrowCountersChecked: false,
        );
        $this->assertFalse($unverified['ports_ok']);
        $this->assertSame([], $unverified['rrd_lines']);

        // 3. Respect unsupported_columns and discovered ports_if_mib_columns in buildPortWalkGroups
        $walkGroups = AsyncSnmpPoller::buildPortWalkGroups([
            'port_excluded_columns' => ['ifHCInOctets', 'ifHCOutOctets', 'ifHighSpeed'],
            'port_discovered_columns' => ['ifOperStatus', 'ifAdminStatus', 'ifInOctets', 'ifOutOctets', 'ifSpeed'],
        ]);
        $flatOids = array_merge(...$walkGroups);
        $this->assertNotContains('.1.3.6.1.2.1.31.1.1.1.6', $flatOids);
        $this->assertNotContains('.1.3.6.1.2.1.31.1.1.1.10', $flatOids);
        $this->assertContains('.1.3.6.1.2.1.2.2.1.10', $flatOids);
        $this->assertContains('.1.3.6.1.2.1.2.2.1.16', $flatOids);
        $this->assertContains('.1.3.6.1.2.1.2.2.1.5', $flatOids);

        // 4. End-to-end loopback UDP SNMPv2c responder: GETBULK returns ifHCInOctets=0 for both ports,
        //    then ports_fallback_get returns ifInOctets=100000 (poll 1) / 160000 (poll 2) on port 1 and 0 on port 2.
        $tmpScript = tempnam(sys_get_temp_dir(), 'fp_hc0_');
        $this->assertNotFalse($tmpScript);
        $readyFile = $tmpScript . '.port';
        $stateFile = $tmpScript . '.poll';
        file_put_contents($stateFile, '1');
        $mockPhp = <<<'PHP'
<?php
require $argv[1];
use LibreNMS\FastPoller\Ber;

$sock = socket_create(AF_INET, SOCK_DGRAM, SOL_UDP);
socket_bind($sock, '127.0.0.1', 0);
socket_getsockname($sock, $ip, $port);
file_put_contents($argv[2], (string) $port);
$stateFile = $argv[3];
$deadline = microtime(true) + 5.0;
while (microtime(true) < $deadline) {
    $r = [$sock]; $w = null; $e = null;
    if (@socket_select($r, $w, $e, 0, 100000) <= 0) {
        continue;
    }
    $buf = ''; $fi = ''; $fp = 0;
    $n = @socket_recvfrom($sock, $buf, 65535, 0, $fi, $fp);
    if ($n === false || $n <= 0) {
        continue;
    }
    $o = Ber::decTlv($buf, 0, $n);
    $v = Ber::decTlv($buf, $o[1], $o[1] + $o[2]);
    $c = Ber::decTlv($buf, $v[3], $o[1] + $o[2]);
    $p = Ber::parsePdu($buf, $c[3], $o[1] + $o[2]);
    $pollNum = (int) trim((string) @file_get_contents($stateFile));
    $inVal = $pollNum >= 2 ? 160000 : 100000;
    $outVal = $pollNum >= 2 ? 80000 : 50000;
    $vbl = '';
    if ($p['tag'] === Ber::PDU_GETBULK) {
        foreach (array_column($p['varbinds'], 0) as $oid) {
            if (str_ends_with($oid, '.1')) {
                $next = preg_replace('/\.1$/', '.2', $oid);
                $val = (str_contains($next, '.2.2.1.7') || str_contains($next, '.2.2.1.8'))
                    ? Ber::encInt(1)
                    : (str_contains($next, '.31.1.1.1.15') ? Ber::encTlv(Ber::TAG_GAUGE32, "\x03\xE8")
                    : (str_contains($next, '.31.1.1.1.18') ? Ber::encTlv(Ber::TAG_OCTET, 'Idle')
                    : Ber::encTlv(Ber::TAG_COUNTER64, "\x00")));
                $vbl .= Ber::encTlv(Ber::TAG_SEQ, Ber::encOid($next) . $val);
            } elseif (str_ends_with($oid, '.2')) {
                $vbl .= Ber::encTlv(Ber::TAG_SEQ, Ber::encOid($oid) . Ber::encTlv(Ber::TAG_END_OF_MIB, ''));
            } else {
                $next = $oid . '.1';
                $val = (str_contains($oid, '.2.2.1.7') || str_contains($oid, '.2.2.1.8'))
                    ? Ber::encInt(1)
                    : (str_contains($oid, '.31.1.1.1.15') ? Ber::encTlv(Ber::TAG_GAUGE32, "\x03\xE8")
                    : (str_contains($oid, '.31.1.1.1.18') ? Ber::encTlv(Ber::TAG_OCTET, 'Busy')
                    : Ber::encTlv(Ber::TAG_COUNTER64, "\x00")));
                $vbl .= Ber::encTlv(Ber::TAG_SEQ, Ber::encOid($next) . $val);
            }
        }
    } else {
        foreach (array_column($p['varbinds'], 0) as $oid) {
            if ($oid === '.1.3.6.1.2.1.2.2.1.10.1') {
                $val = Ber::encTlv(Ber::TAG_COUNTER32, ltrim(pack('N', $inVal), "\x00") ?: "\x00");
            } elseif ($oid === '.1.3.6.1.2.1.2.2.1.16.1') {
                $val = Ber::encTlv(Ber::TAG_COUNTER32, ltrim(pack('N', $outVal), "\x00") ?: "\x00");
            } else {
                $val = Ber::encTlv(Ber::TAG_COUNTER32, "\x00");
            }
            $vbl .= Ber::encTlv(Ber::TAG_SEQ, Ber::encOid($oid) . $val);
        }
    }
    $resp = Ber::encTlv(Ber::PDU_RESPONSE, Ber::encInt($p['req_id']) . Ber::encInt(0) . Ber::encInt(0) . Ber::encTlv(Ber::TAG_SEQ, $vbl));
    socket_sendto($sock, Ber::wrapV2c('public', $resp, 1), strlen(Ber::wrapV2c('public', $resp, 1)), 0, $fi, $fp);
}
socket_close($sock);
PHP;
        file_put_contents($tmpScript, $mockPhp);
        $autoload = dirname(__DIR__, 2) . '/vendor/autoload.php';
        $proc = proc_open([PHP_BINARY, $tmpScript, $autoload, $readyFile, $stateFile], [['pipe', 'r'], ['pipe', 'w'], ['pipe', 'w']], $pipes);
        $this->assertIsResource($proc);
        try {
            $mockPort = 0;
            for ($i = 0; $i < 50; $i++) {
                if (is_file($readyFile) && (int) file_get_contents($readyFile) > 0) {
                    $mockPort = (int) file_get_contents($readyFile);
                    break;
                }
                usleep(20000);
            }
            $this->assertGreaterThan(0, $mockPort);

            $dev = [[
                'device_id' => 10,
                'hostname' => 'sw-fallback',
                'ip' => '127.0.0.1',
                'port' => $mockPort,
                'version' => 2,
                'community' => 'public',
                'v3' => null,
                'ports_eligible' => true,
                'ports' => $inv,
                'processors' => [],
                'processors_complete' => true,
                'mempools' => [],
                'mempools_complete' => true,
                'sensors' => [],
                'sensors_complete' => false,
                'storages' => [],
                'storage_complete' => false,
                'bgp_peers' => [],
                'bgp_complete' => false,
            ]];
            $cfg = Config::fromToml(
                "[polling]\npoll_ports = true\npoll_processors = false\npoll_mempools = false\nmin_timeout_ms = 1000\nmax_retries = 0\n"
                . "[rrdcached]\nenabled = true\nonly_existing_files = false\n"
            );
            $poller = new AsyncSnmpPoller();
            $r1 = $poller->pollAll($dev, $cfg);
            file_put_contents($stateFile, '2');
            $r2 = $poller->pollAll($dev, $cfg);

            $this->assertSame(1, $r1['ok_devices']);
            $this->assertSame(1, $r2['ok_devices']);
            $this->assertTrue($r1['redis_states'][0]['ports_ok']);
            $this->assertTrue($r2['redis_states'][0]['ports_ok']);
            $this->assertSame('100000', $r1['port_counters'][0]['in_oct']);
            $this->assertSame('160000', $r2['port_counters'][0]['in_oct']);
            $this->assertSame('0', $r1['port_counters'][1]['in_oct']);
            $this->assertSame('0', $r2['port_counters'][1]['in_oct']);
            $this->assertSame(1000, FastPollerRunner::calculateCounterRate($r2['port_counters'][0]['in_oct'], $r1['port_counters'][0]['in_oct'], 60, 32));
            $this->assertSame(0, FastPollerRunner::calculateCounterRate($r2['port_counters'][1]['in_oct'], $r1['port_counters'][1]['in_oct'], 60, 32));
        } finally {
            foreach ($pipes as $p) {
                fclose($p);
            }
            proc_terminate($proc);
            proc_close($proc);
            @unlink($tmpScript);
            @unlink($readyFile);
            @unlink($stateFile);
        }
    }

    public function testPortUnsettledPrevFieldsTriggerSettlingUpdateUnderMetaOnly(): void
    {
        $cols = [
            '.1.3.6.1.2.1.31.1.1.1.6' => '1000',
            '.1.3.6.1.2.1.31.1.1.1.10' => '2000',
            '.1.3.6.1.2.1.2.2.1.7' => 2,
            '.1.3.6.1.2.1.2.2.1.8' => 2,
            '.1.3.6.1.2.1.31.1.1.1.15' => 100,
        ];

        // After transition up->down, persisted row is oper=down, oper_prev=up -> second down sample MUST be emitted under metaOnly=true
        $unsettled = AsyncSnmpPoller::formatPortSamples(
            deviceId: 5,
            hostname: 'sw01',
            portsInventory: [1 => [
                'port_id' => 11,
                'ifName' => 'Gi0/1',
                'ifDescr' => 'Gi0/1',
                'ifAlias' => '',
                'ifOperStatus' => 'down',
                'ifOperStatus_prev' => 'up',
                'ifAdminStatus' => 'down',
                'ifAdminStatus_prev' => 'down',
                'ifSpeed' => 100_000_000,
                'ifSpeed_prev' => 100_000_000,
            ]],
            portData: [1 => $cols],
            devTs: 1_750_000_060,
            rrdEnabled: false,
            rrdActive: false,
            rrdDir: '/tmp',
            rrdOnlyExisting: false,
            tsdbEnabled: false,
            metaOnly: true,
        );
        $this->assertTrue($unsettled['ports_ok']);
        $this->assertCount(1, $unsettled['port_updates']);
        $this->assertSame('down', $unsettled['port_updates'][0]['oper']);

        // Once settled (down/down, admin down/down, speed 100M/100M) -> metaOnly=true skips redundant SQL write
        $settled = AsyncSnmpPoller::formatPortSamples(
            deviceId: 5,
            hostname: 'sw01',
            portsInventory: [1 => [
                'port_id' => 11,
                'ifName' => 'Gi0/1',
                'ifDescr' => 'Gi0/1',
                'ifAlias' => '',
                'ifOperStatus' => 'down',
                'ifOperStatus_prev' => 'down',
                'ifAdminStatus' => 'down',
                'ifAdminStatus_prev' => 'down',
                'ifSpeed' => 100_000_000,
                'ifSpeed_prev' => 100_000_000,
            ]],
            portData: [1 => $cols],
            devTs: 1_750_000_120,
            rrdEnabled: false,
            rrdActive: false,
            rrdDir: '/tmp',
            rrdOnlyExisting: false,
            tsdbEnabled: false,
            metaOnly: true,
        );
        $this->assertTrue($settled['ports_ok']);
        $this->assertSame([], $settled['port_updates']);
    }

    public function testOverlappingGroupLeasesEnforceExclusivityAndAllowDisjointWorkers(): void
    {
        $clock = new class
        {
            public int $nowMs = 1_750_000_000_000;
            /** @var array<string, string> */
            public array $store = [];
            /** @var array<int, list<string>> */
            public array $rrdWritersByDev = [];
            /** @var array<int, list<string>> */
            public array $sqlWritersByDev = [];

            public function reset(): void
            {
                $this->store = [];
                $this->rrdWritersByDev = [];
                $this->sqlWritersByDev = [];
            }
        };

        Sinks::setTestLeaseHandler(
            static fn (Config $c, array $groups, string $token, int $ttl, bool $renew): array => Sinks::evaluateGroupLeaseInMemory($clock->store, $groups, $token, $ttl * 1000, $clock->nowMs, $renew),
            static function (Config $c, array $groups, string $token) use ($clock): void {
                Sinks::releaseGroupLeaseInMemory($clock->store, $token);
            },
        );

        $makeCfg = static fn (string $groupsToml): Config => Config::fromToml(
            "[general]\npoller_groups = {$groupsToml}\nrequire_lease = true\n"
            . "[database]\nwrite_back_enabled = true\n"
            . "[redis]\nenabled = true\n"
            . "[rrdcached]\nenabled = true\n"
        );

        $runWorker = static function (string $name, Config $cfg) use ($clock): array {
            $state = ['lease_token' => $name];

            return FastPollerRunner::executeCycle($cfg, $state, [
                'load_inventory' => static function (array $groups): array {
                    $all = [
                        1 => ['device_id' => 1, 'poller_group' => 1, 'ports' => [], 'sensors' => []],
                        2 => ['device_id' => 2, 'poller_group' => 2, 'ports' => [], 'sensors' => []],
                        3 => ['device_id' => 3, 'poller_group' => 3, 'ports' => [], 'sensors' => []],
                        4 => ['device_id' => 4, 'poller_group' => 4, 'ports' => [], 'sensors' => []],
                    ];

                    return $groups === []
                        ? $all
                        : array_filter($all, static fn (array $d): bool => in_array($d['poller_group'], $groups, true));
                },
                'poll_all' => static fn (array $devices): array => [
                    'ok_devices' => count($devices),
                    'partial_devices' => 0,
                    'err_devices' => 0,
                    'attempted_devices' => count($devices),
                    'skipped_devices' => 0,
                    'succeeded_modules' => count($devices),
                    'ports_polled' => 0,
                    'processors_polled' => count($devices),
                    'mempools_polled' => 0,
                    'snmp_packets' => count($devices),
                    'snmp_retries' => 0,
                    'port_updates' => [],
                    'port_counters' => [],
                    'proc_updates' => array_values(array_map(static fn (array $d): array => ['device_id' => $d['device_id'], 'id' => $d['device_id'], 'usage' => 10], $devices)),
                    'mem_updates' => [],
                    'rrd_items' => array_values(array_map(static fn (array $d): array => ['line' => "UPDATE d{$d['device_id']}.rrd N:10", 'device_id' => $d['device_id'], 'module' => 'processors'], $devices)),
                    'tsdb_lines' => [],
                    'redis_states' => [],
                    'ts' => 1_750_000_000,
                ],
                'write_rrd' => static function (Config $c, array $items) use ($clock, $name): array {
                    foreach ($items as $it) {
                        $clock->rrdWritersByDev[$it['device_id']][] = $name;
                    }

                    return ['written' => count($items), 'failed_modules' => [], 'unattributed_errors' => 0];
                },
                'flush_db' => static function (array $pu, array $pru) use ($clock, $name): int {
                    foreach ($pru as $r) {
                        $clock->sqlWritersByDev[$r['device_id']][] = $name;
                    }

                    return count($pru);
                },
                'write_redis' => static fn (): int => 1,
            ]);
        };

        // 1. Overlapping groups [1, 2] vs [2, 3]: only workerA reaches shared device 2
        $resA = $runWorker('workerA', $makeCfg('[1, 2]'));
        $resB = $runWorker('workerB', $makeCfg('[2, 3]'));
        $this->assertTrue($resA['ok']);
        $this->assertSame('acquired', $resA['lease_status']);
        $this->assertSame('standby', $resB['lease_status']);
        $this->assertSame(0, $resB['snmp_packets']);
        $this->assertSame(['workerA'], $clock->rrdWritersByDev[2]);
        $this->assertSame(['workerA'], $clock->sqlWritersByDev[2]);

        // 2. All-groups [] collides with active [1, 2]
        $resAll = $runWorker('workerAll', $makeCfg('[]'));
        $this->assertSame('standby', $resAll['lease_status']);
        $this->assertSame(0, $resAll['snmp_packets']);
        $this->assertSame(['workerA'], $clock->rrdWritersByDev[2]);

        // 3. Disjoint [3, 4] coexists cleanly with [1, 2]
        $resC = $runWorker('workerC', $makeCfg('[3, 4]'));
        $this->assertTrue($resC['ok']);
        $this->assertSame('acquired', $resC['lease_status']);
        $this->assertSame(['workerC'], $clock->rrdWritersByDev[3]);
        $this->assertSame(['workerC'], $clock->sqlWritersByDev[4]);

        // 4. Reverse: all-groups [] acquires after release, then explicit [2] must stand by
        $clock->reset();
        $resAll2 = $runWorker('workerAll2', $makeCfg('[]'));
        $resExplicit = $runWorker('worker2', $makeCfg('[2]'));
        $this->assertSame('acquired', $resAll2['lease_status']);
        $this->assertSame('standby', $resExplicit['lease_status']);
        $this->assertSame(['workerAll2'], $clock->rrdWritersByDev[2]);
        $this->assertSame(['workerAll2'], $clock->sqlWritersByDev[2]);
    }

    public function testMidCycleLeaseExpiryAbortsWorkerAAndDistributedModeRequiresRedis(): void
    {
        $sim = new class
        {
            public int $nowMs = 1_750_000_000_000;
            /** @var array<string, string> */
            public array $store = [];
            /** @var list<string> */
            public array $sqlCommits = [];
            /** @var list<string> */
            public array $redisWrites = [];
            public int $redisInvalidations = 0;
            /** @var array<string, mixed>|null */
            public ?array $resB;
            public bool $pollCalled = false;
        };
        $sim->resB = null;

        Sinks::setTestLeaseHandler(
            static fn (Config $c, array $groups, string $token, int $ttl, bool $renew): array => Sinks::evaluateGroupLeaseInMemory($sim->store, $groups, $token, $ttl * 1000, $sim->nowMs, $renew),
            static function (Config $c, array $groups, string $token) use ($sim): void {
                Sinks::releaseGroupLeaseInMemory($sim->store, $token);
            },
        );

        $cfg = Config::fromToml(
            "[general]\npoller_groups = [2]\nrequire_lease = true\n"
            . "[polling]\nsnmp_interval_secs = 60\n"
            . "[database]\nwrite_back_enabled = true\n"
            . "[redis]\nenabled = true\n"
            . "[rrdcached]\nenabled = true\n"
        );

        $pollResult = static fn (string $oper, int $ts): array => [
            'ok_devices' => 1,
            'partial_devices' => 0,
            'err_devices' => 0,
            'attempted_devices' => 1,
            'skipped_devices' => 0,
            'succeeded_modules' => 1,
            'ports_polled' => 1,
            'processors_polled' => 0,
            'mempools_polled' => 0,
            'snmp_packets' => 2,
            'snmp_retries' => 0,
            'port_updates' => [['device_id' => 1, 'port_id' => 10, 'oper' => $oper, 'admin' => 'up', 'speed' => 1_000_000_000, 'alias' => 'A', 'sample_ts' => $ts]],
            'port_counters' => [],
            'proc_updates' => [],
            'mem_updates' => [],
            'rrd_items' => [['line' => "UPDATE sw/port-id10.rrd {$ts}:1:2:U:U:U:U:U:U:U:U:U:U:U:U:U", 'device_id' => 1, 'module' => 'ports']],
            'tsdb_lines' => [],
            'redis_states' => [['device_id' => 1, 'ts' => $ts, 'ports_ok' => true]],
            'ts' => $ts,
        ];

        $stateA = ['lease_token' => 'workerA'];
        $stateB = ['lease_token' => 'workerB'];

        $resA = FastPollerRunner::executeCycle($cfg, $stateA, [
            'load_inventory' => static fn (): array => [1 => ['device_id' => 1, 'ports' => [], 'sensors' => []]],
            'poll_all' => static fn (): array => $pollResult('down', 1_750_000_000),
            'write_rrd' => static fn (): array => ['written' => 1, 'failed_modules' => [], 'unattributed_errors' => 0],
            // Pause Worker A right after RRD ack, expire its lease, and let Worker B take over and commit newer state
            'after_rrd' => static function () use ($cfg, &$stateB, $sim, $pollResult): void {
                $sim->nowMs += 130_000;
                $sim->resB = FastPollerRunner::executeCycle($cfg, $stateB, [
                    'load_inventory' => static fn (): array => [1 => ['device_id' => 1, 'ports' => [], 'sensors' => []]],
                    'poll_all' => static fn (): array => $pollResult('up', 1_750_000_130),
                    'write_rrd' => static fn (): array => ['written' => 1, 'failed_modules' => [], 'unattributed_errors' => 0],
                    'flush_db' => static function (array $pu, array $pru, array $mu, int $bs, array $su, bool $ev, array $stu, array $bu, int $fence) use ($sim): int {
                        $sim->sqlCommits[] = "B:fence={$fence}:oper={$pu[0]['oper']}";

                        return 1;
                    },
                    'write_redis' => static function (Config $c, array $states) use ($sim): int {
                        $sim->redisWrites[] = 'B:ts=' . $states[0]['ts'];

                        return 1;
                    },
                ]);
            },
            'flush_db' => static function (array $pu) use ($sim): int {
                $sim->sqlCommits[] = 'A:' . $pu[0]['oper'];

                return 1;
            },
            'write_redis' => static function () use ($sim): int {
                $sim->redisWrites[] = 'A';

                return 1;
            },
            'invalidate_redis' => static function () use ($sim): int {
                $sim->redisInvalidations++;

                return 1;
            },
        ]);

        $this->assertIsArray($sim->resB);
        $this->assertTrue($sim->resB['ok']);
        $this->assertSame(2, $sim->resB['fence_epoch']);
        $this->assertFalse($resA['ok']);
        $this->assertSame('lease_lost', $resA['lease_status']);
        $this->assertSame(0, $resA['db_written']);
        $this->assertSame(0, $resA['redis_written']);
        $this->assertSame(['B:fence=2:oper=up'], $sim->sqlCommits);
        $this->assertSame(['B:ts=1750000130'], $sim->redisWrites);
        $this->assertSame(0, $sim->redisInvalidations);

        // Distributed write mode without Redis MUST fail closed instead of skipping lease acquisition
        $noRedisCfg = Config::fromToml(
            "[general]\npoller_groups = [2]\nrequire_lease = true\n"
            . "[database]\nwrite_back_enabled = true\n"
            . "[redis]\nenabled = false\n"
            . "[rrdcached]\nenabled = true\n"
        );
        $stateNoRedis = ['lease_token' => 'workerNoRedis'];
        $resNoRedis = FastPollerRunner::executeCycle($noRedisCfg, $stateNoRedis, [
            'load_inventory' => static fn (): array => [],
            'poll_all' => static function () use ($sim): array {
                $sim->pollCalled = true;

                return [];
            },
        ]);
        $this->assertFalse($resNoRedis['ok']);
        $this->assertSame('error', $resNoRedis['lease_status']);
        $this->assertFalse($sim->pollCalled);
    }

    public function testStandbyContentionRedisErrorAndExplicitDryRunAreDistinguished(): void
    {
        $writeCfg = Config::fromToml(
            "[general]\npoller_groups = [1]\nrequire_lease = true\n"
            . "[database]\nwrite_back_enabled = true\n"
            . "[redis]\nenabled = true\nurl = \"redis://127.0.0.1:1/0\"\n"
            . "[rrdcached]\nenabled = true\n"
        );

        // 1. Real unreachable Redis server returns LEASE_ERROR (not contention) and fails cycle without polling SNMP
        Sinks::setTestLeaseHandler(null);
        $realErr = Sinks::acquireGroupLeaseDetailed($writeCfg, [1], 'tok-err', 60);
        $this->assertSame(Sinks::LEASE_ERROR, $realErr['status']);

        $tracker = new class
        {
            public int $pollCalls = 0;
        };
        $stateErr = ['lease_token' => 'tok-err'];
        $resErr = FastPollerRunner::executeCycle($writeCfg, $stateErr, [
            'load_inventory' => static fn (): array => [],
            'poll_all' => static function () use ($tracker): array {
                $tracker->pollCalls++;

                return [];
            },
        ]);
        $this->assertFalse($resErr['ok']);
        $this->assertSame('error', $resErr['lease_status']);
        $this->assertSame(0, $tracker->pollCalls);

        // 2. Genuine contention returns standby and skips SNMP network collection
        Sinks::setTestLeaseHandler(
            static fn (): array => ['status' => Sinks::LEASE_CONTENDED, 'fence' => 0]
        );
        $stateStandby = ['lease_token' => 'tok-standby'];
        $resStandby = FastPollerRunner::executeCycle($writeCfg, $stateStandby, [
            'load_inventory' => static fn (): array => [],
            'poll_all' => static function () use ($tracker): array {
                $tracker->pollCalls++;

                return [];
            },
        ]);
        $this->assertTrue($resStandby['ok']);
        $this->assertSame('standby', $resStandby['lease_status']);
        $this->assertSame(0, $tracker->pollCalls);

        // 3. Explicit --dry-run runs SNMP observe-only without persistence
        $dryCfg = Config::fromToml(
            "[general]\npoller_groups = [1]\ndry_run = true\n"
            . "[database]\nwrite_back_enabled = true\n"
            . "[redis]\nenabled = true\n"
            . "[rrdcached]\nenabled = true\n"
        );
        $stateDry = ['lease_token' => 'tok-dry'];
        $resDry = FastPollerRunner::executeCycle($dryCfg, $stateDry, [
            'load_inventory' => static fn (): array => [1 => ['device_id' => 1, 'ports' => [], 'sensors' => []]],
            'poll_all' => static function () use ($tracker): array {
                $tracker->pollCalls++;

                return [
                    'ok_devices' => 1,
                    'partial_devices' => 0,
                    'err_devices' => 0,
                    'attempted_devices' => 1,
                    'skipped_devices' => 0,
                    'succeeded_modules' => 1,
                    'ports_polled' => 0,
                    'processors_polled' => 1,
                    'mempools_polled' => 0,
                    'snmp_packets' => 1,
                    'snmp_retries' => 0,
                    'port_updates' => [],
                    'port_counters' => [],
                    'proc_updates' => [],
                    'mem_updates' => [],
                    'rrd_items' => [],
                    'tsdb_lines' => [],
                    'redis_states' => [],
                    'ts' => 1_750_000_000,
                ];
            },
        ]);
        $this->assertTrue($resDry['ok']);
        $this->assertSame('dry_run', $resDry['lease_status']);
        $this->assertSame(1, $tracker->pollCalls);
        $this->assertSame(0, $resDry['db_written']);
        $this->assertSame(0, $resDry['rrd_written']);
        $this->assertSame(0, $resDry['redis_written']);

        // 4. evaluateCycleSuccess rejects error/lease_lost/config_error and any SQL fence/freshness rejections explicitly
        $okPoll = ['attempted_devices' => 1, 'succeeded_modules' => 1];
        $this->assertFalse(FastPollerRunner::evaluateCycleSuccess($okPoll, false, true, true, true, true, true, [], true, 'error'));
        $this->assertFalse(FastPollerRunner::evaluateCycleSuccess($okPoll, false, true, true, true, true, true, [], true, 'lease_lost'));
        $this->assertFalse(FastPollerRunner::evaluateCycleSuccess($okPoll, false, true, true, true, true, true, [], true, 'config_error'));
        $this->assertFalse(FastPollerRunner::evaluateCycleSuccess($okPoll, false, true, true, true, true, true, [], true, 'acquired', 1));

        // 5. In-memory lease helper faithfully drops __fence on whole-hash PEXPIRE (matching real Redis)
        $expStore = [];
        $l1 = Sinks::evaluateGroupLeaseInMemory($expStore, [1], 'tokA', 120_000, 0);
        $this->assertSame(1, $l1['fence']);
        $l2 = Sinks::evaluateGroupLeaseInMemory($expStore, [1], 'tokB', 120_000, 121_000);
        $this->assertSame(2, $l2['fence']);
        Sinks::releaseGroupLeaseInMemory($expStore, 'tokB');
        $l3 = Sinks::evaluateGroupLeaseInMemory($expStore, [1], 'tokC', 120_000, 302_000);
        $this->assertSame(1, $l3['fence']);
    }

    public function testFormatPortSamplesIgnoresRfc2863IfSpeedOverflowSentinel(): void
    {
        // RFC 2863 Gauge32 max (4294967295) means speed overflows 32 bits and must defer to ifHighSpeed,
        // not trigger a false RRD speed-upgrade deferral when ifHighSpeed and stored ifSpeed are 0.
        $inv = [
            40000020 => [
                'port_id' => 9001,
                'ifName' => '0/20',
                'ifDescr' => '0/20',
                'ifAlias' => 'LAG',
                'ifOperStatus' => 'up',
                'ifOperStatus_prev' => 'up',
                'ifAdminStatus' => 'up',
                'ifAdminStatus_prev' => 'up',
                'ifSpeed' => 0,
                'ifSpeed_prev' => 0,
            ],
        ];
        $portData = [
            40000020 => [
                '.1.3.6.1.2.1.2.2.1.7' => 1,
                '.1.3.6.1.2.1.2.2.1.8' => 1,
                '.1.3.6.1.2.1.31.1.1.1.15' => 0,
                '.1.3.6.1.2.1.2.2.1.5' => 4294967295,
                '.1.3.6.1.2.1.31.1.1.1.6' => '123456',
                '.1.3.6.1.2.1.31.1.1.1.10' => '654321',
            ],
        ];

        $res = AsyncSnmpPoller::formatPortSamples(
            deviceId: 42,
            hostname: 'switch.example',
            portsInventory: $inv,
            portData: $portData,
            devTs: 1_750_000_000,
            rrdEnabled: true,
            rrdActive: true,
            rrdDir: sys_get_temp_dir(),
            rrdOnlyExisting: false,
            tsdbEnabled: false,
            metaOnly: true,
            narrowCountersChecked: true,
        );

        $this->assertTrue($res['ports_ok']);
        $this->assertFalse($res['needs_php_tune']);
        $this->assertSame(1, $res['complete_ports']);
    }

    public function testFormatPortSamplesRecordsStatusOfPortsWithoutCounters(): void
    {
        $port = [
            'ifAlias' => '',
            'ifOperStatus' => 'up',
            'ifOperStatus_prev' => 'up',
            'ifAdminStatus' => 'up',
            'ifAdminStatus_prev' => 'up',
            'ifSpeed' => 1_000_000_000,
            'ifSpeed_prev' => 1_000_000_000,
        ];
        $samples = fn (bool $narrowCountersChecked): array => AsyncSnmpPoller::formatPortSamples(
            deviceId: 42,
            hostname: 'switch.example',
            portsInventory: [
                1 => ['port_id' => 101, 'ifName' => 'Stack1', 'ifDescr' => 'Stack1'] + $port,
                2 => ['port_id' => 102, 'ifName' => 'Gi1/0/1', 'ifDescr' => 'Gi1/0/1'] + $port,
            ],
            portData: [
                1 => [
                    '.1.3.6.1.2.1.2.2.1.7' => 1,
                    '.1.3.6.1.2.1.2.2.1.8' => 2,
                    '.1.3.6.1.2.1.31.1.1.1.15' => 10000,
                ],
                2 => [
                    '.1.3.6.1.2.1.2.2.1.7' => 1,
                    '.1.3.6.1.2.1.2.2.1.8' => 1,
                    '.1.3.6.1.2.1.31.1.1.1.15' => 1000,
                    '.1.3.6.1.2.1.31.1.1.1.6' => '123456',
                    '.1.3.6.1.2.1.31.1.1.1.10' => '654321',
                ],
            ],
            devTs: 1_750_000_000,
            rrdEnabled: true,
            rrdActive: true,
            rrdDir: sys_get_temp_dir(),
            rrdOnlyExisting: false,
            tsdbEnabled: true,
            metaOnly: true,
            narrowCountersChecked: $narrowCountersChecked,
        );

        $res = $samples(true);
        $this->assertTrue($res['ports_ok']);
        $this->assertSame([101], array_column($res['port_updates'], 'port_id'));
        $this->assertSame('down', $res['port_updates'][0]['oper']);
        $this->assertSame(10_000_000_000, $res['port_updates'][0]['speed']);

        // no counters are recorded for it
        $this->assertSame(1, $res['complete_ports']);
        $this->assertSame([102], array_column($res['port_counters'], 'port_id'));
        $this->assertCount(1, $res['rrd_lines']);
        $this->assertCount(1, $res['tsdb_lines']);

        // PHP polls the device when the 32-bit counters were not checked yet
        $this->assertFalse($samples(false)['ports_ok']);
    }
}
