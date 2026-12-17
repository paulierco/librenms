<?php

declare(strict_types=1);

namespace LibreNMS\Tests\Unit;

use LibreNMS\FastPoller\Ber;
use LibreNMS\FastPoller\Config;
use LibreNMS\FastPoller\Db;
use LibreNMS\FastPoller\HotPathEngine;
use LibreNMS\FastPoller\Sinks;
use LibreNMS\FastPoller\SnmpV3;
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
}
