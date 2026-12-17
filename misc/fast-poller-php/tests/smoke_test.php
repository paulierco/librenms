<?php

declare(strict_types=1);

require_once __DIR__ . '/../src/Config.php';
require_once __DIR__ . '/../src/Ber.php';
require_once __DIR__ . '/../src/SnmpV3.php';
require_once __DIR__ . '/../src/Db.php';
require_once __DIR__ . '/../src/Sinks.php';

use FastPollerPhp\Ber;
use FastPollerPhp\Config;
use FastPollerPhp\Db;
use FastPollerPhp\Sinks;
use FastPollerPhp\SnmpV3;

// 1. TOML parser test
$toml = Config::parseToml("[general]\nsnmp_concurrency = 256\npoller_groups = [1, 2]\ndry_run = false\n[database]\nurl = \"mysql://u:p@127.0.0.1/db\" # inline comment\n");
assert($toml['general']['snmp_concurrency'] === 256);
assert($toml['general']['poller_groups'] === [1, 2]);
assert($toml['general']['dry_run'] === false);
assert($toml['database']['url'] === 'mysql://u:p@127.0.0.1/db');

// 2. BER OID & PDU round-trip
$pdu = Ber::buildGetBulkPdu(4242, 10, ['.1.3.6.1.2.1.31.1.1.1.6']);
$pkt = Ber::wrapV2c('public', $pdu);
$outer = Ber::decTlv($pkt, 0, strlen($pkt));
assert($outer !== null && $outer[0] === Ber::TAG_SEQ);
$ver = Ber::decTlv($pkt, $outer[1], $outer[1] + $outer[2]);
$comm = Ber::decTlv($pkt, $ver[3], $outer[1] + $outer[2]);
$parsed = Ber::parsePdu($pkt, $comm[3], $outer[1] + $outer[2]);
assert($parsed !== null && $parsed['req_id'] === 4242 && $parsed['err_status'] === 0 && $parsed['err_index'] === 10);
assert($parsed['varbinds'][0][0] === '.1.3.6.1.2.1.31.1.1.1.6');

// 2b. BER nonzero err_status response decoding (Finding C regression)
$errBody = Ber::encInt(9001) . Ber::encInt(2) . Ber::encInt(1) . chr(Ber::TAG_SEQ) . "\x00";
$errPdu = "\xa2" . Ber::encLen(strlen($errBody)) . $errBody;
$parsedErr = Ber::parsePdu($errPdu, 0, strlen($errPdu));
assert($parsedErr !== null && array_key_exists('err_status', $parsedErr) && $parsedErr['err_status'] === 2);

// 3. SNMPv3 key localization + AES-128-CFB round-trip
$ku = SnmpV3::passwordToKu('AuthPass123456', 'sha256');
assert(strlen($ku) === 32);
$creds = [
    'username' => 'benchv3',
    'auth_level' => 'authPriv',
    'auth_algo' => 'SHA-256',
    'auth_pass' => 'AuthPass123456',
    'priv_algo' => 'AES',
    'priv_pass' => 'PrivPass123456',
    'context_name' => '',
];
$eng = ['engine_id' => hex2bin('80001f880462656e63683031'), 'boots' => 1, 'time' => 500, 'synced_at' => microtime(true)];
$v3pkt = SnmpV3::buildAuthenticated(777, Ber::buildGetPdu(777, ['.1.3.6.1.2.1.1.5.0']), $creds, $eng);
$o3 = Ber::decTlv($v3pkt, 0, strlen($v3pkt));
$v3ver = Ber::decTlv($v3pkt, $o3[1], $o3[1] + $o3[2]);
$p3 = SnmpV3::parseResponse($v3pkt, $v3ver[3], $o3[1] + $o3[2], $creds);
assert($p3 !== null && $p3['msg_id'] === 777 && $p3['pdu']['varbinds'][0][0] === '.1.3.6.1.2.1.1.5.0');

// 4. Laravel APP_KEY secret decryption round-trip
$keyRaw = random_bytes(32);
$iv = random_bytes(16);
$plain = serialize(json_encode(['community' => 'secret_comm']));
$cipher = openssl_encrypt($plain, 'aes-256-cbc', $keyRaw, OPENSSL_RAW_DATA, $iv);
$ivB64 = base64_encode($iv);
$valB64 = base64_encode($cipher);
$mac = hash_hmac('sha256', $ivB64 . $valB64, $keyRaw);
$payload = base64_encode(json_encode(['iv' => $ivB64, 'value' => $valB64, 'mac' => $mac]));
$dec = Db::decryptLaravelSecret($payload, $keyRaw);
assert($dec !== null && $dec['community'] === 'secret_comm');

// 5. InfluxDB/VictoriaMetrics tag escaping
assert(Sinks::escapeTag('') === '_blank_');
assert(Sinks::escapeTag('Gi 0/1=a,b') === 'Gi\\ 0/1\\=a\\,b');

echo "FAST_POLLER_PHP_SMOKE_OK\n";
