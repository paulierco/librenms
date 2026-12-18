<?php

declare(strict_types=1);

namespace LibreNMS\FastEvents;

use App\Models\Device;
use Illuminate\Support\Facades\Crypt;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Redis;
use Illuminate\Support\Facades\Schema;
use LibreNMS\Enum\PollingMethodType;
use LibreNMS\Enum\SecretType;
use LibreNMS\Polling\ModuleThrottle;

/**
 * Non-blocking pure-PHP UDP syslog + SNMPv2c trap receiver with batched DB inserts
 * and immediate targeted-poll triggers (both Redis metadata and ModuleThrottle refresh).
 */
final class AsyncEventReceiver
{
    private const int MAX_PACKETS_PER_TICK = 512;

    private static bool $running = true;

    /** @var array<string, int> */
    private array $ipToDeviceId = [];

    /** @var array<int, string> */
    private array $deviceCommunity = [];

    private float $lastDeviceMapRefresh = 0.0;

    public function run(
        string $bindAddr = '0.0.0.0',
        int $syslogPort = 5514,
        int $trapPort = 5162,
        int $flushIntervalMs = 1000,
        string $redisPrefix = 'librenms:fastevents',
    ): int {
        self::$running = true;
        if (function_exists('pcntl_async_signals') && function_exists('pcntl_signal')) {
            pcntl_async_signals(true);
            $stop = static function (): void {
                self::$running = false;
            };
            pcntl_signal(SIGTERM, $stop);
            pcntl_signal(SIGINT, $stop);
        }

        $syslogSock = $syslogPort > 0 ? $this->openUdpSocket($bindAddr, $syslogPort) : null;
        $trapSock = $trapPort > 0 ? $this->openUdpSocket($bindAddr, $trapPort) : null;

        $sockets = array_values(array_filter([$syslogSock, $trapSock], static fn (?\Socket $s): bool => $s instanceof \Socket));
        if ($sockets === []) {
            throw new \RuntimeException('No UDP sockets opened (specify --syslog-port and/or --trap-port)');
        }

        $this->refreshDeviceIpMap(true);
        $syslogBatch = [];
        $eventlogBatch = [];
        $pendingTriggers = [];
        $lastFlush = microtime(true);
        $flushSec = max(0.1, $flushIntervalMs / 1000.0);

        while (self::$running) {
            if ((microtime(true) - $this->lastDeviceMapRefresh) >= 60.0) {
                $this->refreshDeviceIpMap(false);
            }

            $read = $sockets;
            $w = null;
            $e = null;
            $ready = @socket_select($read, $w, $e, 0, 50_000);

            if ($ready !== false && $ready > 0) {
                foreach ($read as $sock) {
                    $sockPackets = 0;
                    while (self::$running && $sockPackets < self::MAX_PACKETS_PER_TICK) {
                        $buf = '';
                        $fromIp = '';
                        $fromPort = 0;
                        $n = @socket_recvfrom($sock, $buf, 8192, MSG_DONTWAIT, $fromIp, $fromPort);
                        if ($n === false || $n <= 0) {
                            break;
                        }
                        $sockPackets++;

                        $normalizedIp = self::normalizeIp($fromIp);
                        $deviceId = $this->ipToDeviceId[$normalizedIp] ?? null;
                        if ($deviceId === null) {
                            continue;
                        }

                        if ($sock === $syslogSock) {
                            $parsed = EventParser::parseSyslog($buf, $normalizedIp);
                            $syslogBatch[] = [
                                'device_id' => $deviceId,
                                'facility' => $parsed['facility_name'],
                                'priority' => $parsed['severity_name'],
                                'level' => $parsed['severity_name'],
                                'tag' => $parsed['tag'],
                                'timestamp' => date('Y-m-d H:i:s'),
                                'program' => $parsed['program'],
                                'msg' => $parsed['message'],
                            ];
                            foreach ($parsed['trigger_modules'] as $mod) {
                                $pendingTriggers[$deviceId][$mod] = true;
                            }
                        } elseif ($sock === $trapSock) {
                            $parsed = EventParser::parseSnmpTrap($buf, $normalizedIp);
                            if ($parsed !== null) {
                                $expectedCommunity = $this->deviceCommunity[$deviceId] ?? null;
                                if (! self::isValidTrapCommunity($expectedCommunity, $parsed['community'])) {
                                    continue;
                                }
                                $eventlogBatch[] = [
                                    'device_id' => $deviceId,
                                    'datetime' => date('Y-m-d H:i:s'),
                                    'message' => substr('SNMPv2c trap ' . $parsed['trap_oid'] . ' from ' . $normalizedIp, 0, 255),
                                    'type' => 'trap',
                                    'reference' => null,
                                    'username' => '',
                                    'severity' => 3,
                                ];
                                foreach ($parsed['trigger_modules'] as $mod) {
                                    $pendingTriggers[$deviceId][$mod] = true;
                                }
                            }
                        }

                        if (count($syslogBatch) >= 500 || count($eventlogBatch) >= 500) {
                            $this->flush($syslogBatch, $eventlogBatch, $pendingTriggers, $redisPrefix);
                            $syslogBatch = [];
                            $eventlogBatch = [];
                            $pendingTriggers = [];
                            $lastFlush = microtime(true);
                        }
                    }
                }
            }

            if ((microtime(true) - $lastFlush) >= $flushSec || count($syslogBatch) >= 500 || count($eventlogBatch) >= 500) {
                $this->flush($syslogBatch, $eventlogBatch, $pendingTriggers, $redisPrefix);
                $syslogBatch = [];
                $eventlogBatch = [];
                $pendingTriggers = [];
                $lastFlush = microtime(true);
            }
        }

        $this->flush($syslogBatch, $eventlogBatch, $pendingTriggers, $redisPrefix);

        foreach ($sockets as $sock) {
            socket_close($sock);
        }

        return 0;
    }

    private function openUdpSocket(string $bindAddr, int $port): \Socket
    {
        $isV6 = filter_var($bindAddr, FILTER_VALIDATE_IP, FILTER_FLAG_IPV6) !== false;
        $domain = ($isV6 && defined('AF_INET6')) ? AF_INET6 : AF_INET;
        $sock = @socket_create($domain, SOCK_DGRAM, SOL_UDP);
        if ($sock === false) {
            throw new \RuntimeException("Unable to create UDP socket for {$bindAddr}:{$port}");
        }
        @socket_set_option($sock, SOL_SOCKET, SO_REUSEADDR, 1);
        @socket_set_option($sock, SOL_SOCKET, SO_RCVBUF, 8_388_608);
        if ($isV6 && $bindAddr === '::' && defined('IPPROTO_IPV6') && defined('IPV6_V6ONLY')) {
            @socket_set_option($sock, IPPROTO_IPV6, IPV6_V6ONLY, 0);
        }
        if (! @socket_bind($sock, $bindAddr, $port)) {
            socket_close($sock);
            throw new \RuntimeException("Unable to bind UDP socket {$bindAddr}:{$port}");
        }
        socket_set_nonblock($sock);

        return $sock;
    }

    private function refreshDeviceIpMap(bool $isInitial = false): void
    {
        $map = [];
        $communities = [];
        try {
            $devices = Device::query()
                ->where('disabled', 0)
                ->select(['device_id', 'hostname', 'ip', 'overwrite_ip'])
                ->get();

            foreach ($devices as $dev) {
                $did = (int) $dev->device_id;
                foreach ([(string) $dev->overwrite_ip, (string) $dev->ip, (string) $dev->hostname] as $candidate) {
                    $norm = self::normalizeIp($candidate);
                    if ($norm !== '') {
                        $map[$norm] = $did;
                    }
                }
            }

            // Load SNMP trap communities safely across both migrated (device_polling_methods/secrets) and legacy schemas
            try {
                if (Schema::hasTable('device_polling_methods') && Schema::hasTable('secrets')) {
                    $rows = DB::table('device_polling_methods as dpm')
                        ->join('devices as d', 'd.device_id', '=', 'dpm.device_id')
                        ->join('secrets as s', 's.id', '=', 'dpm.secret_id')
                        ->where('d.disabled', 0)
                        ->where('dpm.method_type', PollingMethodType::Snmp->value)
                        ->where('dpm.enabled', 1)
                        ->where('s.secret_type', SecretType::SnmpCommunity->value)
                        ->select(['dpm.device_id', 's.data'])
                        ->get();
                    foreach ($rows as $row) {
                        $did = (int) $row->device_id;
                        $rawSecret = (string) ($row->data ?? '');
                        if ($rawSecret === '') {
                            continue;
                        }
                        $community = self::decryptCommunitySecret($rawSecret);
                        if ($community !== null && $community !== '') {
                            $communities[$did] = $community;
                        }
                    }
                } elseif (Schema::hasColumn('devices', 'community')) {
                    foreach (DB::table('devices')->where('disabled', 0)->select(['device_id', 'community'])->cursor() as $row) {
                        $comm = (string) ($row->community ?? '');
                        if ($comm !== '') {
                            $communities[(int) $row->device_id] = $comm;
                        }
                    }
                }
            } catch (\Throwable $commErr) {
                fwrite(STDERR, 'WARN fast-events community credential load failed: ' . $commErr->getMessage() . "\n");
            }

            // Map secondary/loopback interface IPs (syslog/trap source IPs often differ from management IP)
            // Skip non-routable loopback/link-local/unspecified/multicast addresses that collide across devices
            foreach (DB::table('ipv4_addresses')
                ->join('ports', 'ipv4_addresses.port_id', '=', 'ports.port_id')
                ->join('devices', 'ports.device_id', '=', 'devices.device_id')
                ->where('devices.disabled', 0)
                ->select(['devices.device_id', 'ipv4_addresses.ipv4_address'])
                ->cursor() as $row) {
                $norm = self::normalizeIp((string) $row->ipv4_address);
                if ($norm !== '' && self::isUsableSecondaryIp($norm) && ! isset($map[$norm])) {
                    $map[$norm] = (int) $row->device_id;
                }
            }

            foreach (DB::table('ipv6_addresses')
                ->join('ports', 'ipv6_addresses.port_id', '=', 'ports.port_id')
                ->join('devices', 'ports.device_id', '=', 'devices.device_id')
                ->where('devices.disabled', 0)
                ->select(['devices.device_id', 'ipv6_addresses.ipv6_address'])
                ->cursor() as $row) {
                $norm = self::normalizeIp((string) $row->ipv6_address);
                if ($norm !== '' && self::isUsableSecondaryIp($norm) && ! isset($map[$norm])) {
                    $map[$norm] = (int) $row->device_id;
                }
            }

            $this->ipToDeviceId = $map;
            $this->deviceCommunity = $communities;
        } catch (\Throwable $throwable) {
            fwrite(STDERR, 'WARN fast-events device IP map refresh failed: ' . $throwable->getMessage() . "\n");
            if ($isInitial) {
                throw new \RuntimeException('Failed to initialize fast-events device IP map: ' . $throwable->getMessage(), 0, $throwable);
            }
        }
        $this->lastDeviceMapRefresh = microtime(true);
    }

    /**
     * @param  list<array<string, mixed>>  $syslogBatch
     * @param  list<array<string, mixed>>  $eventlogBatch
     * @param  array<int, array<string, bool>>  $pendingTriggers
     */
    private function flush(array $syslogBatch, array $eventlogBatch, array $pendingTriggers, string $redisPrefix): void
    {
        if ($syslogBatch !== []) {
            try {
                foreach (array_chunk($syslogBatch, 250) as $chunk) {
                    DB::table('syslog')->insert($chunk);
                }
            } catch (\Throwable $e) {
                fwrite(STDERR, 'WARN fast-events syslog batch insert failed: ' . $e->getMessage() . "\n");
            }
        }

        if ($eventlogBatch !== []) {
            try {
                foreach (array_chunk($eventlogBatch, 250) as $chunk) {
                    DB::table('eventlog')->insert($chunk);
                }
            } catch (\Throwable $e) {
                fwrite(STDERR, 'WARN fast-events eventlog batch insert failed: ' . $e->getMessage() . "\n");
            }
        }

        if ($pendingTriggers !== []) {
            $nowTs = (string) time();
            $prefix = trim($redisPrefix, ':');
            if ($prefix === '') {
                $prefix = 'librenms:fastevents';
            }
            $throttleEnabled = ModuleThrottle::isEnabled();
            try {
                $redis = Redis::connection();
                $rawClient = method_exists($redis, 'client') ? $redis->client() : null;

                foreach ($pendingTriggers as $deviceId => $mods) {
                    $key = "{$prefix}:trigger:{$deviceId}";
                    $mergedMods = array_keys($mods);

                    // Merge with any unexpired pending modules so bursts don't overwrite prior triggers
                    $existingRaw = self::rawHget($redis, $rawClient, $key, 'modules');
                    if (is_string($existingRaw) && $existingRaw !== '') {
                        $mergedMods = array_values(array_unique(array_merge(
                            array_filter(explode(',', $existingRaw), static fn (string $m): bool => $m !== ''),
                            $mergedMods
                        )));
                    }

                    self::rawHsetAndExpire($redis, $rawClient, $key, [
                        'ts' => $nowTs,
                        'modules' => implode(',', $mergedMods),
                    ], 300);

                    if ($throttleEnabled) {
                        ModuleThrottle::triggerDeviceRefresh($deviceId);
                    }
                }
            } catch (\Throwable $e) {
                fwrite(STDERR, 'WARN fast-events Redis trigger publish failed: ' . $e->getMessage() . "\n");
            }
        }
    }

    /**
     * Fail-closed SNMPv2c trap community validation.
     * Devices without a configured SNMPv2c community (e.g. SNMPv3-only or failed secret load) reject traps.
     */
    public static function isValidTrapCommunity(?string $expectedCommunity, string $receivedCommunity): bool
    {
        if ($expectedCommunity === null || $expectedCommunity === '') {
            return false;
        }

        return hash_equals($expectedCommunity, $receivedCommunity);
    }

    /**
     * Decrypt a LibreNMS `secrets.data` payload (EncryptedSecret uses PHP-serialized `encrypt()`, with raw string fallback).
     */
    public static function decryptCommunitySecret(string $rawSecret): ?string
    {
        $decoded = null;
        try {
            $decrypted = Crypt::decrypt($rawSecret);
            if (is_string($decrypted)) {
                $decoded = json_decode($decrypted, true);
            } elseif (is_array($decrypted)) {
                $decoded = $decrypted;
            }
        } catch (\Throwable) {
            try {
                $decoded = json_decode(Crypt::decryptString($rawSecret), true);
            } catch (\Throwable) {
                return null;
            }
        }

        if (is_array($decoded) && isset($decoded['community']) && is_string($decoded['community']) && $decoded['community'] !== '') {
            return $decoded['community'];
        }

        return null;
    }

    /**
     * Exclude loopback, link-local, unspecified, and multicast interface IPs that collide across every device.
     */
    public static function isUsableSecondaryIp(string $normalizedIp): bool
    {
        $bin = @inet_pton($normalizedIp);
        if ($bin === false) {
            return false;
        }

        if (strlen($bin) === 4) {
            $b0 = ord($bin[0]);
            $b1 = ord($bin[1]);

            return $b0 !== 0
                && $b0 !== 127
                && ! ($b0 === 169 && $b1 === 254)
                && $b0 < 224;
        }

        if (strlen($bin) === 16) {
            if ($bin === str_repeat("\0", 16) || $bin === str_repeat("\0", 15) . "\x01") {
                return false;
            }
            $b0 = ord($bin[0]);
            $b1 = ord($bin[1]);
            if ($b0 === 0xFE && ($b1 & 0xC0) === 0x80) {
                return false;
            }

            return $b0 !== 0xFF;
        }

        return false;
    }

    private static function normalizeIp(string $raw): string
    {
        $clean = trim($raw, " \t\n\r\0\x0B[]");
        if ($clean === '') {
            return '';
        }
        if (str_starts_with(strtolower($clean), '::ffff:')) {
            $v4 = substr($clean, 7);
            if (filter_var($v4, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4) !== false) {
                return $v4;
            }
        }
        $bin = @inet_pton($clean);
        if ($bin === false) {
            return '';
        }

        return inet_ntop($bin) ?: '';
    }

    private static function rawHget(mixed $redis, mixed $rawClient, string $key, string $field): ?string
    {
        if (is_object($rawClient) && method_exists($rawClient, 'executeRaw')) {
            $val = $rawClient->executeRaw(['HGET', $key, $field]);

            return is_string($val) ? $val : null;
        }
        if (is_object($rawClient) && method_exists($rawClient, 'rawCommand')) {
            $val = is_a($rawClient, 'RedisCluster')
                ? $rawClient->rawcommand($key, 'HGET', $key, $field)
                : $rawClient->rawCommand('HGET', $key, $field);

            return is_string($val) ? $val : null;
        }
        $val = $redis->hGet($key, $field);

        return is_string($val) ? $val : null;
    }

    /**
     * @param  array<string, string>  $fields
     */
    private static function rawHsetAndExpire(mixed $redis, mixed $rawClient, string $key, array $fields, int $ttl): void
    {
        if (is_object($rawClient) && method_exists($rawClient, 'executeRaw')) {
            $args = ['HSET', $key];
            foreach ($fields as $f => $v) {
                $args[] = $f;
                $args[] = $v;
            }
            $rawClient->executeRaw($args);
            $rawClient->executeRaw(['EXPIRE', $key, (string) $ttl]);

            return;
        }
        if (is_object($rawClient) && method_exists($rawClient, 'rawCommand')) {
            $args = is_a($rawClient, 'RedisCluster') ? [$key, 'HSET', $key] : ['HSET', $key];
            foreach ($fields as $f => $v) {
                $args[] = $f;
                $args[] = $v;
            }
            $rawClient->rawCommand(...$args);
            if (is_a($rawClient, 'RedisCluster')) {
                $rawClient->rawcommand($key, 'EXPIRE', $key, (string) $ttl);
            } else {
                $rawClient->rawCommand('EXPIRE', $key, (string) $ttl);
            }

            return;
        }

        $redis->hMset($key, $fields);
        $redis->expire($key, $ttl);
    }
}
