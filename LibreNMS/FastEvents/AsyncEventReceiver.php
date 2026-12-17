<?php

declare(strict_types=1);

namespace LibreNMS\FastEvents;

use App\Models\Device;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Redis;

/**
 * Non-blocking pure-PHP UDP syslog + SNMPv2c trap receiver with batched DB inserts
 * and immediate Redis targeted-poll triggers.
 */
final class AsyncEventReceiver
{
    private static bool $running = true;

    /** @var array<string, int> */
    private array $ipToDeviceId = [];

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

        $this->refreshDeviceIpMap();
        $syslogBatch = [];
        $pendingTriggers = [];
        $lastFlush = microtime(true);
        $flushSec = max(0.1, $flushIntervalMs / 1000.0);

        while (self::$running) {
            if ((microtime(true) - $this->lastDeviceMapRefresh) >= 60.0) {
                $this->refreshDeviceIpMap();
            }

            $read = $sockets;
            $w = null;
            $e = null;
            $ready = @socket_select($read, $w, $e, 0, 50_000);

            if ($ready !== false && $ready > 0) {
                foreach ($read as $sock) {
                    while (true) {
                        $buf = '';
                        $fromIp = '';
                        $fromPort = 0;
                        $n = @socket_recvfrom($sock, $buf, 8192, MSG_DONTWAIT, $fromIp, $fromPort);
                        if ($n === false || $n <= 0) {
                            break;
                        }

                        $deviceId = $this->ipToDeviceId[$fromIp] ?? null;
                        if ($deviceId === null) {
                            continue;
                        }

                        if ($sock === $syslogSock) {
                            $parsed = EventParser::parseSyslog($buf, $fromIp);
                            $syslogBatch[] = [
                                'device_id' => $deviceId,
                                'facility' => (string) $parsed['facility'],
                                'priority' => (string) $parsed['severity'],
                                'level' => (string) $parsed['severity'],
                                'tag' => $parsed['program'],
                                'timestamp' => date('Y-m-d H:i:s'),
                                'program' => $parsed['program'],
                                'msg' => $parsed['message'],
                            ];
                            foreach ($parsed['trigger_modules'] as $mod) {
                                $pendingTriggers[$deviceId][$mod] = true;
                            }
                        } elseif ($sock === $trapSock) {
                            $parsed = EventParser::parseSnmpTrap($buf, $fromIp);
                            if ($parsed !== null) {
                                foreach ($parsed['trigger_modules'] as $mod) {
                                    $pendingTriggers[$deviceId][$mod] = true;
                                }
                            }
                        }
                    }
                }
            }

            if ((microtime(true) - $lastFlush) >= $flushSec || count($syslogBatch) >= 500) {
                $this->flush($syslogBatch, $pendingTriggers, $redisPrefix);
                $syslogBatch = [];
                $pendingTriggers = [];
                $lastFlush = microtime(true);
            }
        }

        $this->flush($syslogBatch, $pendingTriggers, $redisPrefix);

        foreach ($sockets as $sock) {
            socket_close($sock);
        }

        return 0;
    }

    private function openUdpSocket(string $bindAddr, int $port): \Socket
    {
        $sock = @socket_create(AF_INET, SOCK_DGRAM, SOL_UDP);
        if ($sock === false) {
            throw new \RuntimeException("Unable to create UDP socket for {$bindAddr}:{$port}");
        }
        @socket_set_option($sock, SOL_SOCKET, SO_REUSEADDR, 1);
        @socket_set_option($sock, SOL_SOCKET, SO_RCVBUF, 8_388_608);
        if (! @socket_bind($sock, $bindAddr, $port)) {
            socket_close($sock);
            throw new \RuntimeException("Unable to bind UDP socket {$bindAddr}:{$port}");
        }
        socket_set_nonblock($sock);

        return $sock;
    }

    private function refreshDeviceIpMap(): void
    {
        $map = [];
        try {
            $devices = Device::query()->where('disabled', 0)->select(['device_id', 'hostname', 'ip', 'overwrite_ip'])->get();
            foreach ($devices as $dev) {
                $did = (int) $dev->device_id;
                foreach ([(string) $dev->overwrite_ip, (string) $dev->ip, (string) $dev->hostname] as $candidate) {
                    $c = trim($candidate);
                    if ($c !== '' && filter_var($c, FILTER_VALIDATE_IP) !== false) {
                        $map[$c] = $did;
                    }
                }
            }
            $this->ipToDeviceId = $map;
        } catch (\Throwable) {
            // Keep previous device map on transient DB error
        }
        $this->lastDeviceMapRefresh = microtime(true);
    }

    /**
     * @param  list<array<string, mixed>>  $syslogBatch
     * @param  array<int, array<string, bool>>  $pendingTriggers
     */
    private function flush(array $syslogBatch, array $pendingTriggers, string $redisPrefix): void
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

        if ($pendingTriggers !== []) {
            $nowTs = (string) time();
            $prefix = rtrim($redisPrefix, ':');
            try {
                $redis = Redis::connection();
                foreach ($pendingTriggers as $deviceId => $mods) {
                    $key = "{$prefix}:trigger:{$deviceId}";
                    $redis->hSet($key, 'ts', $nowTs);
                    $redis->hSet($key, 'modules', implode(',', array_keys($mods)));
                    $redis->expire($key, 300);
                }
            } catch (\Throwable $e) {
                fwrite(STDERR, 'WARN fast-events Redis trigger publish failed: ' . $e->getMessage() . "\n");
            }
        }
    }
}
