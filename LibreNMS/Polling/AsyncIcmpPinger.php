<?php

declare(strict_types=1);

namespace LibreNMS\Polling;

/**
 * Pure-PHP high-frequency non-blocking SOCK_DGRAM ICMP Echo sweep engine (dual-stack IPv4 + IPv6).
 */
final class AsyncIcmpPinger
{
    public static function checksum(string $data): int
    {
        if ((strlen($data) & 1) === 1) {
            $data .= "\x00";
        }
        $sum = 0;
        foreach (unpack('n*', $data) ?: [] as $word) {
            $sum += (int) $word;
        }
        while ($sum > 0xFFFF) {
            $sum = ($sum & 0xFFFF) + ($sum >> 16);
        }

        return (~$sum) & 0xFFFF;
    }

    public static function buildEchoRequest(int $seq, int $deviceId, int $round, int $sweepNonce): string
    {
        $payload = pack('NNC', $sweepNonce, $deviceId, $round);
        $hdr = pack('CCnnn', 8, 0, 0, 0, $seq & 0xFFFF);
        $csum = self::checksum($hdr . $payload);

        return pack('CCnnn', 8, 0, $csum, 0, $seq & 0xFFFF) . $payload;
    }

    public static function buildEchoRequestV6(int $seq, int $deviceId, int $round, int $sweepNonce): string
    {
        $payload = pack('NNC', $sweepNonce, $deviceId, $round);

        // ICMPv6 Echo Request: type=128, code=0 (kernel computes pseudo-header checksum on SOCK_DGRAM)
        return pack('CCnnn', 128, 0, 0, 0, $seq & 0xFFFF) . $payload;
    }

    /**
     * Sweep all IPv4 and IPv6 targets concurrently over non-blocking SOCK_DGRAM ICMP/ICMPv6 sockets.
     *
     * @param  list<array{device_id:int, hostname:string, ip:string}>  $targets
     * @return list<array{device_id:int, hostname:string, ip:string, xmt:int, rcv:int, up:bool, min_ms:float, avg_ms:float, max_ms:float, jitter_ms:float, loss_pct:float}>
     */
    public function sweep(
        array $targets,
        int $count = 3,
        int $timeoutMs = 1000,
        int $interRoundDelayMs = 50,
        int $concurrency = 512,
        int $socketBufferBytes = 16_777_216,
    ): array {
        $count = max(1, $count);
        $timeoutSec = max(0.1, $timeoutMs / 1000.0);
        $interRoundUs = max(0, $interRoundDelayMs * 1000);
        $burst = min(512, max(64, $concurrency));

        $hasV4 = false;
        $hasV6 = false;
        foreach ($targets as $t) {
            if (filter_var($t['ip'], FILTER_VALIDATE_IP, FILTER_FLAG_IPV6) !== false) {
                $hasV6 = true;
            } else {
                $hasV4 = true;
            }
        }

        $sock4 = null;
        if ($hasV4) {
            $proto4 = getprotobyname('icmp');
            $s4 = @socket_create(AF_INET, SOCK_DGRAM, $proto4 !== false ? $proto4 : 1);
            if ($s4 === false) {
                throw new \RuntimeException('Unable to open SOCK_DGRAM ICMP socket (check net.ipv4.ping_group_range)');
            }
            @socket_set_option($s4, SOL_SOCKET, SO_RCVBUF, $socketBufferBytes);
            @socket_set_option($s4, SOL_SOCKET, SO_SNDBUF, $socketBufferBytes);
            socket_set_nonblock($s4);
            $sock4 = $s4;
        }

        $sock6 = null;
        if ($hasV6 && defined('AF_INET6')) {
            $proto6 = getprotobyname('ipv6-icmp');
            $s6 = @socket_create(AF_INET6, SOCK_DGRAM, $proto6 !== false ? $proto6 : 58);
            if ($s6 !== false) {
                @socket_set_option($s6, SOL_SOCKET, SO_RCVBUF, $socketBufferBytes);
                @socket_set_option($s6, SOL_SOCKET, SO_SNDBUF, $socketBufferBytes);
                socket_set_nonblock($s6);
                $sock6 = $s6;
            }
        }

        $activeSocks = array_values(array_filter([$sock4, $sock6], static fn (?\Socket $s): bool => $s instanceof \Socket));
        $sweepNonce = random_int(1, 0x7FFFFFFF);
        /** @var array<string, float> $sentAt */
        $sentAt = [];
        /** @var array<int, int> $sentPerDevice */
        $sentPerDevice = [];
        /** @var array<int, list<float>> $rtts */
        $rtts = [];

        $drain = static function () use ($sock4, $sock6, $sweepNonce, &$sentAt, &$rtts): int {
            $drained = 0;
            foreach ([[$sock4, 0], [$sock6, 129]] as [$sock, $replyType]) {
                if (! $sock instanceof \Socket) {
                    continue;
                }
                while (true) {
                    $buf = '';
                    $fromIp = '';
                    $fromPort = 0;
                    $n = @socket_recvfrom($sock, $buf, 2048, MSG_DONTWAIT, $fromIp, $fromPort);
                    if ($n === false || $n < 17) {
                        break;
                    }
                    $drained++;
                    if (ord($buf[0]) !== $replyType) {
                        continue;
                    }
                    $unp = unpack('Nnonce/Ndid/Cround', substr($buf, 8, 9));
                    if ($unp === false || $unp['nonce'] !== $sweepNonce) {
                        continue;
                    }
                    $did = (int) $unp['did'];
                    $key = $did . ':' . $unp['round'];
                    if (isset($sentAt[$key])) {
                        $rttMs = (microtime(true) - $sentAt[$key]) * 1000.0;
                        unset($sentAt[$key]);
                        $rtts[$did][] = max(0.01, $rttMs);
                    }
                }
            }

            return $drained;
        };

        $seq = 1;
        for ($round = 0; $round < $count; $round++) {
            $sentInBurst = 0;
            foreach ($targets as $t) {
                $did = $t['device_id'];
                $isV6 = filter_var($t['ip'], FILTER_VALIDATE_IP, FILTER_FLAG_IPV6) !== false;
                $sock = $isV6 ? $sock6 : $sock4;
                if (! $sock instanceof \Socket) {
                    continue;
                }
                $pkt = $isV6
                    ? self::buildEchoRequestV6($seq++, $did, $round, $sweepNonce)
                    : self::buildEchoRequest($seq++, $did, $round, $sweepNonce);
                $now = microtime(true);
                $ok = @socket_sendto($sock, $pkt, strlen($pkt), 0, $t['ip'], 0);
                if ($ok !== false) {
                    $sentAt["{$did}:{$round}"] = $now;
                    $sentPerDevice[$did] = ($sentPerDevice[$did] ?? 0) + 1;
                }
                $sentInBurst++;
                if ($sentInBurst >= $burst) {
                    $drain();
                    $sentInBurst = 0;
                }
            }
            $drain();
            if ($round + 1 < $count && $interRoundUs > 0 && $activeSocks !== []) {
                $waitUntil = microtime(true) + ($interRoundUs / 1_000_000.0);
                while (microtime(true) < $waitUntil && $sentAt !== []) {
                    $r = $activeSocks;
                    $w = null;
                    $e = null;
                    $remUs = (int) max(0, ($waitUntil - microtime(true)) * 1_000_000);
                    if (@socket_select($r, $w, $e, 0, min(5000, $remUs)) > 0) {
                        $drain();
                    }
                }
            }
        }

        $deadline = microtime(true) + $timeoutSec;
        while ($sentAt !== [] && $activeSocks !== [] && microtime(true) < $deadline) {
            $r = $activeSocks;
            $w = null;
            $e = null;
            $remUs = (int) max(0, ($deadline - microtime(true)) * 1_000_000);
            if (@socket_select($r, $w, $e, 0, min(5000, $remUs)) > 0) {
                $drain();
            }
        }

        foreach ($activeSocks as $sock) {
            socket_close($sock);
        }

        $results = [];
        foreach ($targets as $t) {
            $did = $t['device_id'];
            $xmt = $sentPerDevice[$did] ?? 0;
            // Local socket/send failure (0 packets transmitted) is unknown — never publish false DOWN
            if ($xmt <= 0) {
                continue;
            }
            $samples = $rtts[$did] ?? [];
            $rcv = min($xmt, count($samples));
            $up = $rcv > 0;
            $lossPct = (($xmt - $rcv) / $xmt) * 100.0;
            $results[] = [
                'device_id' => $did,
                'hostname' => $t['hostname'],
                'ip' => $t['ip'],
                'xmt' => $xmt,
                'rcv' => $rcv,
                'up' => $up,
                'min_ms' => $up ? min($samples) : 0.0,
                'avg_ms' => $up ? array_sum($samples) / count($samples) : 0.0,
                'max_ms' => $up ? max($samples) : 0.0,
                'jitter_ms' => $up ? self::computeJitterMs($samples) : 0.0,
                'loss_pct' => $lossPct,
            ];
        }

        return $results;
    }

    /**
     * Compute mean absolute consecutive RTT jitter in milliseconds.
     *
     * @param  list<float>  $samples
     */
    public static function computeJitterMs(array $samples): float
    {
        $n = count($samples);
        if ($n < 2) {
            return 0.0;
        }

        $diffSum = 0.0;
        for ($i = 1; $i < $n; $i++) {
            $diffSum += abs($samples[$i] - $samples[$i - 1]);
        }

        return $diffSum / ($n - 1);
    }

    /**
     * Format a single sweep result as an Influx/VictoriaMetrics line-protocol `icmp_sla` point.
     *
     * @param  array{device_id:int, hostname:string, ip:string, xmt:int, rcv:int, up:bool, min_ms:float, avg_ms:float, max_ms:float, jitter_ms:float, loss_pct:float}  $result
     */
    public static function formatVictoriaMetricsLine(array $result, int $timestamp): string
    {
        $host = str_replace(['\\', ',', ' ', '='], ['\\\\', '\\,', '\\ ', '\\='], $result['hostname'] !== '' ? $result['hostname'] : '_blank_');
        $ip = str_replace(['\\', ',', ' ', '='], ['\\\\', '\\,', '\\ ', '\\='], $result['ip'] !== '' ? $result['ip'] : '_blank_');

        return sprintf(
            'icmp_sla,hostname=%s,device_id=%d,target=%s up=%di,xmt=%di,rcv=%di,loss_pct=%.3f,rtt_min=%.3f,rtt_avg=%.3f,rtt_max=%.3f,jitter_ms=%.3f %d',
            $host,
            $result['device_id'],
            $ip,
            $result['up'] ? 1 : 0,
            $result['xmt'],
            $result['rcv'],
            $result['loss_pct'],
            $result['min_ms'],
            $result['avg_ms'],
            $result['max_ms'],
            $result['jitter_ms'],
            $timestamp
        );
    }
}
