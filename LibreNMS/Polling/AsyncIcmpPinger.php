<?php

declare(strict_types=1);

namespace LibreNMS\Polling;

/**
 * Pure-PHP high-frequency non-blocking ICMP Echo sweep engine (dual-stack IPv4 + IPv6).
 *
 * Uses unprivileged SOCK_DGRAM ICMP sockets when permitted by `net.ipv4.ping_group_range`,
 * and automatically falls back to SOCK_RAW (CAP_NET_RAW) when SOCK_DGRAM is denied.
 */
final class AsyncIcmpPinger
{
    public static function normalizeIp(string $ip): string
    {
        $bin = @inet_pton($ip);
        if ($bin !== false && strlen($bin) === 16 && str_starts_with($bin, "\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\xff\xff")) {
            $v4 = @inet_ntop(substr($bin, 12, 4));
            if (is_string($v4)) {
                return $v4;
            }
        }

        return $ip;
    }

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

    public static function buildEchoRequest(int $seq, int $deviceId, int $round, int $sweepNonce, int $id = 0): string
    {
        $payload = pack('NNC', $sweepNonce, $deviceId, $round);
        $hdr = pack('CCnnn', 8, 0, 0, $id & 0xFFFF, $seq & 0xFFFF);
        $csum = self::checksum($hdr . $payload);

        return pack('CCnnn', 8, 0, $csum, $id & 0xFFFF, $seq & 0xFFFF) . $payload;
    }

    public static function buildEchoRequestV6(int $seq, int $deviceId, int $round, int $sweepNonce, int $id = 0): string
    {
        $payload = pack('NNC', $sweepNonce, $deviceId, $round);

        // ICMPv6 Echo Request: type=128, code=0 (kernel computes pseudo-header checksum)
        return pack('CCnnn', 128, 0, 0, $id & 0xFFFF, $seq & 0xFFFF) . $payload;
    }

    /**
     * Sweep all IPv4 and IPv6 targets concurrently over non-blocking ICMP/ICMPv6 sockets.
     *
     * @param  list<array{device_id:int, hostname:string, ip:string}>  $targets
     * @return list<array{device_id:int, hostname:string, ip:string, xmt:int, rcv:int, duplicates:int, up:bool, unknown:bool, min_ms:float, avg_ms:float, max_ms:float, jitter_ms:float, loss_pct:float}>
     */
    public function sweep(
        array $targets,
        int $count = 3,
        int $timeoutMs = 1000,
        int $interRoundDelayMs = 50,
        int $concurrency = 512,
        int $socketBufferBytes = 16_777_216,
    ): array {
        $count = max(1, min(255, $count));
        $timeoutSec = max(0.1, $timeoutMs / 1000.0);
        $interRoundUs = max(0, $interRoundDelayMs * 1000);
        // Drain frequently (<= 64 sends) to avoid inflating measured RTT/jitter on fast LAN targets
        $burst = min(64, max(16, $concurrency));

        $normalizedTargets = [];
        $hasV4 = false;
        $hasV6 = false;
        foreach ($targets as $t) {
            $ip = self::normalizeIp($t['ip']);
            $t['ip'] = $ip;
            $normalizedTargets[] = $t;
            if (filter_var($ip, FILTER_VALIDATE_IP, FILTER_FLAG_IPV6) !== false) {
                $hasV6 = true;
            } else {
                $hasV4 = true;
            }
        }
        $targets = $normalizedTargets;

        $icmpId = random_int(1, 0xFFFF);

        $sock4 = null;
        $isRaw4 = false;
        if ($hasV4) {
            $proto4 = getprotobyname('icmp');
            $p4 = $proto4 !== false ? $proto4 : 1;
            $s4 = @socket_create(AF_INET, SOCK_DGRAM, $p4);
            if ($s4 === false) {
                $s4 = @socket_create(AF_INET, SOCK_RAW, $p4);
                $isRaw4 = $s4 !== false;
            }
            if ($s4 === false) {
                throw new \RuntimeException('Unable to open ICMP socket via SOCK_DGRAM or SOCK_RAW (check net.ipv4.ping_group_range or CAP_NET_RAW)');
            }
            @socket_set_option($s4, SOL_SOCKET, SO_RCVBUF, $socketBufferBytes);
            @socket_set_option($s4, SOL_SOCKET, SO_SNDBUF, $socketBufferBytes);
            socket_set_nonblock($s4);
            $sock4 = $s4;
        }

        $sock6 = null;
        $isRaw6 = false;
        if ($hasV6 && defined('AF_INET6')) {
            $proto6 = getprotobyname('ipv6-icmp');
            $p6 = $proto6 !== false ? $proto6 : 58;
            $s6 = @socket_create(AF_INET6, SOCK_DGRAM, $p6);
            if ($s6 === false) {
                $s6 = @socket_create(AF_INET6, SOCK_RAW, $p6);
                $isRaw6 = $s6 !== false;
            }
            if ($s6 !== false) {
                @socket_set_option($s6, SOL_SOCKET, SO_RCVBUF, $socketBufferBytes);
                @socket_set_option($s6, SOL_SOCKET, SO_SNDBUF, $socketBufferBytes);
                socket_set_nonblock($s6);
                $sock6 = $s6;
            } else {
                fwrite(STDERR, "WARN fast-ping: unable to open ICMPv6 socket (IPv6 targets will be skipped)\n");
            }
        }

        $activeSocks = array_values(array_filter([$sock4, $sock6], static fn (?\Socket $s): bool => $s instanceof \Socket));
        $sweepNonce = random_int(1, 0x7FFFFFFF);
        /** @var array<string, float> $sentAt */
        $sentAt = [];
        /** @var array<string, true> $completedRounds */
        $completedRounds = [];
        /** @var array<int, int> $duplicates */
        $duplicates = [];
        /** @var array{v4: bool, v6: bool} $recvFailed */
        $recvFailed = ['v4' => false, 'v6' => false];
        /** @var array<int, int> $sentPerDevice */
        $sentPerDevice = [];
        /** @var array<int, array<int, float>> $rtts */
        $rtts = [];

        $wouldBlockErrnos = array_values(array_filter([
            defined('SOCKET_EAGAIN') ? SOCKET_EAGAIN : null,
            defined('SOCKET_EWOULDBLOCK') ? SOCKET_EWOULDBLOCK : null,
        ], static fn (?int $v): bool => $v !== null));
        $eintrErrno = defined('SOCKET_EINTR') ? SOCKET_EINTR : null;

        $drain = static function () use ($sock4, $isRaw4, $sock6, $isRaw6, $icmpId, $sweepNonce, $wouldBlockErrnos, $eintrErrno, &$sentAt, &$completedRounds, &$duplicates, &$recvFailed, &$rtts): int {
            $drained = 0;
            foreach ([['v4', $sock4, 0, $isRaw4, true], ['v6', $sock6, 129, $isRaw6, false]] as [$fam, $sock, $replyType, $isRaw, $hasIpHdr]) {
                if (! $sock instanceof \Socket) {
                    continue;
                }
                while (true) {
                    $buf = '';
                    $fromIp = '';
                    $fromPort = 0;
                    $n = @socket_recvfrom($sock, $buf, 2048, MSG_DONTWAIT, $fromIp, $fromPort);
                    if ($n === false) {
                        $err = socket_last_error($sock);
                        socket_clear_error($sock);
                        if ($eintrErrno !== null && $err === $eintrErrno) {
                            continue;
                        }
                        if ($err !== 0 && ! in_array($err, $wouldBlockErrnos, true)) {
                            $recvFailed[$fam] = true;
                        }
                        break;
                    }
                    if ($n <= 0) {
                        break;
                    }
                    $drained++;
                    $offset = 0;
                    if ($isRaw && $hasIpHdr) {
                        if ($n < 20) {
                            continue;
                        }
                        $ihl = (ord($buf[0]) & 0x0F) * 4;
                        if ($ihl < 20 || $n < $ihl + 17) {
                            continue;
                        }
                        $offset = $ihl;
                    } elseif ($n < 17) {
                        continue;
                    }

                    if (ord($buf[$offset]) !== $replyType || ord($buf[$offset + 1]) !== 0) {
                        continue;
                    }
                    if ($isRaw) {
                        $hdr = unpack('nid', substr($buf, $offset + 4, 2));
                        if ($hdr === false || (int) $hdr['id'] !== $icmpId) {
                            continue;
                        }
                    }
                    $unp = unpack('Nnonce/Ndid/Cround', substr($buf, $offset + 8, 9));
                    if ($unp === false || (int) $unp['nonce'] !== $sweepNonce) {
                        continue;
                    }
                    $did = (int) $unp['did'];
                    $rnd = (int) $unp['round'];
                    $key = $did . ':' . $rnd;
                    if (isset($sentAt[$key])) {
                        $rttMs = (microtime(true) - $sentAt[$key]) * 1000.0;
                        unset($sentAt[$key]);
                        $completedRounds[$key] = true;
                        $rtts[$did][$rnd] = max(0.01, $rttMs);
                    } elseif (isset($completedRounds[$key])) {
                        $duplicates[$did] = ($duplicates[$did] ?? 0) + 1;
                    }
                }
            }

            return $drained;
        };

        $retryErrnos = array_values(array_filter([
            defined('SOCKET_EAGAIN') ? SOCKET_EAGAIN : null,
            defined('SOCKET_EWOULDBLOCK') ? SOCKET_EWOULDBLOCK : null,
            defined('SOCKET_ENOBUFS') ? SOCKET_ENOBUFS : null,
        ], static fn (?int $v): bool => $v !== null));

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
                $pktId = $isV6 ? ($isRaw6 ? $icmpId : 0) : ($isRaw4 ? $icmpId : 0);
                $pkt = $isV6
                    ? self::buildEchoRequestV6($seq++, $did, $round, $sweepNonce, $pktId)
                    : self::buildEchoRequest($seq++, $did, $round, $sweepNonce, $pktId);
                $now = microtime(true);
                $ok = @socket_sendto($sock, $pkt, strlen($pkt), 0, $t['ip'], 0);
                if ($ok === false && in_array(socket_last_error($sock), $retryErrnos, true)) {
                    $drain();
                    usleep(1000);
                    $now = microtime(true);
                    $ok = @socket_sendto($sock, $pkt, strlen($pkt), 0, $t['ip'], 0);
                }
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
                while (microtime(true) < $waitUntil) {
                    $remUs = (int) max(0, ($waitUntil - microtime(true)) * 1_000_000);
                    if ($remUs <= 0) {
                        break;
                    }
                    if ($sentAt !== []) {
                        $r = $activeSocks;
                        $w = null;
                        $e = null;
                        $sel = @socket_select($r, $w, $e, 0, min(5000, $remUs));
                        if ($sel === false) {
                            $err = socket_last_error();
                            socket_clear_error();
                            if ($eintrErrno === null || $err !== $eintrErrno) {
                                if ($sock4 instanceof \Socket) {
                                    $recvFailed['v4'] = true;
                                }
                                if ($sock6 instanceof \Socket) {
                                    $recvFailed['v6'] = true;
                                }
                                usleep(min(5000, $remUs));
                            }
                        } elseif ($sel > 0) {
                            $drain();
                        }
                    } else {
                        usleep(min(5000, $remUs));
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
            $sel = @socket_select($r, $w, $e, 0, min(5000, $remUs));
            if ($sel === false) {
                $err = socket_last_error();
                socket_clear_error();
                if ($eintrErrno === null || $err !== $eintrErrno) {
                    if ($sock4 instanceof \Socket) {
                        $recvFailed['v4'] = true;
                    }
                    if ($sock6 instanceof \Socket) {
                        $recvFailed['v6'] = true;
                    }
                    break;
                }
            } elseif ($sel > 0) {
                $drain();
            }
        }

        foreach ($activeSocks as $sock) {
            socket_close($sock);
        }

        return self::finalizeSweepResults($targets, $sentPerDevice, $rtts, $duplicates, $recvFailed);
    }

    /**
     * Finalize per-target sweep outcomes, returning explicit `unknown=true` rows when local send
     * or receive-path failures make a zero-reply target inconclusive.
     *
     * @param  list<array{device_id:int, hostname:string, ip:string}>  $targets
     * @param  array<int, int>  $sentPerDevice
     * @param  array<int, array<int, float>>  $rtts
     * @param  array<int, int>  $duplicates
     * @param  array{v4: bool, v6: bool}  $recvFailed
     * @return list<array{device_id:int, hostname:string, ip:string, xmt:int, rcv:int, duplicates:int, up:bool, unknown:bool, min_ms:float, avg_ms:float, max_ms:float, jitter_ms:float, loss_pct:float}>
     */
    public static function finalizeSweepResults(
        array $targets,
        array $sentPerDevice,
        array $rtts,
        array $duplicates,
        array $recvFailed,
    ): array {
        $results = [];
        foreach ($targets as $t) {
            $did = $t['device_id'];
            $xmt = $sentPerDevice[$did] ?? 0;
            $byRound = $rtts[$did] ?? [];
            ksort($byRound, SORT_NUMERIC);
            $samples = array_values($byRound);
            $rcv = $xmt > 0 ? min($xmt, count($samples)) : 0;
            $isV6 = filter_var($t['ip'], FILTER_VALIDATE_IP, FILTER_FLAG_IPV6) !== false;
            $isUnknown = $xmt <= 0 || ($rcv === 0 && ($isV6 ? $recvFailed['v6'] : $recvFailed['v4']));

            if ($isUnknown) {
                $results[] = [
                    'device_id' => $did,
                    'hostname' => $t['hostname'],
                    'ip' => $t['ip'],
                    'xmt' => $xmt,
                    'rcv' => 0,
                    'duplicates' => $duplicates[$did] ?? 0,
                    'up' => false,
                    'unknown' => true,
                    'min_ms' => 0.0,
                    'avg_ms' => 0.0,
                    'max_ms' => 0.0,
                    'jitter_ms' => 0.0,
                    'loss_pct' => 0.0,
                ];

                continue;
            }

            $up = $rcv > 0;
            $lossPct = (($xmt - $rcv) / $xmt) * 100.0;
            $results[] = [
                'device_id' => $did,
                'hostname' => $t['hostname'],
                'ip' => $t['ip'],
                'xmt' => $xmt,
                'rcv' => $rcv,
                'duplicates' => $duplicates[$did] ?? 0,
                'up' => $up,
                'unknown' => false,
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
}
