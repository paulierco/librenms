<?php

declare(strict_types=1);

namespace FastPingPhp;

final class AsyncIcmpPinger
{
    public static function checksum(string $data): int
    {
        if ((strlen($data) & 1) === 1) {
            $data .= "\x00";
        }
        $sum = 0;
        foreach (unpack("n*", $data) ?: [] as $word) {
            $sum += $word;
        }
        while ($sum > 0xFFFF) {
            $sum = ($sum & 0xFFFF) + ($sum >> 16);
        }
        return (~$sum) & 0xFFFF;
    }

    public static function buildEchoRequest(int $seq, int $deviceId, int $round, int $sweepNonce): string
    {
        // Type=8 (Echo Request), Code=0, Checksum=0, Id=0 (kernel assigns for SOCK_DGRAM), Seq
        // Payload: 4B magic/nonce + 4B deviceId + 1B round
        $payload = pack("NNC", $sweepNonce, $deviceId, $round);
        $hdr = pack("CCnnn", 8, 0, 0, 0, $seq & 0xFFFF);
        $csum = self::checksum($hdr . $payload);
        return pack("CCnnn", 8, 0, $csum, 0, $seq & 0xFFFF) . $payload;
    }

    /**
     * Sweep all IPv4 targets concurrently over a single non-blocking SOCK_DGRAM ICMP socket.
     *
     * @param array<int, array{device_id:int, hostname:string, ip:string}> $targets
     * @return array<int, array{device_id:int, hostname:string, ip:string, xmt:int, rcv:int, up:bool, min_ms:float, avg_ms:float, max_ms:float, loss_pct:float}>
     */
    public function sweep(array $targets, Config $cfg): array
    {
        $count = max(1, (int) $cfg->get("general", "count", 3));
        $timeoutSec = max(0.1, ((int) $cfg->get("general", "timeout_ms", 1000)) / 1000.0);
        $interRoundUs = max(0, ((int) $cfg->get("general", "inter_round_delay_ms", 50)) * 1000);
        $burst = min(512, max(64, (int) $cfg->get("general", "concurrency", 512)));
        $bufBytes = (int) $cfg->get("general", "socket_buffer_bytes", 16777216);

        $sock = socket_create(AF_INET, SOCK_DGRAM, getprotobyname("icmp"));
        if ($sock === false) {
            throw new \RuntimeException("Unable to open SOCK_DGRAM ICMP socket (check net.ipv4.ping_group_range)");
        }
        @socket_set_option($sock, SOL_SOCKET, SO_RCVBUF, $bufBytes);
        @socket_set_option($sock, SOL_SOCKET, SO_SNDBUF, $bufBytes);
        socket_set_nonblock($sock);

        $sweepNonce = random_int(1, 0x7FFFFFFF);
        $sentAt = [];
        $rtts = [];
        $sendErrors = [];

        $drain = function () use ($sock, $sweepNonce, &$sentAt, &$rtts): int {
            $drained = 0;
            while (true) {
                $buf = "";
                $fromIp = "";
                $fromPort = 0;
                $n = @socket_recvfrom($sock, $buf, 2048, MSG_DONTWAIT, $fromIp, $fromPort);
                if ($n === false || $n < 17) {
                    break;
                }
                $drained++;
                // SOCK_DGRAM ICMP returns ICMP header directly (offset 0): type=0 (Echo Reply)
                if (ord($buf[0]) !== 0) {
                    continue;
                }
                $unp = unpack("Nnonce/Ndid/Cround", substr($buf, 8, 9));
                if ($unp === false || $unp["nonce"] !== $sweepNonce) {
                    continue;
                }
                $key = $unp["did"] . ":" . $unp["round"];
                if (isset($sentAt[$key])) {
                    $rttMs = (microtime(true) - $sentAt[$key]) * 1000.0;
                    unset($sentAt[$key]);
                    $rtts[$unp["did"]][] = max(0.01, $rttMs);
                }
            }
            return $drained;
        };

        $sentPerDevice = [];
        $seq = 1;
        for ($round = 0; $round < $count; $round++) {
            $sentInBurst = 0;
            foreach ($targets as $t) {
                $did = $t["device_id"];
                $pkt = self::buildEchoRequest($seq++, $did, $round, $sweepNonce);
                $now = microtime(true);
                $ok = @socket_sendto($sock, $pkt, strlen($pkt), 0, $t["ip"], 0);
                if ($ok !== false) {
                    $sentAt["{$did}:{$round}"] = $now;
                    $sentPerDevice[$did] = ($sentPerDevice[$did] ?? 0) + 1;
                } else {
                    $sendErrors[$did] = true;
                }
                $sentInBurst++;
                if ($sentInBurst >= $burst) {
                    $drain();
                    $sentInBurst = 0;
                }
            }
            $drain();
            if ($round + 1 < $count && $interRoundUs > 0) {
                $waitUntil = microtime(true) + ($interRoundUs / 1000000.0);
                while (microtime(true) < $waitUntil && $sentAt !== []) {
                    $r = [$sock];
                    $w = $e = null;
                    $remUs = (int) max(0, ($waitUntil - microtime(true)) * 1000000);
                    if (@socket_select($r, $w, $e, 0, min(5000, $remUs)) > 0) {
                        $drain();
                    }
                }
            }
        }

        // Final drain until timeout or all replies received
        $deadline = microtime(true) + $timeoutSec;
        while ($sentAt !== [] && microtime(true) < $deadline) {
            $r = [$sock];
            $w = $e = null;
            $remUs = (int) max(0, ($deadline - microtime(true)) * 1000000);
            if (@socket_select($r, $w, $e, 0, min(5000, $remUs)) > 0) {
                $drain();
            }
        }

        socket_close($sock);

        $results = [];
        foreach ($targets as $t) {
            $did = $t["device_id"];
            $xmt = $sentPerDevice[$did] ?? 0;
            if ($xmt <= 0) {
                continue;
            }
            $samples = $rtts[$did] ?? [];
            $rcv = min($xmt, count($samples));
            $up = $rcv > 0;
            $lossPct = (($xmt - $rcv) / $xmt) * 100.0;
            $results[] = [
                "device_id" => $did,
                "hostname" => $t["hostname"],
                "ip" => $t["ip"],
                "xmt" => $xmt,
                "rcv" => $rcv,
                "up" => $up,
                "min_ms" => $up ? min($samples) : 0.0,
                "avg_ms" => $up ? array_sum($samples) / count($samples) : 0.0,
                "max_ms" => $up ? max($samples) : 0.0,
                "loss_pct" => $lossPct,
            ];
        }
        return $results;
    }
}
