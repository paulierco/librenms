<?php

declare(strict_types=1);

namespace FastPollerPhp;

final class Sinks
{
    /** @param array<int, array{device_id:int, ts:int, ports_ok:bool, procs_ok:bool, mems_ok:bool}> $deviceStates */
    public static function writeRedis(Config $cfg, array $deviceStates): int
    {
        if (!$cfg->get("redis", "enabled", false) || $deviceStates === []) {
            return 0;
        }
        $u = parse_url((string) $cfg->get("redis", "url", "redis://127.0.0.1:6379/0"));
        $host = $u["host"] ?? "127.0.0.1";
        $port = (int) ($u["port"] ?? 6379);
        $pass = !empty($u["pass"]) ? urldecode((string) $u["pass"]) : null;
        $db = isset($u["path"]) ? (int) ltrim($u["path"], "/") : 0;
        $prefix = rtrim((string) $cfg->get("redis", "key_prefix", "librenms:fastpoller"), ":");
        $ttl = (int) $cfg->get("redis", "ttl_secs", 120);

        if (!class_exists(\Redis::class)) {
            return self::writeRedisResp($host, $port, $pass, $db, $prefix, $ttl, $deviceStates);
        }

        $redis = new \Redis();
        $redis->connect($host, $port, 2.0);
        if ($pass !== null && $pass !== "") {
            $redis->auth($pass);
        }
        if ($db > 0) {
            $redis->select($db);
        }

        $written = 0;
        foreach (array_chunk($deviceStates, 1000) as $chunk) {
            $pipe = $redis->multi(\Redis::PIPELINE);
            foreach ($chunk as $st) {
                $did = $st["device_id"];
                $ts = (string) $st["ts"];
                if ($st["ports_ok"]) {
                    $k = "{$prefix}:device:{$did}:ports";
                    $pipe->hSet($k, "ts", $ts);
                    $pipe->expire($k, $ttl);
                    $written++;
                }
                if ($st["procs_ok"]) {
                    $k = "{$prefix}:device:{$did}:processors";
                    $pipe->hSet($k, "ts", $ts);
                    $pipe->expire($k, $ttl);
                    $written++;
                }
                if ($st["mems_ok"]) {
                    $k = "{$prefix}:device:{$did}:mempools";
                    $pipe->hSet($k, "ts", $ts);
                    $pipe->expire($k, $ttl);
                    $written++;
                }
                if (!empty($st["sensors_ok"])) {
                    $k = "{$prefix}:device:{$did}:sensors";
                    $pipe->hSet($k, "ts", $ts);
                    $pipe->expire($k, $ttl);
                    $written++;
                }
            }
            $pipe->exec();
        }
        $redis->close();
        return $written;
    }

    /**
     * Invalidate Redis skip markers for affected devices when a required sink write fails,
     * ensuring standard PHP polling runs on the next cycle instead of hiding gaps.
     *
     * @param array<int, array{device_id:int, ts:int, ports_ok:bool, procs_ok:bool, mems_ok:bool, sensors_ok?:bool}> $deviceStates
     */
    public static function invalidateRedis(Config $cfg, array $deviceStates): int
    {
        if (!$cfg->get("redis", "enabled", false) || $deviceStates === []) {
            return 0;
        }
        $u = parse_url((string) $cfg->get("redis", "url", "redis://127.0.0.1:6379/0"));
        $host = $u["host"] ?? "127.0.0.1";
        $port = (int) ($u["port"] ?? 6379);
        $pass = !empty($u["pass"]) ? urldecode((string) $u["pass"]) : null;
        $db = isset($u["path"]) ? (int) ltrim($u["path"], "/") : 0;
        $prefix = rtrim((string) $cfg->get("redis", "key_prefix", "librenms:fastpoller"), ":");

        $keys = [];
        foreach ($deviceStates as $st) {
            $did = $st["device_id"];
            foreach (["ports_ok" => "ports", "procs_ok" => "processors", "mems_ok" => "mempools", "sensors_ok" => "sensors"] as $flag => $mod) {
                if (!empty($st[$flag])) {
                    $keys[] = "{$prefix}:device:{$did}:{$mod}";
                }
            }
        }
        if ($keys === []) {
            return 0;
        }

        try {
            if (class_exists(\Redis::class)) {
                $redis = new \Redis();
                $redis->connect($host, $port, 2.0);
                if ($pass !== null && $pass !== "") {
                    $redis->auth($pass);
                }
                if ($db > 0) {
                    $redis->select($db);
                }
                $deleted = 0;
                foreach (array_chunk($keys, 500) as $chunk) {
                    $deleted += (int) $redis->del($chunk);
                }
                $redis->close();

                return $deleted;
            }

            $sock = @stream_socket_client("tcp://{$host}:{$port}", $errno, $errstr, 2.0);
            if (!is_resource($sock)) {
                return 0;
            }
            stream_set_timeout($sock, 2);
            $encode = static function (array $parts): string {
                $out = "*" . count($parts) . "\r\n";
                foreach ($parts as $p) {
                    $s = (string) $p;
                    $out .= "$" . strlen($s) . "\r\n" . $s . "\r\n";
                }
                return $out;
            };
            if ($pass !== null && $pass !== "") {
                fwrite($sock, $encode(["AUTH", $pass]));
                fgets($sock);
            }
            if ($db > 0) {
                fwrite($sock, $encode(["SELECT", (string) $db]));
                fgets($sock);
            }
            foreach (array_chunk($keys, 500) as $chunk) {
                fwrite($sock, $encode(array_merge(["DEL"], $chunk)));
                fgets($sock);
            }
            fclose($sock);

            return count($keys);
        } catch (\Throwable) {
            return 0;
        }
    }

    /**
     * Zero-dependency pure-PHP TCP RESP pipelined fallback when ext-redis (php-redis) is not installed.
     *
     * @param array<int, array{device_id:int, ts:int, ports_ok:bool, procs_ok:bool, mems_ok:bool}> $deviceStates
     */
    private static function writeRedisResp(
        string $host,
        int $port,
        ?string $pass,
        int $db,
        string $prefix,
        int $ttl,
        array $deviceStates,
    ): int {
        $sock = @stream_socket_client("tcp://{$host}:{$port}", $errno, $errstr, 2.0);
        if (!is_resource($sock)) {
            return 0;
        }
        stream_set_timeout($sock, 2);

        $encode = static function (array $parts): string {
            $out = "*" . count($parts) . "\r\n";
            foreach ($parts as $p) {
                $s = (string) $p;
                $out .= "$" . strlen($s) . "\r\n" . $s . "\r\n";
            }
            return $out;
        };

        $readReplies = static function ($fp, int $count): void {
            for ($i = 0; $i < $count; $i++) {
                $line = fgets($fp);
                if ($line === false) {
                    break;
                }
            }
        };

        if ($pass !== null && $pass !== "") {
            fwrite($sock, $encode(["AUTH", $pass]));
            $readReplies($sock, 1);
        }
        if ($db > 0) {
            fwrite($sock, $encode(["SELECT", (string) $db]));
            $readReplies($sock, 1);
        }

        $written = 0;
        $ttlStr = (string) $ttl;
        foreach (array_chunk($deviceStates, 500) as $chunk) {
            $buf = "";
            $cmds = 0;
            foreach ($chunk as $st) {
                $did = $st["device_id"];
                $ts = (string) $st["ts"];
                foreach (["ports_ok" => "ports", "procs_ok" => "processors", "mems_ok" => "mempools", "sensors_ok" => "sensors"] as $flag => $mod) {
                    if (!empty($st[$flag])) {
                        $k = "{$prefix}:device:{$did}:{$mod}";
                        $buf .= $encode(["HSET", $k, "ts", $ts]);
                        $buf .= $encode(["EXPIRE", $k, $ttlStr]);
                        $cmds += 2;
                        $written++;
                    }
                }
            }
            if ($cmds > 0) {
                fwrite($sock, $buf);
                $readReplies($sock, $cmds);
            }
        }

        fclose($sock);
        return $written;
    }

    /** @param string[] $updateLines */
    public static function writeRrdcached(Config $cfg, array $updateLines): int
    {
        if (!$cfg->get("rrdcached", "enabled", false) || $updateLines === []) {
            return 0;
        }
        $addr = (string) $cfg->get("rrdcached", "address", "unix:/run/rrdcached/rrdcached.sock");
        $target = str_starts_with($addr, "unix:") ? "unix://" . substr($addr, 5) : "tcp://" . ltrim(str_replace("tcp:", "", $addr), "/");
        $sock = @stream_socket_client($target, $errno, $errstr, 5.0);
        if ($sock === false) {
            throw new \RuntimeException("rrdcached connect failed ({$target}): {$errstr}");
        }
        stream_set_timeout($sock, 10);
        $writeAll = static function ($stream, string $data): void {
            $len = strlen($data);
            $off = 0;
            while ($off < $len) {
                $n = @fwrite($stream, $off === 0 ? $data : substr($data, $off));
                if ($n === false || $n === 0) {
                    throw new \RuntimeException("rrdcached short write at {$off}/{$len}");
                }
                $off += $n;
            }
        };

        $batchSize = max(1, (int) $cfg->get("rrdcached", "batch_size", 500));
        $written = 0;
        foreach (array_chunk($updateLines, $batchSize) as $chunk) {
            $writeAll($sock, "BATCH\n");
            $goAhead = fgets($sock);
            if ($goAhead === false || !str_starts_with($goAhead, "0")) {
                throw new \RuntimeException("rrdcached BATCH rejected: " . trim((string) $goAhead));
            }
            $writeAll($sock, implode("\n", $chunk) . "\n.\n");
            $header = fgets($sock);
            if ($header !== false && preg_match("/^(\d+)/", $header, $m)) {
                $errs = (int) $m[1];
                for ($i = 0; $i < $errs; $i++) {
                    fgets($sock);
                }
                $written += max(0, count($chunk) - $errs);
            }
        }
        $writeAll($sock, "QUIT\n");
        fclose($sock);
        return $written;
    }

    /** @param string[] $lines */
    public static function writeTsdb(Config $cfg, array $lines): int
    {
        if (!$cfg->get("tsdb", "enabled", false) || $lines === []) {
            return 0;
        }
        $url = (string) $cfg->get("tsdb", "write_url", "");
        if ($url === "") {
            return 0;
        }
        $token = (string) $cfg->get("tsdb", "token", "");
        $batchLines = max(100, (int) $cfg->get("tsdb", "batch_lines", 5000));
        $useGzip = (bool) $cfg->get("tsdb", "gzip", true);
        $timeoutSec = max(1, (int) ceil(((int) $cfg->get("tsdb", "timeout_ms", 10000)) / 1000));

        $ch = curl_init();
        $written = 0;
        foreach (array_chunk($lines, $batchLines) as $chunk) {
            $body = implode("\n", $chunk) . "\n";
            $headers = ["Content-Type: text/plain; charset=utf-8"];
            if ($token !== "") {
                $headers[] = "Authorization: Token {$token}";
            }
            if ($useGzip) {
                $body = gzencode($body, 1);
                $headers[] = "Content-Encoding: gzip";
            }
            curl_setopt_array($ch, [
                CURLOPT_URL => $url,
                CURLOPT_POST => true,
                CURLOPT_POSTFIELDS => $body,
                CURLOPT_HTTPHEADER => $headers,
                CURLOPT_RETURNTRANSFER => true,
                CURLOPT_TIMEOUT => $timeoutSec,
            ]);
            curl_exec($ch);
            $code = (int) curl_getinfo($ch, CURLINFO_HTTP_CODE);
            if ($code >= 200 && $code < 300) {
                $written += count($chunk);
            }
        }
        curl_close($ch);
        return $written;
    }

    public static function escapeTag(string $v): string
    {
        if ($v === "") {
            return "_blank_";
        }
        return str_replace(["\\", ",", " ", "="], ["\\\\", "\\,", "\\ ", "\\="], $v);
    }
}
