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
        $redis = new \Redis();
        $redis->connect($u["host"] ?? "127.0.0.1", (int) ($u["port"] ?? 6379), 2.0);
        if (!empty($u["pass"])) {
            $redis->auth(urldecode((string) $u["pass"]));
        }
        $db = isset($u["path"]) ? (int) ltrim($u["path"], "/") : 0;
        if ($db > 0) {
            $redis->select($db);
        }
        $prefix = rtrim((string) $cfg->get("redis", "key_prefix", "librenms:fastpoller"), ":");
        $ttl = (int) $cfg->get("redis", "ttl_secs", 120);

        $written = 0;
        foreach (array_chunk($deviceStates, 1000) as $chunk) {
            $pipe = $redis->multi(\Redis::PIPELINE);
            foreach ($chunk as $st) {
                $did = $st["device_id"];
                $ts = (string) $st["ts"];
                if ($st["ports_ok"]) {
                    $k = "{$prefix}:ports:{$did}";
                    $pipe->hSet($k, "ts", $ts);
                    $pipe->expire($k, $ttl);
                    $written++;
                }
                if ($st["procs_ok"]) {
                    $k = "{$prefix}:processors:{$did}";
                    $pipe->hSet($k, "ts", $ts);
                    $pipe->expire($k, $ttl);
                    $written++;
                }
                if ($st["mems_ok"]) {
                    $k = "{$prefix}:mempools:{$did}";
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
        $batchSize = max(1, (int) $cfg->get("rrdcached", "batch_size", 500));
        $written = 0;
        foreach (array_chunk($updateLines, $batchSize) as $chunk) {
            $payload = "BATCH\n" . implode("\n", $chunk) . "\n.\n";
            fwrite($sock, $payload);
            $header = fgets($sock);
            if ($header !== false && preg_match("/^(\d+)/", $header, $m)) {
                $errs = (int) $m[1];
                for ($i = 0; $i < $errs; $i++) {
                    fgets($sock);
                }
                $written += max(0, count($chunk) - $errs);
            }
        }
        fwrite($sock, "QUIT\n");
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
