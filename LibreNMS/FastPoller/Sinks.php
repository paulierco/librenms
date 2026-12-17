<?php

declare(strict_types=1);

namespace LibreNMS\FastPoller;

final class Sinks
{
    private const string LUA_SET_IF_NEWER = <<<'LUA'
local cur = tonumber(redis.call("HGET", KEYS[1], "ts") or "0") or 0
local failTs = tonumber(redis.call("HGET", KEYS[1], "fail_ts") or "0") or 0
local nextTs = tonumber(ARGV[1]) or 0
if nextTs > failTs and nextTs >= cur then
    redis.call("HSET", KEYS[1], "ts", ARGV[1])
    redis.call("EXPIRE", KEYS[1], tonumber(ARGV[2]))
    return 1
end
return 0
LUA;

    private const string LUA_DEL_IF_NOT_NEWER = <<<'LUA'
local cur = tonumber(redis.call("HGET", KEYS[1], "ts") or "0") or 0
local curFail = tonumber(redis.call("HGET", KEYS[1], "fail_ts") or "0") or 0
local failTs = tonumber(ARGV[1]) or 0
local ttl = tonumber(ARGV[2]) or 120
if failTs >= cur then
    redis.call("HDEL", KEYS[1], "ts")
    if failTs > curFail then
        redis.call("HSET", KEYS[1], "fail_ts", ARGV[1])
    end
    redis.call("EXPIRE", KEYS[1], ttl)
    return 1
end
return 0
LUA;

    /** @param array<int, array{device_id:int, ts:int, ports_ok:?bool, procs_ok:?bool, mems_ok:?bool, sensors_ok?:?bool}> $deviceStates */
    public static function writeRedis(Config $cfg, array $deviceStates): int
    {
        if (! $cfg->get('redis', 'enabled', false) || $deviceStates === []) {
            return 0;
        }
        $u = parse_url((string) $cfg->get('redis', 'url', 'redis://127.0.0.1:6379/0'));
        $host = $u['host'] ?? '127.0.0.1';
        $port = (int) ($u['port'] ?? 6379);
        $pass = ! empty($u['pass']) ? urldecode((string) $u['pass']) : null;
        $db = isset($u['path']) ? (int) ltrim($u['path'], '/') : 0;
        $prefix = rtrim((string) $cfg->get('redis', 'key_prefix', 'librenms:fastpoller'), ':');
        $ttlStr = (string) max(30, (int) $cfg->get('redis', 'ttl_secs', 120));
        $ttl = (int) $cfg->get('redis', 'ttl_secs', 120);

        if (! class_exists(\Redis::class)) {
            return self::writeRedisResp($host, $port, $pass, $db, $prefix, $ttl, $deviceStates);
        }

        $redis = new \Redis();
        $redis->connect($host, $port, 2.0);
        if ($pass !== null && $pass !== '') {
            $redis->auth($pass);
        }
        if ($db > 0) {
            $redis->select($db);
        }

        $written = 0;
        foreach (array_chunk($deviceStates, 500) as $chunk) {
            $pipe = $redis->multi(\Redis::PIPELINE);
            $isSuccessOp = [];
            foreach ($chunk as $st) {
                $did = $st['device_id'];
                $ts = (string) $st['ts'];
                foreach (['ports_ok' => 'ports', 'procs_ok' => 'processors', 'mems_ok' => 'mempools', 'sensors_ok' => 'sensors'] as $flag => $mod) {
                    if (! array_key_exists($flag, $st) || $st[$flag] === null) {
                        // Module was not attempted by this sidecar; leave untouched
                        continue;
                    }
                    $k = "{$prefix}:device:{$did}:{$mod}";
                    if ($st[$flag]) {
                        $pipe->eval(self::LUA_SET_IF_NEWER, [$k, $ts, (string) $ttl], 1);
                        $isSuccessOp[] = true;
                    } else {
                        // Record timestamped failure and remove ts so delayed older successes cannot override it
                        $pipe->eval(self::LUA_DEL_IF_NOT_NEWER, [$k, $ts, (string) $ttl], 1);
                        $isSuccessOp[] = false;
                    }
                }
            }
            $results = $pipe->exec();
            if (is_array($results)) {
                foreach ($results as $idx => $val) {
                    if (($isSuccessOp[$idx] ?? false) && (int) $val === 1) {
                        $written++;
                    }
                }
            }
        }
        $redis->close();

        return $written;
    }

    /**
     * Invalidate Redis skip markers for ALL attempted devices/modules when a required sink write fails,
     * comparing timestamps atomically so an older attempt can never erase a newer success.
     *
     * @param  array<int, array{device_id:int, ts:int, ports_ok:?bool, procs_ok:?bool, mems_ok:?bool, sensors_ok?:?bool}>  $deviceStates
     */
    public static function invalidateRedis(Config $cfg, array $deviceStates): int
    {
        if (! $cfg->get('redis', 'enabled', false) || $deviceStates === []) {
            return 0;
        }
        $u = parse_url((string) $cfg->get('redis', 'url', 'redis://127.0.0.1:6379/0'));
        $host = $u['host'] ?? '127.0.0.1';
        $port = (int) ($u['port'] ?? 6379);
        $pass = ! empty($u['pass']) ? urldecode((string) $u['pass']) : null;
        $db = isset($u['path']) ? (int) ltrim($u['path'], '/') : 0;
        $prefix = rtrim((string) $cfg->get('redis', 'key_prefix', 'librenms:fastpoller'), ':');
        $ttlStr = (string) max(30, (int) $cfg->get('redis', 'ttl_secs', 120));

        $entries = [];
        foreach ($deviceStates as $st) {
            $did = $st['device_id'];
            $ts = (string) $st['ts'];
            foreach (['ports_ok' => 'ports', 'procs_ok' => 'processors', 'mems_ok' => 'mempools', 'sensors_ok' => 'sensors'] as $flag => $mod) {
                if (! array_key_exists($flag, $st) || $st[$flag] === null) {
                    continue;
                }
                $entries[] = ["{$prefix}:device:{$did}:{$mod}", $ts];
            }
        }
        if ($entries === []) {
            return 0;
        }

        try {
            if (class_exists(\Redis::class)) {
                $redis = new \Redis();
                $redis->connect($host, $port, 2.0);
                if ($pass !== null && $pass !== '') {
                    $redis->auth($pass);
                }
                if ($db > 0) {
                    $redis->select($db);
                }
                $deleted = 0;
                foreach (array_chunk($entries, 500) as $chunk) {
                    $pipe = $redis->multi(\Redis::PIPELINE);
                    foreach ($chunk as [$k, $ts]) {
                        $pipe->eval(self::LUA_DEL_IF_NOT_NEWER, [$k, $ts, $ttlStr], 1);
                    }
                    $res = $pipe->exec();
                    if (is_array($res)) {
                        foreach ($res as $r) {
                            $deleted += (int) $r;
                        }
                    }
                }
                $redis->close();

                return $deleted;
            }

            $sock = @stream_socket_client("tcp://{$host}:{$port}", $errno, $errstr, 2.0);
            if (! is_resource($sock)) {
                return 0;
            }
            stream_set_timeout($sock, 2);
            $encode = static function (array $parts): string {
                $out = '*' . count($parts) . "\r\n";
                foreach ($parts as $p) {
                    $s = (string) $p;
                    $out .= '$' . strlen($s) . "\r\n" . $s . "\r\n";
                }

                return $out;
            };
            if ($pass !== null && $pass !== '') {
                fwrite($sock, $encode(['AUTH', $pass]));
                fgets($sock);
            }
            if ($db > 0) {
                fwrite($sock, $encode(['SELECT', (string) $db]));
                fgets($sock);
            }
            foreach (array_chunk($entries, 250) as $chunk) {
                $buf = '';
                foreach ($chunk as [$k, $ts]) {
                    $buf .= $encode(['EVAL', self::LUA_DEL_IF_NOT_NEWER, '1', $k, $ts, $ttlStr]);
                }
                fwrite($sock, $buf);
                for ($i = 0; $i < count($chunk); $i++) {
                    if (fgets($sock) === false) {
                        break;
                    }
                }
            }
            fclose($sock);

            return count($entries);
        } catch (\Throwable) {
            return 0;
        }
    }

    /**
     * Zero-dependency pure-PHP TCP RESP pipelined fallback when ext-redis (php-redis) is not installed.
     *
     * @param  array<int, array{device_id:int, ts:int, ports_ok:?bool, procs_ok:?bool, mems_ok:?bool, sensors_ok?:?bool}>  $deviceStates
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
        if (! is_resource($sock)) {
            return 0;
        }
        stream_set_timeout($sock, 2);

        $encode = static function (array $parts): string {
            $out = '*' . count($parts) . "\r\n";
            foreach ($parts as $p) {
                $s = (string) $p;
                $out .= '$' . strlen($s) . "\r\n" . $s . "\r\n";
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

        if ($pass !== null && $pass !== '') {
            fwrite($sock, $encode(['AUTH', $pass]));
            $readReplies($sock, 1);
        }
        if ($db > 0) {
            fwrite($sock, $encode(['SELECT', (string) $db]));
            $readReplies($sock, 1);
        }

        $written = 0;
        $ttlStr = (string) $ttl;
        foreach (array_chunk($deviceStates, 250) as $chunk) {
            $buf = '';
            $isSuccessOp = [];
            foreach ($chunk as $st) {
                $did = $st['device_id'];
                $ts = (string) $st['ts'];
                foreach (['ports_ok' => 'ports', 'procs_ok' => 'processors', 'mems_ok' => 'mempools', 'sensors_ok' => 'sensors'] as $flag => $mod) {
                    if (! array_key_exists($flag, $st) || $st[$flag] === null) {
                        continue;
                    }
                    $k = "{$prefix}:device:{$did}:{$mod}";
                    if ($st[$flag]) {
                        $buf .= $encode(['EVAL', self::LUA_SET_IF_NEWER, '1', $k, $ts, $ttlStr]);
                        $isSuccessOp[] = true;
                    } else {
                        $buf .= $encode(['EVAL', self::LUA_DEL_IF_NOT_NEWER, '1', $k, $ts, $ttlStr]);
                        $isSuccessOp[] = false;
                    }
                }
            }
            if ($isSuccessOp !== []) {
                fwrite($sock, $buf);
                foreach ($isSuccessOp as $isOk) {
                    $line = fgets($sock);
                    if ($line === false) {
                        break;
                    }
                    if ($isOk && trim($line) === ':1') {
                        $written++;
                    }
                }
            }
        }

        fclose($sock);

        return $written;
    }

    /** @param string[] $updateLines */
    public static function writeRrdcached(Config $cfg, array $updateLines): int
    {
        $items = array_map(static fn (string $line): array => ['line' => $line, 'device_id' => 0, 'module' => ''], $updateLines);

        return self::writeRrdcachedTracked($cfg, $items)['written'];
    }

    /**
     * Write RRD updates in BATCH mode and attribute every rejected line back to its exact device & module
     * so missing/errored RRD files fall back to PHP without poisoning healthy devices.
     *
     * @param  array<int, array{line:string, device_id:int, module:string}>  $items
     * @return array{written:int, failed_modules:array<string, true>, unattributed_errors:int}
     */
    public static function writeRrdcachedTracked(Config $cfg, array $items): array
    {
        if (! $cfg->get('rrdcached', 'enabled', false) || $items === []) {
            return ['written' => 0, 'failed_modules' => [], 'unattributed_errors' => 0];
        }
        $addr = (string) $cfg->get('rrdcached', 'address', 'unix:/run/rrdcached/rrdcached.sock');
        $target = str_starts_with($addr, 'unix:') ? 'unix://' . substr($addr, 5) : 'tcp://' . ltrim(str_replace('tcp:', '', $addr), '/');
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

        $batchSize = max(1, (int) $cfg->get('rrdcached', 'batch_size', 500));
        $written = 0;
        $failedModules = [];
        $unattributedErrors = 0;

        foreach (array_chunk($items, $batchSize) as $chunk) {
            $writeAll($sock, "BATCH\n");
            $goAhead = fgets($sock);
            if ($goAhead === false || ! str_starts_with($goAhead, '0')) {
                throw new \RuntimeException('rrdcached BATCH rejected: ' . trim((string) $goAhead));
            }
            $lines = array_column($chunk, 'line');
            $writeAll($sock, implode("\n", $lines) . "\n.\n");
            $header = fgets($sock);
            if ($header === false || ! preg_match("/^(\d+)/", $header, $m)) {
                throw new \RuntimeException('rrdcached unexpected BATCH response: ' . trim((string) $header));
            }
            $errs = (int) $m[1];
            for ($i = 0; $i < $errs; $i++) {
                $errLine = (string) fgets($sock);
                if (preg_match("/^(\d+)\s+/", $errLine, $em)) {
                    $idx = (int) $em[1] - 1;
                    $item = $chunk[$idx] ?? null;
                    if ($item !== null && $item['device_id'] > 0 && $item['module'] !== '') {
                        $failedModules[$item['device_id'] . ':' . $item['module']] = true;
                        continue;
                    }
                }
                $unattributedErrors++;
            }
            $written += max(0, count($chunk) - $errs);
        }
        $writeAll($sock, "QUIT\n");
        fclose($sock);

        return ['written' => $written, 'failed_modules' => $failedModules, 'unattributed_errors' => $unattributedErrors];
    }

    /** @param string[] $lines */
    public static function writeTsdb(Config $cfg, array $lines): int
    {
        if (! $cfg->get('tsdb', 'enabled', false) || $lines === []) {
            return 0;
        }
        $url = (string) $cfg->get('tsdb', 'write_url', '');
        if ($url === '') {
            return 0;
        }
        $token = (string) $cfg->get('tsdb', 'token', '');
        $batchLines = max(100, (int) $cfg->get('tsdb', 'batch_lines', 5000));
        $useGzip = (bool) $cfg->get('tsdb', 'gzip', true);
        $timeoutSec = max(1, (int) ceil(((int) $cfg->get('tsdb', 'timeout_ms', 10000)) / 1000));

        $ch = curl_init();
        $written = 0;
        foreach (array_chunk($lines, $batchLines) as $chunk) {
            $body = implode("\n", $chunk) . "\n";
            $headers = ['Content-Type: text/plain; charset=utf-8'];
            if ($token !== '') {
                $headers[] = "Authorization: Token {$token}";
            }
            if ($useGzip) {
                $body = gzencode($body, 1);
                $headers[] = 'Content-Encoding: gzip';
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
            $code = curl_getinfo($ch, CURLINFO_HTTP_CODE);
            if ($code >= 200 && $code < 300) {
                $written += count($chunk);
            }
        }

        return $written;
    }

    public static function escapeTag(string $v): string
    {
        if ($v === '') {
            return '_blank_';
        }

        return str_replace(['\\', ',', ' ', '='], ['\\\\', '\\,', '\\ ', '\\='], $v);
    }
}
