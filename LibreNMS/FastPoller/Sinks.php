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

    /** @var array<string, string> */
    private const array MODULE_FLAGS = [
        'ports_ok' => 'ports',
        'procs_ok' => 'processors',
        'mems_ok' => 'mempools',
        'sensors_ok' => 'sensors',
        'storage_ok' => 'storage',
        'bgp_ok' => 'bgp-peers',
    ];

    /** @param array<int, array{device_id:int, ts:int, ports_ok:?bool, procs_ok:?bool, mems_ok:?bool, sensors_ok?:?bool, storage_ok?:?bool, bgp_ok?:?bool}> $deviceStates */
    public static function writeRedis(Config $cfg, array $deviceStates): int
    {
        if (! $cfg->get('redis', 'enabled', false) || $deviceStates === []) {
            return 0;
        }
        $conn = self::parseRedisUrl((string) $cfg->get('redis', 'url', 'redis://127.0.0.1:6379/0'));
        $host = $conn['host'];
        $port = $conn['port'];
        $user = $conn['user'];
        $pass = $conn['pass'];
        $scheme = $conn['scheme'];
        $db = $conn['db'];
        $prefix = trim((string) $cfg->get('redis', 'key_prefix', 'librenms:fastpoller'), ':');
        if ($prefix === '') {
            $prefix = 'librenms:fastpoller';
        }
        $ttl = max(30, (int) $cfg->get('redis', 'ttl_secs', 120));
        $ttlStr = (string) $ttl;

        if (! class_exists(\Redis::class)) {
            return self::writeRedisResp($host, $port, $user, $pass, $scheme, $db, $prefix, $ttl, $deviceStates);
        }

        $redis = new \Redis();
        if ($scheme === 'unix') {
            $connected = $redis->connect($host);
        } else {
            $connectHost = ($scheme === 'rediss' || $scheme === 'tls') ? 'tls://' . self::bracketIpv6($host) : self::bracketIpv6($host);
            $connected = $redis->connect($connectHost, $port, 2.0);
        }
        if (! $connected) {
            throw new \RuntimeException("Redis connect failed ({$host}:{$port})");
        }
        if (($pass !== null && $pass !== '') || ($user !== null && $user !== '')) {
            $authArg = ($user !== null && $user !== '') ? [$user, $pass ?? ''] : $pass;
            if (! $redis->auth($authArg)) {
                $redis->close();
                throw new \RuntimeException('Redis AUTH failed');
            }
        }
        if ($db > 0 && ! $redis->select($db)) {
            $redis->close();
            throw new \RuntimeException("Redis SELECT {$db} failed");
        }

        $written = 0;
        try {
            foreach (array_chunk($deviceStates, 500) as $chunk) {
                $pipe = $redis->multi(\Redis::PIPELINE);
                $isSuccessOp = [];
                foreach ($chunk as $st) {
                    $did = $st['device_id'];
                    $ts = (string) $st['ts'];
                    foreach (self::MODULE_FLAGS as $flag => $mod) {
                        if (! array_key_exists($flag, $st) || $st[$flag] === null) {
                            // Module was not attempted by this sidecar; leave untouched
                            continue;
                        }
                        $k = "{$prefix}:device:{$did}:{$mod}";
                        if ($st[$flag]) {
                            $pipe->eval(self::LUA_SET_IF_NEWER, [$k, $ts, $ttlStr], 1);
                            $isSuccessOp[] = true;
                        } else {
                            // Record timestamped failure and remove ts so delayed older successes cannot override it
                            $pipe->eval(self::LUA_DEL_IF_NOT_NEWER, [$k, $ts, $ttlStr], 1);
                            $isSuccessOp[] = false;
                        }
                    }
                }
                $results = $pipe->exec();
                if (! is_array($results) || count($results) !== count($isSuccessOp)) {
                    $lastErr = $redis->getLastError() ?? '';
                    throw self::formatRedisClusterOrGenericError('Redis pipeline execution failed', $lastErr);
                }
                foreach ($results as $idx => $val) {
                    if ($val === false) {
                        $lastErr = $redis->getLastError() ?? '';
                        throw self::formatRedisClusterOrGenericError('Redis pipeline command returned error', $lastErr);
                    }
                    if (($isSuccessOp[$idx] ?? false) && (int) $val === 1) {
                        $written++;
                    }
                }
            }
        } catch (\Throwable $throwable) {
            if (self::isRedisClusterErrorMessage($throwable->getMessage())) {
                throw self::formatRedisClusterOrGenericError('Redis write failed', $throwable->getMessage(), $throwable);
            }
            throw $throwable;
        } finally {
            $redis->close();
        }

        return $written;
    }

    /**
     * Invalidate Redis skip markers for ALL attempted devices/modules when a required sink write fails,
     * comparing timestamps atomically so an older attempt can never erase a newer success.
     *
     * @param  array<int, array{device_id:int, ts:int, ports_ok:?bool, procs_ok:?bool, mems_ok:?bool, sensors_ok?:?bool, storage_ok?:?bool, bgp_ok?:?bool}>  $deviceStates
     */
    public static function invalidateRedis(Config $cfg, array $deviceStates): int
    {
        if (! $cfg->get('redis', 'enabled', false) || $deviceStates === []) {
            return 0;
        }
        $conn = self::parseRedisUrl((string) $cfg->get('redis', 'url', 'redis://127.0.0.1:6379/0'));
        $host = $conn['host'];
        $port = $conn['port'];
        $user = $conn['user'];
        $pass = $conn['pass'];
        $scheme = $conn['scheme'];
        $db = $conn['db'];
        $prefix = trim((string) $cfg->get('redis', 'key_prefix', 'librenms:fastpoller'), ':');
        if ($prefix === '') {
            $prefix = 'librenms:fastpoller';
        }
        $ttlStr = (string) max(30, (int) $cfg->get('redis', 'ttl_secs', 120));

        $entries = [];
        foreach ($deviceStates as $st) {
            $did = $st['device_id'];
            $ts = (string) $st['ts'];
            foreach (self::MODULE_FLAGS as $flag => $mod) {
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
                if ($scheme === 'unix') {
                    $connected = $redis->connect($host);
                } else {
                    $connectHost = ($scheme === 'rediss' || $scheme === 'tls') ? 'tls://' . self::bracketIpv6($host) : self::bracketIpv6($host);
                    $connected = $redis->connect($connectHost, $port, 2.0);
                }
                if (! $connected) {
                    return 0;
                }
                try {
                    if (($pass !== null && $pass !== '') || ($user !== null && $user !== '')) {
                        $authArg = ($user !== null && $user !== '') ? [$user, $pass ?? ''] : $pass;
                        if (! $redis->auth($authArg)) {
                            return 0;
                        }
                    }
                    if ($db > 0 && ! $redis->select($db)) {
                        return 0;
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

                    return $deleted;
                } finally {
                    $redis->close();
                }
            }

            $sock = self::openRespSocket($host, $port, $scheme, $user, $pass, $db);
            if ($sock === null) {
                return 0;
            }
            $deleted = 0;
            try {
                $shaDel = self::respScriptLoad($sock, self::LUA_DEL_IF_NOT_NEWER);
                $chunkLimit = $shaDel !== null ? 250 : 32;
                foreach (array_chunk($entries, $chunkLimit) as $chunk) {
                    $buf = '';
                    foreach ($chunk as [$k, $ts]) {
                        $buf .= $shaDel !== null
                            ? self::respEncode(['EVALSHA', $shaDel, '1', $k, $ts, $ttlStr])
                            : self::respEncode(['EVAL', self::LUA_DEL_IF_NOT_NEWER, '1', $k, $ts, $ttlStr]);
                    }
                    if (! self::writeAllStream($sock, $buf)) {
                        break;
                    }
                    for ($i = 0; $i < count($chunk); $i++) {
                        $reply = fgets($sock);
                        if ($reply === false || str_starts_with($reply, '-')) {
                            break 2;
                        }
                        if (trim($reply) === ':1') {
                            $deleted++;
                        }
                    }
                }
            } finally {
                fclose($sock);
            }

            return $deleted;
        } catch (\Throwable) {
            return 0;
        }
    }

    /**
     * Zero-dependency pure-PHP TCP RESP pipelined fallback when ext-redis (php-redis) is not installed.
     *
     * @param  array<int, array{device_id:int, ts:int, ports_ok:?bool, procs_ok:?bool, mems_ok:?bool, sensors_ok?:?bool, storage_ok?:?bool, bgp_ok?:?bool}>  $deviceStates
     */
    private static function writeRedisResp(
        string $host,
        int $port,
        ?string $user,
        ?string $pass,
        string $scheme,
        int $db,
        string $prefix,
        int $ttl,
        array $deviceStates,
    ): int {
        $sock = self::openRespSocket($host, $port, $scheme, $user, $pass, $db);
        if ($sock === null) {
            throw new \RuntimeException("Redis RESP connect/auth failed ({$host}:{$port})");
        }

        $written = 0;
        $ttlStr = (string) $ttl;
        try {
            $shaSet = self::respScriptLoad($sock, self::LUA_SET_IF_NEWER);
            $shaDel = self::respScriptLoad($sock, self::LUA_DEL_IF_NOT_NEWER);
            $chunkLimit = ($shaSet !== null && $shaDel !== null) ? 250 : 32;

            foreach (array_chunk($deviceStates, $chunkLimit) as $chunk) {
                $attempt = 0;
                while (true) {
                    $attempt++;
                    $buf = '';
                    $isSuccessOp = [];
                    foreach ($chunk as $st) {
                        $did = $st['device_id'];
                        $ts = (string) $st['ts'];
                        foreach (self::MODULE_FLAGS as $flag => $mod) {
                            if (! array_key_exists($flag, $st) || $st[$flag] === null) {
                                continue;
                            }
                            $k = "{$prefix}:device:{$did}:{$mod}";
                            if ($st[$flag]) {
                                $buf .= $shaSet !== null
                                    ? self::respEncode(['EVALSHA', $shaSet, '1', $k, $ts, $ttlStr])
                                    : self::respEncode(['EVAL', self::LUA_SET_IF_NEWER, '1', $k, $ts, $ttlStr]);
                                $isSuccessOp[] = true;
                            } else {
                                $buf .= $shaDel !== null
                                    ? self::respEncode(['EVALSHA', $shaDel, '1', $k, $ts, $ttlStr])
                                    : self::respEncode(['EVAL', self::LUA_DEL_IF_NOT_NEWER, '1', $k, $ts, $ttlStr]);
                                $isSuccessOp[] = false;
                            }
                        }
                    }
                    if ($isSuccessOp === []) {
                        break;
                    }
                    if (! self::writeAllStream($sock, $buf)) {
                        throw new \RuntimeException('Redis RESP short write');
                    }
                    $chunkWritten = 0;
                    $sawNoScript = false;
                    $firstError = null;
                    foreach ($isSuccessOp as $isOk) {
                        $line = fgets($sock);
                        if ($line === false) {
                            throw new \RuntimeException('Redis RESP read failed');
                        }
                        if (str_starts_with($line, '-')) {
                            $errText = trim($line);
                            if (str_starts_with($errText, '-NOSCRIPT')) {
                                $sawNoScript = true;
                                continue;
                            }
                            $firstError ??= $errText;
                            continue;
                        }
                        if ($isOk && trim($line) === ':1') {
                            $chunkWritten++;
                        }
                    }
                    if ($firstError !== null) {
                        throw self::formatRedisClusterOrGenericError('Redis RESP error', $firstError);
                    }
                    if ($sawNoScript && $attempt === 1) {
                        // Reload scripts after SCRIPT FLUSH / failover and retry chunk once (falls back to EVAL if reload fails)
                        $shaSet = self::respScriptLoad($sock, self::LUA_SET_IF_NEWER);
                        $shaDel = self::respScriptLoad($sock, self::LUA_DEL_IF_NOT_NEWER);
                        continue;
                    }
                    if ($sawNoScript) {
                        throw new \RuntimeException('Redis RESP error: -NOSCRIPT persisted after reload');
                    }
                    $written += $chunkWritten;
                    break;
                }
            }
        } finally {
            fclose($sock);
        }

        return $written;
    }

    /**
     * @return array{scheme: string, host: string, port: int, user: ?string, pass: ?string, db: int}
     */
    public static function parseRedisUrl(string $rawUrl): array
    {
        $trimmed = trim($rawUrl);
        if ($trimmed === '') {
            throw new \InvalidArgumentException('Redis URL must not be empty');
        }

        // Parse unix://[user[:pass]@]/path/to.sock[?query] explicitly before parse_url(), which rejects unix:///path
        if (stripos($trimmed, 'unix://') === 0) {
            $rest = substr($trimmed, 7);
            $query = '';
            $qPos = strpos($rest, '?');
            if ($qPos !== false) {
                $query = substr($rest, $qPos + 1);
                $rest = substr($rest, 0, $qPos);
            }
            if (preg_match('/^(?:([^\/@]+)@)?(\/.+)$/', $rest, $m) !== 1) {
                throw new \InvalidArgumentException("Invalid unix Redis URL: {$rawUrl}");
            }
            $user = null;
            $pass = null;
            if ($m[1] !== '') {
                $colon = strpos($m[1], ':');
                if ($colon !== false) {
                    $rawUser = substr($m[1], 0, $colon);
                    $rawPass = substr($m[1], $colon + 1);
                    $user = $rawUser !== '' ? rawurldecode($rawUser) : null;
                    $pass = $rawPass !== '' ? rawurldecode($rawPass) : null;
                } else {
                    $user = rawurldecode($m[1]);
                }
            }
            $sockPath = '/' . ltrim($m[2], '/');
            if ($sockPath === '/') {
                throw new \InvalidArgumentException("Invalid unix Redis URL (empty socket path): {$rawUrl}");
            }
            $db = 0;
            if ($query !== '') {
                $qp = [];
                parse_str($query, $qp);
                if (isset($qp['db']) && is_string($qp['db']) && ctype_digit($qp['db'])) {
                    $db = (int) $qp['db'];
                }
            }

            return ['scheme' => 'unix', 'host' => $sockPath, 'port' => 0, 'user' => $user, 'pass' => $pass, 'db' => $db];
        }

        $u = parse_url($trimmed);
        if ($u === false || ! isset($u['host']) || trim((string) $u['host'], '[]') === '') {
            throw new \InvalidArgumentException("Invalid Redis URL: {$rawUrl}");
        }
        $scheme = strtolower((string) ($u['scheme'] ?? 'redis'));
        $user = isset($u['user']) && $u['user'] !== '' ? rawurldecode((string) $u['user']) : null;
        $pass = isset($u['pass']) && $u['pass'] !== '' ? rawurldecode((string) $u['pass']) : null;
        $db = 0;
        if (isset($u['path'])) {
            $dbRaw = ltrim($u['path'], '/');
            if ($dbRaw !== '' && ctype_digit($dbRaw)) {
                $db = (int) $dbRaw;
            }
        }
        if ($db === 0 && isset($u['query'])) {
            $qp = [];
            parse_str($u['query'], $qp);
            if (isset($qp['db']) && is_string($qp['db']) && ctype_digit($qp['db'])) {
                $db = (int) $qp['db'];
            }
        }

        return [
            'scheme' => $scheme,
            'host' => trim((string) $u['host'], '[]'),
            'port' => (int) ($u['port'] ?? 6379),
            'user' => $user,
            'pass' => $pass,
            'db' => $db,
        ];
    }

    private static function isRedisClusterErrorMessage(string $msg): bool
    {
        return str_contains($msg, 'MOVED ') || str_contains($msg, 'ASK ') || str_contains($msg, 'CLUSTERDOWN');
    }

    private static function formatRedisClusterOrGenericError(string $context, string $detail, ?\Throwable $previous = null): \RuntimeException
    {
        if (self::isRedisClusterErrorMessage($detail)) {
            return new \RuntimeException(
                "{$context}: Redis Cluster redirect/error is not supported by FastPoller standalone client ({$detail}). "
                . 'Point FastPoller at a standalone/proxy Redis endpoint.',
                0,
                $previous
            );
        }

        return new \RuntimeException($detail !== '' ? "{$context}: {$detail}" : $context, 0, $previous);
    }

    /** @return resource|null */
    private static function openRespSocket(string $host, int $port, string $scheme, ?string $user, ?string $pass, int $db)
    {
        if ($scheme === 'unix') {
            $target = 'unix://' . $host;
        } else {
            $proto = ($scheme === 'rediss' || $scheme === 'tls') ? 'tls' : 'tcp';
            $target = "{$proto}://" . self::bracketIpv6($host) . ":{$port}";
        }
        $sock = @stream_socket_client($target, $errno, $errstr, 2.0);
        if (! is_resource($sock)) {
            return null;
        }
        stream_set_timeout($sock, 5);

        if (($pass !== null && $pass !== '') || ($user !== null && $user !== '')) {
            $authCmd = ($user !== null && $user !== '') ? ['AUTH', $user, $pass ?? ''] : ['AUTH', (string) $pass];
            if (! self::writeAllStream($sock, self::respEncode($authCmd))) {
                fclose($sock);

                return null;
            }
            $reply = fgets($sock);
            if ($reply === false || ! str_starts_with($reply, '+')) {
                fclose($sock);

                return null;
            }
        }
        if ($db > 0) {
            if (! self::writeAllStream($sock, self::respEncode(['SELECT', (string) $db]))) {
                fclose($sock);

                return null;
            }
            $reply = fgets($sock);
            if ($reply === false || ! str_starts_with($reply, '+')) {
                fclose($sock);

                return null;
            }
        }

        return $sock;
    }

    /** @param resource $sock */
    private static function respScriptLoad($sock, string $lua): ?string
    {
        if (! self::writeAllStream($sock, self::respEncode(['SCRIPT', 'LOAD', $lua]))) {
            return null;
        }
        $hdr = fgets($sock);
        if ($hdr === false || ! str_starts_with($hdr, '$')) {
            return null;
        }
        $len = (int) substr(trim($hdr), 1);
        if ($len <= 0) {
            return null;
        }
        $sha = self::readExactStream($sock, $len + 2);
        if ($sha === null) {
            return null;
        }

        return substr($sha, 0, $len);
    }

    /** @param resource $sock */
    private static function readExactStream($sock, int $bytes): ?string
    {
        $buf = '';
        $remaining = $bytes;
        while ($remaining > 0) {
            $chunk = fread($sock, $remaining);
            if ($chunk === false || $chunk === '') {
                return null;
            }
            $buf .= $chunk;
            $remaining -= strlen($chunk);
        }

        return $buf;
    }

    /** @param list<string> $parts */
    private static function respEncode(array $parts): string
    {
        $out = '*' . count($parts) . "\r\n";
        foreach ($parts as $p) {
            $out .= '$' . strlen($p) . "\r\n" . $p . "\r\n";
        }

        return $out;
    }

    /** @param resource $stream */
    private static function writeAllStream($stream, string $data): bool
    {
        $len = strlen($data);
        $off = 0;
        while ($off < $len) {
            $n = @fwrite($stream, $off === 0 ? $data : substr($data, $off));
            if ($n === false || $n === 0) {
                return false;
            }
            $off += $n;
        }

        return true;
    }

    private static function bracketIpv6(string $host): string
    {
        $clean = trim($host, '[]');

        return str_contains($clean, ':') ? "[{$clean}]" : $clean;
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
        if (str_starts_with($addr, 'unix:')) {
            $target = 'unix:///' . ltrim(substr($addr, 5), '/');
        } else {
            $tcpAddr = preg_replace('/^tcp:\/{0,2}/i', '', $addr) ?? $addr;
            $target = 'tcp://' . $tcpAddr;
        }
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

        try {
            foreach (array_chunk($items, $batchSize) as $chunk) {
                $writeAll($sock, "BATCH\n");
                $goAhead = fgets($sock);
                if ($goAhead === false || ! str_starts_with($goAhead, '0')) {
                    throw new \RuntimeException('rrdcached BATCH rejected: ' . trim((string) $goAhead));
                }
                // Strip any embedded newlines to prevent BATCH protocol framing injection
                $lines = array_map(
                    static fn (array $item): string => str_replace(["\r", "\n"], '', $item['line']),
                    $chunk
                );
                $writeAll($sock, implode("\n", $lines) . "\n.\n");
                $header = fgets($sock);
                if ($header === false || ! preg_match('/^(\d+)/', $header, $m)) {
                    throw new \RuntimeException('rrdcached unexpected BATCH response: ' . trim((string) $header));
                }
                $errs = (int) $m[1];
                for ($i = 0; $i < $errs; $i++) {
                    $errLine = fgets($sock);
                    if ($errLine === false) {
                        throw new \RuntimeException('rrdcached connection dropped mid-error list');
                    }
                    if (preg_match('/^(\d+)\s+/', $errLine, $em)) {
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
        } finally {
            fclose($sock);
        }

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
                $headers[] = "Authorization: Bearer {$token}";
            }
            if ($useGzip && function_exists('gzencode')) {
                $encoded = gzencode($body, 1);
                if ($encoded !== false) {
                    $body = $encoded;
                    $headers[] = 'Content-Encoding: gzip';
                }
            }
            curl_setopt_array($ch, [
                CURLOPT_URL => $url,
                CURLOPT_POST => true,
                CURLOPT_POSTFIELDS => $body,
                CURLOPT_HTTPHEADER => $headers,
                CURLOPT_RETURNTRANSFER => true,
                CURLOPT_CONNECTTIMEOUT => min(3, $timeoutSec),
                CURLOPT_TIMEOUT => $timeoutSec,
            ]);
            $respBody = curl_exec($ch);
            $code = curl_getinfo($ch, CURLINFO_HTTP_CODE);
            if ($respBody !== false && $code >= 200 && $code < 300) {
                $written += count($chunk);
            } else {
                $err = curl_error($ch);
                fwrite(STDERR, "WARN tsdb batch write failed (HTTP {$code}" . ($err !== '' ? ", {$err}" : '') . ")\n");
                break;
            }
        }

        return $written;
    }

    public static function escapeTag(string $v): string
    {
        $clean = preg_replace('/[\x00-\x1F\x7F]+/', ' ', $v) ?? str_replace(["\r", "\n"], ' ', $v);
        $clean = trim($clean);
        if ($clean === '') {
            return '_blank_';
        }

        return str_replace(['\\', ',', ' ', '='], ['\\\\', '\\,', '\\ ', '\\='], $clean);
    }

    /**
     * Acquire or renew an exclusive writer lease for the configured poller groups.
     * Prevents two fast-poller daemons from writing overlapping SQL/RRD updates to the same group.
     *
     * @param  list<int>  $pollerGroups
     */
    public static function acquireGroupLease(Config $cfg, array $pollerGroups, string $token, int $ttlSeconds = 120): bool
    {
        if (! $cfg->get('redis', 'enabled', false)) {
            return true;
        }
        $conn = self::parseRedisUrl((string) $cfg->get('redis', 'url', 'redis://127.0.0.1:6379/0'));
        $prefix = trim((string) $cfg->get('redis', 'key_prefix', 'librenms:fastpoller'), ':');
        if ($prefix === '') {
            $prefix = 'librenms:fastpoller';
        }
        $sorted = $pollerGroups;
        sort($sorted, SORT_NUMERIC);
        $leaseKey = $sorted === [] ? "{$prefix}:lease:group:all" : "{$prefix}:lease:group:" . implode(',', $sorted);
        $ttl = max(30, $ttlSeconds);

        $luaAcquire = <<<'LUA'
local cur = redis.call("GET", KEYS[1])
if (not cur) or (cur == ARGV[1]) then
    redis.call("SET", KEYS[1], ARGV[1], "EX", tonumber(ARGV[2]))
    return 1
end
return 0
LUA;

        try {
            if (class_exists(\Redis::class)) {
                $redis = new \Redis();
                if ($conn['scheme'] === 'unix') {
                    $connected = $redis->connect($conn['host']);
                } else {
                    $connectHost = ($conn['scheme'] === 'rediss' || $conn['scheme'] === 'tls')
                        ? 'tls://' . self::bracketIpv6($conn['host'])
                        : self::bracketIpv6($conn['host']);
                    $connected = $redis->connect($connectHost, $conn['port'], 2.0);
                }
                if (! $connected) {
                    return false;
                }
                if (($conn['pass'] !== null && $conn['pass'] !== '') || ($conn['user'] !== null && $conn['user'] !== '')) {
                    $authArg = ($conn['user'] !== null && $conn['user'] !== '') ? [$conn['user'], $conn['pass'] ?? ''] : $conn['pass'];
                    if (! $redis->auth($authArg)) {
                        $redis->close();

                        return false;
                    }
                }
                if ($conn['db'] > 0 && ! $redis->select($conn['db'])) {
                    $redis->close();

                    return false;
                }
                try {
                    return (int) $redis->eval($luaAcquire, [$leaseKey, $token, (string) $ttl], 1) === 1;
                } finally {
                    $redis->close();
                }
            }

            if (class_exists(\Illuminate\Support\Facades\Redis::class)) {
                $client = \Illuminate\Support\Facades\Redis::connection()->client();
                if (is_object($client) && method_exists($client, 'executeRaw')) {
                    return (int) $client->executeRaw(['EVAL', $luaAcquire, '1', $leaseKey, $token, (string) $ttl]) === 1;
                }
            }
        } catch (\Throwable) {
            return false;
        }

        return false;
    }

    /**
     * Release the writer lease only if still owned by `$token`.
     *
     * @param  list<int>  $pollerGroups
     */
    public static function releaseGroupLease(Config $cfg, array $pollerGroups, string $token): void
    {
        if (! $cfg->get('redis', 'enabled', false)) {
            return;
        }
        $conn = self::parseRedisUrl((string) $cfg->get('redis', 'url', 'redis://127.0.0.1:6379/0'));
        $prefix = trim((string) $cfg->get('redis', 'key_prefix', 'librenms:fastpoller'), ':');
        if ($prefix === '') {
            $prefix = 'librenms:fastpoller';
        }
        $sorted = $pollerGroups;
        sort($sorted, SORT_NUMERIC);
        $leaseKey = $sorted === [] ? "{$prefix}:lease:group:all" : "{$prefix}:lease:group:" . implode(',', $sorted);

        $luaUnlock = <<<'LUA'
if redis.call("GET", KEYS[1]) == ARGV[1] then
    return redis.call("DEL", KEYS[1])
end
return 0
LUA;

        try {
            if (class_exists(\Redis::class)) {
                $redis = new \Redis();
                if ($conn['scheme'] === 'unix') {
                    $connected = $redis->connect($conn['host']);
                } else {
                    $connectHost = ($conn['scheme'] === 'rediss' || $conn['scheme'] === 'tls')
                        ? 'tls://' . self::bracketIpv6($conn['host'])
                        : self::bracketIpv6($conn['host']);
                    $connected = $redis->connect($connectHost, $conn['port'], 2.0);
                }
                if (! $connected) {
                    return;
                }
                if (($conn['pass'] !== null && $conn['pass'] !== '') || ($conn['user'] !== null && $conn['user'] !== '')) {
                    $authArg = ($conn['user'] !== null && $conn['user'] !== '') ? [$conn['user'], $conn['pass'] ?? ''] : $conn['pass'];
                    if (! $redis->auth($authArg)) {
                        $redis->close();

                        return;
                    }
                }
                if ($conn['db'] > 0 && ! $redis->select($conn['db'])) {
                    $redis->close();

                    return;
                }
                try {
                    $redis->eval($luaUnlock, [$leaseKey, $token], 1);
                } finally {
                    $redis->close();
                }

                return;
            }

            if (class_exists(\Illuminate\Support\Facades\Redis::class)) {
                $client = \Illuminate\Support\Facades\Redis::connection()->client();
                if (is_object($client) && method_exists($client, 'executeRaw')) {
                    $client->executeRaw(['EVAL', $luaUnlock, '1', $leaseKey, $token]);
                }
            }
        } catch (\Throwable) {
            // Best-effort lease release on shutdown
        }
    }
}
