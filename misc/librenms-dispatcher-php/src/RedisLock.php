<?php

declare(strict_types=1);

namespace LibreNMS\DispatcherPhp;

/**
 * Atomic distributed lock manager backed by Redis Lua scripts,
 * with a safe local in-memory fallback when Redis is not configured.
 */
final class RedisLock
{
    private const LUA_RENEW = <<<'LUA'
if redis.call("GET", KEYS[1]) == ARGV[1] then
    return redis.call("EXPIRE", KEYS[1], tonumber(ARGV[2]))
end
return 0
LUA;

    private const LUA_UNLOCK = <<<'LUA'
if redis.call("GET", KEYS[1]) == ARGV[1] then
    return redis.call("DEL", KEYS[1])
end
return 0
LUA;

    /** @var array<string, array{owner: string, expires_at: float}> */
    private array $localLocks = [];

    private ?object $redis = null;

    public function __construct(
        private readonly string $prefix = 'librenms:dispatcher:',
        private readonly string $ownerId = '',
        ?object $redis = null,
    ) {
        $this->redis = $redis;
    }

    public static function connect(
        string $host,
        int $port = 6379,
        ?string $password = null,
        int $database = 0,
        string $prefix = 'librenms:dispatcher:',
        string $ownerId = '',
    ): self {
        $owner = $ownerId !== '' ? $ownerId : (gethostname() ?: 'node') . ':' . getmypid();

        if (! class_exists(\Redis::class) || $host === '') {
            return new self($prefix, $owner, null);
        }

        try {
            $client = new \Redis();
            $client->connect($host, $port, 2.0);
            if ($password !== null && $password !== '') {
                $client->auth($password);
            }
            if ($database > 0) {
                $client->select($database);
            }

            return new self($prefix, $owner, $client);
        } catch (\Throwable) {
            return new self($prefix, $owner, null);
        }
    }

    public function isDistributed(): bool
    {
        return $this->redis !== null;
    }

    public function ownerId(): string
    {
        return $this->ownerId !== '' ? $this->ownerId : 'local';
    }

    public function acquire(string $name, int $ttlSeconds = 300): bool
    {
        $ttl = max(1, $ttlSeconds);
        $key = $this->prefix . $name;

        if ($this->redis !== null) {
            try {
                /** @var bool $ok */
                $ok = $this->redis->set($key, $this->ownerId(), ['nx', 'ex' => $ttl]);

                return $ok === true;
            } catch (\Throwable) {
                return false;
            }
        }

        $now = microtime(true);
        $existing = $this->localLocks[$key] ?? null;
        if ($existing !== null && $existing['expires_at'] > $now) {
            return false;
        }

        $this->localLocks[$key] = [
            'owner' => $this->ownerId(),
            'expires_at' => $now + $ttl,
        ];

        return true;
    }

    public function renew(string $name, int $ttlSeconds = 300): bool
    {
        $ttl = max(1, $ttlSeconds);
        $key = $this->prefix . $name;

        if ($this->redis !== null) {
            try {
                $res = $this->redis->eval(self::LUA_RENEW, [$key, $this->ownerId(), (string) $ttl], 1);

                return (int) $res === 1;
            } catch (\Throwable) {
                return false;
            }
        }

        $now = microtime(true);
        $existing = $this->localLocks[$key] ?? null;
        if ($existing === null || $existing['expires_at'] <= $now || $existing['owner'] !== $this->ownerId()) {
            return false;
        }

        $this->localLocks[$key]['expires_at'] = $now + $ttl;

        return true;
    }

    public function release(string $name): bool
    {
        $key = $this->prefix . $name;

        if ($this->redis !== null) {
            try {
                $res = $this->redis->eval(self::LUA_UNLOCK, [$key, $this->ownerId()], 1);

                return (int) $res === 1;
            } catch (\Throwable) {
                return false;
            }
        }

        $existing = $this->localLocks[$key] ?? null;
        if ($existing === null || $existing['owner'] !== $this->ownerId()) {
            return false;
        }

        unset($this->localLocks[$key]);

        return true;
    }

    public function isHeldByUs(string $name): bool
    {
        $key = $this->prefix . $name;

        if ($this->redis !== null) {
            try {
                $val = $this->redis->get($key);

                return is_string($val) && $val === $this->ownerId();
            } catch (\Throwable) {
                return false;
            }
        }

        $existing = $this->localLocks[$key] ?? null;

        return $existing !== null
            && $existing['expires_at'] > microtime(true)
            && $existing['owner'] === $this->ownerId();
    }
}
