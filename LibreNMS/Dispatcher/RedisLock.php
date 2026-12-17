<?php

declare(strict_types=1);

namespace LibreNMS\Dispatcher;

use Illuminate\Redis\Connections\Connection;
use Illuminate\Support\Facades\Redis;

/**
 * Atomic distributed lock manager backed by Laravel's Redis connection and Lua scripts,
 * with a safe local in-memory fallback when Redis is not configured.
 */
final class RedisLock
{
    private const string LUA_RENEW = <<<'LUA'
if redis.call("GET", KEYS[1]) == ARGV[1] then
    return redis.call("EXPIRE", KEYS[1], tonumber(ARGV[2]))
end
return 0
LUA;

    private const string LUA_UNLOCK = <<<'LUA'
if redis.call("GET", KEYS[1]) == ARGV[1] then
    return redis.call("DEL", KEYS[1])
end
return 0
LUA;

    /** @var array<string, array{owner: string, expires_at: float}> */
    private array $localLocks = [];

    public function __construct(
        private readonly string $prefix = 'librenms:dispatcher:',
        private readonly string $ownerId = '',
        private readonly ?Connection $redis = null,
    ) {
    }

    /**
     * Create a lock manager using Laravel's configured Redis connection when available.
     */
    public static function fromLaravel(?string $connection = null, string $prefix = 'librenms:dispatcher:', string $ownerId = ''): self
    {
        $owner = $ownerId !== '' ? $ownerId : (gethostname() ?: 'node') . ':' . getmypid();

        try {
            $conn = Redis::connection($connection);
            $conn->command('PING');

            return new self($prefix, $owner, $conn);
        } catch (\Throwable) {
            return new self($prefix, $owner);
        }
    }

    public function isDistributed(): bool
    {
        return $this->redis instanceof Connection;
    }

    public function ownerId(): string
    {
        return $this->ownerId !== '' ? $this->ownerId : 'local';
    }

    public function acquire(string $name, int $ttlSeconds = 300): bool
    {
        $ttl = max(1, $ttlSeconds);
        $key = $this->prefix . $name;

        if ($this->redis instanceof Connection) {
            try {
                /** @phpstan-ignore arguments.count, argument.type */
                $res = $this->redis->set($key, $this->ownerId(), 'EX', $ttl, 'NX');

                return $res === true || ((is_string($res) || $res instanceof \Stringable) && (string) $res === 'OK');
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

        if ($this->redis instanceof Connection) {
            try {
                /** @phpstan-ignore arguments.count, argument.type, argument.type */
                $res = $this->redis->eval(self::LUA_RENEW, 1, $key, $this->ownerId(), (string) $ttl);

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

        if ($this->redis instanceof Connection) {
            try {
                /** @phpstan-ignore arguments.count, argument.type, argument.type */
                $res = $this->redis->eval(self::LUA_UNLOCK, 1, $key, $this->ownerId());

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

        if ($this->redis instanceof Connection) {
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
