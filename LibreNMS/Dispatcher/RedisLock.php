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
    public const string STATUS_ACQUIRED = 'acquired';

    public const string STATUS_BUSY = 'busy';

    public const string STATUS_UNAVAILABLE = 'unavailable';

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

    /** @var array<string, string> Last acquired token per lock name (fallback when caller omits explicit token). */
    private array $lastTokens = [];

    /** @var array<string, float> Expiration timestamps for $lastTokens so TTL-only claim leases never leak memory. */
    private array $lastTokenExpiry = [];

    private float $lastLocalPrune = 0.0;

    private float $lastReconnectAttempt = 0.0;

    private readonly bool $preferDistributed;

    public function __construct(
        private readonly string $prefix = 'librenms:dispatcher:',
        private readonly string $ownerId = '',
        private ?Connection $redis = null,
        private readonly ?string $connectionName = null,
        private readonly bool $requireDistributed = false,
    ) {
        $this->preferDistributed = $this->redis instanceof Connection || $this->requireDistributed;
    }

    /**
     * Create a lock manager using Laravel's configured Redis connection when available.
     */
    public static function fromLaravel(
        ?string $connection = null,
        string $prefix = 'librenms:dispatcher:',
        string $ownerId = '',
        bool $requireDistributed = false,
    ): self {
        $owner = $ownerId !== '' ? $ownerId : (gethostname() ?: 'node') . ':' . getmypid() . ':' . bin2hex(random_bytes(6));

        try {
            $conn = Redis::connection($connection);
            self::probeConnection($conn, $prefix);

            return new self($prefix, $owner, $conn, $connection, $requireDistributed);
        } catch (\Throwable) {
            return new self($prefix, $owner, null, $connection, $requireDistributed);
        }
    }

    public function shouldReconnect(): bool
    {
        return $this->preferDistributed && ! $this->redis instanceof Connection;
    }

    public function reconnect(float $minIntervalSeconds = 10.0): bool
    {
        if (! $this->preferDistributed) {
            return false;
        }

        $now = microtime(true);
        if ($minIntervalSeconds > 0.0 && ($now - $this->lastReconnectAttempt) < $minIntervalSeconds) {
            return false;
        }
        $this->lastReconnectAttempt = $now;

        try {
            Redis::purge($this->connectionName);
            $conn = Redis::connection($this->connectionName);
            self::probeConnection($conn, $this->prefix);
            $this->redis = $conn;

            return true;
        } catch (\Throwable) {
            $this->redis = null;

            return false;
        }
    }

    /**
     * Probe Redis liveness safely on both standalone and Cluster connections.
     * PhpRedis \RedisCluster::ping() requires a routing key/slot argument, so cluster
     * connections probe with a single-key GET instead of parameterless PING.
     */
    private static function probeConnection(Connection $conn, string $prefix): void
    {
        $rawClient = $conn->client();
        $isCluster = (is_object($rawClient) && is_a($rawClient, 'RedisCluster'))
            || str_contains($conn::class, 'Cluster');

        if ($isCluster) {
            $conn->get($prefix . '__ping__');

            return;
        }

        $conn->command('PING');
    }

    public function isDistributed(): bool
    {
        return $this->redis instanceof Connection;
    }

    public function coordinationMode(): string
    {
        if ($this->redis instanceof Connection) {
            return 'enabled';
        }

        return $this->preferDistributed ? 'unavailable' : 'local';
    }

    public function ownerId(): string
    {
        return $this->ownerId !== '' ? $this->ownerId : 'local';
    }

    public function localLockCount(): int
    {
        return count($this->localLocks);
    }

    public function acquire(string $name, int $ttlSeconds = 300): bool
    {
        return $this->acquireStatus($name, $ttlSeconds) === self::STATUS_ACQUIRED;
    }

    /**
     * Tri-state lock acquisition distinguishing acquired, busy (held by peer), and unavailable (Redis outage).
     */
    public function acquireStatus(string $name, int $ttlSeconds = 300): string
    {
        return $this->acquireLease($name, $ttlSeconds)['status'];
    }

    /**
     * Tri-state lock acquisition returning a unique per-acquisition lease token.
     * Callers should pass the returned token to renew(), release(), and isHeldByUs()
     * so a delayed callback from an earlier lease can never delete a replacement lease.
     *
     * @return array{status: string, token: ?string}
     */
    public function acquireLease(string $name, int $ttlSeconds = 300): array
    {
        $ttl = max(1, $ttlSeconds);
        $key = $this->prefix . $name;
        $token = $this->ownerId() . ':' . bin2hex(random_bytes(8));
        $now = microtime(true);
        $this->pruneExpiredLocalLocks($now, force: false);

        if ($this->redis instanceof Connection) {
            try {
                /** @phpstan-ignore arguments.count, argument.type */
                $res = $this->redis->set($key, $token, 'EX', $ttl, 'NX');
                $ok = $res === true || ((is_string($res) || $res instanceof \Stringable) && (string) $res === 'OK');
                if ($ok) {
                    $this->lastTokens[$key] = $token;
                    $this->lastTokenExpiry[$key] = $now + $ttl;

                    return ['status' => self::STATUS_ACQUIRED, 'token' => $token];
                }

                return ['status' => self::STATUS_BUSY, 'token' => null];
            } catch (\Throwable) {
                if ($this->preferDistributed) {
                    $this->redis = null;
                }

                return ['status' => self::STATUS_UNAVAILABLE, 'token' => null];
            }
        }

        if ($this->preferDistributed) {
            return ['status' => self::STATUS_UNAVAILABLE, 'token' => null];
        }

        $existing = $this->localLocks[$key] ?? null;
        if ($existing !== null && $existing['expires_at'] > $now) {
            return ['status' => self::STATUS_BUSY, 'token' => null];
        }

        $this->localLocks[$key] = [
            'owner' => $token,
            'expires_at' => $now + $ttl,
        ];
        $this->lastTokens[$key] = $token;
        $this->lastTokenExpiry[$key] = $now + $ttl;

        return ['status' => self::STATUS_ACQUIRED, 'token' => $token];
    }

    /**
     * Prune expired local lock and distributed token cache entries on a fixed 60s cadence.
     */
    public function pruneExpiredLocalLocks(?float $now = null, bool $force = true): void
    {
        $ts = $now ?? microtime(true);
        if (! $force && ($ts - $this->lastLocalPrune) < 60.0) {
            return;
        }
        $this->lastLocalPrune = $ts;
        foreach ($this->localLocks as $k => $entry) {
            if ($entry['expires_at'] <= $ts) {
                unset($this->localLocks[$k], $this->lastTokens[$k], $this->lastTokenExpiry[$k]);
            }
        }
        foreach ($this->lastTokenExpiry as $k => $exp) {
            if ($exp <= $ts) {
                unset($this->lastTokens[$k], $this->lastTokenExpiry[$k]);
            }
        }
    }

    public function renew(string $name, int $ttlSeconds = 300, ?string $token = null): bool
    {
        $ttl = max(1, $ttlSeconds);
        $key = $this->prefix . $name;
        $expectedToken = $token ?? ($this->lastTokens[$key] ?? $this->ownerId());

        if ($this->redis instanceof Connection) {
            try {
                /** @phpstan-ignore arguments.count, argument.type, argument.type */
                $res = $this->redis->eval(self::LUA_RENEW, 1, $key, $expectedToken, (string) $ttl);

                return (int) $res === 1;
            } catch (\Throwable) {
                if ($this->preferDistributed) {
                    $this->redis = null;
                }

                return false;
            }
        }

        if ($this->preferDistributed) {
            return false;
        }

        $now = microtime(true);
        $existing = $this->localLocks[$key] ?? null;
        if ($existing === null || $existing['expires_at'] <= $now || $existing['owner'] !== $expectedToken) {
            return false;
        }

        $this->localLocks[$key]['expires_at'] = $now + $ttl;

        return true;
    }

    public function release(string $name, ?string $token = null): bool
    {
        $key = $this->prefix . $name;
        $expectedToken = $token ?? ($this->lastTokens[$key] ?? $this->ownerId());

        if ($this->redis instanceof Connection) {
            try {
                /** @phpstan-ignore arguments.count, argument.type, argument.type */
                $res = $this->redis->eval(self::LUA_UNLOCK, 1, $key, $expectedToken);
                $ok = (int) $res === 1;
                if ($ok && ($this->lastTokens[$key] ?? null) === $expectedToken) {
                    unset($this->lastTokens[$key], $this->lastTokenExpiry[$key]);
                }

                return $ok;
            } catch (\Throwable) {
                if ($this->preferDistributed) {
                    $this->redis = null;
                }

                return false;
            }
        }

        if ($this->preferDistributed) {
            return false;
        }

        $existing = $this->localLocks[$key] ?? null;
        if ($existing === null || $existing['owner'] !== $expectedToken) {
            return false;
        }

        unset($this->localLocks[$key]);
        if (($this->lastTokens[$key] ?? null) === $expectedToken) {
            unset($this->lastTokens[$key]);
        }

        return true;
    }

    public function isHeldByUs(string $name, ?string $token = null): bool
    {
        $key = $this->prefix . $name;
        $expectedToken = $token ?? ($this->lastTokens[$key] ?? $this->ownerId());

        if ($this->redis instanceof Connection) {
            try {
                $val = $this->redis->get($key);

                return is_string($val) && $val === $expectedToken;
            } catch (\Throwable) {
                if ($this->preferDistributed) {
                    $this->redis = null;
                }

                return false;
            }
        }

        if ($this->preferDistributed) {
            return false;
        }

        $existing = $this->localLocks[$key] ?? null;

        return $existing !== null
            && $existing['expires_at'] > microtime(true)
            && $existing['owner'] === $expectedToken;
    }
}
