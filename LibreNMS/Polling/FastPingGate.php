<?php

declare(strict_types=1);

namespace LibreNMS\Polling;

use App\Facades\LibrenmsConfig;
use App\Models\Device;
use App\Models\DevicePollingMethod;
use Illuminate\Support\Facades\Log;
use Illuminate\Support\Facades\Redis;
use LibreNMS\Data\Source\Icmp\FpingResponse;
use LibreNMS\Enum\AddressFamily;
use LibreNMS\Enum\FpingExitCode;
use LibreNMS\Enum\PollingMethodType;
use LibreNMS\Polling\Method\Methods\IcmpPollingMethod;

/**
 * Reads high-frequency reachability and RTT published to Redis by `misc/fast-ping`.
 *
 * Opt-in (disabled by default) and fail-safe: if disabled, Redis is unavailable, or the
 * heartbeat is older than `fast_ping.stale_seconds`, LibreNMS falls back automatically
 * to standard `fping` and SNMP probing.
 */
final class FastPingGate
{
    /** @var (callable(string): ?array<string, string>)|null */
    private static $hashReader;

    public static function isEnabled(): bool
    {
        return (bool) LibrenmsConfig::get('fast_ping.enable', false);
    }

    public static function shouldSkipSnmpWhenIcmpDown(): bool
    {
        return self::isEnabled() && (bool) LibrenmsConfig::get('fast_ping.skip_snmp_when_down', true);
    }

    /**
     * Return a fresh `FpingResponse` constructed from the fast-ping Redis hash, or `null`
     * to fall back to standard `fping`.
     */
    public static function readFpingResponse(
        Device $device,
        ?int $now = null,
        ?AddressFamily $addressFamily = null,
    ): ?FpingResponse {
        if (! self::isEnabled() || $device->device_id <= 0) {
            return null;
        }

        $nowTs = $now ?? time();
        $staleSeconds = max(15, (int) LibrenmsConfig::get('fast_ping.stale_seconds', 45));
        $prefix = trim((string) LibrenmsConfig::get('fast_ping.redis_prefix', 'librenms:fastping'), ':');
        if ($prefix === '') {
            $prefix = 'librenms:fastping';
        }

        $key = "{$prefix}:device:{$device->device_id}:icmp";
        $hash = self::readRawHash($key);
        if ($hash === null || ! isset($hash['ts'], $hash['up'], $hash['target'], $hash['xmt'], $hash['rcv']) || ! is_numeric($hash['ts'])) {
            return null;
        }

        // Reject non-binary status or invalid/incomplete counts so missing evidence never becomes a DOWN result
        if (($hash['up'] !== '0' && $hash['up'] !== '1') || ! ctype_digit($hash['xmt']) || ! ctype_digit($hash['rcv'])) {
            return null;
        }

        $targetIp = trim($hash['target'], " \t\n\r\0\x0B[]");
        if ($targetIp === '' || filter_var($targetIp, FILTER_VALIDATE_IP) === false) {
            return null;
        }

        $xmt = (int) $hash['xmt'];
        $rcv = (int) $hash['rcv'];
        if ($xmt < 1 || $rcv > $xmt) {
            return null;
        }

        $isUp = $hash['up'] === '1';
        if (($isUp && $rcv === 0) || (! $isUp && $rcv > 0)) {
            return null;
        }

        $ts = (int) $hash['ts'];
        if (! self::isFreshTimestamp($ts, $staleSeconds, $nowTs)) {
            return null;
        }

        if (! self::matchesTargetAndFamily($device, $targetIp, $addressFamily)) {
            return null;
        }

        // Derive loss deterministically from packet counts, preserving the high-loss live-host guard
        $loss = (int) round((($xmt - $rcv) / $xmt) * 100.0);
        if ($isUp && $loss >= 100) {
            $loss = 99;
        }

        $duplicates = isset($hash['duplicates']) && ctype_digit($hash['duplicates']) ? (int) $hash['duplicates'] : 0;
        $minMs = isset($hash['min_ms']) && is_numeric($hash['min_ms']) ? max(0.0, (float) $hash['min_ms']) : 0.0;
        $avgMs = isset($hash['avg_ms']) && is_numeric($hash['avg_ms']) ? max(0.0, (float) $hash['avg_ms']) : 0.0;
        $maxMs = isset($hash['max_ms']) && is_numeric($hash['max_ms']) ? max(0.0, (float) $hash['max_ms']) : 0.0;

        return new FpingResponse(
            transmitted: $xmt,
            received: $rcv,
            loss: $loss,
            min_latency: $minMs,
            max_latency: $maxMs,
            avg_latency: $avgMs,
            duplicates: $duplicates,
            exit_code: $isUp ? FpingExitCode::Success : FpingExitCode::Unreachable,
            host: $device->pollerTarget(),
        );
    }

    /**
     * Determine whether SNMP probing can be skipped immediately because the device is
     * ICMP-monitored for availability and marked freshly unreachable by `librenms-fast-ping`.
     */
    public static function shouldSkipSnmpProbe(Device $device, ?int $now = null): bool
    {
        if (! self::shouldSkipSnmpWhenIcmpDown() || $device->device_id <= 0) {
            return false;
        }

        // Never skip SNMP on devices that intentionally disable ICMP availability checks
        $icmpMethod = $device->pollingMethod(PollingMethodType::Icmp);
        if (! $icmpMethod instanceof DevicePollingMethod || ! $icmpMethod->enabled || ! $icmpMethod->affects_availability) {
            return false;
        }

        $icmpPolling = new IcmpPollingMethod();
        $addressFamily = $icmpPolling->resolveAddressFamily($device, $icmpPolling->config($device, $icmpMethod));
        $response = self::readFpingResponse($device, $now, $addressFamily);

        return $response instanceof FpingResponse && ! $response->isAlive();
    }

    public static function isFreshTimestamp(int $ts, int $staleSeconds, int $now): bool
    {
        if ($ts <= 0 || $ts > $now + 60) {
            return false;
        }

        return ($now - $ts) <= $staleSeconds;
    }

    /**
     * Test hook for injecting a mock Redis hash reader.
     *
     * @param  (callable(string): ?array<string, string>)|null  $reader
     */
    public static function setTestHashReader(?callable $reader): void
    {
        self::$hashReader = $reader;
    }

    /**
     * @return array<string, string>|null
     */
    private static function readRawHash(string $key): ?array
    {
        try {
            if (self::$hashReader !== null) {
                return (self::$hashReader)($key);
            }

            $client = Redis::connection()->client();

            // Bypass Laravel's automatic REDIS_PREFIX so raw keys written by `librenms-fast-ping` match
            if (is_object($client) && method_exists($client, 'executeRaw')) {
                $rawError = false;
                $raw = $client->executeRaw(['HGETALL', $key], $rawError);
                if (self::isRawRedisError($rawError)) {
                    return null;
                }

                return self::normalizeHashResult($raw);
            }
            if (is_object($client) && method_exists($client, 'rawCommand')) {
                // PhpRedis \RedisCluster requires the routing key as the first argument to rawCommand()
                if (is_a($client, 'RedisCluster')) {
                    return self::normalizeHashResult($client->rawcommand($key, 'HGETALL', $key));
                }

                return self::normalizeHashResult($client->rawCommand('HGETALL', $key));
            }

            return self::normalizeHashResult(Redis::hGetAll($key));
        } catch (\Throwable $throwable) {
            Log::debug('FastPingGate Redis lookup failed (falling back to fping): ' . $throwable->getMessage());

            return null;
        }
    }

    /**
     * Validate that the probed target IP recorded in Redis matches any explicitly requested
     * address family (IPv4/IPv6) and matches the device's current literal IP target if changed.
     */
    private static function matchesTargetAndFamily(
        Device $device,
        ?string $recordedTarget,
        ?AddressFamily $addressFamily,
    ): bool {
        $recorded = $recordedTarget !== null ? trim($recordedTarget, " \t\n\r\0\x0B[]") : '';

        if ($addressFamily instanceof AddressFamily) {
            if ($recorded === '') {
                return false;
            }
            $flag = $addressFamily === AddressFamily::IPv4 ? FILTER_FLAG_IPV4 : FILTER_FLAG_IPV6;
            if (filter_var($recorded, FILTER_VALIDATE_IP, $flag) === false) {
                return false;
            }
        }

        if ($recorded !== '' && filter_var($recorded, FILTER_VALIDATE_IP) !== false) {
            $recordedBin = @inet_pton($recorded);
            $expected = trim($device->pollerTarget(), " \t\n\r\0\x0B[]");
            if (filter_var($expected, FILTER_VALIDATE_IP) === false && ! empty($device->ip)) {
                $candidateIp = trim((string) $device->ip, " \t\n\r\0\x0B[]");
                $familyFlag = match ($addressFamily) {
                    AddressFamily::IPv4 => FILTER_FLAG_IPV4,
                    AddressFamily::IPv6 => FILTER_FLAG_IPV6,
                    default => filter_var($recorded, FILTER_VALIDATE_IP, FILTER_FLAG_IPV6) !== false
                        ? FILTER_FLAG_IPV6
                        : FILTER_FLAG_IPV4,
                };
                if (filter_var($candidateIp, FILTER_VALIDATE_IP, $familyFlag) !== false) {
                    $expected = $candidateIp;
                }
            }
            if (filter_var($expected, FILTER_VALIDATE_IP) !== false) {
                $expectedBin = @inet_pton($expected);
                if ($expectedBin !== false && $recordedBin !== false && $expectedBin !== $recordedBin) {
                    return false;
                }
            }
        }

        return true;
    }

    /**
     * Normalize either an associative array (`['up' => '1']`) or flat Redis RESP array (`['up', '1']`).
     *
     * @return array<string, string>|null
     */
    private static function normalizeHashResult(mixed $raw): ?array
    {
        if (! is_array($raw) || $raw === []) {
            return null;
        }

        if (array_is_list($raw)) {
            $out = [];
            $count = count($raw);
            for ($i = 0; $i + 1 < $count; $i += 2) {
                $out[(string) $raw[$i]] = (string) $raw[$i + 1];
            }

            return $out === [] ? null : $out;
        }

        $out = [];
        foreach ($raw as $k => $v) {
            $out[(string) $k] = (string) $v;
        }

        return $out;
    }

    private static function isRawRedisError(bool $error): bool
    {
        return $error;
    }
}
