<?php

declare(strict_types=1);

namespace LibreNMS\FastPoller;

/**
 * Handles:
 *  1) Numeric sensor value scaling (sensor_divisor / sensor_multiplier) + batched SQL / RRD / TSDB
 *  2) Event-driven discovery detection (sysUpTime.0 reboot or ifNumber.0 port-count delta)
 *  3) In-memory hot-path threshold alerting (port down, CPU/memory high, sensor limit breach)
 *  4) Configurable telemetry SQL flush throttling (rate/usage writes to MariaDB only every N seconds)
 */
final class HotPathEngine
{
    public const string OID_SYS_UPTIME = '.1.3.6.1.2.1.1.3.0';
    public const string OID_IF_NUMBER = '.1.3.6.1.2.1.2.1.0';
    private const int SYS_UPTIME_MAX_32 = 4_294_967_295;
    private const int SYS_UPTIME_ROLLOVER_WINDOW = 8_640_000; // 24h in TimeTicks (1/100s)

    /** @var array<int, array{uptime:int, if_number:int}> */
    private array $deviceMetaState = [];
    /** @var array<string, int> Alert key -> last fired timestamp (cooldown) */
    private array $alertCooldowns = [];
    private int $lastTelemetrySqlFlush = 0;

    public static function scaleSensorValue(float $raw, int $divisor, int $multiplier): float
    {
        $div = $divisor !== 0 ? $divisor : 1;
        $mul = $multiplier !== 0 ? $multiplier : 1;

        return ($raw * $mul) / $div;
    }

    public function isTelemetrySqlFlushDue(int $now, int $intervalSecs): bool
    {
        if ($intervalSecs <= 0) {
            return false;
        }

        return $this->lastTelemetrySqlFlush === 0 || ($now - $this->lastTelemetrySqlFlush) >= $intervalSecs;
    }

    public function markTelemetrySqlFlushed(int $now): void
    {
        $this->lastTelemetrySqlFlush = $now;
    }

    public function shouldFlushTelemetrySql(int $now, int $intervalSecs): bool
    {
        if (! $this->isTelemetrySqlFlushDue($now, $intervalSecs)) {
            return false;
        }
        $this->markTelemetrySqlFlushed($now);

        return true;
    }

    /**
     * Prune stale device metadata and sensor alert cooldown entries for removed entities.
     *
     * @param  array<int, true>|list<int>  $activeDeviceIds
     * @param  array<int, true>|list<int>  $activeSensorIds
     */
    public function pruneState(array $activeDeviceIds, array $activeSensorIds): void
    {
        $devSet = array_is_list($activeDeviceIds) ? array_fill_keys($activeDeviceIds, true) : $activeDeviceIds;
        $sensorSet = array_is_list($activeSensorIds) ? array_fill_keys($activeSensorIds, true) : $activeSensorIds;

        foreach (array_keys($this->deviceMetaState) as $did) {
            if (! isset($devSet[$did])) {
                unset($this->deviceMetaState[$did]);
            }
        }
        foreach (array_keys($this->alertCooldowns) as $key) {
            if (str_starts_with($key, 'sensor:')) {
                $sid = (int) substr($key, 7);
                if (! isset($sensorSet[$sid])) {
                    unset($this->alertCooldowns[$key]);
                }
            }
        }
    }

    /**
     * Check sysUpTime.0 and ifNumber.0 for reboot or interface-count changes.
     *
     * @return array<int, array{device_id:int, reason:string, prev:int, curr:int, ts:int}>
     */
    public function detectDiscoveryEvents(int $deviceId, ?int $sysUpTime, ?int $ifNumber, int $ts): array
    {
        $events = [];
        $prev = $this->deviceMetaState[$deviceId] ?? null;

        if ($prev !== null) {
            if ($sysUpTime !== null && $prev['uptime'] > 0 && $sysUpTime < $prev['uptime']) {
                // Ignore 32-bit sysUpTime TimeTicks rollover (~497.1 days) so it doesn't trigger a false reboot
                $isRollover = $prev['uptime'] >= (self::SYS_UPTIME_MAX_32 - self::SYS_UPTIME_ROLLOVER_WINDOW)
                    && $sysUpTime >= 0
                    && $sysUpTime <= self::SYS_UPTIME_ROLLOVER_WINDOW;
                if (! $isRollover) {
                    $events[] = [
                        'device_id' => $deviceId,
                        'reason' => 'reboot_detected',
                        'prev' => $prev['uptime'],
                        'curr' => $sysUpTime,
                        'ts' => $ts,
                    ];
                }
            }
            if ($ifNumber !== null && $prev['if_number'] > 0 && $ifNumber !== $prev['if_number']) {
                $events[] = [
                    'device_id' => $deviceId,
                    'reason' => 'if_number_changed',
                    'prev' => $prev['if_number'],
                    'curr' => $ifNumber,
                    'ts' => $ts,
                ];
            }
        }

        $this->deviceMetaState[$deviceId] = [
            'uptime' => $sysUpTime ?? ($prev['uptime'] ?? 0),
            'if_number' => $ifNumber ?? ($prev['if_number'] ?? 0),
        ];

        return $events;
    }

    /**
     * Evaluate in-memory hot-path threshold alerts without running MariaDB alert queries.
     *
     * @param  array<string, mixed>  $sensor
     * @return array{device_id:int, entity_type:string, entity_id:int, severity:string, message:string, ts:int}|null
     */
    public function evaluateSensorAlert(int $deviceId, array $sensor, float $value, int $ts, int $cooldownSecs = 300): ?array
    {
        if (! is_finite($value)) {
            return null;
        }

        $high = $sensor['limit_high'] ?? null;
        $low = $sensor['limit_low'] ?? null;
        $sid = (int) $sensor['sensor_id'];
        $descr = (string) ($sensor['descr'] ?? "sensor-{$sid}");

        $breach = null;
        if ($high !== null && is_finite((float) $high) && $value > (float) $high) {
            $breach = sprintf('Sensor %s above high limit (%.2f > %.2f)', $descr, $value, (float) $high);
        } elseif ($low !== null && is_finite((float) $low) && $value < (float) $low) {
            $breach = sprintf('Sensor %s below low limit (%.2f < %.2f)', $descr, $value, (float) $low);
        }

        if ($breach === null) {
            unset($this->alertCooldowns["sensor:{$sid}"]);

            return null;
        }

        $key = "sensor:{$sid}";
        if (isset($this->alertCooldowns[$key]) && ($ts - $this->alertCooldowns[$key]) < $cooldownSecs) {
            return null;
        }
        $this->alertCooldowns[$key] = $ts;

        return [
            'device_id' => $deviceId,
            'entity_type' => 'sensor',
            'entity_id' => $sid,
            'severity' => 'critical',
            'message' => $breach,
            'ts' => $ts,
        ];
    }

    /**
     * @return array{device_id:int, entity_type:string, entity_id:int, severity:string, message:string, ts:int}|null
     */
    public function evaluatePortDownAlert(int $deviceId, int $portId, string $ifName, string $prevOper, string $currOper, string $admin, int $ts): ?array
    {
        if ($admin !== 'up' || $prevOper !== 'up' || $currOper !== 'down') {
            return null;
        }

        return [
            'device_id' => $deviceId,
            'entity_type' => 'port',
            'entity_id' => $portId,
            'severity' => 'critical',
            'message' => "Port {$ifName} transitioned up -> down",
            'ts' => $ts,
        ];
    }

    /**
     * Push discovery triggers and hot-path alerts into Redis streams/lists (zero SQL alert scans).
     *
     * @param  array<int, array<string, mixed>>  $discoveryEvents
     * @param  array<int, array<string, mixed>>  $alerts
     */
    public static function publishToRedis(Config $cfg, array $discoveryEvents, array $alerts): int
    {
        if (! $cfg->get('redis', 'enabled', false) || ($discoveryEvents === [] && $alerts === []) || ! class_exists(\Redis::class)) {
            return 0;
        }
        $conn = Sinks::parseRedisUrl((string) $cfg->get('redis', 'url', 'redis://127.0.0.1:6379/0'));
        $host = $conn['host'];
        $port = $conn['port'];
        $user = $conn['user'];
        $pass = $conn['pass'];
        $scheme = $conn['scheme'];
        $db = $conn['db'];

        $redis = new \Redis();
        if ($scheme === 'unix') {
            $connected = $redis->connect($host);
        } else {
            $connectHost = ($scheme === 'rediss' || $scheme === 'tls')
                ? 'tls://' . (str_contains($host, ':') ? "[{$host}]" : $host)
                : (str_contains($host, ':') ? "[{$host}]" : $host);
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
            $prefix = trim((string) $cfg->get('redis', 'key_prefix', 'librenms:fastpoller'), ':');
            if ($prefix === '') {
                $prefix = 'librenms:fastpoller';
            }

            $count = 0;
            $pipe = $redis->multi(\Redis::PIPELINE);
            foreach ($discoveryEvents as $ev) {
                $pipe->rPush("{$prefix}:discover_queue", json_encode($ev, JSON_THROW_ON_ERROR));
                $count++;
            }
            foreach ($alerts as $al) {
                $pipe->rPush("{$prefix}:alerts", json_encode($al, JSON_THROW_ON_ERROR));
                $count++;
            }
            $results = $pipe->exec();
            if (! is_array($results) || count($results) !== $count) {
                fwrite(STDERR, "WARN HotPathEngine Redis pipeline execution failed\n");

                return 0;
            }
            $okCount = 0;
            foreach ($results as $val) {
                if ($val === false) {
                    fwrite(STDERR, "WARN HotPathEngine Redis pipeline command returned error\n");
                    continue;
                }
                $okCount++;
            }

            return $okCount;
        } finally {
            $redis->close();
        }
    }
}
