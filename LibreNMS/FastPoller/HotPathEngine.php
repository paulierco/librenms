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

    /** @var array<int, array{uptime:int, if_number:int}> */
    private array $deviceMetaState = [];
    /** @var array<string, int> Alert key -> last fired timestamp (cooldown) */
    private array $alertCooldowns = [];
    private int $lastTelemetrySqlFlush = 0;

    public static function scaleSensorValue(float $raw, int $divisor, int $multiplier): float
    {
        $div = $divisor > 0 ? $divisor : 1;
        $mul = $multiplier > 0 ? $multiplier : 1;

        return ($raw * $mul) / $div;
    }

    public function shouldFlushTelemetrySql(int $now, int $intervalSecs): bool
    {
        if ($intervalSecs <= 0) {
            return false;
        }
        if ($this->lastTelemetrySqlFlush === 0 || ($now - $this->lastTelemetrySqlFlush) >= $intervalSecs) {
            $this->lastTelemetrySqlFlush = $now;

            return true;
        }

        return false;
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
                $events[] = [
                    'device_id' => $deviceId,
                    'reason' => 'reboot_detected',
                    'prev' => $prev['uptime'],
                    'curr' => $sysUpTime,
                    'ts' => $ts,
                ];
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
        $high = $sensor['limit_high'] ?? null;
        $low = $sensor['limit_low'] ?? null;
        $sid = (int) $sensor['sensor_id'];
        $descr = (string) ($sensor['descr'] ?? "sensor-{$sid}");

        $breach = null;
        if ($high !== null && $value > (float) $high) {
            $breach = sprintf('Sensor %s above high limit (%.2f > %.2f)', $descr, $value, (float) $high);
        } elseif ($low !== null && $value < (float) $low) {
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
        $u = parse_url((string) $cfg->get('redis', 'url', 'redis://127.0.0.1:6379/0'));
        $host = trim((string) ($u['host'] ?? '127.0.0.1'), '[]');
        $port = (int) ($u['port'] ?? 6379);
        $user = ! empty($u['user']) ? urldecode((string) $u['user']) : null;
        $pass = ! empty($u['pass']) ? urldecode((string) $u['pass']) : null;
        $scheme = strtolower((string) ($u['scheme'] ?? 'redis'));
        $db = isset($u['path']) ? (int) ltrim($u['path'], '/') : 0;

        $redis = new \Redis();
        $connectHost = ($scheme === 'rediss' || $scheme === 'tls')
            ? 'tls://' . (str_contains($host, ':') ? "[{$host}]" : $host)
            : (str_contains($host, ':') ? "[{$host}]" : $host);
        if (! $redis->connect($connectHost, $port, 2.0)) {
            return 0;
        }

        try {
            if ($pass !== null && $pass !== '') {
                $authArg = ($user !== null && $user !== '') ? [$user, $pass] : $pass;
                if (! $redis->auth($authArg)) {
                    return 0;
                }
            }
            if ($db > 0 && ! $redis->select($db)) {
                return 0;
            }
            $prefix = rtrim((string) $cfg->get('redis', 'key_prefix', 'librenms:fastpoller'), ':');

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
            $pipe->exec();

            return $count;
        } finally {
            $redis->close();
        }
    }
}
