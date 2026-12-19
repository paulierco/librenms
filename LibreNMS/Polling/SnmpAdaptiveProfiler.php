<?php

declare(strict_types=1);

namespace LibreNMS\Polling;

use App\Events\SnmpQueryExecuted;
use App\Facades\LibrenmsConfig;
use App\Models\Device;
use Illuminate\Support\Facades\Cache;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Log;
use LibreNMS\Data\Source\Snmp\SnmpResponse;
use LibreNMS\Polling\Method\Config\SnmpConfig;

/**
 * Tracks per-device SNMP RTT and bulk-walk health to dynamically tune `max_repeaters`
 * and `timeout` without overriding explicit per-device settings.
 */
class SnmpAdaptiveProfiler
{
    public const string ATTRIB_KEY = 'snmp_adaptive_profile';
    private const string CACHE_PREFIX = 'snmp:adaptive:device:';
    private const int CACHE_TTL_SECONDS = 604800; // 7 days
    private const float EWMA_ALPHA = 0.25;
    private const int RAMP_UP_CLEAN_CYCLES = 5;
    private const int RAMP_UP_STEP = 5;
    private const float RAMP_UP_MAX_RTT_MS = 250.0;
    private const float SLOW_WALK_THRESHOLD_MS = 2500.0;
    private const float SLOW_WALK_MAX_RTT_MS = 250.0;
    private const float SLOW_WALK_RTT_MULTIPLIER = 15.0;
    private const int MAX_RTT_SAMPLES_PER_CYCLE = 64;
    private const int MAX_TRACKED_DEVICES = 256;

    /** @var array<int, SnmpAdaptiveProfile> */
    private array $activeProfiles = [];

    /** @var array<int, SnmpAdaptiveProfile|null> */
    private array $persistedBaseline = [];

    /**
     * Per-poll-cycle accumulator keyed by device_id.
     *
     * @var array<int, array{rtt_ms: float[], saw_success: bool, saw_walk_success: bool, walk_timeouts: int, slow_walks: int, mid_poll_timeout_backoffs: int, too_big: int, mid_poll_too_big_backoffs: int, backed_off_mid_poll: bool}>
     */
    private array $cycleStats = [];

    public static function isEnabled(): bool
    {
        return (bool) LibrenmsConfig::get('snmp.adaptive.enable', false);
    }

    /**
     * Return adaptive `max_repeaters` and `timeout` overrides for `SnmpPollingMethod::config()`.
     * Explicit per-device settings always take precedence and are never overwritten.
     *
     * @param  array<string, mixed>  $explicitSettings
     * @param  array<string, mixed>  $defaults
     * @return array<string, int|float>
     */
    public function configOverrides(
        Device $device,
        array $explicitSettings,
        array $defaults,
        ?string $effectiveVersion = null,
    ): array {
        if (! self::isEnabled() || $device->device_id <= 0) {
            return [];
        }

        $profile = $this->getOrLoadProfile($device);
        $overrides = [];

        $version = $effectiveVersion ?? (string) ($explicitSettings['version'] ?? $defaults['version'] ?? 'v2c');
        $bulkEnabled = (bool) ($explicitSettings['bulk'] ?? $defaults['bulk'] ?? true);

        if (
            $bulkEnabled
            && $version !== 'v1'
            && (! isset($explicitSettings['max_repeaters']) || (int) $explicitSettings['max_repeaters'] <= 0)
        ) {
            $overrides['max_repeaters'] = $profile->optimalMaxRep;
        }

        // Only apply dynamic timeout once we have at least one measured RTT sample
        if (
            $profile->updatedAt > 0
            && $profile->avgRttMs > 0.0
            && $profile->timeoutMs > 0
            && (! isset($explicitSettings['timeout']) || (float) $explicitSettings['timeout'] <= 0.0)
        ) {
            $overrides['timeout'] = $profile->timeoutSeconds();
        }

        return $overrides;
    }

    /**
     * Record RTT from `SnmpPollingMethod::probe()` (`sysObjectID.0`), which calls the backend directly.
     * Note: for the NetSnmp CLI backend, `$duration` includes process-spawn and MIB-parse overhead.
     */
    public function recordProbe(Device $device, SnmpConfig $config, SnmpResponse $response, float $duration): void
    {
        if (! self::isEnabled() || $device->device_id <= 0 || $duration <= 0.0) {
            return;
        }

        if ($response->exitCode !== 0 || ! $response->isValid()) {
            return;
        }

        $deviceId = $device->device_id;
        $this->ensureCycleStats($deviceId);
        $this->cycleStats[$deviceId]['saw_success'] = true;
        if (count($this->cycleStats[$deviceId]['rtt_ms']) < self::MAX_RTT_SAMPLES_PER_CYCLE) {
            $this->cycleStats[$deviceId]['rtt_ms'][] = $duration * 1000.0;
        }
    }

    /**
     * Observe an individual SNMP query during a poll cycle.
     */
    public function recordQuery(SnmpQueryExecuted $event): void
    {
        if (! self::isEnabled() || ! $event->device instanceof Device || $event->device->device_id <= 0) {
            return;
        }

        $device = $event->device;
        $deviceId = $device->device_id;
        $this->ensureCycleStats($deviceId);

        $method = strtolower($event->method);
        $isWalk = $method === 'snmpwalk' || $method === 'snmpbulkwalk';
        $isBulkWalk = $isWalk
            && $event->config->bulk
            && $event->options->allowBulk
            && $event->config->version !== 'v1';
        $isSinglePdu = $method === 'snmpget' || $method === 'snmpgetnext';
        $stderr = $event->response->stderr;
        $exitCode = $event->response->exitCode;

        if ($this->isTooBigError($stderr)) {
            if ($isBulkWalk) {
                $this->cycleStats[$deviceId]['too_big']++;
                if (! $this->cycleStats[$deviceId]['backed_off_mid_poll']) {
                    $this->backoffInMemory($device, isTooBig: true);
                    $this->cycleStats[$deviceId]['backed_off_mid_poll'] = true;
                    $this->cycleStats[$deviceId]['mid_poll_too_big_backoffs']++;
                }
            }

            return;
        }

        $durationMs = $event->duration * 1000.0;

        if ($exitCode === 0 && $event->response->isValid()) {
            $this->cycleStats[$deviceId]['saw_success'] = true;

            if (
                $isSinglePdu
                && $event->duration > 0.0
                && count($this->cycleStats[$deviceId]['rtt_ms']) < self::MAX_RTT_SAMPLES_PER_CYCLE
            ) {
                $this->cycleStats[$deviceId]['rtt_ms'][] = $durationMs;
            } elseif ($isBulkWalk) {
                // Only treat an exit-0 valid bulk walk as stalled when it exceeds the slow-walk threshold
                // and returned very few OIDs (<10); healthy large table walks legitimately take >2.5s.
                if ($this->isSlowBulkWalk($device, $deviceId, $durationMs) && count($event->response->values()) < 10) {
                    $this->recordSlowWalkBackoff($device, $deviceId);
                } else {
                    $this->cycleStats[$deviceId]['saw_walk_success'] = true;
                }
            }

            return;
        }

        // Embedded agents (e.g. Cisco WLC) can stall for 5-10s on large GETBULK
        // requests over unsupported subtrees and still exit 0 with "No Such Object".
        if ($isBulkWalk && $exitCode === 0 && $this->isSlowBulkWalk($device, $deviceId, $durationMs)) {
            $this->recordSlowWalkBackoff($device, $deviceId);

            return;
        }

        if ($isBulkWalk && $this->isTimeoutError($stderr)) {
            $this->cycleStats[$deviceId]['walk_timeouts']++;

            // Only auto-halve mid-poll if we already know the device is reachable (e.g. sysObjectID succeeded)
            if ($this->cycleStats[$deviceId]['saw_success'] && ! $this->cycleStats[$deviceId]['backed_off_mid_poll']) {
                $this->backoffInMemory($device, isTooBig: false);
                $this->cycleStats[$deviceId]['backed_off_mid_poll'] = true;
                $this->cycleStats[$deviceId]['mid_poll_timeout_backoffs']++;
            }
        }
    }

    /**
     * Finalize the poll cycle on `DevicePolled`: compute updated EWMA RTT, dynamic timeout,
     * and clean-cycle max_repeaters ramp-up, then persist once per cycle.
     */
    public function finalizePoll(Device $device, ?int $now = null): ?SnmpAdaptiveProfile
    {
        $deviceId = $device->device_id;
        $stats = $this->cycleStats[$deviceId] ?? null;
        unset($this->cycleStats[$deviceId]);

        if (! self::isEnabled() || $deviceId <= 0 || $stats === null) {
            unset($this->activeProfiles[$deviceId], $this->persistedBaseline[$deviceId]);

            return null;
        }

        // Offline protection: never degrade a device's tuned profile while it is unreachable
        if (! $device->status || ! $stats['saw_success']) {
            unset($this->activeProfiles[$deviceId], $this->persistedBaseline[$deviceId]);

            return null;
        }

        $bounds = $this->bounds();
        $profile = $this->getOrLoadProfile($device);
        $baseline = $this->persistedBaseline[$deviceId] ?? null;

        // 1. Update EWMA RTT and dynamic timeout ONLY when real single-PDU RTT samples were observed
        // (NetSnmp CLI durations include process-spawn and MIB-parse overhead; obvious retry outliers are trimmed)
        if ($stats['rtt_ms'] !== []) {
            $cycleRttMs = self::representativeRtt($stats['rtt_ms']);
            $profile->avgRttMs = $profile->avgRttMs <= 0.0
                ? $cycleRttMs
                : (self::EWMA_ALPHA * $cycleRttMs) + ((1.0 - self::EWMA_ALPHA) * $profile->avgRttMs);
            $profile->timeoutMs = $this->computeTimeoutMs($profile->avgRttMs, $bounds);
        } elseif ($profile->avgRttMs <= 0.0) {
            $profile->timeoutMs = 0;
        }

        // 2. Account for walk timeouts and tooBig errors without losing counts when mid-poll backoff already ran
        $uncountedTimeouts = max(0, $stats['walk_timeouts'] - $stats['mid_poll_timeout_backoffs']);
        if ($uncountedTimeouts > 0) {
            $profile->timeouts += $uncountedTimeouts;
        }

        $uncountedTooBig = max(0, $stats['too_big'] - $stats['mid_poll_too_big_backoffs']);
        if ($uncountedTooBig > 0) {
            $profile->tooBig += $uncountedTooBig;
        }

        if (($stats['walk_timeouts'] > 0 || $stats['slow_walks'] > 0) && ! $stats['backed_off_mid_poll']) {
            $profile->cleanCycles = 0;
            $profile->optimalMaxRep = max($bounds['min_max_rep'], intdiv($profile->optimalMaxRep, 2));
        } elseif ($stats['walk_timeouts'] === 0 && $stats['slow_walks'] === 0 && $stats['too_big'] === 0 && $stats['saw_walk_success']) {
            if ($profile->optimalMaxRep < $bounds['max_max_rep']) {
                $profile->cleanCycles++;
                if (
                    $profile->cleanCycles >= self::RAMP_UP_CLEAN_CYCLES
                    && $profile->avgRttMs > 0.0
                    && $profile->avgRttMs <= self::RAMP_UP_MAX_RTT_MS
                ) {
                    $profile->optimalMaxRep = min($bounds['max_max_rep'], $profile->optimalMaxRep + self::RAMP_UP_STEP);
                    $profile->cleanCycles = 0;
                }
            } else {
                $profile->cleanCycles = min(self::RAMP_UP_CLEAN_CYCLES, $profile->cleanCycles + 1);
            }
        }

        $profile->optimalMaxRep = max($bounds['min_max_rep'], min($bounds['max_max_rep'], $profile->optimalMaxRep));
        $profile->updatedAt = $now ?? time();

        $this->persistProfile($device, $profile, $baseline, $bounds['max_max_rep']);

        unset($this->activeProfiles[$deviceId], $this->persistedBaseline[$deviceId]);

        return $profile;
    }

    public function loadProfile(Device $device): ?SnmpAdaptiveProfile
    {
        if ($device->device_id <= 0) {
            return null;
        }

        if ($this->storageMode() === 'attribs') {
            try {
                $raw = $device->getAttrib(self::ATTRIB_KEY);
                if (is_string($raw) && $raw !== '') {
                    $decoded = json_decode($raw, true);
                    if (is_array($decoded)) {
                        return SnmpAdaptiveProfile::fromArray($decoded);
                    }
                }
            } catch (\Throwable $throwable) {
                Log::debug('Adaptive SNMP devices_attribs read failed: ' . $throwable->getMessage());
            }

            return null;
        }

        try {
            $cached = Cache::get(self::CACHE_PREFIX . $device->device_id);
            if (is_array($cached)) {
                return SnmpAdaptiveProfile::fromArray($cached);
            }
        } catch (\Throwable $throwable) {
            Log::debug('Adaptive SNMP cache read failed: ' . $throwable->getMessage());
        }

        return null;
    }

    /**
     * Clear in-memory state (useful for tests or worker reset).
     */
    public function resetMemory(): void
    {
        $this->activeProfiles = [];
        $this->persistedBaseline = [];
        $this->cycleStats = [];
    }

    private function ensureCycleStats(int $deviceId): void
    {
        if (isset($this->cycleStats[$deviceId])) {
            return;
        }

        // Bound in-memory tracking for long-running CLI utilities that do not fire DevicePolled
        if (count($this->cycleStats) >= self::MAX_TRACKED_DEVICES) {
            $oldest = array_key_first($this->cycleStats);
            if ($oldest !== null) {
                unset($this->cycleStats[$oldest], $this->activeProfiles[$oldest], $this->persistedBaseline[$oldest]);
            }
        }

        $this->cycleStats[$deviceId] = [
            'rtt_ms' => [],
            'saw_success' => false,
            'saw_walk_success' => false,
            'walk_timeouts' => 0,
            'slow_walks' => 0,
            'mid_poll_timeout_backoffs' => 0,
            'too_big' => 0,
            'mid_poll_too_big_backoffs' => 0,
            'backed_off_mid_poll' => false,
        ];
    }

    private function getOrLoadProfile(Device $device): SnmpAdaptiveProfile
    {
        $deviceId = $device->device_id;
        if (isset($this->activeProfiles[$deviceId])) {
            return $this->activeProfiles[$deviceId];
        }

        if (count($this->activeProfiles) >= self::MAX_TRACKED_DEVICES) {
            $oldest = array_key_first($this->activeProfiles);
            if ($oldest !== null) {
                unset($this->activeProfiles[$oldest], $this->persistedBaseline[$oldest], $this->cycleStats[$oldest]);
            }
        }

        $bounds = $this->bounds();
        $loaded = $this->loadProfile($device);
        $this->persistedBaseline[$deviceId] = $loaded instanceof SnmpAdaptiveProfile ? clone $loaded : null;

        if ($loaded instanceof SnmpAdaptiveProfile) {
            $loaded->optimalMaxRep = max($bounds['min_max_rep'], min($bounds['max_max_rep'], $loaded->optimalMaxRep));
            if ($loaded->timeoutMs > 0) {
                $loaded->timeoutMs = max($bounds['min_timeout_ms'], min($bounds['max_timeout_ms'], $loaded->timeoutMs));
            }
            $this->activeProfiles[$deviceId] = $loaded;

            return $loaded;
        }

        $fresh = new SnmpAdaptiveProfile(
            avgRttMs: 0.0,
            optimalMaxRep: $bounds['initial_max_rep'],
            timeoutMs: 0,
        );
        $this->activeProfiles[$deviceId] = $fresh;

        return $fresh;
    }

    private function isSlowBulkWalk(Device $device, int $deviceId, float $durationMs): bool
    {
        if ($durationMs < self::SLOW_WALK_THRESHOLD_MS) {
            return false;
        }

        $rttSamples = $this->cycleStats[$deviceId]['rtt_ms'] ?? [];
        $refRttMs = $rttSamples !== []
            ? self::representativeRtt($rttSamples)
            : $this->getOrLoadProfile($device)->avgRttMs;

        if ($refRttMs <= 0.0 || $refRttMs > self::SLOW_WALK_MAX_RTT_MS) {
            return false;
        }

        return $durationMs >= max(self::SLOW_WALK_THRESHOLD_MS, $refRttMs * self::SLOW_WALK_RTT_MULTIPLIER);
    }

    private function recordSlowWalkBackoff(Device $device, int $deviceId): void
    {
        $this->cycleStats[$deviceId]['slow_walks']++;

        if (! $this->cycleStats[$deviceId]['backed_off_mid_poll']) {
            $this->backoffInMemory($device, isTooBig: false, countAsTimeout: false);
            $this->cycleStats[$deviceId]['backed_off_mid_poll'] = true;
        }
    }

    private function backoffInMemory(Device $device, bool $isTooBig, bool $countAsTimeout = true): void
    {
        $bounds = $this->bounds();
        $profile = $this->getOrLoadProfile($device);
        $prev = $profile->optimalMaxRep;
        $profile->optimalMaxRep = max($bounds['min_max_rep'], intdiv($profile->optimalMaxRep, 2));
        $profile->cleanCycles = 0;

        if ($isTooBig) {
            $profile->tooBig++;
        } elseif ($countAsTimeout) {
            $profile->timeouts++;
        }

        Log::debug(sprintf(
            'Adaptive SNMP backoff for %s (id=%d): max_repeaters %d -> %d (%s)',
            $device->hostname,
            $device->device_id,
            $prev,
            $profile->optimalMaxRep,
            $isTooBig ? 'tooBig' : ($countAsTimeout ? 'walk timeout' : 'slow walk')
        ));
    }

    private function persistProfile(Device $device, SnmpAdaptiveProfile $profile, ?SnmpAdaptiveProfile $baseline, int $maxMaxRep): void
    {
        $storageMode = $this->storageMode();
        $needsTtlRefresh = $storageMode === 'cache'
            && $baseline instanceof SnmpAdaptiveProfile
            && ($profile->updatedAt - $baseline->updatedAt) >= intdiv(self::CACHE_TTL_SECONDS, 2);

        if (! $needsTtlRefresh && ! $profile->isSignificantlyDifferentFrom($baseline, $maxMaxRep)) {
            return;
        }

        if ($storageMode === 'attribs') {
            $writeAttribs = static function () use ($device, $profile): void {
                $encoded = json_encode($profile->toArray(), JSON_THROW_ON_ERROR);
                if ($device::class === Device::class) {
                    $existingIds = DB::table('devices_attribs')
                        ->where('device_id', $device->device_id)
                        ->where('attrib_type', self::ATTRIB_KEY)
                        ->orderBy('attrib_id')
                        ->pluck('attrib_id');

                    if ($existingIds->isEmpty()) {
                        DB::table('devices_attribs')->insert([
                            'device_id' => $device->device_id,
                            'attrib_type' => self::ATTRIB_KEY,
                            'attrib_value' => $encoded,
                        ]);
                    } else {
                        $keepId = $existingIds->shift();
                        DB::table('devices_attribs')
                            ->where('attrib_id', $keepId)
                            ->update(['attrib_value' => $encoded]);
                        if ($existingIds->isNotEmpty()) {
                            DB::table('devices_attribs')
                                ->whereIntegerInRaw('attrib_id', $existingIds->all())
                                ->delete();
                        }
                    }
                    $device->unsetRelation('attribs');
                } else {
                    $device->setAttrib(self::ATTRIB_KEY, $encoded);
                }
            };

            try {
                if ($device::class === Device::class) {
                    try {
                        $lock = Cache::lock(self::CACHE_PREFIX . 'lock:' . $device->device_id, 5);
                        if ($lock->get()) {
                            try {
                                $writeAttribs();
                            } finally {
                                $lock->release();
                            }
                        }
                    } catch (\Throwable $lockThrowable) {
                        Log::debug('Adaptive SNMP attribs lock unavailable (failing open): ' . $lockThrowable->getMessage());
                        $writeAttribs();
                    }
                } else {
                    $writeAttribs();
                }
            } catch (\Throwable $throwable) {
                Log::debug('Adaptive SNMP devices_attribs write failed: ' . $throwable->getMessage());
            }

            return;
        }

        try {
            Cache::put(self::CACHE_PREFIX . $device->device_id, $profile->toArray(), self::CACHE_TTL_SECONDS);
        } catch (\Throwable $throwable) {
            Log::debug('Adaptive SNMP cache write failed: ' . $throwable->getMessage());
        }
    }

    private function storageMode(): string
    {
        return LibrenmsConfig::get('snmp.adaptive.storage', 'cache') === 'attribs' ? 'attribs' : 'cache';
    }

    /**
     * @return array{initial_max_rep: int, min_max_rep: int, max_max_rep: int, min_timeout_ms: int, max_timeout_ms: int, rtt_multiplier: float}
     */
    private function bounds(): array
    {
        $minMaxRep = max(1, (int) LibrenmsConfig::get('snmp.adaptive.min_max_repeaters', 5));
        $maxMaxRep = max($minMaxRep, (int) LibrenmsConfig::get('snmp.adaptive.max_max_repeaters', 50));
        $initialMaxRep = max($minMaxRep, min($maxMaxRep, (int) LibrenmsConfig::get('snmp.adaptive.initial_max_repeaters', 25)));

        $minTimeoutMs = max(200, (int) LibrenmsConfig::get('snmp.adaptive.min_timeout_ms', 1000));
        $globalTimeoutMs = (int) round(max(0.0, (float) LibrenmsConfig::get('snmp.timeout', 1)) * 1000.0);
        if ($globalTimeoutMs > 1000 && $globalTimeoutMs > $minTimeoutMs) {
            $minTimeoutMs = $globalTimeoutMs;
        }
        $maxTimeoutMs = max($minTimeoutMs, (int) LibrenmsConfig::get('snmp.adaptive.max_timeout_ms', 5000));
        $rttMultiplier = max(1.0, (float) LibrenmsConfig::get('snmp.adaptive.rtt_multiplier', 3.0));

        return [
            'initial_max_rep' => $initialMaxRep,
            'min_max_rep' => $minMaxRep,
            'max_max_rep' => $maxMaxRep,
            'min_timeout_ms' => $minTimeoutMs,
            'max_timeout_ms' => $maxTimeoutMs,
            'rtt_multiplier' => $rttMultiplier,
        ];
    }

    /**
     * @param  array{min_timeout_ms: int, max_timeout_ms: int, rtt_multiplier: float}  $bounds
     */
    private function computeTimeoutMs(float $ewmaRttMs, array $bounds): int
    {
        $rawMs = $ewmaRttMs * $bounds['rtt_multiplier'];
        // Round up to nearest 100ms for clean Net-SNMP `-t` values (e.g. 1.0, 1.2, 1.5)
        $roundedMs = (int) (ceil($rawMs / 100.0) * 100);

        return max($bounds['min_timeout_ms'], min($bounds['max_timeout_ms'], $roundedMs));
    }

    /**
     * Compute median RTT after dropping obvious retry-inflated outlier samples.
     *
     * @param  float[]  $values
     */
    private static function representativeRtt(array $values): float
    {
        if (count($values) >= 3) {
            $min = min($values);
            $cutoff = max($min * 3.0, $min + 500.0);
            $filtered = array_values(array_filter(
                $values,
                static fn (float $sample): bool => $sample <= $cutoff
            ));
            if ($filtered !== []) {
                $values = $filtered;
            }
        }

        return self::median($values);
    }

    /**
     * @param  float[]  $values
     */
    private static function median(array $values): float
    {
        sort($values, SORT_NUMERIC);
        $count = count($values);
        $mid = intdiv($count, 2);

        if ($count % 2 === 1) {
            return $values[$mid];
        }

        return ($values[$mid - 1] + $values[$mid]) / 2.0;
    }

    private function isTimeoutError(string $stderr): bool
    {
        return $stderr !== '' && preg_match('/Timeout: No Response|snmp\w*:.*Timeout|No response from/i', $stderr) === 1;
    }

    private function isTooBigError(string $stderr): bool
    {
        return $stderr !== '' && preg_match('/too\s*big|packet too big|response too large/i', $stderr) === 1;
    }
}
