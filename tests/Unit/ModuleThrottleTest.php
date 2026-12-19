<?php

declare(strict_types=1);

namespace LibreNMS\Tests\Unit;

use App\Facades\LibrenmsConfig;
use LibreNMS\Polling\ModuleThrottle;
use LibreNMS\Tests\TestCase;

final class ModuleThrottleTest extends TestCase
{
    protected function tearDown(): void
    {
        ModuleThrottle::setTestHooks();
        parent::tearDown();
    }

    public function test_disabled_by_default_never_skips(): void
    {
        LibrenmsConfig::set('poller_module_throttle.enable', false);

        $this->assertFalse(ModuleThrottle::shouldSkip(42, 'vlans', false, 1000));
    }

    public function test_skips_within_interval_and_polls_after_expiry(): void
    {
        LibrenmsConfig::set('poller_module_throttle.enable', true);
        LibrenmsConfig::set('poller_module_throttle.intervals', ['vlans' => 1800]);

        /** @var array<string, array<string, string>> $store */
        $store = [];
        ModuleThrottle::setTestHooks(
            static function (string $k, string $f) use (&$store): mixed {
                return $store[$k][$f] ?? null;
            },
            static function (string $k, string $f, string $v, int $ttl) use (&$store): void {
                $store[$k][$f] = $v;
            },
        );

        // First run: no timestamp yet -> must poll
        $this->assertFalse(ModuleThrottle::shouldSkip(10, 'vlans', false, 1000));

        // Record poll at t=1000
        ModuleThrottle::recordPolled(10, 'vlans', 1000);

        // At t=2000 (age=1000 < 1800) -> skip
        $this->assertTrue(ModuleThrottle::shouldSkip(10, 'vlans', false, 2000));

        // Manual poll always bypasses throttle
        $this->assertFalse(ModuleThrottle::shouldSkip(10, 'vlans', true, 2000));

        // Unconfigured / core modules never skip
        $this->assertFalse(ModuleThrottle::shouldSkip(10, 'ports', false, 2000));
        $this->assertFalse(ModuleThrottle::shouldSkip(10, 'core', false, 2000));

        // At t=2800 (age=1800 >= 1800) -> must poll again
        $this->assertFalse(ModuleThrottle::shouldSkip(10, 'vlans', false, 2800));
    }

    public function test_event_driven_refresh_bypasses_throttle_until_repoll(): void
    {
        LibrenmsConfig::set('poller_module_throttle.enable', true);
        LibrenmsConfig::set('poller_module_throttle.intervals', ['stp' => 1800]);

        /** @var array<string, array<string, string>> $store */
        $store = [];
        ModuleThrottle::setTestHooks(
            static function (string $k, string $f) use (&$store): mixed {
                return $store[$k][$f] ?? null;
            },
            static function (string $k, string $f, string $v, int $ttl) use (&$store): void {
                $store[$k][$f] = $v;
            },
        );

        ModuleThrottle::recordPolled(7, 'stp', 1000);
        $this->assertTrue(ModuleThrottle::shouldSkip(7, 'stp', false, 1100));

        // Device reboot / link change triggers refresh at t=1200
        ModuleThrottle::triggerDeviceRefresh(7, 1200);
        $this->assertFalse(ModuleThrottle::shouldSkip(7, 'stp', false, 1205));

        // Once re-polled at t=1210 (> force_ts 1200), throttling resumes
        ModuleThrottle::recordPolled(7, 'stp', 1210);
        $this->assertTrue(ModuleThrottle::shouldSkip(7, 'stp', false, 1300));
    }

    public function test_redis_error_fails_open(): void
    {
        LibrenmsConfig::set('poller_module_throttle.enable', true);
        LibrenmsConfig::set('poller_module_throttle.intervals', ['vlans' => 1800]);

        ModuleThrottle::setTestHooks(
            static function (string $k, string $f): mixed {
                throw new \RuntimeException('Redis connection refused');
            },
        );

        $this->assertFalse(ModuleThrottle::shouldSkip(5, 'vlans', false, 1000));
    }

    public function test_force_read_failure_does_not_skip(): void
    {
        LibrenmsConfig::set('poller_module_throttle.enable', true);
        LibrenmsConfig::set('poller_module_throttle.intervals', ['stp' => 1800]);

        ModuleThrottle::setTestHooks(static function (string $key, string $field): string {
            if (str_ends_with($key, ':force')) {
                throw new \RuntimeException('Force read failed');
            }

            return '1000';
        });

        $this->assertFalse(ModuleThrottle::shouldSkip(5, 'stp', false, 1100));
    }

    public function test_default_intervals_exclude_graph_and_rrd_modules_and_disabled_trigger_is_noop(): void
    {
        $this->assertArrayNotHasKey('os', ModuleThrottle::DEFAULT_INTERVALS);
        $this->assertArrayNotHasKey('hr-mib', ModuleThrottle::DEFAULT_INTERVALS);
        $this->assertArrayNotHasKey('ports-poe', ModuleThrottle::DEFAULT_INTERVALS);

        LibrenmsConfig::set('poller_module_throttle.enable', false);
        $writes = 0;
        ModuleThrottle::setTestHooks(null, static function () use (&$writes): void {
            $writes++;
        });
        ModuleThrottle::triggerDeviceRefresh(12, 1000);
        $this->assertSame(0, $writes);

        // Same-second forceTs == lastTs must not re-poll infinitely
        LibrenmsConfig::set('poller_module_throttle.enable', true);
        LibrenmsConfig::set('poller_module_throttle.intervals', ['vlans' => 1800]);
        /** @var array<string, array<string, string>> $store */
        $store = [];
        ModuleThrottle::setTestHooks(
            static function (string $k, string $f) use (&$store): mixed {
                return $store[$k][$f] ?? null;
            },
            static function (string $k, string $f, string $v) use (&$store): void {
                $store[$k][$f] = $v;
            },
        );
        ModuleThrottle::triggerDeviceRefresh(12, 1000);
        ModuleThrottle::recordPolled(12, 'vlans', 1000);
        $this->assertTrue(ModuleThrottle::shouldSkip(12, 'vlans', false, 1300));

        // Default inventory modules do not register device_graphs rows and must not block stale graph pruning
        foreach (array_keys(ModuleThrottle::DEFAULT_INTERVALS) as $invMod) {
            $this->assertFalse(ModuleThrottle::producesGraphs($invMod));
        }
        $this->assertTrue(ModuleThrottle::producesGraphs('applications'));
        $this->assertTrue(ModuleThrottle::producesGraphs('sensors'));
    }

    public function test_record_polled_accepts_float_timestamp_for_subsecond_refresh_ordering(): void
    {
        LibrenmsConfig::set('poller_module_throttle.enable', true);
        LibrenmsConfig::set('poller_module_throttle.intervals', ['fdb-table' => 900]);

        /** @var array<string, array<string, string>> $store */
        $store = [];
        ModuleThrottle::setTestHooks(
            static function (string $k, string $f) use (&$store): mixed {
                return $store[$k][$f] ?? null;
            },
            static function (string $k, string $f, string $v, int $ttl) use (&$store): void {
                $store[$k][$f] = $v;
            },
        );

        // Module started at t=1000.250000 and completed after a force refresh triggered at t=1001
        ModuleThrottle::triggerDeviceRefresh(99, 1001);
        ModuleThrottle::recordPolled(99, 'fdb-table', 1000.25);
        $this->assertSame('1000.250000', $store['librenms:module_throttle:device:99:fdb-table']['ts']);
        $this->assertFalse(ModuleThrottle::shouldSkip(99, 'fdb-table', false, 1100));

        // Next poll started at t=1001.500000 (> force_ts 1001) resumes throttling
        ModuleThrottle::recordPolled(99, 'fdb-table', 1001.5);
        $this->assertTrue(ModuleThrottle::shouldSkip(99, 'fdb-table', false, 1100));
    }
}
