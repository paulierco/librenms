<?php

declare(strict_types=1);

namespace LibreNMS\Tests\Unit;

use App\Console\Commands\FastPollerRun;
use App\Facades\LibrenmsConfig;
use LibreNMS\FastPoller\Config;
use LibreNMS\Tests\TestCase;
use LibreNMS\Util\FastPoller;

final class FastPollerTest extends TestCase
{
    protected function setUp(): void
    {
        parent::setUp();
        // FastPoller requires rrdcached (or rrd.enable=false) before PHP polling may safely skip
        LibrenmsConfig::set('rrdcached', 'unix:/run/rrdcached/rrdcached.sock');
    }

    protected function tearDown(): void
    {
        FastPoller::setTestReaders(null);
        parent::tearDown();
    }

    public function testDisabledByDefaultNeverSkipsPhpPorts(): void
    {
        LibrenmsConfig::set('fast_poller.enable', false);
        LibrenmsConfig::set('fast_poller.skip_php_ports', true);

        FastPoller::setTestReaders(fn (): string => (string) time());

        $this->assertFalse(FastPoller::shouldSkipPhpPorts(42));
    }

    public function testFreshRedisHeartbeatSkipsPhpPorts(): void
    {
        LibrenmsConfig::set('fast_poller.enable', true);
        LibrenmsConfig::set('fast_poller.skip_php_ports', true);
        LibrenmsConfig::set('fast_poller.stale_seconds', 180);
        LibrenmsConfig::set('fast_poller.redis_prefix', 'librenms:fastpoller');

        $now = 1_750_000_000;
        $seenKey = null;
        FastPoller::setTestReaders(function (string $key, string $field) use (&$seenKey, $now): string {
            $seenKey = "$key:$field";

            return (string) ($now - 45);
        });

        $this->assertTrue(FastPoller::shouldSkipPhpPorts(42, $now));
        $this->assertSame('librenms:fastpoller:device:42:ports:ts', $seenKey);
    }

    public function testStaleOrMissingRedisHeartbeatFallsBackToPhpPorts(): void
    {
        LibrenmsConfig::set('fast_poller.enable', true);
        LibrenmsConfig::set('fast_poller.skip_php_ports', true);
        LibrenmsConfig::set('fast_poller.stale_seconds', 180);

        $now = 1_750_000_000;
        FastPoller::setTestReaders(fn (): string => (string) ($now - 300));
        $this->assertFalse(FastPoller::shouldSkipPhpPorts(42, $now));

        // Missing/unavailable Redis heartbeat must always fail safe back to standard PHP polling
        FastPoller::setTestReaders(fn (): null => null);
        $this->assertFalse(FastPoller::shouldSkipPhpPorts(42, $now));

        // Even with full_php_ports_interval=0, markPhpPortsSynced still writes a guard marker
        LibrenmsConfig::set('fast_poller.full_php_ports_interval', 0);
        $writtenKey = null;
        FastPoller::setTestReaders(
            null,
            function (string $key, string $field, string $value, int $ttl) use (&$writtenKey): void {
                $writtenKey = "$key:$field:$ttl";
            }
        );
        FastPoller::markPhpPortsSynced(99, $now);
        $this->assertSame('librenms:fastpoller:device:99:ports_php_sync:ts:360', $writtenKey);
    }

    public function testTimestampFreshnessBounds(): void
    {
        $now = 1_750_000_000;

        $this->assertFalse(FastPoller::isFreshTimestamp(null, 180, $now));
        $this->assertFalse(FastPoller::isFreshTimestamp(0, 180, $now));
        $this->assertTrue(FastPoller::isFreshTimestamp($now - 180, 180, $now));
        $this->assertFalse(FastPoller::isFreshTimestamp($now - 181, 180, $now));
        $this->assertTrue(FastPoller::isFreshTimestamp($now + 30, 180, $now));
        $this->assertFalse(FastPoller::isFreshTimestamp($now + 120, 180, $now));
    }

    public function testIcmpDownCheckRespectsFreshness(): void
    {
        LibrenmsConfig::set('fast_poller.enable', true);
        LibrenmsConfig::set('fast_poller.stale_seconds', 180);

        $now = 1_750_000_000;
        FastPoller::setTestReaders(fn (string $key, string $field): ?string => match ($field) {
            'ts' => (string) ($now - 10),
            'up' => '0',
            default => null,
        });

        $this->assertTrue(FastPoller::isIcmpDown(7, $now));
    }

    public function testFreshRedisHeartbeatSkipsPhpProcessorsAndMempools(): void
    {
        LibrenmsConfig::set('fast_poller.enable', true);
        LibrenmsConfig::set('fast_poller.skip_php_processors', true);
        LibrenmsConfig::set('fast_poller.skip_php_mempools', true);
        LibrenmsConfig::set('fast_poller.stale_seconds', 180);
        LibrenmsConfig::set('fast_poller.redis_prefix', 'librenms:fastpoller');

        $now = 1_750_000_000;
        $seenKeys = [];
        FastPoller::setTestReaders(function (string $key, string $field) use (&$seenKeys, $now): string {
            $seenKeys[] = "$key:$field";

            return (string) ($now - 30);
        });

        $this->assertTrue(FastPoller::shouldSkipPhpProcessors(42, $now));
        $this->assertTrue(FastPoller::shouldSkipPhpMempools(42, $now));
        $this->assertSame([
            'librenms:fastpoller:device:42:processors:ts',
            'librenms:fastpoller:device:42:mempools:ts',
        ], $seenKeys);

        // Disabled toggles must always fall back to standard PHP polling
        LibrenmsConfig::set('fast_poller.skip_php_processors', false);
        LibrenmsConfig::set('fast_poller.skip_php_mempools', false);
        $this->assertFalse(FastPoller::shouldSkipPhpProcessors(42, $now));
        $this->assertFalse(FastPoller::shouldSkipPhpMempools(42, $now));
    }

    public function testRequiresPhpPortsGuardsCustomOsHandlersAndPeriodicSync(): void
    {
        LibrenmsConfig::set('fast_poller.enable', true);
        LibrenmsConfig::set('fast_poller.skip_php_ports', true);
        LibrenmsConfig::set('fast_poller.stale_seconds', 180);
        LibrenmsConfig::set('fast_poller.full_php_ports_interval', 3600);
        LibrenmsConfig::set('fast_poller.redis_prefix', 'librenms:fastpoller');

        $now = 1_750_000_000;
        $store = [
            'librenms:fastpoller:device:42:ports:ts' => (string) ($now - 20),
        ];
        $writes = [];
        FastPoller::setTestReaders(
            function (string $key, string $field) use (&$store): ?string {
                return $store["$key:$field"] ?? null;
            },
            function (string $key, string $field, string $val, int $ttl) use (&$store, &$writes): void {
                $store["$key:$field"] = $val;
                $writes[] = [$key, $field, $val, $ttl];
            },
        );

        $genericDevice = ['device_id' => 42, 'os' => 'generic', 'hardware' => 'SwitchX'];

        // Before periodic full PHP sync has run -> must NOT skip PHP ports yet
        $this->assertFalse(FastPoller::shouldSkipPhpPorts(42, $now, $genericDevice));

        // After PHP ports completes and records sync marker -> skips subsequent polls
        FastPoller::markPhpPortsSynced(42, $now);
        $this->assertCount(1, $writes);
        $this->assertSame('librenms:fastpoller:device:42:ports_php_sync', $writes[0][0]);
        $this->assertTrue(FastPoller::shouldSkipPhpPorts(42, $now + 60, $genericDevice));

        // Once full_php_ports_interval expires (even with fresh ports heartbeat) -> runs PHP ports again
        $store['librenms:fastpoller:device:42:ports:ts'] = (string) ($now + 3680);
        $this->assertFalse(FastPoller::shouldSkipPhpPorts(42, $now + 3700, $genericDevice));

        // Special OS handlers (f5, exalink-fusion, custom includes/polling/ports/os/*.inc.php, bad_ifXEntry) never skip
        $store['librenms:fastpoller:device:42:ports:ts'] = (string) ($now + 40);
        $this->assertFalse(FastPoller::shouldSkipPhpPorts(42, $now + 60, ['device_id' => 42, 'os' => 'f5']));
        $this->assertFalse(FastPoller::shouldSkipPhpPorts(42, $now + 60, ['device_id' => 42, 'os' => 'exalink-fusion']));
        $this->assertFalse(FastPoller::shouldSkipPhpPorts(42, $now + 60, ['device_id' => 42, 'os' => 'ciscosb']));

        LibrenmsConfig::set('os.generic.bad_ifXEntry', ['BadSwitch1000']);
        $this->assertFalse(FastPoller::shouldSkipPhpPorts(42, $now + 60, ['device_id' => 42, 'os' => 'generic', 'hardware' => 'badswitch1000']));
    }

    public function testLocalRrdWithoutRrdcachedDisablesSkipGateEvenWhenVictoriaMetricsEnabled(): void
    {
        LibrenmsConfig::set('fast_poller.enable', true);
        LibrenmsConfig::set('fast_poller.skip_php_ports', true);
        LibrenmsConfig::set('rrd.enable', true);
        LibrenmsConfig::set('rrdcached', '');
        LibrenmsConfig::set('victoriametrics.enable', true);

        $this->assertFalse(FastPoller::isEnabled());
        $this->assertFalse(FastPoller::shouldSkipPhpPorts(42, 1_750_000_000));

        // Disabling RRD allows VictoriaMetrics-only FastPoller skip gate
        LibrenmsConfig::set('rrd.enable', false);
        $this->assertTrue(FastPoller::isEnabled());
    }

    public function testRenderRuntimeTomlEmitsRrdEnabledFlagSeparatelyFromRrdcached(): void
    {
        LibrenmsConfig::set('rrd.enable', true);
        LibrenmsConfig::set('rrdcached', '');
        LibrenmsConfig::set('victoriametrics.enable', true);
        LibrenmsConfig::set('victoriametrics.url', 'http://127.0.0.1:8428');

        $tomlPilot = FastPollerRun::renderRuntimeToml([0], 60, 128, false, true);
        $cfgPilot = Config::fromToml($tomlPilot);
        $this->assertFalse($cfgPilot->get('rrdcached', 'enabled'));
        $this->assertTrue($cfgPilot->get('rrdcached', 'rrd_enabled'));
        $this->assertFalse($cfgPilot->get('redis', 'enabled'));

        LibrenmsConfig::set('rrd.enable', false);
        $tomlVmOnly = FastPollerRun::renderRuntimeToml([0], 60, 128, false, true);
        $cfgVmOnly = Config::fromToml($tomlVmOnly);
        $this->assertFalse($cfgVmOnly->get('rrdcached', 'enabled'));
        $this->assertFalse($cfgVmOnly->get('rrdcached', 'rrd_enabled'));
    }
}
