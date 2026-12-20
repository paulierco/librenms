<?php

declare(strict_types=1);

namespace LibreNMS\Tests\Unit;

use App\Console\Commands\FastPollerRun;
use App\Facades\LibrenmsConfig;
use LibreNMS\FastPoller\AsyncSnmpPoller;
use LibreNMS\FastPoller\Config;
use LibreNMS\FastPoller\Db;
use LibreNMS\FastPoller\FastPollerRunner;
use LibreNMS\FastPoller\HotPathEngine;
use LibreNMS\FastPoller\Sinks;
use LibreNMS\Ports\IfMibParser;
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
        Sinks::setTestLeaseHandler(null, null);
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

        $genericDevice = ['device_id' => 42, 'os' => 'generic', 'hardware' => 'SwitchX'];

        // Calling without $device must fail closed so full_php_ports_interval and requiresPhpPorts() are never bypassed
        $this->assertFalse(FastPoller::shouldSkipPhpPorts(42, $now));

        $this->assertTrue(FastPoller::shouldSkipPhpPorts(42, $now, $genericDevice));
        $this->assertSame('librenms:fastpoller:device:42:ports:ts', $seenKey);
    }

    public function testStaleOrMissingRedisHeartbeatFallsBackToPhpPorts(): void
    {
        LibrenmsConfig::set('fast_poller.enable', true);
        LibrenmsConfig::set('fast_poller.skip_php_ports', true);
        LibrenmsConfig::set('fast_poller.stale_seconds', 180);

        $now = 1_750_000_000;
        $genericDevice = ['device_id' => 42, 'os' => 'generic', 'hardware' => 'SwitchX'];
        FastPoller::setTestReaders(fn (string $key, string $field): string => str_ends_with($key, ':ports_php_sync')
            ? (string) ($now - 60)
            : (string) ($now - 300));
        $this->assertFalse(FastPoller::shouldSkipPhpPorts(42, $now, $genericDevice));

        // Missing/unavailable Redis heartbeat must always fail safe back to standard PHP polling
        FastPoller::setTestReaders(fn (): null => null);
        $this->assertFalse(FastPoller::shouldSkipPhpPorts(42, $now, $genericDevice));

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

        LibrenmsConfig::set('os.generic.ports.ifXTable.broken_hardware', ['BadSwitch1000']);
        $this->assertFalse(FastPoller::shouldSkipPhpPorts(42, $now + 60, ['device_id' => 42, 'os' => 'generic', 'hardware' => 'badswitch1000']));
    }

    public function testLocalRrdWithoutRrdcachedDisablesSkipGate(): void
    {
        LibrenmsConfig::set('fast_poller.enable', true);
        LibrenmsConfig::set('fast_poller.skip_php_ports', true);
        LibrenmsConfig::set('rrd.enable', true);
        LibrenmsConfig::set('rrdcached', '');

        $this->assertFalse(FastPoller::isEnabled());
        $this->assertFalse(FastPoller::shouldSkipPhpPorts(42, 1_750_000_000));

        // Disabling RRD allows FastPoller skip gate
        LibrenmsConfig::set('rrd.enable', false);
        $this->assertTrue(FastPoller::isEnabled());
    }

    public function testRenderRuntimeTomlEmitsRrdEnabledFlagSeparatelyFromRrdcached(): void
    {
        LibrenmsConfig::set('rrd.enable', true);
        LibrenmsConfig::set('rrdcached', '');

        $tomlPilot = FastPollerRun::renderRuntimeToml([0], 60, 128, false, true);
        $cfgPilot = Config::fromToml($tomlPilot);
        $this->assertFalse($cfgPilot->get('rrdcached', 'enabled'));
        $this->assertTrue($cfgPilot->get('rrdcached', 'rrd_enabled'));
        $this->assertFalse($cfgPilot->get('redis', 'enabled'));

        LibrenmsConfig::set('rrd.enable', false);
        $tomlNoRrd = FastPollerRun::renderRuntimeToml([0], 60, 128, false, true);
        $cfgNoRrd = Config::fromToml($tomlNoRrd);
        $this->assertFalse($cfgNoRrd->get('rrdcached', 'enabled'));
        $this->assertFalse($cfgNoRrd->get('rrdcached', 'rrd_enabled'));
    }

    public function testParseRedisUrlHandlesUnixSocketsAuthIpv6AndRejectsInvalidUrls(): void
    {
        $sock = Sinks::parseRedisUrl('unix:///run/redis/redis.sock?db=2');
        $this->assertSame([
            'scheme' => 'unix',
            'host' => '/run/redis/redis.sock',
            'port' => 0,
            'user' => null,
            'pass' => null,
            'db' => 2,
        ], $sock);

        $sockAuth = Sinks::parseRedisUrl('unix://acluser:p%40ss%2F1@/var/run/redis.sock?db=5');
        $this->assertSame('unix', $sockAuth['scheme']);
        $this->assertSame('/var/run/redis.sock', $sockAuth['host']);
        $this->assertSame(0, $sockAuth['port']);
        $this->assertSame('acluser', $sockAuth['user']);
        $this->assertSame('p@ss/1', $sockAuth['pass']);
        $this->assertSame(5, $sockAuth['db']);

        $aclOnly = Sinks::parseRedisUrl('unix://acluser:@/var/run/redis.sock');
        $this->assertSame('acluser', $aclOnly['user']);
        $this->assertNull($aclOnly['pass']);
        $this->assertSame(0, $aclOnly['db']);

        $tcpV6 = Sinks::parseRedisUrl('rediss://user:sec%21ret@[::1]:6380/3');
        $this->assertSame([
            'scheme' => 'rediss',
            'host' => '::1',
            'port' => 6380,
            'user' => 'user',
            'pass' => 'sec!ret',
            'db' => 3,
        ], $tcpV6);

        foreach (['', 'unix://no-leading-slash', 'unix:///', '://invalid'] as $bad) {
            try {
                Sinks::parseRedisUrl($bad);
                $this->fail("Expected InvalidArgumentException for {$bad}");
            } catch (\InvalidArgumentException) {
                $this->addToAssertionCount(1);
            }
        }

        // EscapeTag trims whitespace-only values and strips control characters
        $this->assertSame('_blank_', Sinks::escapeTag("   \t\r\n  "));
        $this->assertSame('eth0\\ a', Sinks::escapeTag(" eth0\x00\x07a "));
    }

    public function testFastPollerRunConfigParsingAndHardening(): void
    {
        $this->assertSame([0, 2, 5], FastPollerRun::parsePollerGroups(' 5, 2 , 0, 2 '));
        $this->assertSame([], FastPollerRun::parsePollerGroups(''));

        $this->expectException(\InvalidArgumentException::class);
        FastPollerRun::parsePollerGroups('1,bad,3');
    }

    public function testRenderRuntimeTomlUsesActiveDbConnectionUnixRedisTtlFloorAndAltDatastores(): void
    {
        config()->set('database.default', 'mysql_cluster');
        config()->set('database.connections.mysql_cluster.write.host', ['', '10.20.30.40']);
        config()->set('database.connections.mysql_cluster.database', 'libre nms');
        config()->set('database.connections.mysql_cluster.username', 'poller');
        config()->set('database.connections.mysql_cluster.password', 'pw');
        config()->set('database.redis.default.url', 'unix://acluser:@/run/redis/redis.sock?db=2');
        LibrenmsConfig::set('fast_poller.enable', true);
        LibrenmsConfig::set('rrd.enable', true);
        LibrenmsConfig::set('rrdcached', 'unix:/run/rrdcached/rrdcached.sock');
        LibrenmsConfig::set('fast_poller.stale_seconds', 180);
        LibrenmsConfig::set('prometheus.enable', false);

        $cfg = Config::fromToml(FastPollerRun::renderRuntimeToml([0], 300, 64, false, false));
        $this->assertSame('mysql://poller:pw@10.20.30.40:3306/libre%20nms', $cfg->get('database', 'url'));
        $this->assertSame('unix://acluser:@/run/redis/redis.sock?db=2', $cfg->get('redis', 'url'));
        $this->assertTrue($cfg->get('redis', 'enabled'));
        $this->assertTrue($cfg->get('rrdcached', 'enabled'));
        $this->assertSame(330, $cfg->get('redis', 'ttl_secs'));

        // Alternate datastore disables ALL production sinks (Redis, rrdcached, SQL write-back)
        LibrenmsConfig::set('prometheus.enable', true);
        $cfgAlt = Config::fromToml(FastPollerRun::renderRuntimeToml([0], 60, 64, false, false));
        $this->assertFalse($cfgAlt->get('redis', 'enabled'));
        $this->assertFalse($cfgAlt->get('rrdcached', 'enabled'));
        $this->assertFalse($cfgAlt->get('database', 'write_back_enabled'));
        LibrenmsConfig::set('prometheus.enable', false);

        // Disabling fast_poller.enable stops ALL production sinks even when skip_php_ports=true
        LibrenmsConfig::set('fast_poller.enable', false);
        LibrenmsConfig::set('fast_poller.skip_php_ports', true);
        $cfgOff = Config::fromToml(FastPollerRun::renderRuntimeToml([0], 60, 64, false, false));
        $this->assertFalse($cfgOff->get('redis', 'enabled'));
        $this->assertFalse($cfgOff->get('rrdcached', 'enabled'));
        $this->assertFalse($cfgOff->get('database', 'write_back_enabled'));
    }

    public function testDbResolveModuleEnabledRespectsDeviceOsAndGlobalPrecedence(): void
    {
        LibrenmsConfig::set('poller_modules.processors', true);
        $this->assertTrue(\LibreNMS\FastPoller\Db::resolveModuleEnabled(1, 'testos_policy', 'processors', []));
        $this->assertFalse(\LibreNMS\FastPoller\Db::resolveModuleEnabled(1, 'testos_policy', 'processors', ['processors' => false]));

        LibrenmsConfig::set('os.testos_policy.poller_modules.processors', false);
        $this->assertFalse(\LibreNMS\FastPoller\Db::resolveModuleEnabled(1, 'testos_policy', 'processors', []));
        $this->assertTrue(\LibreNMS\FastPoller\Db::resolveModuleEnabled(1, 'testos_policy', 'processors', ['processors' => true]));
    }

    public function testHotPathEngineNegativeScalingRolloverNonFiniteAndPrune(): void
    {
        $this->assertEqualsWithDelta(-42.5, HotPathEngine::scaleSensorValue(425.0, -10, 1), 0.0001);
        $this->assertEqualsWithDelta(42.5, HotPathEngine::scaleSensorValue(-425.0, -10, 1), 0.0001);

        $hp = new HotPathEngine();
        // 32-bit sysUpTime rollover near 2^32 must not emit reboot_detected
        $this->assertSame([], $hp->detectDiscoveryEvents(1, 4_294_960_000, 10, 1000));
        $this->assertSame([], $hp->detectDiscoveryEvents(1, 5_000, 10, 1060));

        // Non-finite sensor value must not clear an active cooldown
        $sensor = ['sensor_id' => 7, 'descr' => 'Temp', 'limit_high' => 70.0];
        $this->assertNotNull($hp->evaluateSensorAlert(1, $sensor, 80.0, 1000, 300));
        $this->assertNull($hp->evaluateSensorAlert(1, $sensor, NAN, 1050, 300));
        $this->assertNull($hp->evaluateSensorAlert(1, $sensor, INF, 1060, 300));
        $this->assertNull($hp->evaluateSensorAlert(1, $sensor, 85.0, 1100, 300));

        // Pruning drops cooldown for removed sensor so re-added sensor alerts immediately
        $hp->pruneState([], []);
        $this->assertNotNull($hp->evaluateSensorAlert(1, $sensor, 85.0, 1120, 300));
    }

    public function testRunnerCounterRateHandlesWraparoundCeilingsAndIntMax(): void
    {
        // Valid 32-bit error counter wrap: (2^32 - 4294967200) + 100 = 196 over 60s -> 3/s
        $this->assertSame(3, FastPollerRunner::calculateCounterRate('100', '4294967200', 60, 32, 10_000));
        // 32-bit reset (huge delta) rejected by ceiling
        $this->assertNull(FastPollerRunner::calculateCounterRate('50', '100000', 60, 32, 10_000));

        // Valid 64-bit octet counter wrap: (2^64 - 18446744073709551000) + 600 = 1216 over 60s -> 20/s
        $this->assertSame(20, FastPollerRunner::calculateCounterRate('600', '18446744073709551000', 60, 64, 250_000_000));
        // Bogus 64-bit reset rejected by ceiling
        $this->assertNull(FastPollerRunner::calculateCounterRate('100', '1000000000', 60, 64, 250_000_000));

        // Speed ceiling suppresses impossible spike even when cur > prev
        $this->assertNull(FastPollerRunner::calculateCounterRate('100000000000', '0', 10, 64, 250_000_000));

        // Exact PHP_INT_MAX / 1 does not overflow to negative
        $this->assertSame(PHP_INT_MAX, FastPollerRunner::calculateCounterRate((string) PHP_INT_MAX, '0', 1, 64, PHP_INT_MAX));
    }

    public function testExcludedIfXColumnsAndPortsV2CounterSelectionParity(): void
    {
        LibrenmsConfig::set('os.testos_ifx.ports.ifXTable.unsupported_columns', ['ifHCInOctets', 'ifHCOutOctets']);
        $excluded = Db::excludedIfXColumns('testos_ifx');
        $this->assertSame(['ifHCInOctets', 'ifHCOutOctets'], $excluded);

        // Compare Ports v2 IfMibParser::toSample() with sidecar formatPortSamples() on:
        // Port 1: stuck ifHCInOctets=0 while 32-bit ifInOctets advances 100,000 -> 160,000
        // Port 2: genuinely idle control (0 on both 64-bit and 32-bit)
        $nativeBusy1 = IfMibParser::toSample(['ifOperStatus' => 'up', 'ifAdminStatus' => 'up', 'ifHCInOctets' => '0', 'ifInOctets' => '100000', 'ifHCOutOctets' => '0', 'ifOutOctets' => '50000']);
        $nativeBusy2 = IfMibParser::toSample(['ifOperStatus' => 'up', 'ifAdminStatus' => 'up', 'ifHCInOctets' => '0', 'ifInOctets' => '160000', 'ifHCOutOctets' => '0', 'ifOutOctets' => '80000']);
        $nativeIdle = IfMibParser::toSample(['ifOperStatus' => 'up', 'ifAdminStatus' => 'up', 'ifHCInOctets' => '0', 'ifInOctets' => '0', 'ifHCOutOctets' => '0', 'ifOutOctets' => '0']);

        $inv = [
            1 => ['port_id' => 1, 'ifName' => 'eth0', 'ifDescr' => 'eth0', 'ifAlias' => '', 'ifOperStatus' => 'up', 'ifAdminStatus' => 'up', 'ifSpeed' => 1_000_000_000],
            2 => ['port_id' => 2, 'ifName' => 'eth1', 'ifDescr' => 'eth1', 'ifAlias' => '', 'ifOperStatus' => 'up', 'ifAdminStatus' => 'up', 'ifSpeed' => 1_000_000_000],
        ];
        $sidecar1 = AsyncSnmpPoller::formatPortSamples(
            deviceId: 1,
            hostname: 'sw-parity',
            portsInventory: $inv,
            portData: [
                1 => ['.1.3.6.1.2.1.31.1.1.1.6' => '0', '.1.3.6.1.2.1.2.2.1.10' => '100000', '.1.3.6.1.2.1.31.1.1.1.10' => '0', '.1.3.6.1.2.1.2.2.1.16' => '50000', '.1.3.6.1.2.1.2.2.1.7' => 1, '.1.3.6.1.2.1.2.2.1.8' => 1],
                2 => ['.1.3.6.1.2.1.31.1.1.1.6' => '0', '.1.3.6.1.2.1.2.2.1.10' => '0', '.1.3.6.1.2.1.31.1.1.1.10' => '0', '.1.3.6.1.2.1.2.2.1.16' => '0', '.1.3.6.1.2.1.2.2.1.7' => 1, '.1.3.6.1.2.1.2.2.1.8' => 1],
            ],
            devTs: 1_750_000_000,
            rrdEnabled: true,
            rrdActive: true,
            rrdDir: '/tmp',
            rrdOnlyExisting: false,
            tsdbEnabled: false,
            metaOnly: true,
        );
        $sidecar2 = AsyncSnmpPoller::formatPortSamples(
            deviceId: 1,
            hostname: 'sw-parity',
            portsInventory: $inv,
            portData: [
                1 => ['.1.3.6.1.2.1.31.1.1.1.6' => '0', '.1.3.6.1.2.1.2.2.1.10' => '160000', '.1.3.6.1.2.1.31.1.1.1.10' => '0', '.1.3.6.1.2.1.2.2.1.16' => '80000', '.1.3.6.1.2.1.2.2.1.7' => 1, '.1.3.6.1.2.1.2.2.1.8' => 1],
                2 => ['.1.3.6.1.2.1.31.1.1.1.6' => '0', '.1.3.6.1.2.1.2.2.1.10' => '0', '.1.3.6.1.2.1.31.1.1.1.10' => '0', '.1.3.6.1.2.1.2.2.1.16' => '0', '.1.3.6.1.2.1.2.2.1.7' => 1, '.1.3.6.1.2.1.2.2.1.8' => 1],
            ],
            devTs: 1_750_000_060,
            rrdEnabled: true,
            rrdActive: true,
            rrdDir: '/tmp',
            rrdOnlyExisting: false,
            tsdbEnabled: false,
            metaOnly: true,
        );

        $this->assertTrue($sidecar1['ports_ok']);
        $this->assertTrue($sidecar2['ports_ok']);
        $this->assertSame($nativeBusy1->counters['ifInOctets'], $sidecar1['port_counters'][0]['in_oct']);
        $this->assertSame($nativeBusy2->counters['ifInOctets'], $sidecar2['port_counters'][0]['in_oct']);
        $this->assertSame($nativeIdle->counters['ifInOctets'], $sidecar2['port_counters'][1]['in_oct']);
        $this->assertSame(1000, FastPollerRunner::calculateCounterRate($sidecar2['port_counters'][0]['in_oct'], $sidecar1['port_counters'][0]['in_oct'], 60, 32));
        $this->assertSame(0, FastPollerRunner::calculateCounterRate($sidecar2['port_counters'][1]['in_oct'], $sidecar1['port_counters'][1]['in_oct'], 60, 32));
    }

    public function testCycleBoundaryConfigReloadPreventsDualWritersAndActivatesAfterDisabledStartup(): void
    {
        config()->set('database.redis.default.host', '127.0.0.1');
        LibrenmsConfig::set('rrd.enable', true);
        LibrenmsConfig::set('rrdcached', 'unix:/run/rrdcached/rrdcached.sock');
        LibrenmsConfig::set('fast_poller.stale_seconds', 180);
        LibrenmsConfig::set('fast_poller.full_php_ports_interval', 3600);
        LibrenmsConfig::set('fast_poller.redis_prefix', 'librenms:fastpoller');
        LibrenmsConfig::set('prometheus.enable', false);

        $leaseStore = [];
        Sinks::setTestLeaseHandler(
            static function (Config $c, array $groups, string $token, int $ttl, bool $renew) use (&$leaseStore): array {
                return Sinks::evaluateGroupLeaseInMemory($leaseStore, $groups, $token, $ttl * 1000, 1_750_000_000_000, $renew);
            },
            static function (Config $c, array $groups, string $token) use (&$leaseStore): void {
                Sinks::releaseGroupLeaseInMemory($leaseStore, $token);
            },
        );

        $now = 1_750_000_000;
        $redisMap = ['librenms:fastpoller:device:42:ports_php_sync:ts' => (string) ($now - 10)];
        FastPoller::setTestReaders(
            static function (string $key, string $field) use (&$redisMap): ?string {
                return $redisMap["{$key}:{$field}"] ?? null;
            },
        );
        $genericDevice = ['device_id' => 42, 'os' => 'generic', 'hardware' => 'SwitchX'];

        $log = new class
        {
            /** @var list<array{ports:bool, procs:bool}> */
            public array $polled = [];
            /** @var list<int> */
            public array $portWrites = [];
            /** @var list<int> */
            public array $procWrites = [];
        };

        $reloadCb = static fn (): Config => Config::fromToml(FastPollerRun::renderRuntimeToml([0], 60, 32, false, false));
        $makeOps = static fn (int $cycleTs): array => [
            'reload_config' => $reloadCb,
            'load_inventory' => static fn (): array => [42 => ['device_id' => 42, 'ports' => [], 'sensors' => []]],
            'poll_all' => static function (array $devices, Config $c) use ($log, $cycleTs): array {
                $pollPorts = (bool) $c->get('polling', 'poll_ports', false);
                $pollProcs = (bool) $c->get('polling', 'poll_processors', false);
                $log->polled[] = ['ports' => $pollPorts, 'procs' => $pollProcs];

                return [
                    'ok_devices' => 1,
                    'partial_devices' => 0,
                    'err_devices' => 0,
                    'attempted_devices' => 1,
                    'skipped_devices' => 0,
                    'succeeded_modules' => ($pollPorts ? 1 : 0) + ($pollProcs ? 1 : 0),
                    'ports_polled' => $pollPorts ? 1 : 0,
                    'processors_polled' => $pollProcs ? 1 : 0,
                    'mempools_polled' => 0,
                    'snmp_packets' => 1,
                    'snmp_retries' => 0,
                    'port_updates' => $pollPorts ? [['device_id' => 42, 'port_id' => 1, 'oper' => 'up', 'admin' => 'up', 'speed' => 1_000_000_000, 'alias' => '']] : [],
                    'port_counters' => [],
                    'proc_updates' => $pollProcs ? [['device_id' => 42, 'id' => 1, 'usage' => 25]] : [],
                    'mem_updates' => [],
                    'rrd_items' => $pollPorts ? [['line' => "UPDATE sw/port-id1.rrd {$cycleTs}:1:2:U:U:U:U:U:U:U:U:U:U:U:U:U", 'device_id' => 42, 'module' => 'ports']] : [],
                    'tsdb_lines' => [],
                    'redis_states' => [[
                        'device_id' => 42,
                        'ts' => $cycleTs,
                        'ports_ok' => $pollPorts ? true : null,
                        'procs_ok' => $pollProcs ? true : null,
                    ]],
                    'ts' => $cycleTs,
                ];
            },
            'write_rrd' => static fn (Config $c, array $items): array => ['written' => count($items), 'failed_modules' => [], 'unattributed_errors' => 0],
            'flush_db' => static function (array $pu, array $pru) use ($log): int {
                $log->portWrites[] = count($pu);
                $log->procWrites[] = count($pru);

                return count($pu) + count($pru);
            },
            'write_redis' => static function (Config $c, array $states) use (&$redisMap): int {
                $count = 0;
                foreach ($states as $st) {
                    if (($st['ports_ok'] ?? null) === true) {
                        $redisMap["librenms:fastpoller:device:{$st['device_id']}:ports:ts"] = (string) $st['ts'];
                        $count++;
                    }
                    if (($st['procs_ok'] ?? null) === true) {
                        $redisMap["librenms:fastpoller:device:{$st['device_id']}:processors:ts"] = (string) $st['ts'];
                        $count++;
                    }
                }

                return $count;
            },
        ];

        // Part A: enabled -> skip_php_ports=false -> skip_php_ports=true (no daemon restart)
        LibrenmsConfig::set('fast_poller.enable', true);
        LibrenmsConfig::set('fast_poller.skip_php_ports', true);
        LibrenmsConfig::set('fast_poller.skip_php_processors', true);
        $initialCfg = $reloadCb();
        $state = ['lease_token' => 'daemon-reload'];

        $c1 = FastPollerRunner::executeCycle($initialCfg, $state, $makeOps($now));
        $this->assertTrue($c1['ok']);
        $this->assertTrue(FastPoller::shouldSkipPhpPorts(42, $now + 5, $genericDevice));
        $this->assertSame(['ports' => true, 'procs' => true], $log->polled[0]);
        $this->assertSame(1, $log->portWrites[0]);

        // Turn off ONLY skip_php_ports -> standard PHP poller immediately resumes, sidecar stops polling/writing ports
        LibrenmsConfig::set('fast_poller.skip_php_ports', false);
        $this->assertFalse(FastPoller::shouldSkipPhpPorts(42, $now + 10, $genericDevice));
        $c2 = FastPollerRunner::executeCycle($initialCfg, $state, $makeOps($now + 60));
        $this->assertTrue($c2['ok']);
        $this->assertSame(['ports' => false, 'procs' => true], $log->polled[1]);
        $this->assertSame(0, $log->portWrites[1]);
        $this->assertSame(1, $log->procWrites[1]);

        // Turn skip_php_ports back on -> sidecar resumes ports & standard poller skips again
        LibrenmsConfig::set('fast_poller.skip_php_ports', true);
        $c3 = FastPollerRunner::executeCycle($initialCfg, $state, $makeOps($now + 120));
        $this->assertTrue($c3['ok']);
        $this->assertSame(['ports' => true, 'procs' => true], $log->polled[2]);
        $this->assertSame(1, $log->portWrites[2]);
        $this->assertTrue(FastPoller::shouldSkipPhpPorts(42, $now + 125, $genericDevice));

        // Part B: disabled startup -> enabled later without daemon restart activates sinks cleanly
        $leaseStore = [];
        LibrenmsConfig::set('fast_poller.enable', false);
        LibrenmsConfig::set('fast_poller.skip_php_ports', true);
        $disabledStartupCfg = $reloadCb();
        $this->assertFalse($disabledStartupCfg->get('general', 'integration_enabled'));
        $this->assertFalse($disabledStartupCfg->get('rrdcached', 'enabled'));

        $state2 = ['lease_token' => 'daemon-disabled-start'];
        $d1 = FastPollerRunner::executeCycle($disabledStartupCfg, $state2, $makeOps($now + 180));
        $this->assertTrue($d1['ok']);
        $this->assertSame('disabled', $d1['lease_status']);
        $this->assertSame(0, $d1['snmp_packets']);
        $this->assertSame(0, $d1['rrd_written']);
        $this->assertSame(0, $d1['db_written']);

        LibrenmsConfig::set('fast_poller.enable', true);
        $d2 = FastPollerRunner::executeCycle($disabledStartupCfg, $state2, $makeOps($now + 240));
        $this->assertTrue($d2['ok']);
        $this->assertSame('acquired', $d2['lease_status']);
        $this->assertSame(1, $d2['rrd_written']);
        $this->assertSame(2, $d2['db_written']);
        $this->assertSame(2, $d2['redis_written']);
    }

    public function testDbResolveModuleEnabledFailsClosedOnUndefinedGlobalAndConfigException(): void
    {
        // Undefined global poller module MUST return false even with OS and device overrides (matching ModuleStatus)
        LibrenmsConfig::set('os.testos_undef.poller_modules.nonexistent_fp_mod', true);
        $this->assertFalse(Db::resolveModuleEnabled(1, 'testos_undef', 'nonexistent_fp_mod', ['nonexistent_fp_mod' => true]));

        // Non-SNMP method auto-enablement overrides OS=false, while device=false still wins over method
        LibrenmsConfig::set('poller_modules.mempools', true);
        LibrenmsConfig::set('os.testos_mth.poller_modules.mempools', false);
        $this->assertFalse(Db::resolveModuleEnabled(1, 'testos_mth', 'mempools', [], null));
        $this->assertTrue(Db::resolveModuleEnabled(1, 'testos_mth', 'mempools', [], true));
        $this->assertFalse(Db::resolveModuleEnabled(1, 'testos_mth', 'mempools', ['mempools' => false], true));

        // Configuration lookup exception MUST fail closed (false), never default to enabled
        $originalConfig = app('librenms-config');
        try {
            LibrenmsConfig::shouldReceive('get')
                ->with('poller_modules.processors')
                ->andThrow(new \RuntimeException('config store unavailable'));
            $this->assertFalse(Db::resolveModuleEnabled(1, 'generic', 'processors', []));
        } finally {
            LibrenmsConfig::swap($originalConfig);
        }
    }
}
