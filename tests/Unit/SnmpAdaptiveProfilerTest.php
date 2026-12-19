<?php

declare(strict_types=1);

namespace LibreNMS\Tests\Unit;

use App\Events\DevicePolled;
use App\Events\SnmpQueryExecuted;
use App\Facades\LibrenmsConfig;
use App\Listeners\PersistAdaptiveSnmpProfile;
use App\Listeners\RecordAdaptiveSnmpMetrics;
use App\Models\Device;
use App\Models\DevicePollingMethod;
use App\Models\Secret;
use Illuminate\Support\Facades\Cache;
use LibreNMS\Data\Source\Snmp\SnmpQueryOptions;
use LibreNMS\Data\Source\Snmp\SnmpResponse;
use LibreNMS\Enum\SecretType;
use LibreNMS\Polling\Method\Config\SnmpConfig;
use LibreNMS\Polling\Method\Methods\SnmpPollingMethod;
use LibreNMS\Polling\Secrets\Data\SnmpCommunitySecretData;
use LibreNMS\Polling\SnmpAdaptiveProfile;
use LibreNMS\Polling\SnmpAdaptiveProfiler;
use LibreNMS\Tests\TestCase;

final class SnmpAdaptiveProfilerTest extends TestCase
{
    private SnmpAdaptiveProfiler $profiler;

    protected function setUp(): void
    {
        parent::setUp();

        $this->profiler = app(SnmpAdaptiveProfiler::class);
        $this->profiler->resetMemory();
        Cache::forget('snmp:adaptive:device:101');
        Cache::forget('snmp:adaptive:device:102');
        Cache::forget('snmp:adaptive:device:103');
        Cache::forget('snmp:adaptive:device:104');
        Cache::forget('snmp:adaptive:device:105');

        LibrenmsConfig::set('snmp.adaptive.enable', false);
        LibrenmsConfig::set('snmp.adaptive.storage', 'cache');
        LibrenmsConfig::set('snmp.adaptive.initial_max_repeaters', 50);
        LibrenmsConfig::set('snmp.adaptive.min_max_repeaters', 5);
        LibrenmsConfig::set('snmp.adaptive.max_max_repeaters', 50);
        LibrenmsConfig::set('snmp.adaptive.min_timeout_ms', 1000);
        LibrenmsConfig::set('snmp.adaptive.max_timeout_ms', 5000);
        LibrenmsConfig::set('snmp.adaptive.rtt_multiplier', 3.0);
    }

    public function testDisabledByDefaultReturnsEmptyOverrides(): void
    {
        $device = $this->makeDevice(101);
        $defaults = (new SnmpPollingMethod)->defaults($device);

        $this->assertSame([], $this->profiler->configOverrides($device, [], $defaults));
    }

    public function testInitialProfileStartsAt50AndRespectsExplicitDeviceOverrides(): void
    {
        LibrenmsConfig::set('snmp.adaptive.enable', true);

        $device = $this->makeDevice(101);
        $method = new SnmpPollingMethod(adaptiveProfiler: $this->profiler);
        $defaults = $method->defaults($device);

        // Unprofiled bulk device gets initial max_repeaters=50, keeps default timeout until RTT is measured
        $overrides = $this->profiler->configOverrides($device, [], $defaults);
        $this->assertSame(['max_repeaters' => 50], $overrides);

        // Explicit per-device overrides always take precedence
        $deviceMethod = new DevicePollingMethod([
            'settings' => [
                'max_repeaters' => 12,
                'timeout' => 4,
            ],
        ]);
        $config = $method->config($device, $deviceMethod);
        $this->assertSame(12, $config->maxRepeaters);
        $this->assertSame(4, $config->timeout);

        // max_repeaters=0 in DB settings means "use default" in LibreNMS UI -> adaptive applies
        $defaultZeroMethod = new DevicePollingMethod([
            'settings' => [
                'max_repeaters' => 0,
            ],
        ]);
        $zeroConfig = $method->config($device, $defaultZeroMethod);
        $this->assertSame(50, $zeroConfig->maxRepeaters);

        // SNMPv1 or bulk=false never receives adaptive max_repeaters
        $v1Overrides = $this->profiler->configOverrides($device, ['version' => 'v1'], $defaults);
        $this->assertArrayNotHasKey('max_repeaters', $v1Overrides);

        $noBulkOverrides = $this->profiler->configOverrides($device, ['bulk' => false], $defaults);
        $this->assertArrayNotHasKey('max_repeaters', $noBulkOverrides);
    }

    public function testSinglePduMedianRttSetsDynamicTimeoutAndIgnoresWalkDuration(): void
    {
        LibrenmsConfig::set('snmp.adaptive.enable', true);

        $device = $this->makeDevice(102);

        // 3 single-PDU snmpget RTTs: 400ms, 450ms, 900ms spike -> median = 450ms
        $this->profiler->recordQuery($this->makeEvent($device, 'snmpget', 0.400, new SnmpResponse(['sysObjectID.0' => '.1.3.6.1.4.1.9'])));
        $this->profiler->recordQuery($this->makeEvent($device, 'snmpget', 0.450, new SnmpResponse(['sysUpTime.0' => '12345'])));
        $this->profiler->recordQuery($this->makeEvent($device, 'snmpgetnext', 0.900, new SnmpResponse(['ifDescr.1' => 'Gi0/1'])));

        // Slow 4.5s multi-PDU walk must NOT inflate single-PDU RTT
        $this->profiler->recordQuery($this->makeEvent($device, 'snmpwalk', 4.500, new SnmpResponse(['ifHCInOctets.1' => '1000'])));

        $profile = $this->profiler->finalizePoll($device, 1_750_000_000);
        $this->assertInstanceOf(SnmpAdaptiveProfile::class, $profile);
        $this->assertEqualsWithDelta(450.0, $profile->avgRttMs, 0.01);
        // 3.0 * 450ms = 1350ms -> rounded up to 1400ms (1.4s)
        $this->assertSame(1400, $profile->timeoutMs);
        $this->assertSame(1.4, $profile->timeoutSeconds());
        $this->assertSame(50, $profile->optimalMaxRep);

        // Next poll applies both max_repeaters=50 and timeout=1.4
        $defaults = (new SnmpPollingMethod)->defaults($device);
        $overrides = $this->profiler->configOverrides($device, [], $defaults);
        $this->assertSame(['max_repeaters' => 50, 'timeout' => 1.4], $overrides);
    }

    public function testMidPollWalkTimeoutAndTooBigAutoHalveMaxRepeaters(): void
    {
        LibrenmsConfig::set('snmp.adaptive.enable', true);

        $device = $this->makeDevice(103);
        $defaults = (new SnmpPollingMethod)->defaults($device);

        // Device proves reachable via sysObjectID snmpget (20ms LAN RTT)
        $this->profiler->recordQuery($this->makeEvent($device, 'snmpget', 0.020, new SnmpResponse(['sysObjectID.0' => '.1.3.6.1.4.1.9'])));

        // Bulk walk times out -> immediate mid-poll halve: 50 -> 25
        $timeoutResp = new SnmpResponse([], 'Timeout: No Response from 192.0.2.10', 1);
        $this->profiler->recordQuery($this->makeEvent($device, 'snmpwalk', 3.000, $timeoutResp));
        $this->assertSame(25, $this->profiler->configOverrides($device, [], $defaults)['max_repeaters']);

        // Subsequent tooBig error in the same cycle records tooBig without double-halving max_repeaters
        $tooBigResp = new SnmpResponse([], 'Error in packet. Reason: (tooBig) Response message would have been too large.', 2);
        $this->profiler->recordQuery($this->makeEvent($device, 'snmpbulkwalk', 0.050, $tooBigResp));
        $this->assertSame(25, $this->profiler->configOverrides($device, [], $defaults)['max_repeaters']);

        $profile = $this->profiler->finalizePoll($device, 1_750_000_000);
        $this->assertInstanceOf(SnmpAdaptiveProfile::class, $profile);
        $this->assertSame(25, $profile->optimalMaxRep);
        $this->assertSame(1000, $profile->timeoutMs); // 3 * 20ms clamped to min_timeout_ms=1000ms
        $this->assertSame(1, $profile->timeouts);
        $this->assertSame(1, $profile->tooBig);
        $this->assertSame(0, $profile->cleanCycles);
    }

    public function testCleanCyclesRampMaxRepeatersBackUp(): void
    {
        LibrenmsConfig::set('snmp.adaptive.enable', true);

        $device = $this->makeDevice(104);

        // Seed backed-off profile at max_repeaters=25
        Cache::put('snmp:adaptive:device:104', new SnmpAdaptiveProfile(
            avgRttMs: 20.0,
            optimalMaxRep: 25,
            timeoutMs: 1000,
            cleanCycles: 0,
            updatedAt: 1_750_000_000,
        )->toArray(), 3600);

        $profile = null;
        for ($i = 1; $i <= 5; $i++) {
            $this->profiler->recordQuery($this->makeEvent($device, 'snmpget', 0.020, new SnmpResponse(['sysUpTime.0' => '999'])));
            $this->profiler->recordQuery($this->makeEvent($device, 'snmpwalk', 0.150, new SnmpResponse(['ifDescr.1' => 'eth0'])));
            $profile = $this->profiler->finalizePoll($device, 1_750_000_000 + ($i * 60));
        }

        $this->assertInstanceOf(SnmpAdaptiveProfile::class, $profile);
        $this->assertSame(30, $profile->optimalMaxRep);
        $this->assertSame(0, $profile->cleanCycles);
    }

    public function testOfflineDeviceNeverDegradesStoredProfile(): void
    {
        LibrenmsConfig::set('snmp.adaptive.enable', true);

        $device = $this->makeDevice(105);
        $device->status = false;

        Cache::put('snmp:adaptive:device:105', new SnmpAdaptiveProfile(
            avgRttMs: 25.0,
            optimalMaxRep: 50,
            timeoutMs: 1000,
            cleanCycles: 3,
            updatedAt: 1_750_000_000,
        )->toArray(), 3600);

        $timeoutResp = new SnmpResponse([], 'Timeout: No Response from 192.0.2.15', 1);
        $this->profiler->recordQuery($this->makeEvent($device, 'snmpget', 5.0, $timeoutResp));
        $this->profiler->recordQuery($this->makeEvent($device, 'snmpwalk', 5.0, $timeoutResp));

        $result = $this->profiler->finalizePoll($device, 1_750_000_060);
        $this->assertNull($result);

        // Stored profile must remain completely untouched
        $loaded = $this->profiler->loadProfile($device);
        $this->assertInstanceOf(SnmpAdaptiveProfile::class, $loaded);
        $this->assertSame(50, $loaded->optimalMaxRep);
        $this->assertSame(0, $loaded->timeouts);
    }

    public function testAttribsStoragePersistsAndSkipsNoOpWrites(): void
    {
        LibrenmsConfig::set('snmp.adaptive.enable', true);
        LibrenmsConfig::set('snmp.adaptive.storage', 'attribs');

        $device = new class extends Device
        {
            /** @var array<string, string> */
            public array $memAttribs = [];
            public int $writeCount = 0;

            public function getAttrib(mixed $name, mixed $default = null): mixed
            {
                return $this->memAttribs[(string) $name] ?? $default;
            }

            public function setAttrib(mixed $name, mixed $value): bool
            {
                $this->memAttribs[(string) $name] = (string) $value;
                $this->writeCount++;

                return true;
            }
        };
        $device->device_id = 201;
        $device->hostname = 'attribs-sw01.lab';
        $device->status = true;

        // First poll persists JSON attribute
        $this->profiler->recordQuery($this->makeEvent($device, 'snmpget', 0.030, new SnmpResponse(['sysUpTime.0' => '100'])));
        $this->profiler->finalizePoll($device, 1_750_000_000);
        $this->assertSame(1, $device->writeCount);
        $this->assertArrayHasKey(SnmpAdaptiveProfiler::ATTRIB_KEY, $device->memAttribs);

        // Second poll with nearly identical RTT (32ms vs 30ms) skips redundant DB write
        $this->profiler->recordQuery($this->makeEvent($device, 'snmpget', 0.032, new SnmpResponse(['sysUpTime.0' => '200'])));
        $this->profiler->finalizePoll($device, 1_750_000_060);
        $this->assertSame(1, $device->writeCount);
    }

    public function testListenersWireIntoSnmpPollingMethod(): void
    {
        LibrenmsConfig::set('snmp.adaptive.enable', true);

        $device = $this->makeDevice(101);
        new RecordAdaptiveSnmpMetrics()->handle(
            $this->makeEvent($device, 'snmpget', 0.600, new SnmpResponse(['sysName.0' => 'wan-rtr01']))
        );
        new PersistAdaptiveSnmpProfile()->handle(new DevicePolled($device));

        $config = new SnmpPollingMethod()->config($device, new DevicePollingMethod(['settings' => []]));
        $this->assertSame(50, $config->maxRepeaters);
        // 3.0 * 600ms = 1800ms -> 1.8s
        $this->assertSame(1.8, $config->timeout);
    }

    public function testWalkOnlyCycleWithoutRttSamplesDoesNotPoisonTimeoutOrEwma(): void
    {
        LibrenmsConfig::set('snmp.adaptive.enable', true);

        $device = $this->makeDevice(106);
        Cache::forget('snmp:adaptive:device:106');
        $defaults = (new SnmpPollingMethod)->defaults($device);

        // Cycle 1: walk succeeds, but zero single-PDU RTT samples observed
        $this->profiler->recordQuery($this->makeEvent($device, 'snmpwalk', 0.250, new SnmpResponse(['ifDescr.1' => 'eth0'])));
        $profile1 = $this->profiler->finalizePoll($device, 1_750_000_000);
        $this->assertInstanceOf(SnmpAdaptiveProfile::class, $profile1);
        $this->assertSame(0.0, $profile1->avgRttMs);
        $this->assertSame(0, $profile1->timeoutMs);

        // Next poll must NOT force min_timeout_ms without a real RTT measurement
        $overrides = $this->profiler->configOverrides($device, [], $defaults);
        $this->assertArrayNotHasKey('timeout', $overrides);

        // Cycle 2: first real single-PDU RTT (600ms) seeds EWMA directly (NOT diluted by 0.0)
        $this->profiler->recordQuery($this->makeEvent($device, 'snmpget', 0.600, new SnmpResponse(['sysName.0' => 'wan01'])));
        $profile2 = $this->profiler->finalizePoll($device, 1_750_000_060);
        $this->assertInstanceOf(SnmpAdaptiveProfile::class, $profile2);
        $this->assertEqualsWithDelta(600.0, $profile2->avgRttMs, 0.01);
        $this->assertSame(1800, $profile2->timeoutMs);
    }

    public function testNonBulkWalkIsIgnoredAndSnmpV3SecretOverridesStaleV1Setting(): void
    {
        LibrenmsConfig::set('snmp.adaptive.enable', true);

        $device = $this->makeDevice(107);
        Cache::forget('snmp:adaptive:device:107');

        // A walk with allowBulk=false must NOT trigger bulk backoff on timeout
        $this->profiler->recordQuery($this->makeEvent($device, 'snmpget', 0.020, new SnmpResponse(['sysName.0' => 'sw107'])));
        $nonBulkEvent = new SnmpQueryExecuted(
            target: $device->hostname,
            method: 'snmpwalk',
            oids: ['1.3.6.1.2.1.2.2.1.2'],
            duration: 3.0,
            response: new SnmpResponse([], 'Timeout: No Response from 192.0.2.107', 1),
            options: new SnmpQueryOptions(allowBulk: false),
            config: SnmpConfig::make((new SnmpPollingMethod)->defaults(), new SnmpCommunitySecretData),
            backend: 'NetSnmp',
            device: $device,
        );
        $this->profiler->recordQuery($nonBulkEvent);
        $profile = $this->profiler->finalizePoll($device, 1_750_000_000);
        $this->assertInstanceOf(SnmpAdaptiveProfile::class, $profile);
        $this->assertSame(50, $profile->optimalMaxRep);
        $this->assertSame(0, $profile->timeouts);

        // Effective v3 secret overrides stale version='v1' in settings so adaptive max_repeaters applies
        $v3Secret = new Secret;
        $v3Secret->secret_type = SecretType::SnmpV3;
        $v3Method = new DevicePollingMethod(['settings' => ['version' => 'v1']]);
        $v3Method->setRelation('secret', $v3Secret);
        $method = new SnmpPollingMethod(adaptiveProfiler: $this->profiler);
        $this->assertSame('v3', $method->version($v3Method));
        $overrides = $this->profiler->configOverrides($device, ['version' => 'v1'], $method->defaults($device), $method->version($v3Method));
        $this->assertSame(50, $overrides['max_repeaters']);
    }

    public function testSlowBulkWalkOnLowRttDeviceHalvesMaxRepeaters(): void
    {
        LibrenmsConfig::set('snmp.adaptive.enable', true);

        $device = $this->makeDevice(108);
        Cache::forget('snmp:adaptive:device:108');
        $defaults = (new SnmpPollingMethod)->defaults($device);

        // Low-RTT embedded agent (e.g. Cisco WLC at 38ms)
        $this->profiler->recordQuery($this->makeEvent($device, 'snmpget', 0.038, new SnmpResponse(['sysUpTime.0' => '12345'])));

        // Bulk walk stalls for 6.0s and exits 0 with "No Such Object" -> must halve 50 -> 25
        $noSuchObj = new SnmpResponse([], '', 0);
        $this->profiler->recordQuery($this->makeEvent($device, 'snmpbulkwalk', 6.020, $noSuchObj));

        $this->assertSame(25, $this->profiler->configOverrides($device, [], $defaults)['max_repeaters']);

        $profile = $this->profiler->finalizePoll($device, 1_750_000_000);
        $this->assertInstanceOf(SnmpAdaptiveProfile::class, $profile);
        $this->assertSame(25, $profile->optimalMaxRep);
        $this->assertSame(0, $profile->cleanCycles);
        // Slow walk must not inflate real SNMP timeout counter
        $this->assertSame(0, $profile->timeouts);
    }

    public function testHealthyLargeBulkWalkOnLowRttDeviceDoesNotHalveMaxRepeaters(): void
    {
        LibrenmsConfig::set('snmp.adaptive.enable', true);

        $device = $this->makeDevice(109);
        Cache::forget('snmp:adaptive:device:109');

        $this->profiler->recordQuery($this->makeEvent($device, 'snmpget', 0.015, new SnmpResponse(['sysUpTime.0' => '12345'])));

        // Healthy large switch table walk returning 25 OIDs over 4.2s must NOT halve max_repeaters
        $largeWalkValues = [];
        for ($i = 1; $i <= 25; $i++) {
            $largeWalkValues["ifHCInOctets.{$i}"] = (string) ($i * 1000);
        }
        $this->profiler->recordQuery($this->makeEvent($device, 'snmpbulkwalk', 4.200, new SnmpResponse($largeWalkValues, '', 0)));

        $profile = $this->profiler->finalizePoll($device, 1_750_000_000);
        $this->assertInstanceOf(SnmpAdaptiveProfile::class, $profile);
        $this->assertSame(50, $profile->optimalMaxRep);
        $this->assertSame(1, $profile->cleanCycles);
        $this->assertSame(0, $profile->timeouts);

        // At max_max_rep ceiling, cleanCycles progress alone must not trigger unnecessary persistence writes
        $ceilingPrev = new SnmpAdaptiveProfile(avgRttMs: 15.0, optimalMaxRep: 50, timeoutMs: 1000, cleanCycles: 0, updatedAt: 1_750_000_000);
        $ceilingNext = new SnmpAdaptiveProfile(avgRttMs: 15.0, optimalMaxRep: 50, timeoutMs: 1000, cleanCycles: 1, updatedAt: 1_750_000_300);
        $this->assertFalse($ceilingNext->isSignificantlyDifferentFrom($ceilingPrev, 50));
    }

    public function testNonBulkTooBigDoesNotBlockRampUpAndStandaloneBulkTooBigHalvesOnce(): void
    {
        LibrenmsConfig::set('snmp.adaptive.enable', true);

        $device = $this->makeDevice(110);
        Cache::forget('snmp:adaptive:device:110');
        Cache::put('snmp:adaptive:device:110', new SnmpAdaptiveProfile(
            avgRttMs: 20.0,
            optimalMaxRep: 25,
            timeoutMs: 1000,
            cleanCycles: 4,
            updatedAt: 1_750_000_000,
        )->toArray(), 3600);

        $tooBigResp = new SnmpResponse([], 'Error in packet. Reason: (tooBig)', 2);
        $this->profiler->recordQuery($this->makeEvent($device, 'snmpget', 0.020, new SnmpResponse(['sysUpTime.0' => '100'])));
        $this->profiler->recordQuery($this->makeEvent($device, 'snmpget', 0.050, $tooBigResp));
        $this->profiler->recordQuery($this->makeEvent($device, 'snmpbulkwalk', 0.100, new SnmpResponse(['ifDescr.1' => 'eth0'])));

        $profile = $this->profiler->finalizePoll($device, 1_750_000_060);
        $this->assertInstanceOf(SnmpAdaptiveProfile::class, $profile);
        $this->assertSame(30, $profile->optimalMaxRep);
        $this->assertSame(0, $profile->tooBig);

        // Standalone bulk-walk tooBig on a reachable device halves once (30 -> 15)
        $this->profiler->recordQuery($this->makeEvent($device, 'snmpget', 0.020, new SnmpResponse(['sysUpTime.0' => '101'])));
        $this->profiler->recordQuery($this->makeEvent($device, 'snmpbulkwalk', 0.050, $tooBigResp));
        $backedOff = $this->profiler->finalizePoll($device, 1_750_000_120);
        $this->assertInstanceOf(SnmpAdaptiveProfile::class, $backedOff);
        $this->assertSame(15, $backedOff->optimalMaxRep);
        $this->assertSame(1, $backedOff->tooBig);
    }

    public function testOutlierRttSamplesSlowWalkMultiplierGlobalTimeoutFloorAndAttribsReadFailOpen(): void
    {
        LibrenmsConfig::set('snmp.adaptive.enable', true);

        // Retry-inflated outliers (1025ms, 2025ms) are dropped when computing cycle median RTT
        $device = $this->makeDevice(111);
        Cache::forget('snmp:adaptive:device:111');
        foreach ([0.020, 0.022, 0.025, 1.025, 2.025] as $dur) {
            $this->profiler->recordQuery($this->makeEvent($device, 'snmpget', $dur, new SnmpResponse(['sysUpTime.0' => '1'])));
        }
        $outlierProfile = $this->profiler->finalizePoll($device, 1_750_000_000);
        $this->assertInstanceOf(SnmpAdaptiveProfile::class, $outlierProfile);
        $this->assertEqualsWithDelta(22.0, $outlierProfile->avgRttMs, 0.01);

        // 240ms RTT agent returning No Such Object in 2.6s (< 240 * 15 = 3600ms) must NOT halve max_repeaters
        $wanDevice = $this->makeDevice(112);
        Cache::forget('snmp:adaptive:device:112');
        $this->profiler->recordQuery($this->makeEvent($wanDevice, 'snmpget', 0.240, new SnmpResponse(['sysUpTime.0' => '1'])));
        $this->profiler->recordQuery($this->makeEvent($wanDevice, 'snmpbulkwalk', 2.600, new SnmpResponse([], '', 0)));
        $wanOk = $this->profiler->finalizePoll($wanDevice, 1_750_000_000);
        $this->assertInstanceOf(SnmpAdaptiveProfile::class, $wanOk);
        $this->assertSame(50, $wanOk->optimalMaxRep);

        // 4.0s stall (>= 3600ms) DOES halve max_repeaters
        $this->profiler->recordQuery($this->makeEvent($wanDevice, 'snmpget', 0.240, new SnmpResponse(['sysUpTime.0' => '2'])));
        $this->profiler->recordQuery($this->makeEvent($wanDevice, 'snmpbulkwalk', 4.000, new SnmpResponse([], '', 0)));
        $wanSlow = $this->profiler->finalizePoll($wanDevice, 1_750_000_060);
        $this->assertInstanceOf(SnmpAdaptiveProfile::class, $wanSlow);
        $this->assertSame(25, $wanSlow->optimalMaxRep);

        // Global snmp.timeout raised above 1s acts as timeout floor
        LibrenmsConfig::set('snmp.timeout', 2.5);
        $floorDevice = $this->makeDevice(113);
        Cache::forget('snmp:adaptive:device:113');
        $this->profiler->recordQuery($this->makeEvent($floorDevice, 'snmpget', 0.020, new SnmpResponse(['sysUpTime.0' => '1'])));
        $floorProfile = $this->profiler->finalizePoll($floorDevice, 1_750_000_000);
        $this->assertInstanceOf(SnmpAdaptiveProfile::class, $floorProfile);
        $this->assertSame(2500, $floorProfile->timeoutMs);
        LibrenmsConfig::set('snmp.timeout', 1);

        // loadProfile() in attribs mode fails open when getAttrib() throws
        LibrenmsConfig::set('snmp.adaptive.storage', 'attribs');
        $brokenDevice = new class extends Device
        {
            public function getAttrib(mixed $name, mixed $default = null): mixed
            {
                throw new \RuntimeException('DB read failed');
            }
        };
        $brokenDevice->device_id = 202;
        $this->assertNull($this->profiler->loadProfile($brokenDevice));
    }

    private function makeDevice(int $id): Device
    {
        $device = new Device;
        $device->device_id = $id;
        $device->hostname = "sw{$id}.lab";
        $device->status = true;

        return $device;
    }

    private function makeEvent(Device $device, string $method, float $duration, SnmpResponse $response): SnmpQueryExecuted
    {
        return new SnmpQueryExecuted(
            target: $device->hostname,
            method: $method,
            oids: ['1.3.6.1.2.1.1.1.0'],
            duration: $duration,
            response: $response,
            options: new SnmpQueryOptions,
            config: SnmpConfig::make((new SnmpPollingMethod)->defaults(), new SnmpCommunitySecretData),
            backend: 'NetSnmp',
            device: $device,
        );
    }
}
