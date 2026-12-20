<?php

declare(strict_types=1);

namespace LibreNMS\Tests\Feature\Jobs;

use App\Events\PollingModule;
use App\Facades\DeviceCache;
use App\Facades\LibrenmsConfig;
use App\Jobs\PollDevice;
use App\Models\Device;
use App\Models\DevicePollingMethod;
use App\Models\Eventlog;
use App\Models\Port;
use App\Models\PortsFdb;
use App\Models\Stp;
use Illuminate\Foundation\Testing\DatabaseTransactions;
use Illuminate\Support\Facades\Event;
use LibreNMS\Data\Source\Icmp\Fping;
use LibreNMS\Data\Source\Icmp\FpingResponse;
use LibreNMS\Data\Source\Snmp\SnmpBackendInterface;
use LibreNMS\Data\Source\Snmp\SnmpQueryOptions;
use LibreNMS\Data\Source\Snmp\SnmpResponse;
use LibreNMS\Enum\PollingMethodType;
use LibreNMS\Interfaces\Data\DataStorageInterface;
use LibreNMS\Polling\Method\Config\SnmpConfig;
use LibreNMS\Polling\Method\Methods\SnmpPollingMethod;
use LibreNMS\Polling\ModuleThrottle;
use LibreNMS\Tests\DBTestCase;
use LibreNMS\Util\ModuleList;
use Mockery;

final class PollDeviceTest extends DBTestCase
{
    use DatabaseTransactions;

    public function testDeviceModuleSettingOverridesPollingMethod(): void
    {
        Event::fake([PollingModule::class]);
        LibrenmsConfig::set('rrd.enable', false);
        LibrenmsConfig::set('poller_modules', ['availability' => false]);
        $datastore = Mockery::mock(DataStorageInterface::class)->shouldIgnoreMissing();
        $datastore->shouldReceive('getStats')->andReturn(collect());
        $this->app->instance('Datastore', $datastore);
        $fping = Mockery::mock(Fping::class);
        $fping->shouldReceive('ping')->andReturn(FpingResponse::artificialUp('192.0.2.1'));
        $this->app->instance(Fping::class, $fping);

        $device = Device::factory()->create(['hostname' => '192.0.2.1']);
        DevicePollingMethod::factory()->for($device)->create(['method_type' => PollingMethodType::Icmp]);
        // The polling method enables availability unless the device explicitly disables it.
        $device->setAttrib('poll_availability', 0);

        new PollDevice($device->device_id, ModuleList::fromUserOverrides([]))->handle();

        Event::assertDispatched(PollingModule::class, fn (PollingModule $event): bool => $event->module === 'core');
        Event::assertNotDispatched(PollingModule::class, fn (PollingModule $event): bool => $event->module === 'availability');

        $device->setAttrib('poll_availability', 1);
        DeviceCache::flush(); // the job loads the device again in a new run
        new PollDevice($device->device_id, ModuleList::fromUserOverrides([]))->handle();

        Event::assertDispatched(PollingModule::class, fn (PollingModule $event): bool => $event->module === 'availability');
    }

    public function testThrottledTopologyTimeoutsPreserveStateAndRetryNextCycle(): void
    {
        $origModules = LibrenmsConfig::get('poller_modules');
        $origThrottleEnable = LibrenmsConfig::get('poller_module_throttle.enable');
        $origThrottleIntervals = LibrenmsConfig::get('poller_module_throttle.intervals');
        $origRrd = LibrenmsConfig::get('rrd.enable');
        $origCommunity = LibrenmsConfig::get('snmp.community');

        /** @var array<string, array<string, string>> $store */
        $store = [];
        $now = 1000.0;
        $state = new class
        {
            public string $phase = 'timeout';
        };

        try {
            LibrenmsConfig::set('rrd.enable', false);
            LibrenmsConfig::set('snmp.community', ['public']);
            LibrenmsConfig::set('poller_modules', ['stp' => true, 'fdb-table' => true]);
            LibrenmsConfig::set('poller_module_throttle.enable', true);
            LibrenmsConfig::set('poller_module_throttle.intervals', ['stp' => 1800, 'fdb-table' => 900]);

            ModuleThrottle::setTestHooks(
                static function (string $k, string $f) use (&$store): mixed {
                    return $store[$k][$f] ?? null;
                },
                static function (string $k, string $f, string $v) use (&$store): void {
                    $store[$k][$f] = $v;
                },
                static function () use (&$now): float {
                    return $now;
                },
            );

            $datastore = Mockery::mock(DataStorageInterface::class)->shouldIgnoreMissing();
            $datastore->shouldReceive('getStats')->andReturn(collect());
            $this->app->instance('Datastore', $datastore);

            $device = Device::factory()->create([
                'hostname' => '192.0.2.10',
                'os' => 'generic',
                'sysDescr' => 'Test Switch',
                'sysObjectID' => '.1.3.6.1.4.1.9.1.1',
                'uptime' => 5000,
                'status' => 1,
            ]);
            DevicePollingMethod::factory()->for($device)->create(['method_type' => PollingMethodType::Snmp]);

            $port1 = Port::factory()->create(['device_id' => $device->device_id, 'ifIndex' => 1]);
            $port2 = Port::factory()->create(['device_id' => $device->device_id, 'ifIndex' => 2]);

            $stpVlan10 = Stp::factory()->for($device)->create([
                'vlan' => 10,
                'rootBridge' => 1,
                'bridgeAddress' => '001122334455',
                'designatedRoot' => '001122334455',
                'timeSinceTopologyChange' => 300,
                'topChanges' => 1,
            ]);
            $stpVlan20 = Stp::factory()->for($device)->create([
                'vlan' => 20,
                'rootBridge' => 1,
                'bridgeAddress' => '001122334466',
                'designatedRoot' => '001122334466',
                'timeSinceTopologyChange' => 400,
                'topChanges' => 1,
            ]);
            PortsFdb::create([
                'device_id' => $device->device_id,
                'port_id' => $port1->port_id,
                'mac_address' => '00112233aa01',
                'vlan' => 10,
            ]);

            $backend = $this->createStub(SnmpBackendInterface::class);
            $backend->method('get')->willReturnCallback(
                static function (string $target, array $oids, SnmpConfig $config, SnmpQueryOptions $options) use ($state): SnmpResponse {
                    if ($oids === ['SNMPv2-MIB::sysObjectID.0']) {
                        return new SnmpResponse(['SNMPv2-MIB::sysObjectID.0' => '.1.3.6.1.4.1.9.1.1']);
                    }
                    if (in_array('SNMPv2-MIB::sysUpTime.0', $oids, true)) {
                        return new SnmpResponse(['.1.3.6.1.2.1.1.3.0' => '550000']);
                    }
                    if (in_array('SNMP-FRAMEWORK-MIB::snmpEngineTime.0', $oids, true)) {
                        return new SnmpResponse([
                            'SNMP-FRAMEWORK-MIB::snmpEngineTime.0' => '5500',
                            'HOST-RESOURCES-MIB::hrSystemUptime.0' => '550000',
                        ]);
                    }
                    if (in_array('BRIDGE-MIB::dot1dStpDesignatedRoot.0', $oids, true)) {
                        if ($state->phase === 'timeout') {
                            if ($options->context === '10') {
                                // VLAN 10 answers with a different root, but VLAN 20 times out -> staging must preserve both
                                return new SnmpResponse([
                                    'BRIDGE-MIB::dot1dStpTimeSinceTopologyChange.0' => '1000',
                                    'BRIDGE-MIB::dot1dStpTopChanges.0' => '2',
                                    'BRIDGE-MIB::dot1dStpDesignatedRoot.0' => '80 00 AA BB CC DD EE FF',
                                ]);
                            }

                            return new SnmpResponse([], 'Timeout: No Response from 192.0.2.10', 1);
                        }

                        if ($options->context === '10') {
                            return new SnmpResponse([
                                'BRIDGE-MIB::dot1dStpTimeSinceTopologyChange.0' => '60000',
                                'BRIDGE-MIB::dot1dStpTopChanges.0' => '1',
                                'BRIDGE-MIB::dot1dStpDesignatedRoot.0' => '80 00 00 11 22 33 44 55',
                            ]);
                        }

                        return new SnmpResponse([
                            'BRIDGE-MIB::dot1dStpTimeSinceTopologyChange.0' => '70000',
                            'BRIDGE-MIB::dot1dStpTopChanges.0' => '1',
                            'BRIDGE-MIB::dot1dStpDesignatedRoot.0' => '80 00 00 11 22 33 44 66',
                        ]);
                    }

                    return new SnmpResponse([]);
                }
            );
            $backend->method('walk')->willReturnCallback(
                static function (string $target, string $oid) use ($state): SnmpResponse {
                    if ($state->phase === 'timeout') {
                        if ($oid === 'Q-BRIDGE-MIB::dot1qTpFdbPort' || $oid === 'BRIDGE-MIB::dot1dTpFdbPort') {
                            return new SnmpResponse([], 'Timeout: No Response from 192.0.2.10', 1);
                        }
                    } elseif ($state->phase === 'bridge_timeout') {
                        if ($oid === 'Q-BRIDGE-MIB::dot1qTpFdbPort') {
                            return new SnmpResponse([]);
                        }
                        if ($oid === 'BRIDGE-MIB::dot1dTpFdbPort') {
                            return new SnmpResponse([], 'Timeout: No Response from 192.0.2.10', 1);
                        }
                    } elseif ($state->phase === 'healthy') {
                        if ($oid === 'Q-BRIDGE-MIB::dot1qTpFdbPort') {
                            return new SnmpResponse([
                                'Q-BRIDGE-MIB::dot1qTpFdbPort[10][0:11:22:33:aa:1]' => '2',
                            ]);
                        }
                        if ($oid === 'Q-BRIDGE-MIB::dot1qVlanFdbId') {
                            return new SnmpResponse([
                                'Q-BRIDGE-MIB::dot1qVlanFdbId[0][10]' => '10',
                            ]);
                        }
                        if ($oid === 'BRIDGE-MIB::dot1dBasePortIfIndex') {
                            return new SnmpResponse([
                                'BRIDGE-MIB::dot1dBasePortIfIndex.1' => '1',
                                'BRIDGE-MIB::dot1dBasePortIfIndex.2' => '2',
                            ]);
                        }
                    }

                    return new SnmpResponse([]);
                }
            );
            $this->app->instance(SnmpBackendInterface::class, $backend);
            $this->app->instance(SnmpPollingMethod::class, new SnmpPollingMethod($backend));

            // Run 1 (t=1000): STP VLAN 20 times out and Q-BRIDGE FDB times out
            DeviceCache::flush();
            new PollDevice($device->device_id, ModuleList::fromUserOverrides([]))->handle();

            $stpVlan10->refresh();
            $stpVlan20->refresh();
            $this->assertSame('001122334455', $stpVlan10->designatedRoot);
            $this->assertTrue((bool) $stpVlan10->rootBridge);
            $this->assertSame(300, (int) $stpVlan10->timeSinceTopologyChange);
            $this->assertSame('001122334466', $stpVlan20->designatedRoot);
            $this->assertTrue((bool) $stpVlan20->rootBridge);
            $this->assertSame(0, Eventlog::where('device_id', $device->device_id)->where('type', 'stp')->count());
            $this->assertArrayNotHasKey("librenms:module_throttle:device:{$device->device_id}:stp", $store);
            $this->assertArrayNotHasKey("librenms:module_throttle:device:{$device->device_id}:fdb-table", $store);
            $this->assertSame($port1->port_id, $device->portsFdb()->where('mac_address', '00112233aa01')->value('port_id'));

            // Also verify unsupported Q-BRIDGE + timed-out BRIDGE fallback stays incomplete
            $state->phase = 'bridge_timeout';
            $now = 1150.0;
            DeviceCache::flush();
            new PollDevice($device->device_id, ModuleList::fromUserOverrides([]))->handle();
            $this->assertArrayNotHasKey("librenms:module_throttle:device:{$device->device_id}:fdb-table", $store);

            // Run 2 (t=1300, +300s later): healthy STP + moved MAC in FDB -> retries immediately and sees the move
            $state->phase = 'healthy';
            $now = 1300.0;
            DeviceCache::flush();
            new PollDevice($device->device_id, ModuleList::fromUserOverrides([]))->handle();

            $stpVlan10->refresh();
            $this->assertSame('001122334455', $stpVlan10->designatedRoot);
            $this->assertSame(600, (int) $stpVlan10->timeSinceTopologyChange);
            $this->assertSame($port2->port_id, $device->portsFdb()->where('mac_address', '00112233aa01')->value('port_id'));
            $this->assertArrayHasKey("librenms:module_throttle:device:{$device->device_id}:stp", $store);
            $this->assertArrayHasKey("librenms:module_throttle:device:{$device->device_id}:fdb-table", $store);

            // Run 3 (t=1600, +300s after healthy sync): both STP and FDB are now throttled
            Event::fake([PollingModule::class]);
            $now = 1600.0;
            DeviceCache::flush();
            new PollDevice($device->device_id, ModuleList::fromUserOverrides([]))->handle();
            Event::assertNotDispatched(PollingModule::class, fn (PollingModule $event): bool => $event->module === 'stp');
            Event::assertNotDispatched(PollingModule::class, fn (PollingModule $event): bool => $event->module === 'fdb-table');

            // Control: unsupported Q-BRIDGE table with successful BRIDGE fallback completes and records cooldown
            $fallbackDevice = Device::factory()->create([
                'hostname' => '192.0.2.11',
                'os' => 'generic',
                'sysDescr' => 'Bridge Switch',
                'sysObjectID' => '.1.3.6.1.4.1.9.1.1',
                'uptime' => 5000,
                'status' => 1,
            ]);
            DevicePollingMethod::factory()->for($fallbackDevice)->create(['method_type' => PollingMethodType::Snmp]);
            $fallbackPort = Port::factory()->create(['device_id' => $fallbackDevice->device_id, 'ifIndex' => 1]);

            $fallbackBackend = $this->createStub(SnmpBackendInterface::class);
            $fallbackBackend->method('get')->willReturnCallback(
                static function (string $target, array $oids): SnmpResponse {
                    if ($oids === ['SNMPv2-MIB::sysObjectID.0']) {
                        return new SnmpResponse(['SNMPv2-MIB::sysObjectID.0' => '.1.3.6.1.4.1.9.1.1']);
                    }
                    if (in_array('SNMPv2-MIB::sysUpTime.0', $oids, true)) {
                        return new SnmpResponse(['.1.3.6.1.2.1.1.3.0' => '550000']);
                    }

                    return new SnmpResponse([]);
                }
            );
            $fallbackBackend->method('walk')->willReturnCallback(
                static fn (string $target, string $oid): SnmpResponse => match ($oid) {
                    'Q-BRIDGE-MIB::dot1qTpFdbPort' => new SnmpResponse([]),
                    'BRIDGE-MIB::dot1dTpFdbPort' => new SnmpResponse(['BRIDGE-MIB::dot1dTpFdbPort[0:11:22:33:aa:2]' => '1']),
                    'BRIDGE-MIB::dot1dBasePortIfIndex' => new SnmpResponse(['BRIDGE-MIB::dot1dBasePortIfIndex.1' => '1']),
                    default => new SnmpResponse([]),
                }
            );
            $this->app->instance(SnmpBackendInterface::class, $fallbackBackend);
            $this->app->instance(SnmpPollingMethod::class, new SnmpPollingMethod($fallbackBackend));

            $now = 2000.0;
            DeviceCache::flush();
            new PollDevice($fallbackDevice->device_id, ModuleList::fromUserOverrides([]))->handle();

            $this->assertSame($fallbackPort->port_id, $fallbackDevice->portsFdb()->where('mac_address', '00112233aa02')->value('port_id'));
            $this->assertArrayHasKey("librenms:module_throttle:device:{$fallbackDevice->device_id}:fdb-table", $store);
        } finally {
            ModuleThrottle::setTestHooks();
            DeviceCache::flush();
            LibrenmsConfig::set('poller_modules', $origModules);
            LibrenmsConfig::set('poller_module_throttle.enable', $origThrottleEnable);
            LibrenmsConfig::set('poller_module_throttle.intervals', $origThrottleIntervals);
            LibrenmsConfig::set('rrd.enable', $origRrd);
            LibrenmsConfig::set('snmp.community', $origCommunity);
        }
    }

    public function testRebootRefreshRunsInCurrentJobWhenForceMarkerWriteThrowsWithoutLeakingToNextDevice(): void
    {
        $origModules = LibrenmsConfig::get('poller_modules');
        $origThrottleEnable = LibrenmsConfig::get('poller_module_throttle.enable');
        $origThrottleIntervals = LibrenmsConfig::get('poller_module_throttle.intervals');
        $origRrd = LibrenmsConfig::get('rrd.enable');
        $origCommunity = LibrenmsConfig::get('snmp.community');

        /** @var array<string, array<string, string>> $store */
        $store = [];
        $now = 1101.0;

        try {
            Event::fake([PollingModule::class]);
            LibrenmsConfig::set('rrd.enable', false);
            LibrenmsConfig::set('snmp.community', ['public']);
            LibrenmsConfig::set('poller_modules', ['stp' => true]);
            LibrenmsConfig::set('poller_module_throttle.enable', true);
            LibrenmsConfig::set('poller_module_throttle.intervals', ['stp' => 1800]);

            $datastore = Mockery::mock(DataStorageInterface::class)->shouldIgnoreMissing();
            $datastore->shouldReceive('getStats')->andReturn(collect());
            $this->app->instance('Datastore', $datastore);

            $rebootedDevice = Device::factory()->create([
                'hostname' => '192.0.2.20',
                'os' => 'generic',
                'sysDescr' => 'Rebooted Switch',
                'sysObjectID' => '.1.3.6.1.4.1.9.1.1',
                'uptime' => 86400,
                'status' => 1,
            ]);
            DevicePollingMethod::factory()->for($rebootedDevice)->create(['method_type' => PollingMethodType::Snmp]);
            Stp::factory()->for($rebootedDevice)->create([
                'vlan' => 10,
                'rootBridge' => 1,
                'bridgeAddress' => '001122334455',
                'designatedRoot' => '001122334455',
                'timeSinceTopologyChange' => 300,
                'topChanges' => 1,
            ]);

            $steadyDevice = Device::factory()->create([
                'hostname' => '192.0.2.21',
                'os' => 'generic',
                'sysDescr' => 'Steady Switch',
                'sysObjectID' => '.1.3.6.1.4.1.9.1.1',
                'uptime' => 86400,
                'status' => 1,
            ]);
            DevicePollingMethod::factory()->for($steadyDevice)->create(['method_type' => PollingMethodType::Snmp]);
            Stp::factory()->for($steadyDevice)->create([
                'vlan' => 10,
                'rootBridge' => 1,
                'bridgeAddress' => '001122334477',
                'designatedRoot' => '001122334477',
                'timeSinceTopologyChange' => 300,
                'topChanges' => 1,
            ]);

            // Seed recent pre-reboot timestamps (age = 101s < 1800s) for both devices
            $store["librenms:module_throttle:device:{$rebootedDevice->device_id}:stp"]['ts'] = '1000.000000';
            $store["librenms:module_throttle:device:{$steadyDevice->device_id}:stp"]['ts'] = '1000.000000';

            // Fail Redis writes ONLY on :force keys while reads and normal module writes work
            ModuleThrottle::setTestHooks(
                static function (string $k, string $f) use (&$store): mixed {
                    return $store[$k][$f] ?? null;
                },
                static function (string $k, string $f, string $v) use (&$store): void {
                    if (str_ends_with($k, ':force')) {
                        throw new \RuntimeException('Simulated Redis force write failure');
                    }

                    $store[$k][$f] = $v;
                },
                static function () use (&$now): float {
                    return $now;
                },
            );

            $backend = $this->createStub(SnmpBackendInterface::class);
            $backend->method('get')->willReturnCallback(
                static function (string $target, array $oids): SnmpResponse {
                    if ($oids === ['SNMPv2-MIB::sysObjectID.0']) {
                        return new SnmpResponse(['SNMPv2-MIB::sysObjectID.0' => '.1.3.6.1.4.1.9.1.1']);
                    }
                    if (in_array('SNMPv2-MIB::sysUpTime.0', $oids, true)) {
                        $ticks = $target === '192.0.2.20' ? '6000' : '8650000';

                        return new SnmpResponse(['.1.3.6.1.2.1.1.3.0' => $ticks]);
                    }
                    if (in_array('SNMP-FRAMEWORK-MIB::snmpEngineTime.0', $oids, true)) {
                        $secs = $target === '192.0.2.20' ? '60' : '86500';
                        $ticks = $target === '192.0.2.20' ? '6000' : '8650000';

                        return new SnmpResponse([
                            'SNMP-FRAMEWORK-MIB::snmpEngineTime.0' => $secs,
                            'HOST-RESOURCES-MIB::hrSystemUptime.0' => $ticks,
                        ]);
                    }
                    if (in_array('BRIDGE-MIB::dot1dStpDesignatedRoot.0', $oids, true)) {
                        return new SnmpResponse([
                            'BRIDGE-MIB::dot1dStpTimeSinceTopologyChange.0' => '1000',
                            'BRIDGE-MIB::dot1dStpTopChanges.0' => '2',
                            'BRIDGE-MIB::dot1dStpDesignatedRoot.0' => '80 00 00 11 22 33 44 55',
                        ]);
                    }

                    return new SnmpResponse([]);
                }
            );
            $this->app->instance(SnmpBackendInterface::class, $backend);
            $this->app->instance(SnmpPollingMethod::class, new SnmpPollingMethod($backend));

            // Device 1 reboots: STP must run in this job even though the :force write threw
            DeviceCache::flush();
            new PollDevice($rebootedDevice->device_id, ModuleList::fromUserOverrides([]))->handle();

            Event::assertDispatched(
                PollingModule::class,
                fn (PollingModule $event): bool => $event->device->device_id === $rebootedDevice->device_id && $event->module === 'stp'
            );
            $this->assertSame('1101.000000', $store["librenms:module_throttle:device:{$rebootedDevice->device_id}:stp"]['ts']);

            // Device 2 did not reboot: job-local refresh flag must not leak; STP remains throttled
            DeviceCache::flush();
            new PollDevice($steadyDevice->device_id, ModuleList::fromUserOverrides([]))->handle();

            Event::assertNotDispatched(
                PollingModule::class,
                fn (PollingModule $event): bool => $event->device->device_id === $steadyDevice->device_id && $event->module === 'stp'
            );
            $this->assertSame('1000.000000', $store["librenms:module_throttle:device:{$steadyDevice->device_id}:stp"]['ts']);
        } finally {
            ModuleThrottle::setTestHooks();
            DeviceCache::flush();
            LibrenmsConfig::set('poller_modules', $origModules);
            LibrenmsConfig::set('poller_module_throttle.enable', $origThrottleEnable);
            LibrenmsConfig::set('poller_module_throttle.intervals', $origThrottleIntervals);
            LibrenmsConfig::set('rrd.enable', $origRrd);
            LibrenmsConfig::set('snmp.community', $origCommunity);
        }
    }
}
