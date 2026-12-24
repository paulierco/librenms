<?php

declare(strict_types=1);

namespace LibreNMS\Tests\Feature\Jobs;

use App\Events\PollingModule;
use App\Facades\DeviceCache;
use App\Facades\LibrenmsConfig;
use App\Jobs\PollDevice;
use App\Models\Device;
use App\Models\DevicePollingMethod;
use Illuminate\Foundation\Testing\DatabaseTransactions;
use Illuminate\Support\Facades\Event;
use LibreNMS\Data\Source\Icmp\Fping;
use LibreNMS\Data\Source\Icmp\FpingResponse;
use LibreNMS\Data\Source\Snmp\SnmpBackendInterface;
use LibreNMS\Data\Source\Snmp\SnmpResponse;
use LibreNMS\Enum\PollingMethodType;
use LibreNMS\Interfaces\Data\DataStorageInterface;
use LibreNMS\Polling\Method\Methods\SnmpPollingMethod;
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

    public function testSlowModulesInterval(): void
    {
        LibrenmsConfig::set('rrd.enable', false);
        LibrenmsConfig::set('poller_modules', ['stp' => true]);
        LibrenmsConfig::set('poller_slow_modules_interval', 1800);
        $datastore = Mockery::mock(DataStorageInterface::class)->shouldIgnoreMissing();
        $datastore->shouldReceive('getStats')->andReturn(collect());
        $this->app->instance('Datastore', $datastore);

        $uptime = 100000;
        $backend = $this->createStub(SnmpBackendInterface::class);
        $backend->method('get')->willReturnCallback(function () use (&$uptime): SnmpResponse {
            return new SnmpResponse(['.1.3.6.1.2.1.1.3.0' => (string) ($uptime * 100), 'SNMPv2-MIB::sysObjectID.0' => '.1.3.6.1.4.1.9.1.1']);
        });
        $backend->method('walk')->willReturn(new SnmpResponse([]));
        $this->app->instance(SnmpBackendInterface::class, $backend);
        $this->app->instance(SnmpPollingMethod::class, new SnmpPollingMethod($backend));

        $device = Device::factory()->create(['hostname' => '192.0.2.1', 'os' => 'generic', 'status' => 1, 'uptime' => 99700]);
        DevicePollingMethod::factory()->for($device)->create(['method_type' => PollingMethodType::Snmp]);

        $this->assertSame(['core', 'stp'], $this->polledModules($device));

        $this->travel(5)->minutes();
        $uptime += 300;
        $this->assertSame(['core'], $this->polledModules($device));
        $this->assertContains('stp', $this->polledModules($device, ['stp']), 'manual poll');

        $this->travel(5)->minutes();
        $uptime = 60;
        $this->assertSame(['core', 'stp'], $this->polledModules($device), 'rebooted');

        $this->travel(25)->minutes();
        $uptime += 1500;
        $this->assertSame(['core'], $this->polledModules($device));

        $this->travel(295)->seconds();
        $uptime += 295;
        $this->assertSame(['core', 'stp'], $this->polledModules($device), 'interval passed, this poll started a little early');
    }

    /**
     * @param  string[]  $overrides
     * @return string[]
     */
    private function polledModules(Device $device, array $overrides = []): array
    {
        Event::fake([PollingModule::class]);
        DeviceCache::flush();
        new PollDevice($device->device_id, ModuleList::fromUserOverrides($overrides))->handle();

        return Event::dispatched(PollingModule::class)
            ->map(fn (array $event): string => $event[0]->module)
            ->intersect(['core', 'stp'])->sort()->values()->all();
    }
}
