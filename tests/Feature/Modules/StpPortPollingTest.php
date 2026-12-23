<?php

declare(strict_types=1);

namespace LibreNMS\Tests\Feature\Modules;

use App\Facades\DeviceCache;
use App\Models\Device;
use App\Models\DevicePollingMethod;
use App\Models\Port;
use App\Models\PortStp;
use Illuminate\Foundation\Testing\DatabaseTransactions;
use LibreNMS\Data\Source\Snmp\SnmpBackendInterface;
use LibreNMS\Data\Source\Snmp\SnmpQueryOptions;
use LibreNMS\Data\Source\Snmp\SnmpResponse;
use LibreNMS\Enum\PollingMethodType;
use LibreNMS\Interfaces\Data\DataStorageInterface;
use LibreNMS\Modules\Stp;
use LibreNMS\OS;
use LibreNMS\Polling\Method\Config\SnmpConfig;
use LibreNMS\Tests\DBTestCase;

final class StpPortPollingTest extends DBTestCase
{
    use DatabaseTransactions;

    private Device $device;

    protected function setUp(): void
    {
        parent::setUp();

        $this->device = Device::factory()->create(['os' => 'generic']);
        DevicePollingMethod::factory()->for($this->device)->create(['method_type' => PollingMethodType::Snmp]);
        DeviceCache::setPrimary($this->device->device_id);
    }

    public function testPollUpdatesPortsOfEachVlan(): void
    {
        $default = $this->createPort(1);
        $vlan = $this->createPort(20);
        $this->poll([
            '' => new SnmpResponse([
                'BRIDGE-MIB::dot1dStpPortState[5]' => 'blocking',
                'BRIDGE-MIB::dot1dStpPortEnable[5]' => 'enabled',
                'BRIDGE-MIB::dot1dStpPortDesignatedRoot[5]' => '80 00 AA BB CC DD EE FF',
                'BRIDGE-MIB::dot1dStpPortDesignatedBridge[5]' => '80 00 AA BB CC DD EE 00',
                'BRIDGE-MIB::dot1dStpPortState[6]' => 'forwarding', // not discovered
            ]),
            '20' => new SnmpResponse(['BRIDGE-MIB::dot1dStpPortState[5]' => 'learning']),
        ]);

        $default->refresh();
        $this->assertSame('blocking', $default->state);
        $this->assertSame('aabbccddeeff', $default->designatedRoot);
        $this->assertSame('aabbccddee00', $default->designatedBridge);

        $vlan->refresh();
        $this->assertSame('learning', $vlan->state);
        $this->assertSame('enabled', $vlan->enable);
        $this->assertSame('001122334455', $vlan->designatedRoot);

        $this->assertSame(2, $this->device->stpPorts()->count());
    }

    public function testPollTimeoutKeepsPorts(): void
    {
        $port = $this->createPort(1);
        $this->poll(['' => new SnmpResponse([], 'Timeout: No Response from udp:192.0.2.1:161.', 1)]);

        $this->assertSame('forwarding', $port->refresh()->state);
    }

    private function createPort(int $vlan): PortStp
    {
        return PortStp::factory()->for($this->device)->create([
            'port_id' => Port::factory()->for($this->device)->create()->port_id,
            'port_index' => 5,
            'vlan' => $vlan,
            'state' => 'forwarding',
            'enable' => 'enabled',
            'designatedRoot' => '001122334455',
            'designatedBridge' => '001122334455',
        ]);
    }

    /**
     * @param  array<int|string, SnmpResponse>  $responses  keyed by context
     */
    private function poll(array $responses): void
    {
        $backend = $this->createStub(SnmpBackendInterface::class);
        $backend->method('walk')->willReturnCallback(
            fn (string $target, string $oid, SnmpConfig $config, SnmpQueryOptions $options): SnmpResponse => $responses[$options->context]
        );
        $this->app->instance(SnmpBackendInterface::class, $backend);

        $device = $this->device->toArray();
        new Stp()->poll(OS::make($device), $this->createStub(DataStorageInterface::class));
    }
}
