<?php

declare(strict_types=1);

namespace LibreNMS\Tests\Unit;

use App\Models\Device;
use Carbon\Carbon;
use Illuminate\Support\Facades\Cache;
use LibreNMS\Data\Source\Snmp\RawSnmpResponse;
use LibreNMS\Data\Source\Snmp\SnmpBackendInterface;
use LibreNMS\Data\Source\Snmp\SnmpQueryBuilder;
use LibreNMS\Tests\TestCase;

final class SnmpQueryRememberMissingTest extends TestCase
{
    private const string OID = 'OSPF-MIB::ospfGeneralGroup';

    private int $queries = 0;

    private Device $device;

    protected function setUp(): void
    {
        parent::setUp();

        Cache::flush();
        $this->device = new Device(['hostname' => '192.0.2.1', 'os' => 'generic']);
        $this->device->device_id = 1;
        $this->device->last_discovered = Carbon::parse('2026-01-01 00:00:00');
    }

    public function testMissingDataIsAskedAgainAfterAnHourOrDiscovery(): void
    {
        $missing = new RawSnmpResponse("OSPF-MIB::ospfGeneralGroup = No Such Object available on this agent at this OID\n");

        $this->assertSame([], $this->walk($missing));
        $this->assertSame([], $this->walk($missing));
        $this->assertSame(1, $this->queries);

        $this->walk($missing, remember: false);
        $this->assertSame(2, $this->queries);

        $this->device->last_discovered = Carbon::parse('2026-01-01 06:00:00');
        $this->walk($missing);
        $this->assertSame(3, $this->queries);

        $this->travel(61)->minutes();
        $this->walk($missing);
        $this->assertSame(4, $this->queries);
    }

    public function testDataAndTimeoutsAreAlwaysAskedAgain(): void
    {
        $data = new RawSnmpResponse("OSPF-MIB::ospfRouterId.0 = 192.0.2.1\n");
        $this->walk($data);
        $this->assertSame(['OSPF-MIB::ospfRouterId.0' => '192.0.2.1'], $this->walk($data));
        $this->assertSame(2, $this->queries);

        $timeout = new RawSnmpResponse('', 'Timeout: No Response from udp:192.0.2.1:161', 1);
        $this->walk($timeout);
        $this->walk($timeout);
        $this->assertSame(4, $this->queries);
    }

    /**
     * @return array<string, mixed>
     */
    private function walk(RawSnmpResponse $response, bool $remember = true): array
    {
        $backend = $this->createStub(SnmpBackendInterface::class);
        $backend->method('walk')->willReturnCallback(function () use ($response): RawSnmpResponse {
            $this->queries++;

            return $response;
        });

        $query = new SnmpQueryBuilder($backend)->device($this->device);

        return ($remember ? $query->rememberMissing() : $query)->walk(self::OID)->values();
    }
}
