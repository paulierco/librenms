<?php

declare(strict_types=1);

namespace LibreNMS\Tests\Unit;

use App\Actions\Device\CheckDeviceAvailability;
use App\Facades\LibrenmsConfig;
use App\Models\Device;
use App\Models\DevicePollingMethod;
use App\Models\Secret;
use Illuminate\Database\Eloquent\Collection;
use LibreNMS\Data\Source\Icmp\Fping;
use LibreNMS\Data\Source\Icmp\FpingResponse;
use LibreNMS\Data\Source\Snmp\SnmpBackendInterface;
use LibreNMS\Data\Source\Snmp\SnmpResponse;
use LibreNMS\Enum\AddressFamily;
use LibreNMS\Enum\FpingExitCode;
use LibreNMS\Enum\PollingMethodType;
use LibreNMS\Enum\SecretType;
use LibreNMS\Exceptions\FpingUnparsableLine;
use LibreNMS\Polling\FastPingGate;
use LibreNMS\Polling\Method\Config\IcmpConfig;
use LibreNMS\Polling\Method\Methods\IcmpPollingMethod;
use LibreNMS\Polling\Method\Methods\SnmpPollingMethod;
use LibreNMS\Polling\Method\ProbeResult;
use LibreNMS\Polling\PerDeviceMethodResults;
use LibreNMS\Tests\TestCase;

final class FastPingGateTest extends TestCase
{
    protected function tearDown(): void
    {
        FastPingGate::setTestHashReader(null);
        parent::tearDown();
    }

    public function testDisabledByDefaultReturnsNullAndNeverSkipsSnmp(): void
    {
        LibrenmsConfig::set('fast_ping.enable', false);
        LibrenmsConfig::set('fast_ping.skip_snmp_when_down', true);

        $device = $this->makeDeviceWithIcmp(50, enabled: true, affectsAvailability: true);
        FastPingGate::setTestHashReader(fn (): array => [
            'up' => '0',
            'xmt' => '3',
            'rcv' => '0',
            'loss_pct' => '100',
            'ts' => (string) time(),
        ]);

        $this->assertNull(FastPingGate::readFpingResponse($device));
        $this->assertFalse(FastPingGate::shouldSkipSnmpProbe($device));
    }

    public function testFreshRedisUpRecordProducesFpingResponseWithoutFpingFork(): void
    {
        LibrenmsConfig::set('fast_ping.enable', true);
        LibrenmsConfig::set('fast_ping.stale_seconds', 45);
        LibrenmsConfig::set('fast_ping.redis_prefix', 'librenms:fastping');

        $now = 1_750_000_000;
        $device = $this->makeDeviceWithIcmp(51, enabled: true, affectsAvailability: true);
        $seenKey = null;

        FastPingGate::setTestHashReader(function (string $key) use (&$seenKey, $now): array {
            $seenKey = $key;

            return [
                'up' => '1',
                'xmt' => '3',
                'rcv' => '3',
                'duplicates' => '2',
                'loss_pct' => '0',
                'target' => '192.0.2.51',
                'min_ms' => '1.1',
                'avg_ms' => '1.5',
                'max_ms' => '2.2',
                'ts' => (string) ($now - 10),
            ];
        });

        $resp = FastPingGate::readFpingResponse($device, $now);
        $this->assertSame('librenms:fastping:device:51:icmp', $seenKey);
        $this->assertInstanceOf(FpingResponse::class, $resp);
        $this->assertTrue($resp->isAlive());
        $this->assertSame(FpingExitCode::Success, $resp->exit_code);
        $this->assertSame(3, $resp->transmitted);
        $this->assertSame(3, $resp->received);
        $this->assertSame(2, $resp->duplicates);
        $this->assertSame(0, $resp->loss);
        $this->assertSame(1.5, $resp->avg_latency);
        $this->assertFalse(FastPingGate::shouldSkipSnmpProbe($device, $now));
    }

    public function testCoordinatorShortCircuitsSnmpAfterConfirmedIcmpDownAndKeepsDiscoveryUnblocked(): void
    {
        LibrenmsConfig::set('fast_ping.enable', true);
        LibrenmsConfig::set('fast_ping.skip_snmp_when_down', true);
        LibrenmsConfig::set('fast_ping.stale_seconds', 45);

        $now = time();
        $downHash = [
            'up' => '0',
            'xmt' => '3',
            'rcv' => '0',
            'loss_pct' => '100',
            'target' => '192.0.2.52',
            'min_ms' => '0',
            'avg_ms' => '0',
            'max_ms' => '0',
            'ts' => (string) ($now - 5),
        ];
        $upHash = [
            'up' => '1',
            'xmt' => '3',
            'rcv' => '3',
            'loss_pct' => '0',
            'target' => '192.0.2.52',
            'min_ms' => '1.2',
            'avg_ms' => '1.5',
            'max_ms' => '1.8',
            'ts' => (string) ($now - 5),
        ];

        // 1. Race condition (UP on read #1, DOWN on read #2): coordinator reuses ICMP result, never reads Redis twice, device stays UP
        $raceReads = new class
        {
            public int $calls = 0;
        };
        FastPingGate::setTestHashReader(static function () use ($raceReads, $upHash, $downHash): array {
            $raceReads->calls++;

            return $raceReads->calls === 1 ? $upHash : $downHash;
        });

        $raceDevice = $this->makeDeviceWithIcmpAndSnmp(52, snmpLastCheck: true);
        $raceBackend = $this->createMock(SnmpBackendInterface::class);
        $raceBackend->expects($this->once())
            ->method('get')
            ->willReturn(new SnmpResponse(['SNMPv2-MIB::sysObjectID.0' => '.1.3.6.1.4.1.9.1.1']));
        $this->app->instance(SnmpBackendInterface::class, $raceBackend);
        $this->app->instance(SnmpPollingMethod::class, new SnmpPollingMethod($raceBackend));

        $raceResults = new PerDeviceMethodResults($raceDevice);
        $raceUp = app(CheckDeviceAvailability::class)->execute($raceResults, false);

        $this->assertTrue($raceUp);
        $this->assertTrue($raceDevice->status);
        $this->assertSame('', $raceDevice->status_reason);
        $this->assertSame(1, $raceReads->calls);
        $this->assertSame([], $raceResults->skippedMethods());

        // 2. Stable DOWN: SNMP is skipped without hitting backend, only ICMP explains outage, prior SNMP status is preserved
        FastPingGate::setTestHashReader(static fn (): array => $downHash);

        foreach ([true, false] as $priorSnmpSuccess) {
            $downDevice = $this->makeDeviceWithIcmpAndSnmp(52, snmpLastCheck: $priorSnmpSuccess);
            $neverBackend = $this->createMock(SnmpBackendInterface::class);
            $neverBackend->expects($this->never())->method('get');
            $this->app->instance(SnmpBackendInterface::class, $neverBackend);
            $this->app->instance(SnmpPollingMethod::class, new SnmpPollingMethod($neverBackend));

            $downResults = new PerDeviceMethodResults($downDevice);
            $isUp = app(CheckDeviceAvailability::class)->execute($downResults, false);

            $this->assertFalse($isUp);
            $this->assertFalse($downDevice->status);
            $this->assertSame('icmp', $downDevice->status_reason);
            $this->assertSame([PollingMethodType::Snmp], $downResults->skippedMethods());
            $this->assertTrue((bool) $downResults->result(PollingMethodType::Snmp)?->stat('skipped'));
            $this->assertSame($priorSnmpSuccess, $downDevice->pollingMethod(PollingMethodType::Snmp)?->last_check_successful);
        }

        // 3. Discovery reaches backend even when Redis reports DOWN (never blames an untried credential)
        $discoverDevice = $this->makeDeviceWithIcmpAndSnmp(52, snmpLastCheck: true);
        $snmpMethod = $discoverDevice->pollingMethod(PollingMethodType::Snmp);
        $this->assertInstanceOf(DevicePollingMethod::class, $snmpMethod);

        $discoverBackend = $this->createMock(SnmpBackendInterface::class);
        $discoverBackend->expects($this->once())
            ->method('get')
            ->willReturn(new SnmpResponse(['SNMPv2-MIB::sysObjectID.0' => '.1.3.6.1.4.1.9.1.1']));

        $discoverResult = new SnmpPollingMethod($discoverBackend)->discover($discoverDevice, $snmpMethod);
        $this->assertTrue($discoverResult->isSuccess());
        $this->assertSame([], $discoverResult->reasons());

        // 4. IcmpPollingMethod::probe uses Redis result directly (no fping process spawned)
        $icmpResult = new IcmpPollingMethod()->probe($discoverDevice, new IcmpConfig(ipVersion: 'default'));
        $this->assertFalse($icmpResult->isSuccess());
    }

    public function testStaleRecordFallsBackAndIcmpDisabledDeviceNeverSkipsSnmp(): void
    {
        LibrenmsConfig::set('fast_ping.enable', true);
        LibrenmsConfig::set('fast_ping.skip_snmp_when_down', true);
        LibrenmsConfig::set('fast_ping.stale_seconds', 45);

        $now = 1_750_000_000;
        $icmpEnabled = $this->makeDeviceWithIcmp(53, enabled: true, affectsAvailability: true);
        $icmpDisabled = $this->makeDeviceWithIcmp(54, enabled: false, affectsAvailability: true);

        // Stale timestamp (90s > 45s) with complete valid hash -> expires on timestamp check and falls back to null / never skips SNMP
        FastPingGate::setTestHashReader(fn (): array => [
            'up' => '0',
            'xmt' => '3',
            'rcv' => '0',
            'loss_pct' => '100',
            'target' => '192.0.2.53',
            'min_ms' => '0',
            'avg_ms' => '0',
            'max_ms' => '0',
            'ts' => (string) ($now - 90),
        ]);
        $this->assertNull(FastPingGate::readFpingResponse($icmpEnabled, $now));
        $this->assertFalse(FastPingGate::shouldSkipSnmpProbe($icmpEnabled, $now));

        // Fresh down record, but ICMP polling is disabled on this firewall -> must NOT skip SNMP
        FastPingGate::setTestHashReader(fn (): array => [
            'up' => '0',
            'xmt' => '3',
            'rcv' => '0',
            'loss_pct' => '100',
            'target' => '192.0.2.54',
            'ts' => (string) ($now - 5),
        ]);
        $this->assertFalse(FastPingGate::shouldSkipSnmpProbe($icmpDisabled, $now));
    }

    public function testCoordinatorOnlySkipsSnmpForValidatedCachedFastPingDownInBothOrders(): void
    {
        LibrenmsConfig::set('fast_ping.enable', true);
        LibrenmsConfig::set('fast_ping.skip_snmp_when_down', true);
        LibrenmsConfig::set('fast_ping.stale_seconds', 45);

        $now = time();
        $freshDown = [
            'up' => '0',
            'xmt' => '3',
            'rcv' => '0',
            'loss_pct' => '100',
            'target' => '192.0.2.60',
            'min_ms' => '0',
            'avg_ms' => '0',
            'max_ms' => '0',
            'ts' => (string) ($now - 5),
        ];
        $freshUp = [
            'up' => '1',
            'xmt' => '3',
            'rcv' => '3',
            'loss_pct' => '0',
            'target' => '192.0.2.60',
            'min_ms' => '1.1',
            'avg_ms' => '1.4',
            'max_ms' => '1.8',
            'ts' => (string) ($now - 5),
        ];
        $staleDown = [
            'up' => '0',
            'xmt' => '3',
            'rcv' => '0',
            'loss_pct' => '100',
            'target' => '192.0.2.60',
            'min_ms' => '0',
            'avg_ms' => '0',
            'max_ms' => '0',
            'ts' => (string) ($now - 120),
        ];

        $cases = [
            'fresh_down' => [
                'reader' => static fn (): array => $freshDown,
                'fping' => 'never',
                'expect_snmp' => 0,
                'expect_skipped' => [PollingMethodType::Snmp],
            ],
            'fresh_up' => [
                'reader' => static fn (): array => $freshUp,
                'fping' => 'never',
                'expect_snmp' => 1,
                'expect_skipped' => [],
            ],
            'stale_local_error' => [
                'reader' => static fn (): array => $staleDown,
                'fping' => 'local_error',
                'expect_snmp' => 1,
                'expect_skipped' => [],
            ],
            'redis_unavailable_parser_throws' => [
                'reader' => static function (): never {
                    throw new \RuntimeException('Redis unavailable');
                },
                'fping' => 'parser_throws',
                'expect_snmp' => 1,
                'expect_skipped' => [],
            ],
            'missing_live_unreachable' => [
                'reader' => static fn (): array => [],
                'fping' => 'live_down',
                'expect_snmp' => 1,
                'expect_skipped' => [],
            ],
        ];

        foreach ($cases as $name => $case) {
            foreach (['icmp_first', 'snmp_first'] as $order) {
                FastPingGate::setTestHashReader($case['reader']);

                $fpingMock = $this->createMock(Fping::class);
                if ($case['fping'] === 'never') {
                    $fpingMock->expects($this->never())->method('ping');
                } elseif ($case['fping'] === 'local_error') {
                    $fpingMock->expects($this->once())->method('ping')
                        ->willReturn(FpingResponse::createError(FpingExitCode::SysCallFail, '192.0.2.60'));
                } elseif ($case['fping'] === 'parser_throws') {
                    $fpingMock->expects($this->once())->method('ping')
                        ->willThrowException(new FpingUnparsableLine('garbled output'));
                } else {
                    $fpingMock->expects($this->once())->method('ping')
                        ->willReturn(FpingResponse::artificialDown('192.0.2.60'));
                }
                $this->app->instance(Fping::class, $fpingMock);

                $snmpBackend = $this->createMock(SnmpBackendInterface::class);
                $snmpBackend->expects($this->exactly($case['expect_snmp']))
                    ->method('get')
                    ->willReturn(new SnmpResponse(['SNMPv2-MIB::sysObjectID.0' => '.1.3.6.1.4.1.9.1.1']));
                $this->app->instance(SnmpBackendInterface::class, $snmpBackend);
                $this->app->instance(SnmpPollingMethod::class, new SnmpPollingMethod($snmpBackend));

                $device = $this->makeDeviceWithIcmpAndSnmp(60, snmpLastCheck: true);
                $results = new PerDeviceMethodResults($device);

                if ($order === 'icmp_first') {
                    $results->result(PollingMethodType::Icmp);
                    $snmpRes = $results->result(PollingMethodType::Snmp);
                } else {
                    $snmpRes = $results->result(PollingMethodType::Snmp);
                    $results->result(PollingMethodType::Icmp);
                }

                $this->assertSame(
                    $case['expect_skipped'],
                    $results->skippedMethods(),
                    "Unexpected skipped methods for {$name} ({$order})"
                );
                $this->assertInstanceOf(ProbeResult::class, $snmpRes);
                if ($case['expect_snmp'] === 1) {
                    $this->assertTrue($snmpRes->isSuccess(), "Expected SNMP probe to succeed for {$name} ({$order})");
                    $this->assertNull($snmpRes->stat('skip_reason'));
                } else {
                    $this->assertFalse($snmpRes->isSuccess());
                    $this->assertSame('fast_ping_down', $snmpRes->stat('skip_reason'));
                }
            }
        }
    }

    public function testHighLossLiveHostStaysAliveAndAddressFamilyOrReIpFallsBack(): void
    {
        LibrenmsConfig::set('fast_ping.enable', true);
        LibrenmsConfig::set('fast_ping.stale_seconds', 45);

        $now = 1_750_000_000;
        $device = $this->makeDeviceWithIcmp(55, enabled: true, affectsAvailability: true);
        $device->hostname = '192.0.2.55';

        // 1/201 replies rounds to 100% loss, yet up=1 must never mark a live device dead
        FastPingGate::setTestHashReader(fn (): array => [
            'up' => '1',
            'xmt' => '201',
            'rcv' => '1',
            'loss_pct' => '100',
            'target' => '192.0.2.55',
            'min_ms' => '5.0',
            'avg_ms' => '5.0',
            'max_ms' => '5.0',
            'ts' => (string) ($now - 3),
        ]);

        $resp = FastPingGate::readFpingResponse($device, $now, AddressFamily::IPv4);
        $this->assertInstanceOf(FpingResponse::class, $resp);
        $this->assertTrue($resp->isAlive());
        $this->assertSame(99, $resp->loss);

        // Requesting IPv6 against an IPv4 cached target must fall back to fping (null)
        $this->assertNull(FastPingGate::readFpingResponse($device, $now, AddressFamily::IPv6));

        // Device re-IP'd in DB while daemon cache still holds old IP -> must fall back to fping (null)
        $device->hostname = '192.0.2.99';
        $this->assertNull(FastPingGate::readFpingResponse($device, $now, AddressFamily::IPv4));
    }

    public function testMatchSnmpTransportEnforcesIpv6AndValidatesResolvedDeviceIp(): void
    {
        LibrenmsConfig::set('fast_ping.enable', true);
        LibrenmsConfig::set('fast_ping.skip_snmp_when_down', true);
        LibrenmsConfig::set('fast_ping.stale_seconds', 45);

        $now = 1_750_000_000;
        $device = new Device;
        $device->device_id = 56;
        $device->hostname = 'edge-v6.lab';
        $device->ip = '2001:db8::56';

        $icmp = new DevicePollingMethod;
        $icmp->device_id = 56;
        $icmp->method_type = PollingMethodType::Icmp;
        $icmp->enabled = true;
        $icmp->affects_availability = true;
        $icmp->settings = ['ip_version' => 'match_snmp_transport'];

        $snmp = new DevicePollingMethod;
        $snmp->device_id = 56;
        $snmp->method_type = PollingMethodType::Snmp;
        $snmp->enabled = true;
        $snmp->settings = ['transport' => 'udp6'];

        $device->setRelation('pollingMethods', new Collection([$icmp, $snmp]));

        // IPv4 down cache must NOT skip SNMP when match_snmp_transport resolves to IPv6
        FastPingGate::setTestHashReader(fn (): array => [
            'up' => '0',
            'xmt' => '3',
            'rcv' => '0',
            'loss_pct' => '100',
            'target' => '192.0.2.56',
            'ts' => (string) ($now - 5),
        ]);
        $this->assertFalse(FastPingGate::shouldSkipSnmpProbe($device, $now));

        // Matching IPv6 down cache DOES skip SNMP
        FastPingGate::setTestHashReader(fn (): array => [
            'up' => '0',
            'xmt' => '3',
            'rcv' => '0',
            'loss_pct' => '100',
            'target' => '2001:db8::56',
            'ts' => (string) ($now - 5),
        ]);
        $this->assertTrue(FastPingGate::shouldSkipSnmpProbe($device, $now));

        // Stale resolved IP mismatch for DNS hostname must fall back to fping
        FastPingGate::setTestHashReader(fn (): array => [
            'up' => '0',
            'xmt' => '3',
            'rcv' => '0',
            'loss_pct' => '100',
            'target' => '2001:db8::99',
            'ts' => (string) ($now - 5),
        ]);
        $this->assertFalse(FastPingGate::shouldSkipSnmpProbe($device, $now));
    }

    public function testIncompleteOrInconsistentRedisHashReturnsNull(): void
    {
        LibrenmsConfig::set('fast_ping.enable', true);
        LibrenmsConfig::set('fast_ping.stale_seconds', 45);
        $now = 1_750_000_000;
        $device = $this->makeDeviceWithIcmp(58, enabled: true, affectsAvailability: true);

        $invalidHashes = [
            ['up' => '0', 'ts' => (string) $now],
            ['up' => '2', 'xmt' => '3', 'rcv' => '0', 'target' => '192.0.2.58', 'ts' => (string) $now],
            ['up' => '1', 'xmt' => '3', 'rcv' => '0', 'target' => '192.0.2.58', 'ts' => (string) $now],
            ['up' => '0', 'xmt' => '3', 'rcv' => '1', 'target' => '192.0.2.58', 'ts' => (string) $now],
            ['up' => '0', 'xmt' => '0', 'rcv' => '0', 'target' => '192.0.2.58', 'ts' => (string) $now],
            ['up' => '0', 'xmt' => '3', 'rcv' => '0', 'target' => 'not-an-ip', 'ts' => (string) $now],
        ];
        foreach ($invalidHashes as $hash) {
            FastPingGate::setTestHashReader(fn (): array => $hash);
            $this->assertNull(FastPingGate::readFpingResponse($device, $now));
        }
    }

    private function makeDeviceWithIcmp(int $id, bool $enabled, bool $affectsAvailability): Device
    {
        $device = new Device;
        $device->device_id = $id;
        $device->hostname = "host{$id}.lab";

        $icmp = new DevicePollingMethod;
        $icmp->device_id = $id;
        $icmp->method_type = PollingMethodType::Icmp;
        $icmp->enabled = $enabled;
        $icmp->affects_availability = $affectsAvailability;

        $device->setRelation('pollingMethods', new Collection([$icmp]));

        return $device;
    }

    private function makeDeviceWithIcmpAndSnmp(int $id, bool $snmpLastCheck): Device
    {
        $device = new Device;
        $device->device_id = $id;
        $device->hostname = "192.0.2.{$id}";
        $device->status = true;
        $device->setRelation('attribs', new Collection);

        $icmp = new DevicePollingMethod;
        $icmp->device_id = $id;
        $icmp->method_type = PollingMethodType::Icmp;
        $icmp->enabled = true;
        $icmp->affects_availability = true;
        $icmp->last_check_successful = true;
        $icmp->setRelation('device', $device);

        $secret = new Secret([
            'secret_type' => SecretType::SnmpCommunity,
            'description' => 'public-ro',
            'data' => ['community' => 'public'],
        ]);

        $snmp = new DevicePollingMethod;
        $snmp->device_id = $id;
        $snmp->method_type = PollingMethodType::Snmp;
        $snmp->enabled = true;
        $snmp->affects_availability = true;
        $snmp->last_check_successful = $snmpLastCheck;
        $snmp->setRelation('device', $device);
        $snmp->setRelation('secret', $secret);

        $device->setRelation('pollingMethods', new Collection([$icmp, $snmp]));

        return $device;
    }
}
