<?php

declare(strict_types=1);

namespace LibreNMS\Tests\Unit;

use App\Facades\DeviceCache;
use App\Facades\LibrenmsConfig;
use App\Models\Device;
use App\Models\DevicePollingMethod;
use App\Models\Port;
use App\Models\Secret;
use App\Models\Sensor;
use Illuminate\Database\Eloquent\Collection;
use LibreNMS\Data\Source\Snmp\NetSnmpOptions;
use LibreNMS\Data\Source\Snmp\SnmpBackendInterface;
use LibreNMS\Data\Source\Snmp\SnmpQueryBuilder;
use LibreNMS\Data\Source\Snmp\SnmpQueryOptions;
use LibreNMS\Data\Source\Snmp\SnmpResponse;
use LibreNMS\Enum\PollingMethodType;
use LibreNMS\Enum\SecretType;
use LibreNMS\Enum\SnmpOidOutput;
use LibreNMS\Enum\SnmpStringOutput;
use LibreNMS\OS;
use LibreNMS\Polling\Method\Config\SnmpConfig;
use LibreNMS\Polling\Method\Methods\SnmpPollingMethod;
use LibreNMS\Polling\NumericPortOids;
use LibreNMS\Polling\NumericSnmp;
use LibreNMS\Polling\Secrets\Data\SnmpCommunitySecretData;
use LibreNMS\Ports\PortFilter;
use LibreNMS\Tests\TestCase;
use LibreNMS\Util\Mac;

final class NumericPortOidsTest extends TestCase
{
    public function testNetSnmpOptionsEmitsEmptyMibFlagAndOmitsMibDirWhenMibsEmpty(): void
    {
        $config = SnmpConfig::make(new SnmpPollingMethod()->defaults(), new SnmpCommunitySecretData('public'));
        $options = new SnmpQueryOptions(
            mibs: [],
            mibDirs: [],
            oidFormat: SnmpOidOutput::Numeric,
            numericEnums: true,
            numericTimeticks: true,
            printUnits: false,
        );

        $cli = new NetSnmpOptions()->buildCli('snmpget', '192.0.2.10', ['.1.3.6.1.2.1.25.3.3.1.2.1'], $config, $options);

        $dirIdx = array_search('-M', $cli, true);
        $this->assertNotFalse($dirIdx);
        $this->assertSame('', $cli[$dirIdx + 1]);
        $mIdx = array_search('-m', $cli, true);
        $this->assertNotFalse($mIdx);
        $this->assertSame('', $cli[$mIdx + 1]);
        $this->assertContains('.1.3.6.1.2.1.25.3.3.1.2.1', $cli);
    }

    public function testNumericSnmpAllNumericGuardRejectsTextualOids(): void
    {
        $this->assertTrue(NumericSnmp::allNumeric(['.1.3.6.1.2.1.25.3.3.1.2.1', '1.3.6.1.2.1.31.1.1.1.6.10']));
        $this->assertFalse(NumericSnmp::allNumeric([]));
        $this->assertFalse(NumericSnmp::allNumeric(['IF-MIB::ifHCInOctets.1']));
        $this->assertFalse(NumericSnmp::allNumeric(['.1.3.6.1.2.1.25.3.3.1.2.1', 'sysUpTime.0']));
    }

    public function testOptimizeQueryClearsMibsOnlyWhenEnabledAndNumeric(): void
    {
        $capturedOptions = null;
        $mockBackend = $this->createStub(SnmpBackendInterface::class);
        $mockBackend->method('get')->willReturnCallback(
            function (string $target, array $oids, SnmpConfig $config, SnmpQueryOptions $options) use (&$capturedOptions): SnmpResponse {
                $capturedOptions = clone $options;

                return new SnmpResponse(['.1.3.6.1.2.1.25.3.3.1.2.1' => '42']);
            }
        );

        $device = $this->makeDeviceWithSnmpConfig();

        // Disabled by default -> retains standard MIB list
        LibrenmsConfig::set('snmp.zero_mib_numeric', false);
        $this->assertFalse(NumericSnmp::shouldUseZeroMib(['.1.3.6.1.2.1.25.3.3.1.2.1']));
        $q1 = new SnmpQueryBuilder($mockBackend)->device($device)->numeric();
        NumericSnmp::optimizeQuery($q1, ['.1.3.6.1.2.1.25.3.3.1.2.1'])->get('.1.3.6.1.2.1.25.3.3.1.2.1');
        $this->assertInstanceOf(SnmpQueryOptions::class, $capturedOptions);
        $this->assertNotSame([], $capturedOptions->mibs);

        // Enabled + purely numeric -> clears MIBs & mibDirs completely
        LibrenmsConfig::set('snmp.zero_mib_numeric', true);
        $this->assertTrue(NumericSnmp::shouldUseZeroMib(['.1.3.6.1.2.1.25.3.3.1.2.1']));
        $this->assertFalse(NumericSnmp::shouldUseZeroMib(['IF-MIB::ifHCInOctets.1']));
        $q2 = new SnmpQueryBuilder($mockBackend)->device($device)->numeric();
        NumericSnmp::optimizeQuery($q2, ['.1.3.6.1.2.1.25.3.3.1.2.1'])->get('.1.3.6.1.2.1.25.3.3.1.2.1');
        $this->assertSame([], $capturedOptions->mibs);
        $this->assertSame([], $capturedOptions->mibDirs);
    }

    private function makeDeviceWithSnmpConfig(): Device
    {
        $device = new Device(['hostname' => 'cpu-test.lab']);
        $device->device_id = 1;
        $device->setRelation('attribs', new Collection);

        $secret = new Secret([
            'secret_type' => SecretType::SnmpCommunity,
            'data' => ['community' => 'public'],
        ]);
        $method = new DevicePollingMethod([
            'method_type' => PollingMethodType::Snmp,
            'enabled' => true,
            'affects_availability' => true,
            'settings' => ['timeout' => 2, 'retries' => 1],
        ]);
        $method->setRelation('device', $device);
        $method->setRelation('secret', $secret);
        $device->setRelation('pollingMethods', collect([$method]));

        return $device;
    }

    public function testMergeNumericValuesDecodesIfTableIfXTableAndEnums(): void
    {
        $raw = [
            '.1.3.6.1.2.1.31.1.1.1.1.10101' => '"Gi1/0/1"',
            '.1.3.6.1.2.1.31.1.1.1.6.10101' => '9876543210',
            '.1.3.6.1.2.1.31.1.1.1.10.10101' => '1234567890',
            '.1.3.6.1.2.1.31.1.1.1.15.10101' => '10000',
            '.1.3.6.1.2.1.31.1.1.1.17.10101' => '1',
            '.1.3.6.1.2.1.31.1.1.1.18.10101' => '"Core-Uplink "A""',
            '.1.3.6.1.2.1.2.2.1.3.10101' => '6',
            '.1.3.6.1.2.1.2.2.1.6.10101' => 'Hex-STRING: 00 1A 2B 3C 4D 5E ',
            '.1.3.6.1.2.1.2.2.1.6.10102' => '"abcdef"',
            '.1.3.6.1.2.1.2.2.1.7.10101' => '1',
            '.1.3.6.1.2.1.2.2.1.8.10101' => '7',
            '.1.3.6.1.2.1.10.7.2.1.19.10101' => '3',
            '.1.3.6.1.2.1.17.7.1.4.5.1.1.10101' => '200',
            // Unknown/unrelated OID must be ignored safely
            '.1.3.6.1.4.1.99999.1.1.10101' => 'ignored',
        ];

        $stats = NumericPortOids::mergeNumericValues($raw, []);

        $this->assertArrayHasKey(10101, $stats);
        $p = $stats[10101];
        $this->assertSame('Gi1/0/1', $p['ifName']);
        $this->assertSame('9876543210', $p['ifHCInOctets']);
        $this->assertSame('1234567890', $p['ifHCOutOctets']);
        $this->assertSame('10000', $p['ifHighSpeed']);
        $this->assertSame('true', $p['ifConnectorPresent']);
        $this->assertSame('Core-Uplink "A"', $p['ifAlias']);
        $this->assertSame('ethernetCsmacd', $p['ifType']);
        $this->assertSame('00:1a:2b:3c:4d:5e', $p['ifPhysAddress']);
        $this->assertSame('001a2b3c4d5e', Mac::parse($p['ifPhysAddress'])->hex());
        $this->assertSame('61:62:63:64:65:66', $stats[10102]['ifPhysAddress']);
        $this->assertSame('616263646566', Mac::parse($stats[10102]['ifPhysAddress'])->hex());
        $this->assertSame('up', $p['ifAdminStatus']);
        $this->assertSame('lowerLayerDown', $p['ifOperStatus']);
        $this->assertSame('fullDuplex', $p['dot3StatsDuplexStatus']);
        $this->assertSame('200', $p['dot1qPvid']);
        $this->assertCount(12, $p);
    }

    public function testDecodesExtendedIanaTypesLinkTrapHexStringsAndEdgeMacs(): void
    {
        // Extended IANAifType 300..309 and ifLinkUpDownTrapEnable
        $this->assertSame('cpri', NumericPortOids::decodeValue('ifType', '300'));
        $this->assertSame('lorawan', NumericPortOids::decodeValue('ifType', '308'));
        $this->assertSame('waysideOsc', NumericPortOids::decodeValue('ifType', '309'));
        $this->assertSame('enabled', NumericPortOids::decodeValue('ifLinkUpDownTrapEnable', '1'));
        $this->assertSame('disabled', NumericPortOids::decodeValue('ifLinkUpDownTrapEnable', '2'));

        // Lossless hex mode (-Ox): printable MAC with leading/trailing space + quotes stays intact
        $this->assertSame('20:61:62:63:64:20', NumericPortOids::decodeValue('ifPhysAddress', '20 61 62 63 64 20', hexStrings: true));
        $this->assertSame('22:5c:20:0a:0d:22', NumericPortOids::decodeValue('ifPhysAddress', '22 5C 20 0A 0D 22', hexStrings: true));

        // Lossless hex mode (-Ox): UTF-8, trailing NUL, and multi-line hex strings decode cleanly
        $utf8Hex = '55 70 6C 69 6E 6B 20 C3 A9 00'; // "Uplink é\0"
        $this->assertSame('Uplink é', NumericPortOids::decodeValue('ifAlias', $utf8Hex, hexStrings: true));
        $this->assertSame('Uplink é', NumericPortOids::decodeValue('ifAlias', "Hex-STRING: $utf8Hex"));
        $this->assertSame('Gi1/0/1', NumericPortOids::decodeValue('ifName', '47 69 31 2F 30 2F 31', hexStrings: true));
        $this->assertSame('', NumericPortOids::decodeValue('ifAlias', '', hexStrings: true));
        // Plain-string mode (hexStrings=false) never misinterprets valid-hex ASCII names like "dead"
        $this->assertSame('dead', NumericPortOids::decodeValue('ifDescr', 'dead'));
        // Quoted ASCII strings in hex mode (-Ox) must never be hex-decoded into binary bytes
        $this->assertSame('DEAD', NumericPortOids::decodeValue('ifAlias', '"DEAD"', hexStrings: true));
        $this->assertSame('1234', NumericPortOids::decodeValue('ifName', '"1234"', hexStrings: true));
        $this->assertSame('10', NumericPortOids::decodeValue('ifDescr', '"10"', hexStrings: true));

        // ifAdminStatus only decodes RFC 2863 values 1..3; ifOperStatus decodes 1..7
        $this->assertSame('testing', NumericPortOids::decodeValue('ifAdminStatus', '3'));
        $this->assertSame('4', NumericPortOids::decodeValue('ifAdminStatus', '4'));
        $this->assertSame('7', NumericPortOids::decodeValue('ifAdminStatus', '7'));
        $this->assertSame('unknown', NumericPortOids::decodeValue('ifOperStatus', '4'));
        $this->assertSame('lowerLayerDown', NumericPortOids::decodeValue('ifOperStatus', '7'));
    }

    public function testNoMibsForcesNumericOidFormatAndParseCliHandlesEmptyMibFlag(): void
    {
        $capturedOptions = null;
        $mockBackend = $this->createStub(SnmpBackendInterface::class);
        $mockBackend->method('get')->willReturnCallback(
            function (string $target, array $oids, SnmpConfig $config, SnmpQueryOptions $options) use (&$capturedOptions): SnmpResponse {
                $capturedOptions = clone $options;

                return new SnmpResponse(['.1.3.6.1.2.1.1.3.0' => '12345']);
            }
        );

        $device = $this->makeDeviceWithSnmpConfig();
        new SnmpQueryBuilder($mockBackend)->device($device)->noMibs()->get('.1.3.6.1.2.1.1.3.0');

        $this->assertInstanceOf(SnmpQueryOptions::class, $capturedOptions);
        $this->assertSame([], $capturedOptions->mibs);
        $this->assertSame([], $capturedOptions->mibDirs);
        $this->assertSame(SnmpOidOutput::Numeric, $capturedOptions->oidFormat);

        // NetSnmpOptions::parseCli must treat `-m ""` as empty MIB list rather than keeping defaults
        $parsed = new NetSnmpOptions()->parseCli(['-m', '', '-M', '']);
        $this->assertSame([], $parsed->mibs);
        $this->assertSame([], $parsed->mibDirs);

        // Trailing bare -m / -M with no value must preserve default mibs/mibDirs
        $defaults = new SnmpQueryOptions;
        $bareM = new NetSnmpOptions()->parseCli(['-m']);
        $bareDir = new NetSnmpOptions()->parseCli(['-M']);
        $this->assertSame($defaults->mibs, $bareM->mibs);
        $this->assertSame($defaults->mibDirs, $bareDir->mibDirs);
    }

    public function testWalkAppliesOsUnorderedAndNoBulkOverridesAndUsesHexStrings(): void
    {
        $capturedOptions = null;
        $mockBackend = $this->createStub(SnmpBackendInterface::class);
        $mockBackend->method('walk')->willReturnCallback(
            function (string $target, string $oid, SnmpConfig $config, SnmpQueryOptions $options) use (&$capturedOptions): SnmpResponse {
                $capturedOptions = clone $options;

                return new SnmpResponse([
                    '.1.3.6.1.2.1.2.2.1.2.1' => '47 69 30 2F 31',
                ]);
            }
        );

        $this->app->instance(SnmpBackendInterface::class, $mockBackend);

        $device = $this->makeDeviceWithSnmpConfig();
        $device->os = 'custom_numeric_test_os';
        LibrenmsConfig::set('os.custom_numeric_test_os.oids.unordered', ['IF-MIB::ifDescr']);
        LibrenmsConfig::set('os.custom_numeric_test_os.oids.no_bulk', ['ifDescr']);

        $stats = NumericPortOids::walk($device, 'ifDescr', []);

        $this->assertInstanceOf(SnmpQueryOptions::class, $capturedOptions);
        $this->assertSame([], $capturedOptions->mibs);
        $this->assertSame(SnmpOidOutput::Numeric, $capturedOptions->oidFormat);
        $this->assertSame(SnmpStringOutput::Hex, $capturedOptions->stringFormat);
        $this->assertTrue($capturedOptions->tolerateUnorderedIndexes);
        $this->assertFalse($capturedOptions->allowBulk);
        $this->assertTrue($capturedOptions->noMibs);
        $this->assertSame('Gi0/1', $stats[1]['ifDescr']);
    }

    public function testPaddedHexIfNameAndIfDescrAreTrimmedBeforePortLookup(): void
    {
        $stats = NumericPortOids::mergeNumericValues(
            [
                '.1.3.6.1.2.1.31.1.1.1.1.1' => '47 69 31 2F 30 2F 31',
                '.1.3.6.1.2.1.31.1.1.1.1.2' => '47 69 31 2F 30 2F 31 20',
                '.1.3.6.1.2.1.31.1.1.1.1.3' => '20 47 69 31 2F 30 2F 31',
                '.1.3.6.1.2.1.2.2.1.2.2' => '47 69 31 2F 30 2F 31 20',
                '.1.3.6.1.2.1.2.2.1.2.3' => '20 47 69 31 2F 30 2F 31',
            ],
            [],
            hexStrings: true,
        );

        $this->assertSame('Gi1/0/1', $stats[1]['ifName']);
        $this->assertSame('Gi1/0/1', $stats[2]['ifName']);
        $this->assertSame('Gi1/0/1', $stats[3]['ifName']);
        $this->assertSame('Gi1/0/1', $stats[2]['ifDescr']);
        $this->assertSame('Gi1/0/1', $stats[3]['ifDescr']);
    }

    public function testEmptyMibsListPreservesCustomMibDirWhenNoMibsFlagIsFalse(): void
    {
        $parser = new NetSnmpOptions;
        $config = SnmpConfig::make(new SnmpPollingMethod()->defaults(), new SnmpCommunitySecretData('public'));

        $customOpts = new SnmpQueryOptions(mibs: [], mibDirs: ['/tmp/custom-mibs'], noMibs: false);
        $customCmd = $parser->buildCli('snmpget', '127.0.0.1', ['REVIEW-MIB::reviewValue.0'], $config, $customOpts);
        $mIdx = array_search('-M', $customCmd, true);
        $this->assertNotFalse($mIdx);
        $this->assertSame('/tmp/custom-mibs', $customCmd[$mIdx + 1]);
        $this->assertSame('', $customCmd[$mIdx + 3]);

        $zeroOpts = new SnmpQueryOptions(mibs: [], mibDirs: ['/tmp/custom-mibs'], noMibs: true);
        $zeroCmd = $parser->buildCli('snmpget', '127.0.0.1', ['.1.3.6.1.2.1.1.1.0'], $config, $zeroOpts);
        $zIdx = array_search('-M', $zeroCmd, true);
        $this->assertNotFalse($zIdx);
        $this->assertSame('', $zeroCmd[$zIdx + 1]);
        $this->assertSame('', $zeroCmd[$zIdx + 3]);
    }

    public function testPaddedHexIfAliasIsTrimmedForWalkAndSelectedGetPortFiltering(): void
    {
        $device = $this->makeDeviceWithSnmpConfig();
        $device->os = 'generic';

        $activePort = new Port([
            'device_id' => $device->device_id,
            'ifIndex' => 1,
            'ifName' => 'Gi1/0/1',
            'ifDescr' => 'Gi1/0/1',
            'ifAlias' => 'KEEP',
            'deleted' => false,
        ]);
        $activePort->port_id = 42;

        try {
            // Anchored include on ifAlias overrides ifName exclusion across two polls (walk + selected GET)
            LibrenmsConfig::set('ports.exclude.ifName', ['Gi1/0/1']);
            LibrenmsConfig::set('ports.include.ifAlias', ['/^KEEP$/']);
            LibrenmsConfig::set('ports.exclude.ifAlias', []);
            $includeFilter = new PortFilter($device->os);

            foreach (['4B 45 45 50', '4B 45 45 50 20', '20 4B 45 45 50'] as $aliasHex) {
                $mockBackend = $this->createStub(SnmpBackendInterface::class);
                $mockBackend->method('walk')->willReturnCallback(
                    static fn (string $target, string $oid): SnmpResponse => match ($oid) {
                        '.1.3.6.1.2.1.2.2.1.2' => new SnmpResponse(['.1.3.6.1.2.1.2.2.1.2.1' => '47 69 31 2F 30 2F 31']),
                        '.1.3.6.1.2.1.31.1.1.1.1' => new SnmpResponse(['.1.3.6.1.2.1.31.1.1.1.1.1' => '47 69 31 2F 30 2F 31']),
                        '.1.3.6.1.2.1.31.1.1.1.18' => new SnmpResponse(['.1.3.6.1.2.1.31.1.1.1.18.1' => $aliasHex]),
                        default => new SnmpResponse([]),
                    }
                );
                $mockBackend->method('get')->willReturn(new SnmpResponse([
                    '.1.3.6.1.2.1.2.2.1.2.1' => '47 69 31 2F 30 2F 31',
                    '.1.3.6.1.2.1.31.1.1.1.1.1' => '47 69 31 2F 30 2F 31',
                    '.1.3.6.1.2.1.31.1.1.1.18.1' => $aliasHex,
                ]));
                $this->app->instance(SnmpBackendInterface::class, $mockBackend);

                $walkStats = NumericPortOids::walk($device, 'ifDescr', []);
                $walkStats = NumericPortOids::walk($device, 'ifName', $walkStats);
                $walkStats = NumericPortOids::walk($device, 'ifAlias', $walkStats);
                $this->assertSame('KEEP', $walkStats[1]['ifAlias']);

                $getStats = NumericPortOids::getMulti($device, ['ifDescr', 'ifName', 'ifAlias'], 1, []);
                $this->assertSame('KEEP', $getStats[1]['ifAlias']);

                $walkAccepted = $includeFilter->accepts($walkStats[1]);
                $getAccepted = $includeFilter->accepts($getStats[1]);

                // Active port keeps the same port_id and deleted = false across repeated polls
                if (! $walkAccepted || ! $getAccepted) {
                    $activePort->deleted = true;
                }

                $this->assertTrue($walkAccepted);
                $this->assertTrue($getAccepted);
                $this->assertSame(42, $activePort->port_id);
                $this->assertFalse($activePort->deleted);
            }

            // Exclusion-only anchored alias rule rejects padded aliases too
            LibrenmsConfig::set('ports.exclude.ifName', []);
            LibrenmsConfig::set('ports.include.ifAlias', []);
            LibrenmsConfig::set('ports.exclude.ifAlias', ['/^IGNORE$/']);
            $excludeFilter = new PortFilter($device->os);

            foreach (['49 47 4E 4F 52 45', '49 47 4E 4F 52 45 20', '20 49 47 4E 4F 52 45'] as $aliasHex) {
                $mockBackend = $this->createStub(SnmpBackendInterface::class);
                $mockBackend->method('walk')->willReturnCallback(
                    static fn (string $target, string $oid): SnmpResponse => match ($oid) {
                        '.1.3.6.1.2.1.2.2.1.2' => new SnmpResponse(['.1.3.6.1.2.1.2.2.1.2.1' => '47 69 31 2F 30 2F 31']),
                        '.1.3.6.1.2.1.31.1.1.1.1' => new SnmpResponse(['.1.3.6.1.2.1.31.1.1.1.1.1' => '47 69 31 2F 30 2F 31']),
                        '.1.3.6.1.2.1.31.1.1.1.18' => new SnmpResponse(['.1.3.6.1.2.1.31.1.1.1.18.1' => $aliasHex]),
                        default => new SnmpResponse([]),
                    }
                );
                $mockBackend->method('get')->willReturn(new SnmpResponse([
                    '.1.3.6.1.2.1.2.2.1.2.1' => '47 69 31 2F 30 2F 31',
                    '.1.3.6.1.2.1.31.1.1.1.1.1' => '47 69 31 2F 30 2F 31',
                    '.1.3.6.1.2.1.31.1.1.1.18.1' => $aliasHex,
                ]));
                $this->app->instance(SnmpBackendInterface::class, $mockBackend);

                $walkStats = NumericPortOids::walk($device, 'ifDescr', []);
                $walkStats = NumericPortOids::walk($device, 'ifName', $walkStats);
                $walkStats = NumericPortOids::walk($device, 'ifAlias', $walkStats);
                $this->assertSame('IGNORE', $walkStats[1]['ifAlias']);
                $this->assertFalse($excludeFilter->accepts($walkStats[1]));

                $getStats = NumericPortOids::getMulti($device, ['ifDescr', 'ifName', 'ifAlias'], 1, []);
                $this->assertSame('IGNORE', $getStats[1]['ifAlias']);
                $this->assertFalse($excludeFilter->accepts($getStats[1]));
            }
        } finally {
            LibrenmsConfig::set('ports.exclude.ifName', []);
            LibrenmsConfig::set('ports.include.ifAlias', []);
            LibrenmsConfig::set('ports.exclude.ifAlias', []);
        }
    }

    public function testPollSensorsSetsNoMibsFlagAndEmitsEmptyMibDirCliArgs(): void
    {
        /** @var SnmpQueryOptions|null $capturedOptions */
        $capturedOptions = null;
        /** @var string[] $capturedCli */
        $capturedCli = [];

        $mockBackend = $this->createStub(SnmpBackendInterface::class);
        $mockBackend->method('get')->willReturnCallback(
            static function (string $target, array $oids, SnmpConfig $config, SnmpQueryOptions $options) use (&$capturedOptions, &$capturedCli): SnmpResponse {
                $capturedOptions = clone $options;
                $capturedCli = new NetSnmpOptions()->buildCli('snmpget', $target, $oids, $config, $options);

                return new SnmpResponse(['.1.3.6.1.4.1.9.9.13.1.3.1.3.1' => '42']);
            }
        );

        $device = $this->makeDeviceWithSnmpConfig();
        $device->os = 'generic';
        $deviceArray = ['device_id' => $device->device_id, 'os' => 'generic'];
        $os = OS::make($deviceArray);

        $sensor = new Sensor([
            'sensor_oid' => '.1.3.6.1.4.1.9.9.13.1.3.1.3.1',
            'sensor_class' => 'temperature',
        ]);
        $sensor->sensor_id = 7;
        /** @var Collection<int, Sensor> $sensors */
        $sensors = new Collection([$sensor]);

        try {
            $this->app->instance(SnmpBackendInterface::class, $mockBackend);
            DeviceCache::fake($device);
            DeviceCache::setPrimary($device->device_id);
            LibrenmsConfig::set('snmp.zero_mib_numeric', true);

            $values = $os->pollSensors($sensors);

            $this->assertSame([7 => '42'], $values);
            $this->assertInstanceOf(SnmpQueryOptions::class, $capturedOptions);
            $this->assertTrue($capturedOptions->noMibs);
            $this->assertSame([], $capturedOptions->mibs);
            $this->assertSame([], $capturedOptions->mibDirs);

            $dirIdx = array_search('-M', $capturedCli, true);
            $this->assertIsInt($dirIdx);
            $this->assertSame('', $capturedCli[$dirIdx + 1]);
            $mIdx = array_search('-m', $capturedCli, true);
            $this->assertIsInt($mIdx);
            $this->assertSame('', $capturedCli[$mIdx + 1]);
        } finally {
            DeviceCache::flush();
            LibrenmsConfig::set('snmp.zero_mib_numeric', false);
        }
    }

    public function testSnmpQueryOptionsPositionalAllowBulkParameterPreserved(): void
    {
        $options = new SnmpQueryOptions('', [], [], false);

        $this->assertFalse($options->allowBulk);
        $this->assertFalse($options->noMibs);
    }
}
