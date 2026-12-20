<?php

declare(strict_types=1);

namespace LibreNMS\Tests\Feature;

use App\Facades\LibrenmsConfig;
use App\Models\Device;
use App\Models\DevicePollingMethod;
use App\Models\Eventlog;
use App\Models\Port;
use Illuminate\Foundation\Testing\DatabaseTransactions;
use Illuminate\Support\Facades\DB;
use LibreNMS\Enum\IfOperStatus;
use LibreNMS\Enum\PollingMethodType;
use LibreNMS\Enum\ProcessType;
use LibreNMS\FastPoller\AsyncSnmpPoller;
use LibreNMS\FastPoller\Config;
use LibreNMS\FastPoller\Db as FastPollerDb;
use LibreNMS\FastPoller\FastPollerRunner;
use LibreNMS\FastPoller\Sinks;
use LibreNMS\Tests\DBTestCase;
use LibreNMS\Util\ModuleList;

final class FastPollerReviewRegressionTest extends DBTestCase
{
    use DatabaseTransactions;

    protected function tearDown(): void
    {
        Sinks::setTestLeaseHandler(null);
        parent::tearDown();
    }

    public function testPortLinkAdminAndSpeedTransitionsSettlePrevAcrossBothMetadataModesAndRestart(): void
    {
        LibrenmsConfig::set('poller_modules.ports', true);

        foreach ([true, false] as $metaOnly) {
            $group = $metaOnly ? 901 : 902;
            $device = Device::factory()->create([
                'os' => 'generic',
                'disabled' => 0,
                'poller_group' => $group,
                'overwrite_ip' => '198.51.100.10',
            ]);
            DevicePollingMethod::updateOrCreate(
                ['device_id' => $device->device_id, 'method_type' => PollingMethodType::Snmp],
                ['enabled' => true, 'settings' => ['version' => 'v2c', 'transport' => 'udp']]
            );

            $port = Port::factory()->create([
                'device_id' => $device->device_id,
                'ifIndex' => 1,
                'ifName' => 'Gi1/0/1',
                'ifDescr' => 'Gi1/0/1',
                'ifAlias' => 'Uplink',
                'ifOperStatus' => IfOperStatus::Up,
                'ifOperStatus_prev' => IfOperStatus::Up,
                'ifAdminStatus' => IfOperStatus::Up,
                'ifAdminStatus_prev' => IfOperStatus::Up,
                'ifSpeed' => 1_000_000_000,
                'ifSpeed_prev' => 1_000_000_000,
                'deleted' => 0,
                'disabled' => 0,
            ]);

            $pdo = DB::connection()->getPdo();
            $db1 = FastPollerDb::fromPdo($pdo);

            $pollAndFlush = function (FastPollerDb $db, int $operCode, int $adminCode, int $highSpeedMbps, int $ts) use ($device, $group, $metaOnly): array {
                $inv = $db->loadInventory([$group]);
                $this->assertArrayHasKey($device->device_id, $inv);
                $batch = AsyncSnmpPoller::formatPortSamples(
                    deviceId: $device->device_id,
                    hostname: $device->hostname,
                    portsInventory: $inv[$device->device_id]['ports'],
                    portData: [1 => [
                        '.1.3.6.1.2.1.31.1.1.1.6' => '1000',
                        '.1.3.6.1.2.1.31.1.1.1.10' => '2000',
                        '.1.3.6.1.2.1.2.2.1.7' => $adminCode,
                        '.1.3.6.1.2.1.2.2.1.8' => $operCode,
                        '.1.3.6.1.2.1.31.1.1.1.15' => $highSpeedMbps,
                    ]],
                    devTs: $ts,
                    rrdEnabled: false,
                    rrdActive: false,
                    rrdDir: '/tmp',
                    rrdOnlyExisting: false,
                    tsdbEnabled: false,
                    metaOnly: $metaOnly,
                );
                $this->assertTrue($batch['ports_ok']);
                $written = $db->flushBatchedUpdates($batch['port_updates'], [], [], 100, [], true, [], [], 1, $ts);

                return ['batch' => $batch, 'written' => $written];
            };

            // 1. ifOperStatus: up -> down -> down (with simulated daemon restart between the two down samples)
            $pollAndFlush($db1, 2, 1, 1000, 1_750_000_000);
            $rowAfterDown1 = DB::table('ports')->where('port_id', $port->port_id)->first();
            $this->assertSame('down', $rowAfterDown1->ifOperStatus);
            $this->assertSame('up', $rowAfterDown1->ifOperStatus_prev);
            $this->assertSame(1, Eventlog::where('device_id', $device->device_id)->where('type', 'interface')->count());

            // Simulate daemon restart with a brand-new Db instance reading persisted *_prev from MySQL
            $dbRestarted = FastPollerDb::fromPdo($pdo);
            $resDown2 = $pollAndFlush($dbRestarted, 2, 1, 1000, 1_750_000_060);
            $this->assertSame(1, $resDown2['written']);
            $rowAfterDown2 = DB::table('ports')->where('port_id', $port->port_id)->first();
            $this->assertSame('down', $rowAfterDown2->ifOperStatus);
            $this->assertSame('down', $rowAfterDown2->ifOperStatus_prev);
            $this->assertSame(1, Eventlog::where('device_id', $device->device_id)->where('type', 'interface')->count());

            // Third stable down sample under metaOnly=true emits 0 SQL updates (steady state)
            $resDown3 = $pollAndFlush($dbRestarted, 2, 1, 1000, 1_750_000_120);
            $this->assertSame($metaOnly ? 0 : 1, $resDown3['written']);

            // 2. ifAdminStatus: up -> down -> down (with restart in between) -> down / down, exactly 1 admin event
            $pollAndFlush($dbRestarted, 2, 2, 1000, 1_750_000_180);
            $rowAdmin1 = DB::table('ports')->where('port_id', $port->port_id)->first();
            $this->assertSame('down', $rowAdmin1->ifAdminStatus);
            $this->assertSame('up', $rowAdmin1->ifAdminStatus_prev);
            $this->assertSame(2, Eventlog::where('device_id', $device->device_id)->where('type', 'interface')->count());

            $dbRestarted2 = FastPollerDb::fromPdo($pdo);
            $pollAndFlush($dbRestarted2, 2, 2, 1000, 1_750_000_240);
            $rowAdmin2 = DB::table('ports')->where('port_id', $port->port_id)->first();
            $this->assertSame('down', $rowAdmin2->ifAdminStatus);
            $this->assertSame('down', $rowAdmin2->ifAdminStatus_prev);
            $this->assertSame(2, Eventlog::where('device_id', $device->device_id)->where('type', 'interface')->count());

            // 3. ifSpeed: 1G -> 100M -> 100M (with restart in between) -> 100M / 100M, exactly 1 speed event
            $pollAndFlush($dbRestarted2, 2, 2, 100, 1_750_000_300);
            $rowSpeed1 = DB::table('ports')->where('port_id', $port->port_id)->first();
            $this->assertSame(100_000_000, (int) $rowSpeed1->ifSpeed);
            $this->assertSame(1_000_000_000, (int) $rowSpeed1->ifSpeed_prev);
            $this->assertSame(3, Eventlog::where('device_id', $device->device_id)->where('type', 'interface')->count());

            $dbRestarted3 = FastPollerDb::fromPdo($pdo);
            $pollAndFlush($dbRestarted3, 2, 2, 100, 1_750_000_360);
            $rowSpeed2 = DB::table('ports')->where('port_id', $port->port_id)->first();
            $this->assertSame(100_000_000, (int) $rowSpeed2->ifSpeed);
            $this->assertSame(100_000_000, (int) $rowSpeed2->ifSpeed_prev);
            $this->assertSame(3, Eventlog::where('device_id', $device->device_id)->where('type', 'interface')->count());
        }
    }

    public function testSqlFencingRejectsStaleWorkerAfterFailoverAndRollsBackOnPreCommitLeaseLoss(): void
    {
        $device = Device::factory()->create([
            'os' => 'generic',
            'disabled' => 0,
            'poller_group' => 903,
            'overwrite_ip' => '198.51.100.20',
        ]);
        $port = Port::factory()->create([
            'device_id' => $device->device_id,
            'ifIndex' => 1,
            'ifName' => 'Gi1/0/1',
            'ifDescr' => 'Gi1/0/1',
            'ifAlias' => 'Core',
            'ifOperStatus' => IfOperStatus::Down,
            'ifOperStatus_prev' => IfOperStatus::Down,
            'ifAdminStatus' => IfOperStatus::Up,
            'ifAdminStatus_prev' => IfOperStatus::Up,
            'ifSpeed' => 1_000_000_000,
            'ifSpeed_prev' => 1_000_000_000,
            'ifInOctets_rate' => 0,
            'ifOutOctets_rate' => 0,
            'deleted' => 0,
            'disabled' => 0,
        ]);

        $db = FastPollerDb::fromPdo(DB::connection()->getPdo());

        // Worker B acquires lease after Worker A's lease expires (fenceEpoch=2, ts=1_750_000_130) and commits 'up' + rates
        $bWritten = $db->flushBatchedUpdates(
            [[
                'device_id' => $device->device_id,
                'port_id' => $port->port_id,
                'ifName' => 'Gi1/0/1',
                'oper' => 'up',
                'admin' => 'up',
                'speed' => 1_000_000_000,
                'alias' => 'Core',
                'sample_ts' => 1_750_000_130,
            ]],
            [],
            [],
            100,
            [],
            true,
            [],
            [],
            fenceEpoch: 2,
            sampleTs: 1_750_000_130,
        );
        $this->assertSame(1, $bWritten);
        $bRates = $db->flushPortRateUpdates(
            [['port_id' => $port->port_id, 'in_oct_rate' => 5000, 'out_oct_rate' => 6000, 'in_pkt_rate' => 50, 'out_pkt_rate' => 60, 'in_err_rate' => 0, 'out_err_rate' => 0]],
            100,
            fenceEpoch: 2,
            sampleTs: 1_750_000_130,
        );
        $this->assertSame(1, $bRates);
        $this->assertSame(1, Eventlog::where('device_id', $device->device_id)->where('type', 'interface')->count());

        // Stale Worker A resumes with older lease generation (fenceEpoch=1, ts=1_750_000_000) trying to write 'down' + stale rates
        $aWritten = $db->flushBatchedUpdates(
            [[
                'device_id' => $device->device_id,
                'port_id' => $port->port_id,
                'ifName' => 'Gi1/0/1',
                'oper' => 'down',
                'admin' => 'up',
                'speed' => 1_000_000_000,
                'alias' => 'Stale',
                'sample_ts' => 1_750_000_000,
            ]],
            [],
            [],
            100,
            [],
            true,
            [],
            [],
            fenceEpoch: 1,
            sampleTs: 1_750_000_000,
        );
        $this->assertSame(0, $aWritten);

        $aRates = $db->flushPortRateUpdates(
            [['port_id' => $port->port_id, 'in_oct_rate' => 10, 'out_oct_rate' => 20, 'in_pkt_rate' => 1, 'out_pkt_rate' => 2, 'in_err_rate' => 0, 'out_err_rate' => 0]],
            100,
            fenceEpoch: 1,
            sampleTs: 1_750_000_000,
        );
        $this->assertSame(0, $aRates);

        // Verify zero state reversal, zero spurious events, and preserved Worker B rates
        $persisted = DB::table('ports')->where('port_id', $port->port_id)->first();
        $this->assertSame('up', $persisted->ifOperStatus);
        $this->assertSame('Core', $persisted->ifAlias);
        $this->assertSame(5000, (int) $persisted->ifInOctets_rate);
        $this->assertSame(6000, (int) $persisted->ifOutOctets_rate);
        $this->assertSame(1, Eventlog::where('device_id', $device->device_id)->where('type', 'interface')->count());

        // Pre-commit lease loss callback MUST roll back ports update, eventlog, and fence atomically
        try {
            $db->flushBatchedUpdates(
                [[
                    'device_id' => $device->device_id,
                    'port_id' => $port->port_id,
                    'ifName' => 'Gi1/0/1',
                    'oper' => 'down',
                    'admin' => 'up',
                    'speed' => 1_000_000_000,
                    'alias' => 'RolledBack',
                    'sample_ts' => 1_750_000_200,
                ]],
                [],
                [],
                100,
                [],
                true,
                [],
                [],
                fenceEpoch: 3,
                sampleTs: 1_750_000_200,
                verifyLease: static fn (): bool => false,
            );
            $this->fail('Expected RuntimeException when verifyLease returns false before SQL commit');
        } catch (\RuntimeException) {
            $this->addToAssertionCount(1);
        }

        $afterRollback = DB::table('ports')->where('port_id', $port->port_id)->first();
        $this->assertSame('up', $afterRollback->ifOperStatus);
        $this->assertSame('Core', $afterRollback->ifAlias);
        $this->assertSame(1, Eventlog::where('device_id', $device->device_id)->where('type', 'interface')->count());
        $this->assertSame('2:1750000130', DB::table('devices_attribs')->where('device_id', $device->device_id)->where('attrib_type', 'fast_poller_fence')->value('attrib_value'));

        // Full end-to-end runner pause-after-RRD-ack test with real MySQL persistence
        $sim = new class
        {
            public int $nowMs = 1_750_000_300_000;
            /** @var array<string, string> */
            public array $store = [];
        };
        Sinks::setTestLeaseHandler(
            static fn (Config $c, array $groups, string $token, int $ttl, bool $renew): array => Sinks::evaluateGroupLeaseInMemory($sim->store, $groups, $token, $ttl * 1000, $sim->nowMs, $renew),
            static function (Config $c, array $groups, string $token) use ($sim): void {
                Sinks::releaseGroupLeaseInMemory($sim->store, $token);
            },
        );
        $cfg = Config::fromToml(
            "[general]\npoller_groups = [903]\nrequire_lease = true\n"
            . "[polling]\nsnmp_interval_secs = 60\n"
            . "[database]\nwrite_back_enabled = true\n"
            . "[redis]\nenabled = true\n"
            . "[rrdcached]\nenabled = true\n"
        );
        $stateA = ['lease_token' => 'dbWorkerA'];
        $stateB = ['lease_token' => 'dbWorkerB'];
        $resA = FastPollerRunner::executeCycle($cfg, $stateA, [
            'load_inventory' => static fn (): array => [$device->device_id => ['device_id' => $device->device_id, 'ports' => [], 'sensors' => []]],
            'poll_all' => static fn (): array => [
                'ok_devices' => 1,
                'partial_devices' => 0,
                'err_devices' => 0,
                'attempted_devices' => 1,
                'skipped_devices' => 0,
                'succeeded_modules' => 1,
                'ports_polled' => 1,
                'processors_polled' => 0,
                'mempools_polled' => 0,
                'snmp_packets' => 1,
                'snmp_retries' => 0,
                'port_updates' => [['device_id' => $device->device_id, 'port_id' => $port->port_id, 'oper' => 'down', 'admin' => 'up', 'speed' => 1_000_000_000, 'alias' => 'WorkerA', 'sample_ts' => 1_750_000_300]],
                'port_counters' => [],
                'proc_updates' => [],
                'mem_updates' => [],
                'rrd_items' => [['line' => 'UPDATE d/p.rrd 1750000300:1:2:U:U:U:U:U:U:U:U:U:U:U:U:U', 'device_id' => $device->device_id, 'module' => 'ports']],
                'tsdb_lines' => [],
                'redis_states' => [['device_id' => $device->device_id, 'ts' => 1_750_000_300, 'ports_ok' => true]],
                'ts' => 1_750_000_300,
            ],
            'write_rrd' => static fn (): array => ['written' => 1, 'failed_modules' => [], 'unattributed_errors' => 0],
            'after_rrd' => static function () use ($cfg, &$stateB, $sim, $db, $device, $port): void {
                $sim->nowMs += 130_000;
                FastPollerRunner::executeCycle($cfg, $stateB, [
                    'load_inventory' => static fn (): array => [$device->device_id => ['device_id' => $device->device_id, 'ports' => [], 'sensors' => []]],
                    'poll_all' => static fn (): array => [
                        'ok_devices' => 1,
                        'partial_devices' => 0,
                        'err_devices' => 0,
                        'attempted_devices' => 1,
                        'skipped_devices' => 0,
                        'succeeded_modules' => 1,
                        'ports_polled' => 1,
                        'processors_polled' => 0,
                        'mempools_polled' => 0,
                        'snmp_packets' => 1,
                        'snmp_retries' => 0,
                        'port_updates' => [['device_id' => $device->device_id, 'port_id' => $port->port_id, 'oper' => 'up', 'admin' => 'up', 'speed' => 1_000_000_000, 'alias' => 'WorkerB', 'sample_ts' => 1_750_000_430]],
                        'port_counters' => [],
                        'proc_updates' => [],
                        'mem_updates' => [],
                        'rrd_items' => [['line' => 'UPDATE d/p.rrd 1750000430:3:4:U:U:U:U:U:U:U:U:U:U:U:U:U', 'device_id' => $device->device_id, 'module' => 'ports']],
                        'tsdb_lines' => [],
                        'redis_states' => [['device_id' => $device->device_id, 'ts' => 1_750_000_430, 'ports_ok' => true]],
                        'ts' => 1_750_000_430,
                    ],
                    'write_rrd' => static fn (): array => ['written' => 1, 'failed_modules' => [], 'unattributed_errors' => 0],
                    'flush_db' => $db->flushBatchedUpdates(...),
                    'write_redis' => static fn (): int => 1,
                ]);
            },
            'flush_db' => $db->flushBatchedUpdates(...),
            'write_redis' => static fn (): int => 1,
        ]);
        $this->assertFalse($resA['ok']);
        $this->assertSame('lease_lost', $resA['lease_status']);
        $finalRow = DB::table('ports')->where('port_id', $port->port_id)->first();
        $this->assertSame('up', $finalRow->ifOperStatus);
        $this->assertSame('WorkerB', $finalRow->ifAlias);
    }

    public function testFailedAttribsQueryDefersExcludedProcessorsAndPolicyMatchesModuleList(): void
    {
        $group = 904;
        $device = Device::factory()->create([
            'os' => 'testos_fp_policy',
            'disabled' => 0,
            'poller_group' => $group,
            'overwrite_ip' => '198.51.100.30',
        ]);
        DevicePollingMethod::updateOrCreate(
            ['device_id' => $device->device_id, 'method_type' => PollingMethodType::Snmp],
            ['enabled' => true, 'settings' => ['version' => 'v2c', 'transport' => 'udp']]
        );

        DB::table('processors')->insert([
            'device_id' => $device->device_id,
            'processor_oid' => '.1.3.6.1.2.1.25.3.3.1.2.1',
            'processor_index' => '1',
            'processor_type' => 'hr',
            'processor_usage' => 15,
            'processor_descr' => 'CPU 0',
            'processor_precision' => 1,
        ]);

        // Disable processors specifically on this device while keeping processors globally enabled
        LibrenmsConfig::set('poller_modules.processors', true);
        $device->setAttrib('poll_processors', '0');

        $innerPdo = DB::connection()->getPdo();
        $failingPdo = new class($innerPdo) extends \PDO
        {
            public function __construct(private readonly \PDO $inner)
            {
            }

            /** @param  array<int, mixed>  $options */
            public function prepare(string $query, array $options = []): \PDOStatement|false
            {
                if (str_contains($query, 'devices_attribs')) {
                    throw new \PDOException('injected devices_attribs permission error');
                }

                return $this->inner->prepare($query, $options);
            }

            public function query(string $query, ?int $fetchMode = null, mixed ...$fetchModeArgs): \PDOStatement|false
            {
                return $this->inner->query($query);
            }
        };

        $failingDb = FastPollerDb::fromPdo($failingPdo);
        $inv = $failingDb->loadInventory([$group]);
        $this->assertArrayHasKey($device->device_id, $inv);
        $devInv = $inv[$device->device_id];
        $this->assertFalse($devInv['ports_eligible']);
        $this->assertFalse($devInv['processors_complete']);
        $this->assertFalse($devInv['mempools_complete']);
        $this->assertFalse($devInv['sensors_complete']);
        $this->assertFalse($devInv['storage_complete']);
        $this->assertFalse($devInv['bgp_complete']);
        $this->assertSame([], $devInv['processors']);

        // Polling the deferred inventory MUST send 0 SNMP packets, produce 0 processor updates, and emit procs_ok=false (never true)
        $pollRes = new AsyncSnmpPoller()->pollAll(
            $inv,
            Config::fromToml("[polling]\npoll_ports = false\npoll_processors = true\npoll_mempools = false\nmin_timeout_ms = 500\nmax_retries = 0\n")
        );
        $this->assertSame(0, $pollRes['snmp_packets']);
        $this->assertSame([], $pollRes['proc_updates']);
        $this->assertFalse($pollRes['redis_states'][0]['procs_ok']);

        // Compare Db::resolveModuleEnabled() directly against ModuleList::moduleStatus() on the real Device fixture
        $moduleList = new ModuleList();
        $cases = [
            // [module, global, osVal, deviceAttrib, enableUnixAgent]
            ['processors', true, null, null, false],
            ['processors', true, false, null, false],
            ['processors', true, false, '1', false],
            ['processors', true, true, '0', false],
            ['processors', false, null, '1', false],
            ['processors', null, true, '1', false],
            ['mempools', true, false, null, true],
            ['mempools', true, false, '0', true],
        ];

        try {
            foreach ($cases as [$mod, $globalVal, $osVal, $devAttrib, $unixAgent]) {
                if ($globalVal === null) {
                    LibrenmsConfig::forget("poller_modules.{$mod}");
                } else {
                    LibrenmsConfig::set("poller_modules.{$mod}", $globalVal);
                }
                if ($osVal === null) {
                    LibrenmsConfig::forget("os.testos_fp_policy.poller_modules.{$mod}");
                } else {
                    LibrenmsConfig::set("os.testos_fp_policy.poller_modules.{$mod}", $osVal);
                }
                if ($devAttrib === null) {
                    $device->forgetAttrib("poll_{$mod}");
                } else {
                    $device->setAttrib("poll_{$mod}", $devAttrib);
                }
                DevicePollingMethod::updateOrCreate(
                    ['device_id' => $device->device_id, 'method_type' => PollingMethodType::UnixAgent],
                    ['enabled' => $unixAgent]
                );
                $freshDevice = Device::with(['attribs', 'pollingMethods'])->findOrFail($device->device_id);
                $nativeEnabled = $moduleList->moduleStatus(ProcessType::Poller, $mod, $freshDevice)->isEnabled();

                $overrides = $devAttrib !== null ? [$mod => $devAttrib === '1'] : [];
                $methodSetting = FastPollerDb::resolveMethodSetting($mod, $unixAgent ? ['unix-agent'] : []);
                $sidecarEnabled = FastPollerDb::resolveModuleEnabled($freshDevice->device_id, (string) $freshDevice->os, $mod, $overrides, $methodSetting);

                $this->assertSame($nativeEnabled, $sidecarEnabled, "Policy mismatch for module={$mod} global=" . var_export($globalVal, true) . ' os=' . var_export($osVal, true) . ' dev=' . var_export($devAttrib, true) . ' unixAgent=' . var_export($unixAgent, true));
            }
        } finally {
            LibrenmsConfig::set('poller_modules.processors', true);
            LibrenmsConfig::set('poller_modules.mempools', true);
        }
    }
}
