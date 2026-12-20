<?php

declare(strict_types=1);

namespace LibreNMS\Tests\Feature;

use App\Facades\LibrenmsConfig;
use App\Models\Device;
use App\Models\DevicePollingMethod;
use App\Models\Eventlog;
use App\Models\Port;
use App\Models\Secret;
use Illuminate\Foundation\Testing\DatabaseTransactions;
use Illuminate\Support\Facades\DB;
use LibreNMS\Enum\IfOperStatus;
use LibreNMS\Enum\PollingMethodType;
use LibreNMS\Enum\ProcessType;
use LibreNMS\Enum\SecretType;
use LibreNMS\FastPoller\AsyncSnmpPoller;
use LibreNMS\FastPoller\Config;
use LibreNMS\FastPoller\Db as FastPollerDb;
use LibreNMS\FastPoller\FastPollerRunner;
use LibreNMS\FastPoller\Sinks;
use LibreNMS\Tests\DBTestCase;
use LibreNMS\Util\FastPoller;
use LibreNMS\Util\ModuleList;

final class FastPollerReviewRegressionTest extends DBTestCase
{
    use DatabaseTransactions;

    protected function tearDown(): void
    {
        Sinks::setTestLeaseHandler(null);
        FastPoller::setTestReaders(null);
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
        $this->assertSame('2:1750000130:903', DB::table('devices_attribs')->where('device_id', $device->device_id)->where('attrib_type', 'fast_poller_fence')->value('attrib_value'));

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
            'allocate_fence' => $db->allocateDurableFenceEpoch(...),
            'verify_fences' => $db->verifyDeviceFences(...),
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
                    'allocate_fence' => $db->allocateDurableFenceEpoch(...),
                    'verify_fences' => $db->verifyDeviceFences(...),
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

    public function testDurableGenerationSurvivesCompleteLeaseHashExpiryAndBlocksPreviousOwner(): void
    {
        $group = 905;
        $device = Device::factory()->create([
            'os' => 'generic',
            'disabled' => 0,
            'poller_group' => $group,
            'overwrite_ip' => '198.51.100.40',
        ]);
        $port = Port::factory()->create([
            'device_id' => $device->device_id,
            'ifIndex' => 1,
            'ifName' => 'Gi1/0/1',
            'ifDescr' => 'Gi1/0/1',
            'ifAlias' => 'Initial',
            'ifOperStatus' => IfOperStatus::Up,
            'ifOperStatus_prev' => IfOperStatus::Up,
            'ifAdminStatus' => IfOperStatus::Up,
            'ifAdminStatus_prev' => IfOperStatus::Up,
            'ifSpeed' => 1_000_000_000,
            'ifSpeed_prev' => 1_000_000_000,
            'deleted' => 0,
            'disabled' => 0,
        ]);

        $db = FastPollerDb::fromPdo(DB::connection()->getPdo());
        $sim = new class
        {
            public int $nowMs = 1_750_000_000_000;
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
            "[general]\npoller_groups = [{$group}]\nrequire_lease = true\n"
            . "[polling]\nsnmp_interval_secs = 60\n"
            . "[database]\nwrite_back_enabled = true\n"
            . "[redis]\nenabled = true\n"
            . "[rrdcached]\nenabled = true\n"
        );

        $runPortCycle = static fn (array &$state, string $alias, int $ts): array => FastPollerRunner::executeCycle($cfg, $state, [
            'allocate_fence' => $db->allocateDurableFenceEpoch(...),
            'verify_fences' => $db->verifyDeviceFences(...),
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
                'port_updates' => [['device_id' => $device->device_id, 'port_id' => $port->port_id, 'oper' => 'up', 'admin' => 'up', 'speed' => 1_000_000_000, 'alias' => $alias, 'sample_ts' => $ts]],
                'port_counters' => [],
                'proc_updates' => [],
                'mem_updates' => [],
                'rrd_items' => [['line' => "UPDATE d/p.rrd {$ts}:1:2:U:U:U:U:U:U:U:U:U:U:U:U:U", 'device_id' => $device->device_id, 'module' => 'ports']],
                'tsdb_lines' => [],
                'redis_states' => [['device_id' => $device->device_id, 'ts' => $ts, 'ports_ok' => true]],
                'ts' => $ts,
            ],
            'write_rrd' => static fn (): array => ['written' => 1, 'failed_modules' => [], 'unattributed_errors' => 0],
            'flush_db' => $db->flushBatchedUpdates(...),
            'write_redis' => static fn (): int => 1,
        ]);

        // t=0s: Worker A acquires group -> generation 1
        $stateA = ['lease_token' => 'workerA'];
        $resA = $runPortCycle($stateA, 'WorkerA', 1_750_000_000);
        $this->assertTrue($resA['ok']);
        $this->assertSame(0, $resA['sql_rejected']);
        $epochA = $resA['fence_epoch'];

        // t=121s: Worker A's lease expires -> Worker B acquires and writes device (SQL retains generation B > A)
        $sim->nowMs += 121_000;
        $stateB = ['lease_token' => 'workerB'];
        $resB = $runPortCycle($stateB, 'WorkerB', 1_750_000_121);
        $this->assertTrue($resB['ok']);
        $epochB = $resB['fence_epoch'];
        $this->assertGreaterThan($epochA, $epochB);
        $this->assertSame('WorkerB', DB::table('ports')->where('port_id', $port->port_id)->value('ifAlias'));

        // Clean release + idle past full Redis hash expiration (120s TTL + 60s hash grace = 180s) -> Redis loses __fence
        Sinks::releaseGroupLease($cfg, [$group], 'workerB');
        $sim->nowMs += 181_000;

        // Replacement Worker C starts after complete Redis hash expiry: Redis resets __fence to 1,
        // yet MariaDB durable epoch advances above epochB so Worker C succeeds on its very first SQL update.
        $stateC = ['lease_token' => 'workerC'];
        $resC = $runPortCycle($stateC, 'WorkerC', 1_750_000_302);
        $this->assertSame('1', $sim->store['__fence'] ?? null, 'In-memory Redis hash must simulate whole-hash expiry resetting __fence to 1');
        $this->assertTrue($resC['ok']);
        $this->assertSame(1, $resC['db_written']);
        $this->assertSame(0, $resC['sql_rejected']);
        $this->assertGreaterThan($epochB, $resC['fence_epoch']);
        $this->assertSame('WorkerC', DB::table('ports')->where('port_id', $port->port_id)->value('ifAlias'));

        // Previous owner Worker B (at epochB) MUST remain blocked from overwriting Worker C's state
        $staleAttempt = $db->flushBatchedUpdatesDetailed(
            [['device_id' => $device->device_id, 'port_id' => $port->port_id, 'oper' => 'down', 'admin' => 'up', 'speed' => 1_000_000_000, 'alias' => 'StaleB', 'sample_ts' => 1_750_000_400]],
            [],
            [],
            100,
            [],
            true,
            [],
            [],
            fenceEpoch: $epochB,
            sampleTs: 1_750_000_400,
            leasedGroups: [$group],
        );
        $this->assertSame(0, $staleAttempt['written']);
        $this->assertSame('ownership', $staleAttempt['rejected_modules']["{$device->device_id}:ports"] ?? null);
        $this->assertSame('WorkerC', DB::table('ports')->where('port_id', $port->port_id)->value('ifAlias'));
    }

    public function testDeviceMoveBetweenRunningGroupsUpdatesImmediatelyAndRejectsDelayedOldGroup(): void
    {
        $group1 = 906;
        $group2 = 907;
        LibrenmsConfig::set('rrd.enable', true);
        LibrenmsConfig::set('rrdcached', 'unix:/run/rrdcached/rrdcached.sock');
        LibrenmsConfig::set('fast_poller.redis_prefix', 'librenms:fastpoller');
        LibrenmsConfig::set('fast_poller.enable', true);
        LibrenmsConfig::set('fast_poller.skip_php_processors', true);
        LibrenmsConfig::set('fast_poller.stale_seconds', 180);

        $device = Device::factory()->create([
            'os' => 'generic',
            'disabled' => 0,
            'poller_group' => $group2,
            'overwrite_ip' => '198.51.100.41',
        ]);
        $port = Port::factory()->create([
            'device_id' => $device->device_id,
            'ifIndex' => 1,
            'ifName' => 'Gi1/0/1',
            'ifDescr' => 'Gi1/0/1',
            'ifAlias' => 'Start',
            'ifOperStatus' => IfOperStatus::Up,
            'ifOperStatus_prev' => IfOperStatus::Up,
            'ifAdminStatus' => IfOperStatus::Up,
            'ifAdminStatus_prev' => IfOperStatus::Up,
            'ifSpeed' => 1_000_000_000,
            'ifSpeed_prev' => 1_000_000_000,
            'deleted' => 0,
            'disabled' => 0,
        ]);
        $procId = DB::table('processors')->insertGetId([
            'device_id' => $device->device_id,
            'processor_oid' => '.1.3.6.1.2.1.25.3.3.1.2.1',
            'processor_index' => '1',
            'processor_type' => 'hr',
            'processor_usage' => 10,
            'processor_descr' => 'CPU 0',
            'processor_precision' => 1,
        ]);

        $db = FastPollerDb::fromPdo(DB::connection()->getPdo());
        $sim = new class
        {
            public int $nowMs = 1_750_000_000_000;
            /** @var array<string, string> */
            public array $store = [];
            /** @var array<string, array{ts?:string, fail_ts?:string}> */
            public array $redisHashes = [];
        };
        Sinks::setTestLeaseHandler(
            static fn (Config $c, array $groups, string $token, int $ttl, bool $renew): array => Sinks::evaluateGroupLeaseInMemory($sim->store, $groups, $token, $ttl * 1000, $sim->nowMs, $renew),
            static function (Config $c, array $groups, string $token) use ($sim): void {
                Sinks::releaseGroupLeaseInMemory($sim->store, $token);
            },
        );
        FastPoller::setTestReaders(
            static fn (string $key, string $field): ?string => $sim->redisHashes[$key][$field] ?? null,
        );

        $writeRedisSim = static function (Config $c, array $states) use ($sim): int {
            $written = 0;
            $map = ['ports_ok' => 'ports', 'procs_ok' => 'processors'];
            foreach ($states as $st) {
                $did = (int) $st['device_id'];
                $ts = (int) $st['ts'];
                foreach ($map as $flag => $mod) {
                    if (! array_key_exists($flag, $st) || $st[$flag] === null) {
                        continue;
                    }
                    $k = "librenms:fastpoller:device:{$did}:{$mod}";
                    $cur = (int) ($sim->redisHashes[$k]['ts'] ?? 0);
                    $curFail = (int) ($sim->redisHashes[$k]['fail_ts'] ?? 0);
                    if ($st[$flag] === true) {
                        if ($ts > $curFail && $ts >= $cur) {
                            $sim->redisHashes[$k]['ts'] = (string) $ts;
                            $written++;
                        }
                    } elseif ($ts >= $cur) {
                        unset($sim->redisHashes[$k]['ts']);
                        if ($ts > $curFail) {
                            $sim->redisHashes[$k]['fail_ts'] = (string) $ts;
                        }
                    }
                }
            }

            return $written;
        };

        $makeCfg = static fn (int $g): Config => Config::fromToml(
            "[general]\npoller_groups = [{$g}]\nrequire_lease = true\n"
            . "[polling]\nsnmp_interval_secs = 60\n"
            . "[database]\nwrite_back_enabled = true\n"
            . "[redis]\nenabled = true\n"
            . "[rrdcached]\nenabled = true\n"
        );
        $cfg1 = $makeCfg($group1);
        $cfg2 = $makeCfg($group2);
        $state1 = ['lease_token' => 'workerG1'];
        $state2 = ['lease_token' => 'workerG2'];

        $runCycle = static fn (Config $c, array &$st, string $oper, string $alias, int $cpu, int $ts): array => FastPollerRunner::executeCycle($c, $st, [
            'allocate_fence' => $db->allocateDurableFenceEpoch(...),
            'verify_fences' => $db->verifyDeviceFences(...),
            'load_inventory' => static fn (): array => [$device->device_id => ['device_id' => $device->device_id, 'ports' => [], 'sensors' => []]],
            'poll_all' => static fn (): array => [
                'ok_devices' => 1,
                'partial_devices' => 0,
                'err_devices' => 0,
                'attempted_devices' => 1,
                'skipped_devices' => 0,
                'succeeded_modules' => 2,
                'ports_polled' => 1,
                'processors_polled' => 1,
                'mempools_polled' => 0,
                'snmp_packets' => 2,
                'snmp_retries' => 0,
                'port_updates' => [['device_id' => $device->device_id, 'port_id' => $port->port_id, 'oper' => $oper, 'admin' => 'up', 'speed' => 1_000_000_000, 'alias' => $alias, 'sample_ts' => $ts]],
                'port_counters' => [],
                'proc_updates' => [['device_id' => $device->device_id, 'id' => $procId, 'usage' => $cpu]],
                'mem_updates' => [],
                'rrd_items' => [
                    ['line' => "UPDATE d/p.rrd {$ts}:1:2:U:U:U:U:U:U:U:U:U:U:U:U:U", 'device_id' => $device->device_id, 'module' => 'ports'],
                    ['line' => "UPDATE d/cpu.rrd {$ts}:{$cpu}", 'device_id' => $device->device_id, 'module' => 'processors'],
                ],
                'tsdb_lines' => [],
                'redis_states' => [['device_id' => $device->device_id, 'ts' => $ts, 'ports_ok' => true, 'procs_ok' => true]],
                'ts' => $ts,
            ],
            'write_rrd' => static fn (): array => ['written' => 2, 'failed_modules' => [], 'unattributed_errors' => 0],
            'flush_db' => $db->flushBatchedUpdates(...),
            'write_redis' => $writeRedisSim,
        ]);

        // Start Worker 1 on Group 1 (lower generation) with empty inventory, and Worker 2 on Group 2 (higher generation)
        $init1 = FastPollerRunner::executeCycle($cfg1, $state1, [
            'allocate_fence' => $db->allocateDurableFenceEpoch(...),
            'load_inventory' => static fn (): array => [],
            'poll_all' => static fn (): array => ['ok_devices' => 0, 'partial_devices' => 0, 'err_devices' => 0, 'attempted_devices' => 0, 'skipped_devices' => 0, 'succeeded_modules' => 0, 'snmp_packets' => 0, 'snmp_retries' => 0, 'redis_states' => [], 'ts' => 1_750_000_000],
        ]);
        $this->assertTrue($init1['ok']);

        $resG2Init = $runCycle($cfg2, $state2, 'up', 'OwnedByG2', 20, 1_750_000_060);
        $this->assertTrue($resG2Init['ok']);
        $this->assertGreaterThan($init1['fence_epoch'], $resG2Init['fence_epoch']);
        $this->assertSame('OwnedByG2', DB::table('ports')->where('port_id', $port->port_id)->value('ifAlias'));

        // Move device Group 2 -> Group 1 WITHOUT restarting either worker
        DB::table('devices')->where('device_id', $device->device_id)->update(['poller_group' => $group1]);
        $sim->nowMs += 60_000;

        // Already-running Worker 1 (lower generation!) updates device immediately
        $resG1Takeover = $runCycle($cfg1, $state1, 'down', 'OwnedByG1', 55, 1_750_000_120);
        $this->assertTrue($resG1Takeover['ok']);
        $this->assertSame(0, $resG1Takeover['sql_rejected']);
        $this->assertSame('down', DB::table('ports')->where('port_id', $port->port_id)->value('ifOperStatus'));
        $this->assertSame('OwnedByG1', DB::table('ports')->where('port_id', $port->port_id)->value('ifAlias'));
        $this->assertSame(55, (int) DB::table('processors')->where('processor_id', $procId)->value('processor_usage'));
        $this->assertSame(1, Eventlog::where('device_id', $device->device_id)->where('type', 'interface')->count());
        $this->assertSame('1750000120', $sim->redisHashes["librenms:fastpoller:device:{$device->device_id}:processors"]['ts'] ?? null);

        // Delayed in-flight write from old Group 2 (higher generation & even newer timestamp!) MUST be rejected
        // and leave SQL, eventlog, and Group 1's Redis skip eligibility completely untouched
        $resG2Delayed = $runCycle($cfg2, $state2, 'up', 'DelayedG2', 99, 1_750_000_125);
        $this->assertFalse($resG2Delayed['ok']);
        $this->assertSame(2, $resG2Delayed['sql_rejected']);
        $this->assertSame(0, $resG2Delayed['db_written']);
        $this->assertSame('down', DB::table('ports')->where('port_id', $port->port_id)->value('ifOperStatus'));
        $this->assertSame('OwnedByG1', DB::table('ports')->where('port_id', $port->port_id)->value('ifAlias'));
        $this->assertSame(55, (int) DB::table('processors')->where('processor_id', $procId)->value('processor_usage'));
        $this->assertSame(1, Eventlog::where('device_id', $device->device_id)->where('type', 'interface')->count());
        $this->assertSame('1750000120', $sim->redisHashes["librenms:fastpoller:device:{$device->device_id}:processors"]['ts'] ?? null);
        $this->assertTrue(FastPoller::shouldSkipPhpProcessors($device->device_id, 1_750_000_130));

        // Move device BACK Group 1 -> Group 2 WITHOUT restarting either worker
        DB::table('devices')->where('device_id', $device->device_id)->update(['poller_group' => $group2]);
        $sim->nowMs += 60_000;

        $resG2Return = $runCycle($cfg2, $state2, 'up', 'ReturnedToG2', 30, 1_750_000_180);
        $this->assertTrue($resG2Return['ok']);
        $this->assertSame(0, $resG2Return['sql_rejected']);
        $this->assertSame('up', DB::table('ports')->where('port_id', $port->port_id)->value('ifOperStatus'));
        $this->assertSame('ReturnedToG2', DB::table('ports')->where('port_id', $port->port_id)->value('ifAlias'));
        $this->assertSame(30, (int) DB::table('processors')->where('processor_id', $procId)->value('processor_usage'));
        $this->assertSame(2, Eventlog::where('device_id', $device->device_id)->where('type', 'interface')->count());
        $this->assertSame('1750000180', $sim->redisHashes["librenms:fastpoller:device:{$device->device_id}:processors"]['ts'] ?? null);

        // Delayed write from old Group 1 MUST be rejected and leave SQL, eventlog, and Group 2's Redis skip marker intact
        $resG1Delayed = $runCycle($cfg1, $state1, 'down', 'DelayedG1', 88, 1_750_000_185);
        $this->assertFalse($resG1Delayed['ok']);
        $this->assertSame(2, $resG1Delayed['sql_rejected']);
        $this->assertSame(0, $resG1Delayed['db_written']);
        $this->assertSame('up', DB::table('ports')->where('port_id', $port->port_id)->value('ifOperStatus'));
        $this->assertSame('ReturnedToG2', DB::table('ports')->where('port_id', $port->port_id)->value('ifAlias'));
        $this->assertSame(30, (int) DB::table('processors')->where('processor_id', $procId)->value('processor_usage'));
        $this->assertSame(2, Eventlog::where('device_id', $device->device_id)->where('type', 'interface')->count());
        $this->assertSame('1750000180', $sim->redisHashes["librenms:fastpoller:device:{$device->device_id}:processors"]['ts'] ?? null);
        $this->assertTrue(FastPoller::shouldSkipPhpProcessors($device->device_id, 1_750_000_190));
    }

    public function testMixedBatchSuppressesOnlyRejectedSqlMarkerAndPreservesUnchangedPortEligibility(): void
    {
        $group = 908;
        LibrenmsConfig::set('rrd.enable', true);
        LibrenmsConfig::set('rrdcached', 'unix:/run/rrdcached/rrdcached.sock');
        LibrenmsConfig::set('fast_poller.redis_prefix', 'librenms:fastpoller');
        LibrenmsConfig::set('fast_poller.enable', true);
        LibrenmsConfig::set('fast_poller.skip_php_ports', true);
        LibrenmsConfig::set('fast_poller.skip_php_processors', true);
        LibrenmsConfig::set('fast_poller.stale_seconds', 180);
        LibrenmsConfig::set('fast_poller.full_php_ports_interval', 3600);

        $rejectedDev = Device::factory()->create(['os' => 'generic', 'disabled' => 0, 'poller_group' => $group, 'overwrite_ip' => '198.51.100.42']);
        $acceptedDev = Device::factory()->create(['os' => 'generic', 'disabled' => 0, 'poller_group' => $group, 'overwrite_ip' => '198.51.100.43']);
        $unchangedPortDev = Device::factory()->create(['os' => 'generic', 'disabled' => 0, 'poller_group' => $group, 'overwrite_ip' => '198.51.100.44']);

        $rejectedProcId = DB::table('processors')->insertGetId([
            'device_id' => $rejectedDev->device_id,
            'processor_oid' => '.1.3.6.1.2.1.25.3.3.1.2.1',
            'processor_index' => '1',
            'processor_type' => 'hr',
            'processor_usage' => 20,
            'processor_descr' => 'CPU 0',
            'processor_precision' => 1,
        ]);
        $acceptedProcId = DB::table('processors')->insertGetId([
            'device_id' => $acceptedDev->device_id,
            'processor_oid' => '.1.3.6.1.2.1.25.3.3.1.2.1',
            'processor_index' => '1',
            'processor_type' => 'hr',
            'processor_usage' => 15,
            'processor_descr' => 'CPU 0',
            'processor_precision' => 1,
        ]);

        $db = FastPollerDb::fromPdo(DB::connection()->getPdo());
        $sim = new class
        {
            public int $nowMs = 1_750_000_000_000;
            /** @var array<string, string> */
            public array $store = [];
            /** @var array<string, array{ts?:string, fail_ts?:string}> */
            public array $redisHashes = [];
        };
        Sinks::setTestLeaseHandler(
            static fn (Config $c, array $groups, string $token, int $ttl, bool $renew): array => Sinks::evaluateGroupLeaseInMemory($sim->store, $groups, $token, $ttl * 1000, $sim->nowMs, $renew),
            static function (Config $c, array $groups, string $token) use ($sim): void {
                Sinks::releaseGroupLeaseInMemory($sim->store, $token);
            },
        );
        FastPoller::setTestReaders(
            static fn (string $key, string $field): ?string => $sim->redisHashes[$key][$field] ?? null,
        );

        $cfg = Config::fromToml(
            "[general]\npoller_groups = [{$group}]\nrequire_lease = true\n"
            . "[polling]\nsnmp_interval_secs = 60\n"
            . "[database]\nwrite_back_enabled = true\n"
            . "[redis]\nenabled = true\n"
            . "[rrdcached]\nenabled = true\n"
        );
        $state = ['lease_token' => 'mixedWorker'];

        // Warm up worker to allocate durable generation N for this group
        $warm = FastPollerRunner::executeCycle($cfg, $state, [
            'allocate_fence' => $db->allocateDurableFenceEpoch(...),
            'load_inventory' => static fn (): array => [],
            'poll_all' => static fn (): array => ['ok_devices' => 0, 'partial_devices' => 0, 'err_devices' => 0, 'attempted_devices' => 0, 'skipped_devices' => 0, 'succeeded_modules' => 0, 'snmp_packets' => 0, 'snmp_retries' => 0, 'redis_states' => [], 'ts' => 1_750_000_000],
        ]);
        $this->assertTrue($warm['ok']);
        $workerEpoch = $warm['fence_epoch'];

        // Seed higher device-level fence on ONLY $rejectedDev (so SQL rejects it while accepting $acceptedDev & unchanged port)
        $ts = 1_750_000_100;
        DB::table('devices_attribs')->insert([
            'device_id' => $rejectedDev->device_id,
            'attrib_type' => 'fast_poller_fence',
            'attrib_value' => ($workerEpoch + 5) . ':' . ($ts - 10) . ":{$group}",
        ]);
        // Pre-seed an older skip marker on $rejectedDev so we verify it is cleared to restore PHP fallback,
        // plus a recent ports_php_sync baseline on $unchangedPortDev.
        $sim->redisHashes["librenms:fastpoller:device:{$rejectedDev->device_id}:processors"] = ['ts' => (string) ($ts - 30)];
        $sim->redisHashes["librenms:fastpoller:device:{$unchangedPortDev->device_id}:ports_php_sync"] = ['ts' => (string) ($ts - 10)];

        $writeRedisSim = static function (Config $c, array $states) use ($sim): int {
            $written = 0;
            $map = ['ports_ok' => 'ports', 'procs_ok' => 'processors'];
            foreach ($states as $st) {
                $did = (int) $st['device_id'];
                $sTs = (int) $st['ts'];
                foreach ($map as $flag => $mod) {
                    if (! array_key_exists($flag, $st) || $st[$flag] === null) {
                        continue;
                    }
                    $k = "librenms:fastpoller:device:{$did}:{$mod}";
                    $cur = (int) ($sim->redisHashes[$k]['ts'] ?? 0);
                    $curFail = (int) ($sim->redisHashes[$k]['fail_ts'] ?? 0);
                    if ($st[$flag] === true) {
                        if ($sTs > $curFail && $sTs >= $cur) {
                            $sim->redisHashes[$k]['ts'] = (string) $sTs;
                            $written++;
                        }
                    } elseif ($sTs >= $cur) {
                        unset($sim->redisHashes[$k]['ts']);
                        if ($sTs > $curFail) {
                            $sim->redisHashes[$k]['fail_ts'] = (string) $sTs;
                        }
                    }
                }
            }

            return $written;
        };

        $res = FastPollerRunner::executeCycle($cfg, $state, [
            'allocate_fence' => $db->allocateDurableFenceEpoch(...),
            'verify_fences' => $db->verifyDeviceFences(...),
            'load_inventory' => static fn (): array => [
                $rejectedDev->device_id => ['device_id' => $rejectedDev->device_id, 'ports' => [], 'sensors' => []],
                $acceptedDev->device_id => ['device_id' => $acceptedDev->device_id, 'ports' => [], 'sensors' => []],
                $unchangedPortDev->device_id => ['device_id' => $unchangedPortDev->device_id, 'ports' => [], 'sensors' => []],
            ],
            'poll_all' => static fn (): array => [
                'ok_devices' => 3,
                'partial_devices' => 0,
                'err_devices' => 0,
                'attempted_devices' => 3,
                'skipped_devices' => 0,
                'succeeded_modules' => 3,
                'ports_polled' => 1,
                'processors_polled' => 2,
                'mempools_polled' => 0,
                'snmp_packets' => 3,
                'snmp_retries' => 0,
                'port_updates' => [], // unchanged port metadata -> legitimately 0 SQL port rows
                'port_counters' => [],
                'proc_updates' => [
                    ['device_id' => $rejectedDev->device_id, 'id' => $rejectedProcId, 'usage' => 85],
                    ['device_id' => $acceptedDev->device_id, 'id' => $acceptedProcId, 'usage' => 72],
                ],
                'mem_updates' => [],
                'rrd_items' => [
                    ['line' => "UPDATE d1/cpu.rrd {$ts}:85", 'device_id' => $rejectedDev->device_id, 'module' => 'processors'],
                    ['line' => "UPDATE d2/cpu.rrd {$ts}:72", 'device_id' => $acceptedDev->device_id, 'module' => 'processors'],
                    ['line' => "UPDATE d3/p1.rrd {$ts}:1:2:U:U:U:U:U:U:U:U:U:U:U:U:U", 'device_id' => $unchangedPortDev->device_id, 'module' => 'ports'],
                ],
                'tsdb_lines' => [],
                'redis_states' => [
                    ['device_id' => $rejectedDev->device_id, 'ts' => $ts, 'procs_ok' => true],
                    ['device_id' => $acceptedDev->device_id, 'ts' => $ts, 'procs_ok' => true],
                    ['device_id' => $unchangedPortDev->device_id, 'ts' => $ts, 'ports_ok' => true],
                ],
                'ts' => $ts,
            ],
            'write_rrd' => static fn (): array => ['written' => 3, 'failed_modules' => [], 'unattributed_errors' => 0],
            'flush_db' => $db->flushBatchedUpdates(...),
            'write_redis' => $writeRedisSim,
        ]);

        // Cycle is flagged degraded with exact rejection count = 1
        $this->assertFalse($res['ok']);
        $this->assertSame(1, $res['sql_rejected']);
        $this->assertSame(1, $res['db_written']);

        // Accepted CPU device updated in SQL AND received fresh Redis skip marker
        $this->assertSame(72, (int) DB::table('processors')->where('processor_id', $acceptedProcId)->value('processor_usage'));
        $this->assertTrue(FastPoller::shouldSkipPhpProcessors($acceptedDev->device_id, $ts + 5));

        // Rejected CPU device left untouched in SQL AND fell back to standard PHP polling (no fresh marker)
        $this->assertSame(20, (int) DB::table('processors')->where('processor_id', $rejectedProcId)->value('processor_usage'));
        $this->assertFalse(FastPoller::shouldSkipPhpProcessors($rejectedDev->device_id, $ts + 5));

        // Unchanged port device (0 SQL updates) remained eligible for fresh Redis skip marker
        $this->assertTrue(FastPoller::shouldSkipPhpPorts($unchangedPortDev->device_id, $ts + 5, [
            'device_id' => $unchangedPortDev->device_id,
            'os' => 'generic',
            'hardware' => 'SwitchX',
        ]));

        // Timestamp guard: if another writer already published a NEWER Redis timestamp on $rejectedDev,
        // a delayed rejection at $ts MUST preserve that newer marker.
        $sim->redisHashes["librenms:fastpoller:device:{$rejectedDev->device_id}:processors"] = ['ts' => (string) ($ts + 30)];
        $resNewerGuard = FastPollerRunner::executeCycle($cfg, $state, [
            'allocate_fence' => $db->allocateDurableFenceEpoch(...),
            'verify_fences' => $db->verifyDeviceFences(...),
            'load_inventory' => static fn (): array => [$rejectedDev->device_id => ['device_id' => $rejectedDev->device_id, 'ports' => [], 'sensors' => []]],
            'poll_all' => static fn (): array => [
                'ok_devices' => 1, 'partial_devices' => 0, 'err_devices' => 0, 'attempted_devices' => 1, 'skipped_devices' => 0, 'succeeded_modules' => 1,
                'ports_polled' => 0, 'processors_polled' => 1, 'mempools_polled' => 0, 'snmp_packets' => 1, 'snmp_retries' => 0,
                'port_updates' => [], 'port_counters' => [],
                'proc_updates' => [['device_id' => $rejectedDev->device_id, 'id' => $rejectedProcId, 'usage' => 91]],
                'mem_updates' => [],
                'rrd_items' => [['line' => "UPDATE d1/cpu.rrd {$ts}:91", 'device_id' => $rejectedDev->device_id, 'module' => 'processors']],
                'tsdb_lines' => [],
                'redis_states' => [['device_id' => $rejectedDev->device_id, 'ts' => $ts, 'procs_ok' => true]],
                'ts' => $ts,
            ],
            'write_rrd' => static fn (): array => ['written' => 1, 'failed_modules' => [], 'unattributed_errors' => 0],
            'flush_db' => $db->flushBatchedUpdates(...),
            'write_redis' => $writeRedisSim,
        ]);
        $this->assertFalse($resNewerGuard['ok']);
        $this->assertSame(['ts' => (string) ($ts + 30)], $sim->redisHashes["librenms:fastpoller:device:{$rejectedDev->device_id}:processors"]);
    }

    public function testPortRateFlushChecksPerPortSampleTimestampInBothDirections(): void
    {
        $devA = Device::factory()->create(['os' => 'generic', 'disabled' => 0, 'poller_group' => 909, 'overwrite_ip' => '198.51.100.45']);
        $devB = Device::factory()->create(['os' => 'generic', 'disabled' => 0, 'poller_group' => 909, 'overwrite_ip' => '198.51.100.46']);

        $portA = Port::factory()->create([
            'device_id' => $devA->device_id,
            'ifIndex' => 1,
            'ifName' => 'Gi1/0/1',
            'poll_time' => 1_750_000_040,
            'ifInOctets_rate' => 4000,
            'ifOutOctets_rate' => 4500,
            'deleted' => 0,
            'disabled' => 0,
        ]);
        $portB = Port::factory()->create([
            'device_id' => $devB->device_id,
            'ifIndex' => 1,
            'ifName' => 'Gi1/0/2',
            'poll_time' => 1_750_000_040,
            'ifInOctets_rate' => 4100,
            'ifOutOctets_rate' => 4600,
            'deleted' => 0,
            'disabled' => 0,
        ]);

        $db = FastPollerDb::fromPdo(DB::connection()->getPdo());

        // Single batch with cycle-end time 80: portA sample is from second 10 (< stored poll_time 40 -> reject),
        // while portB sample is from second 60 (> stored poll_time 40 -> accept).
        $res = $db->flushPortRateUpdatesDetailed(
            [
                ['device_id' => $devA->device_id, 'port_id' => $portA->port_id, 'sample_ts' => 1_750_000_010, 'in_oct_rate' => 100, 'out_oct_rate' => 150, 'in_pkt_rate' => 1, 'out_pkt_rate' => 2, 'in_err_rate' => 0, 'out_err_rate' => 0],
                ['device_id' => $devB->device_id, 'port_id' => $portB->port_id, 'sample_ts' => 1_750_000_060, 'in_oct_rate' => 6000, 'out_oct_rate' => 6500, 'in_pkt_rate' => 60, 'out_pkt_rate' => 65, 'in_err_rate' => 0, 'out_err_rate' => 0],
            ],
            100,
            fenceEpoch: 1,
            sampleTs: 1_750_000_080,
            leasedGroups: [909],
        );

        $this->assertSame(1, $res['written']);
        $this->assertSame(['stale_poll_time'], array_values($res['rejected_modules']));
        $this->assertSame('stale_poll_time', $res['rejected_modules']["{$devA->device_id}:ports"] ?? null);

        // Newer standard reading on portA survived; newer sidecar reading on portB applied without mutating poll_time
        $rowA = DB::table('ports')->where('port_id', $portA->port_id)->first();
        $rowB = DB::table('ports')->where('port_id', $portB->port_id)->first();
        $this->assertSame(4000, (int) $rowA->ifInOctets_rate);
        $this->assertSame(4500, (int) $rowA->ifOutOctets_rate);
        $this->assertSame(6000, (int) $rowB->ifInOctets_rate);
        $this->assertSame(6500, (int) $rowB->ifOutOctets_rate);
        $this->assertSame(1_750_000_040, (int) $rowB->poll_time);

        // Direction 1: older delayed sidecar sample (ts=50) cannot overwrite accepted sidecar rates from ts=60
        $olderSidecar = $db->flushPortRateUpdatesDetailed(
            [['device_id' => $devB->device_id, 'port_id' => $portB->port_id, 'sample_ts' => 1_750_000_050, 'in_oct_rate' => 500, 'out_oct_rate' => 550, 'in_pkt_rate' => 5, 'out_pkt_rate' => 5, 'in_err_rate' => 0, 'out_err_rate' => 0]],
            100,
            fenceEpoch: 1,
            sampleTs: 1_750_000_090,
            leasedGroups: [909],
        );
        $this->assertSame(0, $olderSidecar['written']);
        $this->assertSame('fence', $olderSidecar['rejected_modules']["{$devB->device_id}:ports"] ?? null);
        $this->assertSame(6000, (int) DB::table('ports')->where('port_id', $portB->port_id)->value('ifInOctets_rate'));

        // Direction 2: standard PHP poll advances portB to poll_time=70; delayed sidecar sample from ts=60 cannot overwrite it
        DB::table('ports')->where('port_id', $portB->port_id)->update([
            'poll_time' => 1_750_000_070,
            'ifInOctets_rate' => 7000,
            'ifOutOctets_rate' => 7500,
        ]);
        $delayedAfterStd = $db->flushPortRateUpdatesDetailed(
            [['device_id' => $devB->device_id, 'port_id' => $portB->port_id, 'sample_ts' => 1_750_000_060, 'in_oct_rate' => 6000, 'out_oct_rate' => 6500, 'in_pkt_rate' => 60, 'out_pkt_rate' => 65, 'in_err_rate' => 0, 'out_err_rate' => 0]],
            100,
            fenceEpoch: 1,
            sampleTs: 1_750_000_095,
            leasedGroups: [909],
        );
        $this->assertSame(0, $delayedAfterStd['written']);
        $this->assertSame('stale_poll_time', $delayedAfterStd['rejected_modules']["{$devB->device_id}:ports"] ?? null);
        $this->assertSame(7000, (int) DB::table('ports')->where('port_id', $portB->port_id)->value('ifInOctets_rate'));
        $this->assertSame(7500, (int) DB::table('ports')->where('port_id', $portB->port_id)->value('ifOutOctets_rate'));

        // Same-cycle consistency: when a fast device finishes at devTs=100 (writing both processors via flush_db
        // and port rates via flush_rates) while the cycle ends later at cycleTs=108, flush_db MUST stamp the device's
        // fence with devTs=100 so flush_rates immediately afterward in the same cycle is accepted (sql_rejected=0).
        $sameCycleDev = Device::factory()->create(['os' => 'generic', 'disabled' => 0, 'poller_group' => 911, 'overwrite_ip' => '198.51.100.47']);
        $sameCyclePort = Port::factory()->create([
            'device_id' => $sameCycleDev->device_id,
            'ifIndex' => 1,
            'ifName' => 'Gi1/0/1',
            'poll_time' => 1_750_000_050,
            'ifSpeed' => 1_000_000_000,
            'ifInOctets_rate' => 0,
            'ifOutOctets_rate' => 0,
            'deleted' => 0,
            'disabled' => 0,
        ]);
        $sameCycleProcId = DB::table('processors')->insertGetId([
            'device_id' => $sameCycleDev->device_id,
            'processor_oid' => '.1.3.6.1.2.1.25.3.3.1.2.1',
            'processor_index' => '1',
            'processor_type' => 'hr',
            'processor_usage' => 10,
            'processor_descr' => 'CPU 0',
            'processor_precision' => 1,
        ]);

        $sim = new class
        {
            public int $nowMs = 1_750_000_000_000;
            /** @var array<string, string> */
            public array $store = [];
        };
        Sinks::setTestLeaseHandler(
            static fn (Config $c, array $groups, string $token, int $ttl, bool $renew): array => Sinks::evaluateGroupLeaseInMemory($sim->store, $groups, $token, $ttl * 1000, $sim->nowMs, $renew),
            static function (Config $c, array $groups, string $token) use ($sim): void {
                Sinks::releaseGroupLeaseInMemory($sim->store, $token);
            },
        );
        $rateCfg = Config::fromToml(
            "[general]\npoller_groups = [911]\nrequire_lease = true\n"
            . "[polling]\nsnmp_interval_secs = 60\n"
            . "[database]\nwrite_back_enabled = true\nrate_flush_interval_secs = 0\n"
            . "[redis]\nenabled = true\n"
            . "[rrdcached]\nenabled = true\n"
        );
        $state = [
            'lease_token' => 'sameCycleRateWorker',
            'prev_port_counters' => [
                $sameCyclePort->port_id => [
                    'device_id' => $sameCycleDev->device_id,
                    'port_id' => $sameCyclePort->port_id,
                    'ts' => 1_750_000_040,
                    'ifSpeed' => 1_000_000_000,
                    'in_oct' => '100000',
                    'out_oct' => '200000',
                    'in_oct_bits' => 64,
                    'out_oct_bits' => 64,
                    'in_pkt' => '1000',
                    'out_pkt' => '2000',
                    'in_pkt_bits' => 64,
                    'out_pkt_bits' => 64,
                    'in_err' => '0',
                    'out_err' => '0',
                ],
            ],
        ];
        $devSampleTs = 1_750_000_100;
        $cycleEndTs = 1_750_000_108;
        $cycleRes = FastPollerRunner::executeCycle($rateCfg, $state, [
            'allocate_fence' => $db->allocateDurableFenceEpoch(...),
            'verify_fences' => $db->verifyDeviceFences(...),
            'load_inventory' => static fn (): array => [
                $sameCycleDev->device_id => [
                    'device_id' => $sameCycleDev->device_id,
                    'ports' => [['port_id' => $sameCyclePort->port_id, 'ifSpeed' => 1_000_000_000]],
                    'sensors' => [],
                ],
            ],
            'poll_all' => static fn (): array => [
                'ok_devices' => 1, 'partial_devices' => 0, 'err_devices' => 0, 'attempted_devices' => 1, 'skipped_devices' => 0, 'succeeded_modules' => 2,
                'ports_polled' => 1, 'processors_polled' => 1, 'mempools_polled' => 0, 'snmp_packets' => 2, 'snmp_retries' => 0,
                'port_updates' => [],
                'port_counters' => [[
                    'device_id' => $sameCycleDev->device_id,
                    'port_id' => $sameCyclePort->port_id,
                    'ts' => $devSampleTs,
                    'ifSpeed' => 1_000_000_000,
                    'oper_status' => 'up',
                    'in_oct' => '700000',
                    'out_oct' => '1400000',
                    'in_oct_bits' => 64,
                    'out_oct_bits' => 64,
                    'in_pkt' => '7000',
                    'out_pkt' => '14000',
                    'in_pkt_bits' => 64,
                    'out_pkt_bits' => 64,
                    'in_err' => '0',
                    'out_err' => '0',
                ]],
                'proc_updates' => [['device_id' => $sameCycleDev->device_id, 'id' => $sameCycleProcId, 'usage' => 42]],
                'mem_updates' => [],
                'rrd_items' => [
                    ['line' => "UPDATE d/p.rrd {$devSampleTs}:700000:1400000:U:U:U:U:U:U:U:U:U:U:U:U:U", 'device_id' => $sameCycleDev->device_id, 'module' => 'ports'],
                    ['line' => "UPDATE d/cpu.rrd {$devSampleTs}:42", 'device_id' => $sameCycleDev->device_id, 'module' => 'processors'],
                ],
                'tsdb_lines' => [],
                'redis_states' => [['device_id' => $sameCycleDev->device_id, 'ts' => $devSampleTs, 'ports_ok' => true, 'procs_ok' => true]],
                'ts' => $cycleEndTs,
            ],
            'write_rrd' => static fn (): array => ['written' => 2, 'failed_modules' => [], 'unattributed_errors' => 0],
            'flush_db' => $db->flushBatchedUpdates(...),
            'flush_rates' => $db->flushPortRateUpdates(...),
            'write_redis' => static fn (Config $c, array $states): int => count(array_filter($states, static fn (array $s): bool => ($s['ports_ok'] ?? false) === true && ($s['procs_ok'] ?? false) === true)),
        ]);

        $this->assertTrue($cycleRes['ok']);
        $this->assertSame(0, $cycleRes['sql_rejected']);
        $this->assertSame(2, $cycleRes['db_written']);
        $this->assertSame(1, $cycleRes['redis_written']);
        $this->assertSame(42, (int) DB::table('processors')->where('processor_id', $sameCycleProcId)->value('processor_usage'));
        $this->assertSame(10000, (int) DB::table('ports')->where('port_id', $sameCyclePort->port_id)->value('ifInOctets_rate'));
        $this->assertSame(20000, (int) DB::table('ports')->where('port_id', $sameCyclePort->port_id)->value('ifOutOctets_rate'));
        $this->assertSame("{$cycleRes['fence_epoch']}:{$devSampleTs}:911", DB::table('devices_attribs')->where('device_id', $sameCycleDev->device_id)->where('attrib_type', 'fast_poller_fence')->value('attrib_value'));
    }

    public function testFailedAttribsSnmpV3DeviceSendsZeroDatagramsAndZeroRetries(): void
    {
        $udpServer = stream_socket_server('udp://127.0.0.1:0', $errno, $errstr, STREAM_SERVER_BIND);
        $this->assertIsResource($udpServer, "Failed to bind local UDP loopback listener: {$errstr}");
        stream_set_blocking($udpServer, false);
        $sockName = stream_socket_get_name($udpServer, false);
        $this->assertIsString($sockName);
        $colonPos = strrpos($sockName, ':');
        $this->assertIsInt($colonPos);
        $udpPort = (int) substr($sockName, $colonPos + 1);
        $this->assertGreaterThan(0, $udpPort);

        try {
            $group = 910;
            $device = Device::factory()->create([
                'os' => 'generic',
                'disabled' => 0,
                'poller_group' => $group,
                'overwrite_ip' => '127.0.0.1',
            ]);
            $secret = Secret::create([
                'secret_type' => SecretType::SnmpV3,
                'description' => 'fp-v3-loopback-test',
                'data' => [
                    'authname' => 'fpv3user',
                    'authlevel' => 'authPriv',
                    'authalgo' => 'SHA-256',
                    'authpass' => 'authpass1234',
                    'cryptoalgo' => 'AES',
                    'cryptopass' => 'privpass1234',
                ],
            ]);
            DevicePollingMethod::updateOrCreate(
                ['device_id' => $device->device_id, 'method_type' => PollingMethodType::Snmp],
                [
                    'enabled' => true,
                    'secret_id' => $secret->id,
                    'settings' => ['version' => 'v3', 'transport' => 'udp', 'port' => $udpPort],
                ]
            );
            Port::factory()->create([
                'device_id' => $device->device_id,
                'ifIndex' => 1,
                'ifName' => 'Gi1/0/1',
                'deleted' => 0,
                'disabled' => 0,
            ]);
            DB::table('processors')->insert([
                'device_id' => $device->device_id,
                'processor_oid' => '.1.3.6.1.2.1.25.3.3.1.2.1',
                'processor_index' => '1',
                'processor_type' => 'hr',
                'processor_usage' => 15,
                'processor_descr' => 'CPU 0',
                'processor_precision' => 1,
            ]);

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

            $failingDb = FastPollerDb::fromPdo($failingPdo, (string) config('app.key'));
            $inv = $failingDb->loadInventory([$group]);
            $this->assertArrayHasKey($device->device_id, $inv);
            $devInv = $inv[$device->device_id];
            $this->assertSame(3, $devInv['version']);
            $this->assertIsArray($devInv['v3']);
            $this->assertSame('fpv3user', $devInv['v3']['username']);
            $this->assertSame($udpPort, $devInv['port']);
            $this->assertFalse($devInv['ports_eligible']);
            $this->assertFalse($devInv['processors_complete']);
            $this->assertFalse($devInv['mempools_complete']);
            $this->assertFalse($devInv['sensors_complete']);
            $this->assertFalse($devInv['storage_complete']);
            $this->assertFalse($devInv['bgp_complete']);

            // Fresh poller instance with empty v3 engine cache MUST NOT send SNMPv3 discovery packets
            $pollRes = new AsyncSnmpPoller()->pollAll(
                $inv,
                Config::fromToml(
                    "[polling]\npoll_ports = true\npoll_processors = true\npoll_mempools = true\n"
                    . "poll_sensors = true\npoll_storage = true\npoll_bgp = true\nmin_timeout_ms = 200\nmax_retries = 2\n"
                )
            );

            $read = [$udpServer];
            $write = null;
            $except = null;
            $receivedDatagrams = 0;
            if (stream_select($read, $write, $except, 0, 50_000) > 0) {
                while (($pkt = stream_socket_recvfrom($udpServer, 65535, 0, $peer)) !== false && $pkt !== '') {
                    $receivedDatagrams++;
                }
            }

            $this->assertSame(0, $receivedDatagrams, 'Excluded SNMPv3 device must not receive any UDP datagrams (including v3 discovery)');
            $this->assertSame(0, $pollRes['snmp_packets']);
            $this->assertSame(0, $pollRes['snmp_retries']);
            $this->assertSame(1, $pollRes['skipped_devices']);
            $this->assertSame(0, $pollRes['attempted_devices']);
            $st = $pollRes['redis_states'][0] ?? [];
            $this->assertFalse($st['ports_ok'] ?? null);
            $this->assertFalse($st['procs_ok'] ?? null);
            $this->assertFalse($st['mems_ok'] ?? null);
            $this->assertFalse($st['sensors_ok'] ?? null);
            $this->assertFalse($st['storage_ok'] ?? null);
            $this->assertFalse($st['bgp_ok'] ?? null);
        } finally {
            fclose($udpServer);
        }
    }
}
