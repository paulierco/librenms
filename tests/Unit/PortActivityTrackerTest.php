<?php

declare(strict_types=1);

namespace LibreNMS\Tests\Unit;

use Illuminate\Database\Schema\Blueprint;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Schema;
use LibreNMS\Tests\TestCase;
use LibreNMS\Util\PortActivityTracker;

final class PortActivityTrackerTest extends TestCase
{
    public function test_mac_normalization(): void
    {
        $this->assertSame('aa:bb:cc:dd:ee:ff', PortActivityTracker::normalizeMac('AA-BB-CC-DD-EE-FF'));
        $this->assertSame('aa:bb:cc:dd:ee:ff', PortActivityTracker::normalizeMac('aabb.ccdd.eeff'));
        $this->assertSame('00:11:22:33:44:55', PortActivityTracker::normalizeMac('00:11:22:33:44:55'));
        $this->assertSame('00:0a:1f:02:03:04', PortActivityTracker::normalizeMac('0:a:1f:2:3:4'));
        $this->assertSame('', PortActivityTracker::normalizeMac('invalid'));
        // Hostnames that coincidentally contain 12 hex characters must NOT be misclassified as MACs
        $this->assertSame('', PortActivityTracker::normalizeMac('edge-sw-cafe-01'));
        $this->assertSame('', PortActivityTracker::normalizeMac('dead-beef-01-prod'));
        $this->assertSame('text', PortActivityTracker::classifySearchQuery('edge-sw-cafe-01'));
    }

    public function test_change_only_port_activity_suppresses_steady_state_writes(): void
    {
        $existing = [
            10 => [
                'last_oper_status' => 'up',
                'last_up_at' => 1000,
                'last_traffic_at' => 1000,
                'state_changes' => 2,
                'updated_at' => 1000,
            ],
            11 => [
                'last_oper_status' => 'down',
                'last_up_at' => 500,
                'last_traffic_at' => 500,
                'state_changes' => 1,
                'updated_at' => 1000,
            ],
        ];

        // Steady state after 300s (< 3600s refresh interval): 0 writes!
        $delta = PortActivityTracker::computeActivityDelta([
            ['port_id' => 10, 'device_id' => 1, 'oper_status' => 'up', 'has_traffic' => true],
            ['port_id' => 11, 'device_id' => 1, 'oper_status' => 'down', 'has_traffic' => false],
        ], $existing, 1300, 3600);

        $this->assertSame([], $delta);

        // Status flip on port 11 (down -> up): emits 1 upsert with incremented state_changes
        $flip = PortActivityTracker::computeActivityDelta([
            ['port_id' => 10, 'device_id' => 1, 'oper_status' => 'up', 'has_traffic' => true],
            ['port_id' => 11, 'device_id' => 1, 'oper_status' => 'up', 'has_traffic' => false],
        ], $existing, 1300, 3600);

        $this->assertCount(1, $flip);
        $this->assertSame(11, $flip[0]['port_id']);
        $this->assertSame('up', $flip[0]['last_oper_status']);
        $this->assertSame(1300, $flip[0]['last_up_at']);
        $this->assertSame(500, $flip[0]['last_traffic_at']);
        $this->assertSame(2, $flip[0]['state_changes']);
    }

    public function test_delta_mac_history_tracks_insert_close_and_touch(): void
    {
        $active = [
            ['id' => 1, 'device_id' => 5, 'port_id' => 100, 'mac_address' => 'aa:bb:cc:dd:ee:01', 'vlan_id' => 10, 'last_seen_at' => 1000],
            ['id' => 2, 'device_id' => 5, 'port_id' => 101, 'mac_address' => 'aa:bb:cc:dd:ee:02', 'vlan_id' => 10, 'last_seen_at' => 1000],
        ];

        // MAC 01 stays on port 100 (aged 4000s -> touch), MAC 02 moved from port 101 to port 102 (close id=2, insert new)
        $res = PortActivityTracker::computeMacDelta([
            ['device_id' => 5, 'port_id' => 100, 'mac_address' => 'AA-BB-CC-DD-EE-01', 'vlan_id' => 10],
            ['device_id' => 5, 'port_id' => 102, 'mac_address' => 'aabb.ccdd.ee02', 'vlan_id' => 10],
        ], $active, 5000, 3600);

        $this->assertSame([2], $res['close']);
        $this->assertSame([1], $res['touch']);
        $this->assertCount(1, $res['insert']);
        $this->assertSame('aa:bb:cc:dd:ee:02', $res['insert'][0]['mac_address']);
        $this->assertSame(102, $res['insert'][0]['port_id']);

        // Unresolved MAC in an incomplete bridge walk must NOT falsely close its active interval
        $incomplete = PortActivityTracker::computeMacDelta(
            [],
            $active,
            5000,
            3600,
            ['aabbccddeeff', 'aa:bb:cc:dd:ee:01']
        );
        $this->assertSame([2], $incomplete['close']);
    }

    public function test_activity_tracks_first_seen_at_and_mac_delta_deduplicates_observed(): void
    {
        // Brand-new down port sets first_seen_at = nowTs
        $init = PortActivityTracker::computeActivityDelta([
            ['port_id' => 77, 'device_id' => 2, 'oper_status' => 'down', 'has_traffic' => false],
        ], [], 2000, 3600);
        $this->assertCount(1, $init);
        $this->assertSame(2000, $init[0]['first_seen_at']);
        $this->assertNull($init[0]['last_up_at']);

        // Duplicate observed MAC entries in the same poll must produce only 1 insert and 1 touch
        $active = [
            ['id' => 10, 'device_id' => 2, 'port_id' => 77, 'mac_address' => '11:22:33:44:55:66', 'vlan_id' => 1, 'last_seen_at' => 1000],
        ];
        $res = PortActivityTracker::computeMacDelta([
            ['device_id' => 2, 'port_id' => 77, 'mac_address' => '11:22:33:44:55:66', 'vlan_id' => 1],
            ['device_id' => 2, 'port_id' => 77, 'mac_address' => '11-22-33-44-55-66', 'vlan_id' => 1],
            ['device_id' => 2, 'port_id' => 77, 'mac_address' => 'aa:bb:cc:dd:ee:ff', 'vlan_id' => 1],
            ['device_id' => 2, 'port_id' => 77, 'mac_address' => 'AABB.CCDD.EEFF', 'vlan_id' => 1],
        ], $active, 5000, 3600);
        $this->assertSame([10], $res['touch']);
        $this->assertCount(1, $res['insert']);
        $this->assertSame([], $res['close']);

        // VLAN-scoped unresolved MAC suppresses closure only in that VLAN, and duplicate active rows self-heal
        $dupActive = [
            ['id' => 20, 'device_id' => 2, 'port_id' => 77, 'mac_address' => 'aa:bb:cc:dd:ee:01', 'vlan_id' => 10, 'last_seen_at' => 1000],
            ['id' => 21, 'device_id' => 2, 'port_id' => 77, 'mac_address' => 'aa:bb:cc:dd:ee:01', 'vlan_id' => 10, 'last_seen_at' => 1500],
            ['id' => 22, 'device_id' => 2, 'port_id' => 77, 'mac_address' => 'aa:bb:cc:dd:ee:01', 'vlan_id' => 20, 'last_seen_at' => 1500],
        ];
        $scoped = PortActivityTracker::computeMacDelta([], $dupActive, 5000, 3600, ['10:aa:bb:cc:dd:ee:01']);
        // Older duplicate id=20 and VLAN-20 id=22 close; VLAN-10 newest id=21 is protected by '10:aa:bb:cc:dd:ee:01'
        $this->assertContains(20, $scoped['close']);
        $this->assertContains(22, $scoped['close']);
        $this->assertNotContains(21, $scoped['close']);
    }

    public function test_down_port_daily_observation_refresh_and_monitoring_gap_reset(): void
    {
        $existing = [
            50 => [
                'last_oper_status' => 'down',
                'first_seen_at' => 10_000,
                'last_up_at' => null,
                'last_traffic_at' => null,
                'state_changes' => 0,
                'updated_at' => 100_000,
            ],
        ];

        // Within 24h observation refresh window -> 0 writes (no steady-state churn)
        $withinDay = PortActivityTracker::computeActivityDelta([
            ['port_id' => 50, 'device_id' => 3, 'oper_status' => 'down', 'has_traffic' => false],
        ], $existing, 100_000 + 43_200, 3600);
        $this->assertSame([], $withinDay);

        // At 24h -> emits daily observation heartbeat while preserving original first_seen_at
        $daily = PortActivityTracker::computeActivityDelta([
            ['port_id' => 50, 'device_id' => 3, 'oper_status' => 'down', 'has_traffic' => false],
        ], $existing, 100_000 + PortActivityTracker::OBSERVATION_REFRESH_SECS, 3600);
        $this->assertCount(1, $daily);
        $this->assertSame(10_000, $daily[0]['first_seen_at']);
        $this->assertSame(100_000 + PortActivityTracker::OBSERVATION_REFRESH_SECS, $daily[0]['updated_at']);

        // After >48h monitoring gap -> restarts continuous inactivity window (first_seen_at = nowTs)
        $afterGapTs = 100_000 + PortActivityTracker::MAX_MONITORING_GAP_SECS + 3600;
        $afterGap = PortActivityTracker::computeActivityDelta([
            ['port_id' => 50, 'device_id' => 3, 'oper_status' => 'down', 'has_traffic' => false],
        ], $existing, $afterGapTs, 3600);
        $this->assertCount(1, $afterGap);
        $this->assertSame($afterGapTs, $afterGap[0]['first_seen_at']);
        $this->assertSame($afterGapTs, $afterGap[0]['updated_at']);

        // Missing/empty status defaults to 'unknown' rather than 'down'
        $blank = PortActivityTracker::computeActivityDelta([
            ['port_id' => 51, 'device_id' => 3, 'oper_status' => '', 'has_traffic' => false],
        ], [], 200_000, 3600);
        $this->assertCount(1, $blank);
        $this->assertSame('unknown', $blank[0]['last_oper_status']);
    }

    public function test_unused_ports_requires_online_device_fresh_observation_and_explicit_down_status(): void
    {
        $prevDefault = config('database.default');
        config([
            'database.connections.sqlite_port_activity_test' => [
                'driver' => 'sqlite',
                'database' => ':memory:',
                'prefix' => '',
            ],
            'database.default' => 'sqlite_port_activity_test',
        ]);
        DB::purge('sqlite_port_activity_test');
        PortActivityTracker::resetSchemaCache();

        try {
            Schema::create('devices', function (Blueprint $table): void {
                $table->integer('device_id')->primary();
                $table->string('hostname');
                $table->tinyInteger('disabled')->default(0);
                $table->tinyInteger('status')->default(1);
            });
            Schema::create('ports', function (Blueprint $table): void {
                $table->integer('port_id')->primary();
                $table->integer('device_id');
                $table->string('ifName');
                $table->string('ifAlias')->default('');
                $table->string('ifAdminStatus')->nullable();
                $table->string('ifOperStatus')->nullable();
                $table->tinyInteger('deleted')->default(0);
                $table->tinyInteger('disabled')->default(0);
            });
            Schema::create('port_activity', function (Blueprint $table): void {
                $table->integer('port_id')->primary();
                $table->integer('device_id');
                $table->string('last_oper_status');
                $table->integer('first_seen_at');
                $table->integer('last_up_at')->nullable();
                $table->integer('last_traffic_at')->nullable();
                $table->integer('state_changes')->default(0);
                $table->integer('updated_at');
            });

            $now = 1_750_000_000;
            $aged = $now - (120 * 86400);
            $fresh = $now - 3600;
            $stale = $now - (100 * 86400);

            DB::table('devices')->insert([
                ['device_id' => 1, 'hostname' => 'sw-online.example.test', 'disabled' => 0, 'status' => 1],
                ['device_id' => 2, 'hostname' => 'sw-offline.example.test', 'disabled' => 0, 'status' => 0],
            ]);
            DB::table('ports')->insert([
                ['port_id' => 101, 'device_id' => 1, 'ifName' => 'Gi1/0/1', 'ifAlias' => 'Confirmed Down', 'ifAdminStatus' => 'up', 'ifOperStatus' => 'down', 'deleted' => 0, 'disabled' => 0],
                ['port_id' => 102, 'device_id' => 1, 'ifName' => 'Gi1/0/2', 'ifAlias' => 'Stale Obs', 'ifAdminStatus' => 'down', 'ifOperStatus' => 'down', 'deleted' => 0, 'disabled' => 0],
                ['port_id' => 103, 'device_id' => 2, 'ifName' => 'Gi1/0/3', 'ifAlias' => 'Offline Switch', 'ifAdminStatus' => 'up', 'ifOperStatus' => 'down', 'deleted' => 0, 'disabled' => 0],
                ['port_id' => 104, 'device_id' => 1, 'ifName' => 'Gi1/0/4', 'ifAlias' => 'Unknown Status', 'ifAdminStatus' => 'up', 'ifOperStatus' => 'unknown', 'deleted' => 0, 'disabled' => 0],
                ['port_id' => 105, 'device_id' => 1, 'ifName' => 'Gi1/0/5', 'ifAlias' => 'Null Status', 'ifAdminStatus' => 'up', 'ifOperStatus' => null, 'deleted' => 0, 'disabled' => 0],
                ['port_id' => 106, 'device_id' => 1, 'ifName' => 'Gi1/0/6', 'ifAlias' => 'Now Up', 'ifAdminStatus' => 'up', 'ifOperStatus' => 'up', 'deleted' => 0, 'disabled' => 0],
            ]);
            DB::table('port_activity')->insert([
                ['port_id' => 101, 'device_id' => 1, 'last_oper_status' => 'down', 'first_seen_at' => $aged, 'last_up_at' => null, 'last_traffic_at' => null, 'state_changes' => 0, 'updated_at' => $fresh],
                ['port_id' => 102, 'device_id' => 1, 'last_oper_status' => 'down', 'first_seen_at' => $aged, 'last_up_at' => null, 'last_traffic_at' => null, 'state_changes' => 0, 'updated_at' => $stale],
                ['port_id' => 103, 'device_id' => 2, 'last_oper_status' => 'down', 'first_seen_at' => $aged, 'last_up_at' => null, 'last_traffic_at' => null, 'state_changes' => 0, 'updated_at' => $fresh],
                ['port_id' => 104, 'device_id' => 1, 'last_oper_status' => 'unknown', 'first_seen_at' => $aged, 'last_up_at' => null, 'last_traffic_at' => null, 'state_changes' => 0, 'updated_at' => $fresh],
                ['port_id' => 105, 'device_id' => 1, 'last_oper_status' => 'down', 'first_seen_at' => $aged, 'last_up_at' => null, 'last_traffic_at' => null, 'state_changes' => 0, 'updated_at' => $fresh],
                ['port_id' => 106, 'device_id' => 1, 'last_oper_status' => 'down', 'first_seen_at' => $aged, 'last_up_at' => null, 'last_traffic_at' => null, 'state_changes' => 0, 'updated_at' => $fresh],
            ]);

            $unused = PortActivityTracker::unusedPorts(90, null, 200, null, $now);
            $this->assertCount(1, $unused);
            $this->assertSame(101, $unused[0]['port_id']);
            $this->assertSame('up', $unused[0]['ifAdminStatus']);
            $this->assertSame($fresh, $unused[0]['last_observed_at']);
            $this->assertSame(120, $unused[0]['unused_days']);

            $uncertain = PortActivityTracker::uncertainPorts(90, null, 200, null, $now);
            $reasonsByPort = [];
            foreach ($uncertain as $row) {
                $reasonsByPort[$row['port_id']] = $row['reason'];
            }
            $this->assertSame([
                102 => 'stale_observation',
                103 => 'device_offline',
                104 => 'unknown_status',
                105 => 'unknown_status',
            ], $reasonsByPort);
            $this->assertArrayNotHasKey(101, $reasonsByPort);
            $this->assertArrayNotHasKey(106, $reasonsByPort);
        } finally {
            DB::purge('sqlite_port_activity_test');
            config(['database.default' => $prevDefault]);
            PortActivityTracker::resetSchemaCache();
        }
    }

    public function test_compute_activity_delta_deduplicates_ports_and_resets_zero_first_seen_at(): void
    {
        // Duplicate brand-new port_id in the same batch must emit 1 merged row with incremented state_changes
        $dupNew = PortActivityTracker::computeActivityDelta([
            ['port_id' => 99, 'device_id' => 1, 'oper_status' => 'down', 'has_traffic' => false],
            ['port_id' => 99, 'device_id' => 1, 'oper_status' => 'up', 'has_traffic' => true],
        ], [], 5000, 3600);

        $this->assertCount(1, $dupNew);
        $this->assertSame(99, $dupNew[0]['port_id']);
        $this->assertSame('up', $dupNew[0]['last_oper_status']);
        $this->assertSame(5000, $dupNew[0]['first_seen_at']);
        $this->assertSame(5000, $dupNew[0]['last_up_at']);
        $this->assertSame(5000, $dupNew[0]['last_traffic_at']);
        $this->assertSame(1, $dupNew[0]['state_changes']);

        // Duplicate existing port_id flipping down -> up -> down emits 1 row with state_changes += 2
        // and first_seen_at = 0 must be reset to nowTs instead of staying 0 forever
        $existing = [
            42 => [
                'last_oper_status' => 'down',
                'first_seen_at' => 0,
                'last_up_at' => 9000,
                'last_traffic_at' => 8000,
                'state_changes' => 3,
                'updated_at' => 4000,
            ],
        ];
        $dupExisting = PortActivityTracker::computeActivityDelta([
            ['port_id' => 42, 'device_id' => 1, 'oper_status' => 'up', 'has_traffic' => true],
            ['port_id' => 42, 'device_id' => 1, 'oper_status' => 'down', 'has_traffic' => false],
        ], $existing, 6000, 3600);

        $this->assertCount(1, $dupExisting);
        $this->assertSame(6000, $dupExisting[0]['first_seen_at']);
        $this->assertSame('down', $dupExisting[0]['last_oper_status']);
        $this->assertSame(9000, $dupExisting[0]['last_up_at']);
        $this->assertSame(8000, $dupExisting[0]['last_traffic_at']);
        $this->assertSame(5, $dupExisting[0]['state_changes']);
    }

    public function test_flush_batch_activity_guards_monotonic_timestamps_and_deduplicates(): void
    {
        $prevDefault = config('database.default');
        config([
            'database.connections.sqlite_port_activity_tx_test' => [
                'driver' => 'sqlite',
                'database' => ':memory:',
                'prefix' => '',
            ],
            'database.default' => 'sqlite_port_activity_tx_test',
        ]);
        DB::purge('sqlite_port_activity_tx_test');
        PortActivityTracker::resetSchemaCache();

        try {
            Schema::create('port_activity', function (Blueprint $table): void {
                $table->integer('port_id')->primary();
                $table->integer('device_id');
                $table->string('last_oper_status');
                $table->integer('first_seen_at');
                $table->integer('last_up_at')->nullable();
                $table->integer('last_traffic_at')->nullable();
                $table->integer('state_changes')->default(0);
                $table->integer('updated_at');
            });
            Schema::create('mac_port_history', function (Blueprint $table): void {
                $table->increments('id');
                $table->integer('device_id');
                $table->integer('port_id');
                $table->string('mac_address', 17);
                $table->integer('vlan_id')->default(0);
                $table->integer('first_seen_at');
                $table->integer('last_seen_at');
                $table->boolean('active')->default(true);
            });

            DB::table('port_activity')->insert([
                'port_id' => 201,
                'device_id' => 1,
                'last_oper_status' => 'up',
                'first_seen_at' => 1000,
                'last_up_at' => 5000,
                'last_traffic_at' => 5000,
                'state_changes' => 1,
                'updated_at' => 5000,
            ]);

            // Stale observation (ts < updated_at) must not regress updated_at or flip newer status
            $staleWritten = PortActivityTracker::flushBatchActivity([
                ['port_id' => 201, 'device_id' => 1, 'oper_status' => 'down', 'has_traffic' => false],
            ], 4000, 3600);
            $this->assertSame(0, $staleWritten);
            $row = DB::table('port_activity')->where('port_id', 201)->first();
            $this->assertSame('up', $row->last_oper_status);
            $this->assertSame(5000, (int) $row->updated_at);

            // Duplicate new port_id in flushBatchActivity persists cleanly as 1 merged row
            $written = PortActivityTracker::flushBatchActivity([
                ['port_id' => 202, 'device_id' => 1, 'oper_status' => 'down', 'has_traffic' => false],
                ['port_id' => 202, 'device_id' => 1, 'oper_status' => 'up', 'has_traffic' => true],
            ], 6000, 3600);
            $this->assertSame(1, $written);
            $newRow = DB::table('port_activity')->where('port_id', 202)->first();
            $this->assertSame('up', $newRow->last_oper_status);
            $this->assertSame(1, (int) $newRow->state_changes);

            // recordMacObservations must not regress last_seen_at on touch
            DB::table('mac_port_history')->insert([
                'device_id' => 1,
                'port_id' => 201,
                'mac_address' => 'aa:bb:cc:dd:ee:01',
                'vlan_id' => 10,
                'first_seen_at' => 1000,
                'last_seen_at' => 8000,
                'active' => true,
            ]);
            PortActivityTracker::recordMacObservations(1, [
                ['device_id' => 1, 'port_id' => 201, 'mac_address' => 'aa:bb:cc:dd:ee:01', 'vlan_id' => 10],
            ], 2000, 3600);
            $macRow = DB::table('mac_port_history')->where('device_id', 1)->first();
            $this->assertSame(8000, (int) $macRow->last_seen_at);
            $this->assertTrue((bool) $macRow->active);
        } finally {
            DB::purge('sqlite_port_activity_tx_test');
            config(['database.default' => $prevDefault]);
            PortActivityTracker::resetSchemaCache();
        }
    }

    public function test_missing_table_cache_expires_after_ttl(): void
    {
        $prevDefault = config('database.default');
        config([
            'database.connections.sqlite_port_activity_ttl_test' => [
                'driver' => 'sqlite',
                'database' => ':memory:',
                'prefix' => '',
            ],
            'database.default' => 'sqlite_port_activity_ttl_test',
        ]);
        DB::purge('sqlite_port_activity_ttl_test');
        PortActivityTracker::resetSchemaCache();

        try {
            $this->assertSame([], PortActivityTracker::unusedPorts());

            Schema::create('devices', function (Blueprint $table): void {
                $table->integer('device_id')->primary();
                $table->string('hostname');
                $table->tinyInteger('disabled')->default(0);
                $table->tinyInteger('status')->default(1);
            });
            Schema::create('ports', function (Blueprint $table): void {
                $table->integer('port_id')->primary();
                $table->integer('device_id');
                $table->string('ifName');
                $table->string('ifAlias')->default('');
                $table->string('ifAdminStatus')->nullable();
                $table->string('ifOperStatus')->nullable();
                $table->tinyInteger('deleted')->default(0);
                $table->tinyInteger('disabled')->default(0);
            });
            Schema::create('port_activity', function (Blueprint $table): void {
                $table->integer('port_id')->primary();
                $table->integer('device_id');
                $table->string('last_oper_status');
                $table->integer('first_seen_at');
                $table->integer('last_up_at')->nullable();
                $table->integer('last_traffic_at')->nullable();
                $table->integer('state_changes')->default(0);
                $table->integer('updated_at');
            });

            $now = 1_750_000_000;
            DB::table('devices')->insert(['device_id' => 1, 'hostname' => 'sw1.example.test', 'disabled' => 0, 'status' => 1]);
            DB::table('ports')->insert(['port_id' => 1, 'device_id' => 1, 'ifName' => 'Gi1/0/1', 'ifAlias' => '', 'ifAdminStatus' => 'down', 'ifOperStatus' => 'down', 'deleted' => 0, 'disabled' => 0]);
            DB::table('port_activity')->insert(['port_id' => 1, 'device_id' => 1, 'last_oper_status' => 'down', 'first_seen_at' => $now - (120 * 86400), 'last_up_at' => null, 'last_traffic_at' => null, 'state_changes' => 0, 'updated_at' => $now - 60]);

            // Still within negative-cache TTL
            $this->assertSame([], PortActivityTracker::unusedPorts(90, null, 200, null, $now));

            // Simulate TTL expiry (> 60s elapsed) -> re-checks Schema::hasTable and discovers table
            $ref = new \ReflectionProperty(PortActivityTracker::class, 'missingTableCheckedAt');
            $ref->setValue(null, ['port_activity' => time() - 61]);

            $found = PortActivityTracker::unusedPorts(90, null, 200, null, $now);
            $this->assertCount(1, $found);
            $this->assertSame(1, $found[0]['port_id']);
        } finally {
            DB::purge('sqlite_port_activity_ttl_test');
            config(['database.default' => $prevDefault]);
            PortActivityTracker::resetSchemaCache();
        }
    }
}
