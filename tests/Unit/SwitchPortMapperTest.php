<?php

declare(strict_types=1);

namespace LibreNMS\Tests\Unit;

use Illuminate\Database\Schema\Blueprint;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Schema;
use LibreNMS\Tests\TestCase;
use LibreNMS\Util\PortActivityTracker;

final class SwitchPortMapperTest extends TestCase
{
    public function test_query_classification_for_ip_mac_and_text(): void
    {
        $this->assertSame('empty', PortActivityTracker::classifySearchQuery('   '));
        $this->assertSame('ip', PortActivityTracker::classifySearchQuery('192.0.2.42'));
        $this->assertSame('ip', PortActivityTracker::classifySearchQuery('2001:db8::1'));
        $this->assertSame('mac', PortActivityTracker::classifySearchQuery('aa:bb:cc:dd:ee:ff'));
        $this->assertSame('mac', PortActivityTracker::classifySearchQuery('aabb.ccdd.eeff'));
        $this->assertSame('mac', PortActivityTracker::classifySearchQuery('AA-BB-CC-DD-EE-FF'));
        $this->assertSame('text', PortActivityTracker::classifySearchQuery('switch0-1'));
        $this->assertSame('text', PortActivityTracker::classifySearchQuery('Gi1/0/24'));
    }

    public function test_empty_search_returns_empty_structure(): void
    {
        $res = PortActivityTracker::searchSwitchPorts('');
        $this->assertSame('empty', $res['query_type']);
        $this->assertSame([], $res['ports']);
        $this->assertSame([], $res['mac_history']);
    }

    public function test_search_filters_deleted_ports_before_limit_and_preserves_trunk_values_and_history_limit(): void
    {
        $prevDefault = config('database.default');
        config([
            'database.connections.sqlite_mapper_test' => [
                'driver' => 'sqlite',
                'database' => ':memory:',
                'prefix' => '',
            ],
            'database.default' => 'sqlite_mapper_test',
        ]);
        DB::purge('sqlite_mapper_test');
        PortActivityTracker::resetSchemaCache();

        try {
            Schema::create('devices', function (Blueprint $table): void {
                $table->integer('device_id')->primary();
                $table->string('hostname');
            });
            Schema::create('ports', function (Blueprint $table): void {
                $table->integer('port_id')->primary();
                $table->integer('device_id');
                $table->string('ifName');
                $table->string('ifAlias')->default('');
                $table->string('ifDescr')->default('');
                $table->string('ifOperStatus')->nullable();
                $table->bigInteger('ifSpeed')->default(0);
                $table->string('ifVlan')->nullable();
                $table->tinyInteger('deleted')->default(0);
            });
            Schema::create('ipv4_mac', function (Blueprint $table): void {
                $table->increments('id');
                $table->integer('port_id');
                $table->integer('device_id')->nullable();
                $table->string('mac_address', 32);
                $table->string('ipv4_address', 32);
            });
            Schema::create('ipv6_nd', function (Blueprint $table): void {
                $table->increments('id');
                $table->integer('port_id');
                $table->integer('device_id');
                $table->string('mac_address', 32);
                $table->string('ipv6_address', 128);
            });
            Schema::create('ports_fdb', function (Blueprint $table): void {
                $table->increments('ports_fdb_id');
                $table->integer('port_id');
                $table->integer('device_id');
                $table->string('mac_address', 32);
                $table->integer('vlan')->nullable();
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

            DB::table('devices')->insert(['device_id' => 1, 'hostname' => 'sw1.example.test']);
            DB::table('ports')->insert([
                ['port_id' => 10, 'device_id' => 1, 'ifName' => 'Gi1/0/10', 'ifAlias' => 'Deleted', 'ifDescr' => '', 'ifOperStatus' => 'down', 'ifSpeed' => 1_000_000_000, 'ifVlan' => '1', 'deleted' => 1],
                ['port_id' => 20, 'device_id' => 1, 'ifName' => 'Gi1/0/20', 'ifAlias' => 'Trunk', 'ifDescr' => '', 'ifOperStatus' => 'up', 'ifSpeed' => 10_000_000_000, 'ifVlan' => '1', 'deleted' => 0],
            ]);

            // Insert deleted-port rows FIRST so an unfiltered limit(1) would have dropped the live port
            DB::table('ipv4_mac')->insert([
                ['port_id' => 10, 'device_id' => 1, 'mac_address' => 'aabbccddeeff', 'ipv4_address' => '192.0.2.50'],
                ['port_id' => 20, 'device_id' => 1, 'mac_address' => 'aabbccddeeff', 'ipv4_address' => '192.0.2.50'],
                ['port_id' => 20, 'device_id' => 1, 'mac_address' => 'aabbccddeeff', 'ipv4_address' => '192.0.2.51'],
            ]);
            DB::table('ipv6_nd')->insert([
                ['port_id' => 10, 'device_id' => 1, 'mac_address' => 'aabbccddeeff', 'ipv6_address' => '2001:db8::50'],
                ['port_id' => 20, 'device_id' => 1, 'mac_address' => 'aabbccddeeff', 'ipv6_address' => '2001:db8::50'],
            ]);
            DB::table('ports_fdb')->insert([
                ['port_id' => 10, 'device_id' => 1, 'mac_address' => 'aabbccddeeff', 'vlan' => 10],
                ['port_id' => 20, 'device_id' => 1, 'mac_address' => 'aabbccddeeff', 'vlan' => 100],
                ['port_id' => 20, 'device_id' => 1, 'mac_address' => 'aabbccddeeff', 'vlan' => 200],
            ]);

            $historyRows = [];
            for ($i = 1; $i <= 55; $i++) {
                $historyRows[] = [
                    'device_id' => 1,
                    'port_id' => 20,
                    'mac_address' => 'aa:bb:cc:dd:ee:ff',
                    'vlan_id' => 100 + $i,
                    'first_seen_at' => 1000 + $i,
                    'last_seen_at' => 2000 + $i,
                    'active' => $i === 55,
                ];
            }
            DB::table('mac_port_history')->insert($historyRows);

            // IPv4 search with limit=1 must skip deleted port 10 and return live port 20
            $v4 = PortActivityTracker::searchSwitchPorts('192.0.2.50', 1);
            $this->assertCount(1, $v4['ports']);
            $this->assertSame(20, $v4['ports'][0]['port_id']);

            // IPv6 search with limit=1 must skip deleted port 10 and return live port 20
            $v6 = PortActivityTracker::searchSwitchPorts('2001:db8::50', 1);
            $this->assertCount(1, $v6['ports']);
            $this->assertSame(20, $v6['ports'][0]['port_id']);

            // MAC search with limit=60 must skip deleted port 10, preserve multiple IPs & VLANs, and return all 55 history rows
            $macRes = PortActivityTracker::searchSwitchPorts('aa:bb:cc:dd:ee:ff', 60);
            $this->assertCount(1, $macRes['ports']);
            $this->assertSame(20, $macRes['ports'][0]['port_id']);
            $this->assertSame('100, 200', $macRes['ports'][0]['vlan']);
            $this->assertSame('192.0.2.50, 192.0.2.51, 2001:db8::50', $macRes['ports'][0]['ip_address']);
            $this->assertCount(55, $macRes['mac_history']);

            // IP search with limit=60 also propagates $limit to findMacHistoryBatch
            $v4Full = PortActivityTracker::searchSwitchPorts('192.0.2.50', 60);
            $this->assertCount(55, $v4Full['mac_history']);
        } finally {
            DB::purge('sqlite_mapper_test');
            config(['database.default' => $prevDefault]);
            PortActivityTracker::resetSchemaCache();
        }
    }
}
