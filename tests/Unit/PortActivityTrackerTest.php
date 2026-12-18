<?php

declare(strict_types=1);

namespace LibreNMS\Tests\Unit;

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
}
