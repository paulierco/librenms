<?php

declare(strict_types=1);

namespace LibreNMS\Tests\Unit;

use App\Facades\LibrenmsConfig;
use LibreNMS\FastPoller\StorageBgpOffload;
use LibreNMS\Tests\TestCase;
use LibreNMS\Util\FastPoller;

final class FastPollerStorageBgpTest extends TestCase
{
    protected function tearDown(): void
    {
        FastPoller::setTestReaders(null);
        parent::tearDown();
    }

    public function test_storage_oid_collection_and_utilization_computation(): void
    {
        $storages = [
            [
                'storage_id' => 1,
                'storage_size_oid' => '.1.3.6.1.2.1.25.2.3.1.5.1',
                'storage_used_oid' => '.1.3.6.1.2.1.25.2.3.1.6.1',
                'storage_free_oid' => null,
                'storage_perc_oid' => null,
                'storage_units' => 4096,
                'storage_size' => 0,
            ],
        ];

        $oids = StorageBgpOffload::buildStorageOids($storages);
        $this->assertSame(['.1.3.6.1.2.1.25.2.3.1.5.1', '.1.3.6.1.2.1.25.2.3.1.6.1'], $oids);

        $row = StorageBgpOffload::computeStorageRow($storages[0], [
            '.1.3.6.1.2.1.25.2.3.1.5.1' => 1000,
            '.1.3.6.1.2.1.25.2.3.1.6.1' => 250,
        ]);

        $this->assertNotNull($row);
        $this->assertSame(4_096_000, $row['storage_size']);
        $this->assertSame(1_024_000, $row['storage_used']);
        $this->assertSame(3_072_000, $row['storage_free']);
        $this->assertSame(25, $row['storage_perc']);

        // -1 sentinel must be treated as unknown (null), never as 100% capacity
        $sentinel = StorageBgpOffload::computeStorageRow($storages[0], [
            '.1.3.6.1.2.1.25.2.3.1.5.1' => 26_214_400, // 100 GiB in 4096-byte units
            '.1.3.6.1.2.1.25.2.3.1.6.1' => -1,
        ]);
        $this->assertNull($sentinel);

        // Impossible wrapped value (> capacity) must also be rejected
        $impossibleWrap = StorageBgpOffload::computeStorageRow($storages[0], [
            '.1.3.6.1.2.1.25.2.3.1.5.1' => 26_214_400,
            '.1.3.6.1.2.1.25.2.3.1.6.1' => -10,
        ]);
        $this->assertNull($impossibleWrap);
    }

    public function test_bgp_peer_oids_decoding_and_tsdb_line(): void
    {
        $peers = [
            ['bgpPeer_id' => 9, 'bgpPeerIdentifier' => '198.51.100.1'],
            ['bgpPeer_id' => 10, 'bgpPeerIdentifier' => '2001:db8::1'], // IPv6 skipped by RFC 4273 IPv4 table
        ];

        $oids = StorageBgpOffload::buildBgpPeerOids($peers);
        $this->assertCount(7, $oids);
        $this->assertContains('.1.3.6.1.2.1.15.3.1.2.198.51.100.1', $oids);

        $row = StorageBgpOffload::computeBgpPeerRow($peers[0], [
            '.1.3.6.1.2.1.15.3.1.2.198.51.100.1' => 6,
            '.1.3.6.1.2.1.15.3.1.3.198.51.100.1' => 2,
            '.1.3.6.1.2.1.15.3.1.10.198.51.100.1' => 120,
            '.1.3.6.1.2.1.15.3.1.11.198.51.100.1' => 45,
            '.1.3.6.1.2.1.15.3.1.12.198.51.100.1' => 500,
            '.1.3.6.1.2.1.15.3.1.13.198.51.100.1' => 480,
            '.1.3.6.1.2.1.15.3.1.16.198.51.100.1' => 86400,
        ], 'edge01', 1700000000);

        $this->assertNotNull($row);
        $this->assertSame('established', $row['bgpPeerState']);
        $this->assertSame('start', $row['bgpPeerAdminStatus']);
        $this->assertSame(
            'bgp,hostname=edge01,bgpPeerIdentifier=198.51.100.1 bgpPeerOutUpdates=45i,bgpPeerInUpdates=120i,bgpPeerOutTotal=480i,bgpPeerInTotal=500i,bgpPeerEstablished=86400i 1700000000',
            $row['tsdb_line']
        );
    }

    public function test_redis_skip_gates_for_storage_and_bgp_peers(): void
    {
        LibrenmsConfig::set('fast_poller.enable', true);
        LibrenmsConfig::set('rrdcached', 'unix:/run/rrdcached/rrdcached.sock');
        LibrenmsConfig::set('fast_poller.skip_php_storage', true);
        LibrenmsConfig::set('fast_poller.skip_php_bgp', true);
        LibrenmsConfig::set('fast_poller.stale_seconds', 180);

        FastPoller::setTestReaders(
            static fn (string $k, string $f): mixed => str_ends_with($k, ':storage') || str_ends_with($k, ':bgp-peers') ? '1000' : null,
        );

        $this->assertTrue(FastPoller::shouldSkipPhpStorage(12, 1050));
        $this->assertTrue(FastPoller::shouldSkipPhpBgpPeers(12, 1050));
        $this->assertFalse(FastPoller::shouldSkipPhpStorage(12, 1300)); // stale
        $this->assertFalse(FastPoller::shouldSkipPhpBgpPeers(12, 1300)); // stale
    }
}
