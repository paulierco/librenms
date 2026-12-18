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

        // Signed 32-bit wrap applies ONLY to hrstorage and ONLY on used/free bounded by positive capacity
        $hrStorage = [...$storages[0], 'type' => 'hrstorage', 'storage_size' => 10_995_116_277_760];
        $wrappedHr = StorageBgpOffload::computeStorageRow($hrStorage, [
            '.1.3.6.1.2.1.25.2.3.1.5.1' => -2_147_483_648, // negative size rejected -> falls back to stored storage_size
            '.1.3.6.1.2.1.25.2.3.1.6.1' => -2_147_483_648, // wraps to 2_147_483_648 * 4096
        ]);
        $this->assertNotNull($wrappedHr);
        $this->assertSame(10_995_116_277_760, $wrappedHr['storage_size']);
        $this->assertSame(2_147_483_648 * 4096, $wrappedHr['storage_used']);

        // Non-hrstorage must NOT wrap negative used values
        $nonHr = [...$storages[0], 'type' => 'custom', 'storage_size' => 10_995_116_277_760];
        $this->assertNull(StorageBgpOffload::computeStorageRow($nonHr, [
            '.1.3.6.1.2.1.25.2.3.1.6.1' => -2_147_483_648,
        ]));

        // Zero size must be rejected even if perc and used OIDs are present
        $this->assertNull(StorageBgpOffload::computeStorageRow(
            [...$storages[0], 'storage_perc_oid' => '.1.3.6.1.2.1.99.1.1'],
            [
                '.1.3.6.1.2.1.25.2.3.1.5.1' => 0,
                '.1.3.6.1.2.1.25.2.3.1.6.1' => 10,
                '.1.3.6.1.2.1.99.1.1' => 50,
            ]
        ));

        // Values overflowing signed 64-bit int (>= 2^63) must be rejected
        $this->assertNull(StorageBgpOffload::computeStorageRow($hrStorage, [
            '.1.3.6.1.2.1.25.2.3.1.5.1' => 3_000_000_000_000_000,
            '.1.3.6.1.2.1.25.2.3.1.6.1' => 10,
        ]));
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

        $base = [
            '.1.3.6.1.2.1.15.3.1.2.198.51.100.1' => 6,
            '.1.3.6.1.2.1.15.3.1.3.198.51.100.1' => 2,
            '.1.3.6.1.2.1.15.3.1.10.198.51.100.1' => 120,
            '.1.3.6.1.2.1.15.3.1.11.198.51.100.1' => 45,
            '.1.3.6.1.2.1.15.3.1.12.198.51.100.1' => 500,
            '.1.3.6.1.2.1.15.3.1.13.198.51.100.1' => 480,
            '.1.3.6.1.2.1.15.3.1.16.198.51.100.1' => 86400,
        ];

        // Unrecognized RFC 4273 state/admin codes and invalid counters must return null
        $this->assertNull(StorageBgpOffload::decodeBgpState(99));
        $this->assertNull(StorageBgpOffload::decodeBgpAdminStatus(9));
        $this->assertNull(StorageBgpOffload::computeBgpPeerRow($peers[0], [...$base, '.1.3.6.1.2.1.15.3.1.2.198.51.100.1' => 99], 'edge01', 1700000000));
        $this->assertNull(StorageBgpOffload::computeBgpPeerRow($peers[0], [...$base, '.1.3.6.1.2.1.15.3.1.3.198.51.100.1' => 9], 'edge01', 1700000000));
        $this->assertNull(StorageBgpOffload::computeBgpPeerRow($peers[0], [...$base, '.1.3.6.1.2.1.15.3.1.10.198.51.100.1' => -1], 'edge01', 1700000000));
        $this->assertNull(StorageBgpOffload::computeBgpPeerRow($peers[0], [...$base, '.1.3.6.1.2.1.15.3.1.10.198.51.100.1' => 4_294_967_296], 'edge01', 1700000000));
        $this->assertNull(StorageBgpOffload::computeBgpPeerRow($peers[0], [...$base, '.1.3.6.1.2.1.15.3.1.10.198.51.100.1' => NAN], 'edge01', 1700000000));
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
