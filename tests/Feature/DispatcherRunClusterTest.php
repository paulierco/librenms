<?php

declare(strict_types=1);

namespace LibreNMS\Tests\Feature;

use App\Console\Commands\DispatcherRun;
use App\Facades\LibrenmsConfig;
use App\Models\PollerCluster;
use Illuminate\Foundation\Testing\DatabaseTransactions;
use Illuminate\Support\Facades\DB;
use LibreNMS\Tests\DBTestCase;

final class DispatcherRunClusterTest extends DBTestCase
{
    use DatabaseTransactions;

    public function testLookupNodeConfigDistinguishesAbsentRowFromDatabaseFailureAndPreservesScope(): void
    {
        LibrenmsConfig::set('distributed_poller_group', '0');
        LibrenmsConfig::set('schedule_type.poller', 'legacy');
        LibrenmsConfig::set('service_poller_enabled', true);

        $node = new PollerCluster();
        $node->node_id = 'test-node-scope-9';
        $node->poller_name = 'test-poller-9';
        $node->poller_groups = '9';
        $node->poller_enabled = false;
        $node->poller_workers = 12;
        $node->poller_frequency = 120;
        $node->last_report = now();
        $node->master = false;
        $node->save();

        // Absent row is ok=true with node=null (not an error)
        $absent = DispatcherRun::lookupNodeConfig('test-node-nonexistent-xyz');
        $this->assertTrue($absent['ok']);
        $this->assertNull($absent['node']);
        $this->assertNull($absent['error']);

        // Transient DB failure on first read must return ok=false (never silently treated as absent)
        $fault = new class
        {
            public bool $failNext = true;
        };
        DB::connection()->beforeExecuting(static function () use ($fault): void {
            if ($fault->failNext) {
                $fault->failNext = false;

                throw new \RuntimeException('Simulated transient DB connection failure');
            }
        });

        try {
            $failed = DispatcherRun::lookupNodeConfig('test-node-scope-9');
            $this->assertFalse($failed['ok']);
            $this->assertNull($failed['node']);
            $this->assertNotNull($failed['error']);
        } finally {
            $fault->failNext = false;
        }

        // Subsequent read recovers and resolves exact node scope (group [9], poller disabled) rather than global group [0]/enabled
        $recovered = DispatcherRun::lookupNodeConfig('test-node-scope-9');
        $this->assertTrue($recovered['ok']);
        $this->assertInstanceOf(PollerCluster::class, $recovered['node']);

        $settings = DispatcherRun::resolveNodeSettings($recovered['node']);
        $this->assertSame([9], $settings['poller_groups']);
        $this->assertFalse($settings['poller_enabled']);
        $this->assertSame(12, $settings['poller_workers']);
        $this->assertSame(120, $settings['poller_frequency']);

        // Explicit CLI overrides must still take precedence over node settings
        $overridden = DispatcherRun::resolveNodeSettings($recovered['node'], [
            'poller_group' => '4,5',
            'workers' => '6',
            'interval' => '60',
        ]);
        $this->assertSame([4, 5], $overridden['poller_groups']);
        $this->assertSame(6, $overridden['poller_workers']);
        $this->assertSame(60, $overridden['poller_frequency']);
    }
}
