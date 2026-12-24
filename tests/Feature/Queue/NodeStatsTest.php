<?php

declare(strict_types=1);

namespace LibreNMS\Tests\Feature\Queue;

use App\Facades\LibrenmsConfig;
use App\Jobs\DiscoverDevice;
use App\Jobs\PollDevice;
use App\Models\PollerCluster;
use App\Models\PollerClusterStat;
use App\Queue\NodeStats;
use Illuminate\Contracts\Queue\Job;
use Illuminate\Foundation\Testing\RefreshDatabase;
use Illuminate\Queue\Events\JobAttempted;
use Illuminate\Support\Facades\Cache;
use Illuminate\Support\Facades\Event;
use Illuminate\Support\Facades\Queue;
use LibreNMS\Tests\TestCase;
use Mockery;
use RuntimeException;

final class NodeStatsTest extends TestCase
{
    use RefreshDatabase;

    private PollerCluster $node;

    protected function setUp(): void
    {
        parent::setUp();

        Cache::flush();
        Queue::fake();
        LibrenmsConfig::set('service_poller_frequency', 300);
        $this->travelTo('2026-01-01 00:00:00');
        $this->node = PollerCluster::factory()->worker()->create(['poller_enabled' => true, 'poller_workers' => 4, 'discovery_enabled' => false]);
        config(['librenms.node_id' => $this->node->node_id]);
    }

    public function testCountsTheDevicesOfTheLastInterval(): void
    {
        $this->recordAttempt(PollDevice::class, 1500);
        $this->recordAttempt(PollDevice::class, 2000);
        $this->recordAttempt(PollDevice::class, 250, new RuntimeException('down')); // retried later
        $this->recordAttempt(DiscoverDevice::class, 9000);
        config(['librenms.node_id' => 'other']);
        $this->recordAttempt(PollDevice::class, 7000);

        $this->travel(30)->seconds();
        $this->assertPolled(2, 3.75);

        $this->travel(270)->seconds();
        $this->assertPolled(2, 3.75);

        $this->travel(30)->seconds();
        $this->assertPolled(0, 0);
    }

    public function testRemovesRowsOfTasksTheNodeDoesNotRun(): void
    {
        $other = PollerClusterStat::factory()->create(['poller_type' => 'alerting']);
        foreach (['poller', 'discovery', 'alerting'] as $type) {
            PollerClusterStat::factory()->create(['parent_poller' => $this->node->id, 'poller_type' => $type]);
        }

        app(NodeStats::class)->save($this->node);

        $this->assertSame(['poller'], $this->node->stats()->pluck('poller_type')->all());
        $this->assertModelExists($other);
    }

    private function assertPolled(int $devices, float $seconds): void
    {
        app(NodeStats::class)->save($this->node);

        $stat = $this->node->stats()->sole();
        $this->assertSame('poller', $stat->poller_type);
        $this->assertSame([$devices, $seconds, 4, 300], [$stat->devices, $stat->worker_seconds, $stat->workers, $stat->frequency]);
    }

    /**
     * @param  class-string  $class
     */
    private function recordAttempt(string $class, float $milliseconds, ?RuntimeException $exception = null): void
    {
        $job = Mockery::mock(Job::class);
        $job->allows(['payload' => ['displayName' => $class], 'hasFailed' => false, 'isReleased' => $exception instanceof RuntimeException]);

        Event::dispatch(new JobAttempted('redis', $job, $exception, $milliseconds));
    }
}
