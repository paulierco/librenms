<?php

namespace App\Queue;

use App\Jobs\DispatchPollingWork;
use App\Models\PollerCluster;
use App\Models\PollerClusterStat;
use Illuminate\Contracts\Queue\Job;
use Illuminate\Support\Facades\Cache;
use Illuminate\Support\Facades\Queue;

/**
 * Devices polled and discovered by each node over the last interval, for the pollers page.
 * Its workers count them in the shared cache and Horizon saves them when it checks in.
 */
class NodeStats
{
    /** jobs are counted in slots of this many seconds, an interval is the last complete slots */
    private const array SLOTS = ['poller' => 30, 'discovery' => 900];
    private const array TYPES = ['PollDevice' => 'poller', 'DiscoverDevice' => 'discovery'];

    /**
     * Count a job of this worker process. An attempt that will be retried only adds its time.
     */
    public function jobAttempted(Job $job, float $milliseconds, bool $successful): void
    {
        $type = self::TYPES[JobPayload::name($job->payload())] ?? null;
        $node_id = (string) config('librenms.node_id');
        if ($type === null || $node_id === '') {
            return;
        }

        $slot = self::currentSlot($type);
        $expires = self::frequency($type) + self::SLOTS[$type] * 2;
        $this->add(self::key($node_id, $type, 'time', $slot), (int) round($milliseconds), $expires);
        if ($successful && ! $job->isReleased()) {
            $this->add(self::key($node_id, $type, 'devices', $slot), 1, $expires);
        }
    }

    /**
     * Save the node's numbers and remove those of tasks it does not run, such as rows the dispatcher service left
     */
    public function save(PollerCluster $node): void
    {
        $rows = [];
        foreach (array_filter(WorkerNode::queues($node)) as $type => $queues) {
            $rows[] = [
                'parent_poller' => $node->id,
                'poller_type' => $type,
                'depth' => array_sum(array_map(fn (string $queue): int => Queue::connection()->pendingSize($queue), $queues['queues'])),
                'devices' => $this->total($node->node_id, $type, 'devices'),
                'worker_seconds' => round($this->total($node->node_id, $type, 'time') / 1000, 2),
                'workers' => $queues['workers'],
                'frequency' => self::frequency($type),
            ];
        }

        PollerClusterStat::upsert($rows, ['parent_poller', 'poller_type']);
        $node->stats()->whereNotIn('poller_type', array_column($rows, 'poller_type'))->delete();
    }

    private function add(string $key, int $amount, int $expires): void
    {
        Cache::add($key, 0, $expires);
        Cache::increment($key, $amount);
    }

    private function total(string $node_id, string $type, string $count): int
    {
        $current = self::currentSlot($type);
        $slots = max(1, intdiv(self::frequency($type), self::SLOTS[$type]));
        $keys = array_map(fn (int $slot): string => self::key($node_id, $type, $count, $slot), range($current - $slots, $current - 1));

        return (int) array_sum(Cache::many($keys));
    }

    private static function frequency(string $type): int
    {
        return $type === 'poller' ? DispatchPollingWork::pollFrequency() : DispatchPollingWork::discoveryFrequency();
    }

    private static function currentSlot(string $type): int
    {
        return intdiv(now()->getTimestamp(), self::SLOTS[$type]);
    }

    private static function key(string $node_id, string $type, string $count, int $slot): string
    {
        return "node-stats:$node_id:$type:$count:$slot";
    }
}
