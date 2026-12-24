<?php

namespace App\Jobs;

use App\Facades\LibrenmsConfig;
use App\Models\Device;
use App\Queue\PollingQueues;
use App\Queue\QueueStatus;
use App\Queue\WorkedQueues;
use App\Queue\WorkerNode;
use Illuminate\Bus\Queueable;
use Illuminate\Contracts\Queue\ShouldBeUniqueUntilProcessing;
use Illuminate\Contracts\Queue\ShouldQueue;
use Illuminate\Foundation\Bus\Dispatchable;
use Illuminate\Queue\InteractsWithQueue;
use Illuminate\Queue\SerializesModels;
use Illuminate\Support\Facades\Cache;
use Illuminate\Support\Facades\Log;

/**
 * Queues alerting, billing, fast ping and service checks when they are due, like the dispatcher service
 */
class DispatchScheduledTasks implements ShouldQueue, ShouldBeUniqueUntilProcessing
{
    use Dispatchable;
    use InteractsWithQueue;
    use Queueable;
    use SerializesModels;

    /** task => [schedule_type setting, frequency setting] */
    private const array TASKS = [
        RunScheduledTask::ALERTING => ['alerting', 'service_alerting_frequency'],
        RunScheduledTask::BILLING => ['billing', 'service_billing_frequency'],
        RunScheduledTask::BILLING_CALCULATE => ['billing', 'service_billing_calculate_frequency'],
        RunScheduledTask::PING => ['ping', 'service_ping_frequency'],
        RunScheduledTask::SERVICES => ['services', 'service_services_frequency'],
    ];

    public int $uniqueFor = 60; // only one waiting in the queue

    /** @var array<string, int> task => seconds between runs */
    private array $frequencies = [];

    /**
     * The settings are read here, the scheduler is a new process and queue workers keep the settings they started with
     */
    public function __construct()
    {
        $this->onQueue(PollingQueues::SCHEDULER);

        foreach (self::TASKS as $task => [$type, $frequency]) {
            if (WorkerNode::inUse($type)) {
                $this->frequencies[$task] = max(DispatchPollingWork::INTERVAL, (int) LibrenmsConfig::get($frequency));
            }
        }
    }

    /**
     * Tags shown in Horizon
     *
     * @return string[]
     */
    public function tags(): array
    {
        return ['dispatch'];
    }

    public function handle(QueueStatus $status): void
    {
        foreach ($this->frequencies as $task => $frequency) {
            if ($this->isDue($task, $frequency)) {
                match ($task) {
                    RunScheduledTask::PING => $this->dispatchPing(),
                    RunScheduledTask::SERVICES => $this->dispatchServices(),
                    default => RunScheduledTask::dispatch($task),
                };
            }
        }

        $status->recordDispatched();
    }

    /**
     * Once per interval, whichever node runs this
     */
    private function isDue(string $task, int $frequency): bool
    {
        return Cache::add("scheduled-task:$task:" . intdiv(now()->getTimestamp(), $frequency), true, $frequency * 2);
    }

    private function dispatchPing(): void
    {
        $groups = Device::where('disabled', 0)->distinct()->pluck('poller_group')->map(intval(...))->all();

        foreach ($this->workedGroups($groups) as $group) {
            RunScheduledTask::dispatch(RunScheduledTask::PING, $group);
        }
    }

    private function dispatchServices(): void
    {
        $devices = Device::where('disabled', 0)->has('services')->pluck('poller_group', 'device_id')->map(intval(...));
        $groups = $this->workedGroups($devices->unique()->all());

        foreach ($devices as $device_id => $group) {
            if (in_array($group, $groups)) {
                RunScheduledTask::dispatch(RunScheduledTask::SERVICES, $group, $device_id);
            }
        }
    }

    /**
     * Poller groups a node polls, jobs for other groups would wait in their queue
     *
     * @param  int[]  $groups
     * @return int[]
     */
    private function workedGroups(array $groups): array
    {
        $queues = [PollingQueues::SCHEDULER, ...PollingQueues::forGroups($groups, poll: true, discover: false)];
        $worked = app(WorkedQueues::class)->worked($queues);
        if ($worked === []) {
            return $groups; // unknown, no worker has recorded its queues
        }

        [$groups, $unworked] = collect($groups)->partition(fn (int $group): bool => in_array(PollDevice::queueFor($group), $worked));
        if ($unworked->isNotEmpty() && Cache::add('scheduled-task-unworked', true, 3600)) {
            Log::warning('No workers for poller groups ' . $unworked->implode(',') . ', not running fast ping and service checks for them');
        }

        return $groups->all();
    }
}
