<?php

declare(strict_types=1);

namespace LibreNMS\Tests\Feature\Jobs;

use App\Facades\LibrenmsConfig;
use App\Jobs\DispatchScheduledTasks;
use App\Jobs\RunScheduledTask;
use App\Models\Device;
use App\Models\Service;
use App\Queue\WorkedQueues;
use App\Queue\WorkerNode;
use Illuminate\Bus\UniqueLock;
use Illuminate\Foundation\Testing\DatabaseTransactions;
use Illuminate\Process\Exceptions\ProcessFailedException;
use Illuminate\Process\PendingProcess;
use Illuminate\Support\Facades\Cache;
use Illuminate\Support\Facades\Process;
use Illuminate\Support\Facades\Queue;
use LibreNMS\Tests\DBTestCase;
use PHPUnit\Framework\Attributes\DataProvider;

final class DispatchScheduledTasksTest extends DBTestCase
{
    use DatabaseTransactions;

    protected function setUp(): void
    {
        parent::setUp();

        Queue::fake();
        Cache::flush();
        $this->travelTo('2026-01-01 00:00:00');
    }

    public function testOnlyTasksSetToQueueWorkersRun(): void
    {
        LibrenmsConfig::set('schedule_type.alerting', 'dispatcher');
        LibrenmsConfig::set('schedule_type.billing', WorkerNode::SCHEDULE_TYPE);

        $this->dispatchTasks();

        $this->assertSame(['billing', 'billing-calculate'], $this->queued());
    }

    public function testUsesTheSettingsOfTheScheduler(): void
    {
        LibrenmsConfig::set('schedule_type.alerting', WorkerNode::SCHEDULE_TYPE);
        $job = new DispatchScheduledTasks;
        LibrenmsConfig::set('schedule_type.alerting', 'dispatcher'); // a worker with old settings

        app()->call([unserialize(serialize($job)), 'handle']);

        $this->assertSame(['alerting'], $this->queued());
    }

    public function testTasksRunOncePerInterval(): void
    {
        LibrenmsConfig::set('schedule_type.alerting', WorkerNode::SCHEDULE_TYPE);
        LibrenmsConfig::set('service_alerting_frequency', 60);

        $this->dispatchTasks();
        $this->travel(50)->seconds();
        $this->dispatchTasks();
        $this->assertSame(['alerting'], $this->queued());

        $this->travel(10)->seconds();
        $this->dispatchTasks();
        $this->assertSame(['alerting'], $this->queued(), 'the first one has not finished');

        new UniqueLock(Cache::store())->release(new RunScheduledTask(RunScheduledTask::ALERTING));
        $this->travel(60)->seconds();
        $this->dispatchTasks();
        $this->assertSame(['alerting', 'alerting'], $this->queued());
        Queue::assertPushedOn('default', RunScheduledTask::class);
    }

    public function testALostAlertingJobDoesNotStopAlertingForLong(): void
    {
        LibrenmsConfig::set('schedule_type.alerting', WorkerNode::SCHEDULE_TYPE);
        $this->dispatchTasks(); // never finishes

        $this->travel(5)->minutes();
        $this->dispatchTasks();

        $this->assertSame(['alerting', 'alerting'], $this->queued());
    }

    public function testPingAndServicesRunInThePollerGroup(): void
    {
        LibrenmsConfig::set('schedule_type.ping', WorkerNode::SCHEDULE_TYPE);
        LibrenmsConfig::set('schedule_type.services', WorkerNode::SCHEDULE_TYPE);
        $device = Device::factory()->create(['poller_group' => 3]);
        $unworked = Device::factory()->create(['poller_group' => 4]);
        $disabled = Device::factory()->create(['poller_group' => 3, 'disabled' => 1]);
        foreach ([$device, $unworked, $disabled] as $d) {
            Service::factory()->create(['device_id' => $d->device_id]);
        }
        app(WorkedQueues::class)->looping('scheduler,poll-3');

        $this->dispatchTasks();

        $this->assertSame(['ping', 'services'], $this->queued());
        Queue::assertPushedOn('poll-3', RunScheduledTask::class, fn (RunScheduledTask $job): bool => $job->task === 'ping' && $job->poller_group === 3);
        Queue::assertPushedOn('poll-3', RunScheduledTask::class, fn (RunScheduledTask $job): bool => $job->task === 'services' && $job->device_id === $device->device_id);
    }

    /**
     * @param  string[]  $command
     */
    #[DataProvider('commandProvider')]
    public function testCommands(RunScheduledTask $job, array $command): void
    {
        Process::fake();

        $job->handle();

        Process::assertRan(fn (PendingProcess $process): bool => $process->command === [PHP_BINARY, ...$command] && $process->path === base_path());
    }

    /**
     * @return array<string, array{RunScheduledTask, string[]}>
     */
    public static function commandProvider(): array
    {
        return [
            'alerting' => [new RunScheduledTask(RunScheduledTask::ALERTING), ['alerts.php', '-f']],
            'billing' => [new RunScheduledTask(RunScheduledTask::BILLING), ['poll-billing.php', '-f']],
            'billing calculate' => [new RunScheduledTask(RunScheduledTask::BILLING_CALCULATE), ['billing-calculate.php', '-f']],
            'ping default group' => [new RunScheduledTask(RunScheduledTask::PING, 0), ['lnms', 'device:ping', 'fast', '-q', '-g', '0']],
            'services' => [new RunScheduledTask(RunScheduledTask::SERVICES, 2, 7), ['check-services.php', '-h', '7']],
        ];
    }

    public function testFailedCommandFailsTheJob(): void
    {
        Process::fake(fn () => Process::result(errorOutput: 'no database', exitCode: 1));
        $this->expectException(ProcessFailedException::class);

        new RunScheduledTask(RunScheduledTask::ALERTING)->handle();
    }

    private function dispatchTasks(): void
    {
        app()->call([new DispatchScheduledTasks, 'handle']);
    }

    /**
     * @return string[]
     */
    private function queued(): array
    {
        return Queue::pushed(RunScheduledTask::class)->map(fn (RunScheduledTask $job): string => $job->task)->sort()->values()->all();
    }
}
