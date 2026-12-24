<?php

declare(strict_types=1);

namespace App\Jobs;

use App\Queue\PollingQueues;
use Illuminate\Bus\Queueable;
use Illuminate\Contracts\Queue\ShouldBeUnique;
use Illuminate\Contracts\Queue\ShouldQueue;
use Illuminate\Foundation\Bus\Dispatchable;
use Illuminate\Queue\InteractsWithQueue;
use Illuminate\Queue\SerializesModels;
use Illuminate\Support\Facades\Process;
use InvalidArgumentException;

/**
 * Runs a task with the same command as the dispatcher service.
 * A task that is still waiting or running is not queued again.
 */
class RunScheduledTask implements ShouldQueue, ShouldBeUnique
{
    use Dispatchable;
    use InteractsWithQueue;
    use Queueable;
    use SerializesModels;

    public const ALERTING = 'alerting';
    public const BILLING = 'billing';
    public const BILLING_CALCULATE = 'billing-calculate';
    public const PING = 'ping';
    public const SERVICES = 'services';

    public int $tries = 1; // it runs again when it is next due
    public int $timeout; // < queue retry_after
    public int $uniqueFor; // > $timeout

    /**
     * @param  int|null  $poller_group  run on a node that polls this group, on any node if null
     */
    public function __construct(
        public string $task,
        public ?int $poller_group = null,
        public ?int $device_id = null,
    ) {
        $this->onQueue($poller_group === null ? PollingQueues::DEFAULT : PollDevice::queueFor($poller_group));
        // a job that was lost (the node went down) holds up the next one until uniqueFor ends
        $this->timeout = in_array($task, [self::ALERTING, self::PING]) ? 240 : 1800;
        $this->uniqueFor = $this->timeout + 60;
    }

    public function uniqueId(): string
    {
        return "$this->task:$this->poller_group:$this->device_id";
    }

    /**
     * Tags shown in Horizon
     *
     * @return string[]
     */
    public function tags(): array
    {
        return $this->device_id === null ? [$this->task] : [$this->task, "device:$this->device_id"];
    }

    public function handle(): void
    {
        Process::path(base_path())
            ->timeout($this->timeout - 10)
            ->run([PHP_BINARY, ...$this->command()])
            ->throw();
    }

    /**
     * @return string[]
     */
    private function command(): array
    {
        return match ($this->task) {
            self::ALERTING => ['alerts.php', '-f'],
            self::BILLING => ['poll-billing.php', '-f'],
            self::BILLING_CALCULATE => ['billing-calculate.php', '-f'],
            self::PING => ['lnms', 'device:ping', 'fast', '-q', '-g', (string) $this->poller_group],
            self::SERVICES => ['check-services.php', '-h', (string) $this->device_id],
            default => throw new InvalidArgumentException("Unknown task $this->task"),
        };
    }
}
