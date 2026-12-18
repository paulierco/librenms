<?php

declare(strict_types=1);

namespace LibreNMS\Dispatcher;

/**
 * Non-blocking concurrent process worker pool built on proc_open().
 * Replaces Python's multiprocessing/threading queue workers with a single
 * event-driven PHP 8.4/8.5 process.
 */
final class WorkerPool
{
    /**
     * @var array<string, array{
     *     id: string,
     *     proc: resource,
     *     pipes: array<int, resource>,
     *     started_at: float,
     *     timeout: float,
     *     on_finish: ?callable,
     *     killed_at: ?float,
     * }>
     */
    private array $active = [];

    private int $completed = 0;

    private int $failed = 0;

    private int $timedOut = 0;

    public function __construct(
        private int $maxWorkers = 16,
        private readonly ?MemoryPressureGate $memoryGate = null,
    ) {
    }

    public function setMaxWorkers(int $maxWorkers): void
    {
        $this->maxWorkers = max(1, $maxWorkers);
    }

    public function activeCount(): int
    {
        return count($this->active);
    }

    public function hasCapacity(): bool
    {
        if (count($this->active) >= $this->maxWorkers) {
            return false;
        }

        return ! ($this->memoryGate instanceof MemoryPressureGate && $this->memoryGate->isUnderPressure());
    }

    /**
     * @param  list<string>  $command
     */
    public function spawn(string $jobId, array $command, float $timeoutSeconds = 300.0, ?callable $onFinish = null, ?string $cwd = null): bool
    {
        if (! $this->hasCapacity() || isset($this->active[$jobId])) {
            return false;
        }

        $descriptors = [
            0 => ['pipe', 'r'],
            1 => ['pipe', 'w'],
            2 => ['pipe', 'w'],
        ];

        $proc = @proc_open($command, $descriptors, $pipes, $cwd);
        if (! is_resource($proc)) {
            $this->failed++;

            return false;
        }

        fclose($pipes[0]);
        stream_set_blocking($pipes[1], false);
        stream_set_blocking($pipes[2], false);

        $this->active[$jobId] = [
            'id' => $jobId,
            'proc' => $proc,
            'pipes' => $pipes,
            'started_at' => microtime(true),
            'timeout' => max(1.0, $timeoutSeconds),
            'on_finish' => $onFinish,
            'killed_at' => null,
        ];

        return true;
    }

    /**
     * Reap finished workers and enforce timeouts.
     *
     * @return list<array{id: string, exit_code: int, timed_out: bool, duration: float}>
     */
    public function poll(): array
    {
        $now = microtime(true);
        $finished = [];

        foreach ($this->active as $jobId => &$job) {
            // Drain pipes non-blockingly so child processes never block on full pipe buffers
            @stream_get_contents($job['pipes'][1]);
            @stream_get_contents($job['pipes'][2]);

            $status = proc_get_status($job['proc']);
            $elapsed = $now - $job['started_at'];

            if ($status['running']) {
                if ($job['killed_at'] !== null) {
                    if (($now - $job['killed_at']) >= 5.0) {
                        @proc_terminate($job['proc'], 9);
                    }
                } elseif ($elapsed >= $job['timeout']) {
                    @proc_terminate($job['proc'], 15);
                    $job['killed_at'] = $now;
                }
                continue;
            }

            $timedOut = $job['killed_at'] !== null;
            $exitCode = (int) $status['exitcode'];

            @fclose($job['pipes'][1]);
            @fclose($job['pipes'][2]);
            $closeCode = proc_close($job['proc']);
            if ($exitCode < 0 && $closeCode >= 0) {
                $exitCode = $closeCode;
            }

            if ($timedOut) {
                $this->timedOut++;
            } elseif ($exitCode === 0) {
                $this->completed++;
            } else {
                $this->failed++;
            }

            $result = [
                'id' => $jobId,
                'exit_code' => $exitCode,
                'timed_out' => $timedOut,
                'duration' => round($elapsed, 3),
            ];
            $finished[] = $result;

            $callback = $job['on_finish'];
            unset($this->active[$jobId]);

            if ($callback !== null) {
                $callback($result);
            }
        }
        unset($job);

        return $finished;
    }

    public function terminateAll(): void
    {
        $now = microtime(true);
        foreach ($this->active as &$job) {
            @proc_terminate($job['proc'], 15);
            if ($job['killed_at'] === null) {
                $job['killed_at'] = $now;
            }
        }
        unset($job);
    }

    /**
     * @return array{active: int, completed: int, failed: int, timed_out: int}
     */
    public function stats(): array
    {
        return [
            'active' => count($this->active),
            'completed' => $this->completed,
            'failed' => $this->failed,
            'timed_out' => $this->timedOut,
        ];
    }
}
