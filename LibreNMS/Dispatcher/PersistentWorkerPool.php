<?php

declare(strict_types=1);

namespace LibreNMS\Dispatcher;

use App\Console\Commands\PollerWorker;

/**
 * Maintains a pool of warm, persistent `lnms poller:worker` PHP processes with
 * OPcache + JIT enabled so Laravel boots once per ~200 devices instead of per device.
 */
final class PersistentWorkerPool
{
    /**
     * @var array<int, array{
     *     proc: resource,
     *     stdin: resource,
     *     stdout: resource,
     *     buf: string,
     *     busy: bool,
     *     job_id: ?string,
     *     started_at: float,
     *     timeout: float,
     *     on_complete: ?callable
     * }>
     */
    private array $workers = [];

    private int $nextSlotId = 1;

    private int $completed = 0;

    private int $failed = 0;

    private int $timedOut = 0;

    private int $spawnedWorkers = 0;

    public function __construct(
        private int $maxWorkers,
        private readonly MemoryPressureGate $memGate,
        private readonly string $lnmsBin,
        private readonly string $baseDir,
        private readonly int $maxJobsPerWorker = 200,
        private readonly int $maxMemoryMb = 256,
    ) {
    }

    /**
     * Dynamically resize the warm worker pool without restarting the dispatcher.
     * Excess idle workers are shut down immediately; busy workers drain naturally.
     */
    public function setMaxWorkers(int $maxWorkers): void
    {
        $this->maxWorkers = max(1, $maxWorkers);
        foreach (array_keys($this->workers) as $slotId) {
            if (count($this->workers) <= $this->maxWorkers) {
                break;
            }
            if (! $this->workers[$slotId]['busy']) {
                @fwrite($this->workers[$slotId]['stdin'], "quit\n");
                $this->destroyWorker($slotId, forceKill: false);
            }
        }
    }

    public function hasCapacity(): bool
    {
        foreach ($this->workers as $worker) {
            if (! $worker['busy']) {
                return true;
            }
        }

        return count($this->workers) < $this->maxWorkers && ! $this->memGate->isUnderPressure();
    }

    public function activeCount(): int
    {
        $busy = 0;
        foreach ($this->workers as $worker) {
            if ($worker['busy']) {
                $busy++;
            }
        }

        return $busy;
    }

    public function poolSize(): int
    {
        return count($this->workers);
    }

    public function dispatch(
        string $jobId,
        int $deviceId,
        float $timeout,
        ?callable $onComplete = null,
    ): bool {
        $slotId = $this->findIdleWorker();
        if ($slotId === null) {
            if (count($this->workers) >= $this->maxWorkers || $this->memGate->isUnderPressure()) {
                return false;
            }
            $slotId = $this->spawnWorker();
            if ($slotId === null) {
                return false;
            }
        }

        $written = @fwrite($this->workers[$slotId]['stdin'], "{$deviceId}\n");
        if ($written === false || $written === 0) {
            $this->destroyWorker($slotId, forceKill: true);

            return false;
        }
        @fflush($this->workers[$slotId]['stdin']);

        $this->workers[$slotId]['busy'] = true;
        $this->workers[$slotId]['job_id'] = $jobId;
        $this->workers[$slotId]['started_at'] = microtime(true);
        $this->workers[$slotId]['timeout'] = $timeout;
        $this->workers[$slotId]['on_complete'] = $onComplete;

        return true;
    }

    /**
     * Poll all workers non-blockingly for completed jobs, timeouts, and recycled/exited processes.
     *
     * @return list<array{id: string, exit_code: int, duration: float, timed_out: bool}>
     */
    public function poll(): array
    {
        $finished = [];
        $now = microtime(true);

        foreach (array_keys($this->workers) as $slotId) {
            if (! isset($this->workers[$slotId])) {
                continue;
            }

            // Drain any available stdout lines non-blockingly
            while (($chunk = @fread($this->workers[$slotId]['stdout'], 65536)) !== false && $chunk !== '') {
                $this->workers[$slotId]['buf'] .= $chunk;
            }

            while (($nlPos = strpos($this->workers[$slotId]['buf'], "\n")) !== false) {
                $line = trim(substr($this->workers[$slotId]['buf'], 0, $nlPos));
                $this->workers[$slotId]['buf'] = substr($this->workers[$slotId]['buf'], $nlPos + 1);

                if (str_starts_with($line, PollerWorker::DONE_PREFIX)) {
                    $json = substr($line, strlen(PollerWorker::DONE_PREFIX));
                    $decoded = json_decode($json, true);
                    $ok = is_array($decoded) && (bool) ($decoded['ok'] ?? false);
                    $duration = is_array($decoded) && isset($decoded['duration'])
                        ? (float) $decoded['duration']
                        : ($now - $this->workers[$slotId]['started_at']);

                    $jobId = $this->workers[$slotId]['job_id'] ?? 'poll:unknown';
                    $cb = $this->workers[$slotId]['on_complete'];

                    $this->workers[$slotId]['busy'] = false;
                    $this->workers[$slotId]['job_id'] = null;
                    $this->workers[$slotId]['on_complete'] = null;

                    if ($ok) {
                        $this->completed++;
                    } else {
                        $this->failed++;
                    }

                    if ($cb !== null) {
                        $cb();
                    }

                    $finished[] = [
                        'id' => $jobId,
                        'exit_code' => $ok ? 0 : 1,
                        'duration' => $duration,
                        'timed_out' => false,
                    ];
                }
            }

            $status = proc_get_status($this->workers[$slotId]['proc']);
            if (! $status['running']) {
                if ($this->workers[$slotId]['busy']) {
                    $jobId = $this->workers[$slotId]['job_id'] ?? 'poll:unknown';
                    $duration = $now - $this->workers[$slotId]['started_at'];
                    $cb = $this->workers[$slotId]['on_complete'];
                    $this->failed++;
                    if ($cb !== null) {
                        $cb();
                    }
                    $finished[] = [
                        'id' => $jobId,
                        'exit_code' => $status['exitcode'] !== -1 ? $status['exitcode'] : 1,
                        'duration' => $duration,
                        'timed_out' => false,
                    ];
                }
                $this->destroyWorker($slotId, forceKill: false);
                continue;
            }

            if ($this->workers[$slotId]['busy'] && ($now - $this->workers[$slotId]['started_at']) > $this->workers[$slotId]['timeout']) {
                $jobId = $this->workers[$slotId]['job_id'] ?? 'poll:unknown';
                $duration = $now - $this->workers[$slotId]['started_at'];
                $cb = $this->workers[$slotId]['on_complete'];
                $this->timedOut++;
                $this->failed++;
                $this->destroyWorker($slotId, forceKill: true);
                if ($cb !== null) {
                    $cb();
                }
                $finished[] = [
                    'id' => $jobId,
                    'exit_code' => 124,
                    'duration' => $duration,
                    'timed_out' => true,
                ];
            }
        }

        return $finished;
    }

    public function terminateAll(): void
    {
        foreach (array_keys($this->workers) as $slotId) {
            @fwrite($this->workers[$slotId]['stdin'], "quit\n");
            $this->destroyWorker($slotId, forceKill: true);
        }
    }

    /**
     * @return array{completed: int, failed: int, timed_out: int, active: int, pool_size: int, spawned_workers: int}
     */
    public function stats(): array
    {
        return [
            'completed' => $this->completed,
            'failed' => $this->failed,
            'timed_out' => $this->timedOut,
            'active' => $this->activeCount(),
            'pool_size' => count($this->workers),
            'spawned_workers' => $this->spawnedWorkers,
        ];
    }

    private function findIdleWorker(): ?int
    {
        foreach ($this->workers as $slotId => $worker) {
            if (! $worker['busy']) {
                $status = proc_get_status($worker['proc']);
                if ($status['running']) {
                    return $slotId;
                }
                $this->destroyWorker($slotId, forceKill: false);
            }
        }

        return null;
    }

    private function spawnWorker(): ?int
    {
        $cmd = [
            PHP_BINARY,
            '-d', 'opcache.enable_cli=1',
            '-d', 'opcache.jit=tracing',
            '-d', 'opcache.jit_buffer_size=32M',
            $this->lnmsBin,
            'poller:worker',
            '--max-jobs=' . $this->maxJobsPerWorker,
            '--max-memory=' . $this->maxMemoryMb,
            '--no-ansi',
        ];

        $descriptors = [
            0 => ['pipe', 'r'],
            1 => ['pipe', 'w'],
            2 => ['file', '/dev/null', 'w'],
        ];

        $proc = @proc_open($cmd, $descriptors, $pipes, $this->baseDir);
        if (! is_resource($proc)) {
            return null;
        }

        stream_set_blocking($pipes[1], false);

        $slotId = $this->nextSlotId++;
        $this->spawnedWorkers++;
        $this->workers[$slotId] = [
            'proc' => $proc,
            'stdin' => $pipes[0],
            'stdout' => $pipes[1],
            'buf' => '',
            'busy' => false,
            'job_id' => null,
            'started_at' => 0.0,
            'timeout' => 300.0,
            'on_complete' => null,
        ];

        return $slotId;
    }

    private function destroyWorker(int $slotId, bool $forceKill): void
    {
        if (! isset($this->workers[$slotId])) {
            return;
        }

        $worker = $this->workers[$slotId];
        unset($this->workers[$slotId]);

        @fclose($worker['stdin']);
        @fclose($worker['stdout']);

        if (is_resource($worker['proc'])) {
            if ($forceKill) {
                @proc_terminate($worker['proc'], 15);
            }
            @proc_close($worker['proc']);
        }
    }
}
