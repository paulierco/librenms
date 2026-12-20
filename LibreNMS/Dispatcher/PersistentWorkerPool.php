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
     *     device_id: ?int,
     *     job_id: ?string,
     *     spawned_at: float,
     *     started_at: float,
     *     timeout: float,
     *     on_complete: ?callable
     * }>
     */
    private array $workers = [];

    private const int MAX_STDOUT_BUF_BYTES = 1_048_576;

    private const int MAX_READS_PER_TICK = 16;

    /**
     * Workers sent SIGTERM that are being reaped non-blockingly with a bounded SIGKILL grace period.
     * Any execution-lock release callback is held here until the child process actually exits.
     *
     * @var list<array{proc: resource, killed_at: float, on_complete: ?callable, device_id: ?int}>
     */
    private array $terminating = [];

    private int $nextSlotId = 1;

    private int $completed = 0;

    private int $failed = 0;

    private int $timedOut = 0;

    private int $spawnedWorkers = 0;

    private bool $draining = false;

    public function __construct(
        private int $maxWorkers,
        private readonly MemoryPressureGate $memGate,
        private readonly string $lnmsBin,
        private readonly string $baseDir,
        private readonly int $maxJobsPerWorker = 200,
        private readonly int $maxMemoryMb = 256,
        private readonly int $maxUptimeSeconds = 900,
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

    /**
     * @phpstan-impure
     */
    public function hasCapacity(): bool
    {
        if (($this->activeCount() + count($this->terminating)) >= $this->maxWorkers) {
            return false;
        }

        foreach ($this->workers as $worker) {
            if (! $worker['busy']) {
                return true;
            }
        }

        return (count($this->workers) + count($this->terminating)) < $this->maxWorkers && ! $this->memGate->isUnderPressure();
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

    /**
     * @return list<string>
     */
    public function activeJobIds(): array
    {
        $ids = [];
        foreach ($this->workers as $worker) {
            if ($worker['busy'] && $worker['job_id'] !== null) {
                $ids[] = $worker['job_id'];
            }
        }

        return $ids;
    }

    /**
     * Stop keeping idle workers alive and allow busy workers to finish naturally before shutdown.
     */
    public function beginDrain(): void
    {
        $this->draining = true;
        foreach (array_keys($this->workers) as $slotId) {
            if (! $this->workers[$slotId]['busy']) {
                @fwrite($this->workers[$slotId]['stdin'], "quit\n");
                $this->destroyWorker($slotId, forceKill: false);
            }
        }
    }

    public function poolSize(): int
    {
        return count($this->workers);
    }

    public function isDeviceInFlight(int $deviceId): bool
    {
        foreach ($this->workers as $worker) {
            if ($worker['busy'] && $worker['device_id'] === $deviceId) {
                return true;
            }
        }

        return array_any($this->terminating, static fn ($entry): bool => $entry['device_id'] === $deviceId);
    }

    public function dispatch(
        string $jobId,
        int $deviceId,
        float $timeout,
        ?callable $onComplete = null,
    ): bool {
        if (($this->activeCount() + count($this->terminating)) >= $this->maxWorkers || $this->isDeviceInFlight($deviceId)) {
            return false;
        }

        $slotId = $this->findIdleWorker();
        if ($slotId === null) {
            if ((count($this->workers) + count($this->terminating)) >= $this->maxWorkers || $this->memGate->isUnderPressure()) {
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
        $this->workers[$slotId]['device_id'] = $deviceId;
        $this->workers[$slotId]['job_id'] = $jobId;
        $this->workers[$slotId]['started_at'] = microtime(true);
        $this->workers[$slotId]['timeout'] = $timeout;
        $this->workers[$slotId]['on_complete'] = $onComplete;

        return true;
    }

    /**
     * Poll all workers non-blockingly for completed jobs, timeouts, and recycled/exited processes.
     *
     * @return list<array{id: string, exit_code: int, duration: float, timed_out: bool, missing_ack: bool, error: ?string}>
     */
    public function poll(): array
    {
        $finished = [];
        $now = microtime(true);
        $this->reapTerminating($now);

        foreach (array_keys($this->workers) as $slotId) {
            if (! isset($this->workers[$slotId])) {
                continue;
            }

            $this->drainAndParseStdout($slotId, $now, $finished, self::MAX_READS_PER_TICK);

            if (! isset($this->workers[$slotId])) {
                continue;
            }

            $status = proc_get_status($this->workers[$slotId]['proc']);
            if (! $status['running']) {
                if ($this->workers[$slotId]['busy']) {
                    // One final non-blocking drain in case the worker flushed DONE_PREFIX right before exiting
                    $this->drainAndParseStdout($slotId, $now, $finished, 64);
                }
                if (isset($this->workers[$slotId]) && $this->workers[$slotId]['busy']) {
                    $jobId = $this->workers[$slotId]['job_id'] ?? 'poll:unknown';
                    $duration = $now - $this->workers[$slotId]['started_at'];
                    $cb = $this->workers[$slotId]['on_complete'];
                    $this->failed++;
                    if ($cb !== null) {
                        $cb();
                    }
                    $exitCode = (int) $status['exitcode'];
                    $finished[] = [
                        'id' => $jobId,
                        'exit_code' => $exitCode > 0 ? $exitCode : 1,
                        'duration' => $duration,
                        'timed_out' => false,
                        'missing_ack' => true,
                        'error' => 'worker exited before completion frame',
                    ];
                }
                if (isset($this->workers[$slotId])) {
                    $this->destroyWorker($slotId, forceKill: false);
                }
                continue;
            }

            // Retire aged idle workers from parent cleanly (prevents TOCTOU race with child self-exit)
            if (! $this->workers[$slotId]['busy'] && ($now - $this->workers[$slotId]['spawned_at']) >= $this->maxUptimeSeconds) {
                @fwrite($this->workers[$slotId]['stdin'], "quit\n");
                $this->destroyWorker($slotId, forceKill: false);
                continue;
            }

            if ($this->workers[$slotId]['busy'] && ($now - $this->workers[$slotId]['started_at']) > $this->workers[$slotId]['timeout']) {
                $jobId = $this->workers[$slotId]['job_id'] ?? 'poll:unknown';
                $deviceId = $this->workers[$slotId]['device_id'];
                $duration = $now - $this->workers[$slotId]['started_at'];
                $cb = $this->workers[$slotId]['on_complete'];
                $this->timedOut++;
                $this->failed++;
                // Retain execution-lock callback & device_id until the timed-out child has actually exited
                $this->destroyWorker($slotId, forceKill: true, onComplete: $cb, deviceId: $deviceId);
                $finished[] = [
                    'id' => $jobId,
                    'exit_code' => 124,
                    'duration' => $duration,
                    'timed_out' => true,
                    'missing_ack' => false,
                    'error' => 'worker exceeded poll timeout',
                ];
            }
        }

        return $finished;
    }

    /**
     * @param  list<array{id: string, exit_code: int, duration: float, timed_out: bool, missing_ack: bool, error: ?string}>  $finished
     */
    private function drainAndParseStdout(int $slotId, float $now, array &$finished, int $maxReads): void
    {
        if (! isset($this->workers[$slotId])) {
            return;
        }

        // Drain available stdout non-blockingly with a per-tick read cap to prevent event-loop starvation
        $reads = 0;
        while ($reads < $maxReads && ($chunk = @fread($this->workers[$slotId]['stdout'], 65536)) !== false && $chunk !== '') {
            $reads++;
            $this->workers[$slotId]['buf'] .= $chunk;
            if (strlen($this->workers[$slotId]['buf']) > self::MAX_STDOUT_BUF_BYTES) {
                $this->workers[$slotId]['buf'] = substr($this->workers[$slotId]['buf'], -65536);
            }
        }

        while (isset($this->workers[$slotId]) && ($nlPos = strpos($this->workers[$slotId]['buf'], "\n")) !== false) {
            $line = trim(substr($this->workers[$slotId]['buf'], 0, $nlPos));
            $this->workers[$slotId]['buf'] = substr($this->workers[$slotId]['buf'], $nlPos + 1);

            // Only accept DONE_PREFIX when worker is actually busy and JSON device_id matches the dispatched job
            $markerPos = strpos($line, PollerWorker::DONE_PREFIX);
            if ($markerPos !== false && $this->workers[$slotId]['busy']) {
                $json = substr($line, $markerPos + strlen(PollerWorker::DONE_PREFIX));
                $decoded = json_decode($json, true);
                $expectedDid = $this->workers[$slotId]['device_id'];
                if (! is_array($decoded) || ($expectedDid !== null && (int) ($decoded['device_id'] ?? -1) !== $expectedDid)) {
                    continue;
                }
                $ok = (bool) ($decoded['ok'] ?? false);
                $recycling = ! empty($decoded['recycling']);
                $rawError = isset($decoded['error']) && is_string($decoded['error']) ? trim($decoded['error']) : '';
                $error = $rawError !== '' ? mb_substr($rawError, 0, 200) : null;
                $exitCode = $ok ? 0 : (isset($decoded['exit_code']) && (int) $decoded['exit_code'] > 0 ? (int) $decoded['exit_code'] : 1);
                $duration = isset($decoded['duration'])
                    ? (float) $decoded['duration']
                    : ($now - $this->workers[$slotId]['started_at']);

                $jobId = $this->workers[$slotId]['job_id'] ?? 'poll:unknown';
                $cb = $this->workers[$slotId]['on_complete'];

                $this->workers[$slotId]['busy'] = false;
                $this->workers[$slotId]['device_id'] = null;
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
                    'exit_code' => $exitCode,
                    'duration' => $duration,
                    'timed_out' => false,
                    'missing_ack' => false,
                    'error' => $error,
                ];

                // Retire draining, recycling, or surplus workers immediately before another job can be written to their stdin
                if ($this->draining || $recycling || count($this->workers) > $this->maxWorkers) {
                    if (! $recycling) {
                        @fwrite($this->workers[$slotId]['stdin'], "quit\n");
                    }
                    $this->destroyWorker($slotId, forceKill: false);
                    break;
                }
            }
        }
    }

    public function terminateAll(): void
    {
        foreach (array_keys($this->workers) as $slotId) {
            $isBusy = $this->workers[$slotId]['busy'];
            $cb = $isBusy ? $this->workers[$slotId]['on_complete'] : null;
            $deviceId = $isBusy ? $this->workers[$slotId]['device_id'] : null;
            @fwrite($this->workers[$slotId]['stdin'], "quit\n");
            $this->destroyWorker($slotId, forceKill: true, onComplete: $cb, deviceId: $deviceId);
        }

        // Wait briefly for terminating workers, then SIGKILL and fire release callbacks
        $deadline = microtime(true) + 2.0;
        while ($this->terminating !== [] && microtime(true) < $deadline) {
            $this->reapTerminating(microtime(true));
            if ($this->terminating !== []) {
                usleep(20_000);
            }
        }
        foreach ($this->terminating as $entry) {
            if (is_resource($entry['proc'])) {
                @proc_terminate($entry['proc'], 9);
                @proc_close($entry['proc']);
            }
            if ($entry['on_complete'] !== null) {
                ($entry['on_complete'])();
            }
        }
        $this->terminating = [];
    }

    public function terminatingCount(): int
    {
        return count($this->terminating);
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
        $now = microtime(true);
        foreach ($this->workers as $slotId => $worker) {
            if (! $worker['busy']) {
                $status = proc_get_status($worker['proc']);
                if ($status['running'] && ($now - $worker['spawned_at']) < $this->maxUptimeSeconds) {
                    return $slotId;
                }
                if ($status['running']) {
                    @fwrite($worker['stdin'], "quit\n");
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
            '--max-uptime=' . $this->maxUptimeSeconds,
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
            'device_id' => null,
            'job_id' => null,
            'spawned_at' => microtime(true),
            'started_at' => 0.0,
            'timeout' => 300.0,
            'on_complete' => null,
        ];

        return $slotId;
    }

    private function destroyWorker(int $slotId, bool $forceKill, ?callable $onComplete = null, ?int $deviceId = null): void
    {
        if (! isset($this->workers[$slotId])) {
            return;
        }

        $worker = $this->workers[$slotId];
        unset($this->workers[$slotId]);

        @fclose($worker['stdin']);
        @fclose($worker['stdout']);

        if (is_resource($worker['proc'])) {
            $status = proc_get_status($worker['proc']);
            if ($status['running']) {
                if ($forceKill) {
                    @proc_terminate($worker['proc'], 15);
                }
                // Reap non-blockingly in poll() with bounded SIGKILL escalation; release lock only after confirmed exit
                $this->terminating[] = [
                    'proc' => $worker['proc'],
                    'killed_at' => microtime(true),
                    'on_complete' => $onComplete,
                    'device_id' => $deviceId,
                ];

                return;
            }
            @proc_close($worker['proc']);
        }

        if ($onComplete !== null) {
            $onComplete();
        }
    }

    private function reapTerminating(float $now): void
    {
        foreach ($this->terminating as $idx => $entry) {
            if (! is_resource($entry['proc'])) {
                $cb = $entry['on_complete'];
                unset($this->terminating[$idx]);
                if ($cb !== null) {
                    $cb();
                }
                continue;
            }
            $status = proc_get_status($entry['proc']);
            if (! $status['running']) {
                @proc_close($entry['proc']);
                $cb = $entry['on_complete'];
                unset($this->terminating[$idx]);
                if ($cb !== null) {
                    $cb();
                }
                continue;
            }
            if (($now - $entry['killed_at']) >= 5.0) {
                @proc_terminate($entry['proc'], 9);
            }
        }
        if ($this->terminating !== []) {
            $this->terminating = array_values($this->terminating);
        }
    }
}
