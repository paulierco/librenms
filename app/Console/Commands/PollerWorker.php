<?php

declare(strict_types=1);

namespace App\Console\Commands;

use App\Console\LnmsCommand;
use App\Facades\LibrenmsConfig;
use App\Jobs\PollDevice;
use App\Providers\DatastoreServiceProvider;
use Illuminate\Contracts\Bus\Dispatcher;
use Illuminate\Support\Facades\Cache;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Facade;
use LibreNMS\Data\Store\Datastore;
use LibreNMS\Data\Store\InfluxDBv2;
use LibreNMS\Data\Store\Kafka;
use LibreNMS\Util\ModuleList;
use Symfony\Component\Console\Input\InputOption;

/**
 * Long-lived persistent poller worker that boots Laravel once (with OPcache + JIT)
 * and polls device IDs read line-by-line from STDIN.
 */
class PollerWorker extends LnmsCommand
{
    public const READY_MARKER = '__LNMS_WORKER_READY__';

    public const DONE_PREFIX = '__LNMS_WORKER_DONE__ ';

    protected $name = 'poller:worker';

    protected $description = 'Run a persistent warm PHP poller worker reading device IDs from STDIN';

    private bool $running = true;

    public function __construct()
    {
        parent::__construct();
        $this->addOption('max-jobs', null, InputOption::VALUE_REQUIRED, 'Recycle worker cleanly after this many polled devices', '200');
        $this->addOption('max-memory', null, InputOption::VALUE_REQUIRED, 'Recycle worker cleanly above this memory limit (MB)', '256');
        $this->addOption('max-uptime', null, InputOption::VALUE_REQUIRED, 'Recycle worker cleanly after this many seconds (stays below rrdtool 1200s timeout)', '900');
    }

    public function handle(Dispatcher $dispatcher): int
    {
        $maxJobs = max(1, (int) $this->option('max-jobs'));
        $maxMemoryMb = max(64, (int) $this->option('max-memory'));
        $maxUptime = max(60, (int) $this->option('max-uptime'));
        $workerStartedAt = time();
        $moduleList = new ModuleList();

        $this->running = true;
        if (function_exists('pcntl_async_signals') && function_exists('pcntl_signal')) {
            pcntl_async_signals(true);
            $stop = function (): void {
                $this->running = false;
            };
            pcntl_signal(SIGTERM, $stop);
            pcntl_signal(SIGINT, $stop);
        }

        // Signal parent dispatcher that Laravel bootstrap is complete
        fwrite(STDOUT, self::READY_MARKER . "\n");
        fflush(STDOUT);

        $jobs = 0;
        $lastConfigReload = time();
        // Keep idle self-exit 60s above maxUptime so the parent pool retires aged idle workers first without TOCTOU races
        $idleMaxUptime = $maxUptime + 60;

        while ($this->running) {
            // Safety fallback: self-exit while idle if orphaned or parent did not retire us (prevents MySQL/RrdProcess expiry)
            if ((time() - $workerStartedAt) >= $idleMaxUptime) {
                break;
            }

            $read = [STDIN];
            $write = null;
            $except = null;
            $ready = @stream_select($read, $write, $except, 5, 0);
            if ($ready === false) {
                // @phpstan-ignore booleanNot.alwaysFalse (mutated asynchronously by POSIX signal handler)
                if (! $this->running) {
                    break;
                }
                continue;
            }
            if ($ready === 0) {
                continue;
            }

            $line = fgets(STDIN);
            if ($line === false) {
                break;
            }

            $trimmed = trim($line);
            if ($trimmed === '' || $trimmed === 'quit') {
                if ($trimmed === 'quit') {
                    break;
                }
                continue;
            }

            $deviceId = (int) $trimmed;
            if ($deviceId <= 0) {
                continue;
            }

            $started = microtime(true);
            $ok = true;
            $error = null;

            // Buffer stdout during device poll so legacy echo/notices without trailing newline never corrupt IPC framing
            $obLevel = ob_get_level();
            ob_start();
            try {
                // Reset per-device scoped bindings & facade caches just like PerDeviceProcess
                app()->forgetScopedInstances();
                Facade::clearResolvedInstances();
                try {
                    Cache::driver('array')->flush();
                } catch (\Throwable) {
                    // Best effort
                }

                $now = time();
                if (($now - $lastConfigReload) >= 60) {
                    LibrenmsConfig::reload();
                    DatastoreServiceProvider::reset(app());
                    $lastConfigReload = $now;
                }

                $dispatcher->dispatchNow(new PollDevice($deviceId, $moduleList));
            } catch (\Throwable $throwable) {
                $ok = false;
                $error = $throwable->getMessage();
            } finally {
                while (ob_get_level() > $obLevel) {
                    ob_end_clean();
                }

                // Roll back any leaked DB transactions so subsequent devices start cleanly
                try {
                    while (DB::transactionLevel() > 0) {
                        DB::rollBack();
                    }
                } catch (\Throwable) {
                    // Best effort
                }

                // Flush buffered datastores without breaking persistent handles on subsequent devices
                try {
                    if (app()->resolved('Datastore')) {
                        /** @var Datastore $ds */
                        $ds = app('Datastore');
                        $resetInfluxV2 = false;
                        $resetKafka = false;
                        foreach ($ds->getStores() as $store) {
                            if ($store instanceof InfluxDBv2) {
                                // InfluxDBv2::terminate() permanently closes its WriteApi; drop & recreate it cleanly
                                $resetInfluxV2 = true;
                                continue;
                            }
                            if ($store instanceof Kafka) {
                                // Kafka::terminate() sets $this->client = null; drop & recreate store + producer cleanly
                                $resetKafka = true;
                                continue;
                            }
                            $store->terminate();
                        }
                        if ($resetInfluxV2 || $resetKafka) {
                            if ($resetInfluxV2) {
                                app()->forgetInstance(InfluxDBv2::class);
                            }
                            if ($resetKafka) {
                                app()->forgetInstance(Kafka::class);
                                app()->forgetInstance(\RdKafka\Producer::class);
                            }
                            app()->forgetInstance('Datastore');
                            Facade::clearResolvedInstance('Datastore');
                            unset($ds, $store);
                        }
                    }
                } catch (\Throwable) {
                    // Best effort
                }
            }

            $jobs++;
            if (function_exists('gc_collect_cycles')) {
                gc_collect_cycles();
            }

            $memMb = round(memory_get_usage(true) / 1048576, 1);
            $duration = round(microtime(true) - $started, 3);
            if (! is_finite($memMb)) {
                $memMb = 0.0;
            }
            if (! is_finite($duration)) {
                $duration = 0.0;
            }
            $willRecycle = $jobs >= $maxJobs || $memMb >= $maxMemoryMb || (time() - $workerStartedAt) >= $maxUptime;

            $payload = [
                'ok' => $ok,
                'device_id' => $deviceId,
                'duration' => $duration,
                'jobs' => $jobs,
                'mem_mb' => $memMb,
                'recycling' => $willRecycle,
            ];
            if ($error !== null) {
                $payload['error'] = mb_substr($error, 0, 200);
            }

            $encoded = json_encode($payload, JSON_INVALID_UTF8_SUBSTITUTE)
                ?: sprintf('{"ok":false,"device_id":%d,"recycling":%s}', $deviceId, $willRecycle ? 'true' : 'false');
            fwrite(STDOUT, "\n" . self::DONE_PREFIX . $encoded . "\n");
            fflush(STDOUT);

            if ($willRecycle) {
                break;
            }
        }

        return self::SUCCESS;
    }
}
