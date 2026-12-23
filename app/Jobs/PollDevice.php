<?php

namespace App\Jobs;

use App\Actions\Device\CheckDeviceAvailability;
use App\Events\DevicePolled;
use App\Events\ModulePolled;
use App\Events\PollingDevice;
use App\Events\PollingModule;
use App\Exceptions\PollingFailedException;
use App\Facades\LibrenmsConfig;
use App\Facades\Rrd;
use App\Jobs\Concerns\DeviceJob;
use App\Models\Device;
use App\Models\Eventlog;
use App\Polling\Measure\Measurement;
use App\Polling\Measure\MeasurementManager;
use Carbon\Carbon;
use Illuminate\Bus\Queueable;
use Illuminate\Contracts\Queue\ShouldBeUnique;
use Illuminate\Contracts\Queue\ShouldQueue;
use Illuminate\Foundation\Bus\Dispatchable;
use Illuminate\Queue\InteractsWithQueue;
use Illuminate\Queue\Jobs\SyncJob;
use Illuminate\Queue\SerializesModels;
use Illuminate\Support\Facades\Cache;
use Illuminate\Support\Facades\Log;
use LibreNMS\Enum\PollingMethodType;
use LibreNMS\Enum\ProcessType;
use LibreNMS\Enum\Severity;
use LibreNMS\Interfaces\SupportsSubmodules;
use LibreNMS\OS;
use LibreNMS\Polling\PerDeviceMethodResults;
use LibreNMS\RRD\RrdDefinition;
use LibreNMS\RRD\RrdPath;
use LibreNMS\Util\Module;
use LibreNMS\Util\ModuleList;
use Throwable;

class PollDevice implements ShouldQueue, ShouldBeUnique
{
    use DeviceJob;
    use Dispatchable;
    use InteractsWithQueue;
    use Queueable;
    use SerializesModels;

    /** Modules that collect inventory and topology, see poller_slow_modules_interval */
    private const array SLOW_MODULES = ['arp-table', 'entity-state', 'fdb-table', 'packages', 'stp', 'vlans'];

    private ?Device $device = null;
    public int $tries = 4; // 1 + backoff() steps
    public int $timeout = 600; // < queue retry_after

    private ?array $deviceArray = null;
    /**
     * @var OS|OS\Generic
     */
    private ?OS $os = null;

    public function __construct(
        public int $device_id,
        public ModuleList $moduleList,
    ) {
    }

    /**
     * Held while the job waits and runs (up to the timeout) and across retries (most of a poll interval).
     * A lock left behind (the job was lost) holds up the device for no more than this.
     */
    public function uniqueFor(): int
    {
        return $this->timeout + DispatchPollingWork::pollFrequency();
    }

    /**
     * Each poller group has its own queue, worked by the nodes in that group
     */
    public static function queueFor(int $poller_group): string
    {
        return $poller_group ? "poll-$poller_group" : 'poll';
    }

    public function deviceId(): int
    {
        return $this->device_id;
    }

    /**
     * Tags shown in Horizon
     *
     * @return string[]
     */
    public function tags(): array
    {
        return ['poll', "device:$this->device_id"];
    }

    /**
     * Execute the job.
     */
    public function handle(): void
    {
        if (! $this->initDevice()) {
            return; // deleted or moved to another poller group after it was queued
        }

        $methodResults = new PerDeviceMethodResults($this->device);
        $this->initRrdDirectory();
        PollingDevice::dispatch($this->device);
        $this->os = OS::make($this->deviceArray);
        $this->os->setMethodResults($methodResults);

        $measurement = Measurement::start('poll');
        $measurement->manager()->checkpoint(); // don't count previous stats

        // check and save status
        app(CheckDeviceAvailability::class)->execute($methodResults, true);

        $this->pollModules();
        $methodResults->saveCheckedMethods();

        $measurement->end();

        // if modules are not overridden, record performance
        if (! $this->moduleList->hasOverride()) {
            if ($this->device->status) {
                $this->recordPerformance($measurement);
            }

            if ($this->device->polling()->isEnabled(PollingMethodType::Icmp)) {
                $this->os->enableGraph('ping_perf');
            }

            $this->os->persistGraphs($this->device->status); // save graphs but don't delete any if device is down
            Log::info(sprintf("Enabled graphs (%s): %s\n\n",
                $this->device->graphs->count(),
                $this->device->graphs->pluck('graph')->implode(' ')
            ));
        }

        // finalize the device poll
        $this->device->save();

        $device = $this->device;
        Log::info(sprintf("\n>>> Polled %s (%s) in %0.3f seconds <<<",
            $device->display,
            $this->device->device_id,
            $measurement->getDuration()));

        // add log file line, this is used by the simple python dispatcher watchdog
        Log::alert(sprintf('INFO: device:poll %s (%s) polled in %0.3fs',
            $this->device->hostname,
            $this->device->device_id,
            $measurement->getDuration()));

        // check if the poll took too long and log an event
        if ($measurement->getDuration() > LibrenmsConfig::get('rrd.step')) {
            Eventlog::log('Polling took longer than ' . round(LibrenmsConfig::get('rrd.step') / 60, 2) .
                ' minutes!  This will cause gaps in graphs.', $this->device, 'system', Severity::Error);
        }

        DevicePolled::dispatch($this->device);

        // retry down devices, the last attempt succeeds, a down device is not a failed job
        if (! $this->device->status && $this->job && ! $this->job instanceof SyncJob && $this->attempts() < $this->tries) {
            throw new PollingFailedException($this->device);
        }
    }

    /** @return array<int, int> */
    public function backoff(): array
    {
        return DispatchPollingWork::downRetryBackoff();
    }

    private function pollModules(): void
    {
        // update $device array status
        $this->deviceArray['status'] = $this->device->status;
        $this->deviceArray['status_reason'] = $this->device->status_reason;

        // import legacy garbage
        include_once base_path('includes/functions.php');
        include_once base_path('includes/common.php');
        include_once base_path('includes/polling/functions.inc.php');
        include_once base_path('includes/snmp.inc.php');

        $datastore = app('Datastore');

        foreach ($this->moduleList->modulesWithStatus(ProcessType::Poller, $this->device) as $module => $module_status) {
            $should_poll = false;
            $start_memory = memory_get_usage();
            $module_start = microtime(true);

            try {
                $instance = Module::fromName($module);
                $should_poll = $module_status->isEnabled() && $instance->shouldPoll($this->os);

                if ($should_poll && $module_status->manual === null && $this->polledRecently($module)) {
                    Log::info("#### Skipping poller module $module, polled recently ####\n");
                    $should_poll = false;
                }

                if ($should_poll) {
                    PollingModule::dispatch($this->device, $module);
                    Log::info("#### Load poller module $module ####\n");
                    Log::debug($module_status);

                    if ($instance instanceof SupportsSubmodules) {
                        $instance->setSubmodules($module_status->submodules);
                    }

                    $instance->poll($this->os, $datastore);
                    $this->rememberPolled($module);
                }
            } catch (Throwable $e) {
                // Re-throw exception if we're in running tests
                if (defined('PHPUNIT_RUNNING')) {
                    throw $e;
                }

                // isolate module exceptions so they don't disrupt the polling process
                Eventlog::log("Error polling $module module: " . class_basename($e) . '. Check log file for more details.', $this->device, 'poller', Severity::Error);
                report($e);
            }

            if ($should_poll) {
                Log::info('');
                app(MeasurementManager::class)->printChangedStats();
                Module::savePerformance($module, ProcessType::Poller, $module_start, $start_memory);
                $this->os->enableGraph('poller_modules_perf');
                Log::info("#### Unload poller module $module ####\n");
                ModulePolled::dispatch($this->device, $module);
            }
        }
    }

    private function polledRecently(string $module): bool
    {
        if ($this->slowModuleInterval($module) <= 0) {
            return false;
        }

        $last_polled = Cache::get("poller-module-polled:$this->device_id:$module");
        if ($last_polled === null) {
            return false;
        }

        // poll again right away if the device rebooted in the meantime
        return ! $this->device->uptime || $this->device->uptime >= now()->timestamp - $last_polled;
    }

    private function rememberPolled(string $module): void
    {
        $interval = $this->slowModuleInterval($module);
        if ($interval > 0 && $this->device->status) {
            // polls do not start exactly on time, end half a poll early to not skip one more
            Cache::put("poller-module-polled:$this->device_id:$module", now()->timestamp, $interval - intdiv(DispatchPollingWork::pollFrequency(), 2));
        }
    }

    private function slowModuleInterval(string $module): int
    {
        return in_array($module, self::SLOW_MODULES, true) ? (int) LibrenmsConfig::get('poller_slow_modules_interval') : 0;
    }

    private function initRrdDirectory(): void
    {
        if (LibrenmsConfig::get('rrd.enable', true)) {
            Rrd::checkDirExists(RrdPath::make($this->device->hostname));
        }
    }

    private function recordPerformance(Measurement $measurement): void
    {
        $measurement->manager()->record('device', $measurement);
        $this->device->last_polled = Carbon::now();
        $this->device->last_polled_timetaken = $measurement->getDuration();

        app('Datastore')->put($this->deviceArray, 'poller-perf', [
            'rrd_def' => RrdDefinition::make()->addDataset('poller', 'GAUGE', 0),
            'module' => 'ALL',
        ], [
            'poller' => $this->device->last_polled_timetaken,
        ]);
    }
}
