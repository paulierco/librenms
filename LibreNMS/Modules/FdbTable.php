<?php

namespace LibreNMS\Modules;

use App\Events\SnmpQueryExecuted;
use App\Models\Device;
use App\Models\PortsFdb;
use Carbon\Carbon;
use Illuminate\Database\Eloquent\Collection;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Event;
use Illuminate\Support\Facades\Log;
use Illuminate\Support\Facades\Schema;
use LibreNMS\DB\BulkTableSync;
use LibreNMS\Enum\PollingMethodType;
use LibreNMS\Interfaces\Data\DataStorageInterface;
use LibreNMS\Interfaces\Module;
use LibreNMS\OS;
use LibreNMS\Traits\RequiresPollingMethod;
use LibreNMS\Util\PortActivityTracker;

class FdbTable implements Module
{
    use RequiresPollingMethod;

    /** @var array<int, array{queries: int, connection_errors: int, nonzero_exit: int}> */
    private static array $activeWalkStats = [];

    private static ?int $registeredDispatcherId = null;

    /**
     * @return string[]
     */
    public function dependencies(): array
    {
        return ['ports'];
    }

    /**
     * @return PollingMethodType[]
     */
    public function pollingMethods(Device $device): array
    {
        return [PollingMethodType::Snmp];
    }

    /**
     * @inheritDoc
     */
    public function discover(OS $os): void
    {
        $device = $os->getDevice();
        $deviceId = (int) $device->device_id;

        self::registerWalkListener();
        self::$activeWalkStats[$deviceId] = [
            'queries' => 0,
            'connection_errors' => 0,
            'nonzero_exit' => 0,
        ];
        try {
            $rawRows = $os->discoverFdbTable();
        } finally {
            $walkStats = self::finishWalkStats($deviceId);
        }

        $rows = $rawRows
            ->filter(fn (PortsFdb $fdb): bool => strlen((string) $fdb->mac_address) === 12);
        $sync = new BulkTableSync($device->portsFdb(), 'mac_address');
        // Retain history, refresh last-seen time, and preserve known ports when
        // an agent returns an incomplete bridge port table.
        $counts = $sync->sync($rows, Carbon::now()->toDateTimeString(), function (array $row, array $existing): array {
            $row['port_id'] = $row['port_id'] ?: $existing['port_id'];

            return $row;
        });
        Log::info("FDB: {$counts['inserted']} added, {$counts['updated']} updated, {$counts['unchanged']} unchanged, {$counts['deleted']} duplicates removed");

        if ($rows->isNotEmpty()) {
            $macObservations = [];
            $unresolvedMacs = [];
            foreach ($rows as $fdb) {
                $pid = (int) ($fdb->port_id ?? 0);
                $macStr = (string) $fdb->mac_address;
                $vlanId = max(0, (int) ($fdb->vlan ?? 0));
                if ($pid <= 0) {
                    if ($macStr !== '') {
                        $unresolvedMacs[] = "{$vlanId}:{$macStr}";
                    }
                    continue;
                }
                $macObservations[] = [
                    'device_id' => $deviceId,
                    'port_id' => $pid,
                    'mac_address' => $macStr,
                    'vlan_id' => $vlanId,
                ];
            }
            PortActivityTracker::recordMacObservations($deviceId, $macObservations, null, 3600, $unresolvedMacs);
        } elseif ($rawRows->isEmpty() && $walkStats['queries'] > 0 && $walkStats['connection_errors'] === 0 && $walkStats['nonzero_exit'] === 0) {
            PortActivityTracker::recordMacObservations($deviceId, []);
        }
    }

    /**
     * @return array{queries: int, connection_errors: int, nonzero_exit: int}
     */
    private static function finishWalkStats(int $deviceId): array
    {
        $stats = self::$activeWalkStats[$deviceId] ?? [
            'queries' => 0,
            'connection_errors' => 0,
            'nonzero_exit' => 0,
        ];
        unset(self::$activeWalkStats[$deviceId]);

        return $stats;
    }

    private static function registerWalkListener(): void
    {
        $dispatcher = Event::getFacadeRoot();
        if (! is_object($dispatcher)) {
            return;
        }

        $id = spl_object_id($dispatcher);
        if (self::$registeredDispatcherId === $id) {
            return;
        }
        self::$registeredDispatcherId = $id;

        Event::listen(SnmpQueryExecuted::class, static function (SnmpQueryExecuted $event): void {
            $deviceId = $event->device?->device_id;
            if ($deviceId === null || ! isset(self::$activeWalkStats[$deviceId])) {
                return;
            }

            self::$activeWalkStats[$deviceId]['queries']++;
            if ($event->response->hasConnectionError()) {
                self::$activeWalkStats[$deviceId]['connection_errors']++;
            } elseif ($event->response->exitCode !== 0) {
                self::$activeWalkStats[$deviceId]['nonzero_exit']++;
            }
        });
    }

    /**
     * @inheritDoc
     */
    public function poll(OS $os, DataStorageInterface $datastore): void
    {
        $this->discover($os);
    }

    /**
     * @inheritDoc
     */
    public function dataExists(Device $device): bool
    {
        return $device->portsFdb()->exists();
    }

    /**
     * @inheritDoc
     */
    public function cleanup(Device $device): int
    {
        if (Schema::hasTable('mac_port_history')) {
            DB::table('mac_port_history')->where('device_id', $device->device_id)->delete();
        }

        return $device->portsFdb()->delete();
    }

    /**
     * @return array{ports_fdb: Collection<int, PortsFdb>}|null
     */
    public function dump(Device $device, string $type): ?array
    {
        if ($type !== 'discovery') {
            return null;
        }

        return [
            'ports_fdb' => $device->portsFdb()
                ->leftJoin('ports', 'ports_fdb.port_id', 'ports.port_id')
                ->orderBy('ports.ifIndex')->orderBy('ports_fdb.vlan')->orderBy('ports_fdb.mac_address')
                ->select(['ports_fdb.*', 'ports.ifIndex'])
                ->get()
                ->makeHidden(['ports_fdb_id', 'device_id', 'port_id', 'created_at', 'updated_at']),
        ];
    }
}
