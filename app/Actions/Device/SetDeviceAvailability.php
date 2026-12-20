<?php

namespace App\Actions\Device;

use App\Models\Device;
use App\Models\DevicePollingMethod;
use LibreNMS\Enum\PollingMethodType;

class SetDeviceAvailability
{
    /**
     * Set status and status_reason fields based on availability results.
     * Does not persist to the database unless $commit is true.
     *
     * @param  bool  $commit  Save changes to the database
     * @param  list<PollingMethodType>  $skippedMethods  Methods skipped during this cycle
     * @return bool true if the status changed
     */
    public function execute(Device $device, bool $commit = true, array $skippedMethods = []): bool
    {
        $failedAvailabilityMethods = $device->polling()->failedAvailabilityChecks()
            ->reject(fn (DevicePollingMethod $method): bool => in_array($method->method_type, $skippedMethods, true))
            ->values();

        $device->status = $failedAvailabilityMethods->isEmpty();
        $device->status_reason = $failedAvailabilityMethods->map(fn ($m) => $m->method_type->value)->implode(',');

        $changed = $device->isDirty('status');

        if ($commit) {
            $device->save();
        }

        return $changed;
    }
}
