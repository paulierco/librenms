<?php

declare(strict_types=1);

namespace App\Listeners;

use App\Events\DevicePolled;
use LibreNMS\Polling\SnmpAdaptiveProfiler;

class PersistAdaptiveSnmpProfile
{
    public function handle(DevicePolled $event): void
    {
        if (! SnmpAdaptiveProfiler::isEnabled()) {
            return;
        }

        app(SnmpAdaptiveProfiler::class)->finalizePoll($event->device);
    }
}
