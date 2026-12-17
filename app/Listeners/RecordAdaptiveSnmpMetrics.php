<?php

declare(strict_types=1);

namespace App\Listeners;

use App\Events\SnmpQueryExecuted;
use LibreNMS\Polling\SnmpAdaptiveProfiler;

class RecordAdaptiveSnmpMetrics
{
    public function handle(SnmpQueryExecuted $event): void
    {
        if (! SnmpAdaptiveProfiler::isEnabled()) {
            return;
        }

        app(SnmpAdaptiveProfiler::class)->recordQuery($event);
    }
}
