<?php

declare(strict_types=1);

namespace LibreNMS\Interfaces;

interface ReportsRefreshCompletion
{
    /**
     * Whether the most recent poll or discovery refresh completed without a transient data-source failure.
     */
    public function lastRefreshCompleted(): bool;
}
