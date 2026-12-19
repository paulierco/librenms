<?php

declare(strict_types=1);

namespace App\Console\Commands;

use App\Console\LnmsCommand;
use LibreNMS\FastEvents\AsyncEventReceiver;
use Symfony\Component\Console\Input\InputOption;

class FastEventsRun extends LnmsCommand
{
    protected $name = 'fast-events:run';

    protected $description = 'Run the pure-PHP async UDP syslog & SNMPv2c trap sidecar with batched DB writes and real-time poll triggers';

    public function __construct()
    {
        parent::__construct();
        $this->addOption('bind', 'b', InputOption::VALUE_REQUIRED, 'Bind IP address', '0.0.0.0');
        $this->addOption('syslog-port', null, InputOption::VALUE_REQUIRED, 'UDP port for syslog (0 to disable)', '5514');
        $this->addOption('trap-port', null, InputOption::VALUE_REQUIRED, 'UDP port for SNMPv2c traps (0 to disable)', '5162');
        $this->addOption('flush-ms', null, InputOption::VALUE_REQUIRED, 'Batch flush interval in milliseconds', '1000');
        $this->addOption('redis-prefix', null, InputOption::VALUE_REQUIRED, 'Redis key prefix for poll triggers', 'librenms:fastevents');
    }

    public function handle(): int
    {
        $bind = (string) $this->option('bind');
        $syslogPort = max(0, (int) $this->option('syslog-port'));
        $trapPort = max(0, (int) $this->option('trap-port'));
        $flushMs = max(100, (int) $this->option('flush-ms'));
        $redisPrefix = (string) $this->option('redis-prefix');

        $this->info(sprintf(
            'Pure-PHP fast-events receiver started (bind=%s, syslog_udp=%d, trap_udp=%d, flush=%dms)',
            $bind,
            $syslogPort,
            $trapPort,
            $flushMs
        ));

        $receiver = new AsyncEventReceiver();

        return $receiver->run($bind, $syslogPort, $trapPort, $flushMs, $redisPrefix);
    }
}
