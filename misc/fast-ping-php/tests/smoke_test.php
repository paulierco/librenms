<?php

declare(strict_types=1);

require_once __DIR__ . '/../src/Config.php';
require_once __DIR__ . '/../src/AsyncIcmpPinger.php';

use FastPingPhp\AsyncIcmpPinger;
use FastPingPhp\Config;

$toml = Config::parseToml("[general]\ninterval_secs = 15\ncount = 3\n");
assert($toml['general']['interval_secs'] === 15);
assert($toml['general']['count'] === 3);

$pkt = AsyncIcmpPinger::buildEchoRequest(7, 12345, 2, 0x11223344);
assert(strlen($pkt) === 17);
assert(ord($pkt[0]) === 8 && ord($pkt[1]) === 0);
assert(AsyncIcmpPinger::checksum($pkt) === 0);

echo "FAST_PING_PHP_SMOKE_OK\n";
