<?php

declare(strict_types=1);

require_once __DIR__ . '/../src/Config.php';
require_once __DIR__ . '/../src/HotPathEngine.php';

use FastPollerPhp\HotPathEngine;

// 1. Sensor scaling
assert(abs(HotPathEngine::scaleSensorValue(425.0, 10, 1) - 42.5) < 0.0001);
assert(abs(HotPathEngine::scaleSensorValue(12.0, 1, 100) - 1200.0) < 0.0001);

// 2. Event-driven discovery detection (reboot + ifNumber change)
$eng = new HotPathEngine();
assert($eng->detectDiscoveryEvents(10, 500000, 48, 1000) === []);
$ev1 = $eng->detectDiscoveryEvents(10, 1200, 48, 1060);
assert(count($ev1) === 1 && $ev1[0]['reason'] === 'reboot_detected');
$ev2 = $eng->detectDiscoveryEvents(10, 7200, 52, 1120);
assert(count($ev2) === 1 && $ev2[0]['reason'] === 'if_number_changed');

// 3. In-memory sensor threshold alerting + cooldown
$sensor = ['sensor_id' => 99, 'descr' => 'CPU Temp', 'limit_high' => 80.0, 'limit_low' => 5.0];
assert($eng->evaluateSensorAlert(10, $sensor, 55.0, 1000) === null);
$al1 = $eng->evaluateSensorAlert(10, $sensor, 85.5, 1060, 300);
assert($al1 !== null && $al1['entity_id'] === 99 && $al1['severity'] === 'critical');
// Within cooldown -> suppressed
assert($eng->evaluateSensorAlert(10, $sensor, 86.0, 1120, 300) === null);
// Recovery clears cooldown
assert($eng->evaluateSensorAlert(10, $sensor, 70.0, 1180, 300) === null);
assert($eng->evaluateSensorAlert(10, $sensor, 84.0, 1240, 300) !== null);

// 4. Port down transition alerting
$pAl = $eng->evaluatePortDownAlert(10, 501, 'Gi0/1', 'up', 'down', 'up', 1240);
assert($pAl !== null && $pAl['entity_type'] === 'port');
assert($eng->evaluatePortDownAlert(10, 501, 'Gi0/1', 'down', 'down', 'up', 1300) === null);

// 5. Telemetry SQL flush throttle
assert($eng->shouldFlushTelemetrySql(1000, 300) === true);
assert($eng->shouldFlushTelemetrySql(1100, 300) === false);
assert($eng->shouldFlushTelemetrySql(1300, 300) === true);
assert($eng->shouldFlushTelemetrySql(1400, 0) === false);

echo "HOTPATH_ENGINE_TEST_OK\n";
