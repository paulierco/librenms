<?php

declare(strict_types=1);

namespace LibreNMS\FastPoller;

final class Db
{
    public \PDO $pdo;
    private string $appKeyRaw = '';
    public bool $hasPollingMethodsSecrets;
    public bool $hasLegacySnmpCols;

    public function __construct(string $mysqlUrl, string $appKey = '')
    {
        $u = parse_url($mysqlUrl);
        if ($u === false) {
            throw new \RuntimeException("Invalid database.url: {$mysqlUrl}");
        }
        $host = $u['host'] ?? '127.0.0.1';
        $port = $u['port'] ?? 3306;
        $db = ltrim($u['path'] ?? '/librenms', '/');
        $user = urldecode($u['user'] ?? 'librenms');
        $pass = urldecode($u['pass'] ?? '');

        $dsn = "mysql:host={$host};port={$port};dbname={$db};charset=utf8mb4";
        $this->pdo = new \PDO($dsn, $user, $pass, [
            \PDO::ATTR_ERRMODE => \PDO::ERRMODE_EXCEPTION,
            \PDO::ATTR_DEFAULT_FETCH_MODE => \PDO::FETCH_ASSOC,
            \PDO::ATTR_EMULATE_PREPARES => false,
        ]);

        if (trim($appKey) !== '') {
            $this->appKeyRaw = self::parseAppKey($appKey);
        }
        $this->detectSchema();
    }

    public static function parseAppKey(string $appKey): string
    {
        $k = trim($appKey);
        if (str_starts_with($k, 'base64:')) {
            $dec = base64_decode(substr($k, 7), true);
            if ($dec === false) {
                throw new \RuntimeException('Invalid base64 APP_KEY');
            }

            return $dec;
        }

        return $k;
    }

    /** @return array<string, mixed>|null */
    public static function decryptLaravelSecret(string $payloadB64, string $keyRaw): ?array
    {
        $json = base64_decode($payloadB64, true);
        if ($json === false) {
            return null;
        }
        $obj = json_decode($json, true);
        if (! is_array($obj) || ! isset($obj['iv'], $obj['value'], $obj['mac'])) {
            return null;
        }
        $calc = hash_hmac('sha256', $obj['iv'] . $obj['value'], $keyRaw);
        if (! hash_equals($calc, (string) $obj['mac'])) {
            return null;
        }
        $iv = base64_decode((string) $obj['iv'], true);
        $cipher = base64_decode((string) $obj['value'], true);
        if ($iv === false || $cipher === false) {
            return null;
        }
        $algo = strlen($keyRaw) === 32 ? 'aes-256-cbc' : 'aes-128-cbc';
        $plain = openssl_decrypt($cipher, $algo, $keyRaw, OPENSSL_RAW_DATA, $iv);
        if ($plain === false) {
            return null;
        }
        // Laravel Crypt::encrypt wraps strings in PHP serialize s:N:"...";
        if (str_starts_with($plain, 's:')) {
            $unser = @unserialize($plain, ['allowed_classes' => false]);
            if (is_string($unser)) {
                $plain = $unser;
            }
        }
        $decoded = json_decode($plain, true);

        return is_array($decoded) ? $decoded : null;
    }

    private function detectSchema(): void
    {
        $stmt = $this->pdo->query(
            'SELECT TABLE_NAME, COLUMN_NAME FROM INFORMATION_SCHEMA.COLUMNS '
            . "WHERE TABLE_SCHEMA = DATABASE() AND TABLE_NAME IN (\x27devices\x27,\x27device_polling_methods\x27,\x27secrets\x27)"
        );
        $cols = [];
        foreach ($stmt->fetchAll() as $r) {
            $cols[$r['TABLE_NAME']][$r['COLUMN_NAME']] = true;
        }
        $this->hasPollingMethodsSecrets = isset($cols['device_polling_methods']['secret_id'], $cols['secrets']['data']);
        $this->hasLegacySnmpCols = isset($cols['devices']['community'], $cols['devices']['snmpver']);
    }

    /**
     * @param  int[]  $pollerGroups
     * @return array<int, array<string, mixed>>
     */
    public function loadInventory(array $pollerGroups): array
    {
        $devices = [];
        $params = [];
        if ($this->hasPollingMethodsSecrets) {
            $sql = 'SELECT d.device_id, d.hostname, d.overwrite_ip, d.ip, d.poller_group, '
                 . 'CAST(dpm.settings AS CHAR) AS snmp_settings, s.id AS secret_id, s.secret_type, s.data AS secret_data '
                 . 'FROM devices d '
                 . "INNER JOIN device_polling_methods dpm ON dpm.device_id = d.device_id AND dpm.method_type = \x27snmp\x27 AND dpm.enabled = 1 "
                 . 'LEFT JOIN secrets s ON s.id = dpm.secret_id '
                 . 'WHERE d.disabled = 0';
            if ($pollerGroups !== []) {
                $sql .= ' AND d.poller_group IN (' . implode(',', array_fill(0, count($pollerGroups), '?')) . ')';
                $params = array_values($pollerGroups);
            }
            $sql .= ' ORDER BY d.device_id ASC';
            $stmt = $this->pdo->prepare($sql);
            $stmt->execute($params);

            $secretCache = [];
            while ($r = $stmt->fetch()) {
                $did = (int) $r['device_id'];
                $settings = is_string($r['snmp_settings']) ? json_decode($r['snmp_settings'], true) : [];
                if (! is_array($settings)) {
                    $settings = [];
                }
                $secretJson = null;
                if ($r['secret_id'] !== null && ! empty($r['secret_data']) && $this->appKeyRaw !== '') {
                    $sid = (string) $r['secret_id'];
                    if (! array_key_exists($sid, $secretCache)) {
                        $secretCache[$sid] = self::decryptLaravelSecret((string) $r['secret_data'], $this->appKeyRaw);
                    }
                    $secretJson = $secretCache[$sid];
                }
                $isV3 = ($r['secret_type'] === 'snmp-v3') || (($settings['version'] ?? '') === 'v3');
                $v3Creds = null;
                $community = 'public';
                if ($isV3 && is_array($secretJson)) {
                    $v3Creds = [
                        'username' => (string) ($secretJson['authname'] ?? ''),
                        'auth_level' => (string) ($secretJson['authlevel'] ?? 'noAuthNoPriv'),
                        'auth_algo' => (string) ($secretJson['authalgo'] ?? 'MD5'),
                        'auth_pass' => (string) ($secretJson['authpass'] ?? ''),
                        'priv_algo' => (string) ($secretJson['cryptoalgo'] ?? 'AES'),
                        'priv_pass' => (string) ($secretJson['cryptopass'] ?? ''),
                        'context_name' => (string) ($settings['context'] ?? ''),
                    ];
                } elseif (is_array($secretJson) && isset($secretJson['community'])) {
                    $community = (string) $secretJson['community'];
                }

                $ip = self::resolveIp($r['overwrite_ip'], $r['ip'], (string) $r['hostname']);
                $devices[$did] = [
                    'device_id' => $did,
                    'hostname' => (string) $r['hostname'],
                    'ip' => $ip,
                    'port' => (int) ($settings['port'] ?? 161),
                    'version' => $isV3 ? 3 : ((($settings['version'] ?? 'v2c') === 'v1') ? 1 : 2),
                    'community' => $community,
                    'v3' => $v3Creds,
                    'ports' => [],
                    'processors' => [],
                    'mempools' => [],
                    'sensors' => [],
                    'sensors_complete' => true,
                ];
            }
        } else {
            $sql = 'SELECT device_id, hostname, overwrite_ip, ip, snmpver, community, port FROM devices WHERE disabled = 0 AND snmp_disable = 0';
            if ($pollerGroups !== []) {
                $sql .= ' AND poller_group IN (' . implode(',', array_fill(0, count($pollerGroups), '?')) . ')';
                $params = array_values($pollerGroups);
            }
            $stmt = $this->pdo->prepare($sql);
            $stmt->execute($params);
            while ($r = $stmt->fetch()) {
                $did = (int) $r['device_id'];
                $devices[$did] = [
                    'device_id' => $did,
                    'hostname' => (string) $r['hostname'],
                    'ip' => self::resolveIp($r['overwrite_ip'], $r['ip'], (string) $r['hostname']),
                    'port' => (int) ($r['port'] ?: 161),
                    'version' => ($r['snmpver'] === 'v1') ? 1 : 2,
                    'community' => (string) ($r['community'] ?? 'public'),
                    'v3' => null,
                    'ports' => [],
                    'processors' => [],
                    'mempools' => [],
                    'sensors' => [],
                    'sensors_complete' => true,
                ];
            }
        }

        if ($devices === []) {
            return [];
        }

        // Load ports, processors, mempools filtered to selected devices
        $filterSql = $pollerGroups !== []
            ? ' INNER JOIN devices d ON d.device_id = t.device_id WHERE d.disabled = 0 AND d.poller_group IN (' . implode(',', array_fill(0, count($pollerGroups), '?')) . ')'
            : ' WHERE 1=1';

        // Load per-port alias (`ifName:<ifName>`) and speed (`ifSpeed:<ifName>`) overrides from devices_attribs
        $portOverrides = [];
        try {
            $attrSql = 'SELECT t.device_id, t.attrib_type, t.attrib_value FROM devices_attribs t' . $filterSql
                . " AND (t.attrib_type LIKE 'ifName:%' OR t.attrib_type LIKE 'ifSpeed:%')";
            $aStmt = $this->pdo->prepare($attrSql);
            $aStmt->execute($params);
            while ($ar = $aStmt->fetch()) {
                $adid = (int) $ar['device_id'];
                $atype = (string) $ar['attrib_type'];
                $aval = (string) ($ar['attrib_value'] ?? '');
                if (str_starts_with($atype, 'ifName:')) {
                    $portOverrides[$adid]['alias'][substr($atype, 7)] = $aval;
                } elseif (str_starts_with($atype, 'ifSpeed:') && is_numeric($aval)) {
                    $portOverrides[$adid]['speed'][substr($atype, 8)] = (int) $aval;
                }
            }
        } catch (\Throwable) {
            // Optional table/attributes; proceed without overrides if unavailable
        }

        $pStmt = $this->pdo->prepare(
            'SELECT t.port_id, t.device_id, t.ifIndex, t.ifName, t.ifDescr, t.ifAlias, t.ifOperStatus, t.ifAdminStatus, t.ifSpeed '
            . 'FROM ports t' . $filterSql . ' AND t.deleted = 0 AND t.disabled = 0'
        );
        $pStmt->execute($params);
        while ($r = $pStmt->fetch()) {
            $did = (int) $r['device_id'];
            if (isset($devices[$did])) {
                $ifName = (string) ($r['ifName'] ?? '');
                $devices[$did]['ports'][(int) $r['ifIndex']] = [
                    'port_id' => (int) $r['port_id'],
                    'ifIndex' => (int) $r['ifIndex'],
                    'ifName' => $ifName,
                    'ifAlias' => (string) ($r['ifAlias'] ?? ''),
                    'ifOperStatus' => (string) ($r['ifOperStatus'] ?? ''),
                    'ifAdminStatus' => (string) ($r['ifAdminStatus'] ?? ''),
                    'ifSpeed' => (int) ($r['ifSpeed'] ?? 0),
                    'alias_override' => $portOverrides[$did]['alias'][$ifName] ?? null,
                    'speed_override' => $portOverrides[$did]['speed'][$ifName] ?? null,
                ];
            }
        }

        $prStmt = $this->pdo->prepare(
            'SELECT t.processor_id, t.device_id, t.processor_oid, t.processor_index, t.processor_type, t.processor_precision '
            . 'FROM processors t' . $filterSql
        );
        $prStmt->execute($params);
        while ($r = $prStmt->fetch()) {
            $did = (int) $r['device_id'];
            if (isset($devices[$did])) {
                $devices[$did]['processors'][] = [
                    'processor_id' => (int) $r['processor_id'],
                    'oid' => (string) $r['processor_oid'],
                    'index' => (string) $r['processor_index'],
                    'type' => (string) $r['processor_type'],
                    'precision' => max(1, (int) ($r['processor_precision'] ?: 1)),
                ];
            }
        }

        $mStmt = $this->pdo->prepare(
            'SELECT t.mempool_id, t.device_id, t.mempool_index, t.mempool_type, t.mempool_class, t.mempool_precision, t.mempool_used_oid, t.mempool_total_oid '
            . 'FROM mempools t' . $filterSql
        );
        $mStmt->execute($params);
        while ($r = $mStmt->fetch()) {
            $did = (int) $r['device_id'];
            if (isset($devices[$did])) {
                $devices[$did]['mempools'][] = [
                    'mempool_id' => (int) $r['mempool_id'],
                    'index' => (string) $r['mempool_index'],
                    'type' => (string) $r['mempool_type'],
                    'class' => (string) ($r['mempool_class'] ?? ''),
                    'precision' => max(1, (int) ($r['mempool_precision'] ?: 1)),
                    'used_oid' => (string) ($r['mempool_used_oid'] ?? ''),
                    'total_oid' => (string) ($r['mempool_total_oid'] ?? ''),
                ];
            }
        }

        $sStmt = $this->pdo->prepare(
            'SELECT t.sensor_id, t.device_id, t.sensor_class, t.sensor_type, t.sensor_index, t.sensor_oid, t.poller_type, t.sensor_divisor, t.sensor_multiplier, t.user_func '
            . 'FROM sensors t' . $filterSql
        );
        $sStmt->execute($params);
        while ($r = $sStmt->fetch()) {
            $did = (int) $r['device_id'];
            if (! isset($devices[$did])) {
                continue;
            }
            $oid = trim((string) ($r['sensor_oid'] ?? ''));
            $pollerType = strtolower((string) ($r['poller_type'] ?? 'snmp'));
            $userFunc = trim((string) ($r['user_func'] ?? ''));
            if ($pollerType !== 'snmp' || $userFunc !== '' || preg_match("/^\.?1(\.\d+)+$/", $oid) !== 1) {
                // Device has IPMI / custom user_func / non-numeric sensor; keep PHP Sensors active for it
                $devices[$did]['sensors_complete'] = false;
                continue;
            }
            $div = (float) ($r['sensor_divisor'] ?: 1);
            if ($div === 0.0) {
                $div = 1.0;
            }
            $mult = (float) ($r['sensor_multiplier'] ?: 1);
            if ($mult === 0.0) {
                $mult = 1.0;
            }
            $devices[$did]['sensors'][] = [
                'sensor_id' => (int) $r['sensor_id'],
                'class' => (string) $r['sensor_class'],
                'type' => (string) $r['sensor_type'],
                'index' => (string) $r['sensor_index'],
                'oid' => '.' . ltrim($oid, '.'),
                'divisor' => $div,
                'multiplier' => $mult,
            ];
        }

        return $devices;
    }

    private static function resolveIp(mixed $overwrite, mixed $rawIp, string $hostname): string
    {
        if (is_string($overwrite) && filter_var($overwrite, FILTER_VALIDATE_IP)) {
            return $overwrite;
        }
        if (is_string($rawIp) && $rawIp !== '') {
            $inet = @inet_ntop($rawIp);
            if ($inet !== false) {
                return $inet;
            }
        }
        if (filter_var($hostname, FILTER_VALIDATE_IP)) {
            return $hostname;
        }

        return gethostbyname($hostname);
    }

    /**
     * Ghost-safe sorted batched UPDATE ... INNER JOIN for dirty ports, processors, mempools, and sensors.
     * Preserves previous status/speed values and optionally records LibreNMS interface eventlog transitions.
     *
     * @param  array<int, array{device_id?:int, port_id:int, ifName?:string, oper:string, prev_oper?:string, admin:string, prev_admin?:string, speed:int, prev_speed?:int, alias:string}>  $portUpdates
     * @param  array<int, array{device_id?:int, id:int, usage:int}>  $procUpdates
     * @param  array<int, array{device_id?:int, id:int, perc:int, used:int, total:int, free:int}>  $memUpdates
     * @param  array<int, array{device_id?:int, id:int, val:float}>  $sensorUpdates
     */
    public function flushBatchedUpdates(array $portUpdates, array $procUpdates, array $memUpdates, int $batchSize = 1000, array $sensorUpdates = [], bool $emitEventlog = true): int
    {
        $written = 0;

        if ($portUpdates !== []) {
            usort($portUpdates, fn (array $a, array $b): int => $a['port_id'] <=> $b['port_id']);
            foreach (array_chunk($portUpdates, $batchSize) as $chunk) {
                $this->pdo->beginTransaction();
                try {
                    // Lock and re-read eligible rows inside the transaction so transitions are derived from persisted state
                    $ids = array_column($chunk, 'port_id');
                    $inPh = implode(',', array_fill(0, count($ids), '?'));
                    $selStmt = $this->pdo->prepare(
                        'SELECT port_id, device_id, ifName, ifOperStatus, ifAdminStatus, ifSpeed, ifAlias '
                        . "FROM ports WHERE port_id IN ({$inPh}) AND deleted = 0 AND disabled = 0 FOR UPDATE"
                    );
                    $selStmt->execute($ids);
                    $persisted = [];
                    while ($row = $selStmt->fetch()) {
                        $persisted[(int) $row['port_id']] = $row;
                    }

                    $union = [];
                    $params = [];
                    $events = [];
                    $eligibleCount = 0;
                    foreach ($chunk as $u) {
                        $pid = $u['port_id'];
                        if (! isset($persisted[$pid])) {
                            continue;
                        }
                        $cur = $persisted[$pid];
                        if (isset($u['device_id']) && $u['device_id'] > 0 && (int) $cur['device_id'] !== $u['device_id']) {
                            continue;
                        }

                        $union[] = $eligibleCount === 0
                            ? 'SELECT CAST(? AS UNSIGNED) AS port_id, CAST(? AS CHAR(16)) AS ifOperStatus, CAST(? AS CHAR(16)) AS ifAdminStatus, CAST(? AS SIGNED) AS ifSpeed, CAST(? AS CHAR(255)) AS ifAlias'
                            : 'SELECT ?, ?, ?, ?, ?';
                        array_push($params, $pid, $u['oper'], $u['admin'], $u['speed'], $u['alias']);
                        $eligibleCount++;

                        if ($emitEventlog) {
                            $did = (int) $cur['device_id'];
                            $ifName = (string) ($cur['ifName'] !== '' ? $cur['ifName'] : ($u['ifName'] ?? "port#{$pid}"));
                            $curOper = (string) ($cur['ifOperStatus'] ?? '');
                            $curAdmin = (string) ($cur['ifAdminStatus'] ?? '');
                            $curSpeed = (int) ($cur['ifSpeed'] ?? 0);
                            if ($curOper !== '' && $curOper !== $u['oper']) {
                                $sev = $u['oper'] === 'down' ? 4 : 3;
                                $events[] = [$did, "Interface {$ifName} changed oper status: {$curOper} -> {$u['oper']}", $pid, $sev];
                            }
                            if ($curAdmin !== '' && $curAdmin !== $u['admin']) {
                                $events[] = [$did, "Interface {$ifName} changed admin status: {$curAdmin} -> {$u['admin']}", $pid, 3];
                            }
                            if ($curSpeed > 0 && $u['speed'] > 0 && $curSpeed !== $u['speed']) {
                                $events[] = [$did, "Interface {$ifName} changed speed: {$curSpeed} -> {$u['speed']}", $pid, 3];
                            }
                        }
                    }

                    if ($eligibleCount > 0) {
                        $sql = 'UPDATE ports p INNER JOIN (' . implode(' UNION ALL ', $union) . ') v ON p.port_id = v.port_id '
                             . 'SET p.ifOperStatus_prev = IF(CAST(p.ifOperStatus AS BINARY) <> CAST(v.ifOperStatus AS BINARY), p.ifOperStatus, p.ifOperStatus_prev), '
                             . 'p.ifAdminStatus_prev = IF(CAST(p.ifAdminStatus AS BINARY) <> CAST(v.ifAdminStatus AS BINARY), p.ifAdminStatus, p.ifAdminStatus_prev), '
                             . 'p.ifSpeed_prev = IF(p.ifSpeed <> v.ifSpeed, p.ifSpeed, p.ifSpeed_prev), '
                             . 'p.ifOperStatus = v.ifOperStatus, p.ifAdminStatus = v.ifAdminStatus, p.ifSpeed = v.ifSpeed, p.ifAlias = v.ifAlias '
                             . 'WHERE p.deleted = 0 AND p.disabled = 0';
                        $stmt = $this->pdo->prepare($sql);
                        $stmt->execute($params);

                        if ($events !== []) {
                            $nowStr = gmdate('Y-m-d H:i:s');
                            foreach (array_chunk($events, 200) as $evChunk) {
                                $ph = implode(',', array_fill(0, count($evChunk), "(?, ?, ?, 'interface', ?, '', ?)"));
                                $evParams = [];
                                foreach ($evChunk as [$did, $msg, $pid, $sev]) {
                                    array_push($evParams, $nowStr, $did, $msg, (string) $pid, $sev);
                                }
                                $evStmt = $this->pdo->prepare("INSERT INTO eventlog (datetime, device_id, message, type, reference, username, severity) VALUES {$ph}");
                                $evStmt->execute($evParams);
                            }
                        }
                        $written += $eligibleCount;
                    }

                    $this->pdo->commit();
                } catch (\Throwable $e) {
                    if ($this->pdo->inTransaction()) {
                        $this->pdo->rollBack();
                    }
                    throw $e;
                }
            }
        }

        if ($procUpdates !== []) {
            usort($procUpdates, fn (array $a, array $b): int => $a['id'] <=> $b['id']);
            foreach (array_chunk($procUpdates, $batchSize) as $chunk) {
                $cases = [];
                $ids = [];
                $params = [];
                foreach ($chunk as $u) {
                    $cases[] = 'WHEN ? THEN ?';
                    $params[] = $u['id'];
                    $params[] = $u['usage'];
                    $ids[] = $u['id'];
                }
                $in = implode(',', array_fill(0, count($ids), '?'));
                $sql = 'UPDATE processors SET processor_usage = CASE processor_id ' . implode(' ', $cases) . " END WHERE processor_id IN ({$in})";
                $stmt = $this->pdo->prepare($sql);
                $stmt->execute(array_merge($params, $ids));
                $written += count($chunk);
            }
        }

        if ($memUpdates !== []) {
            usort($memUpdates, fn (array $a, array $b): int => $a['id'] <=> $b['id']);
            foreach (array_chunk($memUpdates, $batchSize) as $chunk) {
                $cPerc = [];
                $cUsed = [];
                $cTot = [];
                $cFree = [];
                $pPerc = [];
                $pUsed = [];
                $pTot = [];
                $pFree = [];
                $ids = [];
                foreach ($chunk as $u) {
                    $cPerc[] = 'WHEN ? THEN ?';
                    $pPerc[] = $u['id'];
                    $pPerc[] = $u['perc'];
                    $cUsed[] = 'WHEN ? THEN ?';
                    $pUsed[] = $u['id'];
                    $pUsed[] = $u['used'];
                    $cTot[] = 'WHEN ? THEN ?';
                    $pTot[] = $u['id'];
                    $pTot[] = $u['total'];
                    $cFree[] = 'WHEN ? THEN ?';
                    $pFree[] = $u['id'];
                    $pFree[] = $u['free'];
                    $ids[] = $u['id'];
                }
                $in = implode(',', array_fill(0, count($ids), '?'));
                $sql = 'UPDATE mempools SET '
                     . 'mempool_perc = CASE mempool_id ' . implode(' ', $cPerc) . ' END, '
                     . 'mempool_used = CASE mempool_id ' . implode(' ', $cUsed) . ' END, '
                     . 'mempool_total = CASE mempool_id ' . implode(' ', $cTot) . ' END, '
                     . 'mempool_free = CASE mempool_id ' . implode(' ', $cFree) . ' END '
                     . "WHERE mempool_id IN ({$in})";
                $stmt = $this->pdo->prepare($sql);
                $stmt->execute(array_merge($pPerc, $pUsed, $pTot, $pFree, $ids));
                $written += count($chunk);
            }
        }

        if ($sensorUpdates !== []) {
            usort($sensorUpdates, fn (array $a, array $b): int => $a['id'] <=> $b['id']);
            foreach (array_chunk($sensorUpdates, $batchSize) as $chunk) {
                $cases = [];
                $ids = [];
                $params = [];
                foreach ($chunk as $u) {
                    $cases[] = 'WHEN ? THEN ?';
                    $params[] = $u['id'];
                    $params[] = $u['val'];
                    $ids[] = $u['id'];
                }
                $in = implode(',', array_fill(0, count($ids), '?'));
                $sql = 'UPDATE sensors SET sensor_prev = sensor_current, sensor_current = CASE sensor_id ' . implode(' ', $cases) . " END WHERE sensor_id IN ({$in})";
                $stmt = $this->pdo->prepare($sql);
                $stmt->execute(array_merge($params, $ids));
                $written += count($chunk);
            }
        }

        return $written;
    }

    /**
     * Persist refreshed per-second rates ONLY (without mutating `ports.poll_time` or raw counters),
     * so full PHP port polls always compute exact deltas across both `ports` and `ports_statistics`
     * and octet rates still update even when optional packet/error counters are absent.
     *
     * @param  array<int, array{port_id:int, in_oct_rate:int, out_oct_rate:int, in_pkt_rate:?int, out_pkt_rate:?int, in_err_rate:?int, out_err_rate:?int}>  $rateUpdates
     */
    public function flushPortRateUpdates(array $rateUpdates, int $batchSize = 500): int
    {
        if ($rateUpdates === []) {
            return 0;
        }
        usort($rateUpdates, fn (array $a, array $b): int => $a['port_id'] <=> $b['port_id']);
        $written = 0;
        foreach (array_chunk($rateUpdates, max(50, $batchSize)) as $chunk) {
            $union = [];
            $params = [];
            foreach ($chunk as $i => $u) {
                $union[] = $i === 0
                    ? 'SELECT CAST(? AS UNSIGNED) AS port_id, '
                    . 'CAST(? AS UNSIGNED) AS ifInOctets_rate, CAST(? AS UNSIGNED) AS ifOutOctets_rate, '
                    . 'CAST(? AS SIGNED) AS ifInUcastPkts_rate, CAST(? AS SIGNED) AS ifOutUcastPkts_rate, '
                    . 'CAST(? AS SIGNED) AS ifInErrors_rate, CAST(? AS SIGNED) AS ifOutErrors_rate'
                    : 'SELECT ?, ?, ?, ?, ?, ?, ?';
                array_push(
                    $params,
                    $u['port_id'],
                    $u['in_oct_rate'],
                    $u['out_oct_rate'],
                    $u['in_pkt_rate'] ?? -1,
                    $u['out_pkt_rate'] ?? -1,
                    $u['in_err_rate'] ?? -1,
                    $u['out_err_rate'] ?? -1
                );
            }
            $sql = 'UPDATE ports p INNER JOIN (' . implode(' UNION ALL ', $union) . ') v ON p.port_id = v.port_id '
                 . 'SET p.ifInOctets_rate = v.ifInOctets_rate, p.ifOutOctets_rate = v.ifOutOctets_rate, '
                 . 'p.ifInUcastPkts_rate = IF(v.ifInUcastPkts_rate >= 0, v.ifInUcastPkts_rate, NULL), '
                 . 'p.ifOutUcastPkts_rate = IF(v.ifOutUcastPkts_rate >= 0, v.ifOutUcastPkts_rate, NULL), '
                 . 'p.ifInErrors_rate = IF(v.ifInErrors_rate >= 0, v.ifInErrors_rate, NULL), '
                 . 'p.ifOutErrors_rate = IF(v.ifOutErrors_rate >= 0, v.ifOutErrors_rate, NULL) '
                 . 'WHERE p.deleted = 0 AND p.disabled = 0';
            $stmt = $this->pdo->prepare($sql);
            $stmt->execute($params);
            $written += count($chunk);
        }

        return $written;
    }
}
