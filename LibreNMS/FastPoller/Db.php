<?php

declare(strict_types=1);

namespace LibreNMS\FastPoller;

final class Db
{
    public \PDO $pdo;
    private string $dsn;
    private string $dbUser;
    private string $dbPass;
    private string $appKeyRaw = '';
    private int $savepointSeq = 0;
    public bool $hasPollingMethodsSecrets;
    public bool $hasLegacySnmpCols;
    public bool $hasMempoolPollingMethod;
    public bool $hasDevicesAttribsTable;
    public bool $hasStorageTable;
    public bool $hasBgpPeersTable;
    public bool $hasBgpPeersCbgpTable;
    public bool $hasConfigTable;

    /**
     * @param  array<int, mixed>  $pdoOptions  Optional PDO driver options (e.g. TLS/SSL CA settings from Laravel DB config).
     */
    public function __construct(string $mysqlUrl, string $appKey = '', private array $pdoOptions = [])
    {
        $u = parse_url($mysqlUrl);
        if ($u === false) {
            throw new \RuntimeException("Invalid database.url: {$mysqlUrl}");
        }
        $host = trim((string) ($u['host'] ?? '127.0.0.1'), '[]');
        $port = $u['port'] ?? 3306;
        $db = rawurldecode(ltrim($u['path'] ?? '/librenms', '/'));
        $this->dbUser = rawurldecode($u['user'] ?? 'librenms');
        $this->dbPass = rawurldecode($u['pass'] ?? '');

        $queryParams = [];
        if (isset($u['query'])) {
            parse_str($u['query'], $queryParams);
        }
        $unixSocket = isset($queryParams['unix_socket']) && is_string($queryParams['unix_socket'])
            ? trim($queryParams['unix_socket'])
            : '';

        if ($unixSocket !== '') {
            $this->dsn = "mysql:unix_socket={$unixSocket};dbname={$db};charset=utf8mb4";
        } else {
            $this->dsn = "mysql:host={$host};port={$port};dbname={$db};charset=utf8mb4";
        }

        $this->connect();

        if (trim($appKey) !== '') {
            $this->appKeyRaw = self::parseAppKey($appKey);
        }
        $this->detectSchema();
    }

    /**
     * Construct a Db wrapper around an existing PDO connection (e.g. Laravel DBTestCase integration tests).
     *
     * @param  array<string, bool>|null  $schemaFlags
     */
    public static function fromPdo(\PDO $pdo, string $appKey = '', ?array $schemaFlags = null): self
    {
        $ref = new \ReflectionClass(self::class);
        /** @var self $instance */
        $instance = $ref->newInstanceWithoutConstructor();
        $instance->pdo = $pdo;
        $instance->dsn = '';
        $instance->dbUser = '';
        $instance->dbPass = '';
        $instance->pdoOptions = [];
        $instance->appKeyRaw = trim($appKey) !== '' ? self::parseAppKey($appKey) : '';
        if ($schemaFlags !== null) {
            $instance->hasPollingMethodsSecrets = (bool) ($schemaFlags['hasPollingMethodsSecrets'] ?? false);
            $instance->hasLegacySnmpCols = (bool) ($schemaFlags['hasLegacySnmpCols'] ?? false);
            $instance->hasMempoolPollingMethod = (bool) ($schemaFlags['hasMempoolPollingMethod'] ?? false);
            $instance->hasDevicesAttribsTable = (bool) ($schemaFlags['hasDevicesAttribsTable'] ?? false);
            $instance->hasStorageTable = (bool) ($schemaFlags['hasStorageTable'] ?? false);
            $instance->hasBgpPeersTable = (bool) ($schemaFlags['hasBgpPeersTable'] ?? false);
            $instance->hasBgpPeersCbgpTable = (bool) ($schemaFlags['hasBgpPeersCbgpTable'] ?? false);
            $instance->hasConfigTable = (bool) ($schemaFlags['hasConfigTable'] ?? false);
        } else {
            $instance->detectSchema();
        }

        return $instance;
    }

    private function connect(): void
    {
        $options = [
            \PDO::ATTR_ERRMODE => \PDO::ERRMODE_EXCEPTION,
            \PDO::ATTR_DEFAULT_FETCH_MODE => \PDO::FETCH_ASSOC,
            \PDO::ATTR_EMULATE_PREPARES => false,
        ] + $this->pdoOptions;

        $this->pdo = new \PDO($this->dsn, $this->dbUser, $this->dbPass, $options);
    }

    private static function isLostConnectionError(\PDOException $e): bool
    {
        $errNo = (int) ($e->errorInfo[1] ?? 0);
        $msg = $e->getMessage();

        return in_array($errNo, [2006, 2013], true)
            || str_contains($msg, 'server has gone away')
            || str_contains($msg, 'Lost connection');
    }

    private static function isDeadlockError(\PDOException $e): bool
    {
        $errNo = (int) ($e->errorInfo[1] ?? 0);

        return in_array($errNo, [1205, 1213], true);
    }

    /**
     * Re-establish PDO connection if the server closed an idle connection (2006 / 2013).
     */
    public function reconnect(): void
    {
        if ($this->dsn === '') {
            throw new \RuntimeException('Cannot reconnect Db instance created from external PDO');
        }
        $this->connect();
        $this->detectSchema();
    }

    /**
     * Execute a callback inside a database transaction (or a SAVEPOINT when already nested inside an outer transaction).
     *
     * @template T
     *
     * @param  callable(): T  $fn
     * @return T
     */
    private function runInTransaction(callable $fn): mixed
    {
        $nested = $this->pdo->inTransaction();
        $sp = '';
        if ($nested) {
            $this->savepointSeq++;
            $sp = 'fp_sp_' . $this->savepointSeq;
            $this->pdo->exec("SAVEPOINT {$sp}");
        } else {
            $this->pdo->beginTransaction();
        }

        try {
            $result = $fn();
            if ($nested) {
                $this->pdo->exec("RELEASE SAVEPOINT {$sp}");
            } else {
                $this->pdo->commit();
            }

            return $result;
        } catch (\Throwable $throwable) {
            try {
                if ($nested) {
                    $this->pdo->exec("ROLLBACK TO SAVEPOINT {$sp}");
                    $this->pdo->exec("RELEASE SAVEPOINT {$sp}");
                } elseif ($this->pdo->inTransaction()) {
                    $this->pdo->rollBack();
                }
            } catch (\Throwable) {
                // Never mask the original exception
            }
            throw $throwable;
        }
    }

    /**
     * Execute a DB callback with automatic reconnect on lost connection (2006/2013)
     * and bounded retry on InnoDB deadlock/lock-wait timeout (1213/1205).
     *
     * @template T
     *
     * @param  callable(): T  $fn
     * @return T
     */
    private function withRetry(callable $fn, int $maxAttempts = 3): mixed
    {
        $attempt = 0;
        while (true) {
            $attempt++;
            try {
                return $fn();
            } catch (\PDOException $e) {
                $isLost = self::isLostConnectionError($e);
                $isDeadlock = self::isDeadlockError($e);

                if ($attempt >= $maxAttempts || (! $isLost && ! $isDeadlock)) {
                    throw $e;
                }
                if ($isLost) {
                    $this->reconnect();
                } else {
                    usleep(50_000 * $attempt);
                }
            }
        }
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
            . "WHERE TABLE_SCHEMA = DATABASE() AND TABLE_NAME IN ('devices','device_polling_methods','secrets','mempools','devices_attribs','storage','bgpPeers','bgpPeers_cbgp','config')"
        );
        $cols = [];
        foreach ($stmt->fetchAll() as $r) {
            $cols[strtolower((string) $r['TABLE_NAME'])][strtolower((string) $r['COLUMN_NAME'])] = true;
        }
        $this->hasPollingMethodsSecrets = isset($cols['device_polling_methods']['secret_id'], $cols['secrets']['data']);
        $this->hasLegacySnmpCols = isset($cols['devices']['community'], $cols['devices']['snmpver']);
        $this->hasMempoolPollingMethod = isset($cols['mempools']['polling_method']);
        $this->hasDevicesAttribsTable = isset($cols['devices_attribs']);
        $this->hasStorageTable = isset($cols['storage']);
        $this->hasBgpPeersTable = isset($cols['bgppeers']);
        $this->hasBgpPeersCbgpTable = isset($cols['bgppeers_cbgp']);
        $this->hasConfigTable = isset($cols['config']);
    }

    private static function isValidNumericOid(string $oid): bool
    {
        return preg_match('/^\.?\d+(?:\.\d+)+$/', trim($oid)) === 1;
    }

    /**
     * @param  int[]  $pollerGroups
     * @return array<int, array<string, mixed>>
     */
    public function loadInventory(array $pollerGroups): array
    {
        return $this->withRetry(fn (): array => $this->doLoadInventory($pollerGroups));
    }

    /**
     * @param  int[]  $pollerGroups
     * @return array<int, array<string, mixed>>
     */
    private function doLoadInventory(array $pollerGroups): array
    {
        $devices = [];
        $params = [];
        $defaultPortAssoc = self::globalDefaultPortAssociationMode($this->pdo, $this->hasConfigTable);
        if ($this->hasPollingMethodsSecrets) {
            $sql = 'SELECT d.device_id, d.hostname, d.overwrite_ip, d.ip, d.poller_group, d.os, d.hardware, '
                 . 'CAST(dpm.settings AS CHAR) AS snmp_settings, s.id AS secret_id, s.secret_type, s.data AS secret_data '
                 . 'FROM devices d '
                 . "INNER JOIN device_polling_methods dpm ON dpm.device_id = d.device_id AND dpm.method_type = 'snmp' AND dpm.enabled = 1 "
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
                // Only UDP transports (udp / udp6) are supported by the async UDP poller; defer TCP/bulk=false devices to PHP
                $transport = strtolower((string) ($settings['transport'] ?? 'udp'));
                if (str_starts_with($transport, 'tcp')) {
                    continue;
                }
                $bulkEnabled = ! isset($settings['bulk']) || (bool) $settings['bulk'];

                $secretJson = null;
                $hasSecretRecord = $r['secret_id'] !== null && ! empty($r['secret_data']);
                if ($hasSecretRecord && $this->appKeyRaw !== '') {
                    $sid = (string) $r['secret_id'];
                    if (! array_key_exists($sid, $secretCache)) {
                        $secretCache[$sid] = self::decryptLaravelSecret((string) $r['secret_data'], $this->appKeyRaw);
                    }
                    $secretJson = $secretCache[$sid];
                }
                // Never fall back to 'public' if a secret exists but could not be decrypted
                if ($hasSecretRecord && ! is_array($secretJson)) {
                    continue;
                }

                $isV3 = ($r['secret_type'] === 'snmp-v3') || (($settings['version'] ?? '') === 'v3');
                $v3Creds = null;
                $community = $isV3 ? '' : 'public';
                if ($isV3) {
                    if (! is_array($secretJson)) {
                        continue;
                    }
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

                $ip = self::resolveIp($r['overwrite_ip'], $r['ip'], (string) $r['hostname'], $transport === 'udp6');
                if ($ip === '') {
                    continue;
                }
                $portNum = (int) ($settings['port'] ?? 0);
                $osName = (string) ($r['os'] ?? '');
                $hardware = (string) ($r['hardware'] ?? '');
                $portAssoc = (string) ($settings['port_association_mode'] ?? $defaultPortAssoc);
                if ($portAssoc === '') {
                    $portAssoc = $defaultPortAssoc;
                }
                $portsEligible = $bulkEnabled
                    && ($portAssoc === '' || $portAssoc === '1' || strcasecmp($portAssoc, 'ifIndex') === 0)
                    && ! self::requiresPhpPortsFast($osName, $hardware);
                $osCaps = self::osPollingCapabilities($osName);

                $devices[$did] = [
                    'device_id' => $did,
                    'hostname' => (string) $r['hostname'],
                    'os' => $osName,
                    'hardware' => $hardware,
                    'ip' => $ip,
                    'port' => $portNum > 0 ? $portNum : 161,
                    'version' => $isV3 ? 3 : ((($settings['version'] ?? 'v2c') === 'v1') ? 1 : 2),
                    'community' => $community,
                    'v3' => $v3Creds,
                    'ports_eligible' => $portsEligible,
                    'port_excluded_columns' => self::excludedIfXColumns($osName, $hardware),
                    'port_discovered_columns' => null,
                    'ports' => [],
                    'processors' => [],
                    'processors_complete' => ! $osCaps['custom_processors'],
                    'mempools' => [],
                    'mempools_complete' => true,
                    'sensors' => [],
                    'sensors_complete' => ! $osCaps['custom_sensors'],
                    'storages' => [],
                    'storage_complete' => ! $osCaps['custom_storage'],
                    'bgp_peers' => [],
                    'bgp_complete' => true,
                ];
            }
        } else {
            $sql = 'SELECT device_id, hostname, overwrite_ip, ip, os, hardware, snmpver, community, port, transport, '
                 . 'authlevel, authname, authpass, authalgo, cryptopass, cryptoalgo, context_name '
                 . 'FROM devices WHERE disabled = 0 AND snmp_disable = 0';
            if ($pollerGroups !== []) {
                $sql .= ' AND poller_group IN (' . implode(',', array_fill(0, count($pollerGroups), '?')) . ')';
                $params = array_values($pollerGroups);
            }
            $stmt = $this->pdo->prepare($sql);
            $stmt->execute($params);
            while ($r = $stmt->fetch()) {
                $transport = strtolower((string) ($r['transport'] ?? 'udp'));
                if (str_starts_with($transport, 'tcp')) {
                    continue;
                }
                $did = (int) $r['device_id'];
                $isV3 = strtolower((string) ($r['snmpver'] ?? '')) === 'v3';
                $v3Creds = $isV3 ? [
                    'username' => (string) ($r['authname'] ?? ''),
                    'auth_level' => (string) ($r['authlevel'] ?? 'noAuthNoPriv'),
                    'auth_algo' => (string) ($r['authalgo'] ?? 'MD5'),
                    'auth_pass' => (string) ($r['authpass'] ?? ''),
                    'priv_algo' => (string) ($r['cryptoalgo'] ?? 'AES'),
                    'priv_pass' => (string) ($r['cryptopass'] ?? ''),
                    'context_name' => (string) ($r['context_name'] ?? ''),
                ] : null;
                $ip = self::resolveIp($r['overwrite_ip'], $r['ip'], (string) $r['hostname'], $transport === 'udp6');
                if ($ip === '') {
                    continue;
                }
                $osName = (string) ($r['os'] ?? '');
                $hardware = (string) ($r['hardware'] ?? '');
                $portsEligible = ($defaultPortAssoc === '' || $defaultPortAssoc === '1' || strcasecmp($defaultPortAssoc, 'ifIndex') === 0)
                    && ! self::requiresPhpPortsFast($osName, $hardware);
                $osCaps = self::osPollingCapabilities($osName);
                $devices[$did] = [
                    'device_id' => $did,
                    'hostname' => (string) $r['hostname'],
                    'os' => $osName,
                    'hardware' => $hardware,
                    'ip' => $ip,
                    'port' => (int) ($r['port'] ?: 161),
                    'version' => $isV3 ? 3 : ((($r['snmpver'] ?? 'v2c') === 'v1') ? 1 : 2),
                    'community' => $isV3 ? '' : (string) ($r['community'] ?? 'public'),
                    'v3' => $v3Creds,
                    'ports_eligible' => $portsEligible,
                    'port_excluded_columns' => self::excludedIfXColumns($osName, $hardware),
                    'port_discovered_columns' => null,
                    'ports' => [],
                    'processors' => [],
                    'processors_complete' => ! $osCaps['custom_processors'],
                    'mempools' => [],
                    'mempools_complete' => true,
                    'sensors' => [],
                    'sensors_complete' => ! $osCaps['custom_sensors'],
                    'storages' => [],
                    'storage_complete' => ! $osCaps['custom_storage'],
                    'bgp_peers' => [],
                    'bgp_complete' => true,
                ];
            }
        }

        if ($devices === []) {
            return [];
        }

        // Load ports, processors, mempools, sensors, storage, and BGP peers filtered to enabled devices
        $filterSql = $pollerGroups !== []
            ? ' INNER JOIN devices d ON d.device_id = t.device_id WHERE d.disabled = 0 AND d.poller_group IN (' . implode(',', array_fill(0, count($pollerGroups), '?')) . ')'
            : ' INNER JOIN devices d ON d.device_id = t.device_id WHERE d.disabled = 0';

        // Load per-port overrides (`ifName:<ifName>`, `ifSpeed:<ifName>`), discovered IF-MIB columns (`ports_if_mib_columns`),
        // and per-device module overrides (`poll_<module>`) from devices_attribs
        $portOverrides = [];
        $moduleOverrides = [];
        $attribsFailed = false;
        if ($this->hasDevicesAttribsTable) {
            try {
                $attrSql = 'SELECT t.device_id, t.attrib_type, t.attrib_value FROM devices_attribs t' . $filterSql
                    . " AND (t.attrib_type LIKE 'ifName:%' OR t.attrib_type LIKE 'ifSpeed:%' OR t.attrib_type LIKE 'poll_%' OR t.attrib_type = 'ports_if_mib_columns')";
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
                    } elseif (str_starts_with($atype, 'poll_')) {
                        $moduleOverrides[$adid][substr($atype, 5)] = $aval === '1' || strtolower($aval) === 'true';
                    } elseif ($atype === 'ports_if_mib_columns' && isset($devices[$adid])) {
                        $cols = array_values(array_filter(
                            array_map(trim(...), explode(',', $aval)),
                            static fn (string $c): bool => $c !== ''
                        ));
                        if ($cols !== []) {
                            $devices[$adid]['port_discovered_columns'] = $cols;
                        }
                    }
                }
            } catch (\PDOException $pdoException) {
                if (self::isLostConnectionError($pdoException) || self::isDeadlockError($pdoException)) {
                    throw $pdoException;
                }
                fwrite(STDERR, 'WARN devices_attribs query failed (deferring all modules to standard polling): ' . $pdoException->getMessage() . "\n");
                $attribsFailed = true;
                foreach ($devices as &$dev) {
                    $dev['ports_eligible'] = false;
                    $dev['processors_complete'] = false;
                    $dev['mempools_complete'] = false;
                    $dev['sensors_complete'] = false;
                    $dev['storage_complete'] = false;
                    $dev['bgp_complete'] = false;
                }
                unset($dev);
            }
        }

        // Load enabled non-SNMP polling methods so module policy matches ModuleList::methodSetting()
        $enabledNonSnmpMethods = [];
        $methodsFailed = false;
        if (! $attribsFailed && $this->hasPollingMethodsSecrets) {
            try {
                $mthSql = 'SELECT t.device_id, t.method_type FROM device_polling_methods t' . $filterSql
                    . " AND t.enabled = 1 AND t.method_type <> 'snmp'";
                $mthStmt = $this->pdo->prepare($mthSql);
                $mthStmt->execute($params);
                while ($mr = $mthStmt->fetch()) {
                    $mdid = (int) $mr['device_id'];
                    $mtype = (string) ($mr['method_type'] ?? '');
                    if ($mtype !== '') {
                        $enabledNonSnmpMethods[$mdid][] = $mtype;
                    }
                }
            } catch (\PDOException $pdoException) {
                if (self::isLostConnectionError($pdoException) || self::isDeadlockError($pdoException)) {
                    throw $pdoException;
                }
                fwrite(STDERR, 'WARN non-SNMP polling methods query failed (deferring multi-method modules): ' . $pdoException->getMessage() . "\n");
                $methodsFailed = true;
            }
        }

        // Enforce effective per-device / polling-method / per-OS / global poller_modules policy before loading or polling any module
        $moduleFlagMap = [
            'ports' => 'ports_eligible',
            'processors' => 'processors_complete',
            'mempools' => 'mempools_complete',
            'sensors' => 'sensors_complete',
            'storage' => 'storage_complete',
            'bgp-peers' => 'bgp_complete',
        ];
        if (! $attribsFailed) {
            foreach ($devices as $did => &$dev) {
                $devMethods = $enabledNonSnmpMethods[$did] ?? [];
                foreach ($moduleFlagMap as $modName => $flagKey) {
                    if ($methodsFailed && in_array($modName, ['ports', 'mempools', 'sensors'], true)) {
                        $dev[$flagKey] = false;
                        continue;
                    }
                    $methodEnabled = self::resolveMethodSetting($modName, $devMethods);
                    if (! self::resolveModuleEnabled($did, (string) $dev['os'], $modName, $moduleOverrides[$did] ?? [], $methodEnabled)) {
                        $dev[$flagKey] = false;
                    }
                }
            }
            unset($dev);
        }

        $pStmt = $this->pdo->prepare(
            'SELECT t.port_id, t.device_id, t.ifIndex, t.ifName, t.ifDescr, t.ifAlias, '
            . 't.ifOperStatus, t.ifOperStatus_prev, t.ifAdminStatus, t.ifAdminStatus_prev, t.ifSpeed, t.ifSpeed_prev, t.poll_time '
            . 'FROM ports t' . $filterSql . ' AND t.deleted = 0 AND t.disabled = 0'
        );
        $pStmt->execute($params);
        while ($r = $pStmt->fetch()) {
            $did = (int) $r['device_id'];
            if (isset($devices[$did]) && $devices[$did]['ports_eligible']) {
                $ifIdx = (int) $r['ifIndex'];
                if (isset($devices[$did]['ports'][$ifIdx])) {
                    fwrite(STDERR, "WARN duplicate ifIndex={$ifIdx} on device_id={$did}; deferring ports to PHP\n");
                    $devices[$did]['ports_eligible'] = false;
                    $devices[$did]['ports'] = [];
                    continue;
                }
                $ifName = (string) ($r['ifName'] ?? '');
                $devices[$did]['ports'][$ifIdx] = [
                    'port_id' => (int) $r['port_id'],
                    'ifIndex' => $ifIdx,
                    'ifName' => $ifName,
                    'ifDescr' => (string) ($r['ifDescr'] ?? ''),
                    'ifAlias' => (string) ($r['ifAlias'] ?? ''),
                    'ifOperStatus' => (string) ($r['ifOperStatus'] ?? ''),
                    'ifOperStatus_prev' => $r['ifOperStatus_prev'] !== null ? (string) $r['ifOperStatus_prev'] : null,
                    'ifAdminStatus' => (string) ($r['ifAdminStatus'] ?? ''),
                    'ifAdminStatus_prev' => $r['ifAdminStatus_prev'] !== null ? (string) $r['ifAdminStatus_prev'] : null,
                    'ifSpeed' => (int) ($r['ifSpeed'] ?? 0),
                    'ifSpeed_prev' => $r['ifSpeed_prev'] !== null ? (int) $r['ifSpeed_prev'] : null,
                    'poll_time' => (int) ($r['poll_time'] ?? 0),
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
            if (! isset($devices[$did]) || ! $devices[$did]['processors_complete']) {
                continue;
            }
            $oid = trim((string) ($r['processor_oid'] ?? ''));
            if (! self::isValidNumericOid($oid)) {
                $devices[$did]['processors_complete'] = false;
                continue;
            }
            // Preserve negative processor_precision (e.g. -1 for idle-CPU OIDs: usage = 100 + raw / precision)
            $precision = (int) ($r['processor_precision'] ?? 1);
            if ($precision === 0) {
                $precision = 1;
            }
            $devices[$did]['processors'][] = [
                'processor_id' => (int) $r['processor_id'],
                'oid' => '.' . ltrim($oid, '.'),
                'index' => (string) $r['processor_index'],
                'type' => (string) $r['processor_type'],
                'precision' => $precision,
            ];
        }

        $mpSelect = $this->hasMempoolPollingMethod
            ? 't.mempool_id, t.device_id, t.mempool_index, t.mempool_type, t.mempool_class, t.mempool_precision, t.mempool_total, t.mempool_used_oid, t.mempool_free_oid, t.mempool_total_oid, t.mempool_perc_oid, t.polling_method'
            : "t.mempool_id, t.device_id, t.mempool_index, t.mempool_type, t.mempool_class, t.mempool_precision, t.mempool_total, t.mempool_used_oid, t.mempool_free_oid, t.mempool_total_oid, t.mempool_perc_oid, 'snmp' AS polling_method";
        $mStmt = $this->pdo->prepare(
            "SELECT {$mpSelect} FROM mempools t" . $filterSql . ' AND t.mempool_deleted = 0'
        );
        $mStmt->execute($params);
        while ($r = $mStmt->fetch()) {
            $did = (int) $r['device_id'];
            if (! isset($devices[$did]) || ! $devices[$did]['mempools_complete']) {
                continue;
            }
            $pollingMethod = strtolower((string) ($r['polling_method'] ?? 'snmp'));
            $mpClass = strtolower((string) ($r['mempool_class'] ?? 'system'));
            // Non-SNMP mempools or Linux buffers/cached/shared pools requiring Mempools::calculateAvailable() stay on PHP
            if ($pollingMethod !== 'snmp' || in_array($mpClass, ['buffers', 'cached', 'shared'], true)) {
                $devices[$did]['mempools_complete'] = false;
                continue;
            }

            $uOid = trim((string) ($r['mempool_used_oid'] ?? ''));
            $fOid = trim((string) ($r['mempool_free_oid'] ?? ''));
            $tOid = trim((string) ($r['mempool_total_oid'] ?? ''));
            $pOid = trim((string) ($r['mempool_perc_oid'] ?? ''));
            $staticTotal = (int) ($r['mempool_total'] ?? 0);

            // Never fabricate hrStorage OIDs for non-hrstorage mempools; require valid numeric OIDs
            $validOid = static fn (string $o): bool => $o === '' || self::isValidNumericOid($o);
            if (! $validOid($uOid) || ! $validOid($fOid) || ! $validOid($tOid) || ! $validOid($pOid)) {
                $devices[$did]['mempools_complete'] = false;
                continue;
            }
            if ($uOid === '' && $fOid === '' && $pOid === '') {
                $devices[$did]['mempools_complete'] = false;
                continue;
            }
            if ($tOid === '' && $staticTotal <= 0 && ($uOid === '' || $fOid === '')) {
                $devices[$did]['mempools_complete'] = false;
                continue;
            }

            $devices[$did]['mempools'][] = [
                'mempool_id' => (int) $r['mempool_id'],
                'index' => (string) $r['mempool_index'],
                'type' => (string) $r['mempool_type'],
                'class' => (string) ($r['mempool_class'] ?? ''),
                'precision' => max(1, (int) ($r['mempool_precision'] ?: 1)),
                'total_static' => $staticTotal,
                'used_oid' => $uOid !== '' ? '.' . ltrim($uOid, '.') : '',
                'free_oid' => $fOid !== '' ? '.' . ltrim($fOid, '.') : '',
                'total_oid' => $tOid !== '' ? '.' . ltrim($tOid, '.') : '',
                'perc_oid' => $pOid !== '' ? '.' . ltrim($pOid, '.') : '',
            ];
        }

        $sensorDescrByOs = [];
        $osGroupByOs = [];
        $sStmt = $this->pdo->prepare(
            'SELECT t.sensor_id, t.device_id, t.sensor_class, t.sensor_type, t.sensor_index, t.sensor_descr, t.sensor_oid, t.poller_type, t.sensor_divisor, t.sensor_multiplier, t.user_func, t.sensor_alert '
            . 'FROM sensors t' . $filterSql . ' AND t.sensor_deleted = 0'
        );
        $sStmt->execute($params);
        while ($r = $sStmt->fetch()) {
            $did = (int) $r['device_id'];
            if (! isset($devices[$did]) || ! $devices[$did]['sensors_complete']) {
                continue;
            }
            $oid = trim((string) ($r['sensor_oid'] ?? ''));
            $pollerType = strtolower((string) ($r['poller_type'] ?? 'snmp'));
            $userFunc = trim((string) ($r['user_func'] ?? ''));
            $sensorClass = strtolower((string) ($r['sensor_class'] ?? ''));
            $devOs = (string) $devices[$did]['os'];
            if (! array_key_exists($devOs, $osGroupByOs)) {
                $osGroup = '';
                if ($devOs !== '' && class_exists(\App\Facades\LibrenmsConfig::class)) {
                    try {
                        $osGroup = (string) \App\Facades\LibrenmsConfig::get("os.{$devOs}.group", '');
                    } catch (\Throwable) {
                        // Ignore when Laravel config not booted
                    }
                }
                $osGroupByOs[$devOs] = $osGroup;
            }
            if (! array_key_exists($devOs, $sensorDescrByOs)) {
                $useDescr = false;
                if ($devOs !== '' && class_exists(\App\Facades\LibrenmsConfig::class)) {
                    try {
                        $useDescr = (bool) \App\Facades\LibrenmsConfig::getOsSetting($devOs, 'sensor_descr', false);
                    } catch (\Throwable) {
                        // Ignore when Laravel config not booted
                    }
                }
                $sensorDescrByOs[$devOs] = $useDescr;
            }
            $hasLegacySensorInclude = self::hasLegacySensorInclude($sensorClass, $devOs, $osGroupByOs[$devOs]);
            $hasAlertEnabled = (int) ($r['sensor_alert'] ?? 0) === 1;
            if ($pollerType !== 'snmp' || $userFunc !== '' || $sensorClass === 'state' || $hasLegacySensorInclude || $hasAlertEnabled || ! self::isValidNumericOid($oid)) {
                // Device has IPMI / state / custom user_func / legacy include / threshold-alerted / non-numeric sensor; keep PHP Sensors active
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
                'sensor_descr' => (string) ($r['sensor_descr'] ?? ''),
                'use_sensor_descr' => $sensorDescrByOs[$devOs],
                'oid' => '.' . ltrim($oid, '.'),
                'divisor' => $div,
                'multiplier' => $mult,
            ];
        }

        // Load numeric storage inventory for StorageBgpOffload
        if ($this->hasStorageTable) {
            try {
                $stStmt = $this->pdo->prepare(
                    'SELECT t.storage_id, t.device_id, t.type, t.storage_descr, t.storage_units, t.storage_size, '
                    . 't.storage_size_oid, t.storage_used_oid, t.storage_free_oid, t.storage_perc_oid '
                    . 'FROM storage t' . $filterSql
                );
                $stStmt->execute($params);
                while ($r = $stStmt->fetch()) {
                    $did = (int) $r['device_id'];
                    if (! isset($devices[$did]) || ! $devices[$did]['storage_complete']) {
                        continue;
                    }
                    $row = [
                        'storage_id' => (int) $r['storage_id'],
                        'type' => (string) ($r['type'] ?? ''),
                        'storage_descr' => (string) ($r['storage_descr'] ?? ''),
                        'storage_size_oid' => $r['storage_size_oid'] !== null ? (string) $r['storage_size_oid'] : null,
                        'storage_used_oid' => $r['storage_used_oid'] !== null ? (string) $r['storage_used_oid'] : null,
                        'storage_free_oid' => $r['storage_free_oid'] !== null ? (string) $r['storage_free_oid'] : null,
                        'storage_perc_oid' => $r['storage_perc_oid'] !== null ? (string) $r['storage_perc_oid'] : null,
                        'storage_units' => max(1, (int) ($r['storage_units'] ?: 1)),
                        'storage_size' => (int) ($r['storage_size'] ?? 0),
                    ];
                    if (StorageBgpOffload::buildStorageOids([$row]) === []) {
                        $devices[$did]['storage_complete'] = false;
                        continue;
                    }
                    $devices[$did]['storages'][] = $row;
                }
            } catch (\PDOException $e) {
                if (self::isLostConnectionError($e) || self::isDeadlockError($e)) {
                    throw $e;
                }
                fwrite(STDERR, 'WARN storage query failed (disabling storage offload): ' . $e->getMessage() . "\n");
                foreach ($devices as &$dev) {
                    $dev['storage_complete'] = false;
                    $dev['storages'] = [];
                }
                unset($dev);
            }
        }

        // Load IPv4 global-context BGP peers for StorageBgpOffload (IPv6, VRF-context, CBGP, or ASN-whitelisted devices stay on PHP)
        if ($this->hasBgpPeersTable) {
            try {
                $hasBgpWhitelist = false;
                if (class_exists(\App\Facades\LibrenmsConfig::class)) {
                    try {
                        $wl = \App\Facades\LibrenmsConfig::get('alerts.bgp.whitelist', []);
                        $hasBgpWhitelist = is_array($wl) && $wl !== [];
                    } catch (\Throwable) {
                        // Ignore when Laravel config not booted
                    }
                }
                $cbgpDevices = [];
                $cbgpFailed = false;
                if ($this->hasBgpPeersCbgpTable) {
                    try {
                        foreach ($this->pdo->query('SELECT DISTINCT device_id FROM bgpPeers_cbgp') ?: [] as $cr) {
                            $cbgpDevices[(int) $cr['device_id']] = true;
                        }
                    } catch (\PDOException $e) {
                        if (self::isLostConnectionError($e) || self::isDeadlockError($e)) {
                            throw $e;
                        }
                        fwrite(STDERR, 'WARN bgpPeers_cbgp query failed (disabling BGP offload): ' . $e->getMessage() . "\n");
                        $cbgpFailed = true;
                    }
                }

                if ($cbgpFailed) {
                    foreach ($devices as &$dev) {
                        $dev['bgp_complete'] = false;
                    }
                    unset($dev);
                } else {
                    $bgpStmt = $this->pdo->prepare(
                        'SELECT t.bgpPeer_id, t.device_id, t.bgpPeerIdentifier, t.context_name, t.vrf_id '
                        . 'FROM bgpPeers t' . $filterSql
                    );
                    $bgpStmt->execute($params);
                    while ($r = $bgpStmt->fetch()) {
                        $did = (int) $r['device_id'];
                        if (! isset($devices[$did]) || ! $devices[$did]['bgp_complete']) {
                            continue;
                        }
                        if ($hasBgpWhitelist || isset($cbgpDevices[$did])) {
                            $devices[$did]['bgp_complete'] = false;
                            continue;
                        }
                        $peerIp = trim((string) ($r['bgpPeerIdentifier'] ?? ''));
                        $ctx = trim((string) ($r['context_name'] ?? ''));
                        if ($ctx !== '' || $r['vrf_id'] !== null || filter_var($peerIp, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4) === false) {
                            $devices[$did]['bgp_complete'] = false;
                            continue;
                        }
                        $devices[$did]['bgp_peers'][] = [
                            'bgpPeer_id' => (int) $r['bgpPeer_id'],
                            'bgpPeerIdentifier' => $peerIp,
                        ];
                    }
                }
            } catch (\PDOException $e) {
                if (self::isLostConnectionError($e) || self::isDeadlockError($e)) {
                    throw $e;
                }
                fwrite(STDERR, 'WARN bgpPeers query failed (disabling BGP offload): ' . $e->getMessage() . "\n");
                foreach ($devices as &$dev) {
                    $dev['bgp_complete'] = false;
                    $dev['bgp_peers'] = [];
                }
                unset($dev);
            }
        }

        return $devices;
    }

    /** @var array<string, array{custom_processors: bool, custom_sensors: bool, custom_storage: bool}> */
    private static array $osCapCache = [];

    private static function globalDefaultPortAssociationMode(\PDO $pdo, bool $hasConfigTable): string
    {
        if (class_exists(\App\Facades\LibrenmsConfig::class)) {
            try {
                return (string) \App\Facades\LibrenmsConfig::get('default_port_association_mode', 'ifIndex');
            } catch (\Throwable) {
                // Fall back to direct SQL lookup
            }
        }
        if (! $hasConfigTable) {
            return 'ifIndex';
        }
        try {
            $stmt = $pdo->query("SELECT config_value FROM config WHERE config_name = 'default_port_association_mode' LIMIT 1");
            $val = $stmt !== false ? $stmt->fetchColumn() : false;
            if (is_string($val) && $val !== '') {
                $decoded = json_decode($val, true);

                return is_string($decoded) ? $decoded : trim($val, '"');
            }
        } catch (\PDOException $pdoException) {
            if (self::isLostConnectionError($pdoException) || self::isDeadlockError($pdoException)) {
                throw $pdoException;
            }
            fwrite(STDERR, 'WARN config lookup for default_port_association_mode failed: ' . $pdoException->getMessage() . "\n");
        }

        return 'ifIndex';
    }

    /**
     * Resolve non-SNMP polling method auto-enablement matching `ModuleList::methodSetting()`.
     * Returns `true` when a non-SNMP method enabled on the device auto-enables `$module`, else `null`.
     *
     * @param  list<string>  $enabledNonSnmpMethods
     */
    public static function resolveMethodSetting(string $module, array $enabledNonSnmpMethods): ?bool
    {
        if ($enabledNonSnmpMethods === []) {
            return null;
        }

        $active = array_fill_keys($enabledNonSnmpMethods, true);
        if ($module === 'mempools') {
            return isset($active['unix-agent']) ? true : null;
        }

        if (
            in_array($module, ['ports', 'sensors'], true)
            && class_exists(\LibreNMS\Polling\Method\PollingMethodRegistry::class)
            && function_exists('app')
        ) {
            try {
                $registry = app(\LibreNMS\Polling\Method\PollingMethodRegistry::class);
                $iface = $module === 'ports'
                    ? \LibreNMS\Interfaces\Polling\PortDataSource::class
                    : \LibreNMS\Interfaces\Discovery\SensorsDiscovery::class;
                foreach ($registry->providing($iface) as $method) {
                    if ($method !== \LibreNMS\Enum\PollingMethodType::Snmp && isset($active[$method->value])) {
                        return true;
                    }
                }
            } catch (\Throwable) {
                return null;
            }
        }

        return null;
    }

    /**
     * Resolve effective poller module enablement matching `ModuleList::moduleStatus()` / `ModuleStatus::isEnabled()`:
     * undefined global -> `false`; otherwise `device override -> polling method -> OS setting -> global`.
     * Fails closed (`false`) whenever configuration cannot be read.
     *
     * @param  array<string, bool>  $deviceOverrides
     */
    public static function resolveModuleEnabled(
        int $deviceId,
        string $os,
        string $module,
        array $deviceOverrides = [],
        ?bool $methodEnabled = null,
    ): bool {
        if (! class_exists(\App\Facades\LibrenmsConfig::class)) {
            return false;
        }

        try {
            $globalVal = \App\Facades\LibrenmsConfig::get("poller_modules.{$module}");
            if ($globalVal === null) {
                return false;
            }

            if (array_key_exists($module, $deviceOverrides)) {
                return $deviceOverrides[$module];
            }

            if ($methodEnabled !== null) {
                return $methodEnabled;
            }

            if ($os !== '') {
                $osVal = \App\Facades\LibrenmsConfig::get("os.{$os}.poller_modules.{$module}");
                if ($osVal !== null) {
                    return (bool) $osVal;
                }
            }

            return (bool) $globalVal;
        } catch (\Throwable) {
            return false;
        }
    }

    /**
     * Return OS-declared unsupported `ifXTable` column names (matching `IfMib::excludedIfXColumns()`).
     *
     * @return list<string>
     */
    public static function excludedIfXColumns(string $os, string $hardware = ''): array
    {
        if ($os === '' || ! class_exists(\App\Facades\LibrenmsConfig::class)) {
            return [];
        }

        try {
            $excluded = array_values(array_filter(
                (array) \App\Facades\LibrenmsConfig::getOsSetting($os, 'ports.ifXTable.unsupported_columns', []),
                is_string(...)
            ));
            if ($hardware !== '') {
                $broken = (array) \App\Facades\LibrenmsConfig::getOsSetting($os, 'ports.ifXTable.broken_hardware', []);
                foreach ($broken as $model) {
                    if (is_string($model) && strcasecmp($model, $hardware) === 0) {
                        array_push(
                            $excluded,
                            'ifHCInOctets',
                            'ifHCInUcastPkts',
                            'ifHCInMulticastPkts',
                            'ifHCInBroadcastPkts',
                            'ifHCOutOctets',
                            'ifHCOutUcastPkts',
                            'ifHCOutMulticastPkts',
                            'ifHCOutBroadcastPkts',
                            'ifHighSpeed',
                        );
                        break;
                    }
                }
            }

            return array_values(array_unique($excluded));
        } catch (\Throwable) {
            return [];
        }
    }

    private static function hasLegacySensorInclude(string $sensorClass, string $os, string $osGroup): bool
    {
        if ($sensorClass === '' || preg_match('/^[A-Za-z0-9_.-]+$/', $sensorClass) !== 1) {
            return false;
        }
        $base = dirname(__DIR__, 2) . "/includes/polling/sensors/{$sensorClass}";
        if ($os !== '' && preg_match('/^[A-Za-z0-9_.-]+$/', $os) === 1 && is_file("{$base}/{$os}.inc.php")) {
            return true;
        }

        return $osGroup !== '' && preg_match('/^[A-Za-z0-9_.-]+$/', $osGroup) === 1 && is_file("{$base}/{$osGroup}.inc.php");
    }

    /**
     * @return array{custom_processors: bool, custom_sensors: bool, custom_storage: bool}
     */
    private static function osPollingCapabilities(string $os): array
    {
        if ($os === '') {
            return ['custom_processors' => false, 'custom_sensors' => false, 'custom_storage' => false];
        }
        if (isset(self::$osCapCache[$os])) {
            return self::$osCapCache[$os];
        }

        $caps = ['custom_processors' => false, 'custom_sensors' => false, 'custom_storage' => false];
        if (class_exists(\LibreNMS\Util\StringHelpers::class) && class_exists(\LibreNMS\OS::class)) {
            $class = \LibreNMS\Util\StringHelpers::toClass($os, 'LibreNMS\\OS\\');
            if (! class_exists($class) && class_exists(\App\Facades\LibrenmsConfig::class)) {
                try {
                    $osGroup = (string) \App\Facades\LibrenmsConfig::get("os.{$os}.group", '');
                    if ($osGroup !== '') {
                        $class = \LibreNMS\Util\StringHelpers::toClass($osGroup, 'LibreNMS\\OS\\Shared\\');
                    }
                } catch (\Throwable) {
                    // Ignore when Laravel config not booted
                }
            }
            if (class_exists($class) && is_subclass_of($class, \LibreNMS\OS::class)) {
                $ref = new \ReflectionClass($class);
                $caps['custom_processors'] = $ref->implementsInterface(\LibreNMS\Interfaces\Polling\ProcessorPolling::class);
                $caps['custom_storage'] = $ref->implementsInterface(\LibreNMS\Interfaces\Polling\StoragePolling::class);
                $caps['custom_sensors'] = $ref->hasMethod('pollSensors')
                    && $ref->getMethod('pollSensors')->getDeclaringClass()->getName() !== \LibreNMS\OS::class;
            }
        }

        return self::$osCapCache[$os] = $caps;
    }

    private static function requiresPhpPortsFast(string $os, string $hardware = ''): bool
    {
        if ($os === 'f5' || $os === 'exalink-fusion') {
            return true;
        }
        if ($os !== '' && preg_match('/^[A-Za-z0-9_.-]+$/', $os) === 1) {
            $osHandler = dirname(__DIR__, 2) . "/includes/polling/ports/os/{$os}.inc.php";
            if (is_file($osHandler)) {
                return true;
            }
            if ($hardware !== '' && class_exists(\App\Facades\LibrenmsConfig::class)) {
                try {
                    $badIfX = array_merge(
                        (array) \App\Facades\LibrenmsConfig::get("os.{$os}.ports.ifXTable.broken_hardware", []),
                        (array) \App\Facades\LibrenmsConfig::get("os.{$os}.bad_ifXEntry", []),
                    );
                    $hwLower = strtolower($hardware);
                    foreach ($badIfX as $entry) {
                        if (is_string($entry) && strtolower($entry) === $hwLower) {
                            return true;
                        }
                    }
                } catch (\Throwable) {
                    // Ignore when Laravel config not booted
                }
            }
        }

        return false;
    }

    private static function resolveIp(mixed $overwrite, mixed $rawIp, string $hostname, bool $preferIpv6 = false): string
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

        if ($preferIpv6) {
            $aaaa = @dns_get_record($hostname, DNS_AAAA);
            if (is_array($aaaa) && isset($aaaa[0]['ipv6']) && filter_var($aaaa[0]['ipv6'], FILTER_VALIDATE_IP, FILTER_FLAG_IPV6) !== false) {
                return (string) $aaaa[0]['ipv6'];
            }
        }

        $resolved = gethostbyname($hostname);
        if (filter_var($resolved, FILTER_VALIDATE_IP) !== false) {
            return $resolved;
        }

        $aaaa = @dns_get_record($hostname, DNS_AAAA);
        if (is_array($aaaa) && isset($aaaa[0]['ipv6']) && filter_var($aaaa[0]['ipv6'], FILTER_VALIDATE_IP, FILTER_FLAG_IPV6) !== false) {
            return (string) $aaaa[0]['ipv6'];
        }

        return '';
    }

    /**
     * Allocate a durable monotonic fencing generation in MariaDB (`devices_attribs` with `device_id = 0`)
     * that survives Redis lease hash expiration and Redis data loss.
     *
     * Records both a global monotonic sequence (`fast_poller_epoch_seq`) and per-scope minimum allowed epochs
     * (`fast_poller_scope_epoch:all` or `fast_poller_scope_epoch:g:<id>`), and optionally verifies Redis lease
     * ownership inside the transaction right before commit so a lost lease rolls back cleanly.
     *
     * @param  list<int>  $pollerGroups  Empty array = all-groups scope; non-empty = specific poller group IDs
     * @param  (callable(): bool)|null  $verifyLease
     */
    public function allocateDurableFenceEpoch(array $pollerGroups = [], ?callable $verifyLease = null): int
    {
        if (! $this->hasDevicesAttribsTable) {
            return 0;
        }

        $sortedGroups = array_values(array_unique(array_map(intval(...), $pollerGroups)));
        sort($sortedGroups, SORT_NUMERIC);

        return $this->withRetry(fn (): int => $this->runInTransaction(function () use ($sortedGroups, $verifyLease): int {
            // Lock all device_id=0 fence-epoch metadata rows in deterministic attrib_id order to prevent deadlocks
            $sel = $this->pdo->prepare(
                'SELECT attrib_id, attrib_type, attrib_value FROM devices_attribs '
                . "WHERE device_id = 0 AND (attrib_type = 'fast_poller_epoch_seq' OR attrib_type LIKE 'fast_poller_scope_epoch:%') "
                . 'ORDER BY attrib_id ASC FOR UPDATE'
            );
            $sel->execute();

            /** @var array<string, array{primary_id:int, extra_ids:list<int>, val:int}> $meta */
            $meta = [];
            while ($row = $sel->fetch()) {
                $type = (string) ($row['attrib_type'] ?? '');
                $aid = (int) $row['attrib_id'];
                $val = (int) ($row['attrib_value'] ?? 0);
                if (! isset($meta[$type])) {
                    $meta[$type] = ['primary_id' => $aid, 'extra_ids' => [], 'val' => $val];
                } else {
                    $meta[$type]['extra_ids'][] = $aid;
                    if ($val > $meta[$type]['val']) {
                        $meta[$type]['val'] = $val;
                    }
                }
            }

            $maxExisting = max(
                $meta['fast_poller_epoch_seq']['val'] ?? 0,
                $meta['fast_poller_scope_epoch:all']['val'] ?? 0,
            );

            if ($sortedGroups === []) {
                foreach ($meta as $type => $info) {
                    if (str_starts_with($type, 'fast_poller_scope_epoch:')) {
                        $maxExisting = max($maxExisting, $info['val']);
                    }
                }
                $maxDevStmt = $this->pdo->query(
                    "SELECT MAX(CAST(SUBSTRING_INDEX(attrib_value, ':', 1) AS UNSIGNED)) "
                    . "FROM devices_attribs WHERE attrib_type = 'fast_poller_fence'"
                );
                if ($maxDevStmt instanceof \PDOStatement) {
                    $maxExisting = max($maxExisting, (int) ($maxDevStmt->fetchColumn() ?: 0));
                }
                $targetKeys = ['fast_poller_epoch_seq', 'fast_poller_scope_epoch:all'];
            } else {
                $targetKeys = ['fast_poller_epoch_seq'];
                foreach ($sortedGroups as $g) {
                    $k = "fast_poller_scope_epoch:g:{$g}";
                    $targetKeys[] = $k;
                    $maxExisting = max($maxExisting, $meta[$k]['val'] ?? 0);
                }
                $inPh = implode(',', array_fill(0, count($sortedGroups), '?'));
                $maxDevStmt = $this->pdo->prepare(
                    "SELECT MAX(CAST(SUBSTRING_INDEX(da.attrib_value, ':', 1) AS UNSIGNED)) "
                    . 'FROM devices_attribs da INNER JOIN devices d ON d.device_id = da.device_id '
                    . "WHERE da.attrib_type = 'fast_poller_fence' AND d.poller_group IN ({$inPh})"
                );
                $maxDevStmt->execute($sortedGroups);
                $maxExisting = max($maxExisting, (int) ($maxDevStmt->fetchColumn() ?: 0));
            }

            $newEpoch = $maxExisting + 1;
            $newEpochStr = (string) $newEpoch;
            $updStmt = null;
            $insStmt = null;
            $delIds = [];

            foreach ($targetKeys as $key) {
                if (isset($meta[$key])) {
                    if ($meta[$key]['extra_ids'] !== []) {
                        array_push($delIds, ...$meta[$key]['extra_ids']);
                    }
                    $updStmt ??= $this->pdo->prepare('UPDATE devices_attribs SET attrib_value = ? WHERE attrib_id = ?');
                    $updStmt->execute([$newEpochStr, $meta[$key]['primary_id']]);
                } else {
                    $insStmt ??= $this->pdo->prepare('INSERT INTO devices_attribs (device_id, attrib_type, attrib_value) VALUES (0, ?, ?)');
                    $insStmt->execute([$key, $newEpochStr]);
                }
            }

            if ($delIds !== []) {
                $delPh = implode(',', array_fill(0, count($delIds), '?'));
                $delStmt = $this->pdo->prepare("DELETE FROM devices_attribs WHERE attrib_id IN ({$delPh})");
                $delStmt->execute($delIds);
            }

            if ($verifyLease !== null && ! $verifyLease()) {
                throw new \RuntimeException('FastPoller lease lost before durable fence allocation commit');
            }

            return $newEpoch;
        }));
    }

    /**
     * Read-only transactional fence verification for unchanged polled devices (e.g. unchanged port metadata
     * under `metadata_changes_only = true`), ensuring active valid owners remain eligible for fresh Redis skip
     * markers while moved or superseded workers have their markers suppressed without unnecessary SQL writes.
     *
     * @param  array<int, int>  $deviceSampleTs  Map of `device_id => sample_ts`
     * @param  list<int>|null  $leasedGroups
     * @param  (callable(): bool)|null  $verifyLease
     * @return array{accepted:array<int, true>, rejected:array<int, 'ownership'|'fence'>}
     */
    public function verifyDeviceFences(
        array $deviceSampleTs,
        int $fenceEpoch = 0,
        ?array $leasedGroups = null,
        ?callable $verifyLease = null,
    ): array {
        $deviceIds = array_values(array_filter(array_map(intval(...), array_keys($deviceSampleTs)), static fn (int $d): bool => $d > 0));
        if ($deviceIds === []) {
            return ['accepted' => [], 'rejected' => []];
        }

        return $this->withRetry(fn (): array => $this->runInTransaction(function () use ($deviceIds, $deviceSampleTs, $fenceEpoch, $leasedGroups, $verifyLease): array {
            $res = $this->filterAndAdvanceFence($deviceIds, $fenceEpoch, $deviceSampleTs, $leasedGroups, false);
            if ($verifyLease !== null && ! $verifyLease()) {
                throw new \RuntimeException('FastPoller lease lost before SQL fence verification commit');
            }

            return $res;
        }));
    }

    /**
     * Enforce device group ownership, durable scope generation, and monotonic per-device `(fenceEpoch, sampleTs)`
     * ordering inside an active SQL transaction using `devices` and `devices_attribs`.
     *
     * Returns both accepted `device_id => true` and rejected `device_id => 'ownership'|'fence'` so callers can
     * distinguish moved/superseded ownership loss (never clobber another owner's Redis key) from same-owner
     * rejections (safe timestamp-guarded fallback).
     *
     * @param  list<int>  $deviceIds
     * @param  int|array<int, int>  $sampleTs  Single timestamp or per-device `device_id => sample_ts` map
     * @param  list<int>|null  $leasedGroups  `null` = unspecified scope, `[]` = all-groups lease, `[1, 2]` = leased group IDs
     * @return array{accepted:array<int, true>, rejected:array<int, 'ownership'|'fence'>}
     */
    private function filterAndAdvanceFence(
        array $deviceIds,
        int $fenceEpoch,
        int|array $sampleTs,
        ?array $leasedGroups = null,
        bool $advanceFence = true,
    ): array {
        $uniqueIds = array_values(array_unique(array_filter($deviceIds, static fn (int $d): bool => $d > 0)));
        sort($uniqueIds, SORT_NUMERIC);
        if ($uniqueIds === []) {
            return ['accepted' => [], 'rejected' => []];
        }

        $normalizedGroups = null;
        if ($leasedGroups !== null) {
            $normalizedGroups = array_values(array_unique(array_map(intval(...), $leasedGroups)));
            sort($normalizedGroups, SORT_NUMERIC);
        }

        $hasAnySampleTs = is_array($sampleTs)
            ? ($sampleTs !== [] && max($sampleTs) > 0)
            : ($sampleTs > 0);
        if (! $this->hasDevicesAttribsTable || ($fenceEpoch <= 0 && ! $hasAnySampleTs && $normalizedGroups === null)) {
            return ['accepted' => array_fill_keys($uniqueIds, true), 'rejected' => []];
        }

        $inPh = implode(',', array_fill(0, count($uniqueIds), '?'));

        // Read latest committed poller_group for every target device (bypasses REPEATABLE READ snapshot)
        $devStmt = $this->pdo->prepare(
            "SELECT device_id, poller_group FROM devices WHERE device_id IN ({$inPh}) ORDER BY device_id ASC LOCK IN SHARE MODE"
        );
        $devStmt->execute($uniqueIds);
        /** @var array<int, int> $deviceGroups */
        $deviceGroups = [];
        while ($dRow = $devStmt->fetch()) {
            $deviceGroups[(int) $dRow['device_id']] = (int) ($dRow['poller_group'] ?? 0);
        }

        // Read latest committed durable scope epochs for all-groups + every observed poller_group
        $scopeKeys = ['fast_poller_scope_epoch:all'];
        $observedGroups = array_values(array_unique(array_values($deviceGroups)));
        sort($observedGroups, SORT_NUMERIC);
        foreach ($observedGroups as $g) {
            $scopeKeys[] = "fast_poller_scope_epoch:g:{$g}";
        }
        $scopePh = implode(',', array_fill(0, count($scopeKeys), '?'));
        $scopeStmt = $this->pdo->prepare(
            "SELECT attrib_type, attrib_value FROM devices_attribs WHERE device_id = 0 AND attrib_type IN ({$scopePh}) LOCK IN SHARE MODE"
        );
        $scopeStmt->execute($scopeKeys);
        /** @var array<string, int> $scopeEpochs */
        $scopeEpochs = [];
        while ($sRow = $scopeStmt->fetch()) {
            $type = (string) ($sRow['attrib_type'] ?? '');
            $val = (int) ($sRow['attrib_value'] ?? 0);
            $scopeEpochs[$type] = max($scopeEpochs[$type] ?? 0, $val);
        }
        $allScopeEpoch = $scopeEpochs['fast_poller_scope_epoch:all'] ?? 0;

        $lockClause = $advanceFence ? 'FOR UPDATE' : 'LOCK IN SHARE MODE';
        $sel = $this->pdo->prepare(
            "SELECT attrib_id, device_id, attrib_value FROM devices_attribs WHERE device_id IN ({$inPh}) AND attrib_type = 'fast_poller_fence' ORDER BY attrib_id ASC {$lockClause}"
        );
        $sel->execute($uniqueIds);

        /** @var array<int, array{primary_id:int, extra_ids:list<int>, epoch:int, ts:int, group:?int, raw:string}> $stored */
        $stored = [];
        while ($row = $sel->fetch()) {
            $did = (int) $row['device_id'];
            $aid = (int) $row['attrib_id'];
            $rawVal = (string) ($row['attrib_value'] ?? '0:0');
            $parts = explode(':', $rawVal, 3);
            $ep = (int) ($parts[0] ?? 0);
            $ts = (int) ($parts[1] ?? 0);
            $grp = (isset($parts[2]) && $parts[2] !== '' && is_numeric($parts[2])) ? (int) $parts[2] : null;
            if (! isset($stored[$did])) {
                $stored[$did] = ['primary_id' => $aid, 'extra_ids' => [], 'epoch' => $ep, 'ts' => $ts, 'group' => $grp, 'raw' => $rawVal];
            } else {
                $stored[$did]['extra_ids'][] = $aid;
                if ($ep > $stored[$did]['epoch'] || ($ep === $stored[$did]['epoch'] && $ts > $stored[$did]['ts'])) {
                    $stored[$did]['epoch'] = $ep;
                    $stored[$did]['ts'] = $ts;
                    $stored[$did]['group'] = $grp;
                    $stored[$did]['raw'] = $rawVal;
                }
            }
        }

        $accepted = [];
        $rejected = [];
        $updStmt = null;
        $insStmt = null;
        $delIds = [];
        foreach ($uniqueIds as $did) {
            if (! array_key_exists($did, $deviceGroups)) {
                $rejected[$did] = 'ownership';
                continue;
            }
            $curGroup = $deviceGroups[$did];
            $devSampleTs = is_array($sampleTs) ? (int) ($sampleTs[$did] ?? 0) : $sampleTs;

            // 1. Verify current device poller_group against caller's leased group scope
            if ($normalizedGroups !== null && $normalizedGroups !== [] && ! in_array($curGroup, $normalizedGroups, true)) {
                $rejected[$did] = 'ownership';
                continue;
            }

            // 2. Verify durable scope generation so superseded/stalled workers remain blocked even after Redis expiry
            $minAllowedEpoch = max($allScopeEpoch, $scopeEpochs["fast_poller_scope_epoch:g:{$curGroup}"] ?? 0);
            if ($fenceEpoch > 0 && $minAllowedEpoch > 0 && $fenceEpoch < $minAllowedEpoch) {
                $rejected[$did] = 'ownership';
                continue;
            }

            $cur = $stored[$did] ?? null;
            $curEp = $cur['epoch'] ?? 0;
            $curTs = $cur['ts'] ?? 0;
            $curStoredGroup = $cur['group'] ?? null;

            $isGroupReassignment = $normalizedGroups !== null
                && $curStoredGroup !== null
                && $curStoredGroup !== $curGroup;

            if ($isGroupReassignment) {
                // Device moved from `$curStoredGroup` to `$curGroup`, and this worker proved current `$curGroup`
                // ownership + durable scope epoch. Reject only samples older than persisted device state.
                if ($devSampleTs > 0 && $curTs > 0 && $devSampleTs < $curTs) {
                    $rejected[$did] = 'fence';
                    continue;
                }
                $nextEp = $fenceEpoch > 0 ? $fenceEpoch : max(1, $curEp);
                $nextTs = max($curTs, $devSampleTs);
            } elseif ($fenceEpoch > 0 && $curEp > 0) {
                if ($fenceEpoch < $curEp) {
                    $rejected[$did] = 'fence';
                    continue;
                }
                if ($fenceEpoch === $curEp && $devSampleTs > 0 && $curTs > 0 && $devSampleTs < $curTs) {
                    $rejected[$did] = 'fence';
                    continue;
                }
                $nextEp = $fenceEpoch;
                $nextTs = $fenceEpoch > $curEp ? max(0, $devSampleTs) : max($curTs, $devSampleTs);
            } else {
                if ($devSampleTs > 0 && $curTs > 0 && $devSampleTs < $curTs) {
                    $rejected[$did] = 'fence';
                    continue;
                }
                $nextEp = max($curEp, $fenceEpoch);
                $nextTs = max($curTs, $devSampleTs);
            }

            $accepted[$did] = true;
            if (! $advanceFence) {
                continue;
            }

            $val = "{$nextEp}:{$nextTs}:{$curGroup}";
            if ($cur !== null) {
                if ($cur['extra_ids'] !== []) {
                    array_push($delIds, ...$cur['extra_ids']);
                }
                if ($val !== $cur['raw']) {
                    $updStmt ??= $this->pdo->prepare('UPDATE devices_attribs SET attrib_value = ? WHERE attrib_id = ?');
                    $updStmt->execute([$val, $cur['primary_id']]);
                }
            } else {
                $insStmt ??= $this->pdo->prepare("INSERT INTO devices_attribs (device_id, attrib_type, attrib_value) VALUES (?, 'fast_poller_fence', ?)");
                $insStmt->execute([$did, $val]);
            }
        }

        if ($advanceFence && $delIds !== []) {
            $delPh = implode(',', array_fill(0, count($delIds), '?'));
            $delStmt = $this->pdo->prepare("DELETE FROM devices_attribs WHERE attrib_id IN ({$delPh})");
            $delStmt->execute($delIds);
        }

        return ['accepted' => $accepted, 'rejected' => $rejected];
    }

    /**
     * Ghost-safe sorted batched UPDATE ... INNER JOIN returning both the written row count and any rejected
     * `"{device_id}:{module}" => reason` pairs (`ownership`, `fence`, `stale_poll_time`).
     *
     * @param  array<int, array{device_id?:int, port_id:int, ifName?:string, oper:string, prev_oper?:string, admin:string, prev_admin?:string, speed:int, prev_speed?:int, alias:string, sample_ts?:int}>  $portUpdates
     * @param  array<int, array{device_id?:int, id:int, usage:int|float, sample_ts?:int}>  $procUpdates
     * @param  array<int, array{device_id?:int, id:int, perc:int, used:int, total:int, free:int, sample_ts?:int}>  $memUpdates
     * @param  array<int, array{device_id?:int, id:int, val:float, sample_ts?:int}>  $sensorUpdates
     * @param  array<int, array{device_id?:int, storage_id:int, storage_size:int, storage_used:int, storage_free:int, storage_perc:int, sample_ts?:int}>  $storageUpdates
     * @param  array<int, array{device_id?:int, bgpPeer_id:int, bgpPeerState:string, bgpPeerAdminStatus:string, bgpPeerInUpdates:int, bgpPeerOutUpdates:int, bgpPeerInTotalMessages:int, bgpPeerOutTotalMessages:int, bgpPeerFsmEstablishedTime:int, sample_ts?:int}>  $bgpUpdates
     * @param  (callable(): bool)|null  $verifyLease
     * @param  list<int>|null  $leasedGroups
     * @return array{written:int, rejected_modules:array<string, string>}
     */
    public function flushBatchedUpdatesDetailed(
        array $portUpdates,
        array $procUpdates,
        array $memUpdates,
        int $batchSize = 1000,
        array $sensorUpdates = [],
        bool $emitEventlog = true,
        array $storageUpdates = [],
        array $bgpUpdates = [],
        int $fenceEpoch = 0,
        int $sampleTs = 0,
        ?callable $verifyLease = null,
        ?array $leasedGroups = null,
    ): array {
        /** @var array<string, string> $rejected */
        $rejected = [];
        $written = $this->flushBatchedUpdates(
            $portUpdates,
            $procUpdates,
            $memUpdates,
            $batchSize,
            $sensorUpdates,
            $emitEventlog,
            $storageUpdates,
            $bgpUpdates,
            $fenceEpoch,
            $sampleTs,
            $verifyLease,
            $leasedGroups,
            static function (int $did, string $mod, string $reason) use (&$rejected): void {
                $k = "{$did}:{$mod}";
                if (($rejected[$k] ?? null) !== 'ownership') {
                    $rejected[$k] = $reason;
                }
            },
        );

        return ['written' => $written, 'rejected_modules' => $rejected];
    }

    /**
     * Ghost-safe sorted batched UPDATE ... INNER JOIN for dirty ports, processors, mempools, sensors, storage, and BGP peers.
     * Advances `*_prev` link columns on every reported port update (matching Ports v2), enforces device group ownership,
     * durable scope epoch, monotonic `(fenceEpoch, sampleTs)`, and `poll_time` freshness inside each transaction,
     * and notifies `$onRejected(int $deviceId, string $module, string $reason)` for every rejected device/module pair.
     *
     * @param  array<int, array{device_id?:int, port_id:int, ifName?:string, oper:string, prev_oper?:string, admin:string, prev_admin?:string, speed:int, prev_speed?:int, alias:string, sample_ts?:int}>  $portUpdates
     * @param  array<int, array{device_id?:int, id:int, usage:int|float, sample_ts?:int}>  $procUpdates
     * @param  array<int, array{device_id?:int, id:int, perc:int, used:int, total:int, free:int, sample_ts?:int}>  $memUpdates
     * @param  array<int, array{device_id?:int, id:int, val:float, sample_ts?:int}>  $sensorUpdates
     * @param  array<int, array{device_id?:int, storage_id:int, storage_size:int, storage_used:int, storage_free:int, storage_perc:int, sample_ts?:int}>  $storageUpdates
     * @param  array<int, array{device_id?:int, bgpPeer_id:int, bgpPeerState:string, bgpPeerAdminStatus:string, bgpPeerInUpdates:int, bgpPeerOutUpdates:int, bgpPeerInTotalMessages:int, bgpPeerOutTotalMessages:int, bgpPeerFsmEstablishedTime:int, sample_ts?:int}>  $bgpUpdates
     * @param  (callable(): bool)|null  $verifyLease
     * @param  list<int>|null  $leasedGroups
     * @param  (callable(int, string, string): void)|null  $onRejected
     */
    public function flushBatchedUpdates(
        array $portUpdates,
        array $procUpdates,
        array $memUpdates,
        int $batchSize = 1000,
        array $sensorUpdates = [],
        bool $emitEventlog = true,
        array $storageUpdates = [],
        array $bgpUpdates = [],
        int $fenceEpoch = 0,
        int $sampleTs = 0,
        ?callable $verifyLease = null,
        ?array $leasedGroups = null,
        ?callable $onRejected = null,
    ): int {
        // Stay comfortably below MySQL's 65,535 prepared-statement placeholder limit (worst case: 15 params/row)
        $safeBatch = max(50, min($batchSize, 2000));
        $written = 0;

        $emitRejections = static function (array $txRejected) use ($onRejected): void {
            if ($onRejected === null) {
                return;
            }
            foreach ($txRejected as $key => $reason) {
                [$didStr, $mod] = explode(':', $key, 2);
                $onRejected((int) $didStr, $mod, $reason);
            }
        };

        if ($portUpdates !== []) {
            usort($portUpdates, fn (array $a, array $b): int => $a['port_id'] <=> $b['port_id']);
            foreach (array_chunk($portUpdates, $safeBatch) as $chunk) {
                /** @var array{written:int, rejected:array<string, string>} $chunkRes */
                $chunkRes = $this->withRetry(fn (): array => $this->runInTransaction(function () use ($chunk, $emitEventlog, $fenceEpoch, $sampleTs, $leasedGroups, $verifyLease): array {
                    // Lock and re-read eligible rows inside the transaction so transitions and freshness checks use persisted state
                    $ids = array_column($chunk, 'port_id');
                    $inPh = implode(',', array_fill(0, count($ids), '?'));
                    $selStmt = $this->pdo->prepare(
                        'SELECT port_id, device_id, ifName, ifOperStatus, ifAdminStatus, ifSpeed, ifAlias, poll_time '
                        . "FROM ports WHERE port_id IN ({$inPh}) AND deleted = 0 AND disabled = 0 FOR UPDATE"
                    );
                    $selStmt->execute($ids);
                    $persisted = [];
                    while ($row = $selStmt->fetch()) {
                        $pid = (int) $row['port_id'];
                        $persisted[$pid] = $row;
                    }

                    /** @var array<string, string> $txRejected */
                    $txRejected = [];
                    /** @var array<int, int> $deviceSampleTs */
                    $deviceSampleTs = [];
                    /** @var list<array{u:array<string, mixed>, cur:array<string, mixed>, did:int}> $freshCandidates */
                    $freshCandidates = [];
                    foreach ($chunk as $u) {
                        $pid = $u['port_id'];
                        if (! isset($persisted[$pid])) {
                            continue;
                        }
                        $cur = $persisted[$pid];
                        $curDid = (int) $cur['device_id'];
                        if (isset($u['device_id']) && $u['device_id'] > 0 && $curDid !== $u['device_id']) {
                            continue;
                        }
                        $rowTs = (int) ($u['sample_ts'] ?? $sampleTs);
                        $persistedPollTime = (int) ($cur['poll_time'] ?? 0);
                        if ($rowTs > 0 && $persistedPollTime > $rowTs) {
                            $txRejected["{$curDid}:ports"] = 'stale_poll_time';
                            continue;
                        }
                        $deviceSampleTs[$curDid] = max($deviceSampleTs[$curDid] ?? 0, $rowTs);
                        $freshCandidates[] = ['u' => $u, 'cur' => $cur, 'did' => $curDid];
                    }

                    $fenceRes = $this->filterAndAdvanceFence(array_keys($deviceSampleTs), $fenceEpoch, $deviceSampleTs, $leasedGroups);
                    $allowedDevices = $fenceRes['accepted'];
                    foreach ($fenceRes['rejected'] as $rDid => $reason) {
                        $txRejected["{$rDid}:ports"] = $reason;
                    }

                    $union = [];
                    $params = [];
                    $events = [];
                    $eligibleCount = 0;
                    foreach ($freshCandidates as $cand) {
                        $u = $cand['u'];
                        $cur = $cand['cur'];
                        $curDid = $cand['did'];
                        $pid = (int) $u['port_id'];
                        if (! isset($allowedDevices[$curDid])) {
                            continue;
                        }

                        $union[] = $eligibleCount === 0
                            ? 'SELECT CAST(? AS UNSIGNED) AS port_id, CAST(? AS CHAR(16)) AS ifOperStatus, CAST(? AS CHAR(16)) AS ifAdminStatus, CAST(? AS SIGNED) AS ifSpeed, CAST(? AS CHAR(255)) AS ifAlias'
                            : 'SELECT ?, ?, ?, ?, ?';
                        array_push($params, $pid, $u['oper'], $u['admin'], $u['speed'], $u['alias']);
                        $eligibleCount++;

                        if ($emitEventlog) {
                            $ifName = (string) (($cur['ifName'] ?? '') !== '' ? $cur['ifName'] : ($u['ifName'] ?? "port#{$pid}"));
                            $curOper = (string) ($cur['ifOperStatus'] ?? '');
                            $curAdmin = (string) ($cur['ifAdminStatus'] ?? '');
                            $curSpeed = (int) ($cur['ifSpeed'] ?? 0);
                            if ($curOper !== '' && $curOper !== $u['oper']) {
                                $sev = $u['oper'] === 'down' ? 4 : 3;
                                $events[] = [$curDid, "Interface {$ifName} changed oper status: {$curOper} -> {$u['oper']}", $pid, $sev];
                            }
                            if ($curAdmin !== '' && $curAdmin !== $u['admin']) {
                                $events[] = [$curDid, "Interface {$ifName} changed admin status: {$curAdmin} -> {$u['admin']}", $pid, 3];
                            }
                            if ($curSpeed > 0 && $u['speed'] > 0 && $curSpeed !== $u['speed']) {
                                $events[] = [$curDid, "ifSpeed: {$curSpeed} -> {$u['speed']} ({$ifName})", $pid, 3];
                            }
                        }
                    }

                    if ($eligibleCount > 0) {
                        // Advance `*_prev` unconditionally from the current persisted values (matching PortRecorder::updatePortState())
                        // so a transition (`up -> down -> down`) settles to `down / down` on the following poll.
                        $sql = 'UPDATE ports p INNER JOIN (' . implode(' UNION ALL ', $union) . ') v ON p.port_id = v.port_id '
                             . 'SET p.ifOperStatus_prev = COALESCE(p.ifOperStatus, v.ifOperStatus), '
                             . 'p.ifAdminStatus_prev = COALESCE(p.ifAdminStatus, v.ifAdminStatus), '
                             . 'p.ifSpeed_prev = COALESCE(p.ifSpeed, v.ifSpeed), '
                             . 'p.ifOperStatus = v.ifOperStatus, p.ifAdminStatus = v.ifAdminStatus, p.ifSpeed = v.ifSpeed, p.ifAlias = v.ifAlias '
                             . 'WHERE p.deleted = 0 AND p.disabled = 0';
                        $stmt = $this->pdo->prepare($sql);
                        $stmt->execute($params);

                        if ($events !== []) {
                            // Use local server/app timezone matching EventLogDbHandler (Date::now())
                            $nowStr = date('Y-m-d H:i:s');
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
                    }

                    if ($verifyLease !== null && ! $verifyLease()) {
                        throw new \RuntimeException('FastPoller lease lost before SQL commit');
                    }

                    return ['written' => $eligibleCount, 'rejected' => $txRejected];
                }));
                $written += $chunkRes['written'];
                $emitRejections($chunkRes['rejected']);
            }
        }

        $filterRowsByFence = function (array $chunk, string $module, array &$txRejected) use ($fenceEpoch, $sampleTs, $leasedGroups): array {
            if ($fenceEpoch <= 0 && $sampleTs <= 0 && $leasedGroups === null) {
                return $chunk;
            }
            /** @var array<int, int> $deviceSampleTs */
            $deviceSampleTs = [];
            foreach ($chunk as $row) {
                if (isset($row['device_id']) && (int) $row['device_id'] > 0) {
                    $rDid = (int) $row['device_id'];
                    $rowTs = (int) ($row['sample_ts'] ?? $sampleTs);
                    $deviceSampleTs[$rDid] = max($deviceSampleTs[$rDid] ?? 0, $rowTs);
                }
            }
            if ($deviceSampleTs === []) {
                return $chunk;
            }
            $fenceRes = $this->filterAndAdvanceFence(array_keys($deviceSampleTs), $fenceEpoch, $deviceSampleTs, $leasedGroups);
            $allowed = $fenceRes['accepted'];
            foreach ($fenceRes['rejected'] as $rDid => $reason) {
                $txRejected["{$rDid}:{$module}"] = $reason;
            }

            return array_values(array_filter(
                $chunk,
                static fn (array $row): bool => ! isset($row['device_id']) || (int) $row['device_id'] <= 0 || isset($allowed[(int) $row['device_id']])
            ));
        };

        if ($procUpdates !== []) {
            usort($procUpdates, fn (array $a, array $b): int => $a['id'] <=> $b['id']);
            foreach (array_chunk($procUpdates, $safeBatch) as $chunk) {
                /** @var array{written:int, rejected:array<string, string>} $chunkRes */
                $chunkRes = $this->withRetry(fn (): array => $this->runInTransaction(function () use ($chunk, $filterRowsByFence, $verifyLease): array {
                    $txRejected = [];
                    $eligible = $filterRowsByFence($chunk, 'processors', $txRejected);
                    if ($eligible === []) {
                        return ['written' => 0, 'rejected' => $txRejected];
                    }
                    $cases = [];
                    $ids = [];
                    $params = [];
                    foreach ($eligible as $u) {
                        $cases[] = 'WHEN ? THEN ?';
                        $params[] = $u['id'];
                        $params[] = $u['usage'];
                        $ids[] = $u['id'];
                    }
                    $in = implode(',', array_fill(0, count($ids), '?'));
                    $sql = 'UPDATE processors SET processor_usage = CASE processor_id ' . implode(' ', $cases) . " END WHERE processor_id IN ({$in})";
                    $stmt = $this->pdo->prepare($sql);
                    $stmt->execute(array_merge($params, $ids));

                    if ($verifyLease !== null && ! $verifyLease()) {
                        throw new \RuntimeException('FastPoller lease lost before SQL commit');
                    }

                    return ['written' => count($eligible), 'rejected' => $txRejected];
                }));
                $written += $chunkRes['written'];
                $emitRejections($chunkRes['rejected']);
            }
        }

        if ($memUpdates !== []) {
            usort($memUpdates, fn (array $a, array $b): int => $a['id'] <=> $b['id']);
            foreach (array_chunk($memUpdates, $safeBatch) as $chunk) {
                /** @var array{written:int, rejected:array<string, string>} $chunkRes */
                $chunkRes = $this->withRetry(fn (): array => $this->runInTransaction(function () use ($chunk, $filterRowsByFence, $verifyLease): array {
                    $txRejected = [];
                    $eligible = $filterRowsByFence($chunk, 'mempools', $txRejected);
                    if ($eligible === []) {
                        return ['written' => 0, 'rejected' => $txRejected];
                    }
                    $cPerc = [];
                    $cUsed = [];
                    $cTot = [];
                    $cFree = [];
                    $pPerc = [];
                    $pUsed = [];
                    $pTot = [];
                    $pFree = [];
                    $ids = [];
                    foreach ($eligible as $u) {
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
                         . "WHERE mempool_id IN ({$in}) AND mempool_deleted = 0";
                    $stmt = $this->pdo->prepare($sql);
                    $stmt->execute(array_merge($pPerc, $pUsed, $pTot, $pFree, $ids));

                    if ($verifyLease !== null && ! $verifyLease()) {
                        throw new \RuntimeException('FastPoller lease lost before SQL commit');
                    }

                    return ['written' => count($eligible), 'rejected' => $txRejected];
                }));
                $written += $chunkRes['written'];
                $emitRejections($chunkRes['rejected']);
            }
        }

        if ($sensorUpdates !== []) {
            $sensorUpdates = array_values(array_filter(
                $sensorUpdates,
                static fn (array $u): bool => is_finite((float) $u['val'])
            ));
            usort($sensorUpdates, fn (array $a, array $b): int => $a['id'] <=> $b['id']);
            foreach (array_chunk($sensorUpdates, $safeBatch) as $chunk) {
                /** @var array{written:int, rejected:array<string, string>} $chunkRes */
                $chunkRes = $this->withRetry(fn (): array => $this->runInTransaction(function () use ($chunk, $filterRowsByFence, $verifyLease): array {
                    $txRejected = [];
                    $eligible = $filterRowsByFence($chunk, 'sensors', $txRejected);
                    if ($eligible === []) {
                        return ['written' => 0, 'rejected' => $txRejected];
                    }
                    $union = [];
                    $params = [];
                    foreach ($eligible as $i => $u) {
                        $union[] = $i === 0
                            ? 'SELECT CAST(? AS UNSIGNED) AS sensor_id, CAST(? AS DOUBLE) AS new_val'
                            : 'SELECT ?, ?';
                        $params[] = $u['id'];
                        $params[] = (float) $u['val'];
                    }
                    // Preserve sensor_prev unless sensor_current actually changed
                    $sql = 'UPDATE sensors s INNER JOIN (' . implode(' UNION ALL ', $union) . ') v ON s.sensor_id = v.sensor_id '
                         . 'SET s.sensor_prev = IF(s.sensor_current IS NULL OR s.sensor_current <> v.new_val, s.sensor_current, s.sensor_prev), '
                         . 's.sensor_current = v.new_val '
                         . 'WHERE s.sensor_deleted = 0';
                    $stmt = $this->pdo->prepare($sql);
                    $stmt->execute($params);

                    if ($verifyLease !== null && ! $verifyLease()) {
                        throw new \RuntimeException('FastPoller lease lost before SQL commit');
                    }

                    return ['written' => count($eligible), 'rejected' => $txRejected];
                }));
                $written += $chunkRes['written'];
                $emitRejections($chunkRes['rejected']);
            }
        }

        if ($storageUpdates !== []) {
            $storageUpdates = array_values(array_filter(
                $storageUpdates,
                static fn (array $u): bool => $u['storage_size'] > 0
                    && $u['storage_used'] >= 0
                    && $u['storage_free'] >= 0
                    && $u['storage_perc'] >= 0
                    && $u['storage_perc'] <= 100
            ));
            usort($storageUpdates, fn (array $a, array $b): int => $a['storage_id'] <=> $b['storage_id']);
            foreach (array_chunk($storageUpdates, $safeBatch) as $chunk) {
                /** @var array{written:int, rejected:array<string, string>} $chunkRes */
                $chunkRes = $this->withRetry(fn (): array => $this->runInTransaction(function () use ($chunk, $filterRowsByFence, $verifyLease): array {
                    $txRejected = [];
                    $eligible = $filterRowsByFence($chunk, 'storage', $txRejected);
                    if ($eligible === []) {
                        return ['written' => 0, 'rejected' => $txRejected];
                    }
                    $union = [];
                    $params = [];
                    foreach ($eligible as $i => $u) {
                        $union[] = $i === 0
                            ? 'SELECT CAST(? AS UNSIGNED) AS storage_id, CAST(? AS SIGNED) AS storage_size, CAST(? AS SIGNED) AS storage_used, CAST(? AS SIGNED) AS storage_free, CAST(? AS SIGNED) AS storage_perc'
                            : 'SELECT ?, ?, ?, ?, ?';
                        array_push($params, $u['storage_id'], $u['storage_size'], $u['storage_used'], $u['storage_free'], $u['storage_perc']);
                    }
                    $sql = 'UPDATE storage s INNER JOIN (' . implode(' UNION ALL ', $union) . ') v ON s.storage_id = v.storage_id '
                         . 'SET s.storage_size = v.storage_size, s.storage_used = v.storage_used, s.storage_free = v.storage_free, s.storage_perc = v.storage_perc';
                    $stmt = $this->pdo->prepare($sql);
                    $stmt->execute($params);

                    if ($verifyLease !== null && ! $verifyLease()) {
                        throw new \RuntimeException('FastPoller lease lost before SQL commit');
                    }

                    return ['written' => count($eligible), 'rejected' => $txRejected];
                }));
                $written += $chunkRes['written'];
                $emitRejections($chunkRes['rejected']);
            }
        }

        if ($bgpUpdates !== []) {
            $isU32 = static fn (int $v): bool => $v >= 0 && $v <= 4_294_967_295;
            $bgpUpdates = array_values(array_filter(
                $bgpUpdates,
                static fn (array $u): bool => $isU32($u['bgpPeerInUpdates'])
                    && $isU32($u['bgpPeerOutUpdates'])
                    && $isU32($u['bgpPeerInTotalMessages'])
                    && $isU32($u['bgpPeerOutTotalMessages'])
                    && $isU32($u['bgpPeerFsmEstablishedTime'])
            ));
            usort($bgpUpdates, fn (array $a, array $b): int => $a['bgpPeer_id'] <=> $b['bgpPeer_id']);
            foreach (array_chunk($bgpUpdates, $safeBatch) as $chunk) {
                /** @var array{written:int, rejected:array<string, string>} $chunkRes */
                $chunkRes = $this->withRetry(fn (): array => $this->runInTransaction(function () use ($chunk, $emitEventlog, $fenceEpoch, $sampleTs, $leasedGroups, $verifyLease): array {
                    $ids = array_map(static fn (array $u): int => (int) $u['bgpPeer_id'], $chunk);
                    $ph = implode(',', array_fill(0, count($ids), '?'));
                    $lockStmt = $this->pdo->prepare(
                        "SELECT bgpPeer_id, device_id, bgpPeerIdentifier, bgpPeerState, bgpPeerFsmEstablishedTime FROM bgpPeers WHERE bgpPeer_id IN ({$ph}) FOR UPDATE"
                    );
                    $lockStmt->execute($ids);
                    $curById = [];
                    while ($row = $lockStmt->fetch()) {
                        $curById[(int) $row['bgpPeer_id']] = $row;
                    }

                    /** @var array<int, int> $deviceSampleTs */
                    $deviceSampleTs = [];
                    foreach ($chunk as $u) {
                        $cur = $curById[(int) $u['bgpPeer_id']] ?? null;
                        if ($cur === null) {
                            continue;
                        }
                        $did = (int) $cur['device_id'];
                        $rowTs = (int) ($u['sample_ts'] ?? $sampleTs);
                        $deviceSampleTs[$did] = max($deviceSampleTs[$did] ?? 0, $rowTs);
                    }

                    $txRejected = [];
                    $fenceRes = $this->filterAndAdvanceFence(array_keys($deviceSampleTs), $fenceEpoch, $deviceSampleTs, $leasedGroups);
                    $allowedDevices = $fenceRes['accepted'];
                    foreach ($fenceRes['rejected'] as $rDid => $reason) {
                        $txRejected["{$rDid}:bgp-peers"] = $reason;
                    }

                    $events = [];
                    $union = [];
                    $params = [];
                    $eligibleCount = 0;
                    foreach ($chunk as $u) {
                        $cur = $curById[(int) $u['bgpPeer_id']] ?? null;
                        if ($cur === null) {
                            continue;
                        }
                        $did = (int) $cur['device_id'];
                        if (! isset($allowedDevices[$did])) {
                            continue;
                        }
                        if ($emitEventlog) {
                            $oldState = (string) ($cur['bgpPeerState'] ?? '');
                            $newState = (string) $u['bgpPeerState'];
                            $oldEst = (int) ($cur['bgpPeerFsmEstablishedTime'] ?? 0);
                            $newEst = (int) $u['bgpPeerFsmEstablishedTime'];
                            $peerIp = (string) ($cur['bgpPeerIdentifier'] ?? '');
                            if ($oldState !== '' && $oldState !== $newState) {
                                if ($newState === 'established') {
                                    $events[] = [$did, "BGP Session {$peerIp}: Up ({$oldState} -> {$newState})", 'bgpPeer', $peerIp, 1];
                                } elseif ($oldState === 'established') {
                                    $events[] = [$did, "BGP Session {$peerIp}: Down ({$oldState} -> {$newState})", 'bgpPeer', $peerIp, 5];
                                }
                            } elseif ($newState === 'established' && $oldEst > 0 && $newEst < $oldEst) {
                                $events[] = [$did, "BGP Session {$peerIp} flapped (established time reset {$oldEst}s -> {$newEst}s)", 'bgpPeer', $peerIp, 4];
                            }
                        }

                        $union[] = $eligibleCount === 0
                            ? 'SELECT CAST(? AS UNSIGNED) AS bgpPeer_id, CAST(? AS CHAR(32)) AS bgpPeerState, CAST(? AS CHAR(32)) AS bgpPeerAdminStatus, '
                              . 'CAST(? AS UNSIGNED) AS bgpPeerInUpdates, CAST(? AS UNSIGNED) AS bgpPeerOutUpdates, '
                              . 'CAST(? AS UNSIGNED) AS bgpPeerInTotalMessages, CAST(? AS UNSIGNED) AS bgpPeerOutTotalMessages, '
                              . 'CAST(? AS UNSIGNED) AS bgpPeerFsmEstablishedTime'
                            : 'SELECT ?, ?, ?, ?, ?, ?, ?, ?';
                        array_push(
                            $params,
                            $u['bgpPeer_id'],
                            $u['bgpPeerState'],
                            $u['bgpPeerAdminStatus'],
                            $u['bgpPeerInUpdates'],
                            $u['bgpPeerOutUpdates'],
                            $u['bgpPeerInTotalMessages'],
                            $u['bgpPeerOutTotalMessages'],
                            $u['bgpPeerFsmEstablishedTime'],
                        );
                        $eligibleCount++;
                    }

                    if ($eligibleCount > 0) {
                        $sql = 'UPDATE bgpPeers b INNER JOIN (' . implode(' UNION ALL ', $union) . ') v ON b.bgpPeer_id = v.bgpPeer_id '
                             . 'SET b.bgpPeerState = v.bgpPeerState, b.bgpPeerAdminStatus = v.bgpPeerAdminStatus, '
                             . 'b.bgpPeerInUpdates = v.bgpPeerInUpdates, b.bgpPeerOutUpdates = v.bgpPeerOutUpdates, '
                             . 'b.bgpPeerInTotalMessages = v.bgpPeerInTotalMessages, b.bgpPeerOutTotalMessages = v.bgpPeerOutTotalMessages, '
                             . 'b.bgpPeerFsmEstablishedTime = v.bgpPeerFsmEstablishedTime';
                        $stmt = $this->pdo->prepare($sql);
                        $stmt->execute($params);

                        if ($events !== []) {
                            $nowStr = date('Y-m-d H:i:s');
                            foreach (array_chunk($events, 200) as $evChunk) {
                                $evPh = implode(',', array_fill(0, count($evChunk), "(?, ?, ?, ?, ?, '', ?)"));
                                $evParams = [];
                                foreach ($evChunk as [$did, $msg, $type, $ref, $sev]) {
                                    array_push($evParams, $did, $nowStr, $msg, $type, $ref, $sev);
                                }
                                $evStmt = $this->pdo->prepare(
                                    "INSERT INTO eventlog (device_id, datetime, message, type, reference, username, severity) VALUES {$evPh}"
                                );
                                $evStmt->execute($evParams);
                            }
                        }
                    }

                    if ($verifyLease !== null && ! $verifyLease()) {
                        throw new \RuntimeException('FastPoller lease lost before SQL commit');
                    }

                    return ['written' => $eligibleCount, 'rejected' => $txRejected];
                }));
                $written += $chunkRes['written'];
                $emitRejections($chunkRes['rejected']);
            }
        }

        return $written;
    }

    /**
     * Detailed wrapper around `flushPortRateUpdates()` returning both written count and rejected `"{did}:ports" => reason` map.
     *
     * @param  array<int, array{device_id?:int, port_id:int, sample_ts?:int, in_oct_rate:int, out_oct_rate:int, in_pkt_rate:?int, out_pkt_rate:?int, in_err_rate:?int, out_err_rate:?int}>  $rateUpdates
     * @param  (callable(): bool)|null  $verifyLease
     * @param  list<int>|null  $leasedGroups
     * @return array{written:int, rejected_modules:array<string, string>}
     */
    public function flushPortRateUpdatesDetailed(
        array $rateUpdates,
        int $batchSize = 500,
        int $fenceEpoch = 0,
        int $sampleTs = 0,
        ?callable $verifyLease = null,
        ?array $leasedGroups = null,
    ): array {
        /** @var array<string, string> $rejected */
        $rejected = [];
        $written = $this->flushPortRateUpdates(
            $rateUpdates,
            $batchSize,
            $fenceEpoch,
            $sampleTs,
            $verifyLease,
            $leasedGroups,
            static function (int $did, string $mod, string $reason) use (&$rejected): void {
                $k = "{$did}:{$mod}";
                if (($rejected[$k] ?? null) !== 'ownership') {
                    $rejected[$k] = $reason;
                }
            },
        );

        return ['written' => $written, 'rejected_modules' => $rejected];
    }

    /**
     * Persist refreshed per-second rates ONLY (without mutating `ports.poll_time` or raw counters),
     * so full PHP port polls always compute exact deltas across both `ports` and `ports_statistics`
     * and octet rates still update even when optional packet/error counters are absent.
     * Enforces per-port sample timestamps (`sample_ts`) against `ports.poll_time`, device group ownership,
     * and monotonic per-device fencing inside each transaction.
     *
     * @param  array<int, array{device_id?:int, port_id:int, sample_ts?:int, in_oct_rate:int, out_oct_rate:int, in_pkt_rate:?int, out_pkt_rate:?int, in_err_rate:?int, out_err_rate:?int}>  $rateUpdates
     * @param  (callable(): bool)|null  $verifyLease
     * @param  list<int>|null  $leasedGroups
     * @param  (callable(int, string, string): void)|null  $onRejected
     */
    public function flushPortRateUpdates(
        array $rateUpdates,
        int $batchSize = 500,
        int $fenceEpoch = 0,
        int $sampleTs = 0,
        ?callable $verifyLease = null,
        ?array $leasedGroups = null,
        ?callable $onRejected = null,
    ): int {
        $rateUpdates = array_values(array_filter(
            $rateUpdates,
            static fn (array $u): bool => $u['in_oct_rate'] >= 0 && $u['out_oct_rate'] >= 0
        ));
        if ($rateUpdates === []) {
            return 0;
        }
        usort($rateUpdates, fn (array $a, array $b): int => $a['port_id'] <=> $b['port_id']);
        $safeBatch = max(50, min($batchSize, 2000));
        $written = 0;
        foreach (array_chunk($rateUpdates, $safeBatch) as $chunk) {
            /** @var array{written:int, rejected:array<string, string>} $chunkRes */
            $chunkRes = $this->withRetry(fn (): array => $this->runInTransaction(function () use ($chunk, $fenceEpoch, $sampleTs, $leasedGroups, $verifyLease): array {
                $ids = array_column($chunk, 'port_id');
                $inPh = implode(',', array_fill(0, count($ids), '?'));
                $selStmt = $this->pdo->prepare(
                    "SELECT port_id, device_id, poll_time FROM ports WHERE port_id IN ({$inPh}) AND deleted = 0 AND disabled = 0 FOR UPDATE"
                );
                $selStmt->execute($ids);
                $persisted = [];
                while ($row = $selStmt->fetch()) {
                    $persisted[(int) $row['port_id']] = $row;
                }

                /** @var array<string, string> $txRejected */
                $txRejected = [];
                /** @var array<int, int> $deviceSampleTs */
                $deviceSampleTs = [];
                /** @var list<array{u:array<string, mixed>, did:int}> $freshCandidates */
                $freshCandidates = [];
                foreach ($chunk as $u) {
                    $pid = $u['port_id'];
                    if (! isset($persisted[$pid])) {
                        continue;
                    }
                    $cur = $persisted[$pid];
                    $curDid = (int) $cur['device_id'];
                    if (isset($u['device_id']) && $u['device_id'] > 0 && $curDid !== $u['device_id']) {
                        continue;
                    }
                    // Compare each port's own per-device sample timestamp (not end-of-cycle time) against locked poll_time
                    $rowTs = (int) ($u['sample_ts'] ?? $sampleTs);
                    if ($rowTs > 0 && (int) ($cur['poll_time'] ?? 0) > $rowTs) {
                        $txRejected["{$curDid}:ports"] = 'stale_poll_time';
                        continue;
                    }
                    $deviceSampleTs[$curDid] = max($deviceSampleTs[$curDid] ?? 0, $rowTs);
                    $freshCandidates[] = ['u' => $u, 'did' => $curDid];
                }

                $fenceRes = $this->filterAndAdvanceFence(array_keys($deviceSampleTs), $fenceEpoch, $deviceSampleTs, $leasedGroups);
                $allowedDevices = $fenceRes['accepted'];
                foreach ($fenceRes['rejected'] as $rDid => $reason) {
                    $txRejected["{$rDid}:ports"] = $reason;
                }

                $union = [];
                $params = [];
                $eligibleCount = 0;
                foreach ($freshCandidates as $cand) {
                    $u = $cand['u'];
                    $curDid = $cand['did'];
                    $pid = (int) $u['port_id'];
                    if (! isset($allowedDevices[$curDid])) {
                        continue;
                    }
                    $union[] = $eligibleCount === 0
                        ? 'SELECT CAST(? AS UNSIGNED) AS port_id, '
                        . 'CAST(? AS UNSIGNED) AS ifInOctets_rate, CAST(? AS UNSIGNED) AS ifOutOctets_rate, '
                        . 'CAST(? AS SIGNED) AS ifInUcastPkts_rate, CAST(? AS SIGNED) AS ifOutUcastPkts_rate, '
                        . 'CAST(? AS SIGNED) AS ifInErrors_rate, CAST(? AS SIGNED) AS ifOutErrors_rate'
                        : 'SELECT ?, ?, ?, ?, ?, ?, ?';
                    array_push(
                        $params,
                        $pid,
                        $u['in_oct_rate'],
                        $u['out_oct_rate'],
                        $u['in_pkt_rate'] ?? -1,
                        $u['out_pkt_rate'] ?? -1,
                        $u['in_err_rate'] ?? -1,
                        $u['out_err_rate'] ?? -1
                    );
                    $eligibleCount++;
                }

                if ($eligibleCount > 0) {
                    // Explicitly mark unavailable/wrapped optional rates (-1) as NULL instead of leaving stale rates frozen
                    $sql = 'UPDATE ports p INNER JOIN (' . implode(' UNION ALL ', $union) . ') v ON p.port_id = v.port_id '
                         . 'SET p.ifInOctets_rate = v.ifInOctets_rate, p.ifOutOctets_rate = v.ifOutOctets_rate, '
                         . 'p.ifInUcastPkts_rate = IF(v.ifInUcastPkts_rate >= 0, v.ifInUcastPkts_rate, NULL), '
                         . 'p.ifOutUcastPkts_rate = IF(v.ifOutUcastPkts_rate >= 0, v.ifOutUcastPkts_rate, NULL), '
                         . 'p.ifInErrors_rate = IF(v.ifInErrors_rate >= 0, v.ifInErrors_rate, NULL), '
                         . 'p.ifOutErrors_rate = IF(v.ifOutErrors_rate >= 0, v.ifOutErrors_rate, NULL) '
                         . 'WHERE p.deleted = 0 AND p.disabled = 0';
                    $stmt = $this->pdo->prepare($sql);
                    $stmt->execute($params);
                }

                if ($verifyLease !== null && ! $verifyLease()) {
                    throw new \RuntimeException('FastPoller lease lost before SQL commit');
                }

                return ['written' => $eligibleCount, 'rejected' => $txRejected];
            }));
            $written += $chunkRes['written'];
            if ($onRejected !== null) {
                foreach ($chunkRes['rejected'] as $key => $reason) {
                    [$didStr, $mod] = explode(':', $key, 2);
                    $onRejected((int) $didStr, $mod, $reason);
                }
            }
        }

        return $written;
    }
}
