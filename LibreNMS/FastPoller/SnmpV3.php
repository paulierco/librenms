<?php

declare(strict_types=1);

namespace LibreNMS\FastPoller;

final class SnmpV3
{
    private const int MAX_CACHE_ENTRIES = 4096;

    /** @var array<string, string> Cached Ku by algo|password */
    private static array $kuCache = [];
    /** @var array<string, string> Cached Kul by algo|len:password|engineId */
    private static array $kulCache = [];
    private static ?int $saltCounter = null;

    private static function nextSalt(): int
    {
        self::$saltCounter ??= random_int(1, 0x7FFFFFFF);

        return self::$saltCounter++;
    }

    /** @return array{hash:string, mac_len:int} */
    public static function authSpec(string $algo): array
    {
        return match (strtoupper(str_replace(['-', '_'], '', trim($algo)))) {
            'MD5', 'HMACMD5' => ['hash' => 'md5', 'mac_len' => 12],
            'SHA', 'SHA1', 'HMACSHA', 'HMACSHA1' => ['hash' => 'sha1', 'mac_len' => 12],
            'SHA224', 'HMACSHA224' => ['hash' => 'sha224', 'mac_len' => 16],
            'SHA256', 'HMACSHA256' => ['hash' => 'sha256', 'mac_len' => 24],
            'SHA384', 'HMACSHA384' => ['hash' => 'sha384', 'mac_len' => 32],
            'SHA512', 'HMACSHA512' => ['hash' => 'sha512', 'mac_len' => 48],
            default => throw new \InvalidArgumentException("Unsupported SNMPv3 auth algorithm: {$algo}"),
        };
    }

    public static function passwordToKu(string $password, string $hashAlgo): string
    {
        $plen = strlen($password);
        if ($plen === 0) {
            throw new \InvalidArgumentException('SNMPv3 password must not be empty');
        }
        $key = $hashAlgo . '|' . $password;
        if (isset(self::$kuCache[$key])) {
            return self::$kuCache[$key];
        }
        $ctx = hash_init($hashAlgo);
        // Build a 64 KiB repeating chunk for fast hashing
        $reps = max(1, intdiv(65536, $plen));
        $chunk = str_repeat($password, $reps);
        $clen = strlen($chunk);
        $remaining = 1048576;
        while ($remaining > 0) {
            $take = min($remaining, $clen);
            hash_update($ctx, $take === $clen ? $chunk : substr($chunk, 0, $take));
            $remaining -= $take;
        }
        $ku = hash_final($ctx, true);
        if (count(self::$kuCache) >= self::MAX_CACHE_ENTRIES) {
            self::$kuCache = [];
        }
        self::$kuCache[$key] = $ku;

        return $ku;
    }

    public static function localizeKey(string $password, string $hashAlgo, string $engineId): string
    {
        $key = "{$hashAlgo}|" . strlen($password) . ":{$password}|{$engineId}";
        if (isset(self::$kulCache[$key])) {
            return self::$kulCache[$key];
        }
        $ku = self::passwordToKu($password, $hashAlgo);
        $kul = hash($hashAlgo, $ku . $engineId . $ku, true);
        if (count(self::$kulCache) >= self::MAX_CACHE_ENTRIES) {
            self::$kulCache = [];
        }
        self::$kulCache[$key] = $kul;

        return $kul;
    }

    /**
     * Resolve LibreNMS SNMPv3 privacy algorithm spec:
     * DES, AES (AES-128), AES-192, AES-256, AES-192-C, AES-256-C, 3DES.
     *
     * @return array{mode:string, cipher:string, key_len:int, cisco_ext:bool}
     */
    public static function privSpec(string $algo): array
    {
        return match (strtoupper(str_replace(['-', '_'], '', trim($algo)))) {
            'DES' => ['mode' => 'des', 'cipher' => 'des-cbc', 'key_len' => 16, 'cisco_ext' => false],
            '3DES', '3DESEDE', 'TDES' => ['mode' => '3des', 'cipher' => 'des-ede3-cbc', 'key_len' => 32, 'cisco_ext' => true],
            'AES', 'AES128', 'AESCFB128', 'CFB128AES128' => ['mode' => 'aes', 'cipher' => 'aes-128-cfb', 'key_len' => 16, 'cisco_ext' => false],
            'AES192', 'AES192BLUMENTHAL', 'CFB128AES192' => ['mode' => 'aes', 'cipher' => 'aes-192-cfb', 'key_len' => 24, 'cisco_ext' => false],
            'AES256', 'AES256BLUMENTHAL', 'CFB128AES256' => ['mode' => 'aes', 'cipher' => 'aes-256-cfb', 'key_len' => 32, 'cisco_ext' => false],
            'AES192C', 'AES192CISCO', 'AES192REEDER' => ['mode' => 'aes', 'cipher' => 'aes-192-cfb', 'key_len' => 24, 'cisco_ext' => true],
            'AES256C', 'AES256CISCO', 'AES256REEDER' => ['mode' => 'aes', 'cipher' => 'aes-256-cfb', 'key_len' => 32, 'cisco_ext' => true],
            default => throw new \InvalidArgumentException("Unsupported SNMPv3 privacy algorithm: {$algo}"),
        };
    }

    /**
     * Derive and extend a localized privacy key to the required byte length.
     * Supports both Blumenthal (AES-192/256) and Cisco/Reeder (AES-192-C/256-C, 3DES) extension.
     */
    public static function derivePrivKey(string $password, string $hashAlgo, string $engineId, int $needLen, bool $ciscoExt): string
    {
        $kul = self::localizeKey($password, $hashAlgo, $engineId);
        while (strlen($kul) < $needLen) {
            if ($ciscoExt) {
                // Reeder / Cisco extension: Ku_next = passwordToKu(kul_so_far), Kul_next = H(Ku_next || engineId || Ku_next)
                $kuNext = self::passwordToKu($kul, $hashAlgo);
                $kul .= hash($hashAlgo, $kuNext . $engineId . $kuNext, true);
            } else {
                // Blumenthal extension (draft-blumenthal-aes-usm-04): Kul .= H(Kul)
                $kul .= hash($hashAlgo, $kul, true);
            }
        }

        return substr($kul, 0, $needLen);
    }

    public static function buildDiscovery(int $msgId, int $reqId): string
    {
        $pdu = Ber::buildGetPdu($reqId, []);
        $scoped = Ber::encTlv(Ber::TAG_SEQ, Ber::encTlv(Ber::TAG_OCTET, '') . Ber::encTlv(Ber::TAG_OCTET, '') . $pdu);
        $usm = Ber::encTlv(
            Ber::TAG_SEQ,
            Ber::encTlv(Ber::TAG_OCTET, '') . "\x02\x01\x00\x02\x01\x00"
            . Ber::encTlv(Ber::TAG_OCTET, '') . Ber::encTlv(Ber::TAG_OCTET, '') . Ber::encTlv(Ber::TAG_OCTET, '')
        );
        $hdr = Ber::encTlv(
            Ber::TAG_SEQ,
            Ber::encInt($msgId) . Ber::encInt(65507) . Ber::encTlv(Ber::TAG_OCTET, "\x04") . Ber::encInt(3)
        );

        return Ber::encTlv(Ber::TAG_SEQ, Ber::encInt(3) . $hdr . Ber::encTlv(Ber::TAG_OCTET, $usm) . $scoped);
    }

    /**
     * @param  array{username:string, auth_level:string, auth_algo:string, auth_pass:string, priv_algo:string, priv_pass:string, context_name:string}  $creds
     * @param  array{engine_id:string, boots:int, time:int, synced_at:float, synced_mono?:float}  $engine
     */
    public static function buildAuthenticated(int $msgId, string $pdu, array $creds, array $engine): string
    {
        $level = strtolower($creds['auth_level']);
        $useAuth = $level === 'authnopriv' || $level === 'authpriv';
        $usePriv = $level === 'authpriv';
        $spec = $useAuth ? self::authSpec($creds['auth_algo']) : null;

        $engId = $engine['engine_id'];
        $boots = max(0, $engine['boots']);
        $elapsed = isset($engine['synced_mono'])
            ? (int) max(0, floor((hrtime(true) / 1e9) - $engine['synced_mono']))
            : (int) max(0, floor(microtime(true) - $engine['synced_at']));
        $engTime = max(0, $engine['time']) + $elapsed;
        if ($engTime > 0x7FFFFFFF) {
            $boots += intdiv($engTime, 2147483648);
            $engTime %= 2147483648;
        }
        if ($boots >= 2147483647) {
            $boots = 2147483647;
            $engTime = 0;
        }

        $scopedPlain = Ber::encTlv(
            Ber::TAG_SEQ,
            Ber::encTlv(Ber::TAG_OCTET, $engId)
            . Ber::encTlv(Ber::TAG_OCTET, $creds['context_name'])
            . $pdu
        );

        if ($useAuth && $creds['auth_pass'] === '') {
            throw new \InvalidArgumentException('SNMPv3 auth_pass is required for authNoPriv/authPriv');
        }
        if ($usePriv && $creds['priv_pass'] === '') {
            throw new \InvalidArgumentException('SNMPv3 priv_pass is required for authPriv');
        }

        $privParams = '';
        $scopedWire = $scopedPlain;
        if ($usePriv) {
            $pSpec = self::privSpec($creds['priv_algo']);
            $privKey = self::derivePrivKey($creds['priv_pass'], $spec['hash'], $engId, $pSpec['key_len'], $pSpec['cisco_ext']);
            if ($pSpec['mode'] === 'des') {
                $desKey = substr($privKey, 0, 8);
                $preIv = substr($privKey, 8, 8);
                $salt = pack('NN', $boots, self::nextSalt());
                $iv = $preIv ^ $salt;
                $pad = 8 - (strlen($scopedPlain) % 8);
                $padded = $scopedPlain . str_repeat(chr($pad), $pad);
                $cipher = self::desCbcEncrypt($padded, $desKey, $iv);
            } elseif ($pSpec['mode'] === '3des') {
                $tDesKey = substr($privKey, 0, 24);
                $preIv = substr($privKey, 24, 8);
                $salt = pack('NN', $boots, self::nextSalt());
                $iv = $preIv ^ $salt;
                $pad = 8 - (strlen($scopedPlain) % 8);
                $padded = $scopedPlain . str_repeat(chr($pad), $pad);
                $cipher = openssl_encrypt($padded, $pSpec['cipher'], $tDesKey, OPENSSL_RAW_DATA | OPENSSL_ZERO_PADDING, $iv);
                if ($cipher === false) {
                    throw new \RuntimeException('3DES-EDE-CBC encryption failed');
                }
            } else {
                $salt = pack('J', self::nextSalt());
                $iv = pack('NN', $boots, $engTime) . $salt;
                $cipher = openssl_encrypt($scopedPlain, $pSpec['cipher'], $privKey, OPENSSL_RAW_DATA, $iv);
                if ($cipher === false) {
                    throw new \RuntimeException("{$pSpec['cipher']} encryption failed");
                }
            }
            $privParams = $salt;
            $scopedWire = Ber::encTlv(Ber::TAG_OCTET, $cipher);
        }

        $flags = 0x04 | ($useAuth ? 0x01 : 0) | ($usePriv ? 0x02 : 0);
        $zeroMac = $spec !== null ? str_repeat("\x00", $spec['mac_len']) : '';

        $usmPrefix = Ber::encTlv(Ber::TAG_OCTET, $engId)
            . Ber::encInt($boots)
            . Ber::encInt($engTime)
            . Ber::encTlv(Ber::TAG_OCTET, $creds['username']);
        $authTlv = Ber::encTlv(Ber::TAG_OCTET, $zeroMac);
        $usmBody = $usmPrefix . $authTlv . Ber::encTlv(Ber::TAG_OCTET, $privParams);
        $usm = Ber::encTlv(Ber::TAG_SEQ, $usmBody);
        $usmOctet = Ber::encTlv(Ber::TAG_OCTET, $usm);

        $verTlv = Ber::encInt(3);
        $hdr = Ber::encTlv(
            Ber::TAG_SEQ,
            Ber::encInt($msgId) . Ber::encInt(65507) . Ber::encTlv(Ber::TAG_OCTET, chr($flags)) . Ber::encInt(3)
        );
        $outerBody = $verTlv . $hdr . $usmOctet . $scopedWire;
        $outerHeaderLen = 1 + strlen(Ber::encLen(strlen($outerBody)));
        $full = Ber::encTlv(Ber::TAG_SEQ, $outerBody);

        if ($spec !== null) {
            $authKul = self::localizeKey($creds['auth_pass'], $spec['hash'], $engId);
            $mac = substr(hash_hmac($spec['hash'], $full, $authKul, true), 0, $spec['mac_len']);
            // Compute exact byte offset of msgAuthenticationParameters value bytes (never strpos)
            $usmOctetHdrLen = 1 + strlen(Ber::encLen(strlen($usm)));
            $usmSeqHdrLen = 1 + strlen(Ber::encLen(strlen($usmBody)));
            $authValHdrLen = 1 + strlen(Ber::encLen($spec['mac_len']));
            $macOffset = $outerHeaderLen + strlen($verTlv) + strlen($hdr) + $usmOctetHdrLen + $usmSeqHdrLen + strlen($usmPrefix) + $authValHdrLen;
            $full = substr_replace($full, $mac, $macOffset, $spec['mac_len']);
        }

        return $full;
    }

    /**
     * Parse incoming SNMPv3 message (either Report for engine discovery or authenticated/encrypted Response).
     * Enforces RFC 3414/7860 security level, username, context, ASN.1 tag checks, HMAC verification, and timeliness window.
     *
     * @param  array{username:string, auth_level:string, auth_algo:string, auth_pass:string, priv_algo:string, priv_pass:string, context_name:string}|null  $creds
     * @param  array{engine_id:string, boots:int, time:int, synced_at?:float, synced_mono?:float}|null  $expectedEngine
     * @return array{msg_id:int, engine_id:string, boots:int, time:int, pdu:array<string,mixed>, has_auth:bool, has_priv:bool, is_report:bool, context_name:string, report_oid:?string}|null
     */
    public static function parseResponse(
        string $buf,
        int $pos,
        int $end,
        ?array $creds,
        bool $allowUnauthReport = false,
        ?array $expectedEngine = null,
    ): ?array {
        $hdr = Ber::decTlv($buf, $pos, $end);
        if ($hdr === null || $hdr[0] !== Ber::TAG_SEQ) {
            return null;
        }
        $hp = $hdr[1];
        $hEnd = $hdr[1] + $hdr[2];
        $mIdTlv = Ber::decTlv($buf, $hp, $hEnd);
        if ($mIdTlv === null || $mIdTlv[0] !== Ber::TAG_INT) {
            return null;
        }
        $msgId = Ber::decIntStrict($buf, $mIdTlv[1], $mIdTlv[2], 5);
        if ($msgId === null) {
            return null;
        }
        $maxSzTlv = Ber::decTlv($buf, $mIdTlv[3], $hEnd);
        if ($maxSzTlv === null || $maxSzTlv[0] !== Ber::TAG_INT) {
            return null;
        }
        $maxSz = Ber::decIntStrict($buf, $maxSzTlv[1], $maxSzTlv[2], 5);
        if ($maxSz === null || $maxSz < 0 || $maxSz > 2147483647) {
            return null;
        }
        $flagsTlv = Ber::decTlv($buf, $maxSzTlv[3], $hEnd);
        if ($flagsTlv === null || $flagsTlv[0] !== Ber::TAG_OCTET || $flagsTlv[2] !== 1) {
            return null;
        }
        $flags = ord($buf[$flagsTlv[1]]);
        $hasAuth = ($flags & 0x01) !== 0;
        $hasPriv = ($flags & 0x02) !== 0;
        // RFC 3414 §3.2.5: privacy without authentication is invalid
        if (! $hasAuth && $hasPriv) {
            return null;
        }
        $secModelTlv = Ber::decTlv($buf, $flagsTlv[3], $hEnd);
        if ($secModelTlv === null || $secModelTlv[0] !== Ber::TAG_INT) {
            return null;
        }
        $secModel = Ber::decIntStrict($buf, $secModelTlv[1], $secModelTlv[2], 5);
        if ($secModel !== 3) {
            return null;
        }

        $secOct = Ber::decTlv($buf, $hdr[3], $end);
        if ($secOct === null || $secOct[0] !== Ber::TAG_OCTET) {
            return null;
        }
        $usmSeq = Ber::decTlv($buf, $secOct[1], $secOct[1] + $secOct[2]);
        if ($usmSeq === null || $usmSeq[0] !== Ber::TAG_SEQ) {
            return null;
        }
        $uEnd = $usmSeq[1] + $usmSeq[2];
        $engTlv = Ber::decTlv($buf, $usmSeq[1], $uEnd);
        if ($engTlv === null || $engTlv[0] !== Ber::TAG_OCTET) {
            return null;
        }
        $engineId = substr($buf, $engTlv[1], $engTlv[2]);
        $bootsTlv = Ber::decTlv($buf, $engTlv[3], $uEnd);
        if ($bootsTlv === null || $bootsTlv[0] !== Ber::TAG_INT) {
            return null;
        }
        $boots = Ber::decIntStrict($buf, $bootsTlv[1], $bootsTlv[2], 5);
        if ($boots === null || $boots < 0 || $boots > 2147483647) {
            return null;
        }
        $timeTlv = Ber::decTlv($buf, $bootsTlv[3], $uEnd);
        if ($timeTlv === null || $timeTlv[0] !== Ber::TAG_INT) {
            return null;
        }
        $engTime = Ber::decIntStrict($buf, $timeTlv[1], $timeTlv[2], 5);
        if ($engTime === null || $engTime < 0 || $engTime > 2147483647) {
            return null;
        }
        $userTlv = Ber::decTlv($buf, $timeTlv[3], $uEnd);
        if ($userTlv === null || $userTlv[0] !== Ber::TAG_OCTET) {
            return null;
        }
        $msgUser = substr($buf, $userTlv[1], $userTlv[2]);
        $authTlv = Ber::decTlv($buf, $userTlv[3], $uEnd);
        if ($authTlv === null || $authTlv[0] !== Ber::TAG_OCTET) {
            return null;
        }
        $receivedMac = substr($buf, $authTlv[1], $authTlv[2]);
        $privTlv = Ber::decTlv($buf, $authTlv[3], $uEnd);
        if ($privTlv === null || $privTlv[0] !== Ber::TAG_OCTET) {
            return null;
        }
        $privParams = substr($buf, $privTlv[1], $privTlv[2]);

        // Verify HMAC whenever authFlag is set and credentials are available
        if ($hasAuth && $creds !== null) {
            if ($creds['auth_pass'] === '') {
                return null;
            }
            $spec = self::authSpec($creds['auth_algo']);
            if (strlen($receivedMac) !== $spec['mac_len']) {
                return null;
            }
            $authKul = self::localizeKey($creds['auth_pass'], $spec['hash'], $engineId);
            $zeroed = substr_replace(substr($buf, 0, $end), str_repeat("\x00", $spec['mac_len']), $authTlv[1], $authTlv[2]);
            $expectedMac = substr(hash_hmac($spec['hash'], $zeroed, $authKul, true), 0, $spec['mac_len']);
            if (! hash_equals($expectedMac, $receivedMac)) {
                return null;
            }
        }

        $scopedTlv = Ber::decTlv($buf, $secOct[3], $end);
        if ($scopedTlv === null) {
            return null;
        }

        if ($hasPriv) {
            if ($scopedTlv[0] !== Ber::TAG_OCTET || $creds === null || $creds['priv_pass'] === '' || strlen($privParams) !== 8) {
                return null;
            }
            $spec = self::authSpec($creds['auth_algo']);
            $pSpec = self::privSpec($creds['priv_algo']);
            $privKey = self::derivePrivKey($creds['priv_pass'], $spec['hash'], $engineId, $pSpec['key_len'], $pSpec['cisco_ext']);
            $cipherBytes = substr($buf, $scopedTlv[1], $scopedTlv[2]);
            if ($pSpec['mode'] === 'des') {
                if ($cipherBytes === '' || (strlen($cipherBytes) % 8) !== 0) {
                    return null;
                }
                $plain = self::desCbcDecrypt($cipherBytes, substr($privKey, 0, 8), substr($privKey, 8, 8) ^ $privParams);
            } elseif ($pSpec['mode'] === '3des') {
                if ($cipherBytes === '' || (strlen($cipherBytes) % 8) !== 0) {
                    return null;
                }
                $plain = openssl_decrypt($cipherBytes, $pSpec['cipher'], substr($privKey, 0, 24), OPENSSL_RAW_DATA | OPENSSL_ZERO_PADDING, substr($privKey, 24, 8) ^ $privParams);
                if ($plain === false) {
                    return null;
                }
            } else {
                $iv = pack('NN', $boots, $engTime) . $privParams;
                $plain = openssl_decrypt($cipherBytes, $pSpec['cipher'], $privKey, OPENSSL_RAW_DATA, $iv);
                if ($plain === false) {
                    return null;
                }
            }
            $spSeq = Ber::decTlv($plain, 0, strlen($plain));
            if ($spSeq === null || $spSeq[0] !== Ber::TAG_SEQ) {
                return null;
            }
            $spBuf = $plain;
            $spStart = $spSeq[1];
            $spEnd = $spSeq[1] + $spSeq[2];
        } else {
            if ($scopedTlv[0] !== Ber::TAG_SEQ) {
                return null;
            }
            $spBuf = $buf;
            $spStart = $scopedTlv[1];
            $spEnd = $scopedTlv[1] + $scopedTlv[2];
        }

        $ctxEng = Ber::decTlv($spBuf, $spStart, $spEnd);
        if ($ctxEng === null || $ctxEng[0] !== Ber::TAG_OCTET) {
            return null;
        }
        $ctxName = Ber::decTlv($spBuf, $ctxEng[3], $spEnd);
        if ($ctxName === null || $ctxName[0] !== Ber::TAG_OCTET) {
            return null;
        }
        $contextName = substr($spBuf, $ctxName[1], $ctxName[2]);
        $pdu = Ber::parsePdu($spBuf, $ctxName[3], $spEnd);
        if ($pdu === null || ($pdu['tag'] !== Ber::PDU_RESPONSE && $pdu['tag'] !== Ber::PDU_REPORT)) {
            return null;
        }

        $isReport = $pdu['tag'] === Ber::PDU_REPORT;
        $reportOid = ($isReport && isset($pdu['varbinds'][0][0]) && is_string($pdu['varbinds'][0][0]))
            ? $pdu['varbinds'][0][0]
            : null;

        // Never accept unauthenticated/uncredentialed non-Report SNMPv3 packets
        if ($creds === null && (! $isReport || ! $allowUnauthReport)) {
            return null;
        }

        // Enforce required security level, username, and contextName on all non-report responses (and reports unless explicitly allowed)
        if ($creds !== null && (! $isReport || ! $allowUnauthReport)) {
            $level = strtolower($creds['auth_level']);
            $reqAuth = $level === 'authnopriv' || $level === 'authpriv';
            $reqPriv = $level === 'authpriv';
            if ($reqAuth && ! $hasAuth) {
                return null;
            }
            // RFC 3414: agents may send authenticated but unencrypted Report PDUs (e.g. usmStatsNotInTimeWindows)
            if (! $isReport && $reqPriv && ! $hasPriv) {
                return null;
            }
            if ($creds['username'] !== '' && $msgUser !== $creds['username']) {
                return null;
            }
            if (! $isReport && $contextName !== ($creds['context_name'] ?? '')) {
                return null;
            }
        }

        // RFC 3414 §3.2.7a timeliness check against expected engine state
        if ($expectedEngine !== null && (! $isReport || ! $allowUnauthReport)) {
            if ($expectedEngine['engine_id'] !== '' && $engineId !== $expectedEngine['engine_id']) {
                return null;
            }
            $isNotInTimeWindowReport = $isReport && $reportOid === '.1.3.6.1.6.3.15.1.1.2.0';
            if (! $isNotInTimeWindowReport) {
                $elapsed = isset($expectedEngine['synced_mono'])
                    ? (int) max(0, floor((hrtime(true) / 1e9) - $expectedEngine['synced_mono']))
                    : (int) max(0, floor(microtime(true) - ($expectedEngine['synced_at'] ?? microtime(true))));
                $expectedBoots = max(0, $expectedEngine['boots']);
                $expectedTime = max(0, $expectedEngine['time']) + $elapsed;
                if ($expectedTime > 0x7FFFFFFF) {
                    $expectedBoots += intdiv($expectedTime, 2147483648);
                    $expectedTime %= 2147483648;
                }
                if ($expectedBoots >= 2147483647) {
                    $expectedBoots = 2147483647;
                    $expectedTime = 0;
                }
                if ($boots !== $expectedBoots || abs($engTime - $expectedTime) > 150) {
                    return null;
                }
            }
        }

        return [
            'msg_id' => $msgId,
            'engine_id' => $engineId,
            'boots' => $boots,
            'time' => $engTime,
            'pdu' => $pdu,
            'has_auth' => $hasAuth,
            'has_priv' => $hasPriv,
            'is_report' => $isReport,
            'context_name' => $contextName,
            'report_oid' => $reportOid,
        ];
    }

    private const array DES_IP = [58, 50, 42, 34, 26, 18, 10, 2, 60, 52, 44, 36, 28, 20, 12, 4, 62, 54, 46, 38, 30, 22, 14, 6, 64, 56, 48, 40, 32, 24, 16, 8, 57, 49, 41, 33, 25, 17, 9, 1, 59, 51, 43, 35, 27, 19, 11, 3, 61, 53, 45, 37, 29, 21, 13, 5, 63, 55, 47, 39, 31, 23, 15, 7];
    private const array DES_FP = [40, 8, 48, 16, 56, 24, 64, 32, 39, 7, 47, 15, 55, 23, 63, 31, 38, 6, 46, 14, 54, 22, 62, 30, 37, 5, 45, 13, 53, 21, 61, 29, 36, 4, 44, 12, 52, 20, 60, 28, 35, 3, 43, 11, 51, 19, 59, 27, 34, 2, 42, 10, 50, 18, 58, 26, 33, 1, 41, 9, 49, 17, 57, 25];
    private const array DES_E = [32, 1, 2, 3, 4, 5, 4, 5, 6, 7, 8, 9, 8, 9, 10, 11, 12, 13, 12, 13, 14, 15, 16, 17, 16, 17, 18, 19, 20, 21, 20, 21, 22, 23, 24, 25, 24, 25, 26, 27, 28, 29, 28, 29, 30, 31, 32, 1];
    private const array DES_P = [16, 7, 20, 21, 29, 12, 28, 17, 1, 15, 23, 26, 5, 18, 31, 10, 2, 8, 24, 14, 32, 27, 3, 9, 19, 13, 30, 6, 22, 11, 4, 25];
    private const array DES_PC1 = [57, 49, 41, 33, 25, 17, 9, 1, 58, 50, 42, 34, 26, 18, 10, 2, 59, 51, 43, 35, 27, 19, 11, 3, 60, 52, 44, 36, 63, 55, 47, 39, 31, 23, 15, 7, 62, 54, 46, 38, 30, 22, 14, 6, 61, 53, 45, 37, 29, 21, 13, 5, 28, 20, 12, 4];
    private const array DES_PC2 = [14, 17, 11, 24, 1, 5, 3, 28, 15, 6, 21, 10, 23, 19, 12, 4, 26, 8, 16, 7, 27, 20, 13, 2, 41, 52, 31, 37, 47, 55, 30, 40, 51, 45, 33, 48, 44, 49, 39, 56, 34, 53, 46, 42, 50, 36, 29, 32];
    private const array DES_SHIFTS = [1, 1, 2, 2, 2, 2, 2, 2, 1, 2, 2, 2, 2, 2, 2, 1];
    private const array DES_S = [
        [14, 4, 13, 1, 2, 15, 11, 8, 3, 10, 6, 12, 5, 9, 0, 7, 0, 15, 7, 4, 14, 2, 13, 1, 10, 6, 12, 11, 9, 5, 3, 8, 4, 1, 14, 8, 13, 6, 2, 11, 15, 12, 9, 7, 3, 10, 5, 0, 15, 12, 8, 2, 4, 9, 1, 7, 5, 11, 3, 14, 10, 0, 6, 13],
        [15, 1, 8, 14, 6, 11, 3, 4, 9, 7, 2, 13, 12, 0, 5, 10, 3, 13, 4, 7, 15, 2, 8, 14, 12, 0, 1, 10, 6, 9, 11, 5, 0, 14, 7, 11, 10, 4, 13, 1, 5, 8, 12, 6, 9, 3, 2, 15, 13, 8, 10, 1, 3, 15, 4, 2, 11, 6, 7, 12, 0, 5, 14, 9],
        [10, 0, 9, 14, 6, 3, 15, 5, 1, 13, 12, 7, 11, 4, 2, 8, 13, 7, 0, 9, 3, 4, 6, 10, 2, 8, 5, 14, 12, 11, 15, 1, 13, 6, 4, 9, 8, 15, 3, 0, 11, 1, 2, 12, 5, 10, 14, 7, 1, 10, 13, 0, 6, 9, 8, 7, 4, 15, 14, 3, 11, 5, 2, 12],
        [7, 13, 14, 3, 0, 6, 9, 10, 1, 2, 8, 5, 11, 12, 4, 15, 13, 8, 11, 5, 6, 15, 0, 3, 4, 7, 2, 12, 1, 10, 14, 9, 10, 6, 9, 0, 12, 11, 7, 13, 15, 1, 3, 14, 5, 2, 8, 4, 3, 15, 0, 6, 10, 1, 13, 8, 9, 4, 5, 11, 12, 7, 2, 14],
        [2, 12, 4, 1, 7, 10, 11, 6, 8, 5, 3, 15, 13, 0, 14, 9, 14, 11, 2, 12, 4, 7, 13, 1, 5, 0, 15, 10, 3, 9, 8, 6, 4, 2, 1, 11, 10, 13, 7, 8, 15, 9, 12, 5, 6, 3, 0, 14, 11, 8, 12, 7, 1, 14, 2, 13, 6, 15, 0, 9, 10, 4, 5, 3],
        [12, 1, 10, 15, 9, 2, 6, 8, 0, 13, 3, 4, 14, 7, 5, 11, 10, 15, 4, 2, 7, 12, 9, 5, 6, 1, 13, 14, 0, 11, 3, 8, 9, 14, 15, 5, 2, 8, 12, 3, 7, 0, 4, 10, 1, 13, 11, 6, 4, 3, 2, 12, 9, 5, 15, 10, 11, 14, 1, 7, 6, 0, 8, 13],
        [4, 11, 2, 14, 15, 0, 8, 13, 3, 12, 9, 7, 5, 10, 6, 1, 13, 0, 11, 7, 4, 9, 1, 10, 14, 3, 5, 12, 2, 15, 8, 6, 1, 4, 11, 13, 12, 3, 7, 14, 10, 15, 6, 8, 0, 5, 9, 2, 6, 11, 13, 8, 1, 4, 10, 7, 9, 5, 0, 15, 14, 2, 3, 12],
        [13, 2, 8, 4, 6, 15, 11, 1, 10, 9, 3, 14, 5, 0, 12, 7, 1, 15, 13, 8, 10, 3, 7, 4, 12, 5, 6, 11, 0, 14, 9, 2, 7, 11, 4, 1, 9, 12, 14, 2, 0, 6, 10, 13, 15, 3, 5, 8, 2, 1, 14, 7, 4, 10, 8, 13, 15, 12, 9, 0, 3, 5, 6, 11],
    ];

    /** @var array<string, list<int>> */
    private static array $desSubkeyCache = [];

    private static function desCbcEncrypt(string $data, string $key8, string $iv8): string
    {
        $ossl = @openssl_encrypt($data, 'des-cbc', $key8, OPENSSL_RAW_DATA | OPENSSL_ZERO_PADDING, $iv8);
        if ($ossl !== false) {
            return $ossl;
        }
        $sk = self::desSubkeys($key8);
        $out = '';
        $prev = $iv8;
        $len = strlen($data);
        for ($i = 0; $i < $len; $i += 8) {
            $prev = self::desBlock(substr($data, $i, 8) ^ $prev, $sk);
            $out .= $prev;
        }

        return $out;
    }

    private static function desCbcDecrypt(string $data, string $key8, string $iv8): string
    {
        $ossl = @openssl_decrypt($data, 'des-cbc', $key8, OPENSSL_RAW_DATA | OPENSSL_ZERO_PADDING, $iv8);
        if ($ossl !== false) {
            return $ossl;
        }
        $sk = array_reverse(self::desSubkeys($key8));
        $out = '';
        $prev = $iv8;
        $len = strlen($data);
        for ($i = 0; $i < $len; $i += 8) {
            $ct = substr($data, $i, 8);
            $out .= self::desBlock($ct, $sk) ^ $prev;
            $prev = $ct;
        }

        return $out;
    }

    /** @param list<int> $table */
    private static function desPermute(int $in, int $inBits, array $table): int
    {
        $out = 0;
        foreach ($table as $pos) {
            $out = ($out << 1) | (($in >> ($inBits - $pos)) & 1);
        }

        return $out;
    }

    /** @return list<int> */
    private static function desSubkeys(string $key8): array
    {
        if (isset(self::$desSubkeyCache[$key8])) {
            return self::$desSubkeyCache[$key8];
        }
        $k = unpack('J', $key8)[1];
        $p = self::desPermute($k, 64, self::DES_PC1);
        $c = ($p >> 28) & 0x0FFFFFFF;
        $d = $p & 0x0FFFFFFF;
        $sk = [];
        foreach (self::DES_SHIFTS as $s) {
            $c = (($c << $s) | ($c >> (28 - $s))) & 0x0FFFFFFF;
            $d = (($d << $s) | ($d >> (28 - $s))) & 0x0FFFFFFF;
            $sk[] = self::desPermute(($c << 28) | $d, 56, self::DES_PC2);
        }
        if (count(self::$desSubkeyCache) >= self::MAX_CACHE_ENTRIES) {
            self::$desSubkeyCache = [];
        }
        self::$desSubkeyCache[$key8] = $sk;

        return $sk;
    }

    /** @param list<int> $sk */
    private static function desBlock(string $block8, array $sk): string
    {
        $b = unpack('J', $block8)[1];
        $p = self::desPermute($b, 64, self::DES_IP);
        $l = ($p >> 32) & 0xFFFFFFFF;
        $r = $p & 0xFFFFFFFF;
        for ($i = 0; $i < 16; $i++) {
            $e = self::desPermute($r, 32, self::DES_E) ^ $sk[$i];
            $sout = 0;
            for ($s = 0; $s < 8; $s++) {
                $six = ($e >> (42 - $s * 6)) & 0x3F;
                $row = (($six & 0x20) >> 4) | ($six & 0x01);
                $col = ($six >> 1) & 0x0F;
                $sout = ($sout << 4) | self::DES_S[$s][$row * 16 + $col];
            }
            $f = self::desPermute($sout, 32, self::DES_P);
            $nl = $r;
            $r = ($l ^ $f) & 0xFFFFFFFF;
            $l = $nl;
        }

        return pack('J', self::desPermute(($r << 32) | $l, 64, self::DES_FP));
    }
}
