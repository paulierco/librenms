<?php

declare(strict_types=1);

namespace FastPollerPhp;

final class SnmpV3
{
    /** @var array<string, string> Cached Ku by algo|password */
    private static array $kuCache = [];
    /** @var array<string, string> Cached Kul by algo|password|engineId */
    private static array $kulCache = [];
    private static int $saltCounter = 1;

    /** @return array{hash:string, mac_len:int} */
    public static function authSpec(string $algo): array
    {
        return match (strtoupper(str_replace("-", "", $algo))) {
            "MD5" => ["hash" => "md5", "mac_len" => 12],
            "SHA", "SHA1" => ["hash" => "sha1", "mac_len" => 12],
            "SHA224" => ["hash" => "sha224", "mac_len" => 16],
            "SHA256" => ["hash" => "sha256", "mac_len" => 24],
            "SHA384" => ["hash" => "sha384", "mac_len" => 32],
            "SHA512" => ["hash" => "sha512", "mac_len" => 48],
            default => ["hash" => "sha1", "mac_len" => 12],
        };
    }

    public static function passwordToKu(string $password, string $hashAlgo): string
    {
        $key = $hashAlgo . "|" . $password;
        if (isset(self::$kuCache[$key])) {
            return self::$kuCache[$key];
        }
        $ctx = hash_init($hashAlgo);
        $plen = strlen($password);
        // Build a 64 KiB repeating chunk for fast hashing
        $reps = max(1, intdiv(65536, max(1, $plen)));
        $chunk = str_repeat($password, $reps);
        $clen = strlen($chunk);
        $remaining = 1048576;
        while ($remaining > 0) {
            $take = min($remaining, $clen);
            hash_update($ctx, $take === $clen ? $chunk : substr($chunk, 0, $take));
            $remaining -= $take;
        }
        $ku = hash_final($ctx, true);
        self::$kuCache[$key] = $ku;
        return $ku;
    }

    public static function localizeKey(string $password, string $hashAlgo, string $engineId): string
    {
        $key = $hashAlgo . "|" . $password . "|" . $engineId;
        if (isset(self::$kulCache[$key])) {
            return self::$kulCache[$key];
        }
        $ku = self::passwordToKu($password, $hashAlgo);
        $kul = hash($hashAlgo, $ku . $engineId . $ku, true);
        self::$kulCache[$key] = $kul;
        return $kul;
    }

    public static function buildDiscovery(int $msgId, int $reqId): string
    {
        $pdu = Ber::buildGetPdu($reqId, []);
        $scoped = Ber::encTlv(Ber::TAG_SEQ, Ber::encTlv(Ber::TAG_OCTET, "") . Ber::encTlv(Ber::TAG_OCTET, "") . $pdu);
        $usm = Ber::encTlv(
            Ber::TAG_SEQ,
            Ber::encTlv(Ber::TAG_OCTET, "") . "\x02\x01\x00\x02\x01\x00"
            . Ber::encTlv(Ber::TAG_OCTET, "") . Ber::encTlv(Ber::TAG_OCTET, "") . Ber::encTlv(Ber::TAG_OCTET, "")
        );
        $hdr = Ber::encTlv(
            Ber::TAG_SEQ,
            Ber::encInt($msgId) . Ber::encInt(65507) . Ber::encTlv(Ber::TAG_OCTET, "\x04") . Ber::encInt(3)
        );
        return Ber::encTlv(Ber::TAG_SEQ, Ber::encInt(3) . $hdr . Ber::encTlv(Ber::TAG_OCTET, $usm) . $scoped);
    }

    /**
     * @param array{username:string, auth_level:string, auth_algo:string, auth_pass:string, priv_algo:string, priv_pass:string, context_name:string} $creds
     * @param array{engine_id:string, boots:int, time:int, synced_at:float} $engine
     */
    public static function buildAuthenticated(int $msgId, string $pdu, array $creds, array $engine): string
    {
        $level = strtolower($creds["auth_level"]);
        $useAuth = $level === "authnopriv" || $level === "authpriv";
        $usePriv = $level === "authpriv";
        $spec = self::authSpec($creds["auth_algo"]);

        $engId = $engine["engine_id"];
        $boots = $engine["boots"];
        $engTime = $engine["time"] + (int) max(0, floor(microtime(true) - $engine["synced_at"]));

        $scopedPlain = Ber::encTlv(
            Ber::TAG_SEQ,
            Ber::encTlv(Ber::TAG_OCTET, $engId)
            . Ber::encTlv(Ber::TAG_OCTET, $creds["context_name"])
            . $pdu
        );

        $privParams = "";
        $scopedWire = $scopedPlain;
        if ($usePriv) {
            $privKul = substr(self::localizeKey($creds["priv_pass"], $spec["hash"], $engId), 0, 16);
            $salt = pack("J", self::$saltCounter++);
            $iv = pack("NN", $boots, $engTime) . $salt;
            $cipher = openssl_encrypt($scopedPlain, "aes-128-cfb", $privKul, OPENSSL_RAW_DATA, $iv);
            if ($cipher === false) {
                throw new \RuntimeException("AES-128-CFB encryption failed");
            }
            $privParams = $salt;
            $scopedWire = Ber::encTlv(Ber::TAG_OCTET, $cipher);
        }

        $flags = 0x04 | ($useAuth ? 0x01 : 0) | ($usePriv ? 0x02 : 0);
        $zeroMac = $useAuth ? str_repeat("\x00", $spec["mac_len"]) : "";

        $usm = Ber::encTlv(
            Ber::TAG_SEQ,
            Ber::encTlv(Ber::TAG_OCTET, $engId)
            . Ber::encInt($boots)
            . Ber::encInt($engTime)
            . Ber::encTlv(Ber::TAG_OCTET, $creds["username"])
            . Ber::encTlv(Ber::TAG_OCTET, $zeroMac)
            . Ber::encTlv(Ber::TAG_OCTET, $privParams)
        );
        $hdr = Ber::encTlv(
            Ber::TAG_SEQ,
            Ber::encInt($msgId) . Ber::encInt(65507) . Ber::encTlv(Ber::TAG_OCTET, chr($flags)) . Ber::encInt(3)
        );
        $full = Ber::encTlv(Ber::TAG_SEQ, Ber::encInt(3) . $hdr . Ber::encTlv(Ber::TAG_OCTET, $usm) . $scopedWire);

        if ($useAuth) {
            $authKul = self::localizeKey($creds["auth_pass"], $spec["hash"], $engId);
            $mac = substr(hash_hmac($spec["hash"], $full, $authKul, true), 0, $spec["mac_len"]);
            $needle = Ber::encTlv(Ber::TAG_OCTET, $zeroMac);
            $pos = strpos($full, $needle);
            if ($pos !== false) {
                $full = substr_replace($full, $mac, $pos + 2, $spec["mac_len"]);
            }
        }
        return $full;
    }

    /**
     * Parse incoming SNMPv3 message (either Report for engine discovery or authenticated/encrypted Response).
     * @param array{username:string, auth_level:string, auth_algo:string, auth_pass:string, priv_algo:string, priv_pass:string, context_name:string}|null $creds
     * @return array{msg_id:int, engine_id:string, boots:int, time:int, pdu:array<string,mixed>}|null
     */
    public static function parseResponse(string $buf, int $pos, int $end, ?array $creds): ?array
    {
        $hdr = Ber::decTlv($buf, $pos, $end);
        if ($hdr === null) {
            return null;
        }
        $hp = $hdr[1];
        $hEnd = $hdr[1] + $hdr[2];
        $mIdTlv = Ber::decTlv($buf, $hp, $hEnd);
        if ($mIdTlv === null) {
            return null;
        }
        $msgId = Ber::decInt($buf, $mIdTlv[1], $mIdTlv[2]);
        $maxSzTlv = Ber::decTlv($buf, $mIdTlv[3], $hEnd);
        if ($maxSzTlv === null) {
            return null;
        }
        $flagsTlv = Ber::decTlv($buf, $maxSzTlv[3], $hEnd);
        if ($flagsTlv === null) {
            return null;
        }
        $flags = $flagsTlv[2] > 0 ? ord($buf[$flagsTlv[1]]) : 0;
        $hasPriv = ($flags & 0x02) !== 0;

        $secOct = Ber::decTlv($buf, $hdr[3], $end);
        if ($secOct === null) {
            return null;
        }
        $usmSeq = Ber::decTlv($buf, $secOct[1], $secOct[1] + $secOct[2]);
        if ($usmSeq === null) {
            return null;
        }
        $uEnd = $usmSeq[1] + $usmSeq[2];
        $engTlv = Ber::decTlv($buf, $usmSeq[1], $uEnd);
        if ($engTlv === null) {
            return null;
        }
        $engineId = substr($buf, $engTlv[1], $engTlv[2]);
        $bootsTlv = Ber::decTlv($buf, $engTlv[3], $uEnd);
        if ($bootsTlv === null) {
            return null;
        }
        $boots = Ber::decInt($buf, $bootsTlv[1], $bootsTlv[2]);
        $timeTlv = Ber::decTlv($buf, $bootsTlv[3], $uEnd);
        if ($timeTlv === null) {
            return null;
        }
        $engTime = Ber::decInt($buf, $timeTlv[1], $timeTlv[2]);
        $userTlv = Ber::decTlv($buf, $timeTlv[3], $uEnd);
        if ($userTlv === null) {
            return null;
        }
        $authTlv = Ber::decTlv($buf, $userTlv[3], $uEnd);
        if ($authTlv === null) {
            return null;
        }
        $privTlv = Ber::decTlv($buf, $authTlv[3], $uEnd);
        if ($privTlv === null) {
            return null;
        }
        $privParams = substr($buf, $privTlv[1], $privTlv[2]);

        $scopedTlv = Ber::decTlv($buf, $secOct[3], $end);
        if ($scopedTlv === null) {
            return null;
        }

        if ($hasPriv) {
            if ($creds === null || strlen($privParams) !== 8) {
                return null;
            }
            $spec = self::authSpec($creds["auth_algo"]);
            $privKul = substr(self::localizeKey($creds["priv_pass"], $spec["hash"], $engineId), 0, 16);
            $iv = pack("NN", $boots, $engTime) . $privParams;
            $plain = openssl_decrypt(substr($buf, $scopedTlv[1], $scopedTlv[2]), "aes-128-cfb", $privKul, OPENSSL_RAW_DATA, $iv);
            if ($plain === false) {
                return null;
            }
            $spSeq = Ber::decTlv($plain, 0, strlen($plain));
            if ($spSeq === null) {
                return null;
            }
            $spBuf = $plain;
            $spStart = $spSeq[1];
            $spEnd = $spSeq[1] + $spSeq[2];
        } else {
            $spBuf = $buf;
            $spStart = $scopedTlv[1];
            $spEnd = $scopedTlv[1] + $scopedTlv[2];
        }

        $ctxEng = Ber::decTlv($spBuf, $spStart, $spEnd);
        if ($ctxEng === null) {
            return null;
        }
        $ctxName = Ber::decTlv($spBuf, $ctxEng[3], $spEnd);
        if ($ctxName === null) {
            return null;
        }
        $pdu = Ber::parsePdu($spBuf, $ctxName[3], $spEnd);
        if ($pdu === null) {
            return null;
        }
        return [
            "msg_id" => $msgId,
            "engine_id" => $engineId,
            "boots" => $boots,
            "time" => $engTime,
            "pdu" => $pdu,
        ];
    }
}
