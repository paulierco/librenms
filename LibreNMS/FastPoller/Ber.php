<?php

declare(strict_types=1);

namespace LibreNMS\FastPoller;

final class Ber
{
    public const int TAG_INT = 0x02;
    public const int TAG_OCTET = 0x04;
    public const int TAG_NULL = 0x05;
    public const int TAG_OID = 0x06;
    public const int TAG_SEQ = 0x30;
    public const int TAG_IPADDR = 0x40;
    public const int TAG_COUNTER32 = 0x41;
    public const int TAG_GAUGE32 = 0x42;
    public const int TAG_TIMETICKS = 0x43;
    public const int TAG_OPAQUE = 0x44;
    public const int TAG_COUNTER64 = 0x46;
    public const int TAG_NO_SUCH_OBJ = 0x80;
    public const int TAG_NO_SUCH_INST = 0x81;
    public const int TAG_END_OF_MIB = 0x82;

    public const int PDU_GET = 0xA0;
    public const int PDU_GETNEXT = 0xA1;
    public const int PDU_RESPONSE = 0xA2;
    public const int PDU_GETBULK = 0xA5;
    public const int PDU_REPORT = 0xA8;

    public static function encLen(int $len): string
    {
        if ($len < 0x80) {
            return chr($len);
        }
        if ($len < 0x100) {
            return "\x81" . chr($len);
        }
        if ($len < 0x10000) {
            return "\x82" . pack('n', $len);
        }

        return "\x84" . pack('N', $len);
    }

    public static function encTlv(int $tag, string $body): string
    {
        return chr($tag) . self::encLen(strlen($body)) . $body;
    }

    public static function encInt(int $v): string
    {
        if ($v === 0) {
            return "\x02\x01\x00";
        }
        $bytes = pack('J', $v);
        $start = 0;
        if ($v > 0) {
            while ($start < 7 && ord($bytes[$start]) === 0 && (ord($bytes[$start + 1]) & 0x80) === 0) {
                $start++;
            }
        } else {
            while ($start < 7 && ord($bytes[$start]) === 0xFF && (ord($bytes[$start + 1]) & 0x80) !== 0) {
                $start++;
            }
        }
        $slice = substr($bytes, $start);

        return "\x02" . chr(strlen($slice)) . $slice;
    }

    /** @var array<string, string> */
    private static array $oidCache = [];

    public static function encOid(string $oidStr): string
    {
        if (isset(self::$oidCache[$oidStr])) {
            return self::$oidCache[$oidStr];
        }
        $trimmed = ltrim(trim($oidStr), '.');
        $parts = $trimmed === '' ? [] : explode('.', $trimmed);
        $count = count($parts);
        if ($count < 2) {
            throw new \InvalidArgumentException("Invalid numeric OID: {$oidStr}");
        }
        foreach ($parts as $p) {
            if ($p === '' || ! ctype_digit($p)) {
                throw new \InvalidArgumentException("Invalid numeric OID arc in: {$oidStr}");
            }
        }
        $parseArc = static function (string $p) use ($oidStr): int {
            $norm = ltrim($p, '0');
            if ($norm === '') {
                return 0;
            }
            $maxStr = (string) PHP_INT_MAX;
            if (strlen($norm) > strlen($maxStr) || (strlen($norm) === strlen($maxStr) && strcmp($norm, $maxStr) > 0)) {
                throw new \InvalidArgumentException("OID arc exceeds 64-bit signed integer in: {$oidStr}");
            }

            return (int) $norm;
        };

        $arc0 = $parseArc($parts[0]);
        $arc1 = $parseArc($parts[1]);
        if ($arc0 > 2 || ($arc0 < 2 && $arc1 >= 40) || $arc1 > PHP_INT_MAX - ($arc0 * 40)) {
            throw new \InvalidArgumentException("Invalid OID root arcs in: {$oidStr}");
        }

        $encodeArc = static function (int $arc): string {
            if ($arc < 0x80) {
                return chr($arc);
            }
            $buf = chr($arc & 0x7F);
            $arc >>= 7;
            while ($arc > 0) {
                $buf = chr(0x80 | ($arc & 0x7F)) . $buf;
                $arc >>= 7;
            }

            return $buf;
        };

        $out = $encodeArc($arc0 * 40 + $arc1);
        for ($i = 2; $i < $count; $i++) {
            $out .= $encodeArc($parseArc($parts[$i]));
        }
        $res = self::encTlv(self::TAG_OID, $out);
        if (count(self::$oidCache) < 8192) {
            self::$oidCache[$oidStr] = $res;
        }

        return $res;
    }

    /** @return array{0:int, 1:int, 2:int, 3:int}|null [tag, valStart, valLen, nextPos] */
    public static function decTlv(string $buf, int $pos, int $end): ?array
    {
        if ($pos + 2 > $end) {
            return null;
        }
        $tag = ord($buf[$pos]);
        $pos++;
        $lb = ord($buf[$pos]);
        $pos++;
        if ($lb < 0x80) {
            $len = $lb;
        } else {
            $n = $lb & 0x7F;
            if ($n === 0 || $n > 4 || $pos + $n > $end) {
                return null;
            }
            $len = 0;
            for ($i = 0; $i < $n; $i++) {
                $len = ($len << 8) | ord($buf[$pos + $i]);
            }
            $pos += $n;
        }
        if ($pos + $len > $end) {
            return null;
        }

        return [$tag, $pos, $len, $pos + $len];
    }

    public static function decInt(string $buf, int $start, int $len): int
    {
        if ($len === 0) {
            return 0;
        }
        $first = ord($buf[$start]);
        $v = ($first & 0x80) !== 0 ? -1 : 0;
        for ($i = 0; $i < $len; $i++) {
            $v = ($v << 8) | ord($buf[$start + $i]);
        }

        return $v;
    }

    /**
     * Decode a BER INTEGER strictly, rejecting empty, oversized, out-of-bounds, and non-minimal encodings (X.690 §8.3.2).
     */
    public static function decIntStrict(string $buf, int $off, int $len, int $maxBytes = 8): ?int
    {
        if ($maxBytes < 1 || $maxBytes > 8 || $len < 1 || $len > $maxBytes || $off < 0 || $off + $len > strlen($buf)) {
            return null;
        }
        if ($len > 1) {
            $b0 = ord($buf[$off]);
            $b1 = ord($buf[$off + 1]);
            if (($b0 === 0x00 && ($b1 & 0x80) === 0) || ($b0 === 0xFF && ($b1 & 0x80) !== 0)) {
                return null;
            }
        }

        return self::decInt($buf, $off, $len);
    }

    public static function decUint(string $buf, int $start, int $len): int
    {
        $v = 0;
        $sigBytes = 0;
        for ($i = 0; $i < $len; $i++) {
            $b = ord($buf[$start + $i]);
            if ($sigBytes === 0 && $b === 0 && $i < $len - 1) {
                continue;
            }
            $sigBytes++;
            if ($sigBytes > 8 || ($sigBytes === 8 && $v > (PHP_INT_MAX >> 8))) {
                return PHP_INT_MAX;
            }
            $v = ($v << 8) | $b;
        }

        return $v;
    }

    /**
     * Decode an unsigned BER integer (Counter32/Gauge32/TimeTicks/Counter64) without signed 64-bit overflow.
     * Returns `int` when value <= PHP_INT_MAX, exact unsigned decimal `string` for Counter64 >= 2^63,
     * or `null` if the length exceeds RFC 2578 bounds (prevents O(N^2) CPU DoS on crafted packets).
     */
    public static function decUintExact(string $buf, int $start, int $len, int $maxSigBytes = 8): int|string|null
    {
        if ($len <= 0 || $len > ($maxSigBytes + 2)) {
            return null;
        }
        $firstNonZero = $start;
        $end = $start + $len;
        while ($firstNonZero < $end - 1 && ord($buf[$firstNonZero]) === 0) {
            $firstNonZero++;
        }
        $sigLen = $end - $firstNonZero;
        if ($sigLen <= 0) {
            return 0;
        }
        if ($sigLen > $maxSigBytes) {
            return null;
        }
        // Fits cleanly in non-negative signed 64-bit PHP int if < 8 bytes or 8 bytes with MSB 0
        if ($sigLen < 8 || ($sigLen === 8 && (ord($buf[$firstNonZero]) & 0x80) === 0)) {
            $v = 0;
            for ($i = $firstNonZero; $i < $end; $i++) {
                $v = ($v << 8) | ord($buf[$i]);
            }

            return $v;
        }

        // Pure-PHP arbitrary-precision base-256 -> base-10 conversion (bounded to <=8 bytes = 20 digits)
        $digits = [0];
        for ($i = $firstNonZero; $i < $end; $i++) {
            $carry = ord($buf[$i]);
            for ($d = count($digits) - 1; $d >= 0; $d--) {
                $val = $digits[$d] * 256 + $carry;
                $digits[$d] = $val % 10;
                $carry = intdiv($val, 10);
            }
            while ($carry > 0) {
                array_unshift($digits, $carry % 10);
                $carry = intdiv($carry, 10);
            }
        }

        return implode('', $digits);
    }

    /**
     * Peek only the request-id from a PDU header without decoding varbinds.
     */
    public static function peekPduReqId(string $buf, int $pos, int $end): ?int
    {
        $pduTlv = self::decTlv($buf, $pos, $end);
        if ($pduTlv === null) {
            return null;
        }
        $pEnd = $pduTlv[1] + $pduTlv[2];
        $r = self::decTlv($buf, $pduTlv[1], $pEnd);
        if ($r === null || $r[0] !== self::TAG_INT) {
            return null;
        }

        return self::decIntStrict($buf, $r[1], $r[2], 5);
    }

    /**
     * Compare two dotted numeric OIDs lexicographically by arc value (RFC 2578).
     */
    public static function compareOids(string $a, string $b): int
    {
        $pa = explode('.', ltrim($a, '.'));
        $pb = explode('.', ltrim($b, '.'));
        $min = min(count($pa), count($pb));
        for ($i = 0; $i < $min; $i++) {
            $ia = (int) $pa[$i];
            $ib = (int) $pb[$i];
            if ($ia !== $ib) {
                return $ia <=> $ib;
            }
        }

        return count($pa) <=> count($pb);
    }

    public static function decOid(string $buf, int $start, int $len): string
    {
        if ($len <= 0) {
            return '';
        }
        $end = $start + $len;
        // Decode first subidentifier as base-128 VLQ (handles 2.40+ and 2.48+ per X.690 §8.19.4)
        $first = 0;
        $i = $start;
        $terminated = false;
        $firstByte = true;
        while ($i < $end) {
            $byte = ord($buf[$i]);
            // Reject non-canonical overlong VLQ leading 0x80 byte (X.690 §8.19.2)
            if ($firstByte && $byte === 0x80) {
                return '';
            }
            $firstByte = false;
            $i++;
            if ($first > (PHP_INT_MAX >> 7)) {
                return '';
            }
            $first = ($first << 7) | ($byte & 0x7F);
            if (($byte & 0x80) === 0) {
                $terminated = true;
                break;
            }
        }
        if (! $terminated) {
            return '';
        }

        if ($first < 40) {
            $out = '.0.' . $first;
        } elseif ($first < 80) {
            $out = '.1.' . ($first - 40);
        } else {
            $out = '.2.' . ($first - 80);
        }

        $val = 0;
        $inArc = false;
        for (; $i < $end; $i++) {
            $byte = ord($buf[$i]);
            if (! $inArc && $byte === 0x80) {
                return '';
            }
            if ($val > (PHP_INT_MAX >> 7)) {
                return '';
            }
            $val = ($val << 7) | ($byte & 0x7F);
            $inArc = true;
            if (($byte & 0x80) === 0) {
                $out .= '.' . $val;
                $val = 0;
                $inArc = false;
            }
        }
        if ($inArc) {
            return '';
        }

        return $out;
    }

    /** @param string[] $oids */
    public static function buildGetPdu(int $reqId, array $oids): string
    {
        $vbl = '';
        foreach ($oids as $oid) {
            $vbl .= self::encTlv(self::TAG_SEQ, self::encOid($oid) . "\x05\x00");
        }
        $body = self::encInt($reqId) . "\x02\x01\x00\x02\x01\x00" . self::encTlv(self::TAG_SEQ, $vbl);

        return self::encTlv(self::PDU_GET, $body);
    }

    /** @param string[] $oids */
    public static function buildGetBulkPdu(int $reqId, int $maxRep, array $oids): string
    {
        $vbl = '';
        foreach ($oids as $oid) {
            $vbl .= self::encTlv(self::TAG_SEQ, self::encOid($oid) . "\x05\x00");
        }
        $body = self::encInt($reqId) . "\x02\x01\x00" . self::encInt($maxRep) . self::encTlv(self::TAG_SEQ, $vbl);

        return self::encTlv(self::PDU_GETBULK, $body);
    }

    public static function wrapV2c(string $community, string $pdu, int $version = 1): string
    {
        return self::encTlv(self::TAG_SEQ, self::encInt($version) . self::encTlv(self::TAG_OCTET, $community) . $pdu);
    }

    /**
     * Parse PDU body into [pduTag, reqId, errStatus, errIndex, varbinds: list<[oid, tag, value]>]
     *
     * @return array{tag:int, req_id:int, err_status:int, err_index:int, varbinds:array<int, array{0:string, 1:int, 2:mixed}>}|null
     */
    public static function parsePdu(string $buf, int $pos, int $end): ?array
    {
        $pduTlv = self::decTlv($buf, $pos, $end);
        if ($pduTlv === null) {
            return null;
        }
        [$pduTag, $p, $pLen] = $pduTlv;
        $pEnd = $p + $pLen;

        $r = self::decTlv($buf, $p, $pEnd);
        if ($r === null || $r[0] !== self::TAG_INT) {
            return null;
        }
        $reqId = self::decIntStrict($buf, $r[1], $r[2], 5);
        if ($reqId === null) {
            return null;
        }
        $es = self::decTlv($buf, $r[3], $pEnd);
        if ($es === null || $es[0] !== self::TAG_INT) {
            return null;
        }
        $errStatus = self::decIntStrict($buf, $es[1], $es[2], 5);
        if ($errStatus === null) {
            return null;
        }
        $ei = self::decTlv($buf, $es[3], $pEnd);
        if ($ei === null || $ei[0] !== self::TAG_INT) {
            return null;
        }
        $errIndex = self::decIntStrict($buf, $ei[1], $ei[2], 5);
        if ($errIndex === null) {
            return null;
        }
        $vbl = self::decTlv($buf, $ei[3], $pEnd);
        if ($vbl === null || $vbl[0] !== self::TAG_SEQ) {
            return null;
        }

        $varbinds = [];
        $vp = $vbl[1];
        $vEnd = $vbl[1] + $vbl[2];
        while ($vp < $vEnd) {
            $vb = self::decTlv($buf, $vp, $vEnd);
            if ($vb === null || $vb[0] !== self::TAG_SEQ) {
                return null;
            }
            $vp = $vb[3];
            $vbEnd = $vb[1] + $vb[2];
            $oTlv = self::decTlv($buf, $vb[1], $vbEnd);
            if ($oTlv === null || $oTlv[0] !== self::TAG_OID) {
                return null;
            }
            $vTlv = self::decTlv($buf, $oTlv[3], $vbEnd);
            if ($vTlv === null) {
                return null;
            }
            $oid = self::decOid($buf, $oTlv[1], $oTlv[2]);
            if ($oid === '') {
                return null;
            }
            $vTag = $vTlv[0];
            $val = match ($vTag) {
                self::TAG_INT => self::decIntStrict($buf, $vTlv[1], $vTlv[2], 8),
                self::TAG_COUNTER32, self::TAG_GAUGE32, self::TAG_TIMETICKS => self::decUintExact($buf, $vTlv[1], $vTlv[2], 4),
                self::TAG_COUNTER64 => self::decUintExact($buf, $vTlv[1], $vTlv[2], 8),
                self::TAG_OPAQUE => self::decOpaque(substr($buf, $vTlv[1], $vTlv[2])),
                self::TAG_IPADDR => $vTlv[2] === 4 ? (@inet_ntop(substr($buf, $vTlv[1], 4)) ?: substr($buf, $vTlv[1], 4)) : substr($buf, $vTlv[1], $vTlv[2]),
                self::TAG_OCTET => substr($buf, $vTlv[1], $vTlv[2]),
                self::TAG_OID => self::decOid($buf, $vTlv[1], $vTlv[2]),
                self::TAG_NULL, self::TAG_NO_SUCH_OBJ, self::TAG_NO_SUCH_INST, self::TAG_END_OF_MIB => null,
                default => substr($buf, $vTlv[1], $vTlv[2]),
            };
            $varbinds[] = [$oid, $vTag, $val];
        }

        return [
            'tag' => $pduTag,
            'req_id' => $reqId,
            'err_status' => $errStatus,
            'err_index' => $errIndex,
            'varbinds' => $varbinds,
        ];
    }

    /**
     * Decode Net-SNMP Opaque-wrapped IEEE-754 Float/Double; return null for unknown opaque blobs.
     */
    private static function decOpaque(string $raw): ?float
    {
        if (strlen($raw) === 7 && str_starts_with($raw, "\x9f\x78\x04")) {
            $unpacked = unpack('G', substr($raw, 3, 4));

            return $unpacked !== false ? (float) $unpacked[1] : null;
        }
        if (strlen($raw) === 11 && str_starts_with($raw, "\x9f\x79\x08")) {
            $unpacked = unpack('E', substr($raw, 3, 8));

            return $unpacked !== false ? (float) $unpacked[1] : null;
        }

        return null;
    }
}
