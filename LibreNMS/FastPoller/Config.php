<?php

declare(strict_types=1);

namespace LibreNMS\FastPoller;

final class Config
{
    /** @var array<string, array<string, mixed>> */
    public array $data = [];

    public static function fromToml(string $toml): self
    {
        $cfg = new self();
        $cfg->data = self::parseToml($toml);

        return $cfg;
    }

    public static function load(string $path): self
    {
        $raw = file_get_contents($path);
        if ($raw === false) {
            throw new \RuntimeException("Unable to read config file: {$path}");
        }
        $cfg = new self();
        $cfg->data = self::parseToml($raw);

        // Environment overrides matching Rust & Python fast-poller
        if (($v = getenv('LIBRENMS_DB_URL')) !== false && $v !== '') {
            if (! isset($cfg->data['database']) || ! is_array($cfg->data['database'])) {
                $cfg->data['database'] = [];
            }
            $cfg->data['database']['url'] = $v;
        }
        if (($v = getenv('LIBRENMS_REDIS_URL')) !== false && $v !== '') {
            if (! isset($cfg->data['redis']) || ! is_array($cfg->data['redis'])) {
                $cfg->data['redis'] = [];
            }
            $cfg->data['redis']['url'] = $v;
        }
        if (($v = getenv('LIBRENMS_TSDB_TOKEN')) !== false && $v !== '') {
            if (! isset($cfg->data['tsdb']) || ! is_array($cfg->data['tsdb'])) {
                $cfg->data['tsdb'] = [];
            }
            $cfg->data['tsdb']['token'] = $v;
        }
        if (($v = getenv('LIBRENMS_APP_KEY')) !== false && $v !== '') {
            if (! isset($cfg->data['database']) || ! is_array($cfg->data['database'])) {
                $cfg->data['database'] = [];
            }
            $cfg->data['database']['app_key'] = $v;
        } elseif (($v = getenv('APP_KEY')) !== false && $v !== '') {
            if (! isset($cfg->data['database']) || ! is_array($cfg->data['database'])) {
                $cfg->data['database'] = [];
            }
            if (empty($cfg->data['database']['app_key'])) {
                $cfg->data['database']['app_key'] = $v;
            }
        }

        return $cfg;
    }

    public function get(string $section, string $key, mixed $default = null): mixed
    {
        if (! isset($this->data[$section]) || ! is_array($this->data[$section])) {
            return $default;
        }
        if (array_key_exists($key, $this->data[$section])) {
            return $this->data[$section][$key];
        }
        if (str_contains($key, '.')) {
            $cur = $this->data[$section];
            foreach (explode('.', $key) as $part) {
                if (! is_array($cur) || ! array_key_exists($part, $cur)) {
                    return $default;
                }
                $cur = $cur[$part];
            }

            return $cur;
        }

        return $default;
    }

    /** @return array<string, array<string, mixed>> */
    public static function parseToml(string $raw): array
    {
        $out = [];
        $section = 'general';
        foreach (preg_split("/\r?\n/", $raw) ?: [] as $line) {
            $line = trim($line);
            if ($line === '' || $line[0] === '#') {
                continue;
            }
            $uncommented = trim(self::stripInlineComment($line));
            if ($uncommented === '') {
                continue;
            }
            if ($uncommented[0] === '[' && str_ends_with($uncommented, ']')) {
                $section = trim(substr($uncommented, 1, -1));
                $out[$section] ??= [];
                continue;
            }
            $kv = self::splitKeyValue($uncommented);
            if ($kv === null) {
                continue;
            }
            $keyPath = self::parseKeyPath($kv[0]);
            if ($keyPath === []) {
                continue;
            }
            $value = self::parseValue(trim($kv[1]));
            $out[$section] ??= [];
            $ref = &$out[$section];
            $lastIdx = count($keyPath) - 1;
            for ($i = 0; $i < $lastIdx; $i++) {
                $part = $keyPath[$i];
                if (! array_key_exists($part, $ref)) {
                    $ref[$part] = [];
                } elseif (! is_array($ref[$part])) {
                    throw new \InvalidArgumentException("TOML dotted key conflict at '{$kv[0]}'");
                }
                $ref = &$ref[$part];
            }
            $ref[$keyPath[$lastIdx]] = $value;
            unset($ref);
        }

        return $out;
    }

    /** @return array{0:string, 1:string}|null */
    private static function splitKeyValue(string $line): ?array
    {
        $inStr = false;
        $quote = '';
        $len = strlen($line);
        for ($i = 0; $i < $len; $i++) {
            $ch = $line[$i];
            if ($inStr) {
                if ($quote === '"' && $ch === '\\' && $i + 1 < $len) {
                    $i++;
                    continue;
                }
                if ($ch === $quote) {
                    $inStr = false;
                }
            } elseif ($ch === '"' || $ch === "\x27") {
                $inStr = true;
                $quote = $ch;
            } elseif ($ch === '=') {
                return [trim(substr($line, 0, $i)), substr($line, $i + 1)];
            }
        }

        return null;
    }

    /** @return list<string> */
    private static function parseKeyPath(string $rawKey): array
    {
        $segments = [];
        $cur = '';
        $inStr = false;
        $quote = '';
        $len = strlen($rawKey);
        for ($i = 0; $i < $len; $i++) {
            $ch = $rawKey[$i];
            if ($inStr) {
                $cur .= $ch;
                if ($quote === '"' && $ch === '\\' && $i + 1 < $len) {
                    $cur .= $rawKey[++$i];
                    continue;
                }
                if ($ch === $quote) {
                    $inStr = false;
                }
            } elseif ($ch === '"' || $ch === "\x27") {
                $inStr = true;
                $quote = $ch;
                $cur .= $ch;
            } elseif ($ch === '.') {
                $segments[] = self::decodeKeySegment(trim($cur));
                $cur = '';
            } else {
                $cur .= $ch;
            }
        }
        if ($inStr) {
            throw new \InvalidArgumentException("Unterminated quoted TOML key: {$rawKey}");
        }
        $last = trim($cur);
        if ($last !== '' || $segments !== []) {
            $segments[] = self::decodeKeySegment($last);
        }

        return $segments;
    }

    private static function decodeKeySegment(string $seg): string
    {
        if ($seg === '') {
            throw new \InvalidArgumentException('Empty TOML key segment');
        }
        if ($seg[0] === '"') {
            return self::decodeBasicString($seg);
        }
        if ($seg[0] === "\x27") {
            return self::decodeLiteralString($seg);
        }

        return $seg;
    }

    private static function stripInlineComment(string $val): string
    {
        $inStr = false;
        $quote = '';
        $len = strlen($val);
        for ($i = 0; $i < $len; $i++) {
            $ch = $val[$i];
            if ($inStr) {
                // Only double-quoted TOML basic strings interpret backslash escapes; single-quoted literal strings do not
                if ($quote === '"' && $ch === '\\' && $i + 1 < $len) {
                    $i++;
                    continue;
                }
                if ($ch === $quote) {
                    $inStr = false;
                }
            } else {
                if ($ch === '"' || $ch === "\x27") {
                    $inStr = true;
                    $quote = $ch;
                } elseif ($ch === '#') {
                    return rtrim(substr($val, 0, $i));
                }
            }
        }

        return $val;
    }

    private static function parseValue(string $v): mixed
    {
        if ($v === 'true') {
            return true;
        }
        if ($v === 'false') {
            return false;
        }
        if ($v !== '' && $v[0] === '"') {
            return self::decodeBasicString($v);
        }
        if ($v !== '' && $v[0] === "\x27") {
            return self::decodeLiteralString($v);
        }
        if ($v !== '' && $v[0] === '[') {
            if (! str_ends_with($v, ']')) {
                throw new \InvalidArgumentException("Unterminated TOML array: {$v}");
            }
            $inner = trim(substr($v, 1, -1));
            if ($inner === '') {
                return [];
            }

            return array_map(
                fn (string $item): mixed => self::parseValue(trim($item)),
                self::splitTomlArray($inner)
            );
        }
        $intVal = self::parseTomlInt($v);
        if ($intVal !== null) {
            return $intVal;
        }
        if (preg_match('/^[+-]?(?:0|[1-9](?:_?\d)*)(?:\.\d(?:_?\d)*)?(?:[eE][+-]?\d(?:_?\d)*)?$/', $v) === 1 && (str_contains($v, '.') || str_contains($v, 'e') || str_contains($v, 'E'))) {
            return (float) str_replace('_', '', $v);
        }
        if (is_numeric($v)) {
            return (float) $v;
        }

        return $v;
    }

    private static function decodeBasicString(string $s): string
    {
        $len = strlen($s);
        if ($len < 2 || $s[0] !== '"') {
            throw new \InvalidArgumentException("Invalid TOML basic string: {$s}");
        }
        $out = '';
        for ($i = 1; $i < $len; $i++) {
            $ch = $s[$i];
            if ($ch === '"') {
                if ($i !== $len - 1) {
                    throw new \InvalidArgumentException("Unexpected trailing characters after TOML basic string: {$s}");
                }

                return $out;
            }
            if ($ch === '\\') {
                $i++;
                if ($i >= $len) {
                    throw new \InvalidArgumentException("Unterminated escape in TOML basic string: {$s}");
                }
                $esc = $s[$i];
                $out .= match ($esc) {
                    'b' => "\x08",
                    't' => "\t",
                    'n' => "\n",
                    'f' => "\f",
                    'r' => "\r",
                    '"' => '"',
                    '\\' => '\\',
                    'u' => self::decodeUnicodeEscape($s, $i, 4),
                    'U' => self::decodeUnicodeEscape($s, $i, 8),
                    default => throw new \InvalidArgumentException("Invalid TOML escape sequence: \\{$esc}"),
                };
                if ($esc === 'u') {
                    $i += 4;
                } elseif ($esc === 'U') {
                    $i += 8;
                }
            } else {
                $out .= $ch;
            }
        }

        throw new \InvalidArgumentException("Unterminated TOML basic string: {$s}");
    }

    private static function decodeUnicodeEscape(string $s, int $uPos, int $hexLen): string
    {
        $hex = substr($s, $uPos + 1, $hexLen);
        if (strlen($hex) !== $hexLen || ! ctype_xdigit($hex)) {
            throw new \InvalidArgumentException("Invalid TOML unicode escape: {$s}");
        }
        $cp = (int) hexdec($hex);
        if ($cp > 0x10FFFF || ($cp >= 0xD800 && $cp <= 0xDFFF)) {
            throw new \InvalidArgumentException("Invalid TOML unicode scalar value: U+{$hex}");
        }
        if ($cp < 0x80) {
            return chr($cp);
        }
        if ($cp < 0x800) {
            return chr(0xC0 | ($cp >> 6)) . chr(0x80 | ($cp & 0x3F));
        }
        if ($cp < 0x10000) {
            return chr(0xE0 | ($cp >> 12)) . chr(0x80 | (($cp >> 6) & 0x3F)) . chr(0x80 | ($cp & 0x3F));
        }

        return chr(0xF0 | ($cp >> 18)) . chr(0x80 | (($cp >> 12) & 0x3F)) . chr(0x80 | (($cp >> 6) & 0x3F)) . chr(0x80 | ($cp & 0x3F));
    }

    private static function decodeLiteralString(string $s): string
    {
        $len = strlen($s);
        if ($len < 2 || $s[0] !== "\x27") {
            throw new \InvalidArgumentException("Invalid TOML literal string: {$s}");
        }
        $close = strpos($s, "\x27", 1);
        if ($close === false || $close !== $len - 1) {
            throw new \InvalidArgumentException("Invalid or trailing characters in TOML literal string: {$s}");
        }

        return substr($s, 1, -1);
    }

    private static function parseTomlInt(string $v): ?int
    {
        if (preg_match('/^0x[0-9a-fA-F](?:_?[0-9a-fA-F])*$/', $v) === 1) {
            $norm = ltrim(strtolower(str_replace('_', '', substr($v, 2))), '0');
            if ($norm === '') {
                return 0;
            }
            if (strlen($norm) > 16 || (strlen($norm) === 16 && strcmp($norm, '7fffffffffffffff') > 0)) {
                throw new \InvalidArgumentException("TOML hex integer out of 64-bit signed range: {$v}");
            }

            return intval($norm, 16);
        }
        if (preg_match('/^0o[0-7](?:_?[0-7])*$/', $v) === 1) {
            $norm = ltrim(str_replace('_', '', substr($v, 2)), '0');
            if ($norm === '') {
                return 0;
            }
            if (strlen($norm) > 21 || (strlen($norm) === 21 && strcmp($norm, '777777777777777777777') > 0)) {
                throw new \InvalidArgumentException("TOML octal integer out of 64-bit signed range: {$v}");
            }

            return intval($norm, 8);
        }
        if (preg_match('/^0b[01](?:_?[01])*$/', $v) === 1) {
            $norm = ltrim(str_replace('_', '', substr($v, 2)), '0');
            if ($norm === '') {
                return 0;
            }
            if (strlen($norm) > 63) {
                throw new \InvalidArgumentException("TOML binary integer out of 64-bit signed range: {$v}");
            }

            return intval($norm, 2);
        }
        if (preg_match('/^[+-]?(?:0|[1-9](?:_?\d)*)$/', $v) === 1) {
            $clean = str_replace('_', '', $v);
            $neg = str_starts_with($clean, '-');
            $digits = ltrim($clean, '+-');
            $maxMag = $neg ? '9223372036854775808' : '9223372036854775807';
            if (strlen($digits) > strlen($maxMag) || (strlen($digits) === strlen($maxMag) && strcmp($digits, $maxMag) > 0)) {
                throw new \InvalidArgumentException("TOML integer out of 64-bit signed range: {$v}");
            }
            if ($neg && $digits === '9223372036854775808') {
                return PHP_INT_MIN;
            }

            return (int) $clean;
        }

        return null;
    }

    /** @return list<string> */
    private static function splitTomlArray(string $inner): array
    {
        $items = [];
        $cur = '';
        $inStr = false;
        $quote = '';
        $depth = 0;
        $len = strlen($inner);
        for ($i = 0; $i < $len; $i++) {
            $ch = $inner[$i];
            if ($inStr) {
                $cur .= $ch;
                if ($quote === '"' && $ch === '\\' && $i + 1 < $len) {
                    $cur .= $inner[++$i];
                    continue;
                }
                if ($ch === $quote) {
                    $inStr = false;
                }
            } elseif ($ch === '"' || $ch === "\x27") {
                $inStr = true;
                $quote = $ch;
                $cur .= $ch;
            } elseif ($ch === '[') {
                $depth++;
                $cur .= $ch;
            } elseif ($ch === ']') {
                $depth--;
                if ($depth < 0) {
                    throw new \InvalidArgumentException("Unmatched closing bracket in TOML array: [{$inner}]");
                }
                $cur .= $ch;
            } elseif ($ch === ',' && $depth === 0) {
                $trimmed = trim($cur);
                if ($trimmed !== '') {
                    $items[] = $trimmed;
                }
                $cur = '';
            } else {
                $cur .= $ch;
            }
        }
        if ($inStr || $depth !== 0) {
            throw new \InvalidArgumentException("Unterminated string or nested array in TOML array: [{$inner}]");
        }
        $trimmed = trim($cur);
        if ($trimmed !== '') {
            $items[] = $trimmed;
        }

        return $items;
    }
}
