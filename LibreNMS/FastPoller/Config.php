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
            $cfg->data['database']['url'] = $v;
        }
        if (($v = getenv('LIBRENMS_REDIS_URL')) !== false && $v !== '') {
            $cfg->data['redis']['url'] = $v;
        }
        if (($v = getenv('LIBRENMS_TSDB_TOKEN')) !== false && $v !== '') {
            $cfg->data['tsdb']['token'] = $v;
        }
        if (($v = getenv('LIBRENMS_APP_KEY')) !== false && $v !== '') {
            $cfg->data['database']['app_key'] = $v;
        } elseif (($v = getenv('APP_KEY')) !== false && $v !== '' && empty($cfg->data['database']['app_key'])) {
            $cfg->data['database']['app_key'] = $v;
        }

        return $cfg;
    }

    public function get(string $section, string $key, mixed $default = null): mixed
    {
        return $this->data[$section][$key] ?? $default;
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
            if ($uncommented !== '' && $uncommented[0] === '[' && str_ends_with($uncommented, ']')) {
                $section = trim(substr($uncommented, 1, -1));
                $out[$section] ??= [];
                continue;
            }
            $eq = strpos($line, '=');
            if ($eq === false) {
                continue;
            }
            $key = trim(substr($line, 0, $eq));
            $val = self::stripInlineComment(trim(substr($line, $eq + 1)));
            $out[$section][$key] = self::parseValue($val);
        }

        return $out;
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
        if (strlen($v) >= 2 && $v[0] === '"' && str_ends_with($v, '"')) {
            return stripcslashes(substr($v, 1, -1));
        }
        if (strlen($v) >= 2 && $v[0] === "\x27" && str_ends_with($v, "\x27")) {
            return substr($v, 1, -1);
        }
        if (str_starts_with($v, '[') && str_ends_with($v, ']')) {
            $inner = trim(substr($v, 1, -1));
            if ($inner === '') {
                return [];
            }

            return array_map(
                fn (string $item): mixed => self::parseValue(trim($item)),
                self::splitTomlArray($inner)
            );
        }
        if (preg_match("/^-?\d+$/", $v)) {
            return (int) $v;
        }
        if (is_numeric($v)) {
            return (float) $v;
        }

        return $v;
    }

    /** @return list<string> */
    private static function splitTomlArray(string $inner): array
    {
        $items = [];
        $cur = '';
        $inStr = false;
        $quote = '';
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
            } elseif ($ch === ',') {
                $trimmed = trim($cur);
                if ($trimmed !== '') {
                    $items[] = $trimmed;
                }
                $cur = '';
            } else {
                $cur .= $ch;
            }
        }
        $trimmed = trim($cur);
        if ($trimmed !== '') {
            $items[] = $trimmed;
        }

        return $items;
    }
}
