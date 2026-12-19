<?php

namespace LibreNMS\Data\Store;

use App\Facades\LibrenmsConfig;
use App\Polling\Measure\Measurement;
use Illuminate\Support\Facades\Http;
use Illuminate\Support\Facades\Log;
use LibreNMS\Util\VictoriaMetricsAnalytics;

class VictoriaMetrics extends BaseDatastore
{
    private const int MAX_BATCH_BYTES = 2_097_152; // 2 MiB uncompressed payload cap

    private const int MAX_WRITE_ATTEMPTS = 3;

    /** @var string[] */
    private array $buffer = [];

    private int $bufferBytes = 0;

    public function getName(): string
    {
        return 'VictoriaMetrics';
    }

    public static function isEnabled(): bool
    {
        return (bool) LibrenmsConfig::get('victoriametrics.enable', false);
    }

    public function terminate(): void
    {
        $this->flush();
    }

    /**
     * @param  array<string, mixed>  $fields
     * @param  array<string, mixed>  $tags
     * @param  array<string, mixed>  $meta
     */
    public function write(string $measurement, array $fields, array $tags = [], array $meta = []): void
    {
        $stat = Measurement::start('write');
        $resolvedTags = $this->seriesTags($tags, $meta);
        $line = self::formatLineProtocol($measurement, $fields, $resolvedTags, time());
        if ($line === null) {
            return;
        }

        $this->buffer[] = $line;
        $this->bufferBytes += strlen($line) + 1;
        $batchSize = max(1, (int) LibrenmsConfig::get('victoriametrics.batch_size', 2000));
        if (count($this->buffer) >= $batchSize || $this->bufferBytes >= self::MAX_BATCH_BYTES) {
            $this->flush();
        }

        $this->recordStatistic($stat->end());
    }

    public function flush(): void
    {
        if ($this->buffer === []) {
            return;
        }

        $lines = $this->buffer;
        $this->buffer = [];
        $this->bufferBytes = 0;

        $baseUrl = VictoriaMetricsAnalytics::resolveBaseUrl();
        if ($baseUrl === '') {
            Log::warning('VictoriaMetrics write skipped: URL is not configured or invalid');

            return;
        }
        $url = $baseUrl . '/api/v2/write?precision=s';
        $token = (string) LibrenmsConfig::get('victoriametrics.token', '');
        $useGzip = (bool) LibrenmsConfig::get('victoriametrics.gzip', true);
        $timeout = max(1, (int) LibrenmsConfig::get('victoriametrics.timeout', 5));

        foreach (self::chunkLinesByBytes($lines, self::MAX_BATCH_BYTES) as $chunkLines) {
            $body = implode("\n", $chunkLines) . "\n";
            $headers = ['Content-Type' => 'text/plain; charset=utf-8'];
            if ($token !== '') {
                $headers['Authorization'] = 'Bearer ' . $token;
            }
            if ($useGzip && function_exists('gzencode')) {
                $encoded = gzencode($body, 1);
                if ($encoded !== false) {
                    $body = $encoded;
                    $headers['Content-Encoding'] = 'gzip';
                }
            }

            for ($attempt = 1; $attempt <= self::MAX_WRITE_ATTEMPTS; $attempt++) {
                try {
                    $resp = Http::timeout($timeout)
                        ->withoutRedirecting()
                        ->withHeaders($headers)
                        ->withBody($body, 'text/plain')
                        ->post($url);
                    if ($resp->successful()) {
                        break;
                    }
                    $status = $resp->status();
                    $retryable = $status === 429 || $status >= 500;
                    if (! $retryable || $attempt === self::MAX_WRITE_ATTEMPTS) {
                        Log::warning('VictoriaMetrics write failed: HTTP ' . $status);
                        break;
                    }
                } catch (\Throwable $throwable) {
                    if ($attempt === self::MAX_WRITE_ATTEMPTS) {
                        Log::error('VictoriaMetrics write exception: ' . $throwable->getMessage());
                        break;
                    }
                }
                usleep(100_000 * $attempt);
            }
        }
    }

    /**
     * Format a LibreNMS measurement as InfluxDB Line Protocol (natively ingested by VictoriaMetrics).
     *
     * @param  array<string, mixed>  $fields
     * @param  array<string, mixed>  $tags
     */
    public static function formatLineProtocol(string $measurement, array $fields, array $tags, int $timestamp): ?string
    {
        $cleanMeas = self::escapeMeasurement($measurement);
        if (trim($cleanMeas) === '') {
            return null;
        }

        $cleanFields = [];
        foreach ($fields as $k => $v) {
            if ($v === null || is_bool($v) || ! is_numeric($v)) {
                continue;
            }
            $fk = self::escapeKey((string) $k);
            if ($fk === '') {
                continue;
            }
            if (is_int($v) || (is_string($v) && preg_match('/^-?\d+$/', trim($v)) === 1)) {
                $cleanFields[] = $fk . '=' . trim((string) $v);
                continue;
            }
            $fv = (float) $v;
            if (! is_finite($fv)) {
                continue;
            }
            $cleanFields[] = $fk . '=' . sprintf('%.17g', $fv);
        }
        if ($cleanFields === []) {
            return null;
        }

        $tagParts = [$cleanMeas];
        foreach ($tags as $k => $v) {
            $keyStr = (string) $k;
            if (str_starts_with($keyStr, 'rrd_') || is_array($v) || is_object($v)) {
                continue;
            }
            $escapedKey = self::escapeKey($keyStr);
            if ($escapedKey === '') {
                continue;
            }
            $val = trim(self::stripControlChars(str_replace(["\r", "\n"], ' ', (string) $v)));
            $tagParts[] = $escapedKey . '=' . self::escapeTagValue($val === '' ? '_blank_' : $val);
        }

        return implode(',', $tagParts) . ' ' . implode(',', $cleanFields) . ' ' . $timestamp;
    }

    /**
     * @param  list<string>  $lines
     * @return list<list<string>>
     */
    private static function chunkLinesByBytes(array $lines, int $maxBytes): array
    {
        $chunks = [];
        $chunk = [];
        $bytes = 0;
        foreach ($lines as $line) {
            $lineBytes = strlen($line) + 1;
            if ($chunk !== [] && ($bytes + $lineBytes) > $maxBytes) {
                $chunks[] = $chunk;
                $chunk = [$line];
                $bytes = $lineBytes;
            } else {
                $chunk[] = $line;
                $bytes += $lineBytes;
            }
        }
        if ($chunk !== []) {
            $chunks[] = $chunk;
        }

        return $chunks;
    }

    private static function stripControlChars(string $s): string
    {
        return preg_replace('/[\x00-\x1F\x7F]/', '', $s) ?? '';
    }

    private static function escapeMeasurement(string $s): string
    {
        $clean = trim(self::stripControlChars(str_replace(["\r", "\n"], ' ', $s)));

        return str_replace(['\\', ',', ' '], ['\\\\', '\\,', '\\ '], $clean);
    }

    private static function escapeKey(string $s): string
    {
        $clean = self::stripControlChars($s);

        return str_replace(['\\', ',', ' ', '='], ['\\\\', '\\,', '\\ ', '\\='], $clean);
    }

    private static function escapeTagValue(string $s): string
    {
        $clean = self::stripControlChars(str_replace(["\r", "\n"], ' ', $s));

        return str_replace(['\\', ',', ' ', '='], ['\\\\', '\\,', '\\ ', '\\='], $clean);
    }
}
