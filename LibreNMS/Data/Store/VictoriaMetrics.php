<?php

namespace LibreNMS\Data\Store;

use App\Facades\LibrenmsConfig;
use App\Polling\Measure\Measurement;
use Illuminate\Support\Facades\Http;
use Illuminate\Support\Facades\Log;

class VictoriaMetrics extends BaseDatastore
{
    /** @var string[] */
    private array $buffer = [];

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
        $batchSize = max(1, (int) LibrenmsConfig::get('victoriametrics.batch_size', 2000));
        if (count($this->buffer) >= $batchSize) {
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

        $url = rtrim((string) LibrenmsConfig::get('victoriametrics.url', 'http://127.0.0.1:8428'), '/')
            . '/api/v2/write?precision=s';
        $token = (string) LibrenmsConfig::get('victoriametrics.token', '');
        $useGzip = (bool) LibrenmsConfig::get('victoriametrics.gzip', true);
        $timeout = max(1, (int) LibrenmsConfig::get('victoriametrics.timeout', 5));

        $body = implode("\n", $lines) . "\n";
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

        try {
            $resp = Http::timeout($timeout)->withHeaders($headers)->withBody($body, 'text/plain')->post($url);
            if ($resp->failed()) {
                Log::warning('VictoriaMetrics write failed: HTTP ' . $resp->status());
            }
        } catch (\Throwable $throwable) {
            Log::error('VictoriaMetrics write exception: ' . $throwable->getMessage());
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

        $tagParts = [self::escapeMeasurement($measurement)];
        foreach ($tags as $k => $v) {
            if ($k === 'rrd_def' || $k === 'rrd_name' || $k === 'rrd_oldname' || is_array($v) || is_object($v)) {
                continue;
            }
            $val = trim(str_replace(["\r", "\n"], ' ', (string) $v));
            $tagParts[] = self::escapeKey((string) $k) . '=' . self::escapeTagValue($val === '' ? '_blank_' : $val);
        }

        return implode(',', $tagParts) . ' ' . implode(',', $cleanFields) . ' ' . $timestamp;
    }

    private static function escapeMeasurement(string $s): string
    {
        $clean = str_replace(["\r", "\n"], ' ', $s);

        return str_replace(['\\', ',', ' '], ['\\\\', '\\,', '\\ '], $clean);
    }

    private static function escapeKey(string $s): string
    {
        $clean = str_replace(["\r", "\n"], '', $s);

        return str_replace(['\\', ',', ' ', '='], ['\\\\', '\\,', '\\ ', '\\='], $clean);
    }

    private static function escapeTagValue(string $s): string
    {
        $clean = str_replace(["\r", "\n"], ' ', $s);

        return str_replace(['\\', ',', ' ', '='], ['\\\\', '\\,', '\\ ', '\\='], $clean);
    }
}
