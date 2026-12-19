<?php

declare(strict_types=1);

namespace LibreNMS\Tests\Unit;

use App\Console\Commands\VictoriaMetricsImportRrd;
use App\Data\Graphing\GraphParameters;
use App\Data\TimeSeries\MetricIdentity;
use App\Facades\LibrenmsConfig;
use App\Graphs\VictoriaMetricsSeriesReader;
use Illuminate\Support\Facades\Auth;
use Illuminate\Support\Facades\Gate;
use Illuminate\Support\Facades\Http;
use LibreNMS\Data\Store\VictoriaMetrics;
use LibreNMS\Tests\TestCase;
use LibreNMS\Util\VictoriaMetricsGraph;

final class VictoriaMetricsStoreTest extends TestCase
{
    public function testLineProtocolFormattingAndEscaping(): void
    {
        $line = VictoriaMetrics::formatLineProtocol(
            'ports',
            ['ifInOctets' => 12345, 'ifOutOctets' => 67890, 'ignored_str' => 'abc', 'ignored_null' => null],
            ['hostname' => 'sw 01', 'ifName' => 'Gi0/1,uplink', 'empty_tag' => '', 'rrd_def' => 'skip'],
            1700000000
        );

        $this->assertSame(
            'ports,hostname=sw\\ 01,ifName=Gi0/1\\,uplink,empty_tag=_blank_ ifInOctets=12345,ifOutOctets=67890 1700000000',
            $line
        );
    }

    public function testRenderSvgProducesValidSvgDocument(): void
    {
        $svg = VictoriaMetricsGraph::renderSvg(
            'Port Traffic',
            'bps',
            [['label' => 'In', 'color' => '#22c55e', 'points' => [[1000.0, 1000000.0], [1060.0, 2500000.0]]]],
            400,
            180,
            true
        );

        $this->assertStringStartsWith('<svg ', $svg);
        $this->assertStringContainsString('Port Traffic', $svg);
        $this->assertStringContainsString('<polyline ', $svg);
        $this->assertStringEndsWith('</svg>', $svg);
    }

    public function testSumMemberSeriesReturnsNullWhenAnyMemberIsMissing(): void
    {
        $sum = VictoriaMetricsSeriesReader::sumMemberSeries(
            [
                [10.0, 10.0, 10.0],
                [20.0, null, 20.0],
            ],
            3
        );

        $this->assertSame([30.0, null, 30.0], $sum);
    }

    public function testLineProtocolSkipsNonFiniteAndEscapesNewlinesAndBackslashes(): void
    {
        $line = VictoriaMetrics::formatLineProtocol(
            'sensor',
            ['sensor' => -18.5, 'bad_nan' => NAN, 'bad_inf' => INF, 'bad_ninf' => -INF],
            ['hostname' => "core\\01\ninjected=1", 'class' => 'dbm'],
            1700000000
        );

        $this->assertNotNull($line);
        $this->assertStringNotContainsString("\n", $line);
        $this->assertStringContainsString('hostname=core\\\\01\\ injected\\=1', $line);
        $this->assertStringContainsString('sensor=-18.5', $line);
        $this->assertStringNotContainsString('bad_nan', $line);
        $this->assertStringNotContainsString('bad_inf', $line);

        // All non-finite fields -> returns null instead of malformed line
        $this->assertNull(VictoriaMetrics::formatLineProtocol('sensor', ['sensor' => NAN], ['hostname' => 'sw01'], 1700000000));
    }

    public function testRenderSvgHandlesNegativeValuesAndSinglePointWithAxisAndLegend(): void
    {
        $svg = VictoriaMetricsGraph::renderSvg(
            'Optical Rx Power',
            'dBm',
            [
                ['label' => 'Rx dBm', 'color' => '#38bdf8', 'points' => [[1700000000.0, -18.5], [1700003600.0, -22.0]]],
                ['label' => 'Single', 'color' => '#22c55e', 'points' => [[1700001800.0, -20.0]]],
            ],
            500,
            200,
            true
        );

        $this->assertStringStartsWith('<svg ', $svg);
        $this->assertStringContainsString('-18.5 dBm', $svg);
        $this->assertStringContainsString('-22.0 dBm', $svg);
        $this->assertStringContainsString('<circle ', $svg);
        $this->assertStringContainsString('Rx dBm', $svg);
        $this->assertStringEndsWith('</svg>', $svg);
    }

    public function testImportRrdBuildTieredRangesPreservesRecentHighResWindow(): void
    {
        $end = 1_750_000_000;
        $start = $end - (30 * 86400);
        $ranges = VictoriaMetricsImportRrd::buildTieredRanges($start, $end);

        $this->assertCount(3, $ranges);
        $this->assertSame($start, $ranges[0][0]);
        $this->assertSame($end, $ranges[2][1]);
        $this->assertSame($end - (48 * 3600) + 1, $ranges[2][0]);
        $this->assertLessThan($ranges[1][0], $ranges[0][1]);
        $this->assertLessThan($ranges[2][0], $ranges[1][1]);
    }

    public function testSumMemberSeriesAllowPartialMatchesRrdAddnanAndPromqlCoversSensorDescrPoeAtmVp(): void
    {
        $partial = VictoriaMetricsSeriesReader::sumMemberSeries(
            [
                [10.0, 10.0, null],
                [20.0, null, null],
            ],
            3,
            allowPartial: true,
        );
        $this->assertSame([30.0, 10.0, null], $partial);

        // IPMI / OS sensor_descr sensor PromQL
        $ipmiPromql = VictoriaMetricsSeriesReader::buildPromql(
            new MetricIdentity('sensor', ['hostname' => 'srv01', 'class' => 'temperature', 'type' => 'ipmi', 'descr' => 'CPU1 Temp']),
            'sensor'
        );
        $this->assertNotNull($ipmiPromql);
        $this->assertStringContainsString('ipmi_sensor', $ipmiPromql);
        $this->assertStringContainsString('sensor_descr="CPU1 Temp"', $ipmiPromql);
        $this->assertStringContainsString('descr="CPU1 Temp"', $ipmiPromql);

        // Legacy port_poe -> poe and atm_vp -> atm-vp mappings
        $poePromql = VictoriaMetricsSeriesReader::buildPromql(
            new MetricIdentity('port_poe', ['hostname' => 'sw01', 'id' => 42]),
            'PortPwrAllocated',
            '',
            '5m',
            [42 => 'Gi1/0/1']
        );
        $this->assertNotNull($poePromql);
        $this->assertStringContainsString('poe_PortPwrAllocated', $poePromql);
        $this->assertStringContainsString('port_poe_PortPwrAllocated', $poePromql);

        $atmPromql = VictoriaMetricsSeriesReader::buildPromql(
            new MetricIdentity('atm_vp', ['hostname' => 'rtr01', 'ifIndex' => 7, 'vp' => 35]),
            'inCells'
        );
        $this->assertNotNull($atmPromql);
        $this->assertStringContainsString('vp_id="35"', $atmPromql);
        $this->assertStringContainsString('rate(', $atmPromql);
    }

    public function testLineProtocolRejectsEmptyMeasurementFiltersRrdPrefixAndStripsControlChars(): void
    {
        $this->assertNull(VictoriaMetrics::formatLineProtocol('   ', ['val' => 1], ['hostname' => 'sw01'], 1700000000));
        $this->assertNull(VictoriaMetrics::formatLineProtocol("\x07\x08", ['val' => 1], ['hostname' => 'sw01'], 1700000000));

        $line = VictoriaMetrics::formatLineProtocol(
            'sensor',
            ['sensor' => 42],
            ['hostname' => "sw01\x00\x07", 'rrd_custom' => 'skip', "\x01\x02" => 'empty_key'],
            1700000000
        );
        $this->assertSame('sensor,hostname=sw01 sensor=42 1700000000', $line);
    }

    public function testRenderSvgSignedLegendMirroredSeriesClipPathGapsSortingAndSafety(): void
    {
        // Negative sensor series must keep real signed stats (not abs())
        $negSvg = VictoriaMetricsGraph::renderSvg(
            "Optical\x07 Rx",
            'dBm',
            [
                ['label' => 'Rx dBm', 'color' => '#38bdf8', 'points' => [[1700003600.0, -22.0], [1700000000.0, -18.5]]],
                ['label' => 'Out', 'color' => '#5c5ca8', 'mirrored' => true, 'points' => [[1700000000.0, -1000.0], [1700003600.0, -2000.0]]],
            ],
            500,
            200,
            true,
            true,
            true,
            INF,
            NAN,
            true,
            null,
            null,
            300.0,
        );

        $this->assertStringContainsString('<clipPath id="', $negSvg);
        $this->assertStringNotContainsString("\x07", $negSvg);
        $this->assertStringNotContainsString('25th_Percentile', $negSvg); // < 4 points
        // Legend shows signed -22.0 (Now/Min) and -18.5 (Max) for Rx dBm, and mirrored 2.0K/1.0K (positive) for Out
        $this->assertStringContainsString('>-22.0</text>', $negSvg);
        $this->assertStringContainsString('>-18.5</text>', $negSvg);
        $this->assertStringContainsString('>2.0K</text>', $negSvg);
        $this->assertStringContainsString('>1.0K</text>', $negSvg);
        // Gap > 2.5 * 300s splits each series into two circles instead of bridging the outage
        $this->assertSame(4, substr_count($negSvg, '<circle '));
        $this->assertSame(0, substr_count($negSvg, '<polyline '));

        // Percent > 100% is not clamped down to 100.0, terabits format as T, narrow width omits Min/Max/Avg
        $pctSvg = VictoriaMetricsGraph::renderSvg(
            'CPU Burst',
            '%',
            [['label' => 'Total', 'color' => '#ef4444', 'points' => [[1000.0, 50.0], [1060.0, 105.0]]]],
            300,
            160,
        );
        $this->assertStringContainsString('105.0 %', $pctSvg);
        $this->assertStringContainsString('>Now</text>', $pctSvg);
        $this->assertStringNotContainsString('>Min</text>', $pctSvg);

        $tbSvg = VictoriaMetricsGraph::renderSvg(
            'Backbone',
            'bps',
            [['label' => 'In', 'color' => '#22c55e', 'points' => [[1000.0, 1_500_000_000_000.0], [1060.0, 2_000_000_000_000.0]]]],
            500,
            200,
        );
        $this->assertStringContainsString('1.5T', $tbSvg);
        $this->assertStringContainsString('2.0T', $tbSvg);
    }

    public function testGlobalPollerAuthUsesViewAllWithoutUnsavedModelAndSeriesReaderGuards(): void
    {
        $params = new GraphParameters([
            'type' => 'global_poller_perf',
            'graph_type' => 'svg',
        ]);

        $spec = VictoriaMetricsGraph::buildQuerySpec('global_poller_perf', $params, '300s');
        $this->assertNotNull($spec);
        $this->assertSame('viewAll', $spec['auth_ability'] ?? null);
        $this->assertArrayNotHasKey('auth_model', $spec);
        $this->assertStringContainsString('max by (hostname, module)', $spec['queries'][0]['promql']);
        $this->assertStringContainsString('=~"^$|_blank_"', $spec['queries'][0]['promql']);
        $this->assertStringNotContainsString('or vector(0)', $spec['queries'][0]['promql']);

        $modSpec = VictoriaMetricsGraph::buildQuerySpec('global_poller_modules_perf', $params, '300s');
        $this->assertNotNull($modSpec);
        $this->assertSame('viewAll', $modSpec['auth_ability'] ?? null);
        $this->assertStringContainsString('max by (hostname, module)', $modSpec['queries'][0]['promql']);

        // Unauthenticated guest denied cleanly via viewAll branch without TypeError
        LibrenmsConfig::set('victoriametrics.enable', true);
        LibrenmsConfig::set('victoriametrics.url', 'http://vm.example.test:8428');
        $this->assertNull(VictoriaMetricsGraph::tryRender($params, 'auto'));
        $this->assertNull(VictoriaMetricsGraph::$lastError);

        // Authorized global_poller_perf handles non-success API status by setting $lastError and returning null
        Auth::shouldReceive('check')->once()->andReturn(true);
        Gate::shouldReceive('allows')->once()->with('viewAll', \App\Models\Device::class)->andReturn(true);
        Http::fake([
            'http://vm.example.test:8428/api/v1/query_range' => Http::response([
                'status' => 'error',
                'error' => 'bad query',
            ], 200),
        ]);
        $this->assertNull(VictoriaMetricsGraph::tryRender($params, 'victoriametrics'));
        $this->assertNotNull(VictoriaMetricsGraph::$lastError);
        Http::assertSent(static fn ($req): bool => $req->method() === 'POST' && $req->isForm());
        LibrenmsConfig::set('victoriametrics.enable', false);

        // SeriesReader: INUNKNOWNPROTOS, ucd_diskio counter, unknown measurement null, hostname-scoped PKs, ping up mask
        $unkPortPromql = VictoriaMetricsSeriesReader::buildPromql(
            new MetricIdentity('port', ['hostname' => 'sw01', 'id' => 10]),
            'INUNKNOWNPROTOS',
            '',
            '5m',
            [10 => 'Gi1/0/1']
        );
        $this->assertNotNull($unkPortPromql);
        $this->assertStringContainsString('ifInUnknownProtos', $unkPortPromql);
        $this->assertStringContainsString('hostname="sw01",port_id="10"', $unkPortPromql);

        $this->assertNull(VictoriaMetricsSeriesReader::buildPromql(
            new MetricIdentity('port', ['id' => 10]),
            'INOCTETS'
        ));

        $diskPromql = VictoriaMetricsSeriesReader::buildPromql(
            new MetricIdentity('ucd_diskio', ['hostname' => 'srv01', 'descr' => 'sda']),
            'reads'
        );
        $this->assertNotNull($diskPromql);
        $this->assertStringContainsString('rate(ucd_diskio_reads', $diskPromql);

        $this->assertNull(VictoriaMetricsSeriesReader::buildPromql(
            new MetricIdentity('unknown_custom_metric', ['hostname' => 'srv01']),
            'foo'
        ));

        $procPromql = VictoriaMetricsSeriesReader::buildPromql(
            new MetricIdentity('processor', ['hostname' => 'srv01', 'type' => 'hr', 'index' => 1]),
            'usage',
            'proc_99'
        );
        $this->assertNotNull($procPromql);
        $this->assertStringContainsString('hostname="srv01",processor_id="99"', $procPromql);

        $memPromql = VictoriaMetricsSeriesReader::buildPromql(
            new MetricIdentity('mempool', ['hostname' => 'srv01', 'type' => 'hr', 'class' => 'system', 'index' => 1]),
            'perc',
            'mempool_77'
        );
        $this->assertNotNull($memPromql);
        $this->assertStringContainsString('hostname="srv01",mempool_id="77"', $memPromql);

        $pingPromql = VictoriaMetricsSeriesReader::buildPromql(
            new MetricIdentity('ping', ['hostname' => 'rtr01']),
            'avg'
        );
        $this->assertNotNull($pingPromql);
        $this->assertStringContainsString('icmp_sla_rtt_avg{hostname="rtr01"} and (icmp_sla_up{hostname="rtr01"} > 0)', $pingPromql);

        $this->assertFalse(VictoriaMetricsImportRrd::isValidHostname('.'));
        $this->assertFalse(VictoriaMetricsImportRrd::isValidHostname('..'));
        $this->assertFalse(VictoriaMetricsImportRrd::isValidHostname('../etc'));
        $this->assertTrue(VictoriaMetricsImportRrd::isValidHostname('sw01.example.test'));
    }
}
