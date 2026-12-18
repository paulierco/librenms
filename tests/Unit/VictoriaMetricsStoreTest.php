<?php

declare(strict_types=1);

namespace LibreNMS\Tests\Unit;

use App\Console\Commands\VictoriaMetricsImportRrd;
use App\Data\TimeSeries\MetricIdentity;
use App\Graphs\VictoriaMetricsSeriesReader;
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
}
