<?php

declare(strict_types=1);

namespace LibreNMS\Tests\Unit;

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
}
