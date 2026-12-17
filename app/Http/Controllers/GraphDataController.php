<?php

namespace App\Http\Controllers;

use App\Data\Graphing\GraphData;
use App\Graphs\AbstractSeriesGraph;
use App\Http\Requests\GraphRequest;
use Illuminate\Http\JsonResponse;
use LibreNMS\Exceptions\GraphException;
use LibreNMS\Util\VictoriaMetricsGraph;

/**
 * The values of each series and how to draw them, for the browser.
 */
class GraphDataController extends Controller
{
    public function __invoke(GraphRequest $request): JsonResponse
    {
        $graph = $request->graph();

        if (! $graph instanceof AbstractSeriesGraph) {
            return response()->json(['message' => __('graph.image_only')], 404);
        }

        $backendOverride = is_string($request->input('backend')) ? $request->input('backend') : null;
        $vmData = VictoriaMetricsGraph::tryGetGraphData($request->graphParams(), $backendOverride);
        if ($vmData instanceof GraphData) {
            return response()->json($vmData)->header('X-Graph-Backend', 'victoriametrics');
        }

        try {
            return response()->json($graph->getData())->header('X-Graph-Backend', 'rrd');
        } catch (GraphException $graphException) {
            return response()->json(['message' => $graphException->getMessage()], $graphException->httpStatus());
        }
    }
}
