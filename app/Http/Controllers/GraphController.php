<?php

namespace App\Http\Controllers;

use App\Http\Requests\GraphImageRequest;
use Illuminate\Http\Request;
use Illuminate\Http\Response;
use LibreNMS\Exceptions\GraphException;
use LibreNMS\Exceptions\NoGraphData;
use LibreNMS\Util\Debug;
use LibreNMS\Util\Graph;
use LibreNMS\Util\Url;
use LibreNMS\Util\VictoriaMetricsGraph;

class GraphController extends Controller
{
    /**
     * @throws GraphException
     */
    public function __invoke(Request $request): Response
    {
        if ($request->user() !== null) {
            // only allow debug for logged in users, set before the graph request authorizes and validates so those show debug output too
            Debug::set(! empty(Url::parseLegacyPathVars()['debug']));
        }

        $graphRequest = app(GraphImageRequest::class);
        $reqBackend = $graphRequest->input('backend');
        $backendOverride = is_string($reqBackend) && in_array($reqBackend, ['auto', 'victoriametrics', 'rrd'], true)
            ? $reqBackend
            : null;
        $backendHeader = 'rrd';

        try {
            $vmImage = VictoriaMetricsGraph::tryRender($graphRequest->graphParams(), $backendOverride);
            if ($vmImage instanceof \App\Data\Graphing\GraphImage) {
                $image = $vmImage;
                $backendHeader = 'victoriametrics';
                $status = 200;
            } elseif ($backendOverride === 'victoriametrics') {
                $backendHeader = 'victoriametrics';
                $lastError = VictoriaMetricsGraph::$lastError;
                $error = new NoGraphData($lastError ?? 'No VictoriaMetrics data available');
                if (Debug::isEnabled()) {
                    throw $error;
                }
                $image = Graph::errorImage($graphRequest->graphParams(), $error);
                $status = $lastError !== null ? 503 : 404;
            } else {
                $image = $graphRequest->graph()->render();
                $status = 200;
            }
        } catch (GraphException $graphException) {
            if (Debug::isEnabled()) {
                throw $graphException;
            }

            $image = Graph::errorImage($graphRequest->graphParams(), $graphException);
            $status = $graphException->httpStatus();
        }

        if (Debug::isEnabled()) {
            return response('<img src="' . $image->inline() . '" alt="graph" />');
        }

        $data = $graphRequest->input('output') == 'base64' ? $image->base64() : $image->data;

        return response($data, $status, [
            'Content-type' => $image->mediaType(),
            'X-Graph-Backend' => $backendHeader,
        ]);
    }
}
