@extends('layouts.librenmsv1')

@pushOnce('before-app', 'graph-components')
    @vite('resources/js/graphs.js')
@endPushOnce

@section('title', $pageTitle)

@section('content')
<div class="container-fluid" x-data="graphsPage(@js($graphPage))"
     x-on:keydown.window="keydown($event)"
     @if ($drawInBrowser)
         x-on:graph-range-changed="rangeChanged($event.detail)" x-on:date-range-changed="picked($event.detail)"
         x-on:graph-state-changed="state = $event.detail" x-on:graph-resized="resized($event.detail)"
         x-on:graph-columns-changed="columnsChanged($event.detail)"
     @endif>
<div class="row">
<div class="col-md-12">

<x-panel>
    <x-slot:heading>
        <div class="tw:flex tw:flex-col tw:items-start tw:gap-2 tw:sm:flex-row tw:sm:items-center tw:sm:justify-between">
            <div>
                @if ($port)
                    <x-device-link :device="$device"></x-device-link> :: {{ __('Port') }} <x-port-link :port="$port"></x-port-link>
                @elseif ($device)
                    <x-device-link :device="$device"></x-device-link>
                @endif
                {{ $subtitle }}
            </div>
            @if (count($subtypeOptions) > 1)
                <x-select name="graph_subtype" :options="$subtypeOptions" :selected="$subtypeSelected"
                          class="tw:[&_select]:px-3 tw:[&_select]:py-1.5"
                          @change="window.location = withShownRange($event.target.value)"></x-select>
            @endif
        </div>
    </x-slot:heading>
</x-panel>

<div id="period-thumbs" class="tw:overflow-x-auto tw:scroll-px-2 tw:pb-2 tw:dark:scheme-dark">
    <div class="tw:flex tw:flex-nowrap tw:gap-1">
    @foreach ($periodThumbs as $thumb)
        <a href="{{ $thumb['link'] }}"
           @if ($thumb['active']) aria-current="true" @endif
           @if ($drawInBrowser) x-bind:aria-current="isPeriod({{ $thumb['period'] }}) ? 'true' : false" x-on:click="showPeriod({{ $thumb['period'] }}, $event)" @endif
           style="width: {{ $thumb['vars']['width'] }}px; min-width: {{ (int) ($thumb['vars']['width'] * 0.6) }}px;"
           class="tw:flex tw:flex-col tw:items-center tw:gap-0.5 tw:p-1 tw:rounded-lg tw:border tw:no-underline tw:transition-colors
                  @if ($loop->first) tw:ml-auto @elseif ($loop->last) tw:mr-auto @endif
                  tw:border-transparent tw:hover:border-gray-300 tw:hover:bg-gray-100 tw:dark:hover:bg-gray-700
                  tw:aria-[current=true]:border-blue-500 tw:aria-[current=true]:bg-blue-50 tw:dark:aria-[current=true]:bg-gray-700
                  tw:aria-[current=true]:hover:border-blue-500 tw:aria-[current=true]:hover:bg-blue-50 tw:dark:aria-[current=true]:hover:bg-gray-700">
            <span class="tw:font-medium tw:whitespace-nowrap tw:text-gray-700 tw:dark:text-gray-200 tw:overflow-hidden tw:text-ellipsis tw:w-full tw:text-center">{{ $thumb['text'] }}</span>
            <img class="graph-image tw:block tw:w-full tw:h-auto tw:object-cover tw:rounded tw:border-0"
                 src="{{ route('graph', $thumb['vars']) }}"
                 width="{{ $thumb['vars']['width'] }}"
                 height="{{ $thumb['vars']['height'] }}"
                 fetchpriority="low"
                 @config('enable_lazy_load') loading="lazy" @endconfig />
        </a>
    @endforeach
    </div>
</div>

@include('graphs.toolbar')

<div class="tw:w-full tw:mt-2">
@if ($drawInBrowser)
    <x-time-series-graph id="page-graph" :src="$graphPage['dataUrl']" :range="$graphPage['range']"
                         :options="$graphPage['options']" :view="$graphPage['view']"
                         :annotations-url="$annotationsUrl" :annotation-labels="$annotationSources" :annotation-colors="$annotationColors"></x-time-series-graph>
@elseif ($isDynamicGraph)
    <img data-graph-image class="graph graph-image img-responsive tw:w-full tw:h-auto tw:border-0" data-src-template="{{ $dynamicGraphSrcTemplate }}" fetchpriority="high" />
@else
    <img data-graph-image class="graph-image img-responsive tw:w-full tw:h-auto tw:border-0"
         src="{{ route('graph', $mainGraphVars) }}"
         fetchpriority="high" />
@endif
</div>

@isset($graphDescr)
<x-panel class="tw:mt-4">
    <i class="fa-solid fa-circle-info fa-lg icon-theme" aria-hidden="true"></i>
    {{ $graphDescr }}
</x-panel>
@endisset

@if ($showCommand && $rrdCommand)
<div class="infobox tw:text-gray-900 tw:dark:text-gray-900">
    <p class="tw:text-lg tw:font-bold">{{ __('RRDTool Command') }}</p>
    <pre class="rrd-pre">{{ $rrdCommand }}</pre>
</div>
@endif

</div>
</div>
</div>

<x-refresh-timer :refresh="$refresh" :callback="$drawInBrowser ? 'refreshGraph' : 'location.reload'"></x-refresh-timer>
@endsection

@section('javascript')
    @if ($isDynamicGraph)
        <script src="{{ asset('js/RrdGraphJS/q-5.0.2.min.js') }}"></script>
        <script src="{{ asset('js/RrdGraphJS/moment-timezone-with-data.js') }}"></script>
        <script src="{{ asset('js/RrdGraphJS/rrdGraphPng.js') }}"></script>
    @endif
@endsection

@push('scripts')
@include('graphs.page-script')
<script>
    @if ($drawInBrowser)
        function refreshGraph() {
            document.getElementById('page-graph')?.timeSeriesGraph?.refresh();
        }
        (function () {
            function updateActiveBackend(backend, isError) {
                const el = document.getElementById('graph-active-backend');
                if (!el) return;
                if (!backend) {
                    el.textContent = isError ? 'Unavailable' : '—';
                    el.style.color = isError ? '#dc2626' : '';
                    return;
                }
                const normalized = String(backend).toLowerCase();
                el.textContent = normalized === 'victoriametrics' ? 'VictoriaMetrics' : 'RRD';
                if (isError) {
                    el.textContent += ' (error)';
                    el.style.color = '#dc2626';
                } else {
                    el.style.color = normalized === 'victoriametrics' ? '#16a34a' : '';
                }
            }

            function readHeader(headers, name) {
                if (!headers) return null;
                if (typeof headers.get === 'function') {
                    return headers.get(name) || headers.get(name.toLowerCase());
                }
                return headers[name.toLowerCase()] || headers[name] || null;
            }

            function isCancelledError(err) {
                return Boolean(
                    err && (
                        err.code === 'ERR_CANCELED'
                        || err.name === 'CanceledError'
                        || err.name === 'AbortError'
                        || (window.axios && typeof window.axios.isCancel === 'function' && window.axios.isCancel(err))
                    )
                );
            }

            function fetchConfigFrom(input, init) {
                const url = typeof input === 'string' ? input : (input && input.url ? input.url : '');
                const signal = (init && init.signal) || (input && input.signal) || null;
                let toParam = null;
                if (url) {
                    try {
                        toParam = new URL(url, window.location.origin).searchParams.get('to');
                    } catch (_) {
                        toParam = null;
                    }
                }
                return {
                    url: url,
                    signal: signal,
                    params: toParam !== null ? { to: toParam } : null,
                };
            }

            const seenToBySignal = typeof WeakMap === 'function' ? new WeakMap() : null;

            function shouldApplyBackend(config) {
                if (!seenToBySignal || !config || !config.signal || !config.params) {
                    return true;
                }
                const toVal = Number(config.params.to);
                if (!Number.isFinite(toVal)) {
                    return true;
                }
                const prevTo = seenToBySignal.get(config.signal);
                if (prevTo !== undefined && toVal < prevTo) {
                    // Ignore shifted compare ("before") response so it never overwrites the primary graph badge
                    return false;
                }
                seenToBySignal.set(config.signal, toVal);
                return true;
            }

            function installAxiosHook() {
                if (window.__lnmsVmAxiosHooked || !window.axios || !window.axios.interceptors) return;
                window.__lnmsVmAxiosHooked = true;
                window.axios.interceptors.response.use(function (resp) {
                    const url = (resp && resp.config && resp.config.url) ? String(resp.config.url) : '';
                    if (url.indexOf('graph-data') !== -1 && shouldApplyBackend(resp && resp.config)) {
                        updateActiveBackend(readHeader(resp.headers, 'X-Graph-Backend'), false);
                    }
                    return resp;
                }, function (err) {
                    const config = err && err.config ? err.config : null;
                    const url = config && config.url ? String(config.url) : '';
                    if (!isCancelledError(err) && url.indexOf('graph-data') !== -1 && shouldApplyBackend(config)) {
                        const headerBackend = err && err.response ? readHeader(err.response.headers, 'X-Graph-Backend') : null;
                        updateActiveBackend(headerBackend, true);
                    }
                    return Promise.reject(err);
                });
            }

            installAxiosHook();
            document.addEventListener('alpine:init', installAxiosHook);
            document.addEventListener('DOMContentLoaded', installAxiosHook);

            if (!window.__lnmsVmFetchHooked && typeof window.fetch === 'function') {
                window.__lnmsVmFetchHooked = true;
                const origFetch = window.fetch.bind(window);
                window.fetch = function (input, init) {
                    const cfg = fetchConfigFrom(input, init);
                    return origFetch(input, init).then(function (resp) {
                        if (cfg.url.indexOf('graph-data') !== -1 && shouldApplyBackend(cfg)) {
                            updateActiveBackend(readHeader(resp.headers, 'X-Graph-Backend'), !resp.ok);
                        }
                        return resp;
                    }, function (err) {
                        if (!isCancelledError(err) && cfg.url.indexOf('graph-data') !== -1 && shouldApplyBackend(cfg)) {
                            updateActiveBackend(null, true);
                        }
                        return Promise.reject(err);
                    });
                };
            }
        })();
    @endif

    @if ($isDynamicGraph)
        q.ready(function(){
            q('.graph').forEach(function(item){
                item.legacyGraph = q(item).rrdGraphPng({
                    canvasPadding: 120,
                    initialStart: {{ is_numeric($mainGraphVars['from']) ? $mainGraphVars['from'] : '(new Date()).getTime() / 1000 - 24*3600' }},
                    initialRange: {{ isset($mainGraphVars['to']) ? $mainGraphVars['to'] - $mainGraphVars['from'] : time() - $mainGraphVars['from'] }}
                });
            });
        });
        window.onload = function(){ window.dispatchEvent(new Event('resize')); }
    @endif

</script>
@endpush
