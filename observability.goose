// sagada/observability.goose — Production Observability:
//   - Prometheus Text Exposition Format 0.0.4 `/metrics` handler combining
//     `ServerMetrics` (HTTP/1.1, HTTP/2, HTTP/3, WS, SSE, WebTransport, RUFH,
//     request latency histogram) and `baguio` runtime / worker telemetry
//     (`baguio::Metrics`, `baguio::WorkerMetrics`, `baguio::PollHistogram`, RSS).
//   - W3C Trace Context Level 1 (`traceparent` / `tracestate`) parser, generator,
//     and middleware propagation.
//   - Structured RFC 8259 JSON access logs in `TraceLayer` with optional
//     thread-safe ring-buffer `AccessLogSink`.
namespace sagada;

import std;
import baguio;
import .http;
import .state;
import .response;
import .router;

// ============================================================================
// Constants
// ============================================================================

const PROMETHEUS_CONTENT_TYPE: const u8[:] = "text/plain; version=0.0.4; charset=utf-8";

const OBS_BAGUIO_RT_STATE_KEY: const u8[:] = "sagada.baguio_rt";

// ============================================================================
// Native FFI Declarations (src/sagada_obs.c, src/sagada_state.c, src/sagada_router.c)
// ============================================================================

extern fn sagada_unix_time_ms() -> i64;
extern fn sagada_w3c_parse_traceparent(hdr: const u8[:],
                                       trace_id_out: u8[>..]&,
                                       parent_id_out: u8[>..]&,
                                       flags_out: u8[>..]&) -> bool;
extern fn sagada_w3c_generate_traceparent(out: u8[>..]&);
extern fn sagada_w3c_format_traceparent(trace_id: const u8[:],
                                        span_id: const u8[:],
                                        flags: const u8[:],
                                        out: u8[>..]&) -> bool;
extern fn sagada_w3c_tracestate_upsert(existing: const u8[:],
                                       vendor_key: const u8[:],
                                       vendor_val: const u8[:],
                                       out: u8[>..]&);

extern fn sagada_log_sink_create(max_entries: i64) -> u64;
extern fn sagada_log_sink_destroy(sink_h: u64);
extern fn sagada_log_sink_count(sink_h: u64) -> i64;
extern fn sagada_log_sink_get(sink_h: u64, idx: i64, out: u8[>..]&) -> bool;
extern fn sagada_log_sink_clear(sink_h: u64);

extern fn sagada_metrics_render_prometheus(m_h: u64, out: u8[>..]&);

extern fn sagada_router_add_trace_context_layer(router_h: u64, route_id: i64);
extern fn sagada_router_add_trace_json_layer(router_h: u64, route_id: i64,
                                             sink_handle: u64, emit_stderr: bool);

// ============================================================================
// Types
// ============================================================================

// Flat copyable handle to a thread-safe ring-buffer access log sink.
struct AccessLogSink {
    handle: u64 = 0,
}

// ============================================================================
// AccessLogSink API
// ============================================================================

fn log_sink_new(max_entries: i64) -> AccessLogSink {
    return AccessLogSink { handle: sagada_log_sink_create(max_entries) };
}

fn log_sink_destroy(s: AccessLogSink) {
    if s.handle != 0 { sagada_log_sink_destroy(s.handle); }
}

fn log_sink_count(s: AccessLogSink) -> i64 {
    return sagada_log_sink_count(s.handle);
}

fn log_sink_get(s: AccessLogSink, idx: i64) -> u8[>..], bool {
    var out: u8[>..] = [];
    let ok = sagada_log_sink_get(s.handle, idx, out);
    return out, ok;
}

fn log_sink_clear(s: AccessLogSink) {
    sagada_log_sink_clear(s.handle);
}

// ============================================================================
// W3C Trace Context Level 1 API (`traceparent` & `tracestate`)
// ============================================================================

// Parse W3C `traceparent` header -> (trace_id, parent_id, flags, ok).
fn w3c_parse_traceparent(hdr: const u8[:]) -> u8[>..], u8[>..], u8[>..], bool {
    var tid: u8[>..] = [];
    var pid: u8[>..] = [];
    var flg: u8[>..] = [];
    let ok = sagada_w3c_parse_traceparent(hdr, tid, pid, flg);
    return tid, pid, flg, ok;
}

fn w3c_generate_traceparent() -> u8[>..] {
    var out: u8[>..] = [];
    sagada_w3c_generate_traceparent(out);
    return out;
}

fn w3c_format_traceparent(trace_id: const u8[:], span_id: const u8[:], flags: const u8[:]) -> u8[>..], bool {
    var out: u8[>..] = [];
    let ok = sagada_w3c_format_traceparent(trace_id, span_id, flags, out);
    return out, ok;
}

fn w3c_tracestate_upsert(existing: const u8[:], vendor_key: const u8[:], vendor_val: const u8[:]) -> u8[>..] {
    var out: u8[>..] = [];
    sagada_w3c_tracestate_upsert(existing, vendor_key, vendor_val, out);
    return out;
}

// Request-scoped W3C Trace Context extractors (populated by `layer_trace_context` or `layer_trace_json`).
fn trace_id(ctx: Context) -> u8[>..] {
    var out: u8[>..] = [];
    let _ = sagada_req_ext_get(ctx.req.handle, "sagada.trace_id", out);
    return out;
}

fn span_id(ctx: Context) -> u8[>..] {
    var out: u8[>..] = [];
    let _ = sagada_req_ext_get(ctx.req.handle, "sagada.span_id", out);
    return out;
}

fn parent_span_id(ctx: Context) -> u8[>..] {
    var out: u8[>..] = [];
    let _ = sagada_req_ext_get(ctx.req.handle, "sagada.parent_span_id", out);
    return out;
}

fn traceparent(ctx: Context) -> u8[>..] {
    var out: u8[>..] = [];
    let _ = sagada_req_ext_get(ctx.req.handle, "sagada.traceparent", out);
    return out;
}

fn tracestate(ctx: Context) -> u8[>..] {
    var out: u8[>..] = [];
    let _ = sagada_req_ext_get(ctx.req.handle, "sagada.tracestate", out);
    return out;
}

// ============================================================================
// Observability Middleware Layers
// ============================================================================

// Propagate / generate W3C `traceparent` & `tracestate` without access logging.
fn layer_trace_context(r: Router) {
    sagada_router_add_trace_context_layer(r.handle, 0);
}

fn route_layer_trace_context(r: Router, route_id: i64) {
    sagada_router_add_trace_context_layer(r.handle, route_id);
}

// Structured RFC 8259 JSON access logs to stderr + W3C `traceparent`/`tracestate` propagation.
fn layer_trace_json(r: Router) {
    sagada_router_add_trace_json_layer(r.handle, 0, 0, true);
}

// Structured JSON access logs into a ring-buffer AccessLogSink (and optionally stderr).
fn layer_trace_json_with_sink(r: Router, sink: AccessLogSink, emit_stderr: bool) {
    sagada_router_add_trace_json_layer(r.handle, 0, sink.handle, emit_stderr);
}

fn route_layer_trace_json_with_sink(r: Router, route_id: i64, sink: AccessLogSink, emit_stderr: bool) {
    sagada_router_add_trace_json_layer(r.handle, route_id, sink.handle, emit_stderr);
}

// ============================================================================
// Prometheus Text Exposition 0.0.4 Export (sagada + baguio runtime telemetry)
// ============================================================================

fn obs_append_i64(out: u8[>..]&, v: i64) {
    router_append_i64(out, v);
}

fn obs_append_sec_from_ns(out: u8[>..]&, ns_in: i64) {
    var ns = ns_in;
    if ns < 0 { ns = 0; }
    let secs = ns / 1000000000;
    let us   = (ns % 1000000000) / 1000;
    obs_append_i64(out, secs);
    out.append(".");
    // Zero-pad 6 microsecond digits
    if us < 100000 { out.append("0"); }
    if us < 10000  { out.append("0"); }
    if us < 1000   { out.append("0"); }
    if us < 100    { out.append("0"); }
    if us < 10     { out.append("0"); }
    obs_append_i64(out, us);
}

fn obs_prom_i64(out: u8[>..]&, name: const u8[:], val: i64) {
    out.append(name);
    out.append(" ");
    obs_append_i64(out, val);
    out.append("\n");
}

fn obs_prom_worker_i64(out: u8[>..]&, name: const u8[:], wid: i64, val: i64) {
    out.append(name);
    out.append("{worker=\"");
    obs_append_i64(out, wid);
    out.append("\"} ");
    obs_append_i64(out, val);
    out.append("\n");
}

fn obs_prom_worker_sec(out: u8[>..]&, name: const u8[:], wid: i64, ns: i64) {
    out.append(name);
    out.append("{worker=\"");
    obs_append_i64(out, wid);
    out.append("\"} ");
    obs_append_sec_from_ns(out, ns);
    out.append("\n");
}

fn obs_baguio_le_label(idx: i64) -> const u8[:] {
    if idx == 0  { return "0.00001"; }
    if idx == 1  { return "0.000025"; }
    if idx == 2  { return "0.00005"; }
    if idx == 3  { return "0.0001"; }
    if idx == 4  { return "0.00025"; }
    if idx == 5  { return "0.0005"; }
    if idx == 6  { return "0.001"; }
    if idx == 7  { return "0.0025"; }
    if idx == 8  { return "0.005"; }
    if idx == 9  { return "0.01"; }
    if idx == 10 { return "0.05"; }
    return "+Inf";
}

// Render all `sagada_*` HTTP/WS/SSE/WebTransport/RUFH/latency metrics in Prometheus 0.0.4 format.
fn metrics_render_prometheus(m: ServerMetrics) -> u8[>..] {
    var out: u8[>..] = [];
    sagada_metrics_render_prometheus(m.handle, out);
    return out;
}

// Render `baguio::Runtime` work-stealing metrics, per-worker counters, RSS,
// and `baguio::PollHistogram` cumulative latency buckets in Prometheus 0.0.4 format.
fn baguio_render_prometheus(rt: baguio::Runtime) -> u8[>..] {
    var out: u8[>..] = [];
    if rt.handle == 0 { return out; }

    let m = baguio::metrics(rt);
    let h = baguio::poll_histogram(rt);
    let rss = baguio::process_rss_bytes();

    out.append("# HELP baguio_runtime_workers Number of baguio worker threads.\n");
    out.append("# TYPE baguio_runtime_workers gauge\n");
    obs_prom_i64(out, "baguio_runtime_workers", m.num_workers);

    out.append("# HELP baguio_tasks_spawned_total Total tasks spawned on the baguio runtime.\n");
    out.append("# TYPE baguio_tasks_spawned_total counter\n");
    obs_prom_i64(out, "baguio_tasks_spawned_total", m.tasks_spawned);

    out.append("# HELP baguio_tasks_completed_total Total tasks completed on the baguio runtime.\n");
    out.append("# TYPE baguio_tasks_completed_total counter\n");
    obs_prom_i64(out, "baguio_tasks_completed_total", m.tasks_completed);

    out.append("# HELP baguio_tasks_cancelled_total Total tasks cancelled on the baguio runtime.\n");
    out.append("# TYPE baguio_tasks_cancelled_total counter\n");
    obs_prom_i64(out, "baguio_tasks_cancelled_total", m.tasks_cancelled);

    out.append("# HELP baguio_tasks_in_flight Current in-flight tasks.\n");
    out.append("# TYPE baguio_tasks_in_flight gauge\n");
    obs_prom_i64(out, "baguio_tasks_in_flight", m.tasks_in_flight);

    out.append("# HELP baguio_steals_total Successful work-stealing operations.\n");
    out.append("# TYPE baguio_steals_total counter\n");
    obs_prom_i64(out, "baguio_steals_total", m.steal_successes);

    out.append("# HELP baguio_tasks_stolen_total Total tasks stolen across workers.\n");
    out.append("# TYPE baguio_tasks_stolen_total counter\n");
    obs_prom_i64(out, "baguio_tasks_stolen_total", m.tasks_stolen);

    out.append("# HELP baguio_parks_total Worker thread park events.\n");
    out.append("# TYPE baguio_parks_total counter\n");
    obs_prom_i64(out, "baguio_parks_total", m.park_count);

    out.append("# HELP baguio_timers_fired_total Total timers fired.\n");
    out.append("# TYPE baguio_timers_fired_total counter\n");
    obs_prom_i64(out, "baguio_timers_fired_total", m.timers_fired);

    out.append("# HELP baguio_active_timers Currently scheduled timers.\n");
    out.append("# TYPE baguio_active_timers gauge\n");
    obs_prom_i64(out, "baguio_active_timers", m.active_timers);

    out.append("# HELP baguio_io_registrations Active async I/O reactor registrations.\n");
    out.append("# TYPE baguio_io_registrations gauge\n");
    obs_prom_i64(out, "baguio_io_registrations", m.io_registrations);

    out.append("# HELP baguio_global_queue_depth Current global injection queue depth.\n");
    out.append("# TYPE baguio_global_queue_depth gauge\n");
    obs_prom_i64(out, "baguio_global_queue_depth", m.global_queue_depth);

    out.append("# HELP baguio_blocking_threads_alive Blocking pool OS threads alive.\n");
    out.append("# TYPE baguio_blocking_threads_alive gauge\n");
    obs_prom_i64(out, "baguio_blocking_threads_alive", m.blocking_threads_alive);

    out.append("# HELP baguio_blocking_queue_depth Queued blocking tasks.\n");
    out.append("# TYPE baguio_blocking_queue_depth gauge\n");
    obs_prom_i64(out, "baguio_blocking_queue_depth", m.blocking_queue_depth);

    out.append("# HELP baguio_total_busy_seconds_total Cumulative worker busy seconds.\n");
    out.append("# TYPE baguio_total_busy_seconds_total counter\n");
    out.append("baguio_total_busy_seconds_total ");
    obs_append_sec_from_ns(out, m.total_busy_duration_ns);
    out.append("\n");

    out.append("# HELP baguio_process_resident_memory_bytes Process resident set size in bytes.\n");
    out.append("# TYPE baguio_process_resident_memory_bytes gauge\n");
    obs_prom_i64(out, "baguio_process_resident_memory_bytes", rss);

    if m.num_workers > 0 {
        out.append("# HELP baguio_worker_polls_total Polls executed per baguio worker.\n");
        out.append("# TYPE baguio_worker_polls_total counter\n");
        for w in m.num_workers {
            let wm = baguio::worker_metrics(rt, w);
            obs_prom_worker_i64(out, "baguio_worker_polls_total", w, wm.polls);
        }
        out.append("# HELP baguio_worker_steals_total Steals executed per baguio worker.\n");
        out.append("# TYPE baguio_worker_steals_total counter\n");
        for w in m.num_workers {
            let wm = baguio::worker_metrics(rt, w);
            obs_prom_worker_i64(out, "baguio_worker_steals_total", w, wm.steals);
        }
        out.append("# HELP baguio_worker_busy_seconds_total Busy time per baguio worker.\n");
        out.append("# TYPE baguio_worker_busy_seconds_total counter\n");
        for w in m.num_workers {
            let wm = baguio::worker_metrics(rt, w);
            obs_prom_worker_sec(out, "baguio_worker_busy_seconds_total", w, wm.busy_duration_ns);
        }
    }

    // Export baguio::PollHistogram as a Prometheus cumulative histogram!
    // Note: baguio::PollHistogram buckets b0..b11 are per-bucket counts, so we
    // accumulate them monotonically into Prometheus `le` cumulative buckets.
    out.append("# HELP baguio_worker_poll_duration_seconds Worker task poll duration histogram.\n");
    out.append("# TYPE baguio_worker_poll_duration_seconds histogram\n");
    var cum: i64 = 0;
    for bi in 11 {
        cum += baguio::hist_bucket_count(h, bi);
        out.append("baguio_worker_poll_duration_seconds_bucket{le=\"");
        out.append(obs_baguio_le_label(bi));
        out.append("\"} ");
        obs_append_i64(out, cum);
        out.append("\n");
    }
    cum += baguio::hist_bucket_count(h, 11);
    let inf_val = if h.total_samples > cum { h.total_samples } else { cum };
    out.append("baguio_worker_poll_duration_seconds_bucket{le=\"+Inf\"} ");
    obs_append_i64(out, inf_val);
    out.append("\n");
    out.append("baguio_worker_poll_duration_seconds_sum ");
    obs_append_sec_from_ns(out, h.total_ns);
    out.append("\n");
    obs_prom_i64(out, "baguio_worker_poll_duration_seconds_count", h.total_samples);

    out.append("# HELP baguio_worker_poll_duration_quantile_seconds Worker poll duration quantiles.\n");
    out.append("# TYPE baguio_worker_poll_duration_quantile_seconds gauge\n");
    out.append("baguio_worker_poll_duration_quantile_seconds{quantile=\"0.5\"} ");
    obs_append_sec_from_ns(out, h.p50_ns);
    out.append("\n");
    out.append("baguio_worker_poll_duration_quantile_seconds{quantile=\"0.95\"} ");
    obs_append_sec_from_ns(out, h.p95_ns);
    out.append("\n");
    out.append("baguio_worker_poll_duration_quantile_seconds{quantile=\"0.99\"} ");
    obs_append_sec_from_ns(out, h.p99_ns);
    out.append("\n");

    return out;
}

// Register a `baguio::Runtime` inside `StateStore` so `prometheus_handler(ctx)`
// automatically exports both `sagada_*` and `baguio_*` Prometheus metrics!
fn attach_baguio_runtime(s: StateStore, rt: baguio::Runtime) {
    state_set_handle(s, OBS_BAGUIO_RT_STATE_KEY, rt.handle);
}

fn prometheus_response(m: ServerMetrics) -> Response {
    let body = metrics_render_prometheus(m);
    let r = Response { handle: sagada_resp_create(STATUS_OK) };
    sagada_resp_set_header(r.handle, "Content-Type", PROMETHEUS_CONTENT_TYPE);
    sagada_resp_set_header(r.handle, "Cache-Control", "no-store");
    sagada_resp_set_body(r.handle, body[..]);
    return r;
}

fn prometheus_response_with_runtime(m: ServerMetrics, rt: baguio::Runtime) -> Response {
    var body = metrics_render_prometheus(m);
    if rt.handle != 0 {
        let rt_body = baguio_render_prometheus(rt);
        if rt_body.len > 0 {
            body.append(rt_body[..]);
        }
    }
    let r = Response { handle: sagada_resp_create(STATUS_OK) };
    sagada_resp_set_header(r.handle, "Content-Type", PROMETHEUS_CONTENT_TYPE);
    sagada_resp_set_header(r.handle, "Cache-Control", "no-store");
    sagada_resp_set_body(r.handle, body[..]);
    return r;
}

// Built-in drop-in `/metrics` handler for `sagada::Router`.
// Exports all `sagada_*` metrics from `ctx.metrics` plus `baguio_*` worker/poll
// telemetry if `attach_baguio_runtime(state, rt)` was called.
fn prometheus_handler(ctx: Context) -> Response {
    if ctx.state.handle != 0 {
        let rt_h, ok = state_get_handle(ctx.state, OBS_BAGUIO_RT_STATE_KEY);
        if ok && rt_h != 0 {
            return prometheus_response_with_runtime(ctx.metrics, baguio::Runtime { handle: rt_h });
        }
    }
    return prometheus_response(ctx.metrics);
}
