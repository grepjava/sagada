// sagada/observability.goose — Pure-Goose Production Observability:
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
import json;
import baguio from "../baguio";
import .http;
import .state;
import .response;
import .router;
import .cookies;

// ============================================================================
// Constants
// ============================================================================

const PROMETHEUS_CONTENT_TYPE: const u8[:] = "text/plain; version=0.0.4; charset=utf-8";

const OBS_BAGUIO_RT_STATE_KEY: const u8[:] = "sagada.baguio_rt";

// ============================================================================
// Native FFI Declarations (src/sagada_obs.c, src/sagada_router.c)
// ============================================================================

extern fn sagada_unix_time_ms() -> i64;
extern fn sagada_stderr_writeln(line: const u8[:]);

extern fn sagada_log_sink_create(max_entries: i64) -> u64;
extern fn sagada_log_sink_destroy(sink_h: u64);
extern fn sagada_log_sink_push(sink_h: u64, data: const u8[:]);
extern fn sagada_log_sink_count(sink_h: u64) -> i64;
extern fn sagada_log_sink_get(sink_h: u64, idx: i64, out: u8[>..]&) -> bool;
extern fn sagada_log_sink_clear(sink_h: u64);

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
// Pure-Goose W3C Trace Context Level 1 (`traceparent` & `tracestate`)
// ============================================================================

fn w3c_is_lower_hex(c: u8) -> bool {
    return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f');
}

fn w3c_check_hex_nonzero(s: const u8[:]) -> bool {
    if s.len == 0 { return false; }
    var all_zero = true;
    var i: i64 = 0;
    while i < s.len {
        let c = s[i];
        if !w3c_is_lower_hex(c) { return false; }
        if c != '0' { all_zero = false; }
        i += 1;
    }
    return !all_zero;
}

fn w3c_hex_digit(n: u8) -> u8 {
    return if n < 10 { '0' + n } else { 'a' + (n - 10) };
}

fn w3c_append_nonzero_hex(out: u8[>..]&, nbytes: i64) -> bool {
    var raw: u8[>..] = [];
    if !sagada_random_bytes(nbytes, raw) || raw.len < nbytes {
        return false;
    }
    var all_zero = true;
    var i: i64 = 0;
    while i < nbytes {
        if raw[i] != 0 { all_zero = false; break; }
        i += 1;
    }
    if all_zero && nbytes > 0 {
        raw[nbytes - 1] = 1;
    }
    i = 0;
    while i < nbytes {
        let b = raw[i];
        out.push(w3c_hex_digit((b >> 4) & 0x0F));
        out.push(w3c_hex_digit(b & 0x0F));
        i += 1;
    }
    return true;
}

fn sagada_w3c_parse_traceparent(hdr: const u8[:],
                                trace_id_out: u8[>..]&,
                                parent_id_out: u8[>..]&,
                                flags_out: u8[>..]&) -> bool {
    var s: i64 = 0;
    var e = hdr.len;
    while s < e && (hdr[s] == ' ' || hdr[s] == '\t') { s += 1; }
    while e > s && (hdr[e - 1] == ' ' || hdr[e - 1] == '\t') { e -= 1; }
    let p = hdr[s..e];
    if p.len < 55 { return false; }

    // Version: 2 lowercase hex digits, cannot be "ff"
    if !w3c_is_lower_hex(p[0]) || !w3c_is_lower_hex(p[1]) { return false; }
    if p[0] == 'f' && p[1] == 'f' { return false; }
    let v00 = p[0] == '0' && p[1] == '0';
    if v00 {
        if p.len != 55 { return false; }
    } else {
        if p.len > 55 && p[55] != '-' { return false; }
    }

    if p[2] != '-' || p[35] != '-' || p[52] != '-' { return false; }
    if !w3c_check_hex_nonzero(p[3..35]) { return false; }
    if !w3c_check_hex_nonzero(p[36..52]) { return false; }
    if !w3c_is_lower_hex(p[53]) || !w3c_is_lower_hex(p[54]) { return false; }

    trace_id_out.append(p[3..35]);
    parent_id_out.append(p[36..52]);
    flags_out.append(p[53..55]);
    return true;
}

fn sagada_w3c_generate_traceparent(out: u8[>..]&) {
    var tid: u8[>..] = [];
    var sid: u8[>..] = [];
    if !w3c_append_nonzero_hex(tid, 16) { return; }
    if !w3c_append_nonzero_hex(sid, 8) { return; }
    out.append("00-");
    out.append(tid[..]);
    out.push('-');
    out.append(sid[..]);
    out.append("-01");
}

fn sagada_w3c_format_traceparent(trace_id: const u8[:],
                                 span_id: const u8[:],
                                 flags: const u8[:],
                                 out: u8[>..]&) -> bool {
    if trace_id.len != 32 || !w3c_check_hex_nonzero(trace_id) { return false; }
    if span_id.len != 16 || !w3c_check_hex_nonzero(span_id) { return false; }
    if flags.len != 2 || !w3c_is_lower_hex(flags[0]) || !w3c_is_lower_hex(flags[1]) { return false; }
    out.append("00-");
    out.append(trace_id);
    out.push('-');
    out.append(span_id);
    out.push('-');
    out.append(flags);
    return true;
}

const W3C_TRACESTATE_MAX_MEMBERS: i64 = 32;
const W3C_TRACESTATE_MAX_BYTES: i64   = 512;

fn w3c_is_lcalpha(c: u8) -> bool {
    return c >= 'a' && c <= 'z';
}

fn w3c_is_key_tail(c: u8) -> bool {
    return (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') ||
           c == '_' || c == '-' || c == '*' || c == '/';
}

// W3C Trace Context Level 1 §3.3.1.3 key grammar:
//   simple-key       = lcalpha 0*255( lcalpha / DIGIT / "_" / "-" / "*" / "/" )
//   multi-tenant-key = tenant-id "@" system-id
//   tenant-id        = ( lcalpha / DIGIT ) 0*240( lcalpha / DIGIT / "_" / "-" / "*" / "/" )
//   system-id        = lcalpha 0*13( lcalpha / DIGIT / "_" / "-" / "*" / "/" )
fn w3c_is_valid_tracestate_key(k: const u8[:]) -> bool {
    if k.len <= 0 || k.len > 256 { return false; }
    var at: i64 = -1;
    var i: i64 = 0;
    while i < k.len {
        if k[i] == '@' {
            if at >= 0 { return false; }
            at = i;
        }
        i += 1;
    }
    if at < 0 {
        if !w3c_is_lcalpha(k[0]) { return false; }
        i = 1;
        while i < k.len {
            if !w3c_is_key_tail(k[i]) { return false; }
            i += 1;
        }
        return true;
    }
    let tlen = at;
    let slen = k.len - at - 1;
    if tlen <= 0 || tlen > 241 || slen <= 0 || slen > 14 { return false; }
    if !(w3c_is_lcalpha(k[0]) || (k[0] >= '0' && k[0] <= '9')) { return false; }
    i = 1;
    while i < tlen {
        if !w3c_is_key_tail(k[i]) { return false; }
        i += 1;
    }
    if !w3c_is_lcalpha(k[at + 1]) { return false; }
    i = at + 2;
    while i < k.len {
        if !w3c_is_key_tail(k[i]) { return false; }
        i += 1;
    }
    return true;
}

// W3C Trace Context Level 1 §3.3.1.3 value grammar:
//   value    = 0*255(chr) nblk-chr
//   chr      = %x20-2B / %x2D-3C / %x3E-7E   (printable ASCII excluding ',' and '=')
//   nblk-chr = %x21-2B / %x2D-3C / %x3E-7E   (cannot end in space %x20)
fn w3c_is_valid_tracestate_value(v: const u8[:]) -> bool {
    if v.len <= 0 || v.len > 256 { return false; }
    var i: i64 = 0;
    while i < v.len {
        let c = v[i];
        if c < 0x20 || c > 0x7E || c == ',' || c == '=' { return false; }
        i += 1;
    }
    return v[v.len - 1] != ' ';
}

// Normalize a raw (possibly multi-header combined) W3C `tracestate` list:
// strips OWS/empty elements, validates W3C key/value grammar, deduplicates keys
// (leftmost wins), caps at 32 members, and enforces the 512-byte limit per W3C
// Trace Context Level 1 §3.3.1.4 (dropping >128-char members from the right first,
// then remaining members from the right until <= 512 bytes).
fn w3c_tracestate_normalize(raw: const u8[:], out: u8[>..]&) {
    var starts: i64[32] = [0; 32];
    var ends: i64[32] = [0; 32];
    var eqs: i64[32] = [0; 32];
    var keep: bool[32] = [false; 32];
    var count: i64 = 0;
    var i: i64 = 0;
    while i < raw.len && count < W3C_TRACESTATE_MAX_MEMBERS {
        while i < raw.len && (raw[i] == ',' || raw[i] == ' ' || raw[i] == '\t') {
            i += 1;
        }
        let start = i;
        while i < raw.len && raw[i] != ',' { i += 1; }
        var end = i;
        while end > start && (raw[end - 1] == ' ' || raw[end - 1] == '\t') { end -= 1; }
        if end <= start { continue; }

        var eq = start;
        while eq < end && raw[eq] != '=' { eq += 1; }
        if eq <= start || eq >= end { continue; }
        let k = raw[start..eq];
        let v = raw[eq + 1..end];
        if !w3c_is_valid_tracestate_key(k) || !w3c_is_valid_tracestate_value(v) { continue; }

        var dup = false;
        for j in count {
            if raw[starts[j]..eqs[j]] == k {
                dup = true;
                break;
            }
        }
        if dup { continue; }

        starts[count] = start;
        ends[count] = end;
        eqs[count] = eq;
        keep[count] = true;
        count += 1;
    }

    var total: i64 = 0;
    var kept: i64 = 0;
    for j in count {
        if kept > 0 { total += 1; }
        total += ends[j] - starts[j];
        kept += 1;
    }

    // Pass 1 (W3C §3.3.1.4): if > 512 bytes, drop entries > 128 chars from the right first.
    if total > W3C_TRACESTATE_MAX_BYTES {
        var j = count - 1;
        while j >= 0 && total > W3C_TRACESTATE_MAX_BYTES {
            let mlen = ends[j] - starts[j];
            if keep[j] && mlen > 128 {
                keep[j] = false;
                total -= mlen + (if kept > 1 { 1 } else { 0 });
                kept -= 1;
            }
            j -= 1;
        }
    }

    // Pass 2: if still > 512 bytes, drop remaining entries from the right.
    if total > W3C_TRACESTATE_MAX_BYTES {
        var j = count - 1;
        while j >= 0 && total > W3C_TRACESTATE_MAX_BYTES {
            if keep[j] {
                let mlen = ends[j] - starts[j];
                keep[j] = false;
                total -= mlen + (if kept > 1 { 1 } else { 0 });
                kept -= 1;
            }
            j -= 1;
        }
    }

    var emitted: i64 = 0;
    for j in count {
        if keep[j] {
            if emitted > 0 { out.push(','); }
            out.append(raw[starts[j]..ends[j]]);
            emitted += 1;
        }
    }
}

fn sagada_w3c_tracestate_upsert(existing: const u8[:],
                                vendor_key: const u8[:],
                                vendor_val: const u8[:],
                                out: u8[>..]&) {
    if !w3c_is_valid_tracestate_key(vendor_key) || !w3c_is_valid_tracestate_value(vendor_val) {
        if existing.len > 0 { w3c_tracestate_normalize(existing, out); }
        return;
    }
    var combined: u8[>..] = [];
    combined.append(vendor_key);
    combined.push('=');
    combined.append(vendor_val);
    if existing.len > 0 {
        combined.push(',');
        combined.append(existing);
    }
    w3c_tracestate_normalize(combined[..], out);
}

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

// Middleware hooks for W3C Trace Context propagation & RFC 8259 JSON access logs.
fn w3c_apply_before(req_h: u64) {
    if req_h == 0 { return; }
    var already: u8[>..] = [];
    if sagada_req_ext_get(req_h, "sagada.traceparent", already) && already.len == 55 {
        return;
    }

    var tid: u8[>..] = [];
    var pid: u8[>..] = [];
    var flg: u8[>..] = [];
    var has_parent = false;

    // W3C Trace Context §3.2.2.2: if multiple `traceparent` headers are received,
    // ignore all of them and start a fresh trace.
    let tp_count = sagada_req_header_count_for(req_h, "traceparent");
    var hdr: u8[>..] = [];
    if tp_count == 1 &&
       sagada_req_header_get(req_h, "traceparent", hdr) &&
       sagada_w3c_parse_traceparent(hdr[..], tid, pid, flg) {
        has_parent = true;
    } else {
        tid.resize(0);
        pid.resize(0);
        flg.resize(0);
        if !w3c_append_nonzero_hex(tid, 16) { return; }
        flg.append("01");
    }

    var sid: u8[>..] = [];
    if !w3c_append_nonzero_hex(sid, 8) { return; }

    var tp: u8[>..] = [];
    tp.append("00-");
    tp.append(tid[..]);
    tp.push('-');
    tp.append(sid[..]);
    tp.push('-');
    tp.append(flg[..]);

    if tp.len == 55 {
        sagada_req_ext_set(req_h, "sagada.traceparent", tp[..]);
    }
    sagada_req_ext_set(req_h, "sagada.trace_id", tid[..]);
    sagada_req_ext_set(req_h, "sagada.span_id", sid[..]);
    sagada_req_ext_set(req_h, "sagada.trace_flags", flg[..]);
    if has_parent {
        sagada_req_ext_set(req_h, "sagada.parent_span_id", pid[..]);
        // W3C Trace Context §3.3.1: combine all `tracestate` headers in order
        // and enforce the 32-member / 512-byte limits.
        let ts_count = sagada_req_header_count_for(req_h, "tracestate");
        if ts_count > 0 {
            var raw_ts: u8[>..] = [];
            var ti: i64 = 0;
            while ti < ts_count {
                var part: u8[>..] = [];
                if sagada_req_header_get_at(req_h, "tracestate", ti, part) && part.len > 0 {
                    if raw_ts.len > 0 { raw_ts.push(','); }
                    raw_ts.append(part[..]);
                }
                ti += 1;
            }
            var norm_ts: u8[>..] = [];
            w3c_tracestate_normalize(raw_ts[..], norm_ts);
            if norm_ts.len > 0 {
                sagada_req_ext_set(req_h, "sagada.tracestate", norm_ts[..]);
            }
        }
    }
}

fn w3c_apply_after(req_h: u64, resp_h: u64) {
    if req_h == 0 || resp_h == 0 { return; }
    if !sagada_resp_has_header(resp_h, "traceparent") {
        var val: u8[>..] = [];
        if sagada_req_ext_get(req_h, "sagada.traceparent", val) && val.len > 0 {
            sagada_resp_set_header(resp_h, "traceparent", val[..]);
        }
    }
    if !sagada_resp_has_header(resp_h, "tracestate") {
        var val: u8[>..] = [];
        if sagada_req_ext_get(req_h, "sagada.tracestate", val) && val.len > 0 {
            sagada_resp_set_header(resp_h, "tracestate", val[..]);
        }
    }
}

fn obs_json_kv_str(out: u8[>..]&, key: const u8[:], val: const u8[:], first: bool) {
    if !first { out.push(','); }
    out.push('"');
    out.append(key);
    out.append("\":");
    json::format_string(out, val);
}

fn obs_json_kv_i64(out: u8[>..]&, key: const u8[:], val: i64, first: bool) {
    if !first { out.push(','); }
    out.push('"');
    out.append(key);
    out.append("\":");
    json::format_int(out, val);
}

fn trace_emit_json(req_h: u64, resp_h: u64, elapsed_us: i64, sink_h: u64, emit_stderr: bool) {
    if req_h == 0 || resp_h == 0 { return; }

    let ts_ms = sagada_unix_time_ms();
    let status = sagada_resp_status(resp_h);
    let level: const u8[:] = if status >= 500 { "error" } else if status >= 400 { "warn" } else { "info" };

    let proto_ver = sagada_req_proto(req_h);
    let proto: const u8[:] = if proto_ver == 3 { "HTTP/3" } else if proto_ver == 2 { "HTTP/2" } else { "HTTP/1.1" };

    let method = method_name(sagada_req_method(req_h));
    var req_path: u8[>..] = [];
    sagada_req_path(req_h, req_path);
    var mpath: u8[>..] = [];
    sagada_req_matched_path(req_h, mpath);

    let req_bytes = sagada_req_body_len(req_h);
    let resp_bytes = sagada_resp_body_len(resp_h);

    var req_id: u8[>..] = [];
    var tid: u8[>..] = [];
    var sid: u8[>..] = [];
    var psid: u8[>..] = [];
    var tp: u8[>..] = [];
    var ts: u8[>..] = [];
    let _ = sagada_req_ext_get(req_h, "sagada.request_id", req_id);
    let _ = sagada_req_ext_get(req_h, "sagada.trace_id", tid);
    let _ = sagada_req_ext_get(req_h, "sagada.span_id", sid);
    let _ = sagada_req_ext_get(req_h, "sagada.parent_span_id", psid);
    let _ = sagada_req_ext_get(req_h, "sagada.traceparent", tp);
    let _ = sagada_req_ext_get(req_h, "sagada.tracestate", ts);

    var b: u8[>..] = [];
    b.push('{');
    obs_json_kv_i64(b, "ts_unix_ms", ts_ms, true);
    obs_json_kv_str(b, "level", level, false);
    obs_json_kv_str(b, "proto", proto, false);
    obs_json_kv_str(b, "method", method[..], false);
    obs_json_kv_str(b, "path", req_path[..], false);
    obs_json_kv_str(b, "matched_path", mpath[..], false);
    obs_json_kv_i64(b, "status", status, false);
    obs_json_kv_i64(b, "latency_us", if elapsed_us >= 0 { elapsed_us } else { 0 }, false);
    obs_json_kv_i64(b, "req_bytes", req_bytes, false);
    obs_json_kv_i64(b, "resp_bytes", resp_bytes, false);
    if req_id.len > 0 { obs_json_kv_str(b, "request_id", req_id[..], false); }
    if tid.len > 0    { obs_json_kv_str(b, "trace_id", tid[..], false); }
    if sid.len > 0    { obs_json_kv_str(b, "span_id", sid[..], false); }
    if psid.len > 0   { obs_json_kv_str(b, "parent_span_id", psid[..], false); }
    if tp.len > 0     { obs_json_kv_str(b, "traceparent", tp[..], false); }
    if ts.len > 0     { obs_json_kv_str(b, "tracestate", ts[..], false); }
    b.push('}');

    if sink_h != 0 {
        sagada_log_sink_push(sink_h, b[..]);
    }
    if emit_stderr {
        sagada_stderr_writeln(b[..]);
    }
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
// Pure-Goose Prometheus Text Exposition 0.0.4 Export (sagada + baguio)
// ============================================================================

fn obs_append_i64(out: u8[>..]&, v: i64) {
    router_append_i64(out, v);
}

fn obs_append_sec_from_us(out: u8[>..]&, us_in: i64) {
    var us = us_in;
    if us < 0 { us = 0; }
    let secs = us / 1000000;
    let rem  = us % 1000000;
    obs_append_i64(out, secs);
    out.push('.');
    if rem < 100000 { out.push('0'); }
    if rem < 10000  { out.push('0'); }
    if rem < 1000   { out.push('0'); }
    if rem < 100    { out.push('0'); }
    if rem < 10     { out.push('0'); }
    obs_append_i64(out, rem);
}

fn obs_append_sec_from_ns(out: u8[>..]&, ns_in: i64) {
    var ns = ns_in;
    if ns < 0 { ns = 0; }
    obs_append_sec_from_us(out, ns / 1000);
}

fn obs_prom_i64(out: u8[>..]&, name: const u8[:], val: i64) {
    out.append(name);
    out.push(' ');
    obs_append_i64(out, val);
    out.push('\n');
}

fn obs_prom_labeled_i64(out: u8[>..]&, name: const u8[:], labels: const u8[:], val: i64) {
    out.append(name);
    out.push('{');
    out.append(labels);
    out.append("} ");
    obs_append_i64(out, val);
    out.push('\n');
}

fn obs_prom_worker_i64(out: u8[>..]&, name: const u8[:], wid: i64, val: i64) {
    out.append(name);
    out.append("{worker=\"");
    obs_append_i64(out, wid);
    out.append("\"} ");
    obs_append_i64(out, val);
    out.push('\n');
}

fn obs_prom_worker_sec(out: u8[>..]&, name: const u8[:], wid: i64, ns: i64) {
    out.append(name);
    out.append("{worker=\"");
    obs_append_i64(out, wid);
    out.append("\"} ");
    obs_append_sec_from_ns(out, ns);
    out.push('\n');
}

fn obs_sagada_le_label(idx: i64) -> const u8[:] {
    if idx == 0  { return "0.0001"; }
    if idx == 1  { return "0.0005"; }
    if idx == 2  { return "0.001"; }
    if idx == 3  { return "0.0025"; }
    if idx == 4  { return "0.005"; }
    if idx == 5  { return "0.01"; }
    if idx == 6  { return "0.025"; }
    if idx == 7  { return "0.05"; }
    if idx == 8  { return "0.1"; }
    if idx == 9  { return "0.25"; }
    if idx == 10 { return "1"; }
    return "+Inf";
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

fn sagada_metrics_render_prometheus(m_h: u64, out: u8[>..]&) {
    let tot_req  = sagada_metrics_total_requests(m_h);
    let act_conn = sagada_metrics_active_conns(m_h);
    let tot_conn = sagada_metrics_total_conns(m_h);
    let s2xx     = sagada_metrics_status_2xx(m_h);
    let s3xx     = sagada_metrics_status_3xx(m_h);
    let s4xx     = sagada_metrics_status_4xx(m_h);
    let s5xx     = sagada_metrics_status_5xx(m_h);
    let bin      = sagada_metrics_bytes_in(m_h);
    let bout     = sagada_metrics_bytes_out(m_h);
    let ws       = sagada_metrics_ws_upgrades(m_h);
    let sse      = sagada_metrics_sse_streams(m_h);
    let tmo      = sagada_metrics_timeouts(m_h);
    let rl       = sagada_metrics_rate_limited(m_h);
    let bl       = sagada_metrics_body_limit(m_h);
    let h1       = sagada_metrics_http1_requests(m_h);
    let h2       = sagada_metrics_http2_requests(m_h);
    let h3       = sagada_metrics_http3_requests(m_h);
    let wts      = sagada_metrics_wt_sessions(m_h);
    let wtd_in   = sagada_metrics_wt_datagrams_in(m_h);
    let wtd_out  = sagada_metrics_wt_datagrams_out(m_h);
    let r_cr     = sagada_metrics_rufh_created(m_h);
    let r_co     = sagada_metrics_rufh_completed(m_h);
    let r_re     = sagada_metrics_rufh_resumed(m_h);
    let l_cnt    = sagada_metrics_latency_count(m_h);
    let l_sum_us = sagada_metrics_latency_sum_us(m_h);

    out.append("# HELP sagada_http_requests_total Total HTTP requests processed.\n");
    out.append("# TYPE sagada_http_requests_total counter\n");
    obs_prom_i64(out, "sagada_http_requests_total", tot_req);

    out.append("# HELP sagada_http_requests_by_protocol_total HTTP requests partitioned by protocol version.\n");
    out.append("# TYPE sagada_http_requests_by_protocol_total counter\n");
    obs_prom_labeled_i64(out, "sagada_http_requests_by_protocol_total", "protocol=\"http/1.1\"", h1);
    obs_prom_labeled_i64(out, "sagada_http_requests_by_protocol_total", "protocol=\"http/2\"", h2);
    obs_prom_labeled_i64(out, "sagada_http_requests_by_protocol_total", "protocol=\"http/3\"", h3);

    out.append("# HELP sagada_http_responses_total HTTP responses by status class.\n");
    out.append("# TYPE sagada_http_responses_total counter\n");
    obs_prom_labeled_i64(out, "sagada_http_responses_total", "class=\"2xx\"", s2xx);
    obs_prom_labeled_i64(out, "sagada_http_responses_total", "class=\"3xx\"", s3xx);
    obs_prom_labeled_i64(out, "sagada_http_responses_total", "class=\"4xx\"", s4xx);
    obs_prom_labeled_i64(out, "sagada_http_responses_total", "class=\"5xx\"", s5xx);

    out.append("# HELP sagada_connections_active Current active connections.\n");
    out.append("# TYPE sagada_connections_active gauge\n");
    obs_prom_i64(out, "sagada_connections_active", act_conn);

    out.append("# HELP sagada_connections_total Total accepted connections.\n");
    out.append("# TYPE sagada_connections_total counter\n");
    obs_prom_i64(out, "sagada_connections_total", tot_conn);

    out.append("# HELP sagada_bytes_total Total HTTP payload bytes transferred.\n");
    out.append("# TYPE sagada_bytes_total counter\n");
    obs_prom_labeled_i64(out, "sagada_bytes_total", "direction=\"in\"", bin);
    obs_prom_labeled_i64(out, "sagada_bytes_total", "direction=\"out\"", bout);

    out.append("# HELP sagada_websocket_upgrades_total Total WebSocket upgrades.\n");
    out.append("# TYPE sagada_websocket_upgrades_total counter\n");
    obs_prom_i64(out, "sagada_websocket_upgrades_total", ws);

    out.append("# HELP sagada_sse_streams_total Total SSE streams started.\n");
    out.append("# TYPE sagada_sse_streams_total counter\n");
    obs_prom_i64(out, "sagada_sse_streams_total", sse);

    out.append("# HELP sagada_webtransport_sessions_total Total accepted WebTransport sessions.\n");
    out.append("# TYPE sagada_webtransport_sessions_total counter\n");
    obs_prom_i64(out, "sagada_webtransport_sessions_total", wts);

    out.append("# HELP sagada_webtransport_datagrams_total Total WebTransport RFC 9297 datagrams.\n");
    out.append("# TYPE sagada_webtransport_datagrams_total counter\n");
    obs_prom_labeled_i64(out, "sagada_webtransport_datagrams_total", "direction=\"in\"", wtd_in);
    obs_prom_labeled_i64(out, "sagada_webtransport_datagrams_total", "direction=\"out\"", wtd_out);

    out.append("# HELP sagada_rufh_uploads_total Total RUFH resumable upload lifecycle events.\n");
    out.append("# TYPE sagada_rufh_uploads_total counter\n");
    obs_prom_labeled_i64(out, "sagada_rufh_uploads_total", "event=\"created\"", r_cr);
    obs_prom_labeled_i64(out, "sagada_rufh_uploads_total", "event=\"completed\"", r_co);
    obs_prom_labeled_i64(out, "sagada_rufh_uploads_total", "event=\"resumed\"", r_re);

    out.append("# HELP sagada_rejections_total Total middleware/limit rejections.\n");
    out.append("# TYPE sagada_rejections_total counter\n");
    obs_prom_labeled_i64(out, "sagada_rejections_total", "reason=\"timeout\"", tmo);
    obs_prom_labeled_i64(out, "sagada_rejections_total", "reason=\"rate_limit\"", rl);
    obs_prom_labeled_i64(out, "sagada_rejections_total", "reason=\"body_limit\"", bl);

    out.append("# HELP sagada_http_request_duration_seconds HTTP request duration histogram.\n");
    out.append("# TYPE sagada_http_request_duration_seconds histogram\n");
    for bi in 11 {
        out.append("sagada_http_request_duration_seconds_bucket{le=\"");
        out.append(obs_sagada_le_label(bi));
        out.append("\"} ");
        obs_append_i64(out, sagada_metrics_latency_bucket(m_h, bi));
        out.push('\n');
    }
    obs_prom_labeled_i64(out, "sagada_http_request_duration_seconds_bucket", "le=\"+Inf\"", l_cnt);
    out.append("sagada_http_request_duration_seconds_sum ");
    obs_append_sec_from_us(out, l_sum_us);
    out.push('\n');
    obs_prom_i64(out, "sagada_http_request_duration_seconds_count", l_cnt);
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
    out.push('\n');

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

    out.append("# HELP baguio_worker_poll_duration_seconds Worker task poll duration histogram.\n");
    out.append("# TYPE baguio_worker_poll_duration_seconds histogram\n");
    var cum: i64 = 0;
    for bi in 11 {
        cum += baguio::hist_bucket_count(h, bi);
        out.append("baguio_worker_poll_duration_seconds_bucket{le=\"");
        out.append(obs_baguio_le_label(bi));
        out.append("\"} ");
        obs_append_i64(out, cum);
        out.push('\n');
    }
    cum += baguio::hist_bucket_count(h, 11);
    let inf_val = if h.total_samples > cum { h.total_samples } else { cum };
    out.append("baguio_worker_poll_duration_seconds_bucket{le=\"+Inf\"} ");
    obs_append_i64(out, inf_val);
    out.push('\n');
    out.append("baguio_worker_poll_duration_seconds_sum ");
    obs_append_sec_from_ns(out, h.total_ns);
    out.push('\n');
    obs_prom_i64(out, "baguio_worker_poll_duration_seconds_count", h.total_samples);

    out.append("# HELP baguio_worker_poll_duration_quantile_seconds Worker poll duration quantiles.\n");
    out.append("# TYPE baguio_worker_poll_duration_quantile_seconds gauge\n");
    out.append("baguio_worker_poll_duration_quantile_seconds{quantile=\"0.5\"} ");
    obs_append_sec_from_ns(out, h.p50_ns);
    out.push('\n');
    out.append("baguio_worker_poll_duration_quantile_seconds{quantile=\"0.95\"} ");
    obs_append_sec_from_ns(out, h.p95_ns);
    out.push('\n');
    out.append("baguio_worker_poll_duration_quantile_seconds{quantile=\"0.99\"} ");
    obs_append_sec_from_ns(out, h.p99_ns);
    out.push('\n');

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
