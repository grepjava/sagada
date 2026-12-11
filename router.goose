// sagada/router.goose — Matchit-inspired Radix-Tree Router & Tower-style Layer registration.
// Supports static routes, :param / {param}, *wildcard / {*wildcard}, nest, merge,
// fallback, automatic 405+Allow & HEAD, shared StateStore, and global/per-route layers.
namespace sagada;

import std;
import baguio from "../baguio";
import .http;
import .state;

// ============================================================================
// Route Match & Layer Kind Constants
// ============================================================================

const MATCH_OK: i64        = 0;
const MATCH_NOT_FOUND: i64 = 1;
const MATCH_METHOD_NA: i64 = 2;

const LAYER_CUSTOM: i64         = 1;
const LAYER_REQUEST_ID: i64     = 2;
const LAYER_TRACE: i64          = 3;
const LAYER_CORS: i64           = 4;
const LAYER_BODY_LIMIT: i64     = 5;
const LAYER_TIMEOUT: i64        = 6;
const LAYER_CONCURRENCY: i64    = 7;
const LAYER_RATE_LIMIT: i64     = 8;
const LAYER_SET_HEADER: i64     = 9;
const LAYER_NORMALIZE_PATH: i64 = 10;
const LAYER_COMPRESSION: i64    = 11;
const LAYER_TRACE_CONTEXT: i64  = 12;
const LAYER_TRACE_JSON: i64     = 13;

// ============================================================================
// Native FFI Declarations (src/sagada_router.c)
// ============================================================================

extern fn sagada_router_create() -> u64;
extern fn sagada_router_destroy(router_h: u64);
extern fn sagada_router_add(router_h: u64, method: i64, pattern: const u8[:], handler_id: i64) -> i64;
extern fn sagada_router_set_fallback(router_h: u64, handler_id: i64);
extern fn sagada_router_set_method_not_allowed(router_h: u64, handler_id: i64);
extern fn sagada_router_nest(router_h: u64, prefix: const u8[:], sub_router_h: u64) -> bool;
extern fn sagada_router_merge(router_h: u64, other_router_h: u64) -> bool;
extern fn sagada_router_set_state(router_h: u64, state_h: u64);
extern fn sagada_router_state(router_h: u64) -> u64;

extern fn sagada_router_add_custom_layer(router_h: u64, route_id: i64, mw_id: i64);
extern fn sagada_router_add_custom_layer_data(router_h: u64, route_id: i64, mw_id: i64, data: const u8[:]);
extern fn sagada_router_add_request_id_layer(router_h: u64, route_id: i64, header_name: const u8[:]);
extern fn sagada_router_add_trace_layer(router_h: u64, route_id: i64, enabled: bool);
extern fn sagada_router_add_cors_layer(router_h: u64, route_id: i64,
                                       allow_origin: const u8[:],
                                       allow_methods: const u8[:],
                                       allow_headers: const u8[:],
                                       expose_headers: const u8[:],
                                       allow_credentials: bool,
                                       max_age_secs: i64);
extern fn sagada_router_add_body_limit_layer(router_h: u64, route_id: i64, max_bytes: i64);
extern fn sagada_router_add_timeout_layer(router_h: u64, route_id: i64, timeout_ms: i64);
extern fn sagada_router_add_concurrency_layer(router_h: u64, route_id: i64, sem_handle: u64);
extern fn sagada_router_add_rate_limit_layer(router_h: u64, route_id: i64, limiter_handle: u64);
extern fn sagada_router_add_set_header_layer(router_h: u64, route_id: i64,
                                             key: const u8[:], val: const u8[:],
                                             only_if_missing: bool);
extern fn sagada_router_add_normalize_path_layer(router_h: u64, route_id: i64);
extern fn sagada_router_add_compression_layer(router_h: u64, route_id: i64, min_bytes: i64);

extern fn sagada_router_max_body_bytes(router_h: u64, route_id: i64, default_limit: i64) -> i64;
extern fn sagada_router_timeout_ms(router_h: u64, route_id: i64, default_timeout_ms: i64) -> i64;
extern fn sagada_router_concurrency_sem(router_h: u64, route_id: i64) -> u64;
extern fn sagada_router_has_normalize_path(router_h: u64) -> bool;
extern fn sagada_router_route_count(router_h: u64) -> i64;

extern fn sagada_router_match(router_h: u64, req_h: u64,
                              handler_id_out: i64&, route_id_out: i64&,
                              allow_mask_out: i64&, head_fallback_out: bool&) -> i64;

extern fn sagada_router_layer_count(router_h: u64, route_id: i64) -> i64;
extern fn sagada_router_layer_snapshot(router_h: u64, route_id: i64, idx: i64,
                                       i64_out: i64&, u64_out: u64&, bool_out: bool&,
                                       s1_out: u8[>..]&, s2_out: u8[>..]&, s3_out: u8[>..]&, s4_out: u8[>..]&)-> i64;

fn sagada_format_allow_header(allow_mask: i64, out: u8[>..]&) {
    let order: i64[9] = [
        METHOD_GET, METHOD_HEAD, METHOD_POST, METHOD_PUT, METHOD_PATCH,
        METHOD_DELETE, METHOD_OPTIONS, METHOD_TRACE, METHOD_CONNECT
    ];
    let start = out.len;
    var i: i64 = 0;
    while i < 9 {
        let m = order[i];
        if (allow_mask & ((1 as i64) << m)) != 0 {
            if out.len > start { out.append(", "); }
            let mn = method_name(m);
            out.append(mn[..]);
        }
        i += 1;
    }
}

// ============================================================================
// Router Construction & Route Registration
// ============================================================================

fn router_new() -> Router {
    return Router { handle: sagada_router_create() };
}

fn router_destroy(r: Router) {
    if r.handle != 0 { sagada_router_destroy(r.handle); }
}

fn route(r: Router, method: i64, pattern: const u8[:], handler_id: i64) -> i64 {
    return sagada_router_add(r.handle, method, pattern, handler_id);
}

fn get(r: Router, pattern: const u8[:], handler_id: i64) -> i64     { return route(r, METHOD_GET, pattern, handler_id); }
fn post(r: Router, pattern: const u8[:], handler_id: i64) -> i64    { return route(r, METHOD_POST, pattern, handler_id); }
fn put(r: Router, pattern: const u8[:], handler_id: i64) -> i64     { return route(r, METHOD_PUT, pattern, handler_id); }
fn patch(r: Router, pattern: const u8[:], handler_id: i64) -> i64   { return route(r, METHOD_PATCH, pattern, handler_id); }
fn delete(r: Router, pattern: const u8[:], handler_id: i64) -> i64  { return route(r, METHOD_DELETE, pattern, handler_id); }
fn head(r: Router, pattern: const u8[:], handler_id: i64) -> i64    { return route(r, METHOD_HEAD, pattern, handler_id); }
fn options(r: Router, pattern: const u8[:], handler_id: i64) -> i64 { return route(r, METHOD_OPTIONS, pattern, handler_id); }
fn any(r: Router, pattern: const u8[:], handler_id: i64) -> i64     { return route(r, METHOD_ANY, pattern, handler_id); }

fn nest(r: Router, prefix: const u8[:], sub: Router) -> bool {
    return sagada_router_nest(r.handle, prefix, sub.handle);
}

fn nest(r: Router, prefix: const u8[>..], sub: Router) -> bool {
    return sagada_router_nest(r.handle, prefix[..], sub.handle);
}

// Nest `sub` under `prefix` and automatically destroy the consumed child router.
fn nest_owned(r: Router, prefix: const u8[:], sub: Router) -> bool {
    let ok = sagada_router_nest(r.handle, prefix, sub.handle);
    if sub.handle != 0 && sub.handle != r.handle {
        router_destroy(sub);
    }
    return ok;
}

fn nest_owned(r: Router, prefix: const u8[>..], sub: Router) -> bool {
    return nest_owned(r, prefix[..], sub);
}

fn merge(r: Router, other: Router) -> bool {
    return sagada_router_merge(r.handle, other.handle);
}

// Merge `other` into `r` and automatically destroy the consumed router.
fn merge_owned(r: Router, other: Router) -> bool {
    let ok = sagada_router_merge(r.handle, other.handle);
    if other.handle != 0 && other.handle != r.handle {
        router_destroy(other);
    }
    return ok;
}

// `u8[>..]` convenience overloads for dynamic route patterns & layer values
fn route(r: Router, method: i64, pattern: const u8[>..], handler_id: i64) -> i64 { return route(r, method, pattern[..], handler_id); }
fn get(r: Router, pattern: const u8[>..], handler_id: i64) -> i64     { return route(r, METHOD_GET, pattern[..], handler_id); }
fn post(r: Router, pattern: const u8[>..], handler_id: i64) -> i64    { return route(r, METHOD_POST, pattern[..], handler_id); }
fn put(r: Router, pattern: const u8[>..], handler_id: i64) -> i64     { return route(r, METHOD_PUT, pattern[..], handler_id); }
fn patch(r: Router, pattern: const u8[>..], handler_id: i64) -> i64   { return route(r, METHOD_PATCH, pattern[..], handler_id); }
fn delete(r: Router, pattern: const u8[>..], handler_id: i64) -> i64  { return route(r, METHOD_DELETE, pattern[..], handler_id); }
fn head(r: Router, pattern: const u8[>..], handler_id: i64) -> i64    { return route(r, METHOD_HEAD, pattern[..], handler_id); }
fn options(r: Router, pattern: const u8[>..], handler_id: i64) -> i64 { return route(r, METHOD_OPTIONS, pattern[..], handler_id); }
fn any(r: Router, pattern: const u8[>..], handler_id: i64) -> i64     { return route(r, METHOD_ANY, pattern[..], handler_id); }

fn fallback(r: Router, handler_id: i64) {
    sagada_router_set_fallback(r.handle, handler_id);
}

fn method_not_allowed(r: Router, handler_id: i64) {
    sagada_router_set_method_not_allowed(r.handle, handler_id);
}

fn with_state(r: Router, s: StateStore) {
    sagada_router_set_state(r.handle, s.handle);
}

fn router_state(r: Router) -> StateStore {
    return StateStore { handle: sagada_router_state(r.handle) };
}

fn route_count(r: Router) -> i64 {
    return sagada_router_route_count(r.handle);
}

// ============================================================================
// Router-Wide Layers (`Router::layer`) & Per-Route Layers (`Router::route_layer`)
// ============================================================================

fn layer_middleware(r: Router, mw_id: i64) {
    sagada_router_add_custom_layer(r.handle, 0, mw_id);
}
fn route_layer_middleware(r: Router, route_id: i64, mw_id: i64) {
    sagada_router_add_custom_layer(r.handle, route_id, mw_id);
}

fn layer_request_id(r: Router) {
    sagada_router_add_request_id_layer(r.handle, 0, "X-Request-Id");
}
fn layer_request_id(r: Router, header_name: const u8[:]) {
    sagada_router_add_request_id_layer(r.handle, 0, header_name);
}

fn layer_trace(r: Router) {
    sagada_router_add_trace_layer(r.handle, 0, true);
}
fn layer_trace(r: Router, enabled: bool) {
    sagada_router_add_trace_layer(r.handle, 0, enabled);
}

fn layer_cors_permissive(r: Router) {
    sagada_router_add_cors_layer(
        r.handle, 0,
        "*",
        "GET, POST, PUT, PATCH, DELETE, HEAD, OPTIONS",
        "Content-Type, Authorization, X-Request-Id",
        "",
        false,
        3600
    );
}

fn layer_cors(r: Router, allow_origin: const u8[:], allow_methods: const u8[:],
              allow_headers: const u8[:], expose_headers: const u8[:],
              allow_credentials: bool, max_age_secs: i64) {
    sagada_router_add_cors_layer(
        r.handle, 0,
        allow_origin, allow_methods, allow_headers, expose_headers,
        allow_credentials, max_age_secs
    );
}

fn layer_body_limit(r: Router, max_bytes: i64) {
    sagada_router_add_body_limit_layer(r.handle, 0, max_bytes);
}
fn route_layer_body_limit(r: Router, route_id: i64, max_bytes: i64) {
    sagada_router_add_body_limit_layer(r.handle, route_id, max_bytes);
}

fn layer_timeout_ms(r: Router, timeout_ms: i64) {
    sagada_router_add_timeout_layer(r.handle, 0, timeout_ms);
}
fn route_layer_timeout_ms(r: Router, route_id: i64, timeout_ms: i64) {
    sagada_router_add_timeout_layer(r.handle, route_id, timeout_ms);
}

fn layer_concurrency_limit(r: Router, sem: baguio::Semaphore) {
    sagada_router_add_concurrency_layer(r.handle, 0, sem.handle);
}
fn route_layer_concurrency_limit(r: Router, route_id: i64, sem: baguio::Semaphore) {
    sagada_router_add_concurrency_layer(r.handle, route_id, sem.handle);
}

fn layer_rate_limit(r: Router, lim: RateLimiter) {
    sagada_router_add_rate_limit_layer(r.handle, 0, lim.handle);
}
fn route_layer_rate_limit(r: Router, route_id: i64, lim: RateLimiter) {
    sagada_router_add_rate_limit_layer(r.handle, route_id, lim.handle);
}

fn layer_set_header(r: Router, key: const u8[:], val: const u8[:]) {
    sagada_router_add_set_header_layer(r.handle, 0, key, val, false);
}
fn layer_set_header(r: Router, key: const u8[:], val: const u8[>..]) {
    sagada_router_add_set_header_layer(r.handle, 0, key, val[..], false);
}
fn layer_set_header_if_missing(r: Router, key: const u8[:], val: const u8[:]) {
    sagada_router_add_set_header_layer(r.handle, 0, key, val, true);
}
fn layer_set_header_if_missing(r: Router, key: const u8[:], val: const u8[>..]) {
    sagada_router_add_set_header_layer(r.handle, 0, key, val[..], true);
}
fn route_layer_set_header(r: Router, route_id: i64, key: const u8[:], val: const u8[:]) {
    sagada_router_add_set_header_layer(r.handle, route_id, key, val, false);
}
fn route_layer_set_header(r: Router, route_id: i64, key: const u8[:], val: const u8[>..]) {
    sagada_router_add_set_header_layer(r.handle, route_id, key, val[..], false);
}

fn layer_normalize_path(r: Router) {
    sagada_router_add_normalize_path_layer(r.handle, 0);
}

fn layer_compression(r: Router) {
    sagada_router_add_compression_layer(r.handle, 0, 256);
}
fn layer_compression_min_bytes(r: Router, min_bytes: i64) {
    sagada_router_add_compression_layer(r.handle, 0, min_bytes);
}
fn route_layer_compression(r: Router, route_id: i64) {
    sagada_router_add_compression_layer(r.handle, route_id, 256);
}
fn route_layer_compression_min_bytes(r: Router, route_id: i64, min_bytes: i64) {
    sagada_router_add_compression_layer(r.handle, route_id, min_bytes);
}

fn router_append_i64(out: u8[>..]&, v: i64) {
    if v == 0 { out.append("0"); return; }
    var x = v;
    if x < 0 { out.append("-"); x = -x; }
    var rev: u8[>..] = [];
    while x > 0 {
        let d: u8 = ((x % 10) + 48) as u8;
        rev.push(d);
        x /= 10;
    }
    var i = rev.len - 1;
    while i >= 0 {
        out.push(rev[i]);
        i -= 1;
    }
}

// Advertise HTTP/3 (QUIC) via `Alt-Svc: h3=":<port>"; ma=<max_age_secs>` (RFC 7838 / 9114).
fn layer_alt_svc(r: Router, port: i64, max_age_secs: i64) {
    var val: u8[>..] = [];
    val.append("h3=\":");
    router_append_i64(val, port);
    val.append("\"; ma=");
    router_append_i64(val, max_age_secs);
    sagada_router_add_set_header_layer(r.handle, 0, "Alt-Svc", val[..], false);
}
