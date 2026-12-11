// sagada/state.goose — Thread-safe StateStore (axum::extract::State),
// Token-Bucket RateLimiter, lock-free ServerMetrics, and cross-yield BufBag.
namespace sagada;

import baguio from "../baguio";

import std;
import .http;

// ============================================================================
// Native FFI Declarations (src/sagada_state.c)
// ============================================================================

extern fn sagada_state_create() -> u64;
extern fn sagada_state_destroy(state_h: u64);
extern fn sagada_state_set_str(state_h: u64, key: const u8[:], val: const u8[:]);
extern fn sagada_state_get_str(state_h: u64, key: const u8[:], out: u8[>..]&) -> bool;
extern fn sagada_state_remove_str(state_h: u64, key: const u8[:]) -> bool;
extern fn sagada_state_contains_str(state_h: u64, key: const u8[:]) -> bool;
extern fn sagada_state_str_count(state_h: u64) -> i64;
extern fn sagada_state_str_keys(state_h: u64, out: u8[>..]&);
extern fn sagada_state_set_i64(state_h: u64, key: const u8[:], val: i64);
extern fn sagada_state_get_i64(state_h: u64, key: const u8[:], val_out: i64&) -> bool;
extern fn sagada_state_incr(state_h: u64, key: const u8[:], delta: i64) -> i64;
extern fn sagada_state_set_handle(state_h: u64, key: const u8[:], handle: u64);
extern fn sagada_state_get_handle(state_h: u64, key: const u8[:], handle_out: u64&) -> bool;

extern fn sagada_limiter_create(capacity: i64, refill_per_sec: i64) -> u64;
extern fn sagada_limiter_destroy(lim_h: u64);
extern fn sagada_limiter_try_acquire(lim_h: u64, tokens: i64) -> bool;
extern fn sagada_limiter_retry_after_secs(lim_h: u64) -> i64;

extern fn sagada_metrics_create() -> u64;
extern fn sagada_metrics_destroy(m_h: u64);
extern fn sagada_metrics_on_conn_open(m_h: u64);
extern fn sagada_metrics_on_conn_close(m_h: u64);
extern fn sagada_metrics_on_request(m_h: u64, status: i64, bytes_in: i64, bytes_out: i64);
extern fn sagada_metrics_on_ws_upgrade(m_h: u64);
extern fn sagada_metrics_on_sse_start(m_h: u64);
extern fn sagada_metrics_on_timeout(m_h: u64);
extern fn sagada_metrics_on_rate_limited(m_h: u64);
extern fn sagada_metrics_on_body_limit(m_h: u64);
extern fn sagada_metrics_on_request_proto(m_h: u64, proto_ver: i64, status: i64, bytes_in: i64, bytes_out: i64, duration_us: i64);
extern fn sagada_metrics_observe_duration_us(m_h: u64, duration_us: i64);
extern fn sagada_metrics_on_wt_session(m_h: u64);
extern fn sagada_metrics_on_wt_datagram(m_h: u64, is_tx: bool);
extern fn sagada_metrics_on_rufh_event(m_h: u64, kind: i64);

extern fn sagada_metrics_total_requests(m_h: u64) -> i64;
extern fn sagada_metrics_active_conns(m_h: u64) -> i64;
extern fn sagada_metrics_total_conns(m_h: u64) -> i64;
extern fn sagada_metrics_status_2xx(m_h: u64) -> i64;
extern fn sagada_metrics_status_3xx(m_h: u64) -> i64;
extern fn sagada_metrics_status_4xx(m_h: u64) -> i64;
extern fn sagada_metrics_status_5xx(m_h: u64) -> i64;
extern fn sagada_metrics_bytes_in(m_h: u64) -> i64;
extern fn sagada_metrics_bytes_out(m_h: u64) -> i64;
extern fn sagada_metrics_ws_upgrades(m_h: u64) -> i64;
extern fn sagada_metrics_sse_streams(m_h: u64) -> i64;
extern fn sagada_metrics_timeouts(m_h: u64) -> i64;
extern fn sagada_metrics_rate_limited(m_h: u64) -> i64;
extern fn sagada_metrics_body_limit(m_h: u64) -> i64;
extern fn sagada_metrics_http1_requests(m_h: u64) -> i64;
extern fn sagada_metrics_http2_requests(m_h: u64) -> i64;
extern fn sagada_metrics_http3_requests(m_h: u64) -> i64;
extern fn sagada_metrics_wt_sessions(m_h: u64) -> i64;
extern fn sagada_metrics_wt_datagrams_in(m_h: u64) -> i64;
extern fn sagada_metrics_wt_datagrams_out(m_h: u64) -> i64;
extern fn sagada_metrics_rufh_created(m_h: u64) -> i64;
extern fn sagada_metrics_rufh_completed(m_h: u64) -> i64;
extern fn sagada_metrics_rufh_resumed(m_h: u64) -> i64;
extern fn sagada_metrics_latency_count(m_h: u64) -> i64;
extern fn sagada_metrics_latency_sum_us(m_h: u64) -> i64;
extern fn sagada_metrics_latency_bucket(m_h: u64, idx: i64) -> i64;

extern fn sagada_monotonic_ns() -> i64;
extern fn sagada_next_request_id(out: u8[>..]&);

extern fn sagada_bufbag_create(num_bufs: i64, num_ints: i64) -> u64;
extern fn sagada_bufbag_destroy(bag_h: u64);
extern fn sagada_bufbag_clear(bag_h: u64, idx: i64);
extern fn sagada_bufbag_len(bag_h: u64, idx: i64) -> i64;
extern fn sagada_bufbag_append(bag_h: u64, idx: i64, data: const u8[:]) -> bool;
extern fn sagada_bufbag_set(bag_h: u64, idx: i64, data: const u8[:]) -> bool;
extern fn sagada_bufbag_consume(bag_h: u64, idx: i64, n: i64);
extern fn sagada_bufbag_read(bag_h: u64, idx: i64, out: u8[>..]&);
extern fn sagada_bufbag_peek_byte(bag_h: u64, idx: i64, rel_off: i64) -> i64;
extern fn sagada_bufbag_read_range(bag_h: u64, idx: i64, rel_off: i64, len: i64, out: u8[>..]&) -> bool;
extern fn sagada_bufbag_get_i64(bag_h: u64, idx: i64) -> i64;
extern fn sagada_bufbag_set_i64(bag_h: u64, idx: i64, val: i64);

// ============================================================================
// StateStore API (Safe across all baguio worker threads)
// ============================================================================

fn state_new() -> StateStore {
    return StateStore { handle: sagada_state_create() };
}

fn state_destroy(s: StateStore) {
    if s.handle != 0 { sagada_state_destroy(s.handle); }
}

fn state_set(s: StateStore, key: const u8[:], val: const u8[:]) {
    sagada_state_set_str(s.handle, key, val);
}

fn state_get(s: StateStore, key: const u8[:]) -> u8[>..], bool {
    var out: u8[>..] = [];
    let ok = sagada_state_get_str(s.handle, key, out);
    return out, ok;
}

fn state_remove(s: StateStore, key: const u8[:]) -> bool {
    return sagada_state_remove_str(s.handle, key);
}

fn state_contains(s: StateStore, key: const u8[:]) -> bool {
    return sagada_state_contains_str(s.handle, key);
}

fn state_len(s: StateStore) -> i64 {
    return sagada_state_str_count(s.handle);
}

fn state_keys(s: StateStore) -> u8[>..] {
    var out: u8[>..] = [];
    sagada_state_str_keys(s.handle, out);
    return out;
}

fn state_set_i64(s: StateStore, key: const u8[:], val: i64) {
    sagada_state_set_i64(s.handle, key, val);
}

fn state_get_i64(s: StateStore, key: const u8[:]) -> i64, bool {
    var v: i64 = 0;
    let ok = sagada_state_get_i64(s.handle, key, v);
    return v, ok;
}

fn state_incr(s: StateStore, key: const u8[:], delta: i64) -> i64 {
    return sagada_state_incr(s.handle, key, delta);
}

fn state_incr(s: StateStore, key: const u8[:]) -> i64 {
    return sagada_state_incr(s.handle, key, 1);
}

fn state_set_handle(s: StateStore, key: const u8[:], h: u64) {
    sagada_state_set_handle(s.handle, key, h);
}

fn state_get_handle(s: StateStore, key: const u8[:]) -> u64, bool {
    var h: u64 = 0;
    let ok = sagada_state_get_handle(s.handle, key, h);
    return h, ok;
}

// `u8[>..]` convenience overloads (eliminates `[..]` boilerplate at call sites)
fn state_set(s: StateStore, key: const u8[>..], val: const u8[:])      { sagada_state_set_str(s.handle, key[..], val); }
fn state_set(s: StateStore, key: const u8[:], val: const u8[>..])      { sagada_state_set_str(s.handle, key, val[..]); }
fn state_set(s: StateStore, key: const u8[>..], val: const u8[>..])    { sagada_state_set_str(s.handle, key[..], val[..]); }
fn state_get(s: StateStore, key: const u8[>..]) -> u8[>..], bool       { return state_get(s, key[..]); }
fn state_remove(s: StateStore, key: const u8[>..]) -> bool             { return sagada_state_remove_str(s.handle, key[..]); }
fn state_contains(s: StateStore, key: const u8[>..]) -> bool           { return sagada_state_contains_str(s.handle, key[..]); }
fn state_set_i64(s: StateStore, key: const u8[>..], val: i64)          { sagada_state_set_i64(s.handle, key[..], val); }
fn state_get_i64(s: StateStore, key: const u8[>..]) -> i64, bool       { return state_get_i64(s, key[..]); }
fn state_incr(s: StateStore, key: const u8[>..], delta: i64) -> i64    { return sagada_state_incr(s.handle, key[..], delta); }
fn state_incr(s: StateStore, key: const u8[>..]) -> i64                { return sagada_state_incr(s.handle, key[..], 1); }
fn state_set_handle(s: StateStore, key: const u8[>..], h: u64)         { sagada_state_set_handle(s.handle, key[..], h); }
fn state_get_handle(s: StateStore, key: const u8[>..]) -> u64, bool    { return state_get_handle(s, key[..]); }

// ============================================================================
// Token-Bucket RateLimiter API
// ============================================================================

fn rate_limiter_new(capacity: i64, refill_per_sec: i64) -> RateLimiter {
    return RateLimiter { handle: sagada_limiter_create(capacity, refill_per_sec) };
}

fn rate_limiter_destroy(l: RateLimiter) {
    if l.handle != 0 { sagada_limiter_destroy(l.handle); }
}

fn rate_limiter_try_acquire(l: RateLimiter, tokens: i64) -> bool {
    return sagada_limiter_try_acquire(l.handle, tokens);
}

// ============================================================================
// ServerMetrics API
// ============================================================================

struct MetricsSnapshot {
    total_requests: i64 = 0,
    active_conns: i64 = 0,
    total_conns: i64 = 0,
    status_2xx: i64 = 0,
    status_3xx: i64 = 0,
    status_4xx: i64 = 0,
    status_5xx: i64 = 0,
    bytes_in: i64 = 0,
    bytes_out: i64 = 0,
    ws_upgrades: i64 = 0,
    sse_streams: i64 = 0,
    timeouts: i64 = 0,
    rate_limited: i64 = 0,
    body_limit: i64 = 0,
    http1_requests: i64 = 0,
    http2_requests: i64 = 0,
    http3_requests: i64 = 0,
    wt_sessions: i64 = 0,
    wt_datagrams_in: i64 = 0,
    wt_datagrams_out: i64 = 0,
    rufh_created: i64 = 0,
    rufh_completed: i64 = 0,
    rufh_resumed: i64 = 0,
    latency_count: i64 = 0,
    latency_sum_us: i64 = 0,
}

fn metrics_new() -> ServerMetrics {
    return ServerMetrics { handle: sagada_metrics_create() };
}

fn metrics_destroy(m: ServerMetrics) {
    if m.handle != 0 { sagada_metrics_destroy(m.handle); }
}

fn metrics_snapshot(m: ServerMetrics) -> MetricsSnapshot {
    return MetricsSnapshot {
        total_requests: sagada_metrics_total_requests(m.handle),
        active_conns:   sagada_metrics_active_conns(m.handle),
        total_conns:    sagada_metrics_total_conns(m.handle),
        status_2xx:     sagada_metrics_status_2xx(m.handle),
        status_3xx:     sagada_metrics_status_3xx(m.handle),
        status_4xx:     sagada_metrics_status_4xx(m.handle),
        status_5xx:     sagada_metrics_status_5xx(m.handle),
        bytes_in:       sagada_metrics_bytes_in(m.handle),
        bytes_out:      sagada_metrics_bytes_out(m.handle),
        ws_upgrades:    sagada_metrics_ws_upgrades(m.handle),
        sse_streams:    sagada_metrics_sse_streams(m.handle),
        timeouts:         sagada_metrics_timeouts(m.handle),
        rate_limited:     sagada_metrics_rate_limited(m.handle),
        body_limit:       sagada_metrics_body_limit(m.handle),
        http1_requests:   sagada_metrics_http1_requests(m.handle),
        http2_requests:   sagada_metrics_http2_requests(m.handle),
        http3_requests:   sagada_metrics_http3_requests(m.handle),
        wt_sessions:      sagada_metrics_wt_sessions(m.handle),
        wt_datagrams_in:  sagada_metrics_wt_datagrams_in(m.handle),
        wt_datagrams_out: sagada_metrics_wt_datagrams_out(m.handle),
        rufh_created:     sagada_metrics_rufh_created(m.handle),
        rufh_completed:   sagada_metrics_rufh_completed(m.handle),
        rufh_resumed:     sagada_metrics_rufh_resumed(m.handle),
        latency_count:    sagada_metrics_latency_count(m.handle),
        latency_sum_us:   sagada_metrics_latency_sum_us(m.handle),
    };
}
