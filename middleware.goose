// sagada/middleware.goose — Pure-Goose onion-model middleware pipeline & request dispatch.
// Executes outer layers -> inner layers -> handler -> inner layers -> outer layers,
// matching Tower / Axum semantics for sync, async, HTTP/2, TLS, and HTTP/3 servers.
namespace sagada;

import baguio from "../baguio";

import std;
import .http;
import .state;
import .response;
import .router;
import .compression;
import .observability;

// Default no-op middleware function (used when no custom user middleware is provided).
fn no_middleware(ctx: Context, mw_id: i64, phase: i64, res: Response) -> Response {
    let _ = ctx;
    let _ = mw_id;
    if phase == MW_BEFORE { return mw_continue(); }
    return res;
}

// Merge a token into the response `Vary` header(s) without duplicating existing tokens.
fn mw_append_vary(resp_h: u64, token: const u8[:]) {
    http_resp_append_vary(resp_h, token);
}

fn mw_cors_is_wildcard(allow_origin_cfg: const u8[:]) -> bool {
    var s: i64 = 0;
    var e = allow_origin_cfg.len;
    while s < e && (allow_origin_cfg[s] == ' ' || allow_origin_cfg[s] == '\t') { s += 1; }
    while e > s && (allow_origin_cfg[e - 1] == ' ' || allow_origin_cfg[e - 1] == '\t') { e -= 1; }
    return (e - s) == 1 && allow_origin_cfg[s] == '*';
}

// Evaluate CORS origin matching against layer config (s1 = allow_origin).
// Supports "*" wildcard, a single origin ("https://app.example"), or a
// comma-separated origin allowlist ("https://a.example, https://b.example").
// Per Fetch/CORS security rules, wildcard "*" NEVER reflects an arbitrary Origin
// and NEVER pairs with `Access-Control-Allow-Credentials: true`.
fn mw_cors_origin_allowed(allow_origin_cfg: const u8[:],
                          has_origin: bool, origin: const u8[:],
                          out_origin: u8[>..]&) -> bool {
    out_origin.resize(0);
    if mw_cors_is_wildcard(allow_origin_cfg) {
        out_origin.push('*');
        return true;
    }
    if !has_origin || origin.len <= 0 { return false; }
    var p: i64 = 0;
    while p < allow_origin_cfg.len {
        let start = p;
        while p < allow_origin_cfg.len && allow_origin_cfg[p] != ',' { p += 1; }
        var a = start;
        var b = p;
        while a < b && (allow_origin_cfg[a] == ' ' || allow_origin_cfg[a] == '\t') { a += 1; }
        while b > a && (allow_origin_cfg[b - 1] == ' ' || allow_origin_cfg[b - 1] == '\t') { b -= 1; }
        if b > a && !((b - a) == 1 && allow_origin_cfg[a] == '*') {
            if allow_origin_cfg[a..b] == origin {
                out_origin.append(origin);
                return true;
            }
        }
        if p < allow_origin_cfg.len && allow_origin_cfg[p] == ',' { p += 1; }
    }
    return false;
}

// Execute a single built-in layer in BEFORE phase using a single-lock snapshot.
// Returns Response with handle != 0 to short-circuit.
fn mw_run_builtin_before(ctx: Context, kind: i64,
                         p_i64: i64, p_u64: u64, p_bool: bool,
                         s1: const u8[:], s2: const u8[:], s3: const u8[:]) -> Response {
    let req_h = ctx.req.handle;
    let metrics_h = ctx.metrics.handle;

    if kind == LAYER_REQUEST_ID {
        let hdr_name: const u8[:] = if s1.len > 0 { s1 } else { "X-Request-Id" };
        var idbuf: u8[>..] = [];
        if !sagada_req_header_get(req_h, hdr_name, idbuf) || idbuf.len == 0 {
            idbuf.resize(0);
            sagada_next_request_id(idbuf);
        }
        sagada_req_ext_set(req_h, "sagada.request_id", idbuf[..]);
        return mw_continue();
    }

    if kind == LAYER_CORS {
        if sagada_req_method(req_h) == METHOD_OPTIONS {
            var origin: u8[>..] = [];
            var acrm: u8[>..] = [];
            let has_origin = sagada_req_header_get(req_h, "origin", origin);
            let has_acrm   = sagada_req_header_get(req_h, "access-control-request-method", acrm);
            if has_origin && has_acrm {
                let is_star = mw_cors_is_wildcard(s1);
                var allow_o: u8[>..] = [];
                if mw_cors_origin_allowed(s1, has_origin, origin[..], allow_o) {
                    let resp_h = sagada_resp_create(STATUS_NO_CONTENT);
                    sagada_resp_set_header(resp_h, "Access-Control-Allow-Origin", allow_o[..]);
                    sagada_resp_set_header(resp_h, "Access-Control-Allow-Methods", s2);
                    sagada_resp_set_header(resp_h, "Access-Control-Allow-Headers", s3);
                    if p_bool && !is_star {
                        sagada_resp_set_header(resp_h, "Access-Control-Allow-Credentials", "true");
                    }
                    if p_i64 > 0 {
                        var age: u8[>..] = [];
                        router_append_i64(age, p_i64);
                        sagada_resp_set_header(resp_h, "Access-Control-Max-Age", age[..]);
                    }
                    if !is_star {
                        mw_append_vary(resp_h, "Origin");
                    }
                    return Response { handle: resp_h };
                }
            }
        }
        return mw_continue();
    }

    if kind == LAYER_BODY_LIMIT {
        if p_i64 > 0 && sagada_req_body_len(req_h) > p_i64 {
            if metrics_h != 0 { sagada_metrics_on_body_limit(metrics_h); }
            let resp_h = sagada_resp_create(STATUS_PAYLOAD_TOO_LARGE);
            sagada_resp_set_header(resp_h, "Content-Type", "text/plain; charset=utf-8");
            sagada_resp_set_body(resp_h, "Payload Too Large");
            return Response { handle: resp_h };
        }
        return mw_continue();
    }

    if kind == LAYER_RATE_LIMIT {
        if p_u64 != 0 && !sagada_limiter_try_acquire(p_u64, 1) {
            if metrics_h != 0 { sagada_metrics_on_rate_limited(metrics_h); }
            let resp_h = sagada_resp_create(STATUS_TOO_MANY_REQUESTS);
            sagada_resp_set_header(resp_h, "Content-Type", "text/plain; charset=utf-8");
            let retry = sagada_limiter_retry_after_secs(p_u64);
            var rbuf: u8[>..] = [];
            router_append_i64(rbuf, if retry > 0 { retry } else { 1 });
            sagada_resp_set_header(resp_h, "Retry-After", rbuf[..]);
            sagada_resp_set_body(resp_h, "Too Many Requests");
            return Response { handle: resp_h };
        }
        return mw_continue();
    }

    if kind == LAYER_TRACE_CONTEXT || kind == LAYER_TRACE_JSON {
        w3c_apply_before(req_h);
        return mw_continue();
    }

    return mw_continue();
}

// Execute a single built-in layer in AFTER phase using a single-lock snapshot.
fn mw_run_builtin_after(ctx: Context, kind: i64,
                        p_i64: i64, p_u64: u64, p_bool: bool,
                        s1: const u8[:], s2: const u8[:], s4: const u8[:],
                        res: Response, elapsed_us: i64) {
    let req_h = ctx.req.handle;
    let resp_h = res.handle;
    if resp_h == 0 { return; }

    if kind == LAYER_REQUEST_ID {
        var val: u8[>..] = [];
        if sagada_req_ext_get(req_h, "sagada.request_id", val) && val.len > 0 {
            let hdr_name: const u8[:] = if s1.len > 0 { s1 } else { "X-Request-Id" };
            sagada_resp_set_header(resp_h, hdr_name, val[..]);
        }
        return;
    }

    if kind == LAYER_CORS {
        var origin: u8[>..] = [];
        let has_origin = sagada_req_header_get(req_h, "origin", origin);
        var allow_o: u8[>..] = [];
        let is_star = mw_cors_is_wildcard(s1);
        if !is_star {
            // Whenever responses vary by configured origin(s), always emit `Vary: Origin`
            // even when Origin is absent or disallowed, preventing shared-cache poisoning.
            mw_append_vary(resp_h, "Origin");
        }
        if (has_origin || is_star) &&
           mw_cors_origin_allowed(s1, has_origin, origin[..], allow_o) {
            if !sagada_resp_has_header(resp_h, "Access-Control-Allow-Origin") {
                sagada_resp_set_header(resp_h, "Access-Control-Allow-Origin", allow_o[..]);
            }
            if s4.len > 0 && !sagada_resp_has_header(resp_h, "Access-Control-Expose-Headers") {
                sagada_resp_set_header(resp_h, "Access-Control-Expose-Headers", s4);
            }
            if p_bool && !is_star && !sagada_resp_has_header(resp_h, "Access-Control-Allow-Credentials") {
                sagada_resp_set_header(resp_h, "Access-Control-Allow-Credentials", "true");
            }
        }
        return;
    }

    if kind == LAYER_SET_HEADER {
        if s1.len > 0 {
            if !p_bool || !sagada_resp_has_header(resp_h, s1) {
                sagada_resp_set_header(resp_h, s1, s2);
            }
        }
        return;
    }

    if kind == LAYER_COMPRESSION {
        apply_compression_layer(req_h, resp_h, p_i64);
        return;
    }

    if kind == LAYER_TRACE {
        if p_bool {
            var line: u8[>..] = [];
            line.append("[sagada] ");
            let mn = method_name(sagada_req_method(req_h));
            line.append(mn[..]);
            line.push(' ');
            var p: u8[>..] = [];
            sagada_req_path(req_h, p);
            line.append(p[..]);
            line.append(" -> ");
            router_append_i64(line, sagada_resp_status(resp_h));
            line.append(" (");
            router_append_i64(line, elapsed_us);
            line.append(" us)");
            sagada_stderr_writeln(line[..]);
        }
        return;
    }

    if kind == LAYER_TRACE_CONTEXT {
        w3c_apply_after(req_h, resp_h);
        return;
    }

    if kind == LAYER_TRACE_JSON {
        w3c_apply_after(req_h, resp_h);
        trace_emit_json(req_h, resp_h, elapsed_us, p_u64, p_bool);
        return;
    }
}

// Run all layers [0..count-1] in BEFORE phase (outermost -> innermost).
// Returns (short_circuit_response, entered_count).
// If short_circuit_response.handle == 0, all layers passed and entered_count == count.
// If short_circuit_response.handle != 0, layer `entered_count` short-circuited;
// outer layers [entered_count-1..0] should still unwind in AFTER phase!
fn mw_swap_param_overflow_413(res_in: Response) -> Response {
    if res_in.handle == 0 { return res_in; }
    if sagada_resp_status(res_in.handle) == STATUS_PAYLOAD_TOO_LARGE {
        return res_in;
    }
    let was_head = sagada_resp_is_head_only(res_in.handle);
    response_destroy(res_in);
    let r = payload_too_large("Too many request parameters");
    if was_head { sagada_resp_set_head_only(r.handle, true); }
    return r;
}

fn run_layers_before<M>(ctx: Context, route_id: i64, matched: bool) -> Response, i64 {
    let rh = ctx.router.handle;
    let count = sagada_router_layer_count(rh, route_id);
    var p_i64: i64 = 0;
    var p_u64: u64 = 0;
    var p_bool = false;
    var s1: u8[>..] = [];
    var s2: u8[>..] = [];
    var s3: u8[>..] = [];
    var s4: u8[>..] = [];
    for i in count {
        s1.resize(0);
        s2.resize(0);
        s3.resize(0);
        s4.resize(0);
        let kind = sagada_router_layer_snapshot(rh, route_id, i, p_i64, p_u64, p_bool, s1, s2, s3, s4);
        if kind == LAYER_CUSTOM {
            // Enforce parameter caps BEFORE custom MW_BEFORE middleware runs so auth/CSRF
            // middleware never executes side effects against empty parameters on overflow.
            // (Built-in CORS, rate-limit, body-limit, request-id, and trace layers registered
            // ahead of custom middleware still run first.)
            if !sagada_req_check_param_limits(ctx.req.handle) {
                return payload_too_large("Too many request parameters"), i;
            }
            sagada_req_set_mw_cfg(ctx.req.handle, s1[..]);
            let res = M(ctx, p_i64, MW_BEFORE, mw_continue());
            sagada_req_set_mw_cfg(ctx.req.handle, "");
            if res.handle != 0 {
                return res, i;
            }
            // If custom MW_BEFORE triggered parameter overflow, fail closed immediately.
            if sagada_req_any_cache_overflow(ctx.req.handle) {
                return payload_too_large("Too many request parameters"), i;
            }
        } else if kind > 0 {
            let res = mw_run_builtin_before(ctx, kind, p_i64, p_u64, p_bool, s1[..], s2[..], s3[..]);
            if res.handle != 0 {
                return res, i;
            }
        }
    }
    // Enforce parameter caps on all matched requests (including fallback() and
    // method_not_allowed() handlers, which match with route_id == 0) before the handler runs.
    // Unmatched 404/405 responses without custom middleware skip the body scan completely.
    if matched && !sagada_req_check_param_limits(ctx.req.handle) {
        return payload_too_large("Too many request parameters"), count;
    }
    return mw_continue(), count;
}

// Unwind entered layers [entered_count-1..0] in AFTER phase (innermost -> outermost).
fn run_layers_after<M>(ctx: Context, route_id: i64, entered_count: i64,
                       res_in: Response, elapsed_us: i64) -> Response {
    let rh = ctx.router.handle;
    var res = res_in;
    // Safety net: fail closed uniformly with 413 if a handler triggered parameter overflow
    // (e.g. calling form_param on a request with a non-form Content-Type).
    if res.handle != 0 && sagada_req_any_cache_overflow(ctx.req.handle) {
        res = mw_swap_param_overflow_413(res);
    }
    var p_i64: i64 = 0;
    var p_u64: u64 = 0;
    var p_bool = false;
    var s1: u8[>..] = [];
    var s2: u8[>..] = [];
    var s3: u8[>..] = [];
    var s4: u8[>..] = [];
    var i = entered_count - 1;
    while i >= 0 {
        s1.resize(0);
        s2.resize(0);
        s3.resize(0);
        s4.resize(0);
        let kind = sagada_router_layer_snapshot(rh, route_id, i, p_i64, p_u64, p_bool, s1, s2, s3, s4);
        if kind == LAYER_CUSTOM {
            sagada_req_set_mw_cfg(ctx.req.handle, s1[..]);
            res = M(ctx, p_i64, MW_AFTER, res);
            sagada_req_set_mw_cfg(ctx.req.handle, "");
            if res.handle != 0 && sagada_req_any_cache_overflow(ctx.req.handle) {
                res = mw_swap_param_overflow_413(res);
            }
        } else if kind > 0 {
            mw_run_builtin_after(ctx, kind, p_i64, p_u64, p_bool, s1[..], s2[..], s4[..], res, elapsed_us);
        }
        i -= 1;
    }
    return res;
}

// Construct standard 404 / 405 response for unmatched requests.
fn make_unmatched_response(match_rc: i64, allow_mask: i64) -> Response {
    if match_rc == MATCH_METHOD_NA {
        let r = text(STATUS_METHOD_NOT_ALLOWED, "Method Not Allowed");
        var allow: u8[>..] = [];
        sagada_format_allow_header(allow_mask, allow);
        if allow.len > 0 {
            sagada_resp_set_header(r.handle, "Allow", allow[..]);
        }
        return r;
    }
    return text(STATUS_NOT_FOUND, "Not Found");
}

// Full synchronous request dispatch: match -> layers before -> handler -> layers after.
fn dispatch_sync<H, M>(ctx_in: Context) -> Response {
    let t0 = sagada_monotonic_ns();
    sagada_req_set_start_ns(ctx_in.req.handle, t0);

    var hid: i64 = 0;
    var rid: i64 = 0;
    var allow_mask: i64 = 0;
    var head_fb = false;
    let mrc = sagada_router_match(ctx_in.router.handle, ctx_in.req.handle,
                                  hid, rid, allow_mask, head_fb);

    var ctx = ctx_in;
    ctx.handler_id = hid;
    ctx.route_id   = rid;
    ctx.state      = router_state(ctx.router);

    // Run global layers (route_id=0) even on 404/405 so CORS preflight OPTIONS,
    // RequestId, SetHeader, RateLimit, and Trace wrap the entire Router!
    let matched = (mrc == MATCH_OK);
    let eff_rid = if matched { rid } else { 0 };
    let short_res, entered = run_layers_before(ctx, eff_rid, matched, M);

    var res = short_res;
    if res.handle == 0 {
        if mrc == MATCH_OK {
            res = H(ctx);
            if res.handle == 0 {
                res = internal_error("handler returned null response");
            }
            if head_fb {
                sagada_resp_set_head_only(res.handle, true);
            }
        } else {
            res = make_unmatched_response(mrc, allow_mask);
        }
    }

    let elapsed_us = (sagada_monotonic_ns() - t0) / 1000;
    res = run_layers_after(ctx, eff_rid, entered, res, elapsed_us, M);
    return res;
}
