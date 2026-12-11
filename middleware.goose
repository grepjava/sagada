// sagada/middleware.goose — Pure-Goose onion-model middleware pipeline & request dispatch.
// Executes outer layers -> inner layers -> handler -> inner layers -> outer layers,
// matching Tower / Axum semantics for sync, async, HTTP/2, TLS, and HTTP/3 servers.
namespace sagada;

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

// Evaluate CORS origin matching against layer config (s1 = allow_origin, bool_param = credentials).
fn mw_cors_origin_allowed(allow_origin_cfg: const u8[:], allow_creds: bool,
                          has_origin: bool, origin: const u8[:],
                          out_origin: u8[>..]&) -> bool {
    out_origin.resize(0);
    if allow_origin_cfg.len == 1 && allow_origin_cfg[0] == '*' {
        if allow_creds && has_origin && origin.len > 0 {
            out_origin.append(origin);
        } else {
            out_origin.push('*');
        }
        return true;
    }
    if !has_origin || origin.len <= 0 { return false; }
    if allow_origin_cfg == origin {
        out_origin.append(origin);
        return true;
    }
    return false;
}

// Execute a single built-in layer in BEFORE phase. Returns Response with handle != 0 to short-circuit.
fn mw_run_builtin_before(ctx: Context, route_id: i64, idx: i64, kind: i64) -> Response {
    let rh = ctx.router.handle;
    let req_h = ctx.req.handle;
    let metrics_h = ctx.metrics.handle;

    if kind == LAYER_REQUEST_ID {
        var hdr_name: u8[>..] = [];
        sagada_router_layer_param_str(rh, route_id, idx, 1, hdr_name);
        if hdr_name.len == 0 { hdr_name.append("X-Request-Id"); }
        var idbuf: u8[>..] = [];
        if !sagada_req_header_get(req_h, hdr_name[..], idbuf) || idbuf.len == 0 {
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
                var cfg_origin: u8[>..] = [];
                sagada_router_layer_param_str(rh, route_id, idx, 1, cfg_origin);
                let allow_creds = sagada_router_layer_param_bool(rh, route_id, idx);
                var allow_o: u8[>..] = [];
                if mw_cors_origin_allowed(cfg_origin[..], allow_creds, has_origin, origin[..], allow_o) {
                    let resp_h = sagada_resp_create(STATUS_NO_CONTENT);
                    sagada_resp_set_header(resp_h, "Access-Control-Allow-Origin", allow_o[..]);
                    var cfg_methods: u8[>..] = [];
                    var cfg_headers: u8[>..] = [];
                    sagada_router_layer_param_str(rh, route_id, idx, 2, cfg_methods);
                    sagada_router_layer_param_str(rh, route_id, idx, 3, cfg_headers);
                    sagada_resp_set_header(resp_h, "Access-Control-Allow-Methods", cfg_methods[..]);
                    sagada_resp_set_header(resp_h, "Access-Control-Allow-Headers", cfg_headers[..]);
                    if allow_creds {
                        sagada_resp_set_header(resp_h, "Access-Control-Allow-Credentials", "true");
                    }
                    let max_age = sagada_router_layer_param_i64(rh, route_id, idx);
                    if max_age > 0 {
                        var age: u8[>..] = [];
                        router_append_i64(age, max_age);
                        sagada_resp_set_header(resp_h, "Access-Control-Max-Age", age[..]);
                    }
                    sagada_resp_set_header(resp_h, "Vary", "Origin");
                    return Response { handle: resp_h };
                }
            }
        }
        return mw_continue();
    }

    if kind == LAYER_BODY_LIMIT {
        let limit = sagada_router_layer_param_i64(rh, route_id, idx);
        if limit > 0 && sagada_req_body_len(req_h) > limit {
            if metrics_h != 0 { sagada_metrics_on_body_limit(metrics_h); }
            let resp_h = sagada_resp_create(STATUS_PAYLOAD_TOO_LARGE);
            sagada_resp_set_header(resp_h, "Content-Type", "text/plain; charset=utf-8");
            sagada_resp_set_body(resp_h, "Payload Too Large");
            return Response { handle: resp_h };
        }
        return mw_continue();
    }

    if kind == LAYER_RATE_LIMIT {
        let lim_h = sagada_router_layer_param_u64(rh, route_id, idx);
        if lim_h != 0 && !sagada_limiter_try_acquire(lim_h, 1) {
            if metrics_h != 0 { sagada_metrics_on_rate_limited(metrics_h); }
            let resp_h = sagada_resp_create(STATUS_TOO_MANY_REQUESTS);
            sagada_resp_set_header(resp_h, "Content-Type", "text/plain; charset=utf-8");
            let retry = sagada_limiter_retry_after_secs(lim_h);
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

// Execute a single built-in layer in AFTER phase.
fn mw_run_builtin_after(ctx: Context, route_id: i64, idx: i64, kind: i64,
                        res: Response, elapsed_us: i64) {
    let rh = ctx.router.handle;
    let req_h = ctx.req.handle;
    let resp_h = res.handle;
    if resp_h == 0 { return; }

    if kind == LAYER_REQUEST_ID {
        var val: u8[>..] = [];
        if sagada_req_ext_get(req_h, "sagada.request_id", val) && val.len > 0 {
            var hdr_name: u8[>..] = [];
            sagada_router_layer_param_str(rh, route_id, idx, 1, hdr_name);
            if hdr_name.len == 0 { hdr_name.append("X-Request-Id"); }
            sagada_resp_set_header(resp_h, hdr_name[..], val[..]);
        }
        return;
    }

    if kind == LAYER_CORS {
        var origin: u8[>..] = [];
        let has_origin = sagada_req_header_get(req_h, "origin", origin);
        var cfg_origin: u8[>..] = [];
        sagada_router_layer_param_str(rh, route_id, idx, 1, cfg_origin);
        let allow_creds = sagada_router_layer_param_bool(rh, route_id, idx);
        var allow_o: u8[>..] = [];
        let is_star = cfg_origin.len == 1 && cfg_origin[0] == '*';
        if (has_origin || is_star) &&
           mw_cors_origin_allowed(cfg_origin[..], allow_creds, has_origin, origin[..], allow_o) {
            if !sagada_resp_has_header(resp_h, "Access-Control-Allow-Origin") {
                sagada_resp_set_header(resp_h, "Access-Control-Allow-Origin", allow_o[..]);
            }
            var expose: u8[>..] = [];
            sagada_router_layer_param_str(rh, route_id, idx, 4, expose);
            if expose.len > 0 && !sagada_resp_has_header(resp_h, "Access-Control-Expose-Headers") {
                sagada_resp_set_header(resp_h, "Access-Control-Expose-Headers", expose[..]);
            }
            if allow_creds && !sagada_resp_has_header(resp_h, "Access-Control-Allow-Credentials") {
                sagada_resp_set_header(resp_h, "Access-Control-Allow-Credentials", "true");
            }
            if has_origin && !sagada_resp_has_header(resp_h, "Vary") {
                sagada_resp_set_header(resp_h, "Vary", "Origin");
            }
        }
        return;
    }

    if kind == LAYER_SET_HEADER {
        var key: u8[>..] = [];
        sagada_router_layer_param_str(rh, route_id, idx, 1, key);
        if key.len > 0 {
            let only_if_missing = sagada_router_layer_param_bool(rh, route_id, idx);
            if !only_if_missing || !sagada_resp_has_header(resp_h, key[..]) {
                var val: u8[>..] = [];
                sagada_router_layer_param_str(rh, route_id, idx, 2, val);
                sagada_resp_set_header(resp_h, key[..], val[..]);
            }
        }
        return;
    }

    if kind == LAYER_COMPRESSION {
        let min_bytes = sagada_router_layer_param_i64(rh, route_id, idx);
        apply_compression_layer(req_h, resp_h, min_bytes);
        return;
    }

    if kind == LAYER_TRACE {
        if sagada_router_layer_param_bool(rh, route_id, idx) {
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
        let sink_h = sagada_router_layer_param_u64(rh, route_id, idx);
        let emit_stderr = sagada_router_layer_param_bool(rh, route_id, idx);
        trace_emit_json(req_h, resp_h, elapsed_us, sink_h, emit_stderr);
        return;
    }
}

// Run all layers [0..count-1] in BEFORE phase (outermost -> innermost).
// Returns (short_circuit_response, entered_count).
// If short_circuit_response.handle == 0, all layers passed and entered_count == count.
// If short_circuit_response.handle != 0, layer `entered_count` short-circuited;
// outer layers [entered_count-1..0] should still unwind in AFTER phase!
fn run_layers_before<M>(ctx: Context, route_id: i64) -> Response, i64 {
    let count = sagada_router_layer_count(ctx.router.handle, route_id);
    for i in count {
        let kind = sagada_router_layer_kind(ctx.router.handle, route_id, i);
        if kind == LAYER_CUSTOM {
            let mw_id = sagada_router_layer_param_i64(ctx.router.handle, route_id, i);
            let res = M(ctx, mw_id, MW_BEFORE, mw_continue());
            if res.handle != 0 {
                return res, i;
            }
        } else {
            let res = mw_run_builtin_before(ctx, route_id, i, kind);
            if res.handle != 0 {
                return res, i;
            }
        }
    }
    return mw_continue(), count;
}

// Unwind entered layers [entered_count-1..0] in AFTER phase (innermost -> outermost).
fn run_layers_after<M>(ctx: Context, route_id: i64, entered_count: i64,
                       res_in: Response, elapsed_us: i64) -> Response {
    var res = res_in;
    var i = entered_count - 1;
    while i >= 0 {
        let kind = sagada_router_layer_kind(ctx.router.handle, route_id, i);
        if kind == LAYER_CUSTOM {
            let mw_id = sagada_router_layer_param_i64(ctx.router.handle, route_id, i);
            res = M(ctx, mw_id, MW_AFTER, res);
        } else if kind == LAYER_COMPRESSION {
            let min_bytes = sagada_router_layer_param_i64(ctx.router.handle, route_id, i);
            apply_compression_layer(ctx.req.handle, res.handle, min_bytes);
        } else {
            mw_run_builtin_after(ctx, route_id, i, kind, res, elapsed_us);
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
    let eff_rid = if mrc == MATCH_OK { rid } else { 0 };
    let short_res, entered = run_layers_before(ctx, eff_rid, M);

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
