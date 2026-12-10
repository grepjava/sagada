// sagada/middleware.goose — Onion-model middleware pipeline & request dispatch.
// Executes outer layers -> inner layers -> handler -> inner layers -> outer layers,
// matching Tower / Axum semantics for both sync and async (`coro fn`) servers.
namespace sagada;

import std;
import .http;
import .state;
import .response;
import .router;

// Default no-op middleware function (used when no custom user middleware is provided).
fn no_middleware(ctx: Context, mw_id: i64, phase: i64, res: Response) -> Response {
    let _ = ctx;
    let _ = mw_id;
    if phase == MW_BEFORE { return mw_continue(); }
    return res;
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
            let rh = sagada_router_run_layer_before(
                ctx.router.handle, route_id, i, ctx.req.handle, ctx.metrics.handle
            );
            if rh != 0 {
                return Response { handle: rh }, i;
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
        } else {
            sagada_router_run_layer_after(
                ctx.router.handle, route_id, i, ctx.req.handle, res.handle, elapsed_us
            );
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
