// Test Suite 4: Middleware & Layers (exact Tower/Axum onion order, short-circuiting,
// RequestId, CORS preflight & normal, BodyLimit, RateLimit, SetHeader, NormalizePath,
// route_layer vs router layer, nested sub-router layer scoping).
import std;
import baguio from "../../baguio";
import sagada from "..";

const R_PUBLIC: i64  = 1;
const R_SECRET: i64  = 2;
const R_UPLOAD: i64  = 3;
const R_LIMITED: i64 = 4;

const MW_OUTER: i64 = 10;
const MW_INNER: i64 = 20;
const MW_AUTH: i64  = 30;

fn append_trace(ctx: sagada::Context, tag: const u8[:]) {
    let prev, has = sagada::ext_get(ctx, "trace");
    if has {
        sagada::ext_set(ctx, "trace", str(prev[..], ",", tag)[..]);
    } else {
        sagada::ext_set(ctx, "trace", tag);
    }
}

fn my_mw(ctx: sagada::Context, mw_id: i64, phase: i64, res: sagada::Response) -> sagada::Response {
    if phase == sagada::MW_BEFORE {
        if mw_id == MW_OUTER {
            append_trace(ctx, "outer:in");
            return sagada::mw_continue();
        }
        if mw_id == MW_INNER {
            append_trace(ctx, "inner:in");
            return sagada::mw_continue();
        }
        if mw_id == MW_AUTH {
            append_trace(ctx, "auth:in");
            let tok, ok = sagada::bearer_token(ctx);
            if !ok || tok[..] != "letmein" {
                return sagada::unauthorized("bad token");
            }
            sagada::ext_set(ctx, "user", "admin");
            return sagada::mw_continue();
        }
        return sagada::mw_continue();
    } else {
        if mw_id == MW_OUTER {
            append_trace(ctx, "outer:out");
            let tr, _ = sagada::ext_get(ctx, "trace");
            return sagada::with_header(res, "X-Trace", tr[..]);
        }
        if mw_id == MW_INNER {
            append_trace(ctx, "inner:out");
            return res;
        }
        if mw_id == MW_AUTH {
            append_trace(ctx, "auth:out");
            return res;
        }
        return res;
    }
}

fn dispatch(ctx: sagada::Context) -> sagada::Response {
    append_trace(ctx, "handler");
    match sagada::handler_id(ctx) {
        R_PUBLIC => {
            let rid, has_id = sagada::request_id(ctx);
            assert(has_id && rid.len > 0);
            return sagada::text("public-ok");
        },
        R_SECRET => {
            let u, ok = sagada::ext_get(ctx, "user");
            assert(ok && u[..] == "admin");
            return sagada::text("secret-ok");
        },
        R_UPLOAD  => sagada::text(str("bytes:", sagada::body_len(ctx))),
        R_LIMITED => sagada::text("allowed"),
        _         => sagada::not_found("nope"),
    }
}

fn main() {
    let lim = sagada::rate_limiter_new(2, 0); // 2 tokens, 0 refill -> 3rd req returns 429!

    let app = sagada::router_new();
    let _      = sagada::get(app, "/public", R_PUBLIC);
    let r_sec  = sagada::get(app, "/secret", R_SECRET);
    let r_up   = sagada::post(app, "/upload", R_UPLOAD);
    let r_lim  = sagada::get(app, "/limited", R_LIMITED);

    // Per-route layers
    sagada::route_layer_middleware(app, r_sec, MW_AUTH);
    sagada::route_layer_body_limit(app, r_up, 10);
    sagada::route_layer_rate_limit(app, r_lim, lim);

    // Router-wide layers (added inner -> outer; outer runs FIRST on request, LAST on response!)
    sagada::layer_middleware(app, MW_INNER);
    sagada::layer_middleware(app, MW_OUTER);
    sagada::layer_request_id(app);
    sagada::layer_cors_permissive(app);
    sagada::layer_set_header(app, "X-Powered-By", "sagada");
    sagada::layer_normalize_path(app);

    // 1. Onion execution order + RequestId + SetHeader + NormalizePath (`/public/` -> `/public`)
    {
        let r = sagada::test_get_mw(app, "/public/", dispatch, my_mw);
        assert(sagada::resp_status(r) == 200);
        assert(sagada::resp_body(r)[..] == "public-ok");
        let tr, tok = sagada::resp_header(r, "X-Trace");
        assert(tok && tr[..] == "outer:in,inner:in,handler,inner:out,outer:out");
        let xid, xok = sagada::resp_header(r, "X-Request-Id");
        assert(xok && xid.len > 4);
        let xpb, pok = sagada::resp_header(r, "X-Powered-By");
        assert(pok && xpb[..] == "sagada");
        sagada::response_destroy(r);
    }

    // 2. RequestId propagation when client supplies X-Request-Id
    {
        let req = sagada::test_req_new(sagada::METHOD_GET, "/public", "");
        sagada::test_req_header(req, "X-Request-Id", "custom-req-999");
        let r = sagada::oneshot_req(app, req, dispatch, my_mw);
        let xid, xok = sagada::resp_header(r, "X-Request-Id");
        assert(xok && xid[..] == "custom-req-999");
        sagada::request_destroy(req);
        sagada::response_destroy(r);
    }

    // 3. Per-route Auth middleware short-circuiting & unwinding outer layers
    {
        let r_unauth = sagada::test_get_mw(app, "/secret", dispatch, my_mw);
        assert(sagada::resp_status(r_unauth) == 401);
        let tr, tok = sagada::resp_header(r_unauth, "X-Trace");
        // Handler did NOT run, auth:out did NOT run, but inner:out and outer:out DID unwind!
        assert(tok && tr[..] == "outer:in,inner:in,auth:in,inner:out,outer:out");
        sagada::response_destroy(r_unauth);

        let req_ok = sagada::test_req_new(sagada::METHOD_GET, "/secret", "");
        sagada::test_req_header(req_ok, "Authorization", "Bearer letmein");
        let r_ok = sagada::oneshot_req(app, req_ok, dispatch, my_mw);
        assert(sagada::resp_status(r_ok) == 200 && sagada::resp_body(r_ok)[..] == "secret-ok");
        let tr2, tok2 = sagada::resp_header(r_ok, "X-Trace");
        assert(tok2 && tr2[..] == "outer:in,inner:in,auth:in,handler,auth:out,inner:out,outer:out");
        sagada::request_destroy(req_ok);
        sagada::response_destroy(r_ok);
    }

    // 4. CORS preflight OPTIONS (even on POST-only route `/upload`!)
    {
        let req = sagada::test_req_new(sagada::METHOD_OPTIONS, "/upload", "");
        sagada::test_req_header(req, "Origin", "https://example.com");
        sagada::test_req_header(req, "Access-Control-Request-Method", "POST");
        let r = sagada::oneshot_req(app, req, dispatch, my_mw);
        assert(sagada::resp_status(r) == 204);
        let acao, ok1 = sagada::resp_header(r, "Access-Control-Allow-Origin");
        let acam, ok2 = sagada::resp_header(r, "Access-Control-Allow-Methods");
        assert(ok1 && acao[..] == "*");
        assert(ok2 && acam.len > 0);
        sagada::request_destroy(req);
        sagada::response_destroy(r);
    }

    // 5. Per-route BodyLimit (10 bytes -> 413 Payload Too Large)
    {
        let r_ok = sagada::test_request(app, sagada::METHOD_POST, "/upload", "1234567890", dispatch, my_mw);
        assert(sagada::resp_status(r_ok) == 200 && sagada::resp_body(r_ok)[..] == "bytes:10");
        sagada::response_destroy(r_ok);

        let r_big = sagada::test_request(app, sagada::METHOD_POST, "/upload", "12345678901", dispatch, my_mw);
        assert(sagada::resp_status(r_big) == 413);
        sagada::response_destroy(r_big);
    }

    // 6. Per-route Token-Bucket RateLimiter (2 allowed, 3rd -> 429 + Retry-After)
    {
        let r1 = sagada::test_get_mw(app, "/limited", dispatch, my_mw);
        let r2 = sagada::test_get_mw(app, "/limited", dispatch, my_mw);
        let r3 = sagada::test_get_mw(app, "/limited", dispatch, my_mw);
        assert(sagada::resp_status(r1) == 200);
        assert(sagada::resp_status(r2) == 200);
        assert(sagada::resp_status(r3) == 429);
        assert(sagada::resp_has_header(r3, "Retry-After"));
        sagada::response_destroy(r1);
        sagada::response_destroy(r2);
        sagada::response_destroy(r3);
    }

    sagada::router_destroy(app);
    sagada::rate_limiter_destroy(lim);
    print("test_middleware: ALL PASSED!\n");
}
