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
const R_VARY: i64             = 5;
const R_VARY_MULTI_ORIG: i64  = 6;
const R_VARY_MULTI_STAR: i64  = 7;
const R_VARY_MULTI_AE: i64    = 8;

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
        R_VARY => sagada::with_header(sagada::text("vary-ok"), "Vary", "Accept-Encoding"),
        R_VARY_MULTI_ORIG => {
            var body: u8[>..] = [];
            for _ in 100 { body.append("multi-orig-compressible-"); }
            let r = sagada::append_header(sagada::text(body[..]), "Vary", "Accept-Language");
            return sagada::append_header(r, "Vary", "Origin");
        },
        R_VARY_MULTI_STAR => {
            var body: u8[>..] = [];
            for _ in 100 { body.append("multi-star-compressible-"); }
            let r = sagada::append_header(sagada::text(body[..]), "Vary", "Accept-Language");
            return sagada::append_header(r, "Vary", "*");
        },
        R_VARY_MULTI_AE => {
            var body: u8[>..] = [];
            for _ in 100 { body.append("compressible-payload-text-"); }
            let r = sagada::append_header(sagada::text(body[..]), "Vary", "Accept-Language");
            return sagada::append_header(r, "Vary", "Accept-Encoding");
        },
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

    // 7. CORS hardening: wildcard `*` + credentials NEVER reflects Origin or sends Allow-Credentials;
    //    explicit origin + credentials DOES, and existing `Vary` header is preserved & merged!
    {
        // 7a. Wildcard + allow_credentials=true must still emit `*` and NO Allow-Credentials
        let app_wc = sagada::router_new();
        let _ = sagada::get(app_wc, "/v", R_VARY);
        sagada::layer_cors(app_wc, "*", "GET,POST", "Content-Type", "", true, 600);

        let req_pre = sagada::test_req_new(sagada::METHOD_OPTIONS, "/v", "");
        sagada::test_req_header(req_pre, "Origin", "https://evil.example");
        sagada::test_req_header(req_pre, "Access-Control-Request-Method", "GET");
        let rp = sagada::oneshot_req(app_wc, req_pre, dispatch);
        assert(sagada::resp_status(rp) == 204);
        let ao, ao_ok = sagada::resp_header(rp, "Access-Control-Allow-Origin");
        assert(ao_ok && ao[..] == "*");
        assert(!sagada::resp_has_header(rp, "Access-Control-Allow-Credentials"));
        assert(!sagada::resp_has_header(rp, "Vary"));
        sagada::request_destroy(req_pre);
        sagada::response_destroy(rp);

        let req_norm = sagada::test_req_new(sagada::METHOD_GET, "/v", "");
        sagada::test_req_header(req_norm, "Origin", "https://evil.example");
        let rn = sagada::oneshot_req(app_wc, req_norm, dispatch);
        assert(sagada::resp_status(rn) == 200);
        let ao2, ao2_ok = sagada::resp_header(rn, "Access-Control-Allow-Origin");
        assert(ao2_ok && ao2[..] == "*");
        assert(!sagada::resp_has_header(rn, "Access-Control-Allow-Credentials"));
        // Wildcard CORS must NOT append `Origin` to `Vary`!
        let v_wc, v_wc_ok = sagada::resp_header(rn, "Vary");
        assert(v_wc_ok && v_wc[..] == "Accept-Encoding");
        sagada::request_destroy(req_norm);
        sagada::response_destroy(rn);
        sagada::router_destroy(app_wc);

        // 7b. Explicit origin + credentials preserves pre-existing `Vary: Accept-Encoding` -> `Accept-Encoding, Origin`
        let app_ex = sagada::router_new();
        let _ = sagada::get(app_ex, "/v", R_VARY);
        sagada::layer_cors(app_ex, "https://trusted.example", "GET,POST", "Content-Type", "", true, 600);

        let req_ex = sagada::test_req_new(sagada::METHOD_GET, "/v", "");
        sagada::test_req_header(req_ex, "Origin", "https://trusted.example");
        let rex = sagada::oneshot_req(app_ex, req_ex, dispatch);
        assert(sagada::resp_status(rex) == 200);
        let aoe, aoe_ok = sagada::resp_header(rex, "Access-Control-Allow-Origin");
        assert(aoe_ok && aoe[..] == "https://trusted.example");
        let acc, acc_ok = sagada::resp_header(rex, "Access-Control-Allow-Credentials");
        assert(acc_ok && acc[..] == "true");
        let vary, vok = sagada::resp_header(rex, "Vary");
        assert(vok && vary[..] == "Accept-Encoding, Origin");
        sagada::request_destroy(req_ex);
        sagada::response_destroy(rex);
        // 7c. Single configured origin still emits `Vary: Origin` when Origin is absent or disallowed
        let req_no_o = sagada::test_req_new(sagada::METHOD_GET, "/v", "");
        let r_no_o = sagada::oneshot_req(app_ex, req_no_o, dispatch);
        assert(sagada::resp_status(r_no_o) == 200);
        let _, no_ao = sagada::resp_header(r_no_o, "Access-Control-Allow-Origin");
        assert(!no_ao);
        let v_no_o, v_no_ok = sagada::resp_header(r_no_o, "Vary");
        assert(v_no_ok && v_no_o[..] == "Accept-Encoding, Origin");
        sagada::request_destroy(req_no_o);
        sagada::response_destroy(r_no_o);

        let req_bad_o = sagada::test_req_new(sagada::METHOD_GET, "/v", "");
        sagada::test_req_header(req_bad_o, "Origin", "https://evil.example");
        let r_bad_o = sagada::oneshot_req(app_ex, req_bad_o, dispatch);
        assert(sagada::resp_status(r_bad_o) == 200);
        let _, bad_ao = sagada::resp_header(r_bad_o, "Access-Control-Allow-Origin");
        assert(!bad_ao);
        let v_bad_o, v_bad_ok = sagada::resp_header(r_bad_o, "Vary");
        assert(v_bad_ok && v_bad_o[..] == "Accept-Encoding, Origin");
        sagada::request_destroy(req_bad_o);
        sagada::response_destroy(r_bad_o);
        sagada::router_destroy(app_ex);

        // 7d. Multi-origin allowlist with credentials reflects exact matched origin + Vary: Origin
        let app_multi = sagada::router_new();
        let _ = sagada::get(app_multi, "/v", R_VARY);
        sagada::layer_cors(app_multi, "https://a.example, https://b.example", "GET,POST", "Content-Type", "", true, 300);

        let r_a_req = sagada::test_req_new(sagada::METHOD_GET, "/v", "");
        sagada::test_req_header(r_a_req, "Origin", "https://b.example");
        let r_a = sagada::oneshot_req(app_multi, r_a_req, dispatch);
        let ao_b, ao_b_ok = sagada::resp_header(r_a, "Access-Control-Allow-Origin");
        let ac_b, ac_b_ok = sagada::resp_header(r_a, "Access-Control-Allow-Credentials");
        let va_b, va_b_ok = sagada::resp_header(r_a, "Vary");
        assert(ao_b_ok && ao_b[..] == "https://b.example");
        assert(ac_b_ok && ac_b[..] == "true");
        assert(va_b_ok && va_b[..] == "Accept-Encoding, Origin");
        sagada::request_destroy(r_a_req);
        sagada::response_destroy(r_a);

        let r_pf_req = sagada::test_req_new(sagada::METHOD_OPTIONS, "/v", "");
        sagada::test_req_header(r_pf_req, "Origin", "https://a.example");
        sagada::test_req_header(r_pf_req, "Access-Control-Request-Method", "POST");
        let r_pf = sagada::oneshot_req(app_multi, r_pf_req, dispatch);
        assert(sagada::resp_status(r_pf) == 204);
        let ao_a, ao_a_ok = sagada::resp_header(r_pf, "Access-Control-Allow-Origin");
        let ac_a, ac_a_ok = sagada::resp_header(r_pf, "Access-Control-Allow-Credentials");
        assert(ao_a_ok && ao_a[..] == "https://a.example");
        assert(ac_a_ok && ac_a[..] == "true");
        sagada::request_destroy(r_pf_req);
        sagada::response_destroy(r_pf);

        let r_ev_req = sagada::test_req_new(sagada::METHOD_GET, "/v", "");
        sagada::test_req_header(r_ev_req, "Origin", "https://evil.example");
        let r_ev = sagada::oneshot_req(app_multi, r_ev_req, dispatch);
        let _, ev_ao = sagada::resp_header(r_ev, "Access-Control-Allow-Origin");
        let _, ev_ac = sagada::resp_header(r_ev, "Access-Control-Allow-Credentials");
        let ev_v, ev_vok = sagada::resp_header(r_ev, "Vary");
        assert(!ev_ao && !ev_ac);
        assert(ev_vok && ev_v[..] == "Accept-Encoding, Origin");
        sagada::request_destroy(r_ev_req);
        sagada::response_destroy(r_ev);
        sagada::router_destroy(app_multi);

        // 7e. Multi-line `Vary` merging: scans ALL Vary headers before appending
        let app_vm = sagada::router_new();
        let _ = sagada::get(app_vm, "/mo", R_VARY_MULTI_ORIG);
        let _ = sagada::get(app_vm, "/ms", R_VARY_MULTI_STAR);
        let _ = sagada::get(app_vm, "/mae", R_VARY_MULTI_AE);
        sagada::layer_compression(app_vm);
        sagada::layer_cors(app_vm, "https://trusted.example", "GET", "Content-Type", "", false, 600);

        // Existing second header `Vary: Origin` must prevent duplicating `Origin` onto first `Vary: Accept-Language`
        let req_mo = sagada::test_req_new(sagada::METHOD_GET, "/mo", "");
        sagada::test_req_header(req_mo, "Origin", "https://trusted.example");
        let r_mo = sagada::oneshot_req(app_vm, req_mo, dispatch);
        assert(sagada::resp_status(r_mo) == 200);
        let v_mo, v_mo_ok = sagada::resp_header(r_mo, "Vary");
        // First Vary line has Accept-Encoding appended by compression, NOT Origin (already on line 2)
        assert(v_mo_ok && v_mo[..] == "Accept-Language, Accept-Encoding");
        sagada::request_destroy(req_mo);
        sagada::response_destroy(r_mo);

        // Existing second header `Vary: *` suppresses both CORS and compression Vary appends
        let req_ms = sagada::test_req_new(sagada::METHOD_GET, "/ms", "");
        sagada::test_req_header(req_ms, "Origin", "https://trusted.example");
        let r_ms = sagada::oneshot_req(app_vm, req_ms, dispatch);
        assert(sagada::resp_status(r_ms) == 200);
        let v_ms, v_ms_ok = sagada::resp_header(r_ms, "Vary");
        assert(v_ms_ok && v_ms[..] == "Accept-Language");
        sagada::request_destroy(req_ms);
        sagada::response_destroy(r_ms);

        // Existing second header `Vary: Accept-Encoding` suppresses compression duplicate append
        let req_mae = sagada::test_req_new(sagada::METHOD_GET, "/mae", "");
        sagada::test_req_header(req_mae, "Accept-Encoding", "gzip");
        let r_mae = sagada::oneshot_req(app_vm, req_mae, dispatch);
        assert(sagada::resp_status(r_mae) == 200);
        let v_mae, v_mae_ok = sagada::resp_header(r_mae, "Vary");
        // First Vary line gets Origin (from CORS), NOT a duplicate Accept-Encoding (already on line 2)
        assert(v_mae_ok && v_mae[..] == "Accept-Language, Origin");
        sagada::request_destroy(req_mae);
        sagada::response_destroy(r_mae);

        sagada::router_destroy(app_vm);
    }

    print("test_middleware: ALL PASSED!\n");
}
