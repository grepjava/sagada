// Test Suite 3: Extractors (Path, Query, Header, Bearer, BasicAuth, Cookie,
// Json + stdlib json::parse + rejections, Form, Extension, StateStore).
import std;
import json;
import baguio from "../../baguio";
import sagada from "..";

const R_TYPED_PATH: i64 = 1;
const R_AUTH: i64       = 2;
const R_JSON_ECHO: i64  = 3;
const R_STATE_INC: i64  = 4;
const R_SET_COOKIE: i64 = 5;

fn dispatch(ctx: sagada::Context) -> sagada::Response {
    match sagada::handler_id(ctx) {
        R_TYPED_PATH => {
            let id, ok1    = sagada::path_param_i64(ctx, "id");
            let ratio, ok2 = sagada::path_param_f64(ctx, "ratio");
            let active, ok3 = sagada::path_param_bool(ctx, "active");
            if !ok1 || !ok2 || !ok3 {
                return sagada::bad_request("invalid path params");
            }
            let page = sagada::query_param_i64_or(ctx, "page", 1);
            let sort = sagada::query_param_or(ctx, "sort", "asc");
            return sagada::text(str("id=", id, " ratio=", ratio, " active=", active,
                                    " page=", page, " sort=", sort[..]));
        },
        R_AUTH => {
            let tok, has_b = sagada::bearer_token(ctx);
            if has_b {
                return sagada::text(str("bearer:", tok[..]));
            }
            var user: u8[>..] = [];
            var pass: u8[>..] = [];
            if sagada::basic_auth(ctx, user, pass) {
                return sagada::text(str("basic:", user[..], ":", pass[..]));
            }
            return sagada::unauthorized("no auth");
        },
        R_JSON_ECHO => {
            let raw, rc = sagada::extract_json_body(ctx);
            if rc != sagada::STATUS_OK {
                return sagada::json_rejection(rc);
            }
            var doc: json::Node[>..] = [];
            var decoded: u8[>..] = [];
            let root, err = json::parse(raw[..], doc, decoded);
            if err.len > 0 {
                return sagada::bad_request(err[..]);
            }
            let name, nok = json::as_string(json::member(root, "name"));
            let age, aok  = json::as_i64(json::member(root, "age"));
            if !nok || !aok {
                return sagada::unprocessable("missing name or age");
            }
            return sagada::json_raw(sagada::STATUS_CREATED,
                str("{\"greeting\":\"hello ", name, "\",\"next_age\":", age + 1, "}"));
        },
        R_STATE_INC => {
            let st = sagada::state(ctx);
            let n = sagada::state_incr(st, "hits");
            let env, _ = sagada::state_get(st, "env");
            return sagada::text(str(env[..], ":", n));
        },
        R_SET_COOKIE => {
            var r = sagada::text("cookie set");
            r = sagada::set_cookie(r, "sid", "xyz999", "/", 3600, true, true, "Strict");
            return r;
        },
        _ => sagada::not_found("not found"),
    }
}

fn main() {
    let store = sagada::state_new();
    sagada::state_set(store, "env", "prod");
    sagada::state_set_i64(store, "hits", 10);

    let app = sagada::router_new();
    sagada::with_state(app, store);
    let _ = sagada::get(app, "/items/:id/:ratio/:active", R_TYPED_PATH);
    let _ = sagada::get(app, "/auth", R_AUTH);
    let _ = sagada::post(app, "/users", R_JSON_ECHO);
    let _ = sagada::post(app, "/hit", R_STATE_INC);
    let _ = sagada::get(app, "/login", R_SET_COOKIE);

    // 1. Typed Path + Query defaults
    {
        let r = sagada::test_get(app, "/items/7/2.5/true?page=3", dispatch);
        assert(sagada::resp_status(r) == 200);
        assert(sagada::resp_body(r)[..] == "id=7 ratio=2.5 active=true page=3 sort=asc");
        sagada::response_destroy(r);

        let rbad = sagada::test_get(app, "/items/notanint/2.5/true", dispatch);
        assert(sagada::resp_status(rbad) == 400);
        sagada::response_destroy(rbad);
    }

    // 2. Bearer & Basic auth extractors
    {
        let req1 = sagada::test_req_new(sagada::METHOD_GET, "/auth", "");
        sagada::test_req_header(req1, "Authorization", "Bearer my-jwt-token");
        let r1 = sagada::oneshot_req(app, req1, dispatch);
        assert(sagada::resp_status(r1) == 200 && sagada::resp_body(r1)[..] == "bearer:my-jwt-token");
        sagada::request_destroy(req1);
        sagada::response_destroy(r1);

        let req2 = sagada::test_req_new(sagada::METHOD_GET, "/auth", "");
        sagada::test_req_header(req2, "Authorization", "Basic YWxpY2U6czNjcjN0");
        let r2 = sagada::oneshot_req(app, req2, dispatch);
        assert(sagada::resp_status(r2) == 200 && sagada::resp_body(r2)[..] == "basic:alice:s3cr3t");
        sagada::request_destroy(req2);
        sagada::response_destroy(r2);

        let r3 = sagada::test_get(app, "/auth", dispatch);
        assert(sagada::resp_status(r3) == 401);
        sagada::response_destroy(r3);
    }

    // 3. JSON extractor + stdlib json::parse + Axum 415/400/422 rejections
    {
        let r_ok = sagada::test_post_json(app, "/users", "{\"name\":\"Ada\",\"age\":36}", dispatch);
        assert(sagada::resp_status(r_ok) == 201);
        assert(sagada::resp_body(r_ok)[..] == "{\"greeting\":\"hello Ada\",\"next_age\":37}");
        sagada::response_destroy(r_ok);

        // Missing Content-Type -> 415 Unsupported Media Type
        let r_415 = sagada::test_post(app, "/users", "{\"name\":\"Ada\",\"age\":36}", dispatch);
        assert(sagada::resp_status(r_415) == 415);
        sagada::response_destroy(r_415);

        // Invalid JSON syntax -> 400 Bad Request
        let r_400 = sagada::test_post_json(app, "/users", "{broken", dispatch);
        assert(sagada::resp_status(r_400) == 400);
        sagada::response_destroy(r_400);

        // Missing required field -> 422 Unprocessable Entity
        let r_422 = sagada::test_post_json(app, "/users", "{\"name\":\"Ada\"}", dispatch);
        assert(sagada::resp_status(r_422) == 422);
        sagada::response_destroy(r_422);
    }

    // 4. Shared StateStore mutations
    {
        let r1 = sagada::test_post(app, "/hit", "", dispatch);
        let r2 = sagada::test_post(app, "/hit", "", dispatch);
        assert(sagada::resp_body(r1)[..] == "prod:11");
        assert(sagada::resp_body(r2)[..] == "prod:12");
        sagada::response_destroy(r1);
        sagada::response_destroy(r2);
    }

    // 5. Set-Cookie formatting
    {
        let r = sagada::test_get(app, "/login", dispatch);
        let sc, ok = sagada::resp_header(r, "Set-Cookie");
        assert(ok && sc[..] == "sid=xyz999; Path=/; Max-Age=3600; HttpOnly; Secure; SameSite=Strict");
        sagada::response_destroy(r);
    }

    sagada::router_destroy(app);
    sagada::state_destroy(store);
    print("test_extractors: ALL PASSED!\n");
}
