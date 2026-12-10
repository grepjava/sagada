// examples/rest_api.goose — Full JSON CRUD REST API on Sagada + Baguio.
// Demonstrates nested routers (`/api/v1`), shared `StateStore`, `Json` extractor
// with stdlib `json`, CORS + RequestId + NormalizePath layers, custom Bearer
// auth middleware, and a live end-to-end TCP CRUD self-test.
import std;
import json;
import baguio from "../../baguio";
import sagada from "..";

const R_CREATE_TODO: i64 = 1;
const R_GET_TODO: i64    = 2;
const R_UPDATE_TODO: i64 = 3;
const R_DELETE_TODO: i64 = 4;

const MW_AUTH: i64 = 100;

fn auth_middleware(ctx: sagada::Context, mw_id: i64, phase: i64,
                   resp: sagada::Response) -> sagada::Response {
    if mw_id == MW_AUTH && phase == sagada::MW_BEFORE {
        let tok, ok = sagada::bearer_token(ctx);
        if !ok || tok[..] != "secret-token" {
            return sagada::error_json(sagada::STATUS_UNAUTHORIZED, "invalid or missing bearer token");
        }
        sagada::ext_set(ctx, "actor", "admin");
        return sagada::mw_continue();
    }
    return resp;
}

fn api_dispatch(ctx: sagada::Context) -> sagada::Response {
    let hid = sagada::handler_id(ctx);

    if hid == R_CREATE_TODO {
        let raw, rc = sagada::extract_json_body(ctx);
        if rc != sagada::STATUS_OK { return sagada::json_rejection(rc); }
        var doc: json::Node[>..] = [];
        var decoded: u8[>..] = [];
        let root, err = json::parse(raw[..], doc, decoded);
        if err.len > 0 {
            return sagada::error_json(sagada::STATUS_BAD_REQUEST, err[..]);
        }
        let title_s, tok = json::as_string(json::member(root, "title"));
        if !tok || title_s.len == 0 {
            return sagada::error_json(sagada::STATUS_UNPROCESSABLE_ENTITY, "missing title");
        }
        let id = sagada::state_incr(ctx.state, "next_id");
        let id_str = str(id);
        let item_json = str("{\"id\":", id_str[..], ",\"title\":\"", title_s, "\",\"done\":false}");
        sagada::state_set(ctx.state, str("todo:", id_str[..])[..], item_json[..]);
        let r = sagada::json_raw(sagada::STATUS_CREATED, item_json[..]);
        let _ = sagada::with_header(r, "Location", str("/api/v1/todos/", id_str[..])[..]);
        return r;
    }

    if hid == R_GET_TODO {
        let id, _ = sagada::path_param(ctx, "id");
        let val, found = sagada::state_get(ctx.state, str("todo:", id[..])[..]);
        if !found {
            return sagada::error_json(sagada::STATUS_NOT_FOUND, "todo not found");
        }
        return sagada::json_raw(val[..]);
    }

    if hid == R_UPDATE_TODO {
        let id, _ = sagada::path_param(ctx, "id");
        let key = str("todo:", id[..]);
        if !sagada::state_contains(ctx.state, key[..]) {
            return sagada::error_json(sagada::STATUS_NOT_FOUND, "todo not found");
        }
        let raw, rc = sagada::extract_json_body(ctx);
        if rc != sagada::STATUS_OK { return sagada::json_rejection(rc); }
        var doc: json::Node[>..] = [];
        var decoded: u8[>..] = [];
        let root, err = json::parse(raw[..], doc, decoded);
        if err.len > 0 {
            return sagada::error_json(sagada::STATUS_BAD_REQUEST, err[..]);
        }
        let title_s, _ = json::as_string(json::member(root, "title"));
        let done_b, _  = json::as_bool(json::member(root, "done"));
        let done_str = if done_b { "true" } else { "false" };
        let item_json = str("{\"id\":", id[..], ",\"title\":\"", title_s, "\",\"done\":", done_str, "}");
        sagada::state_set(ctx.state, key[..], item_json[..]);
        return sagada::json_raw(item_json[..]);
    }

    if hid == R_DELETE_TODO {
        let id, _ = sagada::path_param(ctx, "id");
        let removed = sagada::state_remove(ctx.state, str("todo:", id[..])[..]);
        if !removed {
            return sagada::error_json(sagada::STATUS_NOT_FOUND, "todo not found");
        }
        return sagada::no_content();
    }

    return sagada::error_json(sagada::STATUS_NOT_FOUND, "route not found");
}

thread_fn api_worker(rt: baguio::CoroRuntime, wid: i64) {
    sagada::run_worker_with_mw(rt, wid, api_dispatch, auth_middleware);
}

fn crud_req(i: i64) -> const u8[:] {
    if i == 0 {
        return "GET /api/v1/todos/1 HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n";
    }
    if i == 1 {
        return "POST /api/v1/todos HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer secret-token\r\nContent-Type: application/json\r\nContent-Length: 23\r\nConnection: close\r\n\r\n{\"title\":\"Build Axum!\"}";
    }
    if i == 2 {
        return "GET /api/v1/todos/1 HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer secret-token\r\nConnection: close\r\n\r\n";
    }
    if i == 3 {
        return "PUT /api/v1/todos/1 HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer secret-token\r\nContent-Type: application/json\r\nContent-Length: 36\r\nConnection: close\r\n\r\n{\"title\":\"Ship Sagada!\",\"done\":true}";
    }
    if i == 4 {
        return "DELETE /api/v1/todos/1 HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer secret-token\r\nConnection: close\r\n\r\n";
    }
    return "GET /api/v1/todos/1 HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer secret-token\r\nConnection: close\r\n\r\n";
}

fn crud_expected_code(i: i64) -> i64 {
    if i == 0 { return 401; }
    if i == 1 { return 201; }
    if i == 2 { return 200; }
    if i == 3 { return 200; }
    if i == 4 { return 204; }
    return 404;
}

coro fn crud_client(crt: baguio::CoroRuntime, port: i64, done: baguio::UnboundedChannel) -> i64
    yield baguio::Wait resume baguio::Event
{
    var i: i64 = 0;
    while i < 6 {
        let s, cst = baguio::tcp_connect(crt, "127.0.0.1", port);
        assert(baguio::is_valid(s));
        if cst == 0 {
            loop {
                let _ = yield baguio::wait_writable(s);
                if baguio::tcp_finish_connect(s) == 1 { break; }
            }
        }
        let resp = sagada::response_new(0);
        var op = sagada::http_client_begin(s, crud_req(i), resp);
        loop {
            let st = sagada::http_client_try_step(op);
            if st <= 0 { break; }
            let ev = yield sagada::http_client_wait(op, st);
            if ev == baguio::Event.Cancelled { break; }
        }
        let code = sagada::resp_status(resp);
        assert(code == crud_expected_code(i));
        {
            let body = sagada::resp_body(resp);
            print("step ", i + 1, " -> HTTP ", code, " ", body[..], "\n");
        }
        sagada::http_client_destroy(op);
        sagada::response_destroy(resp);
        baguio::close(s);
        i += 1;
    }
    baguio::send_raw(done, 1);
    return 1;
}

fn step_crud(f: crud_client&, ev: baguio::Event) -> baguio::PollStep {
    return baguio::poll_coro(f, ev);
}

thread_fn crud_worker(rt: baguio::CoroRuntime, wid: i64) {
    baguio::coro_worker_loop<crud_client>(rt, wid, step_crud);
}

fn main() {
    let store = sagada::state_new();

    // Build nested `/api/v1` router
    let todos = sagada::router_new();
    let _ = sagada::post(todos, "/todos", R_CREATE_TODO);
    let _ = sagada::get(todos, "/todos/:id", R_GET_TODO);
    let _ = sagada::put(todos, "/todos/:id", R_UPDATE_TODO);
    let _ = sagada::delete(todos, "/todos/:id", R_DELETE_TODO);

    let app = sagada::router_new();
    sagada::with_state(app, store);
    assert(sagada::nest(app, "/api/v1", todos));
    sagada::router_destroy(todos);

    // Attach Tower-style layers (outermost added last)
    sagada::layer_middleware(app, MW_AUTH);
    sagada::layer_cors_permissive(app);
    sagada::layer_normalize_path(app);
    sagada::layer_request_id(app, "x-request-id");

    var cfg = sagada::server_config_default();
    cfg.workers = 2;
    let srv, srv_tids = sagada::start_server(app, "127.0.0.1", 0, cfg, api_worker);
    print("Sagada REST API listening on 127.0.0.1:", srv.port, "\n");

    let ccrt = baguio::coro_runtime_new(1);
    let ctids = baguio::coro_start_workers(ccrt, crud_worker);
    let done = baguio::unbounded_channel_new();
    baguio::coro_spawn<crud_client>(ccrt, crud_client { crt: ccrt, port: srv.port, done: done });
    let _, _ = baguio::recv_blocking_raw(done);

    baguio::coro_wait_idle(ccrt);
    baguio::coro_close(ccrt, ctids[..]);
    baguio::destroy(done);

    sagada::stop_server(srv, srv_tids[..]);
    sagada::router_destroy(app);
    sagada::state_destroy(store);
    print("rest_api: CRUD demo completed successfully!\n");
}
