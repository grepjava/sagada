// examples/rest_api.goose — Ergonomic JSON CRUD REST API on Sagada + Baguio.
// Demonstrates enum route handlers (`handle(r: Api.Variant, ctx)`), typed path
// parameters, short-circuiting `json<T>` / `reject`, heterogeneous `IntoResponse`
// return types, typed `StateStore` (`state_put` / `state_get_typed`), enum
// middleware (`ApiMw.Auth`), `nest_owned`, chainable `.header(...)`, unified
// `start(..., bind_tcp(...))`, and a live end-to-end TCP CRUD self-test.
import std;
import baguio from "../../baguio";
import sagada from "..";

struct Todo {
    id: i64 = 0,
    title: u8[..128] = [],
    done: bool = false,
}

struct CreateTodoReq {
    title: u8[..128],
}

struct UpdateTodoReq {
    title: u8[..128],
    done: bool = false,
}

enum Api {
    CreateTodo,
    GetTodo    { id: i64 },
    UpdateTodo { id: i64 },
    DeleteTodo { id: i64 },
}

enum ApiMw {
    Auth { token: u8[..64] },
}

fn sagada::before(m: ApiMw.Auth, ctx: sagada::Context) -> sagada::Response {
    let tok, ok = sagada::bearer_token(ctx);
    if !ok || tok[..] != m.token[..] {
        return sagada::error_json(sagada::STATUS_UNAUTHORIZED, "invalid or missing bearer token");
    }
    sagada::ext_set(ctx, "actor", "admin");
    return sagada::mw_continue();
}

fn sagada::handle(r: Api.CreateTodo, ctx: sagada::Context) -> sagada::Response {
    let _ = r;
    let req = sagada::json<CreateTodoReq>(ctx);
    if req.title.len == 0 {
        sagada::reject(sagada::STATUS_UNPROCESSABLE_ENTITY, "missing title");
    }
    let id = sagada::state_incr(ctx.state, "next_id");
    let todo = Todo { id: id, title: req.title, done: false };
    sagada::state_put(ctx.state, str("todo:", id), todo);
    return sagada::json_response(sagada::STATUS_CREATED, todo)
        .header("Location", str("/api/v1/todos/", id));
}

fn sagada::handle(r: Api.GetTodo, ctx: sagada::Context) -> Todo {
    let todo, found = sagada::state_get_typed<Todo>(ctx.state, str("todo:", r.id));
    if !found {
        sagada::reject(sagada::STATUS_NOT_FOUND, "todo not found");
    }
    return todo;
}

fn sagada::handle(r: Api.UpdateTodo, ctx: sagada::Context) -> Todo {
    let key = str("todo:", r.id);
    if !sagada::state_contains(ctx.state, key[..]) {
        sagada::reject(sagada::STATUS_NOT_FOUND, "todo not found");
    }
    let req = sagada::json<UpdateTodoReq>(ctx);
    let todo = Todo { id: r.id, title: req.title, done: req.done };
    sagada::state_put(ctx.state, key[..], todo);
    return todo;
}

fn sagada::handle(r: Api.DeleteTodo, ctx: sagada::Context) -> i64 {
    if !sagada::state_remove(ctx.state, str("todo:", r.id)) {
        sagada::reject(sagada::STATUS_NOT_FOUND, "todo not found");
    }
    return sagada::STATUS_NO_CONTENT;
}

thread_fn api_worker(rt: baguio::CoroRuntime, wid: i64) {
    sagada::run_routes_mw<Api, ApiMw>(rt, wid);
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
        // Title with embedded quotes verifies typed JSON escaping (no JSON injection!)
        return "PUT /api/v1/todos/1 HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer secret-token\r\nContent-Type: application/json\r\nContent-Length: 40\r\nConnection: close\r\n\r\n{\"title\":\"Ship \\\"Sagada\\\"!\",\"done\":true}";
    }
    if i == 4 {
        return "GET /api/v1/todos/not-an-id HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer secret-token\r\nConnection: close\r\n\r\n";
    }
    if i == 5 {
        return "DELETE /api/v1/todos/1 HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer secret-token\r\nConnection: close\r\n\r\n";
    }
    return "GET /api/v1/todos/1 HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer secret-token\r\nConnection: close\r\n\r\n";
}

fn crud_expected_code(i: i64) -> i64 {
    if i == 0 { return 401; }
    if i == 1 { return 201; }
    if i == 2 { return 200; }
    if i == 3 { return 200; }
    if i == 4 { return 400; }
    if i == 5 { return 204; }
    return 404;
}

coro fn crud_client(crt: baguio::CoroRuntime, port: i64, done: baguio::UnboundedChannel) -> i64
    yield baguio::Wait resume baguio::Event
{
    var i: i64 = 0;
    while i < 7 {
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
            if i == 1 {
                let loc, lok = sagada::resp_header(resp, "Location");
                assert(lok && loc[..] == "/api/v1/todos/1");
            }
            if i == 3 {
                // Verify round-tripped JSON properly escapes the embedded quotes
                assert(body[..] == "{\"id\":1,\"title\":\"Ship \\\"Sagada\\\"!\",\"done\":true}");
            }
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

    // Build nested `/api/v1` router using route enum variants
    let todos = sagada::router_new();
    let _ = sagada::post<Api>(todos, "/todos", "CreateTodo");
    let _ = sagada::get<Api>(todos, "/todos/:id", "GetTodo");
    let _ = sagada::put<Api>(todos, "/todos/:id", "UpdateTodo");
    let _ = sagada::delete<Api>(todos, "/todos/:id", "DeleteTodo");

    let app = sagada::router_new();
    sagada::with_state(app, store);
    assert(sagada::nest_owned(app, "/api/v1", todos));

    // Attach Tower-style layers (outermost added last)
    sagada::layer_mw<ApiMw>(app, ApiMw.Auth { token: "secret-token" });
    sagada::layer_cors_permissive(app);
    sagada::layer_normalize_path(app);
    sagada::layer_request_id(app, "x-request-id");

    var cfg = sagada::server_config_default();
    cfg.workers = 2;
    let srv, srv_tids = sagada::start(app, sagada::bind_tcp("127.0.0.1", 0), cfg, api_worker);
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
