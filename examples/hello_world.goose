// examples/hello_world.goose — Concise Axum-style Sagada quickstart on baguio.
// Uses a route enum with per-variant `sagada::handle` functions, typed path
// parameters, heterogeneous `IntoResponse` return types, and unified `bind_tcp`.
import std;
import baguio from "../../baguio";
import sagada from "..";

struct Greeting {
    greeting: u8[..96],
}

struct Health {
    status: u8[..16],
}

enum App {
    Root,
    Hello { name: u8[..64] },
    Health,
}

fn sagada::handle(r: App.Root, ctx: sagada::Context) -> const u8[:] {
    let _ = r;
    let _ = ctx;
    return "Hello from Sagada + Baguio!";
}

fn sagada::handle(r: App.Hello, ctx: sagada::Context) -> Greeting {
    let _ = ctx;
    var g = Greeting { greeting: [] };
    g.greeting.append("Hello, ");
    g.greeting.append(r.name[..]);
    g.greeting.append("!");
    return g;
}

fn sagada::handle(r: App.Health, ctx: sagada::Context) -> Health {
    let _ = r;
    let _ = ctx;
    return Health { status: "ok" };
}

thread_fn worker(rt: baguio::CoroRuntime, wid: i64) {
    sagada::run_routes<App>(rt, wid);
}

fn demo_path(idx: i64) -> const u8[:] {
    if idx == 0 { return "/"; }
    if idx == 1 { return "/hello/Goose"; }
    return "/health";
}

coro fn demo_client(crt: baguio::CoroRuntime, port: i64, done: baguio::UnboundedChannel) -> i64
    yield baguio::Wait resume baguio::Event
{
    var idx: i64 = 0;
    while idx < 3 {
        let s, cst = baguio::tcp_connect(crt, "127.0.0.1", port);
        assert(baguio::is_valid(s));
        if cst == 0 {
            loop {
                let _ = yield baguio::wait_writable(s);
                if baguio::tcp_finish_connect(s) == 1 { break; }
            }
        }
        let resp = sagada::response_new(0);
        var op = sagada::HttpClientOp {
            stream: baguio::IoReg { .. },
            reader: baguio::BufReader { io: baguio::IoReg { .. }, handle: 0 },
            writer: baguio::BufWriter { io: baguio::IoReg { .. }, handle: 0 },
            resp: resp,
            ..
        };
        {
            let p = demo_path(idx);
            let req_wire = str("GET ", p, " HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n");
            op = sagada::http_client_begin(s, req_wire[..], resp);
        }
        loop {
            let st = sagada::http_client_try_step(op);
            if st <= 0 { break; }
            let ev = yield sagada::http_client_wait(op, st);
            if ev == baguio::Event.Cancelled { break; }
        }
        {
            let body = sagada::resp_body(resp);
            let rid, _ = sagada::resp_header(resp, "x-request-id");
            print("GET ", demo_path(idx), " -> ", sagada::resp_status(resp),
                  " [req-id=", rid[..], "] ", body[..], "\n");
        }
        sagada::http_client_destroy(op);
        sagada::response_destroy(resp);
        baguio::close(s);
        idx += 1;
    }
    baguio::send_raw(done, 1);
    return 1;
}

fn step_demo(f: demo_client&, ev: baguio::Event) -> baguio::PollStep {
    return baguio::poll_coro(f, ev);
}

thread_fn demo_worker(rt: baguio::CoroRuntime, wid: i64) {
    baguio::coro_worker_loop<demo_client>(rt, wid, step_demo);
}

fn main() {
    let app = sagada::router_new();
    let _ = sagada::get<App>(app, "/", "Root");
    let _ = sagada::get<App>(app, "/hello/:name", "Hello");
    let _ = sagada::get<App>(app, "/health", "Health");
    sagada::layer_request_id(app, "x-request-id");

    var cfg = sagada::server_config_default();
    cfg.workers = 2;
    let srv, srv_tids = sagada::start(app, sagada::bind_tcp("127.0.0.1", 0), cfg, worker);
    print("Sagada hello_world listening on 127.0.0.1:", srv.port, "\n");

    let ccrt = baguio::coro_runtime_new(1);
    let ctids = baguio::coro_start_workers(ccrt, demo_worker);
    let done = baguio::unbounded_channel_new();
    baguio::coro_spawn<demo_client>(ccrt, demo_client { crt: ccrt, port: srv.port, done: done });
    let _, _ = baguio::recv_blocking_raw(done);

    baguio::coro_wait_idle(ccrt);
    baguio::coro_close(ccrt, ctids[..]);
    baguio::destroy(done);

    sagada::stop_server(srv, srv_tids[..]);
    sagada::router_destroy(app);
}
