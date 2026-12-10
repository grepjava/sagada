// examples/observability_server.goose — Runnable Phase 10 Observability Demo:
//   - Built-in Prometheus `/metrics` endpoint combining `ServerMetrics` + `baguio::Runtime` telemetry
//   - W3C Trace Context Level 1 (`traceparent` / `tracestate`) propagation
//   - Structured RFC 8259 JSON access logs via `layer_trace_json_with_sink`
import std;
import baguio from "../../baguio";
import sagada from "..";

const R_HELLO: i64   = 1;
const R_METRICS: i64 = 2;

fn bg_job(ctx: baguio::WorkerContext&) {
    baguio::complete_raw(ctx, ctx.arg0 + 1);
}

thread_fn bg_worker(rt: baguio::Runtime, wid: i64) {
    baguio::run_raw_worker(rt, wid, bg_job);
}

fn handler(ctx: sagada::Context) -> sagada::Response {
    match ctx.handler_id {
        R_HELLO => {
            let tid = sagada::trace_id(ctx);
            let sid = sagada::span_id(ctx);
            var out: u8[>..] = [];
            out.append("{\"hello\":\"sagada\",\"trace_id\":\"");
            out.append(tid[..]);
            out.append("\",\"span_id\":\"");
            out.append(sid[..]);
            out.append("\"}");
            return sagada::json_raw(sagada::STATUS_OK, out[..]);
        },
        R_METRICS => {
            return sagada::prometheus_handler(ctx);
        },
        _ => {
            return sagada::not_found("not found");
        },
    }
}

thread_fn srv_worker(rt: baguio::CoroRuntime, wid: i64) {
    sagada::run_worker(rt, wid, handler);
}

coro fn demo_client(crt: baguio::CoroRuntime, port: i64, done: baguio::UnboundedChannel) -> i64
    yield baguio::Wait resume baguio::Event
{
    let stream, st = baguio::tcp_connect(crt, "127.0.0.1", port);
    assert(baguio::is_valid(stream));
    if st == 0 {
        loop {
            let _ = yield baguio::wait_writable(stream);
            if baguio::tcp_finish_connect(stream) == 1 { break; }
        }
    }
    let reader = baguio::buf_reader_new(stream, 16384);
    let writer = baguio::buf_writer_new(stream, 4096);

    let _ = baguio::buf_writer_write(writer,
        "GET /hello HTTP/1.1\r\nHost: localhost\r\nConnection: keep-alive\r\ntraceparent: 00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01\r\n\r\n");
    while baguio::buf_writer_try_flush(writer) == baguio::IO_WOULD_BLOCK {
        let _ = yield baguio::wait_writable(stream);
    }
    var cl: i64 = 0;
    loop {
        var n: i64 = 0;
        var end_h = false;
        {
            var line: u8[>..] = [];
            n = baguio::buf_reader_try_read_line(reader, line);
            if n > 0 {
                if n == 2 && line[0] == 13 && line[1] == 10 { end_h = true; }
                else if sagada::sagada_ascii_istarts_with(line[..], "Content-Length: ") {
                    let v, ok = sagada::parse_i64(line[16..line.len - 2]);
                    if ok { cl = v; }
                }
            }
        }
        if n == baguio::IO_WOULD_BLOCK { let _ = yield baguio::wait_readable(stream); continue; }
        if end_h { break; }
    }
    if cl > 0 {
        loop {
            var n: i64 = 0;
            {
                var body: u8[>..] = [];
                n = baguio::buf_reader_try_read_exact(reader, cl, body);
                if n == cl { print("GET /hello -> ", body[..], "\n"); }
            }
            if n == baguio::IO_WOULD_BLOCK { let _ = yield baguio::wait_readable(stream); continue; }
            break;
        }
    }

    let _ = baguio::buf_writer_write(writer,
        "GET /metrics HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n");
    while baguio::buf_writer_try_flush(writer) == baguio::IO_WOULD_BLOCK {
        let _ = yield baguio::wait_writable(stream);
    }
    cl = 0;
    loop {
        var n: i64 = 0;
        var end_h = false;
        {
            var line: u8[>..] = [];
            n = baguio::buf_reader_try_read_line(reader, line);
            if n > 0 {
                if n == 2 && line[0] == 13 && line[1] == 10 { end_h = true; }
                else if sagada::sagada_ascii_istarts_with(line[..], "Content-Length: ") {
                    let v, ok = sagada::parse_i64(line[16..line.len - 2]);
                    if ok { cl = v; }
                }
            }
        }
        if n == baguio::IO_WOULD_BLOCK { let _ = yield baguio::wait_readable(stream); continue; }
        if end_h { break; }
    }
    if cl > 0 {
        loop {
            var n: i64 = 0;
            {
                var body: u8[>..] = [];
                n = baguio::buf_reader_try_read_exact(reader, cl, body);
                if n == cl { print("GET /metrics -> ", cl, " bytes of Prometheus 0.0.4 exposition\n"); }
            }
            if n == baguio::IO_WOULD_BLOCK { let _ = yield baguio::wait_readable(stream); continue; }
            break;
        }
    }

    baguio::buf_reader_destroy(reader);
    baguio::buf_writer_destroy(writer);
    baguio::shutdown_write(stream);
    baguio::close(stream);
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
    let bg_rt = baguio::runtime_new(2);
    let bg_tids = baguio::start_workers(bg_rt, bg_worker);
    for i in 4 {
        let jh = baguio::spawn_raw(bg_rt, 1, i, 0);
        let _, _ = baguio::join_raw(jh);
    }

    let store = sagada::state_new();
    sagada::attach_baguio_runtime(store, bg_rt);
    let sink = sagada::log_sink_new(16);

    let app = sagada::router_new();
    sagada::with_state(app, store);
    let _ = sagada::get(app, "/hello", R_HELLO);
    let _ = sagada::get(app, "/metrics", R_METRICS);
    sagada::layer_trace_json_with_sink(app, sink, false);
    sagada::layer_request_id(app);

    var cfg = sagada::server_config_default();
    cfg.workers = 2;
    let srv, srv_tids = sagada::start_server(app, "127.0.0.1", 0, cfg, srv_worker);
    print("Sagada Observability Server listening on http://127.0.0.1:", srv.port, "\n");

    let cli = baguio::coro_runtime_new(1);
    let cli_tids = baguio::coro_start_workers(cli, demo_worker);
    let done = baguio::unbounded_channel_new();
    baguio::coro_spawn<demo_client>(cli, demo_client { crt: cli, port: srv.port, done: done });
    let _, _ = baguio::recv_blocking_raw(done);
    baguio::coro_wait_idle(cli);
    baguio::coro_close(cli, cli_tids[..]);
    baguio::destroy(done);

    if sagada::log_sink_count(sink) > 0 {
        let line, ok = sagada::log_sink_get(sink, 0);
        if ok { print("Structured JSON log[0]: ", line[..], "\n"); }
    }

    sagada::stop_server(srv, srv_tids[..]);
    baguio::shutdown(bg_rt);
    baguio::join_workers(bg_tids[..]);
    baguio::destroy(bg_rt);
    sagada::router_destroy(app);
    sagada::log_sink_destroy(sink);
    sagada::state_destroy(store);
}
