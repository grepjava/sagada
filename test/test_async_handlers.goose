// Test Suite 6: Async (`coro fn`) Handlers, Request Timeout Layer (504),
// baguio::Channel coordination, and live Server-Sent Events (SSE) over TCP.
import std;
import baguio from "../../baguio";
import sagada from "..";

const R_FAST: i64 = 1;
const R_SLOW: i64 = 2;
const R_SSE: i64  = 3;

coro fn async_dispatch(ctx: sagada::Context) -> sagada::Response
    yield baguio::Wait resume baguio::Event
{
    let hid = sagada::handler_id(ctx);
    if hid == R_FAST {
        let _ = yield baguio::wait_sleep_ms(5);
        return sagada::text("fast-async-ok");
    }
    if hid == R_SLOW {
        // Sleeps 500ms, but route has 40ms timeout layer -> server returns 504 Gateway Timeout!
        let _ = yield baguio::wait_sleep_ms(500);
        return sagada::text("should-have-timed-out");
    }
    if hid == R_SSE {
        let sse = sagada::sse_begin(ctx);
        if !sse.ok {
            return sagada::internal_error("sse start failed");
        }
        {
            sagada::sse_queue_comment(sse, "connected");
            sagada::sse_queue_event(sse, "tick", "msg-1", "1", 0);
        }
        while !sagada::sse_try_flush(sse) {
            let ev = yield sagada::sse_wait_writable(sse);
            if ev == baguio::Event.Closed || ev == baguio::Event.Cancelled {
                return sagada::response_upgraded();
            }
        }

        let _ = yield baguio::wait_sleep_ms(5);
        {
            sagada::sse_queue_event(sse, "tick", "lineA\nlineB", "2", 1000);
        }
        while !sagada::sse_try_flush(sse) {
            let ev = yield sagada::sse_wait_writable(sse);
            if ev == baguio::Event.Closed || ev == baguio::Event.Cancelled { break; }
        }
        return sagada::response_upgraded();
    }
    return sagada::not_found("not found");
}

fn make_async(ctx: sagada::Context) -> async_dispatch {
    return async_dispatch { ctx: ctx };
}

thread_fn async_srv_worker(rt: baguio::CoroRuntime, wid: i64) {
    sagada::run_async_worker<async_dispatch>(rt, wid, make_async);
}

coro fn run_async_tests(crt: baguio::CoroRuntime, port: i64, done: baguio::UnboundedChannel) -> i64
    yield baguio::Wait resume baguio::Event
{
    // 1. Test /fast (200 OK after 5ms async sleep)
    {
        let s, cst = baguio::tcp_connect(crt, "127.0.0.1", port);
        assert(baguio::is_valid(s));
        if cst == 0 {
            loop {
                let _ = yield baguio::wait_writable(s);
                let fst = baguio::tcp_finish_connect(s);
                if fst == 1 { break; }
            }
        }
        let resp = sagada::response_new(0);
        var op = sagada::http_client_begin(s,
            "GET /fast HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n", resp);
        var ok = false;
        loop {
            let st = sagada::http_client_try_step(op);
            if st <= 0 { ok = (st == sagada::HTTP_CLIENT_DONE); break; }
            let ev = yield sagada::http_client_wait(op, st);
            if ev == baguio::Event.Cancelled { break; }
        }
        assert(ok);
        assert(sagada::resp_status(resp) == 200);
        { assert(sagada::resp_body(resp)[..] == "fast-async-ok"); }
        sagada::http_client_destroy(op);
        sagada::response_destroy(resp);
        baguio::close(s);
    }

    // 2. Test /slow (504 Gateway Timeout via route_layer_timeout_ms(40)!)
    {
        let s, cst = baguio::tcp_connect(crt, "127.0.0.1", port);
        assert(baguio::is_valid(s));
        if cst == 0 {
            loop {
                let _ = yield baguio::wait_writable(s);
                let fst = baguio::tcp_finish_connect(s);
                if fst == 1 { break; }
            }
        }
        let resp = sagada::response_new(0);
        var op = sagada::http_client_begin(s,
            "GET /slow HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n", resp);
        var ok = false;
        loop {
            let st = sagada::http_client_try_step(op);
            if st <= 0 { ok = (st == sagada::HTTP_CLIENT_DONE); break; }
            let ev = yield sagada::http_client_wait(op, st);
            if ev == baguio::Event.Cancelled { break; }
        }
        assert(ok);
        assert(sagada::resp_status(resp) == 504);
        sagada::http_client_destroy(op);
        sagada::response_destroy(resp);
        baguio::close(s);
    }

    // 3. Test /events (SSE text/event-stream)
    {
        let s, cst = baguio::tcp_connect(crt, "127.0.0.1", port);
        assert(baguio::is_valid(s));
        if cst == 0 {
            loop {
                let _ = yield baguio::wait_writable(s);
                let fst = baguio::tcp_finish_connect(s);
                if fst == 1 { break; }
            }
        }
        let reader = baguio::buf_reader_new(s, 8192);
        let writer = baguio::buf_writer_new(s, 8192);
        let _ = baguio::buf_writer_write(writer,
            "GET /events HTTP/1.1\r\nHost: localhost\r\nAccept: text/event-stream\r\n\r\n");
        while baguio::buf_writer_try_flush(writer) == baguio::IO_WOULD_BLOCK {
            let _ = yield baguio::wait_writable(s);
        }

        // Accumulate entire SSE response into a C-backed Response body until EOF
        let sink = sagada::response_new(200);
        loop {
            var n: i64 = 0;
            {
                var chunk: u8[>..] = [];
                n = baguio::buf_reader_try_read(reader, 4096, chunk);
                if n > 0 {
                    sagada::sagada_resp_append_body(sink.handle, chunk[..]);
                }
            }
            if n == baguio::IO_WOULD_BLOCK {
                let ev = yield baguio::wait_readable(s);
                if ev == baguio::Event.Cancelled { break; }
                continue;
            }
            if n <= 0 { break; }
        }
        {
            let full = sagada::resp_body(sink);
            let expected = str(
                "HTTP/1.1 200 OK\r\n",
                "Content-Type: text/event-stream\r\n",
                "Cache-Control: no-cache\r\n",
                "Connection: close\r\n",
                "X-Accel-Buffering: no\r\n\r\n",
                ": connected\n\n",
                "event: tick\nid: 1\ndata: msg-1\n\n",
                "event: tick\nid: 2\nretry: 1000\ndata: lineA\ndata: lineB\n\n"
            );
            assert(full[..] == expected[..]);
        }
        sagada::response_destroy(sink);
        baguio::buf_reader_destroy(reader);
        baguio::buf_writer_destroy(writer);
        baguio::close(s);
    }

    baguio::send_raw(done, 1);
    return 1;
}

fn step_c(f: run_async_tests&, ev: baguio::Event) -> baguio::PollStep {
    return baguio::poll_coro(f, ev);
}

thread_fn c_worker(rt: baguio::CoroRuntime, wid: i64) {
    baguio::coro_worker_loop<run_async_tests>(rt, wid, step_c);
}

fn main() {
    let app = sagada::router_new();
    let _ = sagada::get(app, "/fast", R_FAST);
    let r_slow = sagada::get(app, "/slow", R_SLOW);
    sagada::route_layer_timeout_ms(app, r_slow, 40);
    let _ = sagada::get(app, "/events", R_SSE);

    var cfg = sagada::server_config_default();
    cfg.workers = 2;
    let srv, srv_tids = sagada::start_async_server<async_dispatch>(app, "127.0.0.1", 0, cfg, async_srv_worker);

    let ccrt = baguio::coro_runtime_new(1);
    let ctids = baguio::coro_start_workers(ccrt, c_worker);
    let done = baguio::unbounded_channel_new();

    baguio::coro_spawn<run_async_tests>(ccrt, run_async_tests { crt: ccrt, port: srv.port, done: done });
    let r, ok = baguio::recv_blocking_raw(done);
    assert(ok && r == 1);

    baguio::coro_wait_idle(ccrt);
    baguio::coro_close(ccrt, ctids[..]);
    baguio::destroy(done);

    let snap = sagada::metrics_snapshot(srv.metrics);
    assert(snap.timeouts == 1);
    assert(snap.sse_streams == 1);

    sagada::stop_server(srv, srv_tids[..]);
    sagada::router_destroy(app);
    print("test_async_handlers: ALL PASSED! (timeouts=", snap.timeouts, " sse=", snap.sse_streams, ")\n");
}
