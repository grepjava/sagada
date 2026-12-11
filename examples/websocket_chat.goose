// examples/websocket_chat.goose — Live RFC 6455 WebSocket + Server-Sent Events
// async `coro fn` server on Sagada + Baguio, with an automated end-to-end demo client.
import std;
import baguio from "../../baguio";
import sagada from "..";

const R_WS: i64     = 1;
const R_EVENTS: i64 = 2;

coro fn realtime_dispatch(ctx: sagada::Context) -> sagada::Response
    yield baguio::Wait resume baguio::Event
{
    let hid = sagada::handler_id(ctx);

    if hid == R_WS {
        let ws = sagada::ws_begin_upgrade(ctx);
        if !ws.ok {
            return sagada::bad_request("expected websocket upgrade");
        }
        while !sagada::ws_try_flush(ws) {
            let ev = yield sagada::ws_wait_writable(ws);
            if ev == baguio::Event.Closed || ev == baguio::Event.Cancelled {
                sagada::ws_destroy(ws);
                return sagada::response_upgraded();
            }
        }
        loop {
            let ev = sagada::ws_try_next(ws);
            if ev.kind == sagada::WS_WOULD_BLOCK {
                let wev = yield sagada::ws_wait_readable(ws);
                if wev == baguio::Event.Closed || wev == baguio::Event.Cancelled { break; }
                continue;
            }
            if ev.kind == sagada::WS_EOF || ev.kind == sagada::WS_ERROR { break; }
            if ev.kind == sagada::WS_CLOSE {
                { sagada::ws_queue_close(ws, ev.close_code, "goodbye"); }
                while !sagada::ws_try_flush(ws) {
                    let _ = yield sagada::ws_wait_writable(ws);
                }
                break;
            }
            if ev.kind == sagada::WS_TEXT {
                let seq = sagada::state_incr(ctx.state, "ws_msgs");
                {
                    let msg = sagada::ws_payload(ws);
                    sagada::ws_queue_text(ws, str("[#", str(seq)[..], "] ", msg[..])[..]);
                }
                while !sagada::ws_try_flush(ws) {
                    let wev = yield sagada::ws_wait_writable(ws);
                    if wev == baguio::Event.Closed || wev == baguio::Event.Cancelled { break; }
                }
            }
        }
        sagada::ws_destroy(ws);
        return sagada::response_upgraded();
    }

    if hid == R_EVENTS {
        let sse = sagada::sse_begin(ctx);
        if !sse.ok { return sagada::internal_error("sse init failed"); }
        var step: i64 = 1;
        while step <= 3 {
            {
                let id_s = str(step);
                sagada::sse_queue_event(sse, "update", str("heartbeat-", id_s[..])[..], id_s[..], 0);
            }
            while !sagada::sse_try_flush(sse) {
                let ev = yield sagada::sse_wait_writable(sse);
                if ev == baguio::Event.Closed || ev == baguio::Event.Cancelled {
                    return sagada::response_upgraded();
                }
            }
            let _ = yield baguio::wait_sleep_ms(5);
            step += 1;
        }
        return sagada::response_upgraded();
    }

    return sagada::not_found("Not Found");
}

fn make_rt(ctx: sagada::Context) -> realtime_dispatch {
    return realtime_dispatch { ctx: ctx };
}

thread_fn rt_worker(rt: baguio::CoroRuntime, wid: i64) {
    sagada::run_async_worker<realtime_dispatch>(rt, wid, make_rt);
}

coro fn demo_realtime_client(crt: baguio::CoroRuntime, port: i64, done: baguio::UnboundedChannel) -> i64
    yield baguio::Wait resume baguio::Event
{
    // 1. WebSocket chat session
    {
        let s, cst = baguio::tcp_connect(crt, "127.0.0.1", port);
        assert(baguio::is_valid(s));
        if cst == 0 {
            loop {
                let _ = yield baguio::wait_writable(s);
                if baguio::tcp_finish_connect(s) == 1 { break; }
            }
        }
        let reader = baguio::buf_reader_new(s, 8192);
        let writer = baguio::buf_writer_new(s, 8192);
        let _ = baguio::buf_writer_write(writer,
            "GET /ws HTTP/1.1\r\nHost: localhost\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n");
        while baguio::buf_writer_try_flush(writer) == baguio::IO_WOULD_BLOCK {
            let _ = yield baguio::wait_writable(s);
        }
        // Drain 101 headers
        loop {
            var n: i64 = 0;
            var done_h = false;
            {
                var line: u8[>..] = [];
                n = baguio::buf_reader_try_read_line(reader, line);
                if n == 2 && line[0] == 13 && line[1] == 10 { done_h = true; }
            }
            if n == baguio::IO_WOULD_BLOCK { let _ = yield baguio::wait_readable(s); continue; }
            if n <= 0 || done_h { break; }
        }
        {
            let m1 = sagada::ws_encode_client_frame(sagada::WS_TEXT, "hello room!", true, 123456);
            let m2 = sagada::ws_encode_client_frame(sagada::WS_TEXT, "sagada rocks!", true, 654321);
            let mc = sagada::ws_encode_client_close(1000, "done", 999999);
            let _ = baguio::buf_writer_write(writer, m1[..]);
            let _ = baguio::buf_writer_write(writer, m2[..]);
            let _ = baguio::buf_writer_write(writer, mc[..]);
        }
        while baguio::buf_writer_try_flush(writer) == baguio::IO_WOULD_BLOCK {
            let _ = yield baguio::wait_writable(s);
        }

        let cws = sagada::WsConn {
            stream: baguio::as_io(s),
            reader: reader,
            writer: writer,
            decoder: sagada::sagada_ws_decoder_create_client(1048576),
            cancel: baguio::CancellationToken { .. },
            ok: true,
            closed: false,
        };
        var seen: i64 = 0;
        while seen < 3 {
            let ev = sagada::ws_try_next(cws);
            if ev.kind == sagada::WS_WOULD_BLOCK {
                let _ = yield sagada::ws_wait_readable(cws);
                continue;
            }
            if ev.kind == sagada::WS_TEXT {
                { print("WS recv: ", sagada::ws_payload(cws)[..], "\n"); }
            } else if ev.kind == sagada::WS_CLOSE {
                { print("WS close(", ev.close_code, "): ", sagada::ws_payload(cws)[..], "\n"); }
            }
            seen += 1;
        }
        sagada::ws_destroy(cws);
        baguio::buf_reader_destroy(reader);
        baguio::buf_writer_destroy(writer);
        baguio::close(s);
    }

    // 2. SSE stream session
    {
        let s, cst = baguio::tcp_connect(crt, "127.0.0.1", port);
        assert(baguio::is_valid(s));
        if cst == 0 {
            loop {
                let _ = yield baguio::wait_writable(s);
                if baguio::tcp_finish_connect(s) == 1 { break; }
            }
        }
        let reader = baguio::buf_reader_new(s, 8192);
        let writer = baguio::buf_writer_new(s, 8192);
        let _ = baguio::buf_writer_write(writer,
            "GET /events HTTP/1.1\r\nHost: localhost\r\nAccept: text/event-stream\r\n\r\n");
        while baguio::buf_writer_try_flush(writer) == baguio::IO_WOULD_BLOCK {
            let _ = yield baguio::wait_writable(s);
        }
        let sink = sagada::response_new(200);
        loop {
            var n: i64 = 0;
            {
                var chunk: u8[>..] = [];
                n = baguio::buf_reader_try_read(reader, 4096, chunk);
                if n > 0 { sagada::sagada_resp_append_body(sink.handle, chunk[..]); }
            }
            if n == baguio::IO_WOULD_BLOCK {
                let ev = yield baguio::wait_readable(s);
                if ev == baguio::Event.Cancelled { break; }
                continue;
            }
            if n <= 0 { break; }
        }
        {
            print("SSE stream received (", sagada::resp_body(sink).len, " bytes)\n");
        }
        sagada::response_destroy(sink);
        baguio::buf_reader_destroy(reader);
        baguio::buf_writer_destroy(writer);
        baguio::close(s);
    }

    baguio::send_raw(done, 1);
    return 1;
}

fn step_rc(f: demo_realtime_client&, ev: baguio::Event) -> baguio::PollStep {
    return baguio::poll_coro(f, ev);
}

thread_fn rc_worker(rt: baguio::CoroRuntime, wid: i64) {
    baguio::coro_worker_loop<demo_realtime_client>(rt, wid, step_rc);
}

fn main() {
    let store = sagada::state_new();
    let app = sagada::router_new();
    sagada::with_state(app, store);
    let _ = sagada::get(app, "/ws", R_WS);
    let _ = sagada::get(app, "/events", R_EVENTS);

    var cfg = sagada::server_config_default();
    cfg.workers = 2;
    let srv, srv_tids = sagada::start_async_server<realtime_dispatch>(
        app, "127.0.0.1", 0, cfg, rt_worker
    );
    print("Sagada realtime (WS + SSE) listening on 127.0.0.1:", srv.port, "\n");

    let ccrt = baguio::coro_runtime_new(1);
    let ctids = baguio::coro_start_workers(ccrt, rc_worker);
    let done = baguio::unbounded_channel_new();
    baguio::coro_spawn<demo_realtime_client>(ccrt, demo_realtime_client {
        crt: ccrt, port: srv.port, done: done,
    });
    let _, _ = baguio::recv_blocking_raw(done);

    baguio::coro_wait_idle(ccrt);
    baguio::coro_close(ccrt, ctids[..]);
    baguio::destroy(done);

    let snap = sagada::metrics_snapshot(srv.metrics);
    print("websocket_chat: done (ws_upgrades=", snap.ws_upgrades,
          " sse_streams=", snap.sse_streams, ")\n");

    sagada::stop_server(srv, srv_tids[..]);
    sagada::router_destroy(app);
    sagada::state_destroy(store);
}
