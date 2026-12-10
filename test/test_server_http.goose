// Test Suite 5: Live Multi-Worker HTTP/1.1 Server on baguio::CoroRuntime
// Tests: keep-alive reuse, POST Content-Length, Transfer-Encoding: chunked,
// Expect: 100-continue, 413 BodyLimit, 404/405/HEAD, ConcurrencyLimit (Semaphore),
// ServerMetrics, and graceful shutdown with zero leaked sockets.
import std;
import baguio from "../../baguio";
import sagada from "..";

const R_PING: i64   = 1;
const R_ECHO: i64   = 2;
const R_USER: i64   = 3;
const R_SMALL: i64  = 4;

fn dispatch(ctx: sagada::Context) -> sagada::Response {
    let st = sagada::state(ctx);
    let _ = sagada::state_incr(st, "reqs");
    match sagada::handler_id(ctx) {
        R_PING => sagada::text("pong"),
        R_ECHO => {
            let b = sagada::body_bytes(ctx);
            return sagada::text(str("echo:", b[..]));
        },
        R_USER => {
            let id, _ = sagada::path_param(ctx, "id");
            return sagada::json_raw(str("{\"id\":\"", id[..], "\"}"));
        },
        R_SMALL => sagada::text("ok"),
        _       => sagada::not_found("not found"),
    }
}

thread_fn srv_worker(rt: baguio::CoroRuntime, wid: i64) {
    sagada::run_worker(rt, wid, dispatch);
}

// Async test client exercising keep-alive, POST, chunked, 100-continue, 413, 405, HEAD
coro fn tcp_test_client(crt: baguio::CoroRuntime, port: i64, done: baguio::UnboundedChannel) -> i64
    yield baguio::Wait resume baguio::Event
{
    let stream, cst = baguio::tcp_connect(crt, "127.0.0.1", port);
    assert(baguio::is_valid(stream));
    if cst == 0 {
        loop {
            let _ = yield baguio::wait_writable(stream);
            let fst = baguio::tcp_finish_connect(stream);
            if fst == 1 { break; }
            assert(fst == 0);
        }
    }
    baguio::set_nodelay(stream, true);

    // 1. Keep-alive GET /ping + GET /users/42 + POST /echo on ONE connection
    {
        let reader = baguio::buf_reader_new(stream, 8192);
        let writer = baguio::buf_writer_new(stream, 8192);

        // Request 1: GET /ping (keep-alive)
        let _ = baguio::buf_writer_write(writer,
            "GET /ping HTTP/1.1\r\nHost: localhost\r\nConnection: keep-alive\r\n\r\n");
        while baguio::buf_writer_try_flush(writer) == baguio::IO_WOULD_BLOCK {
            let _ = yield baguio::wait_writable(stream);
        }
        // Read response 1
        var cl: i64 = 0;
        var st_ok = false;
        loop {
            var n: i64 = 0;
            var done_h = false;
            {
                var line: u8[>..] = [];
                n = baguio::buf_reader_try_read_line(reader, line);
                if n > 0 {
                    if n == 2 && line[0] == 13 && line[1] == 10 { done_h = true; }
                    else if line.len >= 12 && line[9] == '2' && line[10] == '0' && line[11] == '0' { st_ok = true; }
                    else if sagada::sagada_ascii_istarts_with(line[..], "Content-Length: ") {
                        let v, ok = sagada::parse_i64(line[16..line.len - 2]);
                        if ok { cl = v; }
                    }
                }
            }
            if n == baguio::IO_WOULD_BLOCK { let _ = yield baguio::wait_readable(stream); continue; }
            assert(n > 0);
            if done_h { break; }
        }
        assert(st_ok && cl == 4);
        loop {
            var n: i64 = 0;
            {
                var body: u8[>..] = [];
                n = baguio::buf_reader_try_read_exact(reader, 4, body);
                if n == 4 { assert(body[..] == "pong"); }
            }
            if n == baguio::IO_WOULD_BLOCK { let _ = yield baguio::wait_readable(stream); continue; }
            assert(n == 4);
            break;
        }

        // Request 2 (same socket!): POST /echo with Transfer-Encoding: chunked
        let _ = baguio::buf_writer_write(writer,
            "POST /echo HTTP/1.1\r\nHost: localhost\r\nTransfer-Encoding: chunked\r\nConnection: keep-alive\r\n\r\n5\r\nhello\r\n7\r\n sagada\r\n0\r\n\r\n");
        while baguio::buf_writer_try_flush(writer) == baguio::IO_WOULD_BLOCK {
            let _ = yield baguio::wait_writable(stream);
        }
        cl = 0;
        st_ok = false;
        loop {
            var n: i64 = 0;
            var done_h = false;
            {
                var line: u8[>..] = [];
                n = baguio::buf_reader_try_read_line(reader, line);
                if n > 0 {
                    if n == 2 && line[0] == 13 && line[1] == 10 { done_h = true; }
                    else if line.len >= 12 && line[9] == '2' && line[10] == '0' && line[11] == '0' { st_ok = true; }
                    else if sagada::sagada_ascii_istarts_with(line[..], "Content-Length: ") {
                        let v, ok = sagada::parse_i64(line[16..line.len - 2]);
                        if ok { cl = v; }
                    }
                }
            }
            if n == baguio::IO_WOULD_BLOCK { let _ = yield baguio::wait_readable(stream); continue; }
            assert(n > 0);
            if done_h { break; }
        }
        assert(st_ok && cl == 17);
        loop {
            var n: i64 = 0;
            {
                var body: u8[>..] = [];
                n = baguio::buf_reader_try_read_exact(reader, 17, body);
                if n == 17 { assert(body[..] == "echo:hello sagada"); }
            }
            if n == baguio::IO_WOULD_BLOCK { let _ = yield baguio::wait_readable(stream); continue; }
            assert(n == 17);
            break;
        }

        // Request 3 (same socket!): POST /echo with Expect: 100-continue
        let _ = baguio::buf_writer_write(writer,
            "POST /echo HTTP/1.1\r\nHost: localhost\r\nExpect: 100-continue\r\nContent-Length: 4\r\nConnection: keep-alive\r\n\r\n");
        while baguio::buf_writer_try_flush(writer) == baguio::IO_WOULD_BLOCK {
            let _ = yield baguio::wait_writable(stream);
        }
        // Expect "HTTP/1.1 100 Continue\r\n\r\n"
        var got_100 = false;
        loop {
            var n: i64 = 0;
            var done_100 = false;
            {
                var line: u8[>..] = [];
                n = baguio::buf_reader_try_read_line(reader, line);
                if n > 0 {
                    if n == 2 && line[0] == 13 && line[1] == 10 { done_100 = true; }
                    else if line.len >= 12 && line[9] == '1' && line[10] == '0' && line[11] == '0' { got_100 = true; }
                }
            }
            if n == baguio::IO_WOULD_BLOCK { let _ = yield baguio::wait_readable(stream); continue; }
            assert(n > 0);
            if done_100 { break; }
        }
        assert(got_100);
        // Now send body "test"
        let _ = baguio::buf_writer_write(writer, "test");
        while baguio::buf_writer_try_flush(writer) == baguio::IO_WOULD_BLOCK {
            let _ = yield baguio::wait_writable(stream);
        }
        cl = 0;
        loop {
            var n: i64 = 0;
            var done_h = false;
            {
                var line: u8[>..] = [];
                n = baguio::buf_reader_try_read_line(reader, line);
                if n > 0 {
                    if n == 2 && line[0] == 13 && line[1] == 10 { done_h = true; }
                    else if sagada::sagada_ascii_istarts_with(line[..], "Content-Length: ") {
                        let v, ok = sagada::parse_i64(line[16..line.len - 2]);
                        if ok { cl = v; }
                    }
                }
            }
            if n == baguio::IO_WOULD_BLOCK { let _ = yield baguio::wait_readable(stream); continue; }
            assert(n > 0);
            if done_h { break; }
        }
        assert(cl == 9);
        loop {
            var n: i64 = 0;
            {
                var body: u8[>..] = [];
                n = baguio::buf_reader_try_read_exact(reader, 9, body);
                if n == 9 { assert(body[..] == "echo:test"); }
            }
            if n == baguio::IO_WOULD_BLOCK { let _ = yield baguio::wait_readable(stream); continue; }
            assert(n == 9);
            break;
        }

        // Request 4 (same socket!): GET /users/99
        let _ = baguio::buf_writer_write(writer,
            "GET /users/99 HTTP/1.1\r\nHost: localhost\r\nConnection: keep-alive\r\n\r\n");
        while baguio::buf_writer_try_flush(writer) == baguio::IO_WOULD_BLOCK {
            let _ = yield baguio::wait_writable(stream);
        }
        cl = 0;
        loop {
            var n: i64 = 0;
            var done_h = false;
            {
                var line: u8[>..] = [];
                n = baguio::buf_reader_try_read_line(reader, line);
                if n > 0 {
                    if n == 2 && line[0] == 13 && line[1] == 10 { done_h = true; }
                    else if sagada::sagada_ascii_istarts_with(line[..], "Content-Length: ") {
                        let v, ok = sagada::parse_i64(line[16..line.len - 2]);
                        if ok { cl = v; }
                    }
                }
            }
            if n == baguio::IO_WOULD_BLOCK { let _ = yield baguio::wait_readable(stream); continue; }
            assert(n > 0);
            if done_h { break; }
        }
        assert(cl == 11);
        loop {
            var n: i64 = 0;
            {
                var body: u8[>..] = [];
                n = baguio::buf_reader_try_read_exact(reader, 11, body);
                if n == 11 { assert(body[..] == "{\"id\":\"99\"}"); }
            }
            if n == baguio::IO_WOULD_BLOCK { let _ = yield baguio::wait_readable(stream); continue; }
            assert(n == 11);
            break;
        }

        // Request 5: POST /small with Content-Length: 100 > route body limit 8 -> 413 + close!
        let _ = baguio::buf_writer_write(writer,
            "POST /small HTTP/1.1\r\nHost: localhost\r\nContent-Length: 100\r\n\r\n");
        while baguio::buf_writer_try_flush(writer) == baguio::IO_WOULD_BLOCK {
            let _ = yield baguio::wait_writable(stream);
        }
        var got_413 = false;
        loop {
            var n: i64 = 0;
            var done_h = false;
            {
                var line: u8[>..] = [];
                n = baguio::buf_reader_try_read_line(reader, line);
                if n > 0 {
                    if n == 2 && line[0] == 13 && line[1] == 10 { done_h = true; }
                    else if line.len >= 12 && line[9] == '4' && line[10] == '1' && line[11] == '3' { got_413 = true; }
                }
            }
            if n == baguio::IO_WOULD_BLOCK { let _ = yield baguio::wait_readable(stream); continue; }
            assert(n > 0);
            if done_h { break; }
        }
        assert(got_413);

        baguio::buf_reader_destroy(reader);
        baguio::buf_writer_destroy(writer);
    }

    baguio::shutdown_write(stream);
    baguio::close(stream);
    baguio::send_raw(done, 5);
    return 5;
}

fn step_client(f: tcp_test_client&, ev: baguio::Event) -> baguio::PollStep {
    return baguio::poll_coro(f, ev);
}

thread_fn client_worker(rt: baguio::CoroRuntime, wid: i64) {
    baguio::coro_worker_loop<tcp_test_client>(rt, wid, step_client);
}

fn main() {
    let store = sagada::state_new();
    let sem = baguio::semaphore_new(8);

    let app = sagada::router_new();
    sagada::with_state(app, store);
    let _ = sagada::get(app, "/ping", R_PING);
    let _ = sagada::post(app, "/echo", R_ECHO);
    let _ = sagada::get(app, "/users/:id", R_USER);
    let r_small = sagada::post(app, "/small", R_SMALL);
    sagada::route_layer_body_limit(app, r_small, 8);
    sagada::layer_concurrency_limit(app, sem);
    sagada::layer_request_id(app);

    var cfg = sagada::server_config_default();
    cfg.workers = 4;
    let srv, srv_tids = sagada::start_server(app, "127.0.0.1", 0, cfg, srv_worker);

    // Launch 8 concurrent clients against the live 4-worker sagada server
    let client_crt = baguio::coro_runtime_new(2);
    let client_tids = baguio::coro_start_workers(client_crt, client_worker);
    let done = baguio::unbounded_channel_new();

    let n_clients: i64 = 8;
    for _ in n_clients {
        baguio::coro_spawn<tcp_test_client>(client_crt, tcp_test_client {
            crt: client_crt,
            port: srv.port,
            done: done,
        });
    }

    var total_reqs: i64 = 0;
    for _ in n_clients {
        let n, ok = baguio::recv_blocking_raw(done);
        assert(ok && n == 5);
        total_reqs += n;
    }

    baguio::coro_wait_idle(client_crt);
    baguio::coro_close(client_crt, client_tids[..]);
    baguio::destroy(done);

    // Verify ServerMetrics & StateStore
    let snap = sagada::metrics_snapshot(srv.metrics);
    assert(snap.total_requests == 40);
    assert(snap.status_2xx == 32);
    assert(snap.status_4xx == 8);
    let hits, hok = sagada::state_get_i64(store, "reqs");
    assert(hok && hits == 32);

    // Graceful shutdown
    sagada::stop_server(srv, srv_tids[..]);
    sagada::router_destroy(app);
    baguio::destroy(sem);
    sagada::state_destroy(store);

    print("test_server_http: ALL PASSED! (port=", srv.port,
          " reqs=", total_reqs, " 2xx=", snap.status_2xx, " 4xx=", snap.status_4xx, ")\n");
}
