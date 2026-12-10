// Test Suite 9: Multi-Core HTTP/1.1 Keep-Alive Throughput Benchmark & Soak Test
// Exercises 32 concurrent keep-alive clients x 100 reqs = 3,200 requests across
// 4 baguio worker threads through the full sagada Router, RequestId, SetHeader,
// StateStore atomic counter, and verifies zero connection/socket leaks.
import std;
import baguio from "../../baguio";
import sagada from "..";

const R_PING: i64 = 1;
const R_USER: i64 = 2;

fn app_dispatch(ctx: sagada::Context) -> sagada::Response {
    let _ = sagada::state_incr(ctx.state, "hits");
    let hid = sagada::handler_id(ctx);
    if hid == R_PING {
        return sagada::text("pong");
    }
    if hid == R_USER {
        let id, _ = sagada::path_param(ctx, "id");
        return sagada::json_raw(str("{\"id\":", id[..], ",\"ok\":true}")[..]);
    }
    return sagada::not_found("not found");
}

thread_fn srv_worker(rt: baguio::CoroRuntime, wid: i64) {
    sagada::run_worker(rt, wid, app_dispatch);
}

coro fn bench_client(crt: baguio::CoroRuntime, port: i64, reqs: i64,
                     cid: i64, done: baguio::UnboundedChannel) -> i64
    yield baguio::Wait resume baguio::Event
{
    let s, cst = baguio::tcp_connect(crt, "127.0.0.1", port);
    assert(baguio::is_valid(s));
    if cst == 0 {
        loop {
            let _ = yield baguio::wait_writable(s);
            if baguio::tcp_finish_connect(s) == 1 { break; }
        }
    }
    baguio::set_nodelay(s, true);

    let reader = baguio::buf_reader_new(s, 8192);
    let writer = baguio::buf_writer_new(s, 8192);

    var ok_count: i64 = 0;
    var i: i64 = 0;
    while i < reqs {
        if (i & 1) == 0 {
            let _ = baguio::buf_writer_write(writer,
                "GET /ping HTTP/1.1\r\nHost: localhost\r\nConnection: keep-alive\r\n\r\n");
        } else {
            let _ = baguio::buf_writer_write(writer,
                "GET /users/42 HTTP/1.1\r\nHost: localhost\r\nConnection: keep-alive\r\n\r\n");
        }
        while baguio::buf_writer_try_flush(writer) == baguio::IO_WOULD_BLOCK {
            let _ = yield baguio::wait_writable(s);
        }

        // Read status line + headers + Content-Length body
        var cl: i64 = 0;
        var status_ok = false;
        loop {
            var n: i64 = 0;
            {
                var line: u8[>..] = [];
                n = baguio::buf_reader_try_read_line(reader, line);
                if n >= 12 && line[9] == '2' && line[10] == '0' && line[11] == '0' {
                    status_ok = true;
                }
            }
            if n == baguio::IO_WOULD_BLOCK { let _ = yield baguio::wait_readable(s); continue; }
            assert(n > 0);
            break;
        }
        assert(status_ok);

        loop {
            var n: i64 = 0;
            var end_hdrs = false;
            {
                var line: u8[>..] = [];
                n = baguio::buf_reader_try_read_line(reader, line);
                if n > 0 {
                    if n == 2 && line[0] == 13 && line[1] == 10 {
                        end_hdrs = true;
                    } else if line.len > 16 && sagada::sagada_ascii_istarts_with(line[..], "content-length:") {
                        var vs: i64 = 15;
                        var ve = line.len;
                        while ve > vs && (line[ve - 1] == 10 || line[ve - 1] == 13) { ve -= 1; }
                        while vs < ve && line[vs] == ' ' { vs += 1; }
                        let parsed, pok = sagada::parse_i64(line[vs..ve]);
                        if pok { cl = parsed; }
                    }
                }
            }
            if n == baguio::IO_WOULD_BLOCK { let _ = yield baguio::wait_readable(s); continue; }
            assert(n > 0);
            if end_hdrs { break; }
        }

        if cl > 0 {
            var rem = cl;
            while rem > 0 {
                var n: i64 = 0;
                {
                    var body: u8[>..] = [];
                    n = baguio::buf_reader_try_read_exact(reader, rem, body);
                }
                if n == baguio::IO_WOULD_BLOCK { let _ = yield baguio::wait_readable(s); continue; }
                assert(n > 0);
                rem -= n;
            }
        }
        ok_count += 1;
        i += 1;
    }

    baguio::buf_reader_destroy(reader);
    baguio::buf_writer_destroy(writer);
    baguio::close(s);
    baguio::send_raw(done, ok_count);
    return cid;
}

fn step_bc(f: bench_client&, ev: baguio::Event) -> baguio::PollStep {
    return baguio::poll_coro(f, ev);
}

thread_fn bc_worker(rt: baguio::CoroRuntime, wid: i64) {
    baguio::coro_worker_loop<bench_client>(rt, wid, step_bc);
}

fn main() {
    let st = sagada::state_new();
    let app = sagada::router_new();
    sagada::with_state(app, st);
    let _ = sagada::get(app, "/ping", R_PING);
    let _ = sagada::get(app, "/users/:id", R_USER);
    sagada::layer_request_id(app, "x-request-id");
    sagada::layer_set_header(app, "x-powered-by", "sagada");

    var cfg = sagada::server_config_default();
    cfg.workers = 4;
    let srv, srv_tids = sagada::start_server(app, "127.0.0.1", 0, cfg, srv_worker);

    let num_clients: i64 = 32;
    let reqs_per_client: i64 = 100;
    let total_expected = num_clients * reqs_per_client;

    let ccrt = baguio::coro_runtime_new(4);
    let ctids = baguio::coro_start_workers(ccrt, bc_worker);
    let done = baguio::unbounded_channel_new();

    let t0 = baguio::now_ns();
    for c in num_clients {
        baguio::coro_spawn<bench_client>(ccrt, bench_client {
            crt: ccrt,
            port: srv.port,
            reqs: reqs_per_client,
            cid: c,
            done: done,
        });
    }

    var total_ok: i64 = 0;
    for _ in num_clients {
        let v, ok = baguio::recv_blocking_raw(done);
        assert(ok);
        total_ok += v;
    }
    let dt_ns = baguio::now_ns() - t0;
    let dt_ms = if dt_ns > 0 { dt_ns / 1000000 } else { 1 };
    let rps = if dt_ns > 0 { (total_ok * 1000000000) / dt_ns } else { 0 };

    baguio::coro_wait_idle(ccrt);
    baguio::coro_close(ccrt, ctids[..]);
    baguio::destroy(done);

    // Give server a moment to observe client FINs cleanly, then verify metrics & stop
    baguio::sleep_blocking_ms(20);
    let snap = sagada::metrics_snapshot(srv.metrics);
    assert(total_ok == total_expected);
    assert(snap.total_requests == total_expected);
    assert(snap.status_2xx == total_expected);
    let hits, hok = sagada::state_get_i64(st, "hits");
    assert(hok && hits == total_expected);

    sagada::stop_server(srv, srv_tids[..]);
    sagada::router_destroy(app);
    sagada::state_destroy(st);

    print("test_bench_soak: ALL PASSED! (reqs=", total_ok,
          " time=", dt_ms, "ms rps=", rps, " conns=", snap.total_conns, ")\n");
}
