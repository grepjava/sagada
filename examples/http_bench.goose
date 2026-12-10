// examples/http_bench.goose — Multi-core HTTP/1.1 keep-alive throughput benchmark
// comparing plain static routing vs parameterized JSON + middleware layers on Sagada + Baguio.
import std;
import baguio from "../../baguio";
import sagada from "..";

const R_PLAIN: i64 = 1;
const R_JSON: i64  = 2;

fn bench_dispatch(ctx: sagada::Context) -> sagada::Response {
    let hid = sagada::handler_id(ctx);
    if hid == R_PLAIN {
        return sagada::text("Hello, World!");
    }
    if hid == R_JSON {
        let id, _ = sagada::path_param(ctx, "id");
        return sagada::json_raw(str("{\"id\":", id[..], ",\"message\":\"Hello, World!\"}")[..]);
    }
    return sagada::not_found("Not Found");
}

thread_fn bench_srv_worker(rt: baguio::CoroRuntime, wid: i64) {
    sagada::run_worker(rt, wid, bench_dispatch);
}

coro fn load_client(crt: baguio::CoroRuntime, port: i64, reqs: i64, mode: i64,
                    done: baguio::UnboundedChannel) -> i64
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

    var ok: i64 = 0;
    var i: i64 = 0;
    while i < reqs {
        if mode == 0 {
            let _ = baguio::buf_writer_write(writer,
                "GET /plaintext HTTP/1.1\r\nHost: localhost\r\nConnection: keep-alive\r\n\r\n");
        } else {
            let _ = baguio::buf_writer_write(writer,
                "GET /users/42 HTTP/1.1\r\nHost: localhost\r\nConnection: keep-alive\r\n\r\n");
        }
        while baguio::buf_writer_try_flush(writer) == baguio::IO_WOULD_BLOCK {
            let _ = yield baguio::wait_writable(s);
        }

        // Status line
        loop {
            var n: i64 = 0;
            {
                var line: u8[>..] = [];
                n = baguio::buf_reader_try_read_line(reader, line);
                assert(n == baguio::IO_WOULD_BLOCK || (n >= 12 && line[9] == '2'));
            }
            if n == baguio::IO_WOULD_BLOCK { let _ = yield baguio::wait_readable(s); continue; }
            break;
        }

        // Headers
        var cl: i64 = 0;
        loop {
            var n: i64 = 0;
            var done_h = false;
            {
                var line: u8[>..] = [];
                n = baguio::buf_reader_try_read_line(reader, line);
                if n > 0 {
                    if n == 2 && line[0] == 13 && line[1] == 10 {
                        done_h = true;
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
            if done_h { break; }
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
        ok += 1;
        i += 1;
    }

    baguio::buf_reader_destroy(reader);
    baguio::buf_writer_destroy(writer);
    baguio::close(s);
    baguio::send_raw(done, ok);
    return ok;
}

fn step_lc(f: load_client&, ev: baguio::Event) -> baguio::PollStep {
    return baguio::poll_coro(f, ev);
}

thread_fn lc_worker(rt: baguio::CoroRuntime, wid: i64) {
    baguio::coro_worker_loop<load_client>(rt, wid, step_lc);
}

fn run_bench(label: const u8[:], port: i64, mode: i64, clients: i64, reqs_per_client: i64) {
    let ccrt = baguio::coro_runtime_new(4);
    let ctids = baguio::coro_start_workers(ccrt, lc_worker);
    let done = baguio::unbounded_channel_new();

    let t0 = baguio::now_ns();
    for _ in clients {
        baguio::coro_spawn<load_client>(ccrt, load_client {
            crt: ccrt, port: port, reqs: reqs_per_client, mode: mode, done: done,
        });
    }
    var total: i64 = 0;
    for _ in clients {
        let v, ok = baguio::recv_blocking_raw(done);
        assert(ok);
        total += v;
    }
    let dt_ns = baguio::now_ns() - t0;
    let dt_ms = if dt_ns > 0 { dt_ns / 1000000 } else { 1 };
    let rps = if dt_ns > 0 { (total * 1000000000) / dt_ns } else { 0 };
    let avg_us = if total > 0 { (dt_ns / 1000) / total } else { 0 };

    baguio::coro_wait_idle(ccrt);
    baguio::coro_close(ccrt, ctids[..]);
    baguio::destroy(done);

    print("  ", label, ": ", total, " reqs in ", dt_ms, " ms -> ",
          rps, " req/s (~", avg_us, " us/req wall)\n");
}

fn main() {
    print("=== Sagada HTTP/1.1 Keep-Alive Benchmark (4 server workers, 64 clients x 500 reqs = 32,000 reqs) ===\n");

    // 1. Plaintext static route (minimal layers)
    {
        let app = sagada::router_new();
        let _ = sagada::get(app, "/plaintext", R_PLAIN);
        var cfg = sagada::server_config_default();
        cfg.workers = 4;
        let srv, tids = sagada::start_server(app, "127.0.0.1", 0, cfg, bench_srv_worker);
        run_bench("GET /plaintext (no middleware)      ", srv.port, 0, 64, 500);
        sagada::stop_server(srv, tids[..]);
        sagada::router_destroy(app);
    }

    // 2. Parameterized JSON route + RequestId + SetResponseHeader layers
    {
        let app = sagada::router_new();
        let _ = sagada::get(app, "/users/:id", R_JSON);
        sagada::layer_request_id(app, "x-request-id");
        sagada::layer_set_header(app, "x-powered-by", "sagada");
        var cfg = sagada::server_config_default();
        cfg.workers = 4;
        let srv, tids = sagada::start_server(app, "127.0.0.1", 0, cfg, bench_srv_worker);
        run_bench("GET /users/:id (JSON + 2 layers)    ", srv.port, 1, 64, 500);
        sagada::stop_server(srv, tids[..]);
        sagada::router_destroy(app);
    }
}
