// Test Suite 8: Static File Serving (`ServeDir` / `ServeFile`), MIME types,
// index.html resolution, ETag / If-None-Match (304), Range requests (206 / 416),
// path traversal protection (403), and live async `baguio::fs_read` over TCP.
import std;
import os;
import baguio from "../../baguio";
import sagada from "..";

const R_STATIC_SYNC: i64  = 1;
const R_STATIC_ASYNC: i64 = 2;

const TEST_ROOT: const u8[:] = "/tmp/sagada_static_test";

fn sync_handler(ctx: sagada::Context) -> sagada::Response {
    if sagada::handler_id(ctx) == R_STATIC_SYNC {
        let rel, _ = sagada::path_param(ctx, "path");
        return sagada::serve_dir(ctx, TEST_ROOT, rel[..]);
    }
    return sagada::not_found("not found");
}

coro fn async_static_handler(ctx: sagada::Context) -> sagada::Response
    yield baguio::Wait resume baguio::Event
{
    if sagada::handler_id(ctx) == R_STATIC_ASYNC {
        let fs_h, ok = sagada::state_get_handle(ctx.state, "fs_rt");
        if !ok { return sagada::internal_error("missing fs_rt"); }
        let fs_rt = baguio::Runtime { handle: fs_h };
        var op = sagada::AsyncFileOp { join: baguio::JoinHandle { .. }, err_status: 0 };
        {
            let rel, _ = sagada::path_param(ctx, "path");
            op = sagada::static_fs_start(fs_rt, TEST_ROOT, rel[..]);
        }
        if op.err_status != 0 {
            return sagada::status(op.err_status);
        }
        let _ = yield baguio::wait_join(op.join);
        {
            let rel, _ = sagada::path_param(ctx, "path");
            return sagada::static_fs_finish(ctx, op, TEST_ROOT, rel[..]);
        }
    }
    return sagada::not_found("not found");
}

fn make_async_static(ctx: sagada::Context) -> async_static_handler {
    return async_static_handler { ctx: ctx };
}

thread_fn async_static_worker(rt: baguio::CoroRuntime, wid: i64) {
    sagada::run_async_worker<async_static_handler>(rt, wid, make_async_static);
}

coro fn test_async_static_client(crt: baguio::CoroRuntime, port: i64,
                                 done: baguio::UnboundedChannel) -> i64
    yield baguio::Wait resume baguio::Event
{
    // 1. Full async file fetch via baguio::fs_read
    {
        let s, cst = baguio::tcp_connect(crt, "127.0.0.1", port);
        assert(baguio::is_valid(s));
        if cst == 0 {
            loop {
                let _ = yield baguio::wait_writable(s);
                if baguio::tcp_finish_connect(s) == 1 { break; }
            }
        }
        let resp = sagada::response_new(0);
        var op = sagada::http_client_begin(s,
            "GET /async/hello.txt HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n", resp);
        var ok = false;
        loop {
            let st = sagada::http_client_try_step(op);
            if st <= 0 { ok = (st == sagada::HTTP_CLIENT_DONE); break; }
            let ev = yield sagada::http_client_wait(op, st);
            if ev == baguio::Event.Cancelled { break; }
        }
        assert(ok);
        assert(sagada::resp_status(resp) == 200);
        {
            assert(sagada::resp_body(resp)[..] == "0123456789abcdef");
            let ct, _ = sagada::resp_header(resp, "Content-Type");
            assert(ct[..] == "text/plain; charset=utf-8");
        }
        sagada::http_client_destroy(op);
        sagada::response_destroy(resp);
        baguio::close(s);
    }

    // 2. Async Range request (206 Partial Content)
    {
        let s, cst = baguio::tcp_connect(crt, "127.0.0.1", port);
        assert(baguio::is_valid(s));
        if cst == 0 {
            loop {
                let _ = yield baguio::wait_writable(s);
                if baguio::tcp_finish_connect(s) == 1 { break; }
            }
        }
        let resp = sagada::response_new(0);
        var op = sagada::http_client_begin(s,
            "GET /async/hello.txt HTTP/1.1\r\nHost: localhost\r\nRange: bytes=4-9\r\nConnection: close\r\n\r\n", resp);
        var ok = false;
        loop {
            let st = sagada::http_client_try_step(op);
            if st <= 0 { ok = (st == sagada::HTTP_CLIENT_DONE); break; }
            let ev = yield sagada::http_client_wait(op, st);
            if ev == baguio::Event.Cancelled { break; }
        }
        assert(ok);
        assert(sagada::resp_status(resp) == 206);
        {
            assert(sagada::resp_body(resp)[..] == "456789");
            let cr, _ = sagada::resp_header(resp, "Content-Range");
            assert(cr[..] == "bytes 4-9/16");
        }
        sagada::http_client_destroy(op);
        sagada::response_destroy(resp);
        baguio::close(s);
    }

    baguio::send_raw(done, 1);
    return 1;
}

fn step_sc(f: test_async_static_client&, ev: baguio::Event) -> baguio::PollStep {
    return baguio::poll_coro(f, ev);
}

thread_fn sc_worker(rt: baguio::CoroRuntime, wid: i64) {
    baguio::coro_worker_loop<test_async_static_client>(rt, wid, step_sc);
}

fn main() {
    // Setup fixture directory
    assert(make_dir(TEST_ROOT));
    assert(write_file("/tmp/sagada_static_test/index.html", "<h1>Sagada Static</h1>"));
    assert(write_file("/tmp/sagada_static_test/app.js", "console.log('sagada');"));
    assert(write_file("/tmp/sagada_static_test/style.css", "body { color: #333; }"));
    assert(write_file("/tmp/sagada_static_test/data.json", "{\"ok\":true}"));
    assert(write_file("/tmp/sagada_static_test/hello.txt", "0123456789abcdef"));

    // --- Part 1: Sync ServeDir / ServeFile via In-Memory Oneshot ---
    let app = sagada::router_new();
    let _ = sagada::get(app, "/files/{*path}", R_STATIC_SYNC);
    let _ = sagada::get(app, "/files", R_STATIC_SYNC);

    // 1. Directory index.html resolution
    let r_idx = sagada::test_get(app, "/files", sync_handler);
    assert(sagada::resp_status(r_idx) == 200);
    assert(sagada::resp_body(r_idx)[..] == "<h1>Sagada Static</h1>");
    let ct_idx, _ = sagada::resp_header(r_idx, "Content-Type");
    assert(ct_idx[..] == "text/html; charset=utf-8");
    let etag_idx, has_et = sagada::resp_header(r_idx, "ETag");
    assert(has_et && etag_idx.len > 2);
    sagada::response_destroy(r_idx);

    // 2. MIME types for JS, CSS, JSON, TXT
    let r_js = sagada::test_get(app, "/files/app.js", sync_handler);
    assert(sagada::resp_status(r_js) == 200);
    let ct_js, _ = sagada::resp_header(r_js, "Content-Type");
    assert(ct_js[..] == "application/javascript; charset=utf-8");
    sagada::response_destroy(r_js);

    let r_css = sagada::test_get(app, "/files/style.css", sync_handler);
    assert(sagada::resp_status(r_css) == 200);
    let ct_css, _ = sagada::resp_header(r_css, "Content-Type");
    assert(ct_css[..] == "text/css; charset=utf-8");
    sagada::response_destroy(r_css);

    let r_json = sagada::test_get(app, "/files/data.json", sync_handler);
    assert(sagada::resp_status(r_json) == 200);
    let ct_json, _ = sagada::resp_header(r_json, "Content-Type");
    assert(ct_json[..] == "application/json; charset=utf-8");
    sagada::response_destroy(r_json);

    // 3. ETag & If-None-Match -> 304 Not Modified
    let req304 = sagada::test_req_new(sagada::METHOD_GET, "/files", "");
    sagada::test_req_header(req304, "If-None-Match", etag_idx[..]);
    let r304 = sagada::oneshot_req(app, req304, sync_handler);
    assert(sagada::resp_status(r304) == 304);
    assert(sagada::resp_body(r304).len == 0);
    sagada::request_destroy(req304);
    sagada::response_destroy(r304);

    // 4. Range requests: bounded, suffix, open-ended, invalid (416)
    let req_r1 = sagada::test_req_new(sagada::METHOD_GET, "/files/hello.txt", "");
    sagada::test_req_header(req_r1, "Range", "bytes=0-4");
    let r206a = sagada::oneshot_req(app, req_r1, sync_handler);
    assert(sagada::resp_status(r206a) == 206);
    assert(sagada::resp_body(r206a)[..] == "01234");
    let cra, _ = sagada::resp_header(r206a, "Content-Range");
    assert(cra[..] == "bytes 0-4/16");
    sagada::request_destroy(req_r1);
    sagada::response_destroy(r206a);

    let req_r2 = sagada::test_req_new(sagada::METHOD_GET, "/files/hello.txt", "");
    sagada::test_req_header(req_r2, "Range", "bytes=-4");
    let r206b = sagada::oneshot_req(app, req_r2, sync_handler);
    assert(sagada::resp_status(r206b) == 206);
    assert(sagada::resp_body(r206b)[..] == "cdef");
    let crb, _ = sagada::resp_header(r206b, "Content-Range");
    assert(crb[..] == "bytes 12-15/16");
    sagada::request_destroy(req_r2);
    sagada::response_destroy(r206b);

    let req_r3 = sagada::test_req_new(sagada::METHOD_GET, "/files/hello.txt", "");
    sagada::test_req_header(req_r3, "Range", "bytes=10-");
    let r206c = sagada::oneshot_req(app, req_r3, sync_handler);
    assert(sagada::resp_status(r206c) == 206);
    assert(sagada::resp_body(r206c)[..] == "abcdef");
    sagada::request_destroy(req_r3);
    sagada::response_destroy(r206c);

    let req_r4 = sagada::test_req_new(sagada::METHOD_GET, "/files/hello.txt", "");
    sagada::test_req_header(req_r4, "Range", "bytes=99-100");
    let r416 = sagada::oneshot_req(app, req_r4, sync_handler);
    assert(sagada::resp_status(r416) == 416);
    let cr416, _ = sagada::resp_header(r416, "Content-Range");
    assert(cr416[..] == "bytes */16");
    sagada::request_destroy(req_r4);
    sagada::response_destroy(r416);

    // 5. Path traversal protection (plain & percent-encoded) -> 403 Forbidden
    let r_trav1 = sagada::test_get(app, "/files/../etc/passwd", sync_handler);
    assert(sagada::resp_status(r_trav1) == 403);
    sagada::response_destroy(r_trav1);

    let r_trav2 = sagada::test_get(app, "/files/%2e%2e/secret", sync_handler);
    assert(sagada::resp_status(r_trav2) == 403);
    sagada::response_destroy(r_trav2);

    // 6. Missing file -> 404 Not Found
    let r404 = sagada::test_get(app, "/files/does-not-exist.txt", sync_handler);
    assert(sagada::resp_status(r404) == 404);
    sagada::response_destroy(r404);

    // --- Part 2: Live Async `baguio::fs_read` Static File Server ---
    let fs_rt = baguio::runtime_new(1);
    let st = sagada::state_new();
    sagada::state_set_handle(st, "fs_rt", fs_rt.handle);

    let async_app = sagada::router_new();
    sagada::with_state(async_app, st);
    let _ = sagada::get(async_app, "/async/{*path}", R_STATIC_ASYNC);

    var cfg = sagada::server_config_default();
    cfg.workers = 2;
    let srv, srv_tids = sagada::start_async_server<async_static_handler>(
        async_app, "127.0.0.1", 0, cfg, async_static_worker
    );

    let ccrt = baguio::coro_runtime_new(1);
    let ctids = baguio::coro_start_workers(ccrt, sc_worker);
    let done = baguio::unbounded_channel_new();

    baguio::coro_spawn<test_async_static_client>(ccrt, test_async_static_client {
        crt: ccrt, port: srv.port, done: done,
    });
    let r, ok = baguio::recv_blocking_raw(done);
    assert(ok && r == 1);

    baguio::coro_wait_idle(ccrt);
    baguio::coro_close(ccrt, ctids[..]);
    baguio::destroy(done);

    sagada::stop_server(srv, srv_tids[..]);
    sagada::router_destroy(async_app);
    sagada::state_destroy(st);
    baguio::shutdown(fs_rt);
    baguio::destroy(fs_rt);
    sagada::router_destroy(app);

    // Clean up fixture directory
    let _ = delete_file("/tmp/sagada_static_test/index.html");
    let _ = delete_file("/tmp/sagada_static_test/app.js");
    let _ = delete_file("/tmp/sagada_static_test/style.css");
    let _ = delete_file("/tmp/sagada_static_test/data.json");
    let _ = delete_file("/tmp/sagada_static_test/hello.txt");
    let _ = delete_dir(TEST_ROOT);

    print("test_static_files: ALL PASSED!\n");
}
