// Test Suite 10: RUFH Resumable Uploads (draft-ietf-httpbis-resumable-upload)
// Tests: POST creation (?0 / ?1), Upload-Length & max-size (413), HEAD offset discovery,
// PATCH application/partial-upload append + 415 + 409 Conflict offset recovery + completion,
// atomic disk-backed (.part -> .done) finalization, DELETE cancellation, TTL sweep, and
// live TCP wire `104 Upload Resumption Supported` interim response + disconnect/resume!
import std;
import baguio from "../../baguio";
import sagada from "..";

const R_UPLOAD_CREATE: i64 = 1;
const R_UPLOAD_ITEM: i64   = 2;
const R_UPLOAD_104: i64    = 3;

fn contains_sub(hay: const u8[:], needle: const u8[:]) -> bool {
    if needle.len == 0 { return true; }
    if hay.len < needle.len { return false; }
    for i in 0..(hay.len - needle.len + 1) {
        var matched = true;
        for j in needle.len {
            if hay[i + j] != needle[j] {
                matched = false;
                break;
            }
        }
        if matched { return true; }
    }
    return false;
}

fn rufh_app_dispatch(ctx: sagada::Context) -> sagada::Response {
    let st = sagada::state(ctx);
    let sh, has_sh = sagada::state_get_handle(st, "rufh_store");
    if !has_sh { return sagada::internal_error("missing rufh store"); }
    let store = sagada::RufhStore { handle: sh };
    let hid = sagada::handler_id(ctx);
    if hid == R_UPLOAD_104 {
        return sagada::rufh_dispatch(ctx, store, "/uploads104", true);
    }
    return sagada::rufh_dispatch(ctx, store, "/uploads", false);
}

thread_fn rufh_srv_worker(rt: baguio::CoroRuntime, wid: i64) {
    sagada::run_worker(rt, wid, rufh_app_dispatch);
}

// Live TCP client testing:
//  1. POST /uploads104 with Upload-Complete: ?0 -> wire receives BOTH 104 interim AND 201 Created!
//  2. Disconnect and open a brand new TCP connection -> HEAD to discover offset
//  3. PATCH remaining bytes with Upload-Complete: ?1 -> 200 OK
coro fn tcp_rufh_104_client(crt: baguio::CoroRuntime, port: i64,
                            out_state: sagada::StateStore,
                            done: baguio::UnboundedChannel) -> i64
    yield baguio::Wait resume baguio::Event
{
    // --- Connection 1: POST /uploads104 (initial 5 bytes "hello") ---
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
        let reader = baguio::buf_reader_new(stream, 8192);
        let writer = baguio::buf_writer_new(stream, 8192);
        {
            let req = "POST /uploads104 HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/octet-stream\r\nUpload-Complete: ?0\r\nUpload-Length: 11\r\nContent-Length: 5\r\nConnection: close\r\n\r\nhello";
            let _ = baguio::buf_writer_write(writer, req);
        }
        while baguio::buf_writer_try_flush(writer) == baguio::IO_WOULD_BLOCK {
            let _ = yield baguio::wait_writable(stream);
        }

        // Read all bytes until EOF (contains BOTH 104 interim response AND 201 final response!)
        var got_104 = false;
        var got_201 = false;
        var got_limit = false;
        var got_loc = false;
        loop {
            var n: i64 = 0;
            {
                var line: u8[>..] = [];
                n = baguio::buf_reader_try_read_line(reader, line);
                if n > 0 {
                    if contains_sub(line[..], "HTTP/1.1 104 Upload Resumption Supported") {
                        got_104 = true;
                    }
                    if contains_sub(line[..], "HTTP/1.1 201 Created") {
                        got_201 = true;
                    }
                    if sagada::sagada_ascii_istarts_with(line[..], "Upload-Limit: ") {
                        got_limit = true;
                    }
                    if sagada::sagada_ascii_istarts_with(line[..], "Location: ") && !got_loc {
                        let loc = line[10..line.len - 2];
                        sagada::state_set(out_state, "loc104", loc);
                        got_loc = true;
                    }
                }
            }
            if n == baguio::IO_WOULD_BLOCK {
                let ev = yield baguio::wait_readable(stream);
                if ev == baguio::Event.Cancelled { break; }
                continue;
            }
            if n <= 0 { break; }
        }
        assert(got_104);
        assert(got_201);
        assert(got_limit);
        assert(got_loc);
        baguio::buf_reader_destroy(reader);
        baguio::buf_writer_destroy(writer);
        baguio::close(stream);
    }

    // --- Connection 2 (simulated disconnect & resume): HEAD + PATCH ---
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
        let reader = baguio::buf_reader_new(stream, 8192);
        let writer = baguio::buf_writer_new(stream, 8192);

        // HEAD <loc> to discover server offset after reconnect
        {
            let loc, ok = sagada::state_get(out_state, "loc104");
            assert(ok);
            // loc is "/uploads104/<id>"; replace prefix with "/uploads/<id>" or route /uploads104/{id}
            var req: u8[>..] = [];
            req.append("HEAD ");
            req.append(loc[..]);
            req.append(" HTTP/1.1\r\nHost: localhost\r\nConnection: keep-alive\r\n\r\n");
            let _ = baguio::buf_writer_write(writer, req[..]);
        }
        while baguio::buf_writer_try_flush(writer) == baguio::IO_WOULD_BLOCK {
            let _ = yield baguio::wait_writable(stream);
        }

        var head_ok = false;
        var disc_offset: i64 = -1;
        loop {
            var n: i64 = 0;
            var end_hdr = false;
            {
                var line: u8[>..] = [];
                n = baguio::buf_reader_try_read_line(reader, line);
                if n > 0 {
                    if n == 2 && line[0] == 13 && line[1] == 10 { end_hdr = true; }
                    else if contains_sub(line[..], "HTTP/1.1 204 No Content") { head_ok = true; }
                    else if sagada::sagada_ascii_istarts_with(line[..], "Upload-Offset: ") {
                        let v, ok = sagada::parse_i64(line[15..line.len - 2]);
                        if ok { disc_offset = v; }
                    }
                }
            }
            if n == baguio::IO_WOULD_BLOCK {
                let _ = yield baguio::wait_readable(stream);
                continue;
            }
            assert(n > 0);
            if end_hdr { break; }
        }
        assert(head_ok);
        assert(disc_offset == 5);

        // PATCH <loc> with remaining 6 bytes " world" & Upload-Complete: ?1
        {
            let loc, _ = sagada::state_get(out_state, "loc104");
            var req: u8[>..] = [];
            req.append("PATCH ");
            req.append(loc[..]);
            req.append(" HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/partial-upload\r\nUpload-Offset: 5\r\nUpload-Complete: ?1\r\nContent-Length: 6\r\nConnection: close\r\n\r\n world");
            let _ = baguio::buf_writer_write(writer, req[..]);
        }
        while baguio::buf_writer_try_flush(writer) == baguio::IO_WOULD_BLOCK {
            let _ = yield baguio::wait_writable(stream);
        }

        var patch_ok = false;
        var final_off: i64 = -1;
        var final_complete = false;
        loop {
            var n: i64 = 0;
            {
                var line: u8[>..] = [];
                n = baguio::buf_reader_try_read_line(reader, line);
                if n > 0 {
                    if contains_sub(line[..], "HTTP/1.1 200 OK") { patch_ok = true; }
                    else if sagada::sagada_ascii_istarts_with(line[..], "Upload-Offset: ") {
                        let v, ok = sagada::parse_i64(line[15..line.len - 2]);
                        if ok { final_off = v; }
                    }
                    else if sagada::sagada_ascii_istarts_with(line[..], "Upload-Complete: ?1") {
                        final_complete = true;
                    }
                }
            }
            if n == baguio::IO_WOULD_BLOCK {
                let ev = yield baguio::wait_readable(stream);
                if ev == baguio::Event.Cancelled { break; }
                continue;
            }
            if n <= 0 { break; }
        }
        assert(patch_ok);
        assert(final_off == 11);
        assert(final_complete);

        baguio::buf_reader_destroy(reader);
        baguio::buf_writer_destroy(writer);
        baguio::close(stream);
    }

    let _ = baguio::send_raw(done, 1);
    return 0;
}

fn step_rufh_client(frame: tcp_rufh_104_client&, ev: baguio::Event) -> baguio::PollStep {
    return baguio::poll_coro(frame, ev);
}
thread_fn client_worker(rt: baguio::CoroRuntime, wid: i64) {
    baguio::coro_worker_loop<tcp_rufh_104_client>(rt, wid, step_rufh_client);
}

fn main() {
    // ------------------------------------------------------------------------
    // Part 1: Full RUFH State Machine & Disk-Backed Atomic Finalization Tests
    // ------------------------------------------------------------------------
    let tmp_dir = "/tmp/sagada_rufh_test_store";
    let store = sagada::rufh_store_new_disk(tmp_dir, 64, 300);
    let st = sagada::state_new();
    sagada::state_set_handle(st, "rufh_store", store.handle);

    let r = sagada::router_new();
    sagada::with_state(r, st);
    let _ = sagada::post(r, "/uploads", R_UPLOAD_CREATE);
    let _ = sagada::head(r, "/uploads/{id}", R_UPLOAD_ITEM);
    let _ = sagada::patch(r, "/uploads/{id}", R_UPLOAD_ITEM);
    let _ = sagada::delete(r, "/uploads/{id}", R_UPLOAD_ITEM);
    let _ = sagada::post(r, "/uploads104", R_UPLOAD_104);
    let _ = sagada::head(r, "/uploads104/{id}", R_UPLOAD_104);
    let _ = sagada::patch(r, "/uploads104/{id}", R_UPLOAD_104);
    let _ = sagada::delete(r, "/uploads104/{id}", R_UPLOAD_104);

    // 1. POST incomplete upload (?0) with Upload-Length: 15 and initial 5 bytes
    let req1 = sagada::test_req_new(sagada::METHOD_POST, "/uploads", "alpha");
    sagada::test_req_header(req1, "Content-Type", "text/plain");
    sagada::test_req_header(req1, "Upload-Complete", "?0");
    sagada::test_req_header(req1, "Upload-Length", "15");
    let res1 = sagada::oneshot_req(r, req1, rufh_app_dispatch);
    assert(sagada::resp_status(res1) == sagada::STATUS_CREATED);
    let loc1, has_loc1 = sagada::resp_header(res1, "Location");
    assert(has_loc1);
    let off1, _ = sagada::resp_header(res1, "Upload-Offset");
    assert(off1[..] == "5");
    let uc1, _ = sagada::resp_header(res1, "Upload-Complete");
    assert(uc1[..] == "?0");
    let lim1, has_lim1 = sagada::resp_header(res1, "Upload-Limit");
    assert(has_lim1 && contains_sub(lim1[..], "max-size=64"));
    sagada::response_destroy(res1);
    sagada::request_destroy(req1);

    // Extract upload_id from "/uploads/<id>"
    let uid1 = loc1[9..];
    assert(uid1.len == 32);

    // 2. HEAD offset discovery
    let req_h = sagada::test_req_new(sagada::METHOD_HEAD, loc1[..], "");
    let res_h = sagada::oneshot_req(r, req_h, rufh_app_dispatch);
    assert(sagada::resp_status(res_h) == sagada::STATUS_NO_CONTENT);
    let off_h, _ = sagada::resp_header(res_h, "Upload-Offset");
    assert(off_h[..] == "5");
    let cc_h, _ = sagada::resp_header(res_h, "Cache-Control");
    assert(cc_h[..] == "no-store");
    sagada::response_destroy(res_h);
    sagada::request_destroy(req_h);

    // 3. PATCH wrong Content-Type -> 415 Unsupported Media Type
    let req_415 = sagada::test_req_new(sagada::METHOD_PATCH, loc1[..], "-beta");
    sagada::test_req_header(req_415, "Content-Type", "application/octet-stream");
    sagada::test_req_header(req_415, "Upload-Offset", "5");
    let res_415 = sagada::oneshot_req(r, req_415, rufh_app_dispatch);
    assert(sagada::resp_status(res_415) == sagada::STATUS_UNSUPPORTED_MEDIA_TYPE);
    sagada::response_destroy(res_415);
    sagada::request_destroy(req_415);

    // 4. PATCH wrong Upload-Offset -> 409 Conflict with current Upload-Offset: 5
    let req_409 = sagada::test_req_new(sagada::METHOD_PATCH, loc1[..], "-beta");
    sagada::test_req_header(req_409, "Content-Type", "application/partial-upload");
    sagada::test_req_header(req_409, "Upload-Offset", "99");
    sagada::test_req_header(req_409, "Upload-Complete", "?0");
    let res_409 = sagada::oneshot_req(r, req_409, rufh_app_dispatch);
    assert(sagada::resp_status(res_409) == sagada::STATUS_CONFLICT);
    let rec_off, _ = sagada::resp_header(res_409, "Upload-Offset");
    assert(rec_off[..] == "5");
    sagada::response_destroy(res_409);
    sagada::request_destroy(req_409);

    // 5. PATCH intermediate chunk ("-beta", 5 bytes, ?0) -> 204 No Content, offset=10
    let req_p1 = sagada::test_req_new(sagada::METHOD_PATCH, loc1[..], "-beta");
    sagada::test_req_header(req_p1, "Content-Type", "application/partial-upload");
    sagada::test_req_header(req_p1, "Upload-Offset", "5");
    sagada::test_req_header(req_p1, "Upload-Complete", "?0");
    let res_p1 = sagada::oneshot_req(r, req_p1, rufh_app_dispatch);
    assert(sagada::resp_status(res_p1) == sagada::STATUS_NO_CONTENT);
    let off_p1, _ = sagada::resp_header(res_p1, "Upload-Offset");
    assert(off_p1[..] == "10");
    sagada::response_destroy(res_p1);
    sagada::request_destroy(req_p1);

    // Verify file on disk is still .part while incomplete
    let info_off1, info_dec1, info_comp1, info_path1, info_ok1 = sagada::rufh_info(store, uid1);
    assert(info_ok1 && info_off1 == 10 && info_dec1 == 15 && !info_comp1);
    assert(contains_sub(info_path1[..], ".part"));

    // 6. PATCH final chunk ("-gama", 5 bytes, ?1) -> 200 OK, offset=15, atomic rename to .done!
    let req_p2 = sagada::test_req_new(sagada::METHOD_PATCH, loc1[..], "-gama");
    sagada::test_req_header(req_p2, "Content-Type", "application/partial-upload");
    sagada::test_req_header(req_p2, "Upload-Offset", "10");
    sagada::test_req_header(req_p2, "Upload-Complete", "?1");
    let res_p2 = sagada::oneshot_req(r, req_p2, rufh_app_dispatch);
    assert(sagada::resp_status(res_p2) == sagada::STATUS_OK);
    let off_p2, _ = sagada::resp_header(res_p2, "Upload-Offset");
    assert(off_p2[..] == "15");
    let uc_p2, _ = sagada::resp_header(res_p2, "Upload-Complete");
    assert(uc_p2[..] == "?1");
    sagada::response_destroy(res_p2);
    sagada::request_destroy(req_p2);

    let info_off2, _, info_comp2, info_path2, info_ok2 = sagada::rufh_info(store, uid1);
    assert(info_ok2 && info_off2 == 15 && info_comp2);
    assert(contains_sub(info_path2[..], ".done"));
    let assembled, rok = sagada::rufh_read_data(store, uid1);
    assert(rok && assembled[..] == "alpha-beta-gama");

    // 7. Re-patching a completed upload -> 409 Conflict
    let req_dup = sagada::test_req_new(sagada::METHOD_PATCH, loc1[..], "x");
    sagada::test_req_header(req_dup, "Content-Type", "application/partial-upload");
    sagada::test_req_header(req_dup, "Upload-Offset", "15");
    let res_dup = sagada::oneshot_req(r, req_dup, rufh_app_dispatch);
    assert(sagada::resp_status(res_dup) == sagada::STATUS_CONFLICT);
    sagada::response_destroy(res_dup);
    sagada::request_destroy(req_dup);

    // 8. POST exceeding max_size (64 bytes) -> 413 Payload Too Large
    let req_big = sagada::test_req_new(sagada::METHOD_POST, "/uploads", "abc");
    sagada::test_req_header(req_big, "Upload-Complete", "?0");
    sagada::test_req_header(req_big, "Upload-Length", "1024");
    let res_big = sagada::oneshot_req(r, req_big, rufh_app_dispatch);
    assert(sagada::resp_status(res_big) == sagada::STATUS_PAYLOAD_TOO_LARGE);
    sagada::response_destroy(res_big);
    sagada::request_destroy(req_big);

    // 9. POST invalid Upload-Complete -> 400 Bad Request
    let req_bad = sagada::test_req_new(sagada::METHOD_POST, "/uploads", "abc");
    sagada::test_req_header(req_bad, "Upload-Complete", "yes");
    let res_bad = sagada::oneshot_req(r, req_bad, rufh_app_dispatch);
    assert(sagada::resp_status(res_bad) == sagada::STATUS_BAD_REQUEST);
    sagada::response_destroy(res_bad);
    sagada::request_destroy(req_bad);

    // 10. Single-shot POST (?1) + DELETE cancellation
    let req_one = sagada::test_req_new(sagada::METHOD_POST, "/uploads", "one-shot");
    sagada::test_req_header(req_one, "Upload-Complete", "?1");
    let res_one = sagada::oneshot_req(r, req_one, rufh_app_dispatch);
    assert(sagada::resp_status(res_one) == sagada::STATUS_CREATED);
    let loc_one, _ = sagada::resp_header(res_one, "Location");
    let d_one, dok_one = sagada::rufh_read_data(store, loc_one[9..]);
    assert(dok_one && d_one[..] == "one-shot");
    sagada::response_destroy(res_one);
    sagada::request_destroy(req_one);

    let req_del = sagada::test_req_new(sagada::METHOD_DELETE, loc_one[..], "");
    let res_del = sagada::oneshot_req(r, req_del, rufh_app_dispatch);
    assert(sagada::resp_status(res_del) == sagada::STATUS_NO_CONTENT);
    sagada::response_destroy(res_del);
    sagada::request_destroy(req_del);

    let req_h404 = sagada::test_req_new(sagada::METHOD_HEAD, loc_one[..], "");
    let res_h404 = sagada::oneshot_req(r, req_h404, rufh_app_dispatch);
    assert(sagada::resp_status(res_h404) == sagada::STATUS_NOT_FOUND);
    sagada::response_destroy(res_h404);
    sagada::request_destroy(req_h404);

    // Clean up first test upload file as well
    let req_del1 = sagada::test_req_new(sagada::METHOD_DELETE, loc1[..], "");
    let res_del1 = sagada::oneshot_req(r, req_del1, rufh_app_dispatch);
    assert(sagada::resp_status(res_del1) == sagada::STATUS_NO_CONTENT);
    sagada::response_destroy(res_del1);
    sagada::request_destroy(req_del1);

    // ------------------------------------------------------------------------
    // Part 2: Live TCP Server `104 Upload Resumption Supported` + Resume Test
    // ------------------------------------------------------------------------
    var cfg = sagada::server_config_default();
    cfg.workers = 2;
    let srv, srv_tids = sagada::start_server(r, "127.0.0.1", 0, cfg, rufh_srv_worker);

    let ccrt = baguio::coro_runtime_new(1);
    let ctids = baguio::coro_start_workers(ccrt, client_worker);
    let done = baguio::unbounded_channel_new();
    let out_state = sagada::state_new();

    baguio::coro_spawn<tcp_rufh_104_client>(ccrt, tcp_rufh_104_client {
        crt: ccrt, port: srv.port, out_state: out_state, done: done,
    });
    let _, ok_done = baguio::recv_blocking_raw(done);
    assert(ok_done);

    // Verify assembled live upload payload on disk!
    let loc104, has_l104 = sagada::state_get(out_state, "loc104");
    assert(has_l104 && loc104.len > 12);
    let uid104 = loc104[12..]; // strip "/uploads104/"
    let live_data, live_ok = sagada::rufh_read_data(store, uid104);
    assert(live_ok && live_data[..] == "hello world");
    // Delete temp disk artifact
    let _ = sagada::sagada_rufh_cancel(store.handle, uid104);

    baguio::coro_wait_idle(ccrt);
    baguio::coro_close(ccrt, ctids[..]);
    baguio::destroy(done);
    sagada::state_destroy(out_state);
    sagada::stop_server(srv, srv_tids[..]);

    // ------------------------------------------------------------------------
    // Part 3: TTL Expiry & Sweeping Test
    // ------------------------------------------------------------------------
    let ttl_store = sagada::rufh_store_new(1024, 1);
    sagada::rufh_store_set_ttl_ms(ttl_store, 30);
    var exp_id: u8[>..] = [];
    var exp_off: i64 = 0;
    let cst = sagada::sagada_rufh_create(ttl_store.handle, 100, "text/plain", "part", false, exp_id, exp_off);
    assert(cst == 201 && sagada::rufh_count(ttl_store) == 1);
    baguio::sleep_blocking_ms(60);
    let swept = sagada::rufh_sweep_expired(ttl_store);
    assert(swept == 1 && sagada::rufh_count(ttl_store) == 0);
    sagada::rufh_store_destroy(ttl_store);

    sagada::router_destroy(r);
    sagada::state_destroy(st);
    sagada::rufh_store_destroy(store);
    print("test_rufh_uploads: ALL PASSED!\n");
}
