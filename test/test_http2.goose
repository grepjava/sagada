// Test Suite 12: HTTP/2 (RFC 9113) & HPACK (RFC 7541) Integration Suite
// Tests: HPACK static/dynamic/Huffman codec, live `h2c` multiplexed concurrent streams,
// PING ACK, RST_STREAM, SETTINGS_INITIAL_WINDOW_SIZE + WINDOW_UPDATE flow-control
// backpressure, and RUFH resumable uploads with live HTTP/2 `104` interim HEADERS!
import std;
import baguio from "../../baguio";
import sagada from "..";

const H_HELLO: i64   = 1;
const H_USER: i64    = 2;
const H_ECHO: i64    = 3;
const H_BIG: i64     = 4;
const H_UPLOAD: i64  = 5;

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

fn extract_line_value(text: const u8[:], prefix: const u8[:]) -> u8[>..], bool {
    var out: u8[>..] = [];
    if text.len < prefix.len { return out, false; }
    var pos: i64 = 0;
    while pos < text.len {
        var eol = pos;
        while eol < text.len && text[eol] != '\n' { eol += 1; }
        let llen = eol - pos;
        if llen >= prefix.len {
            var ok = true;
            for j in prefix.len {
                if text[pos + j] != prefix[j] { ok = false; break; }
            }
            if ok {
                for k in (pos + prefix.len)..eol {
                    if text[k] != '\r' { out.push(text[k]); }
                }
                return out, true;
            }
        }
        pos = eol + 1;
    }
    return out, false;
}

fn h2_app_dispatch(ctx: sagada::Context) -> sagada::Response {
    let hid = sagada::handler_id(ctx);
    if hid == H_HELLO {
        return sagada::text("Hello HTTP/2!");
    }
    if hid == H_USER {
        let uid, ok = sagada::path_param(ctx, "id");
        if !ok { return sagada::bad_request("missing id"); }
        var out: u8[>..] = [];
        out.append("user=");
        out.append(uid[..]);
        return sagada::text(out[..]);
    }
    if hid == H_ECHO {
        let hdr, _ = sagada::header(ctx, "x-req-hdr");
        let b = sagada::body_bytes(ctx);
        var out: u8[>..] = [];
        out.append(hdr[..]);
        out.append(":");
        out.append(b[..]);
        return sagada::text(out[..]);
    }
    if hid == H_BIG {
        var big: u8[>..] = [];
        for _ in 512 { big.push('A'); }
        return sagada::bytes(big[..]);
    }
    if hid == H_UPLOAD {
        let st = sagada::state(ctx);
        let sh, has_sh = sagada::state_get_handle(st, "rufh_store");
        if !has_sh { return sagada::internal_error("missing rufh store"); }
        let store = sagada::RufhStore { handle: sh };
        return sagada::rufh_dispatch(ctx, store, "/uploads", true);
    }
    return sagada::not_found("Not Found");
}

thread_fn h2_srv_worker(rt: baguio::CoroRuntime, wid: i64) {
    sagada::run_h2c_worker(rt, wid, h2_app_dispatch);
}

// Helper: send all bytes in `buf_resp` (Response handle used as flat byte buffer) on `writer`.
coro fn h2_client_all(crt: baguio::CoroRuntime, port: i64,
                      out_state: sagada::StateStore,
                      done: baguio::UnboundedChannel) -> i64
    yield baguio::Wait resume baguio::Event
{
    // ========================================================================
    // Subtest A: Multiplexed 5 concurrent streams + PING + RST_STREAM
    // ========================================================================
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
        let writer = baguio::buf_writer_new(stream, 32768);
        let cli_hp = sagada::hpack_new();
        {
            var wire: u8[>..] = [];
            let pref = sagada::h2_client_preface();
            wire.append(pref[..]);
            let ping = sagada::h2_client_encode_frame(sagada::H2_PING, 0, 0, "12345678");
            wire.append(ping[..]);
            let r1 = sagada::h2_client_encode_request(cli_hp, 1, "GET", "/hello", "localhost", "", "", true);
            wire.append(r1[..]);
            let r3 = sagada::h2_client_encode_request(cli_hp, 3, "GET", "/users/42", "localhost", "", "", true);
            wire.append(r3[..]);
            let r5 = sagada::h2_client_encode_request(
                cli_hp, 5, "POST", "/echo", "localhost",
                "x-req-hdr: h2-rocks\r\n", "multiplexed-payload", true
            );
            wire.append(r5[..]);
            let r7 = sagada::h2_client_encode_request(cli_hp, 7, "GET", "/missing", "localhost", "", "", true);
            wire.append(r7[..]);
            let r9 = sagada::h2_client_encode_request(cli_hp, 9, "POST", "/echo", "localhost", "", "", false);
            wire.append(r9[..]);
            let rst_pay: u8[4] = [0, 0, 0, 8]; // CANCEL
            let rst9 = sagada::h2_client_encode_frame(sagada::H2_RST_STREAM, 0, 9, rst_pay[..]);
            wire.append(rst9[..]);
            let _ = baguio::buf_writer_write(writer, wire[..]);
        }
        while baguio::buf_writer_try_flush(writer) == baguio::IO_WOULD_BLOCK {
            let _ = yield baguio::wait_writable(stream);
        }

        // Accumulate server frames until PING ACK + all 4 streams (1, 3, 5, 7) finish
        let acc = sagada::response_new(200);
        let srv_hp = sagada::hpack_new();
        var got_ping_ack = false;
        var s1_done = false;
        var s3_done = false;
        var s5_done = false;
        var s7_done = false;
        var parse_off: i64 = 0;

        while !(got_ping_ack && s1_done && s3_done && s5_done && s7_done) {
            var need_io = false;
            {
                var tmp: u8[>..] = [];
                let n = baguio::try_read(stream, tmp, 16384);
                if n > 0 {
                    sagada::sagada_resp_append_body(acc.handle, tmp[..]);
                } else if n == baguio::IO_WOULD_BLOCK {
                    need_io = true;
                } else {
                    break;
                }
            }
            {
                let buf = sagada::resp_body(acc);
                loop {
                    let ft, fl, sid, pay, consumed = sagada::h2_client_parse_frame(buf[..], parse_off);
                    if consumed <= 0 { break; }
                    parse_off += consumed;
                    if ft == sagada::H2_PING && (fl & sagada::H2_FLAG_ACK) != 0 {
                        if pay[..] == "12345678" { got_ping_ack = true; }
                    }
                    if ft == sagada::H2_HEADERS {
                        let hdr_txt, hok = sagada::hpack_decode_to_text(srv_hp, pay[..]);
                        assert(hok);
                        if sid == 1 { sagada::state_set(out_state, "s1_hdr", hdr_txt[..]); }
                        if sid == 3 { sagada::state_set(out_state, "s3_hdr", hdr_txt[..]); }
                        if sid == 5 { sagada::state_set(out_state, "s5_hdr", hdr_txt[..]); }
                        if sid == 7 { sagada::state_set(out_state, "s7_hdr", hdr_txt[..]); }
                    }
                    if ft == sagada::H2_DATA {
                        if sid == 1 { sagada::state_set(out_state, "s1_body", pay[..]); }
                        if sid == 3 { sagada::state_set(out_state, "s3_body", pay[..]); }
                        if sid == 5 { sagada::state_set(out_state, "s5_body", pay[..]); }
                    }
                    if (fl & sagada::H2_FLAG_END_STREAM) != 0 {
                        if sid == 1 { s1_done = true; }
                        if sid == 3 { s3_done = true; }
                        if sid == 5 { s5_done = true; }
                        if sid == 7 { s7_done = true; }
                    }
                }
            }
            if need_io && !(got_ping_ack && s1_done && s3_done && s5_done && s7_done) {
                let _ = yield baguio::wait_readable(stream);
            }
        }
        assert(got_ping_ack && s1_done && s3_done && s5_done && s7_done);
        sagada::hpack_destroy(cli_hp);
        sagada::hpack_destroy(srv_hp);
        sagada::response_destroy(acc);
        baguio::buf_writer_destroy(writer);
        baguio::close(stream);
    }

    // ========================================================================
    // Subtest B: Flow-Control Backpressure (INITIAL_WINDOW_SIZE=100 + WINDOW_UPDATE)
    // ========================================================================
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
        let writer = baguio::buf_writer_new(stream, 16384);
        let cli_hp = sagada::hpack_new();
        {
            var wire: u8[>..] = [];
            let pref = sagada::h2_client_preface();
            wire.append(pref[..]);
            // SETTINGS_INITIAL_WINDOW_SIZE (0x0004) = 100 (0x64)
            let sp: u8[6] = [0x00, 0x04, 0x00, 0x00, 0x00, 0x64];
            let sf = sagada::h2_client_encode_frame(sagada::H2_SETTINGS, 0, 0, sp[..]);
            wire.append(sf[..]);
            let r1 = sagada::h2_client_encode_request(cli_hp, 1, "GET", "/big", "localhost", "", "", true);
            wire.append(r1[..]);
            let _ = baguio::buf_writer_write(writer, wire[..]);
        }
        while baguio::buf_writer_try_flush(writer) == baguio::IO_WOULD_BLOCK {
            let _ = yield baguio::wait_writable(stream);
        }

        let acc = sagada::response_new(200);
        var parse_off: i64 = 0;
        var data_bytes: i64 = 0;
        var ended = false;
        var sent_wu = false;

        while !ended {
            var need_io = false;
            {
                var tmp: u8[>..] = [];
                let n = baguio::try_read(stream, tmp, 16384);
                if n > 0 {
                    sagada::sagada_resp_append_body(acc.handle, tmp[..]);
                } else if n == baguio::IO_WOULD_BLOCK {
                    need_io = true;
                } else {
                    break;
                }
            }
            {
                let buf = sagada::resp_body(acc);
                loop {
                    let ft, fl, sid, pay, consumed = sagada::h2_client_parse_frame(buf[..], parse_off);
                    if consumed <= 0 { break; }
                    parse_off += consumed;
                    if sid == 1 && ft == sagada::H2_DATA {
                        data_bytes += pay.len;
                        if (fl & sagada::H2_FLAG_END_STREAM) != 0 { ended = true; }
                    }
                }
            }
            if !sent_wu && data_bytes == 100 && !ended {
                // Server properly stalled at 100 bytes! Unblock with WINDOW_UPDATE (+1024)
                sagada::state_set_i64(out_state, "fc_stalled_at", data_bytes);
                {
                    let wu_pay: u8[4] = [0x00, 0x00, 0x04, 0x00]; // 1024
                    var w2: u8[>..] = [];
                    let f0 = sagada::h2_client_encode_frame(sagada::H2_WINDOW_UPDATE, 0, 0, wu_pay[..]);
                    let f1 = sagada::h2_client_encode_frame(sagada::H2_WINDOW_UPDATE, 0, 1, wu_pay[..]);
                    w2.append(f0[..]);
                    w2.append(f1[..]);
                    let _ = baguio::buf_writer_write(writer, w2[..]);
                }
                while baguio::buf_writer_try_flush(writer) == baguio::IO_WOULD_BLOCK {
                    let _ = yield baguio::wait_writable(stream);
                }
                sent_wu = true;
                need_io = false;
            }
            if need_io && !ended {
                let _ = yield baguio::wait_readable(stream);
            }
        }
        sagada::state_set_i64(out_state, "fc_total_bytes", data_bytes);
        assert(sent_wu && data_bytes == 512 && ended);
        sagada::hpack_destroy(cli_hp);
        sagada::response_destroy(acc);
        baguio::buf_writer_destroy(writer);
        baguio::close(stream);
    }

    // ========================================================================
    // Subtest C: RUFH Resumable Upload over HTTP/2 with `104` Interim HEADERS!
    // ========================================================================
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
        let writer = baguio::buf_writer_new(stream, 16384);
        let cli_hp = sagada::hpack_new();
        let srv_hp = sagada::hpack_new();
        {
            var wire: u8[>..] = [];
            let pref = sagada::h2_client_preface();
            wire.append(pref[..]);
            let r1 = sagada::h2_client_encode_request(
                cli_hp, 1, "POST", "/uploads", "localhost",
                "content-type: application/octet-stream\r\nupload-complete: ?0\r\nupload-length: 11\r\n",
                "hello", true
            );
            wire.append(r1[..]);
            let _ = baguio::buf_writer_write(writer, wire[..]);
        }
        while baguio::buf_writer_try_flush(writer) == baguio::IO_WOULD_BLOCK {
            let _ = yield baguio::wait_writable(stream);
        }

        let acc = sagada::response_new(200);
        var parse_off: i64 = 0;
        var got_104 = false;
        var got_201 = false;

        while !got_201 {
            var need_io = false;
            {
                var tmp: u8[>..] = [];
                let n = baguio::try_read(stream, tmp, 16384);
                if n > 0 {
                    sagada::sagada_resp_append_body(acc.handle, tmp[..]);
                } else if n == baguio::IO_WOULD_BLOCK {
                    need_io = true;
                } else {
                    break;
                }
            }
            {
                let buf = sagada::resp_body(acc);
                loop {
                    let ft, fl, sid, pay, consumed = sagada::h2_client_parse_frame(buf[..], parse_off);
                    if consumed <= 0 { break; }
                    parse_off += consumed;
                    if sid == 1 && ft == sagada::H2_HEADERS {
                        let hdr_txt, hok = sagada::hpack_decode_to_text(srv_hp, pay[..]);
                        assert(hok);
                        if contains_sub(hdr_txt[..], ":status: 104\n") {
                            assert((fl & sagada::H2_FLAG_END_STREAM) == 0);
                            got_104 = true;
                            sagada::state_set(out_state, "rufh_104_hdr", hdr_txt[..]);
                        }
                        if contains_sub(hdr_txt[..], ":status: 201\n") {
                            got_201 = true;
                            let loc, has_loc = extract_line_value(hdr_txt[..], "location: ");
                            assert(has_loc);
                            sagada::state_set(out_state, "rufh_loc", loc[..]);
                        }
                    }
                }
            }
            if need_io && !got_201 {
                let _ = yield baguio::wait_readable(stream);
            }
        }
        assert(got_104 && got_201);

        // Now send Stream 3 HEAD + Stream 5 PATCH on the same HTTP/2 connection!
        {
            let loc, ok = sagada::state_get(out_state, "rufh_loc");
            assert(ok);
            var wire: u8[>..] = [];
            let r3 = sagada::h2_client_encode_request(cli_hp, 3, "HEAD", loc[..], "localhost", "", "", true);
            wire.append(r3[..]);
            let r5 = sagada::h2_client_encode_request(
                cli_hp, 5, "PATCH", loc[..], "localhost",
                "content-type: application/partial-upload\r\nupload-offset: 5\r\nupload-complete: ?1\r\n",
                " world", true
            );
            wire.append(r5[..]);
            let _ = baguio::buf_writer_write(writer, wire[..]);
        }
        while baguio::buf_writer_try_flush(writer) == baguio::IO_WOULD_BLOCK {
            let _ = yield baguio::wait_writable(stream);
        }

        var s3_done = false;
        var s5_done = false;
        while !(s3_done && s5_done) {
            var need_io = false;
            {
                var tmp: u8[>..] = [];
                let n = baguio::try_read(stream, tmp, 16384);
                if n > 0 {
                    sagada::sagada_resp_append_body(acc.handle, tmp[..]);
                } else if n == baguio::IO_WOULD_BLOCK {
                    need_io = true;
                } else {
                    break;
                }
            }
            {
                let buf = sagada::resp_body(acc);
                loop {
                    let ft, fl, sid, pay, consumed = sagada::h2_client_parse_frame(buf[..], parse_off);
                    if consumed <= 0 { break; }
                    parse_off += consumed;
                    if ft == sagada::H2_HEADERS {
                        let hdr_txt, hok = sagada::hpack_decode_to_text(srv_hp, pay[..]);
                        assert(hok);
                        if sid == 3 { sagada::state_set(out_state, "rufh_head_hdr", hdr_txt[..]); }
                        if sid == 5 { sagada::state_set(out_state, "rufh_patch_hdr", hdr_txt[..]); }
                    }
                    if (fl & sagada::H2_FLAG_END_STREAM) != 0 {
                        if sid == 3 { s3_done = true; }
                        if sid == 5 { s5_done = true; }
                    }
                }
            }
            if need_io && !(s3_done && s5_done) {
                let _ = yield baguio::wait_readable(stream);
            }
        }
        assert(s3_done && s5_done);
        sagada::hpack_destroy(cli_hp);
        sagada::hpack_destroy(srv_hp);
        sagada::response_destroy(acc);
        baguio::buf_writer_destroy(writer);
        baguio::close(stream);
    }

    let _ = baguio::send_raw(done, 1);
    return 0;
}

thread_fn h2_client_worker(rt: baguio::CoroRuntime, wid: i64) {
    fn step(f: h2_client_all&, ev: baguio::Event) -> baguio::PollStep {
        return baguio::poll_coro(f, ev);
    }
    baguio::coro_worker_loop<h2_client_all>(rt, wid, step);
}

fn main() {
    print("=== Test 12: HTTP/2 (RFC 9113) & HPACK (RFC 7541) ===\n");

    // 1. HPACK unit round-trip (static + dynamic + non-indexed sensitive header)
    {
        let enc = sagada::hpack_new();
        let dec = sagada::hpack_new();
        var blk1: u8[>..] = [];
        sagada::hpack_encode_kv(enc, ":method", "GET", true, blk1);
        sagada::hpack_encode_kv(enc, ":path", "/v2/items", true, blk1);
        sagada::hpack_encode_kv(enc, "x-tenant", "acme-corp", true, blk1);
        sagada::hpack_encode_kv(enc, "authorization", "Bearer top-secret", false, blk1);
        let txt1, ok1 = sagada::hpack_decode_to_text(dec, blk1[..]);
        assert(ok1);
        assert(contains_sub(txt1[..], ":method: GET\n"));
        assert(contains_sub(txt1[..], ":path: /v2/items\n"));
        assert(contains_sub(txt1[..], "x-tenant: acme-corp\n"));
        assert(contains_sub(txt1[..], "authorization: Bearer top-secret\n"));

        // Second block hits dynamic table for x-tenant: acme-corp -> much smaller!
        var blk2: u8[>..] = [];
        sagada::hpack_encode_kv(enc, "x-tenant", "acme-corp", true, blk2);
        assert(blk2.len == 1);
        let txt2, ok2 = sagada::hpack_decode_to_text(dec, blk2[..]);
        assert(ok2 && txt2[..] == "x-tenant: acme-corp\n");
        sagada::hpack_destroy(enc);
        sagada::hpack_destroy(dec);
        print("  [PASS] HPACK static + dynamic table + Huffman + sensitive header round-trip\n");
    }

    // 2. Live h2c server on baguio::CoroRuntime
    let store = sagada::rufh_store_new(1024 * 1024, 60);
    let st = sagada::state_new();
    sagada::state_set_handle(st, "rufh_store", store.handle);

    let r = sagada::router_new();
    let _ = sagada::get(r, "/hello", H_HELLO);
    let _ = sagada::get(r, "/users/:id", H_USER);
    let _ = sagada::post(r, "/echo", H_ECHO);
    let _ = sagada::get(r, "/big", H_BIG);
    let _ = sagada::post(r, "/uploads", H_UPLOAD);
    let _ = sagada::head(r, "/uploads/:id", H_UPLOAD);
    let _ = sagada::patch(r, "/uploads/:id", H_UPLOAD);
    sagada::layer_set_header(r, "X-Powered-By", "sagada-h2");
    sagada::with_state(r, st);

    var cfg = sagada::server_config_default();
    cfg.workers = 2;
    let srv, tids = sagada::start_h2c_server(r, "127.0.0.1", 0, cfg, h2_srv_worker);
    assert(srv.port > 0);

    let out_state = sagada::state_new();
    let done = baguio::unbounded_channel_new();
    let cli_rt = baguio::coro_runtime_new(1);
    let cli_tids = baguio::coro_start_workers(cli_rt, h2_client_worker);
    baguio::coro_spawn<h2_client_all>(
        cli_rt, h2_client_all { crt: cli_rt, port: srv.port, out_state: out_state, done: done }
    );
    let _, rok = baguio::recv_blocking_raw(done);
    assert(rok);
    baguio::coro_wait_idle(cli_rt);
    baguio::coro_close(cli_rt, cli_tids[..]);
    baguio::destroy(done);

    // Verify Subtest A results
    let s1h, _ = sagada::state_get(out_state, "s1_hdr");
    let s1b, _ = sagada::state_get(out_state, "s1_body");
    assert(contains_sub(s1h[..], ":status: 200\n"));
    assert(contains_sub(s1h[..], "x-powered-by: sagada-h2\n"));
    assert(s1b[..] == "Hello HTTP/2!");

    let s3b, _ = sagada::state_get(out_state, "s3_body");
    assert(s3b[..] == "user=42");

    let s5b, _ = sagada::state_get(out_state, "s5_body");
    assert(s5b[..] == "h2-rocks:multiplexed-payload");

    let s7h, _ = sagada::state_get(out_state, "s7_hdr");
    assert(contains_sub(s7h[..], ":status: 404\n"));
    print("  [PASS] Live h2c 5-stream multiplexing + PING ACK + RST_STREAM + Tower middleware\n");

    // Verify Subtest B results (flow control)
    let stalled, ok_st = sagada::state_get_i64(out_state, "fc_stalled_at");
    let total_fc, ok_tot = sagada::state_get_i64(out_state, "fc_total_bytes");
    assert(ok_st && stalled == 100);
    assert(ok_tot && total_fc == 512);
    print("  [PASS] Live h2c flow-control backpressure (100B window -> WINDOW_UPDATE -> 512B)\n");

    // Verify Subtest C results (RUFH + 104 interim HEADERS over HTTP/2!)
    let h104, _ = sagada::state_get(out_state, "rufh_104_hdr");
    assert(contains_sub(h104[..], ":status: 104\n"));
    assert(contains_sub(h104[..], "location: /uploads/"));
    assert(contains_sub(h104[..], "upload-limit: "));
    let hhead, _ = sagada::state_get(out_state, "rufh_head_hdr");
    assert(contains_sub(hhead[..], ":status: 204\n"));
    assert(contains_sub(hhead[..], "upload-offset: 5\n"));
    let hpatch, _ = sagada::state_get(out_state, "rufh_patch_hdr");
    assert(contains_sub(hpatch[..], ":status: 200\n"));
    assert(contains_sub(hpatch[..], "upload-offset: 11\n"));

    let loc, _ = sagada::state_get(out_state, "rufh_loc");
    // Extract upload_id after "/uploads/"
    let uid = loc[9..loc.len];
    let saved, ok_saved = sagada::rufh_read_data(store, uid);
    assert(ok_saved && saved[..] == "hello world");
    print("  [PASS] Live HTTP/2 RUFH resumable upload (104 interim HEADERS + 201 + HEAD + PATCH)\n");

    assert(sagada::metrics_snapshot(srv.metrics).total_requests >= 8);
    sagada::stop_server(srv, tids[..]);
    sagada::state_destroy(out_state);
    sagada::router_destroy(r);
    sagada::state_destroy(st);
    sagada::rufh_store_destroy(store);
    print("ALL TEST 12 CHECKS PASSED!\n");
}
