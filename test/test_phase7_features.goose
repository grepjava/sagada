// Test Suite 11: Phase 7 Features —
//   1. Streaming Chunked Transfer-Encoding Response (`ChunkStream` over live TCP)
//   2. Compression Layer (`layer_compression` gzip & deflate + round-trip + small-body skip + Vary)
//   3. Signed (HMAC-SHA256) & Private/Encrypted (ChaCha20-Poly1305) Cookie Jar + Key Rotation
//   4. Unix Domain Socket HTTP/1.1 Server (`start_unix_server` over `baguio::UnixListener`)
import std;
import baguio from "../../baguio";
import sagada from "..";

const R_STREAM: i64   = 1;
const R_BIG_JSON: i64 = 2;
const R_TINY: i64     = 3;
const R_COOKIES: i64  = 4;
const R_UDS_HELLO: i64 = 5;
const R_UDS_ECHO: i64  = 6;

const KEY_V1: const u8[:] = "sagada-master-key-v1-super-secret-32b!";
const KEY_V2: const u8[:] = "sagada-master-key-v2-rotated-secret-99!";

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

fn make_repetitive_json() -> u8[>..] {
    var out: u8[>..] = [];
    out.append("{\"items\":[");
    for i in 24 {
        if i > 0 { out.append(","); }
        out.append("{\"name\":\"sagada-web-framework\",\"runtime\":\"baguio\",\"index\":");
        format(out, i);
        out.append("}");
    }
    out.append("]}");
    return out;
}

// ============================================================================
// Sync handler for Compression, CookieJar, and Unix Domain Socket tests
// ============================================================================

fn sync_dispatch(ctx: sagada::Context) -> sagada::Response {
    match sagada::handler_id(ctx) {
        R_BIG_JSON => {
            let payload = make_repetitive_json();
            return sagada::json_raw(payload[..]);
        },
        R_TINY => sagada::text("hi"),
        R_COOKIES => {
            let sv, sok = sagada::signed_cookie_rotate(ctx, KEY_V2, KEY_V1, "session");
            let pv, pok = sagada::private_cookie_rotate(ctx, KEY_V2, KEY_V1, "secret");
            var body: u8[>..] = [];
            body.append("s=");
            if sok { body.append(sv[..]); } else { body.append("NONE"); }
            body.append(";p=");
            if pok { body.append(pv[..]); } else { body.append("NONE"); }
            var res = sagada::text(body[..]);
            res = sagada::set_signed_cookie(res, KEY_V2, "session", "uid=42");
            res = sagada::set_private_cookie(res, KEY_V2, "secret", "top-secret-token");
            return res;
        },
        R_UDS_HELLO => {
            let who, _ = sagada::path_param(ctx, "name");
            return sagada::text(str("hello-uds:", who[..]));
        },
        R_UDS_ECHO => {
            let b = sagada::body_bytes(ctx);
            return sagada::text(str("uds-echo:", b[..]));
        },
        _ => sagada::not_found("not found"),
    }
}

thread_fn sync_srv_worker(rt: baguio::CoroRuntime, wid: i64) {
    sagada::run_worker(rt, wid, sync_dispatch);
}

// ============================================================================
// Async handler for ChunkStream (Transfer-Encoding: chunked) live TCP test
// ============================================================================

coro fn async_stream_dispatch(ctx: sagada::Context) -> sagada::Response
    yield baguio::Wait resume baguio::Event
{
    if sagada::handler_id(ctx) == R_STREAM {
        let st = sagada::stream_begin(ctx, "text/plain");
        if !st.ok { return sagada::internal_error("stream begin failed"); }

        // Chunk 1
        sagada::stream_queue_chunk(st, "chunk-one|");
        while !sagada::stream_try_flush(st) {
            let _ = yield sagada::stream_wait_writable(st);
        }
        let _ = yield baguio::wait_sleep_ms(5);

        // Chunk 2 & 3
        sagada::stream_queue_chunk(st, "chunk-two|");
        sagada::stream_queue_chunk(st, "chunk-three|");
        while !sagada::stream_try_flush(st) {
            let _ = yield sagada::stream_wait_writable(st);
        }
        let _ = yield baguio::wait_sleep_ms(5);

        // Chunk 4 + terminating 0-chunk
        sagada::stream_queue_chunk(st, "chunk-four");
        sagada::stream_queue_finish(st);
        while !sagada::stream_try_flush(st) {
            let _ = yield sagada::stream_wait_writable(st);
        }
        return sagada::response_upgraded();
    }
    return sagada::not_found("not found");
}

fn make_async_stream(ctx: sagada::Context) -> async_stream_dispatch {
    return async_stream_dispatch { ctx: ctx };
}

thread_fn async_stream_worker(rt: baguio::CoroRuntime, wid: i64) {
    sagada::run_async_worker<async_stream_dispatch>(rt, wid, make_async_stream);
}

// Live TCP client reading chunked streaming response
coro fn tcp_stream_client(crt: baguio::CoroRuntime, port: i64, done: baguio::UnboundedChannel) -> i64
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
    let reader = baguio::buf_reader_new(stream, 8192);
    let writer = baguio::buf_writer_new(stream, 8192);
    {
        let _ = baguio::buf_writer_write(writer, "GET /stream HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n");
    }
    while baguio::buf_writer_try_flush(writer) == baguio::IO_WOULD_BLOCK {
        let _ = yield baguio::wait_writable(stream);
    }

    var got_200 = false;
    var got_chunked = false;
    var got_c1 = false;
    var got_c2 = false;
    var got_c3 = false;
    var got_c4 = false;
    var got_zero = false;
    loop {
        var n: i64 = 0;
        {
            var line: u8[>..] = [];
            n = baguio::buf_reader_try_read_line(reader, line);
            if n > 0 {
                if contains_sub(line[..], "HTTP/1.1 200 OK") { got_200 = true; }
                if contains_sub(line[..], "Transfer-Encoding: chunked") { got_chunked = true; }
                if contains_sub(line[..], "chunk-one|") { got_c1 = true; }
                if contains_sub(line[..], "chunk-two|") { got_c2 = true; }
                if contains_sub(line[..], "chunk-three|") { got_c3 = true; }
                if contains_sub(line[..], "chunk-four") { got_c4 = true; }
                if n == 3 && line[0] == '0' && line[1] == 13 && line[2] == 10 { got_zero = true; }
            }
        }
        if n == baguio::IO_WOULD_BLOCK {
            let ev = yield baguio::wait_readable(stream);
            if ev == baguio::Event.Cancelled { break; }
            continue;
        }
        if n <= 0 { break; }
    }
    assert(got_200);
    assert(got_chunked);
    assert(got_c1 && got_c2 && got_c3 && got_c4 && got_zero);

    baguio::buf_reader_destroy(reader);
    baguio::buf_writer_destroy(writer);
    baguio::close(stream);
    let _ = baguio::send_raw(done, 1);
    return 0;
}

fn step_stream_client(frame: tcp_stream_client&, ev: baguio::Event) -> baguio::PollStep {
    return baguio::poll_coro(frame, ev);
}
thread_fn stream_client_worker(rt: baguio::CoroRuntime, wid: i64) {
    baguio::coro_worker_loop<tcp_stream_client>(rt, wid, step_stream_client);
}

// Live Unix Domain Socket client (keep-alive GET + POST on same UnixStream!)
coro fn uds_test_client(crt: baguio::CoroRuntime, done: baguio::UnboundedChannel) -> i64
    yield baguio::Wait resume baguio::Event
{
    let sock_path = "/tmp/sagada_phase7_uds.sock";
    let stream, cst = baguio::unix_connect(crt, sock_path);
    assert(baguio::is_valid(stream));
    if cst == 0 {
        loop {
            let _ = yield baguio::wait_writable(stream);
            let fst = baguio::unix_finish_connect(stream);
            if fst == 1 { break; }
            assert(fst == 0);
        }
    }
    let reader = baguio::buf_reader_new(stream, 8192);
    let writer = baguio::buf_writer_new(stream, 8192);

    // Request 1: GET /uds/hello/baguio (keep-alive)
    {
        let _ = baguio::buf_writer_write(writer,
            "GET /uds/hello/baguio HTTP/1.1\r\nHost: unix\r\nConnection: keep-alive\r\n\r\n");
    }
    while baguio::buf_writer_try_flush(writer) == baguio::IO_WOULD_BLOCK {
        let _ = yield baguio::wait_writable(stream);
    }
    var cl1: i64 = 0;
    var ok1 = false;
    loop {
        var n: i64 = 0;
        var done_h = false;
        {
            var line: u8[>..] = [];
            n = baguio::buf_reader_try_read_line(reader, line);
            if n > 0 {
                if n == 2 && line[0] == 13 && line[1] == 10 { done_h = true; }
                else if contains_sub(line[..], "HTTP/1.1 200 OK") { ok1 = true; }
                else if sagada::sagada_ascii_istarts_with(line[..], "Content-Length: ") {
                    let v, ok = sagada::parse_i64(line[16..line.len - 2]);
                    if ok { cl1 = v; }
                }
            }
        }
        if n == baguio::IO_WOULD_BLOCK {
            let _ = yield baguio::wait_readable(stream);
            continue;
        }
        assert(n > 0);
        if done_h { break; }
    }
    assert(ok1 && cl1 == 16);
    loop {
        var n: i64 = 0;
        {
            var b: u8[>..] = [];
            n = baguio::buf_reader_try_read_exact(reader, cl1, b);
            if n > 0 { assert(b[..] == "hello-uds:baguio"); }
        }
        if n == baguio::IO_WOULD_BLOCK {
            let _ = yield baguio::wait_readable(stream);
            continue;
        }
        assert(n == cl1);
        break;
    }

    // Request 2 on SAME UnixStream: POST /uds/echo (Connection: close)
    {
        let _ = baguio::buf_writer_write(writer,
            "POST /uds/echo HTTP/1.1\r\nHost: unix\r\nContent-Length: 7\r\nConnection: close\r\n\r\npayload");
    }
    while baguio::buf_writer_try_flush(writer) == baguio::IO_WOULD_BLOCK {
        let _ = yield baguio::wait_writable(stream);
    }
    var cl2: i64 = 0;
    var ok2 = false;
    loop {
        var n: i64 = 0;
        var done_h = false;
        {
            var line: u8[>..] = [];
            n = baguio::buf_reader_try_read_line(reader, line);
            if n > 0 {
                if n == 2 && line[0] == 13 && line[1] == 10 { done_h = true; }
                else if contains_sub(line[..], "HTTP/1.1 200 OK") { ok2 = true; }
                else if sagada::sagada_ascii_istarts_with(line[..], "Content-Length: ") {
                    let v, ok = sagada::parse_i64(line[16..line.len - 2]);
                    if ok { cl2 = v; }
                }
            }
        }
        if n == baguio::IO_WOULD_BLOCK {
            let _ = yield baguio::wait_readable(stream);
            continue;
        }
        assert(n > 0);
        if done_h { break; }
    }
    assert(ok2 && cl2 == 16);
    loop {
        var n: i64 = 0;
        {
            var b: u8[>..] = [];
            n = baguio::buf_reader_try_read_exact(reader, cl2, b);
            if n > 0 { assert(b[..] == "uds-echo:payload"); }
        }
        if n == baguio::IO_WOULD_BLOCK {
            let _ = yield baguio::wait_readable(stream);
            continue;
        }
        assert(n == cl2);
        break;
    }

    baguio::buf_reader_destroy(reader);
    baguio::buf_writer_destroy(writer);
    baguio::close(stream);
    let _ = baguio::send_raw(done, 1);
    return 0;
}

fn step_uds_client(frame: uds_test_client&, ev: baguio::Event) -> baguio::PollStep {
    return baguio::poll_coro(frame, ev);
}
thread_fn uds_client_worker(rt: baguio::CoroRuntime, wid: i64) {
    baguio::coro_worker_loop<uds_test_client>(rt, wid, step_uds_client);
}

fn main() {
    // ========================================================================
    // 1. Compression Primitives & Router Compression Layer
    // ========================================================================
    let orig = make_repetitive_json();
    assert(orig.len > 1000);

    let gz = sagada::gzip_compress(orig[..]);
    assert(gz.len > 18 && gz.len < 250);
    let gz_dec, gz_ok = sagada::gzip_decompress(gz[..]);
    assert(gz_ok && gz_dec[..] == orig[..]);

    // Corrupted GZIP must fail CRC verification
    var bad_gz: u8[>..] = [];
    bad_gz.append(gz[..]);
    bad_gz[bad_gz.len - 1] = bad_gz[bad_gz.len - 1] ^ 0xff;
    let _, bad_gz_ok = sagada::gzip_decompress(bad_gz[..]);
    assert(!bad_gz_ok);

    // RFC 1950 zlib-wrapped deflate (`Content-Encoding: deflate`): 0x78 0x9C + Adler-32 trailer
    let df = sagada::deflate_compress(orig[..]);
    assert(df.len > 6 && df.len < 250);
    assert(df[0] == 0x78 && df[1] == 0x9C);
    let df_dec, df_ok = sagada::deflate_decompress(df[..]);
    assert(df_ok && df_dec[..] == orig[..]);
    // Corrupted Adler-32 trailer must fail verification
    var bad_df: u8[>..] = [];
    bad_df.append(df[..]);
    bad_df[bad_df.len - 1] = bad_df[bad_df.len - 1] ^ 0xff;
    let _, bad_df_ok = sagada::deflate_decompress(bad_df[..]);
    assert(!bad_df_ok);
    // Raw RFC 1951 deflate helper also round-trips cleanly
    let rdf = sagada::raw_deflate_compress(orig[..]);
    let rdf_dec, rdf_ok = sagada::raw_deflate_decompress(rdf[..]);
    assert(rdf_ok && rdf_dec[..] == orig[..]);

    // Router compression layer test
    let r = sagada::router_new();
    let _ = sagada::get(r, "/big", R_BIG_JSON);
    let _ = sagada::get(r, "/tiny", R_TINY);
    let _ = sagada::get(r, "/cookies", R_COOKIES);
    let _ = sagada::get(r, "/uds/hello/{name}", R_UDS_HELLO);
    let _ = sagada::post(r, "/uds/echo", R_UDS_ECHO);
    sagada::layer_compression_min_bytes(r, 64);

    // 1a. Accept-Encoding: gzip, deflate -> gzip
    let req_gz = sagada::test_req_new(sagada::METHOD_GET, "/big", "");
    sagada::test_req_header(req_gz, "Accept-Encoding", "gzip, deflate");
    let res_gz = sagada::oneshot_req(r, req_gz, sync_dispatch);
    assert(sagada::resp_status(res_gz) == 200);
    let ce_gz, has_ce_gz = sagada::resp_header(res_gz, "Content-Encoding");
    assert(has_ce_gz && ce_gz[..] == "gzip");
    let vary_gz, has_vary_gz = sagada::resp_header(res_gz, "Vary");
    assert(has_vary_gz && contains_sub(vary_gz[..], "Accept-Encoding"));
    let body_gz = sagada::resp_body(res_gz);
    assert(body_gz.len < 250);
    let ungz, ungz_ok = sagada::gzip_decompress(body_gz[..]);
    assert(ungz_ok && ungz[..] == orig[..]);
    sagada::response_destroy(res_gz);
    sagada::request_destroy(req_gz);

    // 1b. Accept-Encoding: gzip;q=0, deflate -> deflate
    let req_df = sagada::test_req_new(sagada::METHOD_GET, "/big", "");
    sagada::test_req_header(req_df, "Accept-Encoding", "gzip;q=0, deflate");
    let res_df = sagada::oneshot_req(r, req_df, sync_dispatch);
    let ce_df, has_ce_df = sagada::resp_header(res_df, "Content-Encoding");
    assert(has_ce_df && ce_df[..] == "deflate");
    let body_df = sagada::resp_body(res_df);
    let undf, undf_ok = sagada::deflate_decompress(body_df[..]);
    assert(undf_ok && undf[..] == orig[..]);
    sagada::response_destroy(res_df);
    sagada::request_destroy(req_df);

    // 1c. Tiny body (< 64 bytes) skipped even when Accept-Encoding: gzip
    let req_tiny = sagada::test_req_new(sagada::METHOD_GET, "/tiny", "");
    sagada::test_req_header(req_tiny, "Accept-Encoding", "gzip");
    let res_tiny = sagada::oneshot_req(r, req_tiny, sync_dispatch);
    assert(!sagada::resp_has_header(res_tiny, "Content-Encoding"));
    let bt = sagada::resp_body(res_tiny);
    assert(bt[..] == "hi");
    sagada::response_destroy(res_tiny);
    sagada::request_destroy(req_tiny);

    // 1d. No Accept-Encoding -> raw uncompressed body, STILL emits `Vary: Accept-Encoding`!
    let req_raw = sagada::test_req_new(sagada::METHOD_GET, "/big", "");
    let res_raw = sagada::oneshot_req(r, req_raw, sync_dispatch);
    assert(!sagada::resp_has_header(res_raw, "Content-Encoding"));
    let vary_raw, has_vary_raw = sagada::resp_header(res_raw, "Vary");
    assert(has_vary_raw && contains_sub(vary_raw[..], "Accept-Encoding"));
    let braw = sagada::resp_body(res_raw);
    assert(braw[..] == orig[..]);
    sagada::response_destroy(res_raw);
    sagada::request_destroy(req_raw);

    // 1e. RFC 9110 q-value negotiation: higher q wins (`deflate;q=1.0` beats `gzip;q=0.5`),
    //     wildcard `*` selects gzip, and `gzip;q=0, deflate;q=0` stays uncompressed with `Vary`.
    {
        let req_q1 = sagada::test_req_new(sagada::METHOD_GET, "/big", "");
        sagada::test_req_header(req_q1, "Accept-Encoding", "gzip;q=0.5, deflate;q=1.0");
        let res_q1 = sagada::oneshot_req(r, req_q1, sync_dispatch);
        let ce1, ok1 = sagada::resp_header(res_q1, "Content-Encoding");
        assert(ok1 && ce1[..] == "deflate");
        let b1 = sagada::resp_body(res_q1);
        assert(b1.len > 6 && b1[0] == 0x78 && b1[1] == 0x9C);
        let u1, uok1 = sagada::deflate_decompress(b1[..]);
        assert(uok1 && u1[..] == orig[..]);
        sagada::response_destroy(res_q1);
        sagada::request_destroy(req_q1);

        let req_q2 = sagada::test_req_new(sagada::METHOD_GET, "/big", "");
        sagada::test_req_header(req_q2, "Accept-Encoding", "gzip;q=0, *;q=0.5");
        let res_q2 = sagada::oneshot_req(r, req_q2, sync_dispatch);
        let ce2, ok2 = sagada::resp_header(res_q2, "Content-Encoding");
        assert(ok2 && ce2[..] == "deflate");
        sagada::response_destroy(res_q2);
        sagada::request_destroy(req_q2);

        let req_q3 = sagada::test_req_new(sagada::METHOD_GET, "/big", "");
        sagada::test_req_header(req_q3, "Accept-Encoding", "*;q=0.5");
        let res_q3 = sagada::oneshot_req(r, req_q3, sync_dispatch);
        let ce3, ok3 = sagada::resp_header(res_q3, "Content-Encoding");
        assert(ok3 && ce3[..] == "gzip");
        sagada::response_destroy(res_q3);
        sagada::request_destroy(req_q3);

        let req_q4 = sagada::test_req_new(sagada::METHOD_GET, "/big", "");
        sagada::test_req_header(req_q4, "Accept-Encoding", "gzip;q=0, deflate;q=0");
        let res_q4 = sagada::oneshot_req(r, req_q4, sync_dispatch);
        assert(!sagada::resp_has_header(res_q4, "Content-Encoding"));
        let v4, vok4 = sagada::resp_header(res_q4, "Vary");
        assert(vok4 && contains_sub(v4[..], "Accept-Encoding"));
        sagada::response_destroy(res_q4);
        sagada::request_destroy(req_q4);
    }

    // ========================================================================
    // 2. Signed & Private (Encrypted) Cookie Jar + Tamper & Rotation Tests
    // ========================================================================
    let signed_v1 = sagada::cookie_sign(KEY_V1, "session", "alice-v1");
    let sv_out, sv_ok = sagada::cookie_verify(KEY_V1, "session", signed_v1[..]);
    assert(sv_ok && sv_out[..] == "alice-v1");

    // Wrong key rejected
    let _, sv_wrong_key = sagada::cookie_verify(KEY_V2, "session", signed_v1[..]);
    assert(!sv_wrong_key);
    // Cross-cookie name swap rejected
    let _, sv_swap = sagada::cookie_verify(KEY_V1, "admin", signed_v1[..]);
    assert(!sv_swap);
    // Tampered payload rejected
    var tampered_s: u8[>..] = [];
    tampered_s.append(signed_v1[..]);
    tampered_s[tampered_s.len - 1] = 'X';
    let _, sv_tamper = sagada::cookie_verify(KEY_V1, "session", tampered_s[..]);
    assert(!sv_tamper);

    // Private (ChaCha20-Poly1305 AEAD) cookie
    let enc_a = sagada::cookie_encrypt(KEY_V1, "secret", "card=4111");
    let enc_b = sagada::cookie_encrypt(KEY_V1, "secret", "card=4111");
    assert(enc_a[..] != enc_b[..]); // fresh random 96-bit nonce every time!
    assert(!contains_sub(enc_a[..], "4111")); // confidentiality
    let pt_a, pt_ok = sagada::cookie_decrypt(KEY_V1, "secret", enc_a[..]);
    assert(pt_ok && pt_a[..] == "card=4111");
    // Cross-cookie AAD swap rejected!
    let _, pt_swap = sagada::cookie_decrypt(KEY_V1, "other", enc_a[..]);
    assert(!pt_swap);
    // Wrong key rejected!
    let _, pt_wkey = sagada::cookie_decrypt(KEY_V2, "secret", enc_a[..]);
    assert(!pt_wkey);

    // End-to-end key rotation through handler (cookies minted with KEY_V1 read by KEY_V2+KEY_V1)
    let req_ck = sagada::test_req_new(sagada::METHOD_GET, "/cookies", "");
    var ck_hdr: u8[>..] = [];
    ck_hdr.append("session=");
    ck_hdr.append(signed_v1[..]);
    ck_hdr.append("; secret=");
    ck_hdr.append(enc_a[..]);
    sagada::test_req_header(req_ck, "Cookie", ck_hdr[..]);
    let res_ck = sagada::oneshot_req(r, req_ck, sync_dispatch);
    assert(sagada::resp_status(res_ck) == 200);
    let ck_body = sagada::resp_body(res_ck);
    assert(ck_body[..] == "s=alice-v1;p=card=4111");
    assert(sagada::resp_has_header(res_ck, "Set-Cookie"));
    sagada::response_destroy(res_ck);
    sagada::request_destroy(req_ck);

    // ========================================================================
    // 3. Live TCP Chunked Streaming Response (`ChunkStream`)
    // ========================================================================
    let r_stream = sagada::router_new();
    let _ = sagada::get(r_stream, "/stream", R_STREAM);
    var acfg = sagada::server_config_default();
    acfg.workers = 2;
    let asrv, atids = sagada::start_async_server<async_stream_dispatch>(
        r_stream, "127.0.0.1", 0, acfg, async_stream_worker
    );

    let scrt = baguio::coro_runtime_new(1);
    let sctids = baguio::coro_start_workers(scrt, stream_client_worker);
    let sdone = baguio::unbounded_channel_new();
    baguio::coro_spawn<tcp_stream_client>(scrt, tcp_stream_client {
        crt: scrt, port: asrv.port, done: sdone,
    });
    let _, sok_done = baguio::recv_blocking_raw(sdone);
    assert(sok_done);

    baguio::coro_wait_idle(scrt);
    baguio::coro_close(scrt, sctids[..]);
    baguio::destroy(sdone);
    sagada::stop_server(asrv, atids[..]);
    sagada::router_destroy(r_stream);

    // ========================================================================
    // 4. Live Unix Domain Socket HTTP/1.1 Server (`start_unix_server`)
    // ========================================================================
    var ucfg = sagada::server_config_default();
    ucfg.workers = 2;
    let usrv, utids = sagada::start_unix_server(r, "/tmp/sagada_phase7_uds.sock", ucfg, sync_srv_worker);

    let ucrt = baguio::coro_runtime_new(1);
    let uctids = baguio::coro_start_workers(ucrt, uds_client_worker);
    let udone = baguio::unbounded_channel_new();
    baguio::coro_spawn<uds_test_client>(ucrt, uds_test_client {
        crt: ucrt, done: udone,
    });
    let _, uok_done = baguio::recv_blocking_raw(udone);
    assert(uok_done);

    baguio::coro_wait_idle(ucrt);
    baguio::coro_close(ucrt, uctids[..]);
    baguio::destroy(udone);

    let usnap = sagada::metrics_snapshot(usrv.metrics);
    let total_uds_reqs = usnap.total_requests;
    assert(total_uds_reqs >= 2);
    sagada::stop_server(usrv, utids[..]);

    sagada::router_destroy(r);
    print("test_phase7_features: ALL PASSED!\n");
}
