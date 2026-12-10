// Test Suite 13: TLS 1.3 + ALPN Auto-Negotiation (`h2` & `http/1.1` on Same Port)
// Tests: In-memory ECDSA P-256 cert generation, live TLS 1.3 handshake with real CA
// verification, SNI, ALPN `"http/1.1"` keep-alive requests, ALPN `"h2"` multiplexed
// requests on the SAME listener port, and zero-downtime `tls_reload` cert hot-swap!
import std;
import baguio from "../../baguio";
import sagada from "..";

const T_HELLO: i64 = 1;
const T_ECHO: i64  = 2;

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

fn tls_app_dispatch(ctx: sagada::Context) -> sagada::Response {
    let hid = sagada::handler_id(ctx);
    if hid == T_HELLO {
        return sagada::text("Hello TLS!");
    }
    if hid == T_ECHO {
        let b = sagada::body_bytes(ctx);
        var out: u8[>..] = [];
        out.append("echo:");
        out.append(b[..]);
        return sagada::text(out[..]);
    }
    return sagada::not_found("Not Found");
}

thread_fn tls_srv_worker(rt: baguio::CoroRuntime, wid: i64) {
    sagada::run_tls_worker(rt, wid, tls_app_dispatch);
}

// Client 1: TLS 1.3 + ALPN "http/1.1" + 2 keep-alive requests on same TLS connection!
coro fn tls_client_h1(crt: baguio::CoroRuntime, port: i64, cctx: sagada::TlsConfig,
                      out_state: sagada::StateStore, done: baguio::UnboundedChannel) -> i64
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
    let writer = baguio::buf_writer_new(stream, 16384);
    let tc = sagada::tls_conn_client(cctx, "api.sagada.local");
    assert(tc.handle != 0);

    // Non-blocking TLS 1.3 handshake over baguio::TcpStream
    loop {
        let hrc = sagada::tls_handshake(tc);
        {
            let enc = sagada::tls_drain_encrypted(tc);
            if enc.len > 0 { let _ = baguio::buf_writer_write(writer, enc[..]); }
        }
        while baguio::buf_writer_try_flush(writer) == baguio::IO_WOULD_BLOCK {
            let _ = yield baguio::wait_writable(stream);
        }
        assert(hrc != sagada::TLS_HANDSHAKE_ERR);
        if hrc == sagada::TLS_HANDSHAKE_OK { break; }

        var need_io = false;
        {
            var raw: u8[>..] = [];
            let n = baguio::try_read(stream, raw, 16384);
            if n > 0 {
                let _ = sagada::tls_feed_encrypted(tc, raw[..]);
            } else if n == baguio::IO_WOULD_BLOCK {
                need_io = true;
            } else {
                assert(false);
            }
        }
        if need_io { let _ = yield baguio::wait_readable(stream); }
    }

    {
        let ver = sagada::tls_version(tc);
        let alpn = sagada::tls_alpn(tc);
        sagada::state_set(out_state, "c1_ver", ver[..]);
        sagada::state_set(out_state, "c1_alpn", alpn[..]);
    }

    // Send 2 HTTP/1.1 requests over TLS (first keep-alive, second close)!
    {
        let reqs = "GET /hello HTTP/1.1\r\nHost: api.sagada.local\r\nConnection: keep-alive\r\n\r\nPOST /echo HTTP/1.1\r\nHost: api.sagada.local\r\nContent-Length: 11\r\nConnection: close\r\n\r\ntls-h1-body";
        let _ = sagada::tls_write_plain(tc, reqs);
        let enc = sagada::tls_drain_encrypted(tc);
        if enc.len > 0 { let _ = baguio::buf_writer_write(writer, enc[..]); }
    }
    while baguio::buf_writer_try_flush(writer) == baguio::IO_WOULD_BLOCK {
        let _ = yield baguio::wait_writable(stream);
    }

    let acc = sagada::response_new(200);
    loop {
        var got_both = false;
        {
            let plain, prc = sagada::tls_read_plain(tc, 16384);
            if prc > 0 {
                sagada::sagada_resp_append_body(acc.handle, plain[..]);
            } else if prc == sagada::TLS_IO_EOF {
                break;
            }
            let b = sagada::resp_body(acc);
            if contains_sub(b[..], "Hello TLS!") && contains_sub(b[..], "echo:tls-h1-body") {
                got_both = true;
            }
        }
        if got_both { break; }
        var need_io = false;
        {
            var raw: u8[>..] = [];
            let n = baguio::try_read(stream, raw, 16384);
            if n > 0 {
                let _ = sagada::tls_feed_encrypted(tc, raw[..]);
            } else if n == baguio::IO_WOULD_BLOCK {
                need_io = true;
            } else {
                break;
            }
        }
        if need_io { let _ = yield baguio::wait_readable(stream); }
    }
    {
        let b = sagada::resp_body(acc);
        sagada::state_set(out_state, "c1_resp", b[..]);
    }

    sagada::response_destroy(acc);
    sagada::tls_conn_destroy(tc);
    baguio::buf_writer_destroy(writer);
    baguio::close(stream);
    let _ = baguio::send_raw(done, 1);
    return 0;
}

// Client 2 & 3: TLS 1.3 + ALPN "h2" multiplexed HTTP/2 over TLS!
coro fn tls_client_h2(crt: baguio::CoroRuntime, port: i64, cctx: sagada::TlsConfig,
                      tag: i64, out_state: sagada::StateStore,
                      done: baguio::UnboundedChannel) -> i64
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
    let writer = baguio::buf_writer_new(stream, 16384);
    let tc = if tag == 2 {
        sagada::tls_conn_client(cctx, "api.sagada.local")
    } else {
        sagada::tls_conn_client(cctx, "reloaded.sagada.local")
    };
    assert(tc.handle != 0);

    loop {
        let hrc = sagada::tls_handshake(tc);
        {
            let enc = sagada::tls_drain_encrypted(tc);
            if enc.len > 0 { let _ = baguio::buf_writer_write(writer, enc[..]); }
        }
        while baguio::buf_writer_try_flush(writer) == baguio::IO_WOULD_BLOCK {
            let _ = yield baguio::wait_writable(stream);
        }
        assert(hrc != sagada::TLS_HANDSHAKE_ERR);
        if hrc == sagada::TLS_HANDSHAKE_OK { break; }

        var need_io = false;
        {
            var raw: u8[>..] = [];
            let n = baguio::try_read(stream, raw, 16384);
            if n > 0 {
                let _ = sagada::tls_feed_encrypted(tc, raw[..]);
            } else if n == baguio::IO_WOULD_BLOCK {
                need_io = true;
            } else {
                assert(false);
            }
        }
        if need_io { let _ = yield baguio::wait_readable(stream); }
    }

    {
        let ver = sagada::tls_version(tc);
        let alpn = sagada::tls_alpn(tc);
        if tag == 2 {
            sagada::state_set(out_state, "c2_ver", ver[..]);
            sagada::state_set(out_state, "c2_alpn", alpn[..]);
        } else {
            sagada::state_set(out_state, "c3_ver", ver[..]);
            sagada::state_set(out_state, "c3_alpn", alpn[..]);
        }
    }

    let cli_hp = sagada::hpack_new();
    let srv_hp = sagada::hpack_new();
    {
        var wire: u8[>..] = [];
        let pref = sagada::h2_client_preface();
        wire.append(pref[..]);
        let r1 = sagada::h2_client_encode_request(cli_hp, 1, "GET", "/hello", "api.sagada.local", "", "", true);
        wire.append(r1[..]);
        let r3 = sagada::h2_client_encode_request(cli_hp, 3, "POST", "/echo", "api.sagada.local", "", "tls-h2-body", true);
        wire.append(r3[..]);
        let _ = sagada::tls_write_plain(tc, wire[..]);
        let enc = sagada::tls_drain_encrypted(tc);
        if enc.len > 0 { let _ = baguio::buf_writer_write(writer, enc[..]); }
    }
    while baguio::buf_writer_try_flush(writer) == baguio::IO_WOULD_BLOCK {
        let _ = yield baguio::wait_writable(stream);
    }

    let acc = sagada::response_new(200);
    var parse_off: i64 = 0;
    var s1_done = false;
    var s3_done = false;

    while !(s1_done && s3_done) {
        {
            let plain, prc = sagada::tls_read_plain(tc, 16384);
            if prc > 0 {
                sagada::sagada_resp_append_body(acc.handle, plain[..]);
            }
            let buf = sagada::resp_body(acc);
            loop {
                let ft, fl, sid, pay, consumed = sagada::h2_client_parse_frame(buf[..], parse_off);
                if consumed <= 0 { break; }
                parse_off += consumed;
                if ft == sagada::H2_HEADERS {
                    let hdr_txt, hok = sagada::hpack_decode_to_text(srv_hp, pay[..]);
                    assert(hok);
                    if sid == 1 && tag == 2 { sagada::state_set(out_state, "c2_s1_hdr", hdr_txt[..]); }
                    if sid == 1 && tag == 3 { sagada::state_set(out_state, "c3_s1_hdr", hdr_txt[..]); }
                }
                if ft == sagada::H2_DATA {
                    if sid == 1 && tag == 2 { sagada::state_set(out_state, "c2_s1_body", pay[..]); }
                    if sid == 3 && tag == 2 { sagada::state_set(out_state, "c2_s3_body", pay[..]); }
                    if sid == 1 && tag == 3 { sagada::state_set(out_state, "c3_s1_body", pay[..]); }
                }
                if (fl & sagada::H2_FLAG_END_STREAM) != 0 {
                    if sid == 1 { s1_done = true; }
                    if sid == 3 { s3_done = true; }
                }
            }
        }
        if s1_done && s3_done { break; }
        var need_io = false;
        {
            var raw: u8[>..] = [];
            let n = baguio::try_read(stream, raw, 16384);
            if n > 0 {
                let _ = sagada::tls_feed_encrypted(tc, raw[..]);
            } else if n == baguio::IO_WOULD_BLOCK {
                need_io = true;
            } else {
                break;
            }
        }
        if need_io { let _ = yield baguio::wait_readable(stream); }
    }
    assert(s1_done && s3_done);

    sagada::hpack_destroy(cli_hp);
    sagada::hpack_destroy(srv_hp);
    sagada::response_destroy(acc);
    sagada::tls_conn_destroy(tc);
    baguio::buf_writer_destroy(writer);
    baguio::close(stream);
    let _ = baguio::send_raw(done, tag);
    return 0;
}

thread_fn tls_c1_worker(rt: baguio::CoroRuntime, wid: i64) {
    fn step(f: tls_client_h1&, ev: baguio::Event) -> baguio::PollStep {
        return baguio::poll_coro(f, ev);
    }
    baguio::coro_worker_loop<tls_client_h1>(rt, wid, step);
}

thread_fn tls_c2_worker(rt: baguio::CoroRuntime, wid: i64) {
    fn step(f: tls_client_h2&, ev: baguio::Event) -> baguio::PollStep {
        return baguio::poll_coro(f, ev);
    }
    baguio::coro_worker_loop<tls_client_h2>(rt, wid, step);
}

fn main() {
    print("=== Test 13: TLS 1.3 + ALPN Auto-Negotiation (h2 & http/1.1) ===\n");

    let cert1, key1, ok1 = sagada::tls_generate_self_signed("api.sagada.local");
    assert(ok1 && cert1.len > 100 && key1.len > 100);
    let srv_tls = sagada::tls_server_new_tls13(cert1[..], key1[..], "h2,http/1.1");
    assert(srv_tls.handle != 0);

    let r = sagada::router_new();
    let _ = sagada::get(r, "/hello", T_HELLO);
    let _ = sagada::post(r, "/echo", T_ECHO);
    sagada::layer_set_header(r, "X-TLS-Engine", "sagada-tls13");

    var cfg = sagada::server_config_default();
    cfg.workers = 2;
    let srv, tids = sagada::start_tls_server(r, srv_tls, "127.0.0.1", 0, cfg, tls_srv_worker);
    assert(srv.port > 0);

    let out_state = sagada::state_new();

    // --- Client 1: TLS 1.3 + ALPN "http/1.1" keep-alive ---
    {
        let cctx1 = sagada::tls_client_new("http/1.1", cert1[..], false);
        assert(cctx1.handle != 0);
        let done = baguio::unbounded_channel_new();
        let crt = baguio::coro_runtime_new(1);
        let ctids = baguio::coro_start_workers(crt, tls_c1_worker);
        baguio::coro_spawn<tls_client_h1>(
            crt, tls_client_h1 { crt: crt, port: srv.port, cctx: cctx1, out_state: out_state, done: done }
        );
        let _, rok = baguio::recv_blocking_raw(done);
        assert(rok);
        baguio::coro_wait_idle(crt);
        baguio::coro_close(crt, ctids[..]);
        baguio::destroy(done);
        sagada::tls_destroy(cctx1);

        let v1, _ = sagada::state_get(out_state, "c1_ver");
        let a1, _ = sagada::state_get(out_state, "c1_alpn");
        let resp1, _ = sagada::state_get(out_state, "c1_resp");
        assert(v1[..] == "TLSv1.3");
        assert(a1[..] == "http/1.1");
        assert(contains_sub(resp1[..], "X-TLS-Engine: sagada-tls13"));
        assert(contains_sub(resp1[..], "Hello TLS!"));
        assert(contains_sub(resp1[..], "echo:tls-h1-body"));
        print("  [PASS] TLS 1.3 + ALPN \"http/1.1\" (2 keep-alive requests + real CA verify)\n");
    }

    // --- Client 2: TLS 1.3 + ALPN "h2" on the EXACT SAME PORT! ---
    {
        let cctx2 = sagada::tls_client_new("h2,http/1.1", cert1[..], false);
        assert(cctx2.handle != 0);
        let done = baguio::unbounded_channel_new();
        let crt = baguio::coro_runtime_new(1);
        let ctids = baguio::coro_start_workers(crt, tls_c2_worker);
        baguio::coro_spawn<tls_client_h2>(
            crt, tls_client_h2 { crt: crt, port: srv.port, cctx: cctx2, tag: 2, out_state: out_state, done: done }
        );
        let _, rok = baguio::recv_blocking_raw(done);
        assert(rok);
        baguio::coro_wait_idle(crt);
        baguio::coro_close(crt, ctids[..]);
        baguio::destroy(done);
        sagada::tls_destroy(cctx2);

        let v2, _ = sagada::state_get(out_state, "c2_ver");
        let a2, _ = sagada::state_get(out_state, "c2_alpn");
        let h2_hdr, _ = sagada::state_get(out_state, "c2_s1_hdr");
        let b1, _ = sagada::state_get(out_state, "c2_s1_body");
        let b3, _ = sagada::state_get(out_state, "c2_s3_body");
        assert(v2[..] == "TLSv1.3");
        assert(a2[..] == "h2");
        assert(contains_sub(h2_hdr[..], "x-tls-engine: sagada-tls13\n"));
        assert(b1[..] == "Hello TLS!");
        assert(b3[..] == "echo:tls-h2-body");
        print("  [PASS] TLS 1.3 + ALPN \"h2\" multiplexed HTTP/2 on same listener port\n");
    }

    // --- Client 3: Zero-Downtime Certificate Hot-Reload (`tls_reload`) ---
    {
        let cert2, key2, ok2 = sagada::tls_generate_self_signed("reloaded.sagada.local");
        assert(ok2 && cert2.len > 100 && key2.len > 100);
        assert(sagada::tls_reload(srv_tls, cert2[..], key2[..]));

        // Strictly verify against cert2 (NOT cert1)!
        let cctx3 = sagada::tls_client_new("h2", cert2[..], false);
        assert(cctx3.handle != 0);
        let done = baguio::unbounded_channel_new();
        let crt = baguio::coro_runtime_new(1);
        let ctids = baguio::coro_start_workers(crt, tls_c2_worker);
        baguio::coro_spawn<tls_client_h2>(
            crt, tls_client_h2 { crt: crt, port: srv.port, cctx: cctx3, tag: 3, out_state: out_state, done: done }
        );
        let _, rok = baguio::recv_blocking_raw(done);
        assert(rok);
        baguio::coro_wait_idle(crt);
        baguio::coro_close(crt, ctids[..]);
        baguio::destroy(done);
        sagada::tls_destroy(cctx3);

        let v3, _ = sagada::state_get(out_state, "c3_ver");
        let a3, _ = sagada::state_get(out_state, "c3_alpn");
        let b1, _ = sagada::state_get(out_state, "c3_s1_body");
        assert(v3[..] == "TLSv1.3");
        assert(a3[..] == "h2");
        assert(b1[..] == "Hello TLS!");
        print("  [PASS] Zero-downtime tls_reload() hot-swap verified against new CA cert\n");
    }

    assert(sagada::metrics_snapshot(srv.metrics).total_requests >= 6);
    sagada::stop_server(srv, tids[..]);
    sagada::tls_destroy(srv_tls);
    sagada::state_destroy(out_state);
    sagada::router_destroy(r);
    print("ALL TEST 13 CHECKS PASSED!\n");
}
