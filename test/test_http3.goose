// Test Suite 14: HTTP/3 (RFC 9114 + QUIC v1 RFC 9000/9001/9002 + QPACK RFC 9204)
// Tests:
//   1. RFC 9001 Appendix A.1 Initial key derivation test vector
//   2. RFC 9204 QPACK static + dynamic table + Huffman header compression round-trip
//   3. `layer_alt_svc` RFC 7838 HTTP/3 discovery header
//   4. Live `baguio::UdpSocket` HTTP/3 server (`start_h3_server`) + real CA-verified
//      QUIC v1 TLS 1.3 handshake (`ALPN = "h3"`, RFC 9221 `max_datagram_frame_size`)
//   5. Multiplexed concurrent HTTP/3 requests (`GET /hello`, `GET /users/:id`,
//      `POST /echo`, `404`, Tower middleware headers)
//   6. Live RUFH Resumable Upload over HTTP/3 (real HTTP/3 `104` interim `HEADERS`
//      + `201 Created` + `HEAD` + `PATCH` resume!)
//   7. Simulated UDP packet loss + RFC 9002 PTO retransmission recovery over live UDP
//   8. Live QUIC Connection Migration (client switches to a brand-new `baguio::UdpSocket`
//      bound to a different ephemeral UDP port mid-session!)
import std;
import baguio from "../../baguio";
import sagada from "..";

const H_HELLO: i64 = 1;
const H_USER: i64  = 2;
const H_ECHO: i64  = 3;
const H_RUFH: i64  = 4;

fn contains_sub(hay: const u8[:], needle: const u8[:]) -> bool {
    if needle.len == 0 { return true; }
    if hay.len < needle.len { return false; }
    for i in 0..(hay.len - needle.len + 1) {
        var ok = true;
        for j in needle.len {
            if hay[i + j] != needle[j] {
                ok = false;
                break;
            }
        }
        if ok { return true; }
    }
    return false;
}

fn extract_header_value(hdrs_txt: const u8[:], key: const u8[:]) -> u8[>..] {
    var out: u8[>..] = [];
    var pos: i64 = 0;
    while pos < hdrs_txt.len {
        var eol = pos;
        while eol < hdrs_txt.len && hdrs_txt[eol] != '\n' {
            eol += 1;
        }
        if eol - pos > key.len + 2 {
            var matched = true;
            for j in key.len {
                if hdrs_txt[pos + j] != key[j] {
                    matched = false;
                    break;
                }
            }
            if matched && hdrs_txt[pos + key.len] == ':' && hdrs_txt[pos + key.len + 1] == ' ' {
                let vs = pos + key.len + 2;
                out.append(hdrs_txt[vs..eol]);
                return out;
            }
        }
        pos = eol + 1;
    }
    return out;
}

fn h3_app_dispatch(ctx: sagada::Context) -> sagada::Response {
    let hid = sagada::handler_id(ctx);
    if hid == H_HELLO {
        return sagada::text("Hello HTTP/3!");
    }
    if hid == H_USER {
        let id, ok = sagada::path_param(ctx, "id");
        assert(ok);
        var out: u8[>..] = [];
        out.append("user=");
        out.append(id[..]);
        return sagada::text(out[..]);
    }
    if hid == H_ECHO {
        let b = sagada::body_bytes(ctx);
        var out: u8[>..] = [];
        out.append("h3-echo:");
        out.append(b[..]);
        return sagada::text(out[..]);
    }
    if hid == H_RUFH {
        let sh, ok = sagada::state_get_handle(ctx.state, "rufh_store");
        assert(ok);
        let store = sagada::RufhStore { handle: sh };
        return sagada::rufh_dispatch(ctx, store, "/uploads", true);
    }
    return sagada::not_found("Not Found");
}

thread_fn h3_srv_worker(rt: baguio::CoroRuntime, wid: i64) {
    sagada::run_h3_worker(rt, wid, h3_app_dispatch);
}

// Helper: flush all queued client QUIC packets over `udp` to `127.0.0.1:srv_port`
fn cli_flush_udp(udp: baguio::UdpSocket, cli_q: sagada::QuicConn, srv_port: i64) {
    loop {
        let pkt, n = sagada::quic_conn_pop_tx(cli_q);
        if n <= 0 { break; }
        let _ = baguio::try_send_to(udp, pkt[..], "127.0.0.1", srv_port);
    }
}

// Helper: drain all inbound UDP packets from `udp` into `cli_q` and poll `cli_h3`
fn cli_recv_udp(udp: baguio::UdpSocket, cli_q: sagada::QuicConn, cli_h3: sagada::H3Conn) -> i64 {
    var count: i64 = 0;
    loop {
        var dgram: u8[>..] = [];
        var paddr: u8[>..] = [];
        let n, _ = baguio::try_recv_from(udp, dgram, 65535, paddr);
        if n <= 0 { break; }
        let _ = sagada::quic_conn_feed_udp(cli_q, dgram[..]);
        count += 1;
    }
    if cli_h3.handle != 0 {
        sagada::h3_conn_poll(cli_h3);
    }
    return count;
}

coro fn h3_live_client_coro(crt: baguio::CoroRuntime, srv_port: i64, cctx: sagada::TlsConfig,
                            out_state: sagada::StateStore, done: baguio::UnboundedChannel) -> i64
    yield baguio::Wait resume baguio::Event
{
    var udp = baguio::udp_bind(crt, "127.0.0.1", 0);
    assert(baguio::is_valid(udp));
    let port1 = baguio::local_port(udp);

    let cli_q = sagada::quic_client_new(cctx, "sagada.local");
    assert(cli_q.handle != 0);

    // 1. Complete live QUIC v1 TLS 1.3 handshake over baguio::UdpSocket
    var rounds: i64 = 0;
    while !sagada::quic_conn_is_established(cli_q) && rounds < 200 {
        cli_flush_udp(udp, cli_q, srv_port);
        let got = cli_recv_udp(udp, cli_q, sagada::H3Conn { handle: 0 });
        if sagada::quic_conn_is_established(cli_q) { break; }
        if got == 0 {
            var spec = baguio::select_new();
            baguio::on_readable(spec, baguio::as_io(udp));
            baguio::on_timeout_ms(spec, 20);
            let _ = yield baguio::wait_select(spec);
            sagada::quic_conn_on_timeout(cli_q);
        }
        rounds += 1;
    }
    assert(sagada::quic_conn_is_established(cli_q));
    {
        let alpn = sagada::quic_conn_alpn(cli_q);
        sagada::state_set(out_state, "alpn", alpn[..]);
        sagada::state_set_i64(out_state, "peer_dg", sagada::quic_conn_peer_max_datagram(cli_q));
    }

    // 2. Open HTTP/3 connection & exchange SETTINGS
    let cli_h3 = sagada::h3_conn_new(cli_q, false);
    assert(cli_h3.handle != 0);
    rounds = 0;
    while !sagada::h3_conn_peer_settings_ready(cli_h3) && rounds < 200 {
        cli_flush_udp(udp, cli_q, srv_port);
        let got = cli_recv_udp(udp, cli_q, cli_h3);
        if sagada::h3_conn_peer_settings_ready(cli_h3) { break; }
        if got == 0 {
            var spec = baguio::select_new();
            baguio::on_readable(spec, baguio::as_io(udp));
            baguio::on_timeout_ms(spec, 20);
            let _ = yield baguio::wait_select(spec);
            sagada::quic_conn_on_timeout(cli_q);
        }
        rounds += 1;
    }
    assert(sagada::h3_conn_peer_settings_ready(cli_h3));

    // 3. Send 4 multiplexed HTTP/3 requests concurrently!
    let s1 = sagada::h3_client_send_request(cli_h3, "GET", "/hello", "sagada.local", "", "");
    let s2 = sagada::h3_client_send_request(cli_h3, "GET", "/users/42", "sagada.local", "", "");
    let s3 = sagada::h3_client_send_request(cli_h3, "POST", "/echo", "sagada.local", "", "quic-v1");
    let s4 = sagada::h3_client_send_request(cli_h3, "GET", "/missing", "sagada.local", "", "");
    assert(s1 >= 0 && s2 >= 0 && s3 >= 0 && s4 >= 0);

    var done1 = false;
    var done2 = false;
    var done3 = false;
    var done4 = false;
    rounds = 0;
    while (!done1 || !done2 || !done3 || !done4) && rounds < 300 {
        cli_flush_udp(udp, cli_q, srv_port);
        let got = cli_recv_udp(udp, cli_q, cli_h3);
        if !done1 {
            let rc, st, _, _, hdrs, body = sagada::h3_client_poll_response(cli_h3, s1);
            if rc == 1 {
                done1 = true;
                sagada::state_set_i64(out_state, "s1_st", st);
                sagada::state_set(out_state, "s1_body", body[..]);
                sagada::state_set(out_state, "s1_hdrs", hdrs[..]);
            }
        }
        if !done2 {
            let rc, st, _, _, _, body = sagada::h3_client_poll_response(cli_h3, s2);
            if rc == 1 {
                done2 = true;
                sagada::state_set_i64(out_state, "s2_st", st);
                sagada::state_set(out_state, "s2_body", body[..]);
            }
        }
        if !done3 {
            let rc, st, _, _, _, body = sagada::h3_client_poll_response(cli_h3, s3);
            if rc == 1 {
                done3 = true;
                sagada::state_set_i64(out_state, "s3_st", st);
                sagada::state_set(out_state, "s3_body", body[..]);
            }
        }
        if !done4 {
            let rc, st, _, _, _, _ = sagada::h3_client_poll_response(cli_h3, s4);
            if rc == 1 {
                done4 = true;
                sagada::state_set_i64(out_state, "s4_st", st);
            }
        }
        if done1 && done2 && done3 && done4 { break; }
        if got == 0 {
            var spec = baguio::select_new();
            baguio::on_readable(spec, baguio::as_io(udp));
            baguio::on_timeout_ms(spec, 20);
            let _ = yield baguio::wait_select(spec);
            sagada::quic_conn_on_timeout(cli_q);
        }
        rounds += 1;
    }
    assert(done1 && done2 && done3 && done4);

    // 4. RUFH Resumable Upload over HTTP/3: POST (104 interim + 201) -> HEAD -> PATCH!
    let s_up = sagada::h3_client_send_request(
        cli_h3, "POST", "/uploads", "sagada.local",
        "Upload-Complete: ?0\r\nUpload-Length: 18\r\nContent-Type: application/octet-stream\r\n",
        "Hello "
    );
    rounds = 0;
    loop {
        cli_flush_udp(udp, cli_q, srv_port);
        let got = cli_recv_udp(udp, cli_q, cli_h3);
        var got_up = false;
        {
            let rc, st, ist, ihdrs, hdrs, _ = sagada::h3_client_poll_response(cli_h3, s_up);
            if rc == 1 {
                got_up = true;
                sagada::state_set_i64(out_state, "rufh_interim_st", ist);
                sagada::state_set(out_state, "rufh_interim_hdrs", ihdrs[..]);
                sagada::state_set_i64(out_state, "rufh_create_st", st);
                let loc = extract_header_value(hdrs[..], "location");
                sagada::state_set(out_state, "rufh_loc", loc[..]);
            }
        }
        if got_up { break; }
        if got == 0 {
            var spec = baguio::select_new();
            baguio::on_readable(spec, baguio::as_io(udp));
            baguio::on_timeout_ms(spec, 20);
            let _ = yield baguio::wait_select(spec);
            sagada::quic_conn_on_timeout(cli_q);
        }
        rounds += 1;
        assert(rounds < 300);
    }

    // HEAD to check Upload-Offset == 6
    var s_head: i64 = -1;
    {
        let loc, ok = sagada::state_get(out_state, "rufh_loc");
        assert(ok && loc.len > 0);
        s_head = sagada::h3_client_send_request(cli_h3, "HEAD", loc[..], "sagada.local", "", "");
    }
    rounds = 0;
    loop {
        cli_flush_udp(udp, cli_q, srv_port);
        let got = cli_recv_udp(udp, cli_q, cli_h3);
        var got_h = false;
        {
            let rc, st, _, _, hdrs, _ = sagada::h3_client_poll_response(cli_h3, s_head);
            if rc == 1 {
                got_h = true;
                sagada::state_set_i64(out_state, "rufh_head_st", st);
                sagada::state_set(out_state, "rufh_head_hdrs", hdrs[..]);
            }
        }
        if got_h { break; }
        if got == 0 {
            var spec = baguio::select_new();
            baguio::on_readable(spec, baguio::as_io(udp));
            baguio::on_timeout_ms(spec, 20);
            let _ = yield baguio::wait_select(spec);
            sagada::quic_conn_on_timeout(cli_q);
        }
        rounds += 1;
        assert(rounds < 300);
    }

    // PATCH final 12 bytes ("HTTP/3 RUFH!") with Upload-Complete: ?1
    var s_patch: i64 = -1;
    {
        let loc, _ = sagada::state_get(out_state, "rufh_loc");
        s_patch = sagada::h3_client_send_request(
            cli_h3, "PATCH", loc[..], "sagada.local",
            "Content-Type: application/partial-upload\r\nUpload-Offset: 6\r\nUpload-Complete: ?1\r\n",
            "HTTP/3 RUFH!"
        );
    }
    rounds = 0;
    loop {
        cli_flush_udp(udp, cli_q, srv_port);
        let got = cli_recv_udp(udp, cli_q, cli_h3);
        var got_p = false;
        {
            let rc, st, _, _, _, _ = sagada::h3_client_poll_response(cli_h3, s_patch);
            if rc == 1 {
                got_p = true;
                sagada::state_set_i64(out_state, "rufh_patch_st", st);
            }
        }
        if got_p { break; }
        if got == 0 {
            var spec = baguio::select_new();
            baguio::on_readable(spec, baguio::as_io(udp));
            baguio::on_timeout_ms(spec, 20);
            let _ = yield baguio::wait_select(spec);
            sagada::quic_conn_on_timeout(cli_q);
        }
        rounds += 1;
        assert(rounds < 300);
    }

    // 5. Simulate UDP packet drop -> RFC 9002 PTO Retransmission over live UDP!
    sagada::quic_conn_drop_next_tx(cli_q, 1);
    let s_drop = sagada::h3_client_send_request(cli_h3, "GET", "/hello", "sagada.local", "", "");
    rounds = 0;
    loop {
        cli_flush_udp(udp, cli_q, srv_port);
        let got = cli_recv_udp(udp, cli_q, cli_h3);
        var got_d = false;
        {
            let rc, st, _, _, _, body = sagada::h3_client_poll_response(cli_h3, s_drop);
            if rc == 1 {
                got_d = true;
                sagada::state_set_i64(out_state, "drop_st", st);
                sagada::state_set(out_state, "drop_body", body[..]);
            }
        }
        if got_d { break; }
        if got == 0 {
            var spec = baguio::select_new();
            baguio::on_readable(spec, baguio::as_io(udp));
            baguio::on_timeout_ms(spec, 25);
            let _ = yield baguio::wait_select(spec);
            sagada::quic_conn_on_timeout(cli_q);
        }
        rounds += 1;
        assert(rounds < 300);
    }
    sagada::state_set_i64(out_state, "retx_cnt", sagada::quic_conn_retx_count(cli_q));

    // 6. Live QUIC Connection Migration: switch to a brand-new baguio::UdpSocket on a new port!
    baguio::close(udp);
    udp = baguio::udp_bind(crt, "127.0.0.1", 0);
    assert(baguio::is_valid(udp));
    let port2 = baguio::local_port(udp);
    assert(port2 != port1);

    let s_mig = sagada::h3_client_send_request(cli_h3, "GET", "/users/99", "sagada.local", "", "");
    rounds = 0;
    loop {
        cli_flush_udp(udp, cli_q, srv_port);
        let got = cli_recv_udp(udp, cli_q, cli_h3);
        var got_m = false;
        {
            let rc, st, _, _, _, body = sagada::h3_client_poll_response(cli_h3, s_mig);
            if rc == 1 {
                got_m = true;
                sagada::state_set_i64(out_state, "mig_st", st);
                sagada::state_set(out_state, "mig_body", body[..]);
            }
        }
        if got_m { break; }
        if got == 0 {
            var spec = baguio::select_new();
            baguio::on_readable(spec, baguio::as_io(udp));
            baguio::on_timeout_ms(spec, 20);
            let _ = yield baguio::wait_select(spec);
            sagada::quic_conn_on_timeout(cli_q);
        }
        rounds += 1;
        assert(rounds < 300);
    }

    sagada::quic_conn_close(cli_q, 0, "done");
    cli_flush_udp(udp, cli_q, srv_port);
    sagada::h3_conn_destroy(cli_h3);
    sagada::quic_conn_destroy(cli_q);
    baguio::close(udp);
    let _ = baguio::send_raw(done, 1);
    return 0;
}

thread_fn h3_client_worker(rt: baguio::CoroRuntime, wid: i64) {
    fn step(frame: h3_live_client_coro&, ev: baguio::Event) -> baguio::PollStep {
        return baguio::poll_coro(frame, ev);
    }
    baguio::coro_worker_loop<h3_live_client_coro>(rt, wid, step);
}

fn main() {
    // 1. RFC 9001 Appendix A.1 Initial key derivation test vector
    assert(sagada::quic_test_initial_vector());

    // 2. RFC 9204 QPACK Static + Dynamic + Post-Base + Huffman round-trip
    let qenc = sagada::qpack_new(4096);
    let qdec = sagada::qpack_new(4096);
    let enc_s, blk = sagada::qpack_encode_headers(
        qenc,
        ":method: POST\r\n:scheme: https\r\n:path: /qpack\r\nx-sagada: dynamic-ok\r\n",
        true
    );
    assert(enc_s.len > 0 && blk.len > 0);
    sagada::qpack_feed_encoder_stream(qdec, enc_s[..]);
    let decoded, dok = sagada::qpack_decode_to_text(qdec, blk[..]);
    assert(dok);
    assert(contains_sub(decoded[..], ":method: POST\n"));
    assert(contains_sub(decoded[..], ":path: /qpack\n"));
    assert(contains_sub(decoded[..], "x-sagada: dynamic-ok\n"));
    sagada::qpack_destroy(qenc);
    sagada::qpack_destroy(qdec);

    // 3. Build Router with HTTP/3 routes, RUFH, Alt-Svc, and Tower middleware
    let r = sagada::router_new();
    let st = sagada::state_new();
    let store = sagada::rufh_store_new(1024 * 1024, 60);
    sagada::state_set_handle(st, "rufh_store", store.handle);
    sagada::with_state(r, st);

    let _ = sagada::get(r, "/hello", H_HELLO);
    let _ = sagada::get(r, "/users/:id", H_USER);
    let _ = sagada::post(r, "/echo", H_ECHO);
    let _ = sagada::post(r, "/uploads", H_RUFH);
    let _ = sagada::head(r, "/uploads/:id", H_RUFH);
    let _ = sagada::patch(r, "/uploads/:id", H_RUFH);
    let _ = sagada::delete(r, "/uploads/:id", H_RUFH);
    sagada::layer_set_header(r, "X-H3-Test", "sagada-quic");
    sagada::layer_alt_svc(r, 8443, 86400);

    // 4. Generate self-signed cert & start live baguio::UdpSocket HTTP/3 server
    let cert, key, cok = sagada::tls_generate_self_signed("sagada.local");
    assert(cok);
    let sctx = sagada::tls_server_new_tls13(cert[..], key[..], "h3");
    let cctx = sagada::tls_client_new("h3", cert[..], false);
    assert(sctx.handle != 0 && cctx.handle != 0);

    var cfg = sagada::server_config_default();
    cfg.workers = 1;
    let srv, tids = sagada::start_h3_server(r, sctx, "127.0.0.1", 0, cfg, h3_srv_worker);
    assert(srv.port > 0);

    // 5. Run live UDP HTTP/3 client
    let out_state = sagada::state_new();
    let done = baguio::unbounded_channel_new();
    let ccrt = baguio::coro_runtime_new(1);
    let ctids = baguio::coro_start_workers(ccrt, h3_client_worker);
    baguio::coro_spawn<h3_live_client_coro>(ccrt, h3_live_client_coro {
        crt: ccrt,
        srv_port: srv.port,
        cctx: cctx,
        out_state: out_state,
        done: done,
    });
    let _, rok = baguio::recv_blocking_raw(done);
    assert(rok);
    baguio::coro_wait_idle(ccrt);
    baguio::coro_close(ccrt, ctids[..]);
    baguio::destroy(done);

    // 6. Verify all assertions from live HTTP/3 session
    let alpn, _ = sagada::state_get(out_state, "alpn");
    assert(alpn[..] == "h3");
    let pdg, _ = sagada::state_get_i64(out_state, "peer_dg");
    assert(pdg == 65535);

    let s1_st, _ = sagada::state_get_i64(out_state, "s1_st");
    let s1_body, _ = sagada::state_get(out_state, "s1_body");
    let s1_hdrs, _ = sagada::state_get(out_state, "s1_hdrs");
    assert(s1_st == 200 && s1_body[..] == "Hello HTTP/3!");
    assert(contains_sub(s1_hdrs[..], "x-h3-test: sagada-quic"));
    assert(contains_sub(s1_hdrs[..], "alt-svc: h3=\":8443\"; ma=86400"));

    let s2_st, _ = sagada::state_get_i64(out_state, "s2_st");
    let s2_body, _ = sagada::state_get(out_state, "s2_body");
    assert(s2_st == 200 && s2_body[..] == "user=42");

    let s3_st, _ = sagada::state_get_i64(out_state, "s3_st");
    let s3_body, _ = sagada::state_get(out_state, "s3_body");
    assert(s3_st == 200 && s3_body[..] == "h3-echo:quic-v1");

    let s4_st, _ = sagada::state_get_i64(out_state, "s4_st");
    assert(s4_st == 404);

    // RUFH over HTTP/3 assertions: 104 interim + 201 + HEAD + PATCH + stored payload!
    let ist, _ = sagada::state_get_i64(out_state, "rufh_interim_st");
    let ihdrs, _ = sagada::state_get(out_state, "rufh_interim_hdrs");
    let cst, _ = sagada::state_get_i64(out_state, "rufh_create_st");
    let hst, _ = sagada::state_get_i64(out_state, "rufh_head_st");
    let hhdrs, _ = sagada::state_get(out_state, "rufh_head_hdrs");
    let pst, _ = sagada::state_get_i64(out_state, "rufh_patch_st");
    let loc, _ = sagada::state_get(out_state, "rufh_loc");
    assert(ist == 104);
    assert(contains_sub(ihdrs[..], "location: /uploads/"));
    assert(cst == 201 && hst == 204 && pst == 200);
    assert(contains_sub(hhdrs[..], "upload-offset: 6"));
    // Extract upload_id after "/uploads/"
    assert(loc.len > 9);
    let up_data, uok = sagada::rufh_read_data(store, loc[9..]);
    assert(uok && up_data[..] == "Hello HTTP/3 RUFH!");

    // Packet drop PTO recovery + Connection Migration assertions
    let drop_st, _ = sagada::state_get_i64(out_state, "drop_st");
    let drop_body, _ = sagada::state_get(out_state, "drop_body");
    let retx_cnt, _ = sagada::state_get_i64(out_state, "retx_cnt");
    assert(drop_st == 200 && drop_body[..] == "Hello HTTP/3!" && retx_cnt >= 1);

    let mig_st, _ = sagada::state_get_i64(out_state, "mig_st");
    let mig_body, _ = sagada::state_get(out_state, "mig_body");
    assert(mig_st == 200 && mig_body[..] == "user=99");

    let snap = sagada::metrics_snapshot(srv.metrics);
    assert(snap.total_requests >= 9);

    sagada::stop_server(srv, tids[..]);
    sagada::tls_destroy(cctx);
    sagada::tls_destroy(sctx);
    sagada::rufh_store_destroy(store);
    sagada::state_destroy(out_state);
    sagada::state_destroy(st);
    sagada::router_destroy(r);

    print("test_http3: PASS (RFC 9001 A.1 + QPACK + live UDP H3 + RUFH 104 + PTO retx + migration)\n");
}
