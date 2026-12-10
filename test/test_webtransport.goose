// Test Suite 15: WebTransport over HTTP/3 (`draft-ietf-webtrans-http3`)
// Tests live `baguio::UdpSocket` HTTP/3 + WebTransport server & client:
//   1. Regular HTTP/3 `GET /health` coexisting with WebTransport on the SAME QUIC conn
//   2. Extended `CONNECT` (`:protocol = webtransport`) rejection (`403`) & acceptance (`200`)
//   3. Server-initiated unidirectional stream (`0x54` + session_id)
//   4. Client-initiated concurrent bidirectional streams (`0x41` + session_id)
//   5. Client-initiated unidirectional stream -> echoed back as datagram
//   6. RFC 9297 HTTP/3 WebTransport Datagrams (Quarter Stream ID) burst echo
//   7. `DRAIN_WEBTRANSPORT_SESSION` (0x78ae) & `CLOSE_WEBTRANSPORT_SESSION` (0x2843) capsules
import std;
import baguio from "../../baguio";
import sagada from "..";

const H_HEALTH: i64 = 1;

fn wt_http_dispatch(ctx: sagada::Context) -> sagada::Response {
    if sagada::handler_id(ctx) == H_HEALTH {
        return sagada::text("ok-h3-wt");
    }
    return sagada::not_found("Not Found");
}

// Server-side WebTransport event loop callback invoked on every UDP wakeup
fn wt_server_tick(h3: sagada::H3Conn, state: sagada::StateStore) {
    // 1. Accept / reject newly arrived Extended CONNECT WebTransport sessions
    loop {
        let sess, path = sagada::wt_pop_session(h3);
        if sess.session_id < 0 { break; }
        if path[..] == "/wt/echo" {
            sagada::wt_accept(sess);
            let _ = sagada::state_incr(state, "wt_accepted", 1);
            // Immediately push a server-initiated unidirectional welcome stream!
            let uni = sagada::wt_open_uni(sess);
            if uni >= 0 {
                let _ = sagada::wt_stream_write(sess, uni, "server-welcome", true);
            }
        } else {
            sagada::wt_reject(sess, 403);
            let _ = sagada::state_incr(state, "wt_rejected", 1);
        }
    }

    // 2. Service all established WebTransport sessions on this H3 connection
    let sc = sagada::wt_session_count(h3);
    var i: i64 = 0;
    while i < sc {
        let sess = sagada::wt_session_at(h3, i);
        if sagada::wt_is_established(sess) {
            // Track newly arrived bidirectional streams in state (up to 4)
            loop {
                let bi = sagada::wt_pop_bi(sess);
                if bi < 0 { break; }
                let idx = sagada::state_incr(state, "bi_cnt", 1);
                var k: u8[>..] = [];
                k.append("bi_");
                let is = sagada::rufh_format_i64(idx); k.append(is[..]);
                sagada::state_set_i64(state, k[..], bi);
            }
            // Echo any ready data on tracked bidirectional streams
            let bi_cnt, _ = sagada::state_get_i64(state, "bi_cnt");
            var b: i64 = 1;
            while b <= bi_cnt {
                var k: u8[>..] = [];
                k.append("bi_");
                let bs = sagada::rufh_format_i64(b); k.append(bs[..]);
                let sid, ok = sagada::state_get_i64(state, k[..]);
                if ok && sid >= 0 {
                    let data, fin, n = sagada::wt_stream_read(sess, sid, 4096);
                    if n > 0 {
                        var reply: u8[>..] = [];
                        reply.append("bi-echo:");
                        reply.append(data[..]);
                        let _ = sagada::wt_stream_write(sess, sid, reply[..], fin);
                        if fin { sagada::state_set_i64(state, k[..], -1); }
                    }
                }
                b += 1;
            }

            // Client-initiated unidirectional streams -> forward payload back as datagram
            loop {
                let uni = sagada::wt_pop_uni(sess);
                if uni < 0 { break; }
                sagada::state_set_i64(state, "cuni_sid", uni);
            }
            let cuni, cok = sagada::state_get_i64(state, "cuni_sid");
            if cok && cuni >= 0 {
                let data, fin, n = sagada::wt_stream_read(sess, cuni, 4096);
                if n > 0 {
                    var msg: u8[>..] = [];
                    msg.append("uni-rx:");
                    msg.append(data[..]);
                    let _ = sagada::wt_send_datagram(sess, msg[..]);
                    if fin { sagada::state_set_i64(state, "cuni_sid", -1); }
                }
            }

            // RFC 9297 WebTransport Datagrams -> echo or trigger DRAIN + CLOSE capsules
            loop {
                let dg, n = sagada::wt_pop_datagram(sess);
                if n <= 0 { break; }
                if dg[..] == "__close__" {
                    sagada::wt_send_drain(sess);
                    sagada::wt_send_close(sess, 1000, "graceful-bye");
                } else {
                    var echo: u8[>..] = [];
                    echo.append("dg-echo:");
                    echo.append(dg[..]);
                    let _ = sagada::wt_send_datagram(sess, echo[..]);
                }
            }
        }
        i += 1;
    }
}

thread_fn wt_srv_worker(rt: baguio::CoroRuntime, wid: i64) {
    sagada::run_h3_wt_worker(rt, wid, wt_http_dispatch, wt_server_tick);
}

fn wt_cli_flush(udp: baguio::UdpSocket, cli_q: sagada::QuicConn, srv_port: i64) {
    loop {
        let pkt, n = sagada::quic_conn_pop_tx(cli_q);
        if n <= 0 { break; }
        let _ = baguio::try_send_to(udp, pkt[..], "127.0.0.1", srv_port);
    }
}

fn wt_cli_recv(udp: baguio::UdpSocket, cli_q: sagada::QuicConn, cli_h3: sagada::H3Conn) -> i64 {
    var cnt: i64 = 0;
    loop {
        var dg: u8[>..] = [];
        var pa: u8[>..] = [];
        let n, _ = baguio::try_recv_from(udp, dg, 65535, pa);
        if n <= 0 { break; }
        let _ = sagada::quic_conn_feed_udp(cli_q, dg[..]);
        cnt += 1;
    }
    if cli_h3.handle != 0 { sagada::h3_conn_poll(cli_h3); }
    return cnt;
}

coro fn wt_live_client_coro(crt: baguio::CoroRuntime, srv_port: i64, cctx: sagada::TlsConfig,
                            out_state: sagada::StateStore, done: baguio::UnboundedChannel) -> i64
    yield baguio::Wait resume baguio::Event
{
    let udp = baguio::udp_bind(crt, "127.0.0.1", 0);
    assert(baguio::is_valid(udp));
    let cli_q = sagada::quic_client_new(cctx, "wt.sagada.local");
    assert(cli_q.handle != 0);

    // 1. Handshake
    var rounds: i64 = 0;
    while !sagada::quic_conn_is_established(cli_q) && rounds < 200 {
        wt_cli_flush(udp, cli_q, srv_port);
        let got = wt_cli_recv(udp, cli_q, sagada::H3Conn { handle: 0 });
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

    let cli_h3 = sagada::h3_conn_new(cli_q, false);
    rounds = 0;
    while !sagada::h3_conn_peer_settings_ready(cli_h3) && rounds < 200 {
        wt_cli_flush(udp, cli_q, srv_port);
        let got = wt_cli_recv(udp, cli_q, cli_h3);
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

    // 2. Coexisting regular HTTP/3 GET /health + rejected WT + accepted WT!
    let s_health = sagada::h3_client_send_request(cli_h3, "GET", "/health", "wt.sagada.local", "", "");
    let bad_sess = sagada::wt_client_connect(cli_h3, "/wt/forbidden", "wt.sagada.local");
    let sess     = sagada::wt_client_connect(cli_h3, "/wt/echo", "wt.sagada.local");
    assert(s_health >= 0 && bad_sess.session_id >= 0 && sess.session_id >= 0);

    var health_ok = false;
    var suni_sid: i64 = -1;
    rounds = 0;
    while (!health_ok || !sagada::wt_is_established(sess) || suni_sid < 0) && rounds < 300 {
        wt_cli_flush(udp, cli_q, srv_port);
        let got = wt_cli_recv(udp, cli_q, cli_h3);
        if !health_ok {
            let rc, st, _, _, _, body = sagada::h3_client_poll_response(cli_h3, s_health);
            if rc == 1 {
                health_ok = true;
                sagada::state_set_i64(out_state, "health_st", st);
                sagada::state_set(out_state, "health_body", body[..]);
            }
        }
        if suni_sid < 0 && sagada::wt_is_established(sess) {
            suni_sid = sagada::wt_pop_uni(sess);
        }
        if health_ok && sagada::wt_is_established(sess) && suni_sid >= 0 { break; }
        if got == 0 {
            var spec = baguio::select_new();
            baguio::on_readable(spec, baguio::as_io(udp));
            baguio::on_timeout_ms(spec, 20);
            let _ = yield baguio::wait_select(spec);
            sagada::quic_conn_on_timeout(cli_q);
        }
        rounds += 1;
    }
    assert(health_ok && sagada::wt_is_established(sess) && !sagada::wt_is_established(bad_sess));
    assert(suni_sid >= 0);

    // 3. Read server-initiated unidirectional welcome stream
    rounds = 0;
    loop {
        wt_cli_flush(udp, cli_q, srv_port);
        let got = wt_cli_recv(udp, cli_q, cli_h3);
        var got_w = false;
        {
            let data, _, n = sagada::wt_stream_read(sess, suni_sid, 1024);
            if n > 0 {
                got_w = true;
                sagada::state_set(out_state, "welcome", data[..]);
            }
        }
        if got_w { break; }
        if got == 0 {
            var spec = baguio::select_new();
            baguio::on_readable(spec, baguio::as_io(udp));
            baguio::on_timeout_ms(spec, 20);
            let _ = yield baguio::wait_select(spec);
            sagada::quic_conn_on_timeout(cli_q);
        }
        rounds += 1;
        assert(rounds < 200);
    }

    // 4. Open 2 concurrent WebTransport bidirectional streams + 1 client unidirectional stream
    let bi1 = sagada::wt_open_bi(sess);
    let bi2 = sagada::wt_open_bi(sess);
    let cuni = sagada::wt_open_uni(sess);
    assert(bi1 >= 0 && bi2 >= 0 && cuni >= 0);
    let _ = sagada::wt_stream_write(sess, bi1, "alpha", true);
    let _ = sagada::wt_stream_write(sess, bi2, "beta", true);
    let _ = sagada::wt_stream_write(sess, cuni, "one-way-msg", true);

    // Also send 5 RFC 9297 WebTransport datagrams!
    let _ = sagada::wt_send_datagram(sess, "msg-0");
    let _ = sagada::wt_send_datagram(sess, "msg-1");
    let _ = sagada::wt_send_datagram(sess, "msg-2");
    let _ = sagada::wt_send_datagram(sess, "msg-3");
    let _ = sagada::wt_send_datagram(sess, "msg-4");

    var got_bi1 = false;
    var got_bi2 = false;
    var got_uni_ack = false;
    var dg_echo_cnt: i64 = 0;
    rounds = 0;
    while (!got_bi1 || !got_bi2 || !got_uni_ack || dg_echo_cnt < 5) && rounds < 300 {
        wt_cli_flush(udp, cli_q, srv_port);
        let got = wt_cli_recv(udp, cli_q, cli_h3);
        if !got_bi1 {
            let data, _, n = sagada::wt_stream_read(sess, bi1, 1024);
            if n > 0 {
                got_bi1 = true;
                sagada::state_set(out_state, "bi1", data[..]);
            }
        }
        if !got_bi2 {
            let data, _, n = sagada::wt_stream_read(sess, bi2, 1024);
            if n > 0 {
                got_bi2 = true;
                sagada::state_set(out_state, "bi2", data[..]);
            }
        }
        loop {
            let dg, n = sagada::wt_pop_datagram(sess);
            if n <= 0 { break; }
            if dg[..] == "uni-rx:one-way-msg" {
                got_uni_ack = true;
            } else if dg.len >= 8 && dg[0..8] == "dg-echo:" {
                dg_echo_cnt += 1;
            }
        }
        if got_bi1 && got_bi2 && got_uni_ack && dg_echo_cnt >= 5 { break; }
        if got == 0 {
            var spec = baguio::select_new();
            baguio::on_readable(spec, baguio::as_io(udp));
            baguio::on_timeout_ms(spec, 20);
            let _ = yield baguio::wait_select(spec);
            sagada::quic_conn_on_timeout(cli_q);
        }
        rounds += 1;
    }
    assert(got_bi1 && got_bi2 && got_uni_ack && dg_echo_cnt == 5);
    sagada::state_set_i64(out_state, "dg_echo_cnt", dg_echo_cnt);

    // 5. Trigger DRAIN + CLOSE capsules via "__close__" datagram
    let _ = sagada::wt_send_datagram(sess, "__close__");
    rounds = 0;
    loop {
        wt_cli_flush(udp, cli_q, srv_port);
        let got = wt_cli_recv(udp, cli_q, cli_h3);
        var is_done = false;
        {
            let closed, cerr, reason = sagada::wt_is_closed(sess);
            if closed {
                is_done = true;
                sagada::state_set_i64(out_state, "draining", if sagada::wt_is_draining(sess) { 1 } else { 0 });
                sagada::state_set_i64(out_state, "close_err", cerr);
                sagada::state_set(out_state, "close_reason", reason[..]);
            }
        }
        if is_done { break; }
        if got == 0 {
            var spec = baguio::select_new();
            baguio::on_readable(spec, baguio::as_io(udp));
            baguio::on_timeout_ms(spec, 20);
            let _ = yield baguio::wait_select(spec);
            sagada::quic_conn_on_timeout(cli_q);
        }
        rounds += 1;
        assert(rounds < 200);
    }

    sagada::quic_conn_close(cli_q, 0, "done");
    wt_cli_flush(udp, cli_q, srv_port);
    sagada::h3_conn_destroy(cli_h3);
    sagada::quic_conn_destroy(cli_q);
    baguio::close(udp);
    let _ = baguio::send_raw(done, 1);
    return 0;
}

thread_fn wt_client_worker(rt: baguio::CoroRuntime, wid: i64) {
    fn step(frame: wt_live_client_coro&, ev: baguio::Event) -> baguio::PollStep {
        return baguio::poll_coro(frame, ev);
    }
    baguio::coro_worker_loop<wt_live_client_coro>(rt, wid, step);
}

fn main() {
    let r = sagada::router_new();
    let st = sagada::state_new();
    sagada::with_state(r, st);
    let _ = sagada::get(r, "/health", H_HEALTH);

    let cert, key, cok = sagada::tls_generate_self_signed("wt.sagada.local");
    assert(cok);
    let sctx = sagada::tls_server_new_tls13(cert[..], key[..], "h3");
    let cctx = sagada::tls_client_new("h3", cert[..], false);

    var cfg = sagada::server_config_default();
    cfg.workers = 1;
    let srv, tids = sagada::start_h3_server(r, sctx, "127.0.0.1", 0, cfg, wt_srv_worker);
    assert(srv.port > 0);

    let out_state = sagada::state_new();
    let done = baguio::unbounded_channel_new();
    let ccrt = baguio::coro_runtime_new(1);
    let ctids = baguio::coro_start_workers(ccrt, wt_client_worker);
    baguio::coro_spawn<wt_live_client_coro>(ccrt, wt_live_client_coro {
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

    // Verify all WebTransport assertions!
    let hst, _ = sagada::state_get_i64(out_state, "health_st");
    let hbody, _ = sagada::state_get(out_state, "health_body");
    assert(hst == 200 && hbody[..] == "ok-h3-wt");

    let acc, _ = sagada::state_get_i64(st, "wt_accepted");
    let rej, _ = sagada::state_get_i64(st, "wt_rejected");
    assert(acc == 1 && rej == 1);

    let welcome, _ = sagada::state_get(out_state, "welcome");
    assert(welcome[..] == "server-welcome");

    let bi1, _ = sagada::state_get(out_state, "bi1");
    let bi2, _ = sagada::state_get(out_state, "bi2");
    assert(bi1[..] == "bi-echo:alpha" && bi2[..] == "bi-echo:beta");

    let dg_cnt, _ = sagada::state_get_i64(out_state, "dg_echo_cnt");
    assert(dg_cnt == 5);

    let dr, _ = sagada::state_get_i64(out_state, "draining");
    let cerr, _ = sagada::state_get_i64(out_state, "close_err");
    let creason, _ = sagada::state_get(out_state, "close_reason");
    assert(dr == 1 && cerr == 1000 && creason[..] == "graceful-bye");

    sagada::stop_server(srv, tids[..]);
    sagada::tls_destroy(cctx);
    sagada::tls_destroy(sctx);
    sagada::state_destroy(out_state);
    sagada::state_destroy(st);
    sagada::router_destroy(r);

    print("test_webtransport: PASS (Extended CONNECT + bi/uni streams + RFC 9297 datagrams + DRAIN/CLOSE capsules)\n");
}
