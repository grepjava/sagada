// examples/webtransport_server.goose — Runnable HTTP/3 + WebTransport echo server
// running on `baguio::UdpSocket` with a self-contained loopback demonstration.
import std;
import baguio from "../../baguio";
import sagada from "..";

enum WtApp {
    Index,
}

fn sagada::handle(r: WtApp.Index, ctx: sagada::Context) -> const u8[:] {
    let _ = r;
    let _ = ctx;
    return "Sagada HTTP/3 + WebTransport Server!";
}

fn app_dispatch(ctx: sagada::Context) -> sagada::Response {
    return sagada::dispatch_routes<WtApp>(ctx);
}

fn wt_echo_handler(h3: sagada::H3Conn, state: sagada::StateStore) {
    loop {
        let sess, path = sagada::wt_pop_session(h3);
        if sess.session_id < 0 { break; }
        if path[..] == "/wt" {
            sagada::wt_accept(sess);
        } else {
            sagada::wt_reject(sess, 404);
        }
    }
    let sc = sagada::wt_session_count(h3);
    var i: i64 = 0;
    while i < sc {
        let sess = sagada::wt_session_at(h3, i);
        if sagada::wt_is_established(sess) {
            loop {
                let bi = sagada::wt_pop_bi(sess);
                if bi < 0 { break; }
                sagada::state_set_i64(state, "active_bi", bi);
            }
            let bi, ok = sagada::state_get_i64(state, "active_bi");
            if ok && bi >= 0 {
                let data, fin, n = sagada::wt_stream_read(sess, bi, 4096);
                if n > 0 {
                    let _ = sagada::wt_stream_write(sess, bi, data[..], fin);
                    if fin { sagada::state_set_i64(state, "active_bi", -1); }
                }
            }
            loop {
                let dg, n = sagada::wt_pop_datagram(sess);
                if n <= 0 { break; }
                let _ = sagada::wt_send_datagram(sess, dg[..]);
            }
        }
        i += 1;
    }
}

thread_fn srv_worker(rt: baguio::CoroRuntime, wid: i64) {
    sagada::run_h3_wt_worker(rt, wid, app_dispatch, wt_echo_handler);
}

fn pump_udp(udp: baguio::UdpSocket, cli_q: sagada::QuicConn, cli_h3: sagada::H3Conn, port: i64) {
    loop {
        let pkt, n = sagada::quic_conn_pop_tx(cli_q);
        if n <= 0 { break; }
        let _ = baguio::try_send_to(udp, pkt[..], "127.0.0.1", port);
    }
    loop {
        var dg: u8[>..] = [];
        var pa: u8[>..] = [];
        let n, _ = baguio::try_recv_from(udp, dg, 65535, pa);
        if n <= 0 { break; }
        let _ = sagada::quic_conn_feed_udp(cli_q, dg[..]);
    }
    if cli_h3.handle != 0 { sagada::h3_conn_poll(cli_h3); }
}

coro fn demo_client(crt: baguio::CoroRuntime, srv_port: i64, cctx: sagada::TlsConfig,
                    done: baguio::UnboundedChannel) -> i64
    yield baguio::Wait resume baguio::Event
{
    let udp = baguio::udp_bind(crt, "127.0.0.1", 0);
    let cli_q = sagada::quic_client_new(cctx, "localhost");
    while !sagada::quic_conn_is_established(cli_q) {
        pump_udp(udp, cli_q, sagada::H3Conn { handle: 0 }, srv_port);
        if sagada::quic_conn_is_established(cli_q) { break; }
        var spec = baguio::select_new();
        baguio::on_readable(spec, baguio::as_io(udp));
        baguio::on_timeout_ms(spec, 20);
        let _ = yield baguio::wait_select(spec);
    }
    let cli_h3 = sagada::h3_conn_new(cli_q, false);
    let sess = sagada::wt_client_connect(cli_h3, "/wt", "localhost");
    while !sagada::wt_is_established(sess) {
        pump_udp(udp, cli_q, cli_h3, srv_port);
        if sagada::wt_is_established(sess) { break; }
        var spec = baguio::select_new();
        baguio::on_readable(spec, baguio::as_io(udp));
        baguio::on_timeout_ms(spec, 20);
        let _ = yield baguio::wait_select(spec);
    }
    let bi = sagada::wt_open_bi(sess);
    let _ = sagada::wt_stream_write(sess, bi, "Hello WebTransport!", true);
    let _ = sagada::wt_send_datagram(sess, "fast-datagram");

    var got_bi = false;
    var got_dg = false;
    while !got_bi || !got_dg {
        pump_udp(udp, cli_q, cli_h3, srv_port);
        if !got_bi {
            let data, _, n = sagada::wt_stream_read(sess, bi, 1024);
            if n > 0 {
                got_bi = true;
                print("WebTransport bi-stream echo: ", data[..], "\n");
            }
        }
        if !got_dg {
            let dg, n = sagada::wt_pop_datagram(sess);
            if n > 0 {
                got_dg = true;
                print("WebTransport datagram echo: ", dg[..], "\n");
            }
        }
        if got_bi && got_dg { break; }
        var spec = baguio::select_new();
        baguio::on_readable(spec, baguio::as_io(udp));
        baguio::on_timeout_ms(spec, 20);
        let _ = yield baguio::wait_select(spec);
    }

    sagada::h3_conn_destroy(cli_h3);
    sagada::quic_conn_destroy(cli_q);
    baguio::close(udp);
    let _ = baguio::send_raw(done, 1);
    return 0;
}

thread_fn cli_worker(rt: baguio::CoroRuntime, wid: i64) {
    fn step(frame: demo_client&, ev: baguio::Event) -> baguio::PollStep {
        return baguio::poll_coro(frame, ev);
    }
    baguio::coro_worker_loop<demo_client>(rt, wid, step);
}

fn main() {
    let r = sagada::router_new();
    let st = sagada::state_new();
    sagada::with_state(r, st);
    let _ = sagada::get<WtApp>(r, "/", "Index");
    sagada::layer_alt_svc(r, 4433, 86400);

    let cert, key, ok = sagada::tls_generate_self_signed("localhost");
    assert(ok);
    let sctx = sagada::tls_server_new_tls13(cert[..], key[..], "h3");
    let cctx = sagada::tls_client_new("h3", cert[..], false);

    var cfg = sagada::server_config_default();
    cfg.workers = 1;
    let srv, tids = sagada::start(r, sagada::bind_h3("127.0.0.1", 0, sctx), cfg, srv_worker);
    print("Sagada HTTP/3 + WebTransport listening on udp://127.0.0.1:", srv.port, "\n");

    let done = baguio::unbounded_channel_new();
    let ccrt = baguio::coro_runtime_new(1);
    let ctids = baguio::coro_start_workers(ccrt, cli_worker);
    baguio::coro_spawn<demo_client>(ccrt, demo_client {
        crt: ccrt,
        srv_port: srv.port,
        cctx: cctx,
        done: done,
    });
    let _, rok = baguio::recv_blocking_raw(done);
    assert(rok);
    baguio::coro_wait_idle(ccrt);
    baguio::coro_close(ccrt, ctids[..]);
    baguio::destroy(done);

    sagada::stop_server(srv, tids[..]);
    sagada::tls_destroy(cctx);
    sagada::tls_destroy(sctx);
    sagada::state_destroy(st);
    sagada::router_destroy(r);
}
