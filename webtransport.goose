// sagada/webtransport.goose — WebTransport over HTTP/3 (`draft-ietf-webtrans-http3`)
// session negotiation, bidirectional & unidirectional streams, RFC 9297 unreliable
// datagrams, and DRAIN/CLOSE session capsules (`src/sagada_h3.c`).
namespace sagada;

import baguio from "../baguio";

import .quic;
import .http3;

// ============================================================================
// Flat Copyable WebTransport Session Handle
// ============================================================================

struct WtSession {
    h3: H3Conn,
    quic: QuicConn,
    session_id: i64 = -1,
}

// ============================================================================
// Native FFI Declarations (src/sagada_h3.c)
// ============================================================================

extern fn sagada_wt_pop_session(h3_h: u64, path_out: u8[>..]&) -> i64;
extern fn sagada_wt_accept(h3_h: u64, session_id: i64);
extern fn sagada_wt_reject(h3_h: u64, session_id: i64, status_code: i64);
extern fn sagada_wt_client_connect(h3_h: u64, path: const u8[:], authority: const u8[:]) -> i64;
extern fn sagada_wt_is_established(h3_h: u64, session_id: i64) -> bool;
extern fn sagada_wt_open_bi(h3_h: u64, session_id: i64) -> i64;
extern fn sagada_wt_pop_bi(h3_h: u64, session_id: i64) -> i64;
extern fn sagada_wt_open_uni(h3_h: u64, session_id: i64) -> i64;
extern fn sagada_wt_pop_uni(h3_h: u64, session_id: i64) -> i64;
extern fn sagada_wt_send_datagram(h3_h: u64, session_id: i64, data: const u8[:]) -> bool;
extern fn sagada_wt_pop_datagram(h3_h: u64, session_id: i64, out: u8[>..]&) -> i64;
extern fn sagada_wt_send_drain(h3_h: u64, session_id: i64);
extern fn sagada_wt_send_close(h3_h: u64, session_id: i64, err_code: i64, reason: const u8[:]);
extern fn sagada_wt_is_draining(h3_h: u64, session_id: i64) -> bool;
extern fn sagada_wt_is_closed(h3_h: u64, session_id: i64, err_out: i64&, reason_out: u8[>..]&) -> bool;
extern fn sagada_wt_session_count(h3_h: u64) -> i64;
extern fn sagada_wt_session_id_at(h3_h: u64, idx: i64) -> i64;
extern fn sagada_wt_session_path(h3_h: u64, session_id: i64, path_out: u8[>..]&);

// ============================================================================
// Ergonomic Goose API — WebTransport Sessions, Streams, Datagrams & Capsules
// ============================================================================

fn wt_pop_session(h3: H3Conn) -> WtSession, u8[>..] {
    var path: u8[>..] = [];
    let sid = sagada_wt_pop_session(h3.handle, path);
    return WtSession {
        h3: h3,
        quic: h3_conn_quic(h3),
        session_id: sid,
    }, path;
}

fn wt_accept(sess: WtSession) {
    if sess.h3.handle != 0 && sess.session_id >= 0 {
        sagada_wt_accept(sess.h3.handle, sess.session_id);
    }
}

fn wt_reject(sess: WtSession, status_code: i64) {
    if sess.h3.handle != 0 && sess.session_id >= 0 {
        sagada_wt_reject(sess.h3.handle, sess.session_id, status_code);
    }
}

fn wt_client_connect(h3: H3Conn, path: const u8[:], authority: const u8[:]) -> WtSession {
    let sid = sagada_wt_client_connect(h3.handle, path, authority);
    return WtSession {
        h3: h3,
        quic: h3_conn_quic(h3),
        session_id: sid,
    };
}

fn wt_is_established(sess: WtSession) -> bool {
    return sagada_wt_is_established(sess.h3.handle, sess.session_id);
}

fn wt_open_bi(sess: WtSession) -> i64 {
    return sagada_wt_open_bi(sess.h3.handle, sess.session_id);
}

fn wt_pop_bi(sess: WtSession) -> i64 {
    return sagada_wt_pop_bi(sess.h3.handle, sess.session_id);
}

fn wt_open_uni(sess: WtSession) -> i64 {
    return sagada_wt_open_uni(sess.h3.handle, sess.session_id);
}

fn wt_pop_uni(sess: WtSession) -> i64 {
    return sagada_wt_pop_uni(sess.h3.handle, sess.session_id);
}

fn wt_stream_write(sess: WtSession, stream_id: i64, data: const u8[:], fin: bool) -> i64 {
    return quic_stream_write(sess.quic, stream_id, data, fin);
}

fn wt_stream_read(sess: WtSession, stream_id: i64, max_bytes: i64) -> u8[>..], bool, i64 {
    return quic_stream_read(sess.quic, stream_id, max_bytes);
}

fn wt_stream_reset(sess: WtSession, stream_id: i64, app_err: i64) {
    quic_stream_reset(sess.quic, stream_id, app_err);
}

fn wt_send_datagram(sess: WtSession, data: const u8[:]) -> bool {
    return sagada_wt_send_datagram(sess.h3.handle, sess.session_id, data);
}

fn wt_pop_datagram(sess: WtSession) -> u8[>..], i64 {
    var out: u8[>..] = [];
    let n = sagada_wt_pop_datagram(sess.h3.handle, sess.session_id, out);
    return out, n;
}

fn wt_send_drain(sess: WtSession) {
    sagada_wt_send_drain(sess.h3.handle, sess.session_id);
}

fn wt_send_close(sess: WtSession, err_code: i64, reason: const u8[:]) {
    sagada_wt_send_close(sess.h3.handle, sess.session_id, err_code, reason);
}

fn wt_is_draining(sess: WtSession) -> bool {
    return sagada_wt_is_draining(sess.h3.handle, sess.session_id);
}

fn wt_is_closed(sess: WtSession) -> bool, i64, u8[>..] {
    var err_code: i64 = 0;
    var reason: u8[>..] = [];
    let closed = sagada_wt_is_closed(sess.h3.handle, sess.session_id, err_code, reason);
    return closed, err_code, reason;
}

fn wt_session_count(h3: H3Conn) -> i64 {
    return sagada_wt_session_count(h3.handle);
}

fn wt_session_at(h3: H3Conn, idx: i64) -> WtSession {
    return WtSession {
        h3: h3,
        quic: h3_conn_quic(h3),
        session_id: sagada_wt_session_id_at(h3.handle, idx),
    };
}

fn wt_session_path(sess: WtSession) -> u8[>..] {
    var out: u8[>..] = [];
    sagada_wt_session_path(sess.h3.handle, sess.session_id, out);
    return out;
}

// Default no-op WebTransport callback for plain HTTP/3 servers.
fn no_wt_handler(h3: H3Conn, state: StateStore) {
    let _ = h3;
    let _ = state;
}
