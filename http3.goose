// sagada/http3.goose — HTTP/3 (RFC 9114) & QPACK (RFC 9204) engine bindings
// (`src/sagada_h3.c`). Runs cleanly over `QuicConn` / `baguio::UdpSocket`.
namespace sagada;

import baguio from "../baguio";

import .http;
import .tls;
import .quic;

// ============================================================================
// Flat Copyable Handles
// ============================================================================

struct QpackCodec {
    handle: u64 = 0,
}

struct H3Conn {
    handle: u64 = 0,
}

struct H3Server {
    handle: u64 = 0,
}

// ============================================================================
// Native FFI Declarations (src/sagada_h3.c)
// ============================================================================

extern fn sagada_qpack_create(max_table_bytes: i64) -> u64;
extern fn sagada_qpack_destroy(qp_h: u64);
extern fn sagada_qpack_encode_headers(qp_h: u64, headers_crlf: const u8[:],
                                      allow_dyn: bool, enc_stream_out: u8[>..]&,
                                      hdr_block_out: u8[>..]&);
extern fn sagada_qpack_feed_encoder_stream(qp_h: u64, data: const u8[:]);
extern fn sagada_qpack_decode_to_text(qp_h: u64, hdr_block: const u8[:], out: u8[>..]&) -> bool;

extern fn sagada_h3_conn_create(quic_conn_h: u64, is_server: bool) -> u64;
extern fn sagada_h3_conn_destroy(h3_h: u64);
extern fn sagada_h3_conn_poll(h3_h: u64);
extern fn sagada_h3_conn_peer_settings_ready(h3_h: u64) -> bool;
extern fn sagada_h3_conn_quic(h3_h: u64) -> u64;

extern fn sagada_h3_pop_ready_request(h3_h: u64, stream_id_out: i64&) -> u64;
extern fn sagada_h3_send_interim(h3_h: u64, stream_id: i64, status_code: i64,
                                 extra_headers_crlf: const u8[:]);
extern fn sagada_h3_send_response(h3_h: u64, stream_id: i64, resp_h: u64, head_only: bool);

extern fn sagada_h3_client_send_request(h3_h: u64, method: const u8[:],
                                        path: const u8[:], authority: const u8[:],
                                        extra_headers_crlf: const u8[:],
                                        body: const u8[:]) -> i64;
extern fn sagada_h3_client_poll_response(h3_h: u64, stream_id: i64,
                                         status_out: i64&, interim_status_out: i64&,
                                         interim_hdrs_out: u8[>..]&,
                                         hdrs_out: u8[>..]&, body_out: u8[>..]&) -> i64;

extern fn sagada_h3_server_create(tls_ctx_h: u64) -> u64;
extern fn sagada_h3_server_destroy(srv_h: u64);
extern fn sagada_h3_server_feed_udp(srv_h: u64, dgram: const u8[:],
                                    peer_addr: const u8[:], peer_port: i64) -> u64;
extern fn sagada_h3_server_pop_tx(srv_h: u64, pkt_out: u8[>..]&,
                                  peer_addr_out: u8[>..]&, peer_port_out: i64&) -> i64;
extern fn sagada_h3_server_on_timeout(srv_h: u64);
extern fn sagada_h3_server_pop_request(srv_h: u64, h3_conn_out: u64&,
                                       stream_id_out: i64&) -> u64;
extern fn sagada_h3_server_conn_count(srv_h: u64) -> i64;
extern fn sagada_h3_server_h3_at(srv_h: u64, idx: i64) -> u64;
extern fn sagada_h3_server_quic_at(srv_h: u64, idx: i64) -> u64;

// ============================================================================
// Ergonomic Goose API — QPACK
// ============================================================================

fn qpack_new(max_table_bytes: i64) -> QpackCodec {
    return QpackCodec { handle: sagada_qpack_create(max_table_bytes) };
}

fn qpack_new() -> QpackCodec {
    return QpackCodec { handle: sagada_qpack_create(4096) };
}

fn qpack_destroy(qp: QpackCodec) {
    if qp.handle != 0 { sagada_qpack_destroy(qp.handle); }
}

fn qpack_encode_headers(qp: QpackCodec, headers_crlf: const u8[:],
                        allow_dyn: bool) -> u8[>..], u8[>..] {
    var enc_stream: u8[>..] = [];
    var hdr_block: u8[>..] = [];
    sagada_qpack_encode_headers(qp.handle, headers_crlf, allow_dyn, enc_stream, hdr_block);
    return enc_stream, hdr_block;
}

fn qpack_feed_encoder_stream(qp: QpackCodec, data: const u8[:]) {
    sagada_qpack_feed_encoder_stream(qp.handle, data);
}

fn qpack_decode_to_text(qp: QpackCodec, hdr_block: const u8[:]) -> u8[>..], bool {
    var out: u8[>..] = [];
    let ok = sagada_qpack_decode_to_text(qp.handle, hdr_block, out);
    return out, ok;
}

// ============================================================================
// Ergonomic Goose API — HTTP/3 Connection & Multi-Conn Server Manager
// ============================================================================

fn h3_conn_new(quic: QuicConn, is_server: bool) -> H3Conn {
    return H3Conn { handle: sagada_h3_conn_create(quic.handle, is_server) };
}

fn h3_conn_destroy(h3: H3Conn) {
    if h3.handle != 0 { sagada_h3_conn_destroy(h3.handle); }
}

fn h3_conn_poll(h3: H3Conn) {
    if h3.handle != 0 { sagada_h3_conn_poll(h3.handle); }
}

fn h3_conn_peer_settings_ready(h3: H3Conn) -> bool {
    return sagada_h3_conn_peer_settings_ready(h3.handle);
}

fn h3_conn_quic(h3: H3Conn) -> QuicConn {
    return QuicConn { handle: sagada_h3_conn_quic(h3.handle) };
}

fn h3_pop_ready_request(h3: H3Conn) -> Request, i64 {
    var sid: i64 = -1;
    let rh = sagada_h3_pop_ready_request(h3.handle, sid);
    return Request { handle: rh }, sid;
}

fn h3_send_interim(h3: H3Conn, stream_id: i64, status_code: i64,
                   extra_headers_crlf: const u8[:]) {
    sagada_h3_send_interim(h3.handle, stream_id, status_code, extra_headers_crlf);
}

fn h3_send_response(h3: H3Conn, stream_id: i64, resp: Response, head_only: bool) {
    sagada_h3_send_response(h3.handle, stream_id, resp.handle, head_only);
}

fn h3_client_send_request(h3: H3Conn, method: const u8[:], path: const u8[:],
                          authority: const u8[:], extra_headers_crlf: const u8[:],
                          body: const u8[:]) -> i64 {
    return sagada_h3_client_send_request(
        h3.handle, method, path, authority, extra_headers_crlf, body
    );
}

fn h3_client_poll_response(h3: H3Conn, stream_id: i64) -> i64, i64, i64, u8[>..], u8[>..], u8[>..] {
    var status: i64 = 0;
    var interim_status: i64 = 0;
    var interim_hdrs: u8[>..] = [];
    var hdrs: u8[>..] = [];
    var body: u8[>..] = [];
    let rc = sagada_h3_client_poll_response(
        h3.handle, stream_id, status, interim_status, interim_hdrs, hdrs, body
    );
    return rc, status, interim_status, interim_hdrs, hdrs, body;
}

fn h3_server_new(tls_cfg: TlsConfig) -> H3Server {
    return H3Server { handle: sagada_h3_server_create(tls_cfg.handle) };
}

fn h3_server_destroy(srv: H3Server) {
    if srv.handle != 0 { sagada_h3_server_destroy(srv.handle); }
}

fn h3_server_feed_udp(srv: H3Server, dgram: const u8[:],
                      peer_addr: const u8[:], peer_port: i64) -> H3Conn {
    return H3Conn {
        handle: sagada_h3_server_feed_udp(srv.handle, dgram, peer_addr, peer_port),
    };
}

fn h3_server_pop_tx(srv: H3Server) -> u8[>..], u8[>..], i64, i64 {
    var pkt: u8[>..] = [];
    var addr: u8[>..] = [];
    var port: i64 = 0;
    let n = sagada_h3_server_pop_tx(srv.handle, pkt, addr, port);
    return pkt, addr, port, n;
}

fn h3_server_on_timeout(srv: H3Server) {
    if srv.handle != 0 { sagada_h3_server_on_timeout(srv.handle); }
}

fn h3_server_pop_request(srv: H3Server) -> Request, H3Conn, i64 {
    var h3_h: u64 = 0;
    var sid: i64 = -1;
    let rh = sagada_h3_server_pop_request(srv.handle, h3_h, sid);
    return Request { handle: rh }, H3Conn { handle: h3_h }, sid;
}

fn h3_server_conn_count(srv: H3Server) -> i64 {
    return sagada_h3_server_conn_count(srv.handle);
}

fn h3_server_h3_at(srv: H3Server, idx: i64) -> H3Conn {
    return H3Conn { handle: sagada_h3_server_h3_at(srv.handle, idx) };
}

fn h3_server_quic_at(srv: H3Server, idx: i64) -> QuicConn {
    return QuicConn { handle: sagada_h3_server_quic_at(srv.handle, idx) };
}
