// sagada/quic.goose — QUIC v1 Transport Engine (RFC 9000 / 9001 / 9002 / 9221)
// non-blocking FFI bindings (`src/sagada_quic.c`).
// All UDP I/O and PTO timers run on `baguio::UdpSocket` & `baguio::CoroRuntime`.
namespace sagada;

import .tls;

// ============================================================================
// Flat Copyable Handles (safe across baguio worker threads & coro fn yields)
// ============================================================================

struct QuicEndpoint {
    handle: u64 = 0,
}

struct QuicConn {
    handle: u64 = 0,
}

// ============================================================================
// Native FFI Declarations (src/sagada_quic.c)
// ============================================================================

extern fn sagada_quic_test_initial_vector() -> bool;

extern fn sagada_quic_endpoint_create(tls_ctx_h: u64) -> u64;
extern fn sagada_quic_endpoint_destroy(ep_h: u64);
extern fn sagada_quic_endpoint_feed_udp(ep_h: u64, dgram: const u8[:],
                                        peer_addr: const u8[:], peer_port: i64) -> u64;
extern fn sagada_quic_endpoint_pop_tx(ep_h: u64, pkt_out: u8[>..]&,
                                      peer_addr_out: u8[>..]&, peer_port_out: i64&) -> i64;
extern fn sagada_quic_endpoint_on_timeout(ep_h: u64);
extern fn sagada_quic_endpoint_conn_count(ep_h: u64) -> i64;
extern fn sagada_quic_endpoint_conn_at(ep_h: u64, idx: i64) -> u64;

extern fn sagada_quic_client_create(tls_ctx_h: u64, sni: const u8[:]) -> u64;
extern fn sagada_quic_conn_destroy(conn_h: u64);
extern fn sagada_quic_conn_feed_udp(conn_h: u64, dgram: const u8[:]) -> bool;
extern fn sagada_quic_conn_pop_tx(conn_h: u64, pkt_out: u8[>..]&) -> i64;
extern fn sagada_quic_conn_on_timeout(conn_h: u64);
extern fn sagada_quic_conn_is_established(conn_h: u64) -> bool;
extern fn sagada_quic_conn_is_closed(conn_h: u64) -> bool;
extern fn sagada_quic_conn_alpn(conn_h: u64, out: u8[>..]&);
extern fn sagada_quic_conn_peer_max_datagram(conn_h: u64) -> i64;
extern fn sagada_quic_conn_retx_count(conn_h: u64) -> i64;
extern fn sagada_quic_conn_migration_count(conn_h: u64) -> i64;
extern fn sagada_quic_conn_drop_next_tx(conn_h: u64, count: i64);
extern fn sagada_quic_conn_close(conn_h: u64, app_err: i64, reason: const u8[:]);

extern fn sagada_quic_stream_open(conn_h: u64, bidirectional: bool) -> i64;
extern fn sagada_quic_stream_write(conn_h: u64, stream_id: i64,
                                   data: const u8[:], fin: bool) -> i64;
extern fn sagada_quic_stream_read(conn_h: u64, stream_id: i64,
                                  max_bytes: i64, out: u8[>..]&, fin_out: bool&) -> i64;
extern fn sagada_quic_stream_reset(conn_h: u64, stream_id: i64, app_err: i64);
extern fn sagada_quic_stream_count(conn_h: u64) -> i64;
extern fn sagada_quic_stream_id_at(conn_h: u64, idx: i64) -> i64;
extern fn sagada_quic_stream_has_data(conn_h: u64, stream_id: i64) -> bool;
extern fn sagada_quic_send_datagram(conn_h: u64, data: const u8[:]) -> bool;
extern fn sagada_quic_pop_datagram(conn_h: u64, out: u8[>..]&) -> i64;

// ============================================================================
// Ergonomic Goose API — QUIC Server Endpoint & Client Connection
// ============================================================================

fn quic_test_initial_vector() -> bool {
    return sagada_quic_test_initial_vector();
}

fn quic_endpoint_new(tls_cfg: TlsConfig) -> QuicEndpoint {
    return QuicEndpoint { handle: sagada_quic_endpoint_create(tls_cfg.handle) };
}

fn quic_endpoint_destroy(ep: QuicEndpoint) {
    if ep.handle != 0 {
        sagada_quic_endpoint_destroy(ep.handle);
    }
}

fn quic_endpoint_feed_udp(ep: QuicEndpoint, dgram: const u8[:],
                          peer_addr: const u8[:], peer_port: i64) -> QuicConn {
    return QuicConn {
        handle: sagada_quic_endpoint_feed_udp(ep.handle, dgram, peer_addr, peer_port),
    };
}

fn quic_endpoint_pop_tx(ep: QuicEndpoint) -> u8[>..], u8[>..], i64, i64 {
    var pkt: u8[>..] = [];
    var addr: u8[>..] = [];
    var port: i64 = 0;
    let n = sagada_quic_endpoint_pop_tx(ep.handle, pkt, addr, port);
    return pkt, addr, port, n;
}

fn quic_endpoint_on_timeout(ep: QuicEndpoint) {
    if ep.handle != 0 { sagada_quic_endpoint_on_timeout(ep.handle); }
}

fn quic_endpoint_conn_count(ep: QuicEndpoint) -> i64 {
    return sagada_quic_endpoint_conn_count(ep.handle);
}

fn quic_endpoint_conn_at(ep: QuicEndpoint, idx: i64) -> QuicConn {
    return QuicConn { handle: sagada_quic_endpoint_conn_at(ep.handle, idx) };
}

fn quic_client_new(tls_cfg: TlsConfig, sni: const u8[:]) -> QuicConn {
    return QuicConn { handle: sagada_quic_client_create(tls_cfg.handle, sni) };
}

fn quic_conn_destroy(conn: QuicConn) {
    if conn.handle != 0 {
        sagada_quic_conn_destroy(conn.handle);
    }
}

fn quic_conn_feed_udp(conn: QuicConn, dgram: const u8[:]) -> bool {
    return sagada_quic_conn_feed_udp(conn.handle, dgram);
}

fn quic_conn_pop_tx(conn: QuicConn) -> u8[>..], i64 {
    var pkt: u8[>..] = [];
    let n = sagada_quic_conn_pop_tx(conn.handle, pkt);
    return pkt, n;
}

fn quic_conn_on_timeout(conn: QuicConn) {
    if conn.handle != 0 { sagada_quic_conn_on_timeout(conn.handle); }
}

fn quic_conn_is_established(conn: QuicConn) -> bool {
    return sagada_quic_conn_is_established(conn.handle);
}

fn quic_conn_is_closed(conn: QuicConn) -> bool {
    return sagada_quic_conn_is_closed(conn.handle);
}

fn quic_conn_alpn(conn: QuicConn) -> u8[>..] {
    var out: u8[>..] = [];
    sagada_quic_conn_alpn(conn.handle, out);
    return out;
}

fn quic_conn_peer_max_datagram(conn: QuicConn) -> i64 {
    return sagada_quic_conn_peer_max_datagram(conn.handle);
}

fn quic_conn_retx_count(conn: QuicConn) -> i64 {
    return sagada_quic_conn_retx_count(conn.handle);
}

fn quic_conn_migration_count(conn: QuicConn) -> i64 {
    return sagada_quic_conn_migration_count(conn.handle);
}

fn quic_conn_drop_next_tx(conn: QuicConn, count: i64) {
    sagada_quic_conn_drop_next_tx(conn.handle, count);
}

fn quic_conn_close(conn: QuicConn, app_err: i64, reason: const u8[:]) {
    sagada_quic_conn_close(conn.handle, app_err, reason);
}

fn quic_stream_open(conn: QuicConn, bidirectional: bool) -> i64 {
    return sagada_quic_stream_open(conn.handle, bidirectional);
}

fn quic_stream_write(conn: QuicConn, stream_id: i64, data: const u8[:], fin: bool) -> i64 {
    return sagada_quic_stream_write(conn.handle, stream_id, data, fin);
}

fn quic_stream_read(conn: QuicConn, stream_id: i64, max_bytes: i64) -> u8[>..], bool, i64 {
    var out: u8[>..] = [];
    var fin = false;
    let n = sagada_quic_stream_read(conn.handle, stream_id, max_bytes, out, fin);
    return out, fin, n;
}

fn quic_stream_reset(conn: QuicConn, stream_id: i64, app_err: i64) {
    sagada_quic_stream_reset(conn.handle, stream_id, app_err);
}

fn quic_stream_count(conn: QuicConn) -> i64 {
    return sagada_quic_stream_count(conn.handle);
}

fn quic_stream_id_at(conn: QuicConn, idx: i64) -> i64 {
    return sagada_quic_stream_id_at(conn.handle, idx);
}

fn quic_stream_has_data(conn: QuicConn, stream_id: i64) -> bool {
    return sagada_quic_stream_has_data(conn.handle, stream_id);
}

fn quic_send_datagram(conn: QuicConn, data: const u8[:]) -> bool {
    return sagada_quic_send_datagram(conn.handle, data);
}

fn quic_pop_datagram(conn: QuicConn) -> u8[>..], i64 {
    var out: u8[>..] = [];
    let n = sagada_quic_pop_datagram(conn.handle, out);
    return out, n;
}
