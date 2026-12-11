// sagada/http2.goose — HTTP/2 (RFC 9113) multiplexed stream engine & HPACK
// (RFC 7541) header compression bindings (`src/sagada_h2.c`).
namespace sagada;

import baguio from "../baguio";

import .http;

// ============================================================================
// HTTP/2 Frame Types & Flags (RFC 9113 Section 6)
// ============================================================================

const H2_DATA: i64          = 0;
const H2_HEADERS: i64       = 1;
const H2_PRIORITY: i64      = 2;
const H2_RST_STREAM: i64    = 3;
const H2_SETTINGS: i64      = 4;
const H2_PUSH_PROMISE: i64  = 5;
const H2_PING: i64          = 6;
const H2_GOAWAY: i64        = 7;
const H2_WINDOW_UPDATE: i64 = 8;
const H2_CONTINUATION: i64  = 9;

const H2_FLAG_END_STREAM: i64  = 0x01;
const H2_FLAG_ACK: i64         = 0x01;
const H2_FLAG_END_HEADERS: i64 = 0x04;
const H2_FLAG_PADDED: i64      = 0x08;
const H2_FLAG_PRIORITY: i64    = 0x20;

// ============================================================================
// Flat Copyable Handles
// ============================================================================

struct HpackCodec {
    handle: u64 = 0,
}

struct H2Conn {
    handle: u64 = 0,
}

// ============================================================================
// Native FFI Declarations (src/sagada_h2.c)
// ============================================================================

extern fn sagada_hpack_create(max_table_bytes: i64) -> u64;
extern fn sagada_hpack_destroy(hp_h: u64);
extern fn sagada_hpack_encode_kv(hp_h: u64, key: const u8[:], val: const u8[:],
                                 allow_index: bool, out: u8[>..]&);
extern fn sagada_hpack_decode_to_text(hp_h: u64, hdr_block: const u8[:], out: u8[>..]&) -> bool;

extern fn sagada_h2_conn_create(max_concurrent_streams: i64,
                                max_frame_size: i64,
                                initial_window_size: i64) -> u64;
extern fn sagada_h2_conn_destroy(h2_h: u64);
extern fn sagada_h2_conn_feed(h2_h: u64, data: const u8[:]) -> i64;
extern fn sagada_h2_conn_pop_ready_stream(h2_h: u64, stream_id_out: i64&) -> u64;
extern fn sagada_h2_conn_send_interim(h2_h: u64, stream_id: i64, status_code: i64,
                                      extra_headers_crlf: const u8[:]);
extern fn sagada_h2_conn_send_response(h2_h: u64, stream_id: i64, resp_h: u64, head_only: bool);
extern fn sagada_h2_conn_send_goaway(h2_h: u64, error_code: i64, debug_msg: const u8[:]);
extern fn sagada_h2_conn_drain_out(h2_h: u64, out: u8[>..]&) -> i64;
extern fn sagada_h2_conn_is_closed(h2_h: u64) -> bool;
extern fn sagada_h2_conn_active_streams(h2_h: u64) -> i64;
extern fn sagada_h2_conn_goaway_received(h2_h: u64) -> bool;
extern fn sagada_h2_conn_rst_count(h2_h: u64) -> i64;

extern fn sagada_h2_client_preface(out: u8[>..]&);
extern fn sagada_h2_client_encode_frame(frame_type: i64, flags: i64, stream_id: i64,
                                        payload: const u8[:], out: u8[>..]&);
extern fn sagada_h2_client_encode_request(hpack_h: u64, stream_id: i64,
                                          method: const u8[:], path: const u8[:],
                                          authority: const u8[:], extra_headers_crlf: const u8[:],
                                          body: const u8[:], end_stream: bool, out: u8[>..]&);
extern fn sagada_h2_client_parse_frame(buf: const u8[:], offset: i64,
                                       type_out: i64&, flags_out: i64&,
                                       stream_id_out: i64&, payload_out: u8[>..]&) -> i64;

// ============================================================================
// Ergonomic Goose API — HPACK
// ============================================================================

fn hpack_new(max_table_bytes: i64) -> HpackCodec {
    return HpackCodec { handle: sagada_hpack_create(max_table_bytes) };
}

fn hpack_new() -> HpackCodec {
    return HpackCodec { handle: sagada_hpack_create(4096) };
}

fn hpack_destroy(hp: HpackCodec) {
    if hp.handle != 0 {
        sagada_hpack_destroy(hp.handle);
    }
}

fn hpack_encode_kv(hp: HpackCodec, key: const u8[:], val: const u8[:],
                   allow_index: bool, out: u8[>..]&) {
    sagada_hpack_encode_kv(hp.handle, key, val, allow_index, out);
}

fn hpack_decode_to_text(hp: HpackCodec, hdr_block: const u8[:]) -> u8[>..], bool {
    var out: u8[>..] = [];
    let ok = sagada_hpack_decode_to_text(hp.handle, hdr_block, out);
    return out, ok;
}

// ============================================================================
// Ergonomic Goose API — HTTP/2 Server Connection
// ============================================================================

fn h2_conn_new(max_concurrent_streams: i64, max_frame_size: i64,
               initial_window_size: i64) -> H2Conn {
    return H2Conn {
        handle: sagada_h2_conn_create(max_concurrent_streams, max_frame_size, initial_window_size),
    };
}

fn h2_conn_new() -> H2Conn {
    return h2_conn_new(100, 16384, 65535);
}

fn h2_conn_destroy(conn: H2Conn) {
    if conn.handle != 0 {
        sagada_h2_conn_destroy(conn.handle);
    }
}

fn h2_conn_feed(conn: H2Conn, data: const u8[:]) -> i64 {
    return sagada_h2_conn_feed(conn.handle, data);
}

fn h2_conn_pop_ready_stream(conn: H2Conn) -> Request, i64 {
    var sid: i64 = 0;
    let req_h = sagada_h2_conn_pop_ready_stream(conn.handle, sid);
    return Request { handle: req_h }, sid;
}

fn h2_conn_send_interim(conn: H2Conn, stream_id: i64, status_code: i64,
                        extra_headers_crlf: const u8[:]) {
    sagada_h2_conn_send_interim(conn.handle, stream_id, status_code, extra_headers_crlf);
}

fn h2_conn_send_response(conn: H2Conn, stream_id: i64, res: Response, head_only: bool) {
    sagada_h2_conn_send_response(conn.handle, stream_id, res.handle, head_only);
}

fn h2_conn_send_goaway(conn: H2Conn, error_code: i64, debug_msg: const u8[:]) {
    sagada_h2_conn_send_goaway(conn.handle, error_code, debug_msg);
}

fn h2_conn_drain_out(conn: H2Conn) -> u8[>..] {
    var out: u8[>..] = [];
    let _ = sagada_h2_conn_drain_out(conn.handle, out);
    return out;
}

fn h2_conn_is_closed(conn: H2Conn) -> bool {
    return sagada_h2_conn_is_closed(conn.handle);
}

fn h2_conn_active_streams(conn: H2Conn) -> i64 {
    return sagada_h2_conn_active_streams(conn.handle);
}

fn h2_conn_goaway_received(conn: H2Conn) -> bool {
    return sagada_h2_conn_goaway_received(conn.handle);
}

fn h2_conn_rst_count(conn: H2Conn) -> i64 {
    return sagada_h2_conn_rst_count(conn.handle);
}

// ============================================================================
// Ergonomic Goose API — HTTP/2 Client Wire Helpers
// ============================================================================

fn h2_client_preface() -> u8[>..] {
    var out: u8[>..] = [];
    sagada_h2_client_preface(out);
    return out;
}

fn h2_client_encode_frame(frame_type: i64, flags: i64, stream_id: i64,
                          payload: const u8[:]) -> u8[>..] {
    var out: u8[>..] = [];
    sagada_h2_client_encode_frame(frame_type, flags, stream_id, payload, out);
    return out;
}

fn h2_client_encode_request(hp: HpackCodec, stream_id: i64,
                            method: const u8[:], path: const u8[:],
                            authority: const u8[:], extra_headers_crlf: const u8[:],
                            body: const u8[:], end_stream: bool) -> u8[>..] {
    var out: u8[>..] = [];
    sagada_h2_client_encode_request(
        hp.handle, stream_id, method, path, authority, extra_headers_crlf, body, end_stream, out
    );
    return out;
}

fn h2_client_parse_frame(buf: const u8[:], offset: i64) -> i64, i64, i64, u8[>..], i64 {
    var ftype: i64 = 0;
    var fflags: i64 = 0;
    var sid: i64 = 0;
    var payload: u8[>..] = [];
    let next_off = sagada_h2_client_parse_frame(buf, offset, ftype, fflags, sid, payload);
    return ftype, fflags, sid, payload, next_off;
}
