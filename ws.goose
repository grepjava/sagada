// sagada/ws.goose — RFC 6455 WebSocket upgrade, non-blocking async framing
// (Text, Binary, Ping, Pong, Close, fragmented reassembly), and client helpers on baguio.
namespace sagada;

import std;
import baguio;
import .http;
import .state;
import .extract;

// ============================================================================
// WebSocket Frame Kinds & Native FFI (src/sagada_ws.c)
// ============================================================================

const WS_WOULD_BLOCK: i64 = 0;
const WS_TEXT: i64        = 1;
const WS_BINARY: i64      = 2;
const WS_CLOSE: i64       = 8;
const WS_PING: i64        = 9;
const WS_PONG: i64        = 10;
const WS_ERROR: i64       = -1;
const WS_EOF: i64         = -2;

extern fn sagada_ws_accept_key(client_key: const u8[:], out: u8[>..]&);
extern fn sagada_ws_decoder_create(max_message_bytes: i64) -> u64;
extern fn sagada_ws_decoder_destroy(dec_h: u64);
extern fn sagada_ws_decoder_feed(dec_h: u64, data: const u8[:]);
extern fn sagada_ws_decoder_next(dec_h: u64, payload_out: u8[>..]&, close_code_out: i64&) -> i64;
extern fn sagada_ws_decoder_poll(dec_h: u64, close_code_out: i64&, len_out: i64&) -> i64;
extern fn sagada_ws_decoder_payload(dec_h: u64, out: u8[>..]&);
extern fn sagada_ws_encode_frame(opcode: i64, payload: const u8[:], fin: bool,
                                 masked: bool, mask_key: u32, out: u8[>..]&);
extern fn sagada_ws_encode_close(code: i64, reason: const u8[:],
                                 masked: bool, mask_key: u32, out: u8[>..]&);

// Flat copyable WebSocket connection handle (safe across coro fn yields).
struct WsConn {
    stream: baguio::IoReg,
    reader: baguio::BufReader,
    writer: baguio::BufWriter,
    decoder: u64 = 0,
    cancel: baguio::CancellationToken,
    ok: bool = false,
    closed: bool = false,
}

// Flat WebSocket message metadata returned by `ws_try_next` (safe across yields).
struct WsEvent {
    kind: i64 = 0,
    close_code: i64 = 1000,
    len: i64 = 0,
}

fn ws_accept_key(client_key: const u8[:]) -> u8[>..] {
    var out: u8[>..] = [];
    sagada_ws_accept_key(client_key, out);
    return out;
}

// Check if an HTTP request is a valid RFC 6455 WebSocket upgrade request.
fn is_ws_upgrade_request(ctx: Context) -> bool {
    let upg, has_upg = header(ctx, "Upgrade");
    if !has_upg || !sagada_ascii_ieq(upg[..], "websocket") { return false; }
    let key, has_key = header(ctx, "Sec-WebSocket-Key");
    if !has_key || key.len == 0 { return false; }
    return true;
}

// Begin an RFC 6455 WebSocket upgrade (`axum::extract::ws::WebSocketUpgrade`).
// Validates Upgrade/Sec-WebSocket-Key and queues HTTP/1.1 101 Switching Protocols
// into `ctx.writer`. Flush with `ws_try_flush(ws)` + `yield ws_wait_writable(ws)`.
fn ws_begin_upgrade(ctx: Context, max_msg_bytes: i64) -> WsConn {
    var empty_ws = WsConn {
        stream: ctx.stream,
        reader: ctx.reader,
        writer: ctx.writer,
        decoder: 0,
        cancel: ctx.cancel,
        ok: false,
        closed: true,
    };
    if !is_ws_upgrade_request(ctx) || !baguio::is_valid(ctx.stream) {
        return empty_ws;
    }
    let key, _ = header(ctx, "Sec-WebSocket-Key");
    let accept = ws_accept_key(key[..]);
    var hdr: u8[>..] = [];
    hdr.append("HTTP/1.1 101 Switching Protocols\r\n");
    hdr.append("Upgrade: websocket\r\n");
    hdr.append("Connection: Upgrade\r\n");
    hdr.append("Sec-WebSocket-Accept: ");
    hdr.append(accept[..]);
    hdr.append("\r\n\r\n");
    let _ = baguio::buf_writer_write(ctx.writer, hdr[..]);

    if ctx.metrics.handle != 0 {
        sagada_metrics_on_ws_upgrade(ctx.metrics.handle);
    }

    return WsConn {
        stream: ctx.stream,
        reader: ctx.reader,
        writer: ctx.writer,
        decoder: sagada_ws_decoder_create(max_msg_bytes),
        cancel: ctx.cancel,
        ok: true,
        closed: false,
    };
}

fn ws_begin_upgrade(ctx: Context) -> WsConn {
    return ws_begin_upgrade(ctx, 4 * 1024 * 1024);
}

fn ws_destroy(ws: WsConn) {
    if ws.decoder != 0 {
        sagada_ws_decoder_destroy(ws.decoder);
    }
}

// Non-blocking poll for the next complete WebSocket message (reassembling fragments).
// Returns:
//   - `WS_WOULD_BLOCK` -> `yield sagada::ws_wait_readable(ws)` and call again
//   - `WS_TEXT` / `WS_BINARY` / `WS_PING` / `WS_PONG` / `WS_CLOSE` -> read via `ws_payload(ws)`
//   - `WS_EOF` / `WS_ERROR` -> peer closed or protocol error
fn ws_try_next(ws: WsConn) -> WsEvent {
    loop {
        var code: i64 = 1000;
        var plen: i64 = 0;
        let kind = sagada_ws_decoder_poll(ws.decoder, code, plen);
        if kind != WS_WOULD_BLOCK {
            return WsEvent { kind: kind, close_code: code, len: plen };
        }
        var chunk: u8[>..] = [];
        let n = baguio::buf_reader_try_read(ws.reader, 8192, chunk);
        if n > 0 {
            sagada_ws_decoder_feed(ws.decoder, chunk[..]);
            continue;
        }
        if n == baguio::IO_WOULD_BLOCK {
            return WsEvent { kind: WS_WOULD_BLOCK, close_code: 1000, len: 0 };
        }
        return WsEvent { kind: WS_EOF, close_code: 1006, len: 0 };
    }
}

fn ws_wait_readable(ws: WsConn) -> baguio::Wait {
    if ws.cancel.handle != 0 {
        var spec = baguio::select_new();
        baguio::on_readable(spec, ws.stream);
        baguio::on_cancel(spec, ws.cancel);
        return baguio::wait_select(spec);
    }
    return baguio::wait_readable(ws.stream);
}

fn ws_wait_writable(ws: WsConn) -> baguio::Wait {
    if ws.cancel.handle != 0 {
        var spec = baguio::select_new();
        baguio::on_writable(spec, ws.stream);
        baguio::on_cancel(spec, ws.cancel);
        return baguio::wait_select(spec);
    }
    return baguio::wait_writable(ws.stream);
}

// Returns true if flush finished (or errored); false if `IO_WOULD_BLOCK` (yield `ws_wait_writable`).
fn ws_try_flush(ws: WsConn) -> bool {
    return baguio::buf_writer_try_flush(ws.writer) != baguio::IO_WOULD_BLOCK;
}

// Retrieve payload bytes of the last message returned by `ws_try_next`.
fn ws_payload(ws: WsConn) -> u8[>..] {
    var out: u8[>..] = [];
    sagada_ws_decoder_payload(ws.decoder, out);
    return out;
}

// Non-yielding frame queueing helpers (call `ws_try_flush` + `yield ws_wait_writable`).
fn ws_queue_text(ws: WsConn, msg: const u8[:]) {
    var wire: u8[>..] = [];
    sagada_ws_encode_frame(WS_TEXT, msg, true, false, 0, wire);
    let _ = baguio::buf_writer_write(ws.writer, wire[..]);
}

fn ws_queue_binary(ws: WsConn, data: const u8[:]) {
    var wire: u8[>..] = [];
    sagada_ws_encode_frame(WS_BINARY, data, true, false, 0, wire);
    let _ = baguio::buf_writer_write(ws.writer, wire[..]);
}

fn ws_queue_ping(ws: WsConn, data: const u8[:]) {
    var wire: u8[>..] = [];
    sagada_ws_encode_frame(WS_PING, data, true, false, 0, wire);
    let _ = baguio::buf_writer_write(ws.writer, wire[..]);
}

fn ws_queue_pong(ws: WsConn, data: const u8[:]) {
    var wire: u8[>..] = [];
    sagada_ws_encode_frame(WS_PONG, data, true, false, 0, wire);
    let _ = baguio::buf_writer_write(ws.writer, wire[..]);
}

fn ws_queue_close(ws: WsConn, code: i64, reason: const u8[:]) {
    var wire: u8[>..] = [];
    sagada_ws_encode_close(code, reason, false, 0, wire);
    let _ = baguio::buf_writer_write(ws.writer, wire[..]);
}

// Client-side frame encoders (masked, per RFC 6455 §5.3).
fn ws_encode_client_frame(opcode: i64, payload: const u8[:], fin: bool, mask_key: u32) -> u8[>..] {
    var wire: u8[>..] = [];
    sagada_ws_encode_frame(opcode, payload, fin, true, mask_key, wire);
    return wire;
}

fn ws_encode_client_close(code: i64, reason: const u8[:], mask_key: u32) -> u8[>..] {
    var wire: u8[>..] = [];
    sagada_ws_encode_close(code, reason, true, mask_key, wire);
    return wire;
}
