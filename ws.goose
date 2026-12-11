// sagada/ws.goose — Pure-Goose RFC 6455 WebSocket handshake (SHA-1 + Base64),
// incremental frame codec (Text, Binary, Ping, Pong, Close, fragmented
// continuation reassembly), and non-blocking async helpers on baguio.
namespace sagada;

import std;
import base64;
import baguio from "../baguio";
import .http;
import .state;
import .extract;

// ============================================================================
// WebSocket Frame Kinds
// ============================================================================

const WS_WOULD_BLOCK: i64 = 0;
const WS_TEXT: i64        = 1;
const WS_BINARY: i64      = 2;
const WS_CLOSE: i64       = 8;
const WS_PING: i64        = 9;
const WS_PONG: i64        = 10;
const WS_ERROR: i64       = -1;
const WS_EOF: i64         = -2;

// BufBag slot indices for cross-yield decoder state:
//   buf 0 = rx (incoming wire bytes, O(1) read-offset consumed in-place)
//   buf 1 = frag (in-progress fragmented data message)
//   buf 2 = last_payload (payload of most recently decoded message)
//   int 0 = frag_opcode (0 if not inside a fragmented message)
//   int 1 = max_msg_bytes
//   int 2 = require_mask (1 for server decoders per RFC 6455 §5.1, 0 for client decoders)
//   int 3 = sticky_err (1 if a buffer allocation/append failed)
const WS_BAG_RX: i64       = 0;
const WS_BAG_FRAG: i64     = 1;
const WS_BAG_PAYLOAD: i64  = 2;
const WS_INT_FRAG_OP: i64  = 0;
const WS_INT_MAX_MSG: i64  = 1;
const WS_INT_REQ_MASK: i64 = 2;
const WS_INT_ERR: i64      = 3;

// ============================================================================
// Self-Contained SHA-1 (RFC 3174 / RFC 6455 §4.2.2)
// ============================================================================

fn ws_rol32(x: u32, n: u32) -> u32 {
    return (x << n) | (x >> (32 - n));
}

fn ws_sha1_block(state: u32[5]&, blk: const u8[:], off: i64) {
    var w: u32[80] = [0; 80];
    var i: i64 = 0;
    while i < 16 {
        let p = off + i * 4;
        w[i] = ((blk[p] as u32) << 24) |
               ((blk[p + 1] as u32) << 16) |
               ((blk[p + 2] as u32) << 8) |
               blk[p + 3];
        i += 1;
    }
    while i < 80 {
        w[i] = ws_rol32(w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16], 1);
        i += 1;
    }

    var a = state[0];
    var b = state[1];
    var c = state[2];
    var d = state[3];
    var e = state[4];
    i = 0;
    while i < 80 {
        var f: u32 = 0;
        var k: u32 = 0;
        if i < 20 {
            f = (b & c) | ((b ^ 0xFFFFFFFF) & d);
            k = 0x5A827999;
        } else if i < 40 {
            f = b ^ c ^ d;
            k = 0x6ED9EBA1;
        } else if i < 60 {
            f = (b & c) | (b & d) | (c & d);
            k = 0x8F1BBCDC;
        } else {
            f = b ^ c ^ d;
            k = 0xCA62C1D6;
        }
        let t = ws_rol32(a, 5) + f + e + k + w[i];
        e = d;
        d = c;
        c = ws_rol32(b, 30);
        b = a;
        a = t;
        i += 1;
    }
    state[0] += a;
    state[1] += b;
    state[2] += c;
    state[3] += d;
    state[4] += e;
}

fn ws_sha1(data: const u8[:], digest: u8[20]&) {
    var state: u32[5] = [0x67452301, 0xEFCDAB89, 0x98BADCFE, 0x10325476, 0xC3D2E1F0];
    var pos: i64 = 0;
    while data.len - pos >= 64 {
        ws_sha1_block(state, data, pos);
        pos += 64;
    }

    var pbuf: u8[128] = [0; 128];
    let rem = data.len - pos;
    var i: i64 = 0;
    while i < rem {
        pbuf[i] = data[pos + i];
        i += 1;
    }
    pbuf[rem] = 0x80;
    let plen: i64 = if rem < 56 { 64 } else { 128 };
    let bit_len = (data.len as u64) * 8;
    i = 0;
    while i < 8 {
        pbuf[plen - 1 - i] = ((bit_len >> ((i * 8) as u64)) & 0xFF) as u8;
        i += 1;
    }
    ws_sha1_block(state, pbuf[..], 0);
    if plen == 128 {
        ws_sha1_block(state, pbuf[..], 64);
    }

    i = 0;
    while i < 5 {
        let s = state[i];
        digest[i * 4]     = ((s >> 24) & 0xFF) as u8;
        digest[i * 4 + 1] = ((s >> 16) & 0xFF) as u8;
        digest[i * 4 + 2] = ((s >> 8) & 0xFF) as u8;
        digest[i * 4 + 3] = (s & 0xFF) as u8;
        i += 1;
    }
}

fn sagada_ws_accept_key(client_key: const u8[:], out: u8[>..]&) {
    var combined: u8[>..] = [];
    combined.append(client_key);
    combined.append("258EAFA5-E914-47DA-95CA-C5AB0DC85B11");
    var digest: u8[20] = [0; 20];
    ws_sha1(combined[..], digest);
    base64::encode(out, digest[..]);
}

// ============================================================================
// RFC 3629 Strict UTF-8 & RFC 6455 §7.4 Close Code Validators
// ============================================================================

fn ws_is_valid_utf8(s: const u8[:]) -> bool {
    var i: i64 = 0;
    while i < s.len {
        let b0 = s[i];
        if b0 < 0x80 {
            i += 1;
        } else if b0 >= 0xC2 && b0 <= 0xDF {
            if i + 1 >= s.len { return false; }
            let b1 = s[i + 1];
            if b1 < 0x80 || b1 > 0xBF { return false; }
            i += 2;
        } else if b0 == 0xE0 {
            if i + 2 >= s.len { return false; }
            let b1 = s[i + 1];
            let b2 = s[i + 2];
            if b1 < 0xA0 || b1 > 0xBF || b2 < 0x80 || b2 > 0xBF { return false; }
            i += 3;
        } else if (b0 >= 0xE1 && b0 <= 0xEC) || (b0 >= 0xEE && b0 <= 0xEF) {
            if i + 2 >= s.len { return false; }
            let b1 = s[i + 1];
            let b2 = s[i + 2];
            if b1 < 0x80 || b1 > 0xBF || b2 < 0x80 || b2 > 0xBF { return false; }
            i += 3;
        } else if b0 == 0xED {
            if i + 2 >= s.len { return false; }
            let b1 = s[i + 1];
            let b2 = s[i + 2];
            if b1 < 0x80 || b1 > 0x9F || b2 < 0x80 || b2 > 0xBF { return false; }
            i += 3;
        } else if b0 == 0xF0 {
            if i + 3 >= s.len { return false; }
            let b1 = s[i + 1];
            let b2 = s[i + 2];
            let b3 = s[i + 3];
            if b1 < 0x90 || b1 > 0xBF || b2 < 0x80 || b2 > 0xBF || b3 < 0x80 || b3 > 0xBF {
                return false;
            }
            i += 4;
        } else if b0 >= 0xF1 && b0 <= 0xF3 {
            if i + 3 >= s.len { return false; }
            let b1 = s[i + 1];
            let b2 = s[i + 2];
            let b3 = s[i + 3];
            if b1 < 0x80 || b1 > 0xBF || b2 < 0x80 || b2 > 0xBF || b3 < 0x80 || b3 > 0xBF {
                return false;
            }
            i += 4;
        } else if b0 == 0xF4 {
            if i + 3 >= s.len { return false; }
            let b1 = s[i + 1];
            let b2 = s[i + 2];
            let b3 = s[i + 3];
            if b1 < 0x80 || b1 > 0x8F || b2 < 0x80 || b2 > 0xBF || b3 < 0x80 || b3 > 0xBF {
                return false;
            }
            i += 4;
        } else {
            return false;
        }
    }
    return true;
}

fn ws_is_valid_close_code(code: i64) -> bool {
    if code >= 1000 && code <= 1003 { return true; }
    if code >= 1007 && code <= 1014 { return true; }
    if code >= 3000 && code <= 4999 { return true; }
    return false;
}

// ============================================================================
// Pure-Goose RFC 6455 Frame Encoder
// ============================================================================

fn sagada_ws_encode_frame(opcode: i64, payload: const u8[:], fin: bool,
                          masked: bool, mask_key: u32, out: u8[>..]&) {
    let fin_bit: u8 = if fin { 0x80 } else { 0x00 };
    out.push(fin_bit | ((opcode & 0x0F) as u8));

    let mbit: u8 = if masked { 0x80 } else { 0x00 };
    let plen: u64 = if payload.len > 0 { payload.len as u64 } else { 0 };
    if plen <= 125 {
        out.push(mbit | (plen as u8));
    } else if plen <= 65535 {
        out.push(mbit | 126);
        out.push(((plen >> 8) & 0xFF) as u8);
        out.push((plen & 0xFF) as u8);
    } else {
        out.push(mbit | 127);
        var shift: i64 = 56;
        while shift >= 0 {
            out.push(((plen >> (shift as u64)) & 0xFF) as u8);
            shift -= 8;
        }
    }

    var mask: u8[4] = [
        ((mask_key >> 24) & 0xFF) as u8,
        ((mask_key >> 16) & 0xFF) as u8,
        ((mask_key >> 8) & 0xFF) as u8,
        (mask_key & 0xFF) as u8,
    ];
    if masked {
        out.append(mask[..]);
    }

    if payload.len > 0 {
        if !masked {
            out.append(payload);
        } else {
            let start = out.len;
            out.append(payload);
            var i: i64 = 0;
            while i < payload.len {
                out[start + i] = out[start + i] ^ mask[i & 3];
                i += 1;
            }
        }
    }
}

// Truncate `s` to at most `max_bytes` bytes without splitting a multi-byte UTF-8
// codepoint, returning 0 if the resulting prefix is not valid UTF-8.
fn ws_utf8_trunc_len(s: const u8[:], max_bytes: i64) -> i64 {
    if s.len <= 0 || max_bytes <= 0 { return 0; }
    var n = if s.len > max_bytes { max_bytes } else { s.len };
    if n < s.len {
        while n > 0 && (s[n] & 0xC0) == 0x80 {
            n -= 1;
        }
    }
    if n > 0 && !ws_is_valid_utf8(s[..n]) {
        return 0;
    }
    return n;
}

// RFC 6455 §5.5.1 / §7.4 close frame encoder:
// - Wire-forbidden close codes (e.g. 1005, 1006, 1015, <1000, >=5000) emit an
//   empty 0-byte close payload so the wire frame is always valid RFC 6455.
// - Reasons longer than 123 bytes are truncated on a UTF-8 codepoint boundary.
fn sagada_ws_encode_close(code: i64, reason: const u8[:],
                          masked: bool, mask_key: u32, out: u8[>..]&) {
    var body: u8[>..] = [];
    if ws_is_valid_close_code(code) {
        body.push(((code >> 8) & 0xFF) as u8);
        body.push((code & 0xFF) as u8);
        let rlen = ws_utf8_trunc_len(reason, 123);
        if rlen > 0 {
            body.append(reason[..rlen]);
        }
    }
    sagada_ws_encode_frame(WS_CLOSE, body[..], true, masked, mask_key, out);
}

// ============================================================================
// Pure-Goose Incremental RFC 6455 Frame Decoder (O(1) In-Place Header Parse)
// ============================================================================

fn ws_decoder_create_impl(max_message_bytes: i64, require_mask: i64) -> u64 {
    let bag = sagada_bufbag_create(3, 4);
    if bag == 0 { return 0; }
    let limit = if max_message_bytes > 0 { max_message_bytes } else { 4 * 1024 * 1024 };
    sagada_bufbag_set_i64(bag, WS_INT_FRAG_OP, 0);
    sagada_bufbag_set_i64(bag, WS_INT_MAX_MSG, limit);
    sagada_bufbag_set_i64(bag, WS_INT_REQ_MASK, require_mask);
    sagada_bufbag_set_i64(bag, WS_INT_ERR, 0);
    return bag;
}

// Server-side decoder: enforces client->server frame masking per RFC 6455 §5.1.
fn sagada_ws_decoder_create(max_message_bytes: i64) -> u64 {
    return ws_decoder_create_impl(max_message_bytes, 1);
}

// Client-side decoder: accepts unmasked server->client frames per RFC 6455 §5.1.
fn sagada_ws_decoder_create_client(max_message_bytes: i64) -> u64 {
    return ws_decoder_create_impl(max_message_bytes, 0);
}

fn sagada_ws_decoder_destroy(dec_h: u64) {
    if dec_h != 0 {
        sagada_bufbag_destroy(dec_h);
    }
}

fn sagada_ws_decoder_feed(dec_h: u64, data: const u8[:]) {
    if dec_h == 0 || data.len <= 0 { return; }
    if !sagada_bufbag_append(dec_h, WS_BAG_RX, data) {
        sagada_bufbag_set_i64(dec_h, WS_INT_ERR, 1);
    }
}

// On `WS_ERROR`, `close_code_out` is populated with the RFC 6455 close code to send:
//   - 1002: protocol error (RSV, bad opcode, masking violation, fragmented/oversized control,
//           invalid continuation sequence, 1-byte close, or invalid close status code)
//   - 1007: invalid UTF-8 in text frame or close reason
//   - 1009: message exceeds `max_message_bytes`
//   - 1011: internal / allocation error
fn sagada_ws_decoder_next(dec_h: u64, payload_out: u8[>..]&, close_code_out: i64&) -> i64 {
    close_code_out = 1000;
    if dec_h == 0 { close_code_out = 1011; return WS_ERROR; }
    if sagada_bufbag_get_i64(dec_h, WS_INT_ERR) != 0 { close_code_out = 1011; return WS_ERROR; }

    let max_msg = sagada_bufbag_get_i64(dec_h, WS_INT_MAX_MSG);
    let require_mask = sagada_bufbag_get_i64(dec_h, WS_INT_REQ_MASK) != 0;

    loop {
        let avail = sagada_bufbag_len(dec_h, WS_BAG_RX);
        if avail < 2 {
            return WS_WOULD_BLOCK;
        }

        let r0 = sagada_bufbag_peek_byte(dec_h, WS_BAG_RX, 0);
        let r1 = sagada_bufbag_peek_byte(dec_h, WS_BAG_RX, 1);
        if r0 < 0 || r1 < 0 { close_code_out = 1011; return WS_ERROR; }
        let b0 = r0 as u8;
        let b1 = r1 as u8;

        let fin = (b0 & 0x80) != 0;
        let rsv = b0 & 0x70;
        let opcode = (b0 & 0x0F) as i64;
        let masked = (b1 & 0x80) != 0;
        var plen: u64 = b1 & 0x7F;

        if rsv != 0 { close_code_out = 1002; return WS_ERROR; }
        if opcode != 0 && opcode != WS_TEXT && opcode != WS_BINARY &&
           opcode != WS_CLOSE && opcode != WS_PING && opcode != WS_PONG {
            close_code_out = 1002;
            return WS_ERROR;
        }
        // RFC 6455 §5.1: server MUST reject unmasked frames from clients, and
        // client MUST reject masked frames from servers, with close code 1002.
        if require_mask && !masked { close_code_out = 1002; return WS_ERROR; }
        if !require_mask && masked { close_code_out = 1002; return WS_ERROR; }

        // RFC 6455 §5.5: control frames MUST NOT be fragmented and MUST have payload <= 125 bytes.
        // Reject immediately on header bytes before waiting for any payload to buffer!
        if opcode >= 8 {
            if !fin || plen > 125 { close_code_out = 1002; return WS_ERROR; }
        }

        var hdr_len: i64 = 2;
        if plen == 126 {
            if avail < 4 { return WS_WOULD_BLOCK; }
            let e0 = sagada_bufbag_peek_byte(dec_h, WS_BAG_RX, 2);
            let e1 = sagada_bufbag_peek_byte(dec_h, WS_BAG_RX, 3);
            if e0 < 0 || e1 < 0 { close_code_out = 1011; return WS_ERROR; }
            plen = ((e0 as u64) << 8) | (e1 as u64);
            hdr_len = 4;
        } else if plen == 127 {
            if avail < 10 { return WS_WOULD_BLOCK; }
            let msb = sagada_bufbag_peek_byte(dec_h, WS_BAG_RX, 2);
            if msb < 0 { close_code_out = 1011; return WS_ERROR; }
            if ((msb as u8) & 0x80) != 0 { close_code_out = 1002; return WS_ERROR; }
            plen = 0;
            var k: i64 = 0;
            while k < 8 {
                let eb = sagada_bufbag_peek_byte(dec_h, WS_BAG_RX, 2 + k);
                if eb < 0 { close_code_out = 1011; return WS_ERROR; }
                plen = (plen << 8) | (eb as u64);
                k += 1;
            }
            hdr_len = 10;
        }

        if plen > (max_msg as u64) { close_code_out = 1009; return WS_ERROR; }

        // Early fragmentation state & aggregate size check before buffering payload.
        if opcode < 8 {
            let frag_op = sagada_bufbag_get_i64(dec_h, WS_INT_FRAG_OP);
            if opcode == 0 {
                if frag_op == 0 { close_code_out = 1002; return WS_ERROR; }
                let cur_frag = sagada_bufbag_len(dec_h, WS_BAG_FRAG);
                if cur_frag > max_msg || plen > ((max_msg - cur_frag) as u64) {
                    close_code_out = 1009;
                    return WS_ERROR;
                }
            } else {
                if frag_op != 0 { close_code_out = 1002; return WS_ERROR; }
            }
        }

        var mask: u8[4] = [0; 4];
        if masked {
            if avail < hdr_len + 4 { return WS_WOULD_BLOCK; }
            var mk: i64 = 0;
            while mk < 4 {
                let mb = sagada_bufbag_peek_byte(dec_h, WS_BAG_RX, hdr_len + mk);
                if mb < 0 { close_code_out = 1011; return WS_ERROR; }
                mask[mk] = mb as u8;
                mk += 1;
            }
            hdr_len += 4;
        }

        if ((avail - hdr_len) as u64) < plen {
            return WS_WOULD_BLOCK;
        }

        let ilen = plen as i64;
        var frame: u8[>..] = [];
        if ilen > 0 {
            if !sagada_bufbag_read_range(dec_h, WS_BAG_RX, hdr_len, ilen, frame) {
                close_code_out = 1011;
                return WS_ERROR;
            }
            if masked {
                var j: i64 = 0;
                while j < ilen {
                    frame[j] = frame[j] ^ mask[j & 3];
                    j += 1;
                }
            }
        }
        sagada_bufbag_consume(dec_h, WS_BAG_RX, hdr_len + ilen);

        // Control frames (Close=8, Ping=9, Pong=10): may arrive interleaved with fragments.
        if opcode >= 8 {
            if opcode == WS_CLOSE {
                if frame.len == 0 {
                    close_code_out = 1005;
                    return WS_CLOSE;
                }
                if frame.len == 1 {
                    close_code_out = 1002;
                    return WS_ERROR;
                }
                let code = ((frame[0] as i64) << 8) | frame[1];
                if !ws_is_valid_close_code(code) {
                    close_code_out = 1002;
                    return WS_ERROR;
                }
                if frame.len > 2 {
                    if !ws_is_valid_utf8(frame[2..]) {
                        close_code_out = 1007;
                        return WS_ERROR;
                    }
                    payload_out.append(frame[2..]);
                }
                close_code_out = code;
                return WS_CLOSE;
            }
            if opcode == WS_PING || opcode == WS_PONG {
                payload_out.append(frame[..]);
                return opcode;
            }
            close_code_out = 1002;
            return WS_ERROR;
        }

        // Data frames (0=Continuation, 1=Text, 2=Binary).
        let frag_op = sagada_bufbag_get_i64(dec_h, WS_INT_FRAG_OP);
        if opcode == 0 {
            if !sagada_bufbag_append(dec_h, WS_BAG_FRAG, frame[..]) {
                close_code_out = 1011;
                return WS_ERROR;
            }
            if fin {
                var msg: u8[>..] = [];
                sagada_bufbag_read(dec_h, WS_BAG_FRAG, msg);
                sagada_bufbag_clear(dec_h, WS_BAG_FRAG);
                sagada_bufbag_set_i64(dec_h, WS_INT_FRAG_OP, 0);
                if frag_op == WS_TEXT && !ws_is_valid_utf8(msg[..]) {
                    close_code_out = 1007;
                    return WS_ERROR;
                }
                payload_out.append(msg[..]);
                return frag_op;
            }
        } else {
            if fin {
                if opcode == WS_TEXT && !ws_is_valid_utf8(frame[..]) {
                    close_code_out = 1007;
                    return WS_ERROR;
                }
                payload_out.append(frame[..]);
                return opcode;
            }
            sagada_bufbag_set_i64(dec_h, WS_INT_FRAG_OP, opcode);
            if !sagada_bufbag_set(dec_h, WS_BAG_FRAG, frame[..]) {
                close_code_out = 1011;
                return WS_ERROR;
            }
        }
    }
}

fn sagada_ws_decoder_poll(dec_h: u64, close_code_out: i64&, len_out: i64&) -> i64 {
    len_out = 0;
    if dec_h == 0 { close_code_out = 1011; return WS_ERROR; }
    var payload: u8[>..] = [];
    let kind = sagada_ws_decoder_next(dec_h, payload, close_code_out);
    if !sagada_bufbag_set(dec_h, WS_BAG_PAYLOAD, payload[..]) {
        close_code_out = 1011;
        return WS_ERROR;
    }
    len_out = payload.len;
    return kind;
}

fn sagada_ws_decoder_payload(dec_h: u64, out: u8[>..]&) {
    if dec_h == 0 { return; }
    sagada_bufbag_read(dec_h, WS_BAG_PAYLOAD, out);
}

// ============================================================================
// High-Level Async WebSocket Connection API
// ============================================================================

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
        var spec = baguio::select_biased();
        baguio::on_readable(spec, ws.stream);
        baguio::on_cancel(spec, ws.cancel);
        return baguio::wait_select(spec);
    }
    return baguio::wait_readable(ws.stream);
}

fn ws_wait_writable(ws: WsConn) -> baguio::Wait {
    if ws.cancel.handle != 0 {
        var spec = baguio::select_biased();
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
