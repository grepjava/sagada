/* sagada_ws.c — RFC 6455 WebSocket handshake (SHA-1 + Base64) and frame codec
 * supporting masking/unmasking, 7/16/64-bit lengths, control frames, and
 * fragmented continuation frame reassembly.
 */

#include "sagada_internal.h"

/* ==========================================================================
 * Self-contained SHA-1 (RFC 3174 / RFC 6455 §4.2.2)
 * ========================================================================== */

static inline uint32_t sg_rol32(uint32_t x, unsigned n) {
    return (x << n) | (x >> (32 - n));
}

static void sg_sha1_block(uint32_t state[5], const uint8_t block[64]) {
    uint32_t w[80];
    for (int i = 0; i < 16; i++) {
        w[i] = ((uint32_t)block[i * 4] << 24) |
               ((uint32_t)block[i * 4 + 1] << 16) |
               ((uint32_t)block[i * 4 + 2] << 8) |
               ((uint32_t)block[i * 4 + 3]);
    }
    for (int i = 16; i < 80; i++) {
        w[i] = sg_rol32(w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16], 1);
    }

    uint32_t a = state[0], b = state[1], c = state[2], d = state[3], e = state[4];
    for (int i = 0; i < 80; i++) {
        uint32_t f, k;
        if (i < 20)      { f = (b & c) | ((~b) & d);           k = 0x5A827999U; }
        else if (i < 40) { f = b ^ c ^ d;                      k = 0x6ED9EBA1U; }
        else if (i < 60) { f = (b & c) | (b & d) | (c & d);    k = 0x8F1BBCDCU; }
        else             { f = b ^ c ^ d;                      k = 0xCA62C1D6U; }
        uint32_t t = sg_rol32(a, 5) + f + e + k + w[i];
        e = d; d = c; c = sg_rol32(b, 30); b = a; a = t;
    }
    state[0] += a; state[1] += b; state[2] += c; state[3] += d; state[4] += e;
}

static void sg_sha1(const uint8_t *data, int64_t len, uint8_t digest[20]) {
    uint32_t state[5] = {
        0x67452301U, 0xEFCDAB89U, 0x98BADCFEU, 0x10325476U, 0xC3D2E1F0U
    };
    int64_t pos = 0;
    while (len - pos >= 64) {
        sg_sha1_block(state, data + pos);
        pos += 64;
    }
    uint8_t pad[128];
    memset(pad, 0, sizeof(pad));
    int64_t rem = len - pos;
    if (rem > 0) memcpy(pad, data + pos, (size_t)rem);
    pad[rem] = 0x80;
    int64_t pad_len = (rem < 56) ? 64 : 128;
    uint64_t bit_len = (uint64_t)len * 8ULL;
    for (int i = 0; i < 8; i++) {
        pad[pad_len - 1 - i] = (uint8_t)((bit_len >> (i * 8)) & 0xFF);
    }
    sg_sha1_block(state, pad);
    if (pad_len == 128) sg_sha1_block(state, pad + 64);

    for (int i = 0; i < 5; i++) {
        digest[i * 4]     = (uint8_t)((state[i] >> 24) & 0xFF);
        digest[i * 4 + 1] = (uint8_t)((state[i] >> 16) & 0xFF);
        digest[i * 4 + 2] = (uint8_t)((state[i] >> 8) & 0xFF);
        digest[i * 4 + 3] = (uint8_t)(state[i] & 0xFF);
    }
}

void sagada_ws_accept_key(sagada_bytes_t client_key, gs_rref out) {
    static const char guid[] = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11";
    sg_buf_t combined;
    sg_buf_init(&combined);
    sg_buf_append(&combined, client_key.data, client_key.len);
    sg_buf_append(&combined, guid, 36);
    uint8_t digest[20];
    sg_sha1(combined.data, combined.len, digest);
    sg_buf_free(&combined);
    sagada_bytes_t db = { digest, 20 };
    sagada_base64_encode(db, out);
}

/* ==========================================================================
 * Incremental RFC 6455 Frame Decoder (with Fragmentation Reassembly)
 * ========================================================================== */

typedef struct {
    sg_buf_t rx;
    int64_t  rx_pos;
    sg_buf_t frag_buf;
    sg_buf_t last_payload;
    int64_t  frag_opcode; /* 0 = not in fragmented message */
    int64_t  max_msg_bytes;
} sg_ws_decoder_t;

uint64_t sagada_ws_decoder_create(int64_t max_message_bytes) {
    sg_ws_decoder_t *d = (sg_ws_decoder_t *)calloc(1, sizeof(sg_ws_decoder_t));
    if (!d) return 0;
    d->max_msg_bytes = max_message_bytes > 0 ? max_message_bytes : (4LL * 1024 * 1024);
    return (uint64_t)(uintptr_t)d;
}

void sagada_ws_decoder_destroy(uint64_t dec_h) {
    if (!dec_h) return;
    sg_ws_decoder_t *d = (sg_ws_decoder_t *)(uintptr_t)dec_h;
    sg_buf_free(&d->rx);
    sg_buf_free(&d->frag_buf);
    sg_buf_free(&d->last_payload);
    free(d);
}

void sagada_ws_decoder_feed(uint64_t dec_h, sagada_bytes_t data) {
    if (!dec_h || !data.data || data.len <= 0) return;
    sg_ws_decoder_t *d = (sg_ws_decoder_t *)(uintptr_t)dec_h;
    /* Compact consumed prefix before appending if needed. */
    if (d->rx_pos > 0) {
        int64_t rem = d->rx.len - d->rx_pos;
        if (rem > 0) {
            memmove(d->rx.data, d->rx.data + d->rx_pos, (size_t)rem);
        }
        d->rx.len = rem;
        d->rx_pos = 0;
    }
    sg_buf_append(&d->rx, data.data, data.len);
}

int64_t sagada_ws_decoder_next(uint64_t dec_h, gs_rref payload_out, int64_t *close_code_out) {
    if (close_code_out) *close_code_out = 1000;
    if (!dec_h) return SAGADA_WS_ERROR;
    sg_ws_decoder_t *d = (sg_ws_decoder_t *)(uintptr_t)dec_h;

    for (;;) {
        int64_t avail = d->rx.len - d->rx_pos;
        if (avail < 2) return SAGADA_WS_INCOMPLETE;

        const uint8_t *p = d->rx.data + d->rx_pos;
        bool fin    = (p[0] & 0x80) != 0;
        int  rsv    = (p[0] & 0x70);
        int  opcode = (p[0] & 0x0F);
        bool masked = (p[1] & 0x80) != 0;
        uint64_t plen = (uint64_t)(p[1] & 0x7F);
        if (rsv != 0) return SAGADA_WS_ERROR;

        int64_t hdr_len = 2;
        if (plen == 126) {
            if (avail < 4) return SAGADA_WS_INCOMPLETE;
            plen = ((uint64_t)p[2] << 8) | (uint64_t)p[3];
            hdr_len = 4;
        } else if (plen == 127) {
            if (avail < 10) return SAGADA_WS_INCOMPLETE;
            if (p[2] & 0x80) return SAGADA_WS_ERROR; /* MSB must be 0 */
            plen = 0;
            for (int i = 0; i < 8; i++) plen = (plen << 8) | (uint64_t)p[2 + i];
            hdr_len = 10;
        }
        if (plen > (uint64_t)d->max_msg_bytes) return SAGADA_WS_ERROR;

        uint8_t mask[4] = {0, 0, 0, 0};
        if (masked) {
            if (avail < hdr_len + 4) return SAGADA_WS_INCOMPLETE;
            memcpy(mask, p + hdr_len, 4);
            hdr_len += 4;
        }

        if ((uint64_t)(avail - hdr_len) < plen) return SAGADA_WS_INCOMPLETE;

        /* Extract and unmask frame payload */
        sg_buf_t frame;
        sg_buf_init(&frame);
        if (plen > 0) {
            sg_buf_append(&frame, p + hdr_len, (int64_t)plen);
            if (masked) {
                for (int64_t i = 0; i < frame.len; i++) {
                    frame.data[i] ^= mask[i & 3];
                }
            }
        }
        d->rx_pos += hdr_len + (int64_t)plen;

        /* Control frames (Close=8, Ping=9, Pong=10): may arrive interleaved with fragments! */
        if (opcode >= 8) {
            if (!fin || plen > 125) {
                sg_buf_free(&frame);
                return SAGADA_WS_ERROR;
            }
            if (opcode == SAGADA_WS_CLOSE) {
                if (frame.len >= 2) {
                    int64_t code = ((int64_t)frame.data[0] << 8) | (int64_t)frame.data[1];
                    if (close_code_out) *close_code_out = code;
                    if (frame.len > 2) sg_rref_append(payload_out, frame.data + 2, frame.len - 2);
                } else {
                    if (close_code_out) *close_code_out = 1005;
                }
                sg_buf_free(&frame);
                return SAGADA_WS_CLOSE;
            }
            if (opcode == SAGADA_WS_PING || opcode == SAGADA_WS_PONG) {
                sg_rref_append(payload_out, frame.data, frame.len);
                sg_buf_free(&frame);
                return opcode;
            }
            sg_buf_free(&frame);
            return SAGADA_WS_ERROR;
        }

        /* Data frames (0=Continuation, 1=Text, 2=Binary) */
        if (opcode == 0) {
            if (d->frag_opcode == 0) {
                sg_buf_free(&frame);
                return SAGADA_WS_ERROR;
            }
            if (d->frag_buf.len + frame.len > d->max_msg_bytes) {
                sg_buf_free(&frame);
                return SAGADA_WS_ERROR;
            }
            sg_buf_append(&d->frag_buf, frame.data, frame.len);
            sg_buf_free(&frame);
            if (fin) {
                int64_t op = d->frag_opcode;
                sg_rref_append(payload_out, d->frag_buf.data, d->frag_buf.len);
                sg_buf_clear(&d->frag_buf);
                d->frag_opcode = 0;
                return op;
            }
        } else if (opcode == SAGADA_WS_TEXT || opcode == SAGADA_WS_BINARY) {
            if (d->frag_opcode != 0) {
                sg_buf_free(&frame);
                return SAGADA_WS_ERROR;
            }
            if (fin) {
                sg_rref_append(payload_out, frame.data, frame.len);
                sg_buf_free(&frame);
                return opcode;
            }
            d->frag_opcode = opcode;
            sg_buf_clear(&d->frag_buf);
            sg_buf_append(&d->frag_buf, frame.data, frame.len);
            sg_buf_free(&frame);
        } else {
            sg_buf_free(&frame);
            return SAGADA_WS_ERROR;
        }
    }
}

static int64_t sg_ws_decode_into_buf(sg_ws_decoder_t *d, sg_buf_t *dst, int64_t *close_code_out) {
    if (close_code_out) *close_code_out = 1000;
    sg_buf_clear(dst);
    for (;;) {
        int64_t avail = d->rx.len - d->rx_pos;
        if (avail < 2) return SAGADA_WS_INCOMPLETE;

        const uint8_t *p = d->rx.data + d->rx_pos;
        bool fin    = (p[0] & 0x80) != 0;
        int  rsv    = (p[0] & 0x70);
        int  opcode = (p[0] & 0x0F);
        bool masked = (p[1] & 0x80) != 0;
        uint64_t plen = (uint64_t)(p[1] & 0x7F);
        if (rsv != 0) return SAGADA_WS_ERROR;

        int64_t hdr_len = 2;
        if (plen == 126) {
            if (avail < 4) return SAGADA_WS_INCOMPLETE;
            plen = ((uint64_t)p[2] << 8) | (uint64_t)p[3];
            hdr_len = 4;
        } else if (plen == 127) {
            if (avail < 10) return SAGADA_WS_INCOMPLETE;
            if (p[2] & 0x80) return SAGADA_WS_ERROR;
            plen = 0;
            for (int i = 0; i < 8; i++) plen = (plen << 8) | (uint64_t)p[2 + i];
            hdr_len = 10;
        }
        if (plen > (uint64_t)d->max_msg_bytes) return SAGADA_WS_ERROR;

        uint8_t mask[4] = {0, 0, 0, 0};
        if (masked) {
            if (avail < hdr_len + 4) return SAGADA_WS_INCOMPLETE;
            memcpy(mask, p + hdr_len, 4);
            hdr_len += 4;
        }
        if ((uint64_t)(avail - hdr_len) < plen) return SAGADA_WS_INCOMPLETE;

        sg_buf_t frame;
        sg_buf_init(&frame);
        if (plen > 0) {
            sg_buf_append(&frame, p + hdr_len, (int64_t)plen);
            if (masked) {
                for (int64_t i = 0; i < frame.len; i++) frame.data[i] ^= mask[i & 3];
            }
        }
        d->rx_pos += hdr_len + (int64_t)plen;

        if (opcode >= 8) {
            if (!fin || plen > 125) { sg_buf_free(&frame); return SAGADA_WS_ERROR; }
            if (opcode == SAGADA_WS_CLOSE) {
                if (frame.len >= 2) {
                    if (close_code_out) *close_code_out = ((int64_t)frame.data[0] << 8) | (int64_t)frame.data[1];
                    if (frame.len > 2) sg_buf_append(dst, frame.data + 2, frame.len - 2);
                } else if (close_code_out) {
                    *close_code_out = 1005;
                }
                sg_buf_free(&frame);
                return SAGADA_WS_CLOSE;
            }
            if (opcode == SAGADA_WS_PING || opcode == SAGADA_WS_PONG) {
                sg_buf_append(dst, frame.data, frame.len);
                sg_buf_free(&frame);
                return opcode;
            }
            sg_buf_free(&frame);
            return SAGADA_WS_ERROR;
        }
        if (opcode == 0) {
            if (d->frag_opcode == 0 || d->frag_buf.len + frame.len > d->max_msg_bytes) {
                sg_buf_free(&frame);
                return SAGADA_WS_ERROR;
            }
            sg_buf_append(&d->frag_buf, frame.data, frame.len);
            sg_buf_free(&frame);
            if (fin) {
                int64_t op = d->frag_opcode;
                sg_buf_append(dst, d->frag_buf.data, d->frag_buf.len);
                sg_buf_clear(&d->frag_buf);
                d->frag_opcode = 0;
                return op;
            }
        } else if (opcode == SAGADA_WS_TEXT || opcode == SAGADA_WS_BINARY) {
            if (d->frag_opcode != 0) { sg_buf_free(&frame); return SAGADA_WS_ERROR; }
            if (fin) {
                sg_buf_append(dst, frame.data, frame.len);
                sg_buf_free(&frame);
                return opcode;
            }
            d->frag_opcode = opcode;
            sg_buf_clear(&d->frag_buf);
            sg_buf_append(&d->frag_buf, frame.data, frame.len);
            sg_buf_free(&frame);
        } else {
            sg_buf_free(&frame);
            return SAGADA_WS_ERROR;
        }
    }
}

int64_t sagada_ws_decoder_poll(uint64_t dec_h, int64_t *close_code_out, int64_t *len_out) {
    if (len_out) *len_out = 0;
    if (!dec_h) return SAGADA_WS_ERROR;
    sg_ws_decoder_t *d = (sg_ws_decoder_t *)(uintptr_t)dec_h;
    int64_t kind = sg_ws_decode_into_buf(d, &d->last_payload, close_code_out);
    if (len_out) *len_out = d->last_payload.len;
    return kind;
}

void sagada_ws_decoder_payload(uint64_t dec_h, gs_rref out) {
    if (!dec_h) return;
    sg_ws_decoder_t *d = (sg_ws_decoder_t *)(uintptr_t)dec_h;
    sg_rref_append(out, d->last_payload.data, d->last_payload.len);
}

/* ==========================================================================
 * RFC 6455 Frame Encoder
 * ========================================================================== */

void sagada_ws_encode_frame(int64_t opcode, sagada_bytes_t payload, bool fin, bool masked,
                            uint32_t mask_key, gs_rref out) {
    sg_buf_t wire;
    sg_buf_init(&wire);
    sg_buf_reserve(&wire, 14 + payload.len);

    uint8_t b0 = (uint8_t)((fin ? 0x80 : 0x00) | (opcode & 0x0F));
    sg_buf_append_u8(&wire, b0);

    uint8_t mbit = masked ? 0x80 : 0x00;
    uint64_t plen = payload.len > 0 ? (uint64_t)payload.len : 0;
    if (plen <= 125) {
        sg_buf_append_u8(&wire, (uint8_t)(mbit | plen));
    } else if (plen <= 65535) {
        sg_buf_append_u8(&wire, (uint8_t)(mbit | 126));
        sg_buf_append_u8(&wire, (uint8_t)((plen >> 8) & 0xFF));
        sg_buf_append_u8(&wire, (uint8_t)(plen & 0xFF));
    } else {
        sg_buf_append_u8(&wire, (uint8_t)(mbit | 127));
        for (int i = 7; i >= 0; i--) {
            sg_buf_append_u8(&wire, (uint8_t)((plen >> (i * 8)) & 0xFF));
        }
    }

    uint8_t mask[4] = {
        (uint8_t)((mask_key >> 24) & 0xFF),
        (uint8_t)((mask_key >> 16) & 0xFF),
        (uint8_t)((mask_key >> 8) & 0xFF),
        (uint8_t)(mask_key & 0xFF)
    };
    if (masked) sg_buf_append(&wire, mask, 4);

    if (payload.len > 0 && payload.data) {
        if (!masked) {
            sg_buf_append(&wire, payload.data, payload.len);
        } else {
            int64_t start = wire.len;
            sg_buf_append(&wire, payload.data, payload.len);
            for (int64_t i = 0; i < payload.len; i++) {
                wire.data[start + i] ^= mask[i & 3];
            }
        }
    }
    sg_rref_append(out, wire.data, wire.len);
    sg_buf_free(&wire);
}

void sagada_ws_encode_close(int64_t code, sagada_bytes_t reason, bool masked,
                            uint32_t mask_key, gs_rref out) {
    sg_buf_t body;
    sg_buf_init(&body);
    uint8_t cbytes[2] = { (uint8_t)((code >> 8) & 0xFF), (uint8_t)(code & 0xFF) };
    sg_buf_append(&body, cbytes, 2);
    if (reason.len > 0 && reason.data) {
        int64_t rlen = reason.len > 123 ? 123 : reason.len;
        sg_buf_append(&body, reason.data, rlen);
    }
    sagada_bytes_t pb = { body.data, body.len };
    sagada_ws_encode_frame(SAGADA_WS_CLOSE, pb, true, masked, mask_key, out);
    sg_buf_free(&body);
}
