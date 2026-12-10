/* sagada_h3.c — RFC 9114 HTTP/3, RFC 9204 QPACK, RFC 9297 HTTP Datagrams,
 * and WebTransport over HTTP/3 (`draft-ietf-webtrans-http3`) Engine.
 *
 * Runs cleanly on top of any `src/sagada_quic.c` QUIC v1 connection (both
 * server & client roles), zero sockets inside C.
 */

#include "sagada_internal.h"

/* Internal QUIC bridges from src/sagada_quic.c */
int64_t sg_quic_varint_len(uint64_t v);
bool    sg_quic_varint_encode(sg_buf_t *out, uint64_t v);
int64_t sg_quic_varint_decode(const uint8_t *buf, int64_t len, uint64_t *val_out);
int64_t sg_quic_stream_peek_raw(uint64_t conn_h, int64_t stream_id,
                                const uint8_t **data_out, bool *fin_out);
void    sg_quic_stream_consume_raw(uint64_t conn_h, int64_t stream_id, int64_t n);
bool    sg_quic_pop_datagram_buf(uint64_t conn_h, sg_buf_t *out);

/* HTTP/3 Stream Types (RFC 9114 §6.2 + WebTransport) */
#define SG_H3_UNI_CONTROL  0x00u
#define SG_H3_UNI_PUSH     0x01u
#define SG_H3_UNI_QENC     0x02u
#define SG_H3_UNI_QDEC     0x03u
#define SG_H3_UNI_WT       0x54u
#define SG_H3_BI_WT_SIGNAL 0x41u

/* HTTP/3 Frame Types (RFC 9114 §7.2) */
#define SG_H3_FRAME_DATA         0x00u
#define SG_H3_FRAME_HEADERS      0x01u
#define SG_H3_FRAME_CANCEL_PUSH  0x03u
#define SG_H3_FRAME_SETTINGS     0x04u
#define SG_H3_FRAME_PUSH_PROMISE 0x05u
#define SG_H3_FRAME_GOAWAY       0x07u
#define SG_H3_FRAME_MAX_PUSH_ID  0x0du

/* HTTP/3 SETTINGS Identifiers */
#define SG_H3_SET_QPACK_MAX_TABLE_CAP    0x01u
#define SG_H3_SET_MAX_FIELD_SECTION_SIZE 0x06u
#define SG_H3_SET_QPACK_BLOCKED_STREAMS  0x07u
#define SG_H3_SET_ENABLE_CONNECT_PROTO   0x08u
#define SG_H3_SET_H3_DATAGRAM            0x33u
#define SG_H3_SET_WT_MAX_SESSIONS_DRAFT  0x2b603742u
#define SG_H3_SET_WT_MAX_SESSIONS        0xc671706au

/* WebTransport Capsules */
#define SG_WT_CAPSULE_CLOSE 0x2843u
#define SG_WT_CAPSULE_DRAIN 0x78aeu

/* ==========================================================================
 * RFC 9204 Appendix A — Complete 99-Entry QPACK Static Table (indices 0..98)
 * ========================================================================== */

typedef struct {
    const char *name;
    const char *val;
} sg_qpack_static_t;

static const sg_qpack_static_t SG_QPACK_STATIC[99] = {
    { ":authority", "" },                                    /* 0 */
    { ":path", "/" },                                        /* 1 */
    { "age", "0" },                                          /* 2 */
    { "content-disposition", "" },                           /* 3 */
    { "content-length", "0" },                               /* 4 */
    { "cookie", "" },                                        /* 5 */
    { "date", "" },                                          /* 6 */
    { "etag", "" },                                          /* 7 */
    { "if-modified-since", "" },                             /* 8 */
    { "if-none-match", "" },                                 /* 9 */
    { "last-modified", "" },                                 /* 10 */
    { "link", "" },                                          /* 11 */
    { "location", "" },                                      /* 12 */
    { "referer", "" },                                       /* 13 */
    { "set-cookie", "" },                                    /* 14 */
    { ":method", "CONNECT" },                                /* 15 */
    { ":method", "DELETE" },                                 /* 16 */
    { ":method", "GET" },                                    /* 17 */
    { ":method", "HEAD" },                                   /* 18 */
    { ":method", "OPTIONS" },                                /* 19 */
    { ":method", "POST" },                                   /* 20 */
    { ":method", "PUT" },                                    /* 21 */
    { ":scheme", "http" },                                   /* 22 */
    { ":scheme", "https" },                                  /* 23 */
    { ":status", "103" },                                    /* 24 */
    { ":status", "200" },                                    /* 25 */
    { ":status", "304" },                                    /* 26 */
    { ":status", "404" },                                    /* 27 */
    { ":status", "503" },                                    /* 28 */
    { "accept", "*/*" },                                     /* 29 */
    { "accept", "application/dns-message" },                 /* 30 */
    { "accept-encoding", "gzip, deflate, br" },              /* 31 */
    { "accept-ranges", "bytes" },                            /* 32 */
    { "access-control-allow-headers", "cache-control" },     /* 33 */
    { "access-control-allow-headers", "content-type" },      /* 34 */
    { "access-control-allow-origin", "*" },                  /* 35 */
    { "cache-control", "max-age=0" },                        /* 36 */
    { "cache-control", "max-age=2592000" },                  /* 37 */
    { "cache-control", "max-age=604800" },                   /* 38 */
    { "cache-control", "no-cache" },                         /* 39 */
    { "cache-control", "no-store" },                         /* 40 */
    { "cache-control", "public, max-age=31536000" },         /* 41 */
    { "content-encoding", "br" },                            /* 42 */
    { "content-encoding", "gzip" },                          /* 43 */
    { "content-type", "application/dns-message" },           /* 44 */
    { "content-type", "application/javascript" },            /* 45 */
    { "content-type", "application/json" },                  /* 46 */
    { "content-type", "application/x-www-form-urlencoded" }, /* 47 */
    { "content-type", "image/gif" },                         /* 48 */
    { "content-type", "image/jpeg" },                        /* 49 */
    { "content-type", "image/png" },                         /* 50 */
    { "content-type", "text/css" },                          /* 51 */
    { "content-type", "text/html; charset=utf-8" },          /* 52 */
    { "content-type", "text/plain" },                        /* 53 */
    { "content-type", "text/plain;charset=utf-8" },          /* 54 */
    { "range", "bytes=0-" },                                 /* 55 */
    { "strict-transport-security", "max-age=31536000" },     /* 56 */
    { "strict-transport-security", "max-age=31536000; includesubdomains" }, /* 57 */
    { "strict-transport-security", "max-age=31536000; includesubdomains; preload" }, /* 58 */
    { "vary", "accept-encoding" },                           /* 59 */
    { "vary", "origin" },                                    /* 60 */
    { "x-content-type-options", "nosniff" },                 /* 61 */
    { "x-xss-protection", "1; mode=block" },                 /* 62 */
    { ":status", "100" },                                    /* 63 */
    { ":status", "204" },                                    /* 64 */
    { ":status", "206" },                                    /* 65 */
    { ":status", "302" },                                    /* 66 */
    { ":status", "400" },                                    /* 67 */
    { ":status", "403" },                                    /* 68 */
    { ":status", "421" },                                    /* 69 */
    { ":status", "425" },                                    /* 70 */
    { ":status", "500" },                                    /* 71 */
    { "accept-language", "" },                               /* 72 */
    { "access-control-allow-credentials", "FALSE" },         /* 73 */
    { "access-control-allow-credentials", "TRUE" },          /* 74 */
    { "access-control-allow-headers", "*" },                 /* 75 */
    { "access-control-allow-methods", "get" },               /* 76 */
    { "access-control-allow-methods", "get, post, options" },/* 77 */
    { "access-control-allow-methods", "options" },           /* 78 */
    { "access-control-expose-headers", "content-length" },   /* 79 */
    { "access-control-request-headers", "content-type" },    /* 80 */
    { "access-control-request-method", "get" },              /* 81 */
    { "access-control-request-method", "post" },             /* 82 */
    { "alt-svc", "clear" },                                  /* 83 */
    { "authorization", "" },                                 /* 84 */
    { "content-security-policy", "script-src 'none'; object-src 'none'; base-uri 'none'" }, /* 85 */
    { "early-data", "1" },                                   /* 86 */
    { "expect-ct", "" },                                     /* 87 */
    { "forwarded", "" },                                     /* 88 */
    { "if-range", "" },                                      /* 89 */
    { "origin", "" },                                        /* 90 */
    { "purpose", "prefetch" },                               /* 91 */
    { "server", "" },                                        /* 92 */
    { "timing-allow-origin", "*" },                          /* 93 */
    { "upgrade-insecure-requests", "1" },                    /* 94 */
    { "user-agent", "" },                                    /* 95 */
    { "x-forwarded-for", "" },                               /* 96 */
    { "x-frame-options", "deny" },                           /* 97 */
    { "x-frame-options", "sameorigin" }                      /* 98 */
};

/* ==========================================================================
 * RFC 9204 QPACK Prefix Integers, Strings & Dynamic Table
 * ========================================================================== */

typedef struct {
    sg_buf_t key;
    sg_buf_t val;
    int64_t  abs_index;
} sg_qpack_entry_t;

typedef struct {
    sg_qpack_entry_t *entries;
    int64_t           len;
    int64_t           cap;
    int64_t           cur_bytes;
    int64_t           max_bytes;
    int64_t           insert_count;
} sg_qpack_t;

static void sg_qpack_init(sg_qpack_t *q, int64_t max_bytes) {
    memset(q, 0, sizeof(*q));
    q->max_bytes = max_bytes >= 0 ? max_bytes : 4096;
}

static void sg_qpack_free(sg_qpack_t *q) {
    for (int64_t i = 0; i < q->len; i++) {
        sg_buf_free(&q->entries[i].key);
        sg_buf_free(&q->entries[i].val);
    }
    free(q->entries);
    memset(q, 0, sizeof(*q));
}

static void sg_qpack_evict(sg_qpack_t *q) {
    while (q->cur_bytes > q->max_bytes && q->len > 0) {
        sg_qpack_entry_t *old = &q->entries[0];
        q->cur_bytes -= (old->key.len + old->val.len + 32);
        sg_buf_free(&old->key);
        sg_buf_free(&old->val);
        if (q->len > 1) {
            memmove(&q->entries[0], &q->entries[1], (size_t)(q->len - 1) * sizeof(sg_qpack_entry_t));
        }
        q->len--;
    }
}

static void sg_qpack_set_cap(sg_qpack_t *q, int64_t cap) {
    q->max_bytes = cap >= 0 ? cap : 0;
    sg_qpack_evict(q);
}

static int64_t sg_qpack_insert(sg_qpack_t *q, const uint8_t *k, int64_t klen,
                               const uint8_t *v, int64_t vlen) {
    int64_t esz = klen + vlen + 32;
    if (esz > q->max_bytes) {
        sg_qpack_set_cap(q, q->max_bytes);
        while (q->len > 0) {
            sg_buf_free(&q->entries[0].key);
            sg_buf_free(&q->entries[0].val);
            if (q->len > 1) {
                memmove(&q->entries[0], &q->entries[1], (size_t)(q->len - 1) * sizeof(sg_qpack_entry_t));
            }
            q->len--;
        }
        q->cur_bytes = 0;
        return -1;
    }
    while (q->cur_bytes + esz > q->max_bytes && q->len > 0) {
        sg_qpack_entry_t *old = &q->entries[0];
        q->cur_bytes -= (old->key.len + old->val.len + 32);
        sg_buf_free(&old->key);
        sg_buf_free(&old->val);
        if (q->len > 1) {
            memmove(&q->entries[0], &q->entries[1], (size_t)(q->len - 1) * sizeof(sg_qpack_entry_t));
        }
        q->len--;
    }
    if (q->len == q->cap) {
        int64_t ncap = q->cap > 0 ? q->cap * 2 : 16;
        sg_qpack_entry_t *p = (sg_qpack_entry_t *)realloc(q->entries, (size_t)ncap * sizeof(sg_qpack_entry_t));
        if (!p) return -1;
        q->entries = p;
        q->cap = ncap;
    }
    sg_qpack_entry_t *e = &q->entries[q->len++];
    sg_buf_init(&e->key);
    sg_buf_init(&e->val);
    sg_buf_append(&e->key, k, klen);
    sg_buf_append(&e->val, v, vlen);
    e->abs_index = q->insert_count++;
    q->cur_bytes += esz;
    return e->abs_index;
}

static const sg_qpack_entry_t *sg_qpack_find_abs(const sg_qpack_t *q, int64_t abs_idx) {
    for (int64_t i = 0; i < q->len; i++) {
        if (q->entries[i].abs_index == abs_idx) return &q->entries[i];
    }
    return NULL;
}

static void sg_qpack_enc_int(sg_buf_t *out, uint8_t prefix_bits, uint8_t prefix_mask, uint64_t val) {
    uint64_t max_p = (1ULL << prefix_bits) - 1u;
    if (val < max_p) {
        sg_buf_append_u8(out, (uint8_t)(prefix_mask | (uint8_t)val));
        return;
    }
    sg_buf_append_u8(out, (uint8_t)(prefix_mask | (uint8_t)max_p));
    val -= max_p;
    while (val >= 128u) {
        sg_buf_append_u8(out, (uint8_t)((val & 0x7fu) | 0x80u));
        val >>= 7;
    }
    sg_buf_append_u8(out, (uint8_t)val);
}

static int64_t sg_qpack_dec_int(const uint8_t *buf, int64_t len, uint8_t prefix_bits, uint64_t *val_out) {
    if (!buf || len <= 0) return -1;
    uint64_t max_p = (1ULL << prefix_bits) - 1u;
    uint64_t v = (uint64_t)(buf[0] & (uint8_t)max_p);
    if (v < max_p) {
        *val_out = v;
        return 1;
    }
    uint64_t m = 0;
    for (int64_t i = 1; i < len; i++) {
        uint8_t b = buf[i];
        if (m > 56) return -1;
        v += ((uint64_t)(b & 0x7fu)) << m;
        m += 7;
        if ((b & 0x80u) == 0) {
            *val_out = v;
            return i + 1;
        }
    }
    return -1;
}

static void sg_qpack_enc_str(sg_buf_t *out, uint8_t prefix_bits, uint8_t base_mask,
                             const uint8_t *s, int64_t len) {
    uint8_t hbit = (uint8_t)(1u << prefix_bits);
    int64_t hlen = sg_hp_huff_encoded_len(s, len);
    if (len > 0 && hlen < len) {
        sg_qpack_enc_int(out, prefix_bits, (uint8_t)(base_mask | hbit), (uint64_t)hlen);
        sg_hp_huff_encode(s, len, out);
    } else {
        sg_qpack_enc_int(out, prefix_bits, base_mask, (uint64_t)len);
        if (len > 0 && s) sg_buf_append(out, s, len);
    }
}

static int64_t sg_qpack_dec_str(const uint8_t *buf, int64_t len, uint8_t prefix_bits, sg_buf_t *out) {
    if (!buf || len <= 0) return -1;
    bool huff = (buf[0] & (uint8_t)(1u << prefix_bits)) != 0;
    uint64_t slen = 0;
    int64_t n = sg_qpack_dec_int(buf, len, prefix_bits, &slen);
    if (n < 0 || n + (int64_t)slen > len) return -1;
    sg_buf_clear(out);
    if (huff) {
        if (!sg_hp_huff_decode(buf + n, (int64_t)slen, out)) return -1;
    } else if (slen > 0) {
        sg_buf_append(out, buf + n, (int64_t)slen);
    }
    return n + (int64_t)slen;
}

/* Encode a single header KV into `field_lines` (and optional QPACK encoder stream `enc_stream`).
 * If `enc_stream != NULL` and dynamic table is enabled, inserts custom headers into dynamic table! */
static void sg_qpack_encode_field(sg_qpack_t *q, const uint8_t *k, int64_t klen,
                                  const uint8_t *v, int64_t vlen,
                                  bool allow_dyn, int64_t base, sg_buf_t *enc_stream,
                                  sg_buf_t *field_lines, int64_t *ric_out) {
    /* Lowercase header name per RFC 9114 §4.2 */
    sg_buf_t lk;
    sg_buf_init(&lk);
    for (int64_t i = 0; i < klen; i++) sg_buf_append_u8(&lk, sg_tolower(k[i]));

    /* 1. Exact static table match -> Indexed Field Line (1 1 T=1 index[6+]) */
    int static_name_idx = -1;
    for (int i = 0; i < 99; i++) {
        int64_t snl = (int64_t)strlen(SG_QPACK_STATIC[i].name);
        int64_t svl = (int64_t)strlen(SG_QPACK_STATIC[i].val);
        if (sg_eq(lk.data, lk.len, (const uint8_t *)SG_QPACK_STATIC[i].name, snl)) {
            if (static_name_idx < 0) static_name_idx = i;
            if (sg_eq(v, vlen, (const uint8_t *)SG_QPACK_STATIC[i].val, svl)) {
                sg_qpack_enc_int(field_lines, 6, 0xc0u, (uint64_t)i);
                sg_buf_free(&lk);
                return;
            }
        }
    }

    /* 2. Dynamic table exact match (if allow_dyn && base == insert_count) */
    if (allow_dyn && q && q->max_bytes > 0) {
        for (int64_t i = q->len - 1; i >= 0; i--) {
            if (sg_eq(lk.data, lk.len, q->entries[i].key.data, q->entries[i].key.len) &&
                sg_eq(v, vlen, q->entries[i].val.data, q->entries[i].val.len)) {
                int64_t abs_i = q->entries[i].abs_index;
                if (ric_out && abs_i + 1 > *ric_out) *ric_out = abs_i + 1;
                /* Relative index from Base (= q->insert_count): base - abs_i - 1 */
                if (abs_i < base) {
                    sg_qpack_enc_int(field_lines, 6, 0x80u, (uint64_t)(base - abs_i - 1));
                } else {
                    sg_qpack_enc_int(field_lines, 4, 0x10u, (uint64_t)(abs_i - base));
                }
                sg_buf_free(&lk);
                return;
            }
        }
        if (enc_stream) {
            int64_t abs_i = sg_qpack_insert(q, lk.data, lk.len, v, vlen);
            if (abs_i >= 0) {
                /* Emit QPACK Encoder Stream Instruction: Insert With Literal Name (01 H name[5+] H val[7+]) */
                sg_qpack_enc_str(enc_stream, 5, 0x40u, lk.data, lk.len);
                sg_qpack_enc_str(enc_stream, 7, 0x00u, v, vlen);
                if (ric_out && abs_i + 1 > *ric_out) *ric_out = abs_i + 1;
                /* Post-base index relative to block's fixed Base (RFC 9204 §4.5.3) */
                sg_qpack_enc_int(field_lines, 4, 0x10u, (uint64_t)(abs_i - base));
                sg_buf_free(&lk);
                return;
            }
        }
    }

    /* 3. Static name match -> Literal Field Line With Name Reference (0 1 N=0 T=1 idx[4+]) */
    if (static_name_idx >= 0) {
        sg_qpack_enc_int(field_lines, 4, 0x50u, (uint64_t)static_name_idx);
        sg_qpack_enc_str(field_lines, 7, 0x00u, v, vlen);
        sg_buf_free(&lk);
        return;
    }

    /* 4. Literal Field Line With Literal Name (0 0 1 N=0 H name[3+] H val[7+]) */
    sg_qpack_enc_str(field_lines, 3, 0x20u, lk.data, lk.len);
    sg_qpack_enc_str(field_lines, 7, 0x00u, v, vlen);
    sg_buf_free(&lk);
}

/* Process QPACK Encoder Stream instructions (updates decoder's dynamic table) */
static int64_t sg_qpack_feed_encoder_stream(sg_qpack_t *q, const uint8_t *buf, int64_t len) {
    int64_t pos = 0;
    sg_buf_t kn, vn;
    sg_buf_init(&kn);
    sg_buf_init(&vn);

    while (pos < len) {
        uint8_t b = buf[pos];
        if ((b & 0xe0u) == 0x20u) { /* Set Dynamic Table Capacity: 001xxxxx */
            uint64_t cap = 0;
            int64_t n = sg_qpack_dec_int(buf + pos, len - pos, 5, &cap);
            if (n < 0) break;
            pos += n;
            sg_qpack_set_cap(q, (int64_t)cap);
        } else if ((b & 0x80u) != 0) { /* Insert With Name Reference: 1 T idx[6+] val[7+] */
            bool is_static = (b & 0x40u) != 0;
            uint64_t idx = 0;
            int64_t n1 = sg_qpack_dec_int(buf + pos, len - pos, 6, &idx);
            if (n1 < 0) break;
            int64_t n2 = sg_qpack_dec_str(buf + pos + n1, len - pos - n1, 7, &vn);
            if (n2 < 0) break;
            pos += n1 + n2;
            if (is_static && idx < 99u) {
                sg_qpack_insert(q, (const uint8_t *)SG_QPACK_STATIC[idx].name,
                                (int64_t)strlen(SG_QPACK_STATIC[idx].name), vn.data, vn.len);
            } else if (!is_static) {
                int64_t abs_i = q->insert_count - 1 - (int64_t)idx;
                const sg_qpack_entry_t *e = sg_qpack_find_abs(q, abs_i);
                if (e) sg_qpack_insert(q, e->key.data, e->key.len, vn.data, vn.len);
            }
        } else if ((b & 0xc0u) == 0x40u) { /* Insert With Literal Name: 01 H name[5+] val[7+] */
            int64_t n1 = sg_qpack_dec_str(buf + pos, len - pos, 5, &kn);
            if (n1 < 0) break;
            int64_t n2 = sg_qpack_dec_str(buf + pos + n1, len - pos - n1, 7, &vn);
            if (n2 < 0) break;
            pos += n1 + n2;
            sg_qpack_insert(q, kn.data, kn.len, vn.data, vn.len);
        } else if ((b & 0xe0u) == 0x00u) { /* Duplicate: 000xxxxx */
            uint64_t rel = 0;
            int64_t n = sg_qpack_dec_int(buf + pos, len - pos, 5, &rel);
            if (n < 0) break;
            pos += n;
            int64_t abs_i = q->insert_count - 1 - (int64_t)rel;
            const sg_qpack_entry_t *e = sg_qpack_find_abs(q, abs_i);
            if (e) sg_qpack_insert(q, e->key.data, e->key.len, e->val.data, e->val.len);
        } else {
            break;
        }
    }

    sg_buf_free(&kn);
    sg_buf_free(&vn);
    return pos;
}

/* Encode QPACK Required Insert Count + Delta Base prefix (RFC 9204 §4.5.1) */
static void sg_qpack_encode_prefix(const sg_qpack_t *q, int64_t ric, int64_t base, sg_buf_t *out) {
    if (ric == 0) {
        sg_buf_append_u8(out, 0x00u);
        sg_buf_append_u8(out, 0x00u);
        return;
    }
    int64_t max_entries = q->max_bytes / 32;
    if (max_entries < 1) max_entries = 1;
    uint64_t enc_ric = (uint64_t)((ric % (2 * max_entries)) + 1);
    sg_qpack_enc_int(out, 8, 0x00u, enc_ric);
    if (base >= ric) {
        sg_qpack_enc_int(out, 7, 0x00u, (uint64_t)(base - ric));
    } else {
        sg_qpack_enc_int(out, 7, 0x80u, (uint64_t)(ric - base - 1));
    }
}

static bool sg_qpack_decode_block(const sg_qpack_t *q, const uint8_t *buf, int64_t len,
                                  sg_kv_list_t *out_headers) {
    if (!buf || len < 2) return false;
    int64_t pos = 0;

    /* Decode Encoded Insert Count + Delta Base */
    uint64_t enc_ric = 0, delta_base = 0;
    int64_t n1 = sg_qpack_dec_int(buf + pos, len - pos, 8, &enc_ric);
    if (n1 < 0) return false;
    pos += n1;
    if (pos >= len) return false;
    bool sign = (buf[pos] & 0x80u) != 0;
    int64_t n2 = sg_qpack_dec_int(buf + pos, len - pos, 7, &delta_base);
    if (n2 < 0) return false;
    pos += n2;

    int64_t ric = 0;
    if (enc_ric > 0) {
        int64_t max_entries = (q && q->max_bytes >= 32) ? (q->max_bytes / 32) : 1;
        int64_t full_range = 2 * max_entries;
        int64_t total_ins = q ? q->insert_count : 0;
        int64_t max_val = total_ins + max_entries;
        int64_t max_wrapped = (max_val / full_range) * full_range;
        ric = max_wrapped + (int64_t)enc_ric - 1;
        if (ric > max_val) {
            if (ric <= full_range) return false;
            ric -= full_range;
        }
        if (ric <= 0) return false;
    }
    int64_t base = sign ? (ric - (int64_t)delta_base - 1) : (ric + (int64_t)delta_base);

    sg_buf_t kn, vn;
    sg_buf_init(&kn);
    sg_buf_init(&vn);
    bool ok = true;

    while (pos < len) {
        uint8_t b = buf[pos];
        if ((b & 0x80u) != 0) { /* Indexed Field Line: 1 T idx[6+] */
            bool is_static = (b & 0x40u) != 0;
            uint64_t idx = 0;
            int64_t n = sg_qpack_dec_int(buf + pos, len - pos, 6, &idx);
            if (n < 0) { ok = false; break; }
            pos += n;
            if (is_static) {
                if (idx >= 99u) { ok = false; break; }
                sg_kv_list_push(out_headers,
                                (const uint8_t *)SG_QPACK_STATIC[idx].name,
                                (int64_t)strlen(SG_QPACK_STATIC[idx].name),
                                (const uint8_t *)SG_QPACK_STATIC[idx].val,
                                (int64_t)strlen(SG_QPACK_STATIC[idx].val));
            } else {
                int64_t abs_i = base - (int64_t)idx - 1;
                const sg_qpack_entry_t *e = q ? sg_qpack_find_abs(q, abs_i) : NULL;
                if (!e) { ok = false; break; }
                sg_kv_list_push(out_headers, e->key.data, e->key.len, e->val.data, e->val.len);
            }
        } else if ((b & 0xf0u) == 0x10u) { /* Indexed With Post-Base Index: 0001 idx[4+] */
            uint64_t idx = 0;
            int64_t n = sg_qpack_dec_int(buf + pos, len - pos, 4, &idx);
            if (n < 0) { ok = false; break; }
            pos += n;
            int64_t abs_i = base + (int64_t)idx;
            const sg_qpack_entry_t *e = q ? sg_qpack_find_abs(q, abs_i) : NULL;
            if (!e) { ok = false; break; }
            sg_kv_list_push(out_headers, e->key.data, e->key.len, e->val.data, e->val.len);
        } else if ((b & 0xc0u) == 0x40u) { /* Literal With Name Reference: 01 N T idx[4+] val[7+] */
            bool is_static = (b & 0x10u) != 0;
            uint64_t idx = 0;
            int64_t n = sg_qpack_dec_int(buf + pos, len - pos, 4, &idx);
            if (n < 0) { ok = false; break; }
            pos += n;
            int64_t nv = sg_qpack_dec_str(buf + pos, len - pos, 7, &vn);
            if (nv < 0) { ok = false; break; }
            pos += nv;
            if (is_static) {
                if (idx >= 99u) { ok = false; break; }
                sg_kv_list_push(out_headers,
                                (const uint8_t *)SG_QPACK_STATIC[idx].name,
                                (int64_t)strlen(SG_QPACK_STATIC[idx].name),
                                vn.data ? vn.data : (const uint8_t *)"", vn.len);
            } else {
                int64_t abs_i = base - (int64_t)idx - 1;
                const sg_qpack_entry_t *e = q ? sg_qpack_find_abs(q, abs_i) : NULL;
                if (!e) { ok = false; break; }
                sg_kv_list_push(out_headers, e->key.data, e->key.len,
                                vn.data ? vn.data : (const uint8_t *)"", vn.len);
            }
        } else if ((b & 0xf0u) == 0x00u) { /* Literal With Post-Base Name Ref: 0000 N idx[3+] val[7+] */
            uint64_t idx = 0;
            int64_t n = sg_qpack_dec_int(buf + pos, len - pos, 3, &idx);
            if (n < 0) { ok = false; break; }
            pos += n;
            int64_t nv = sg_qpack_dec_str(buf + pos, len - pos, 7, &vn);
            if (nv < 0) { ok = false; break; }
            pos += nv;
            int64_t abs_i = base + (int64_t)idx;
            const sg_qpack_entry_t *e = q ? sg_qpack_find_abs(q, abs_i) : NULL;
            if (!e) { ok = false; break; }
            sg_kv_list_push(out_headers, e->key.data, e->key.len,
                            vn.data ? vn.data : (const uint8_t *)"", vn.len);
        } else if ((b & 0xe0u) == 0x20u) { /* Literal With Literal Name: 001 N H name[3+] val[7+] */
            int64_t nk = sg_qpack_dec_str(buf + pos, len - pos, 3, &kn);
            if (nk < 0) { ok = false; break; }
            pos += nk;
            int64_t nv = sg_qpack_dec_str(buf + pos, len - pos, 7, &vn);
            if (nv < 0) { ok = false; break; }
            pos += nv;
            sg_kv_list_push(out_headers,
                            kn.data ? kn.data : (const uint8_t *)"", kn.len,
                            vn.data ? vn.data : (const uint8_t *)"", vn.len);
        } else {
            ok = false;
            break;
        }
    }

    sg_buf_free(&kn);
    sg_buf_free(&vn);
    return ok;
}

/* ==========================================================================
 * Standalone QPACK Public FFI
 * ========================================================================== */

uint64_t sagada_qpack_create(int64_t max_table_bytes) {
    sg_qpack_t *q = (sg_qpack_t *)calloc(1, sizeof(sg_qpack_t));
    if (!q) return 0;
    sg_qpack_init(q, max_table_bytes);
    return (uint64_t)(uintptr_t)q;
}

void sagada_qpack_destroy(uint64_t qp_h) {
    if (!qp_h) return;
    sg_qpack_t *q = (sg_qpack_t *)(uintptr_t)qp_h;
    sg_qpack_free(q);
    free(q);
}

void sagada_qpack_encode_headers(uint64_t qp_h, sagada_bytes_t headers_crlf,
                                 bool allow_dyn, gs_rref enc_stream_out, gs_rref block_out) {
    sg_qpack_t *q = qp_h ? (sg_qpack_t *)(uintptr_t)qp_h : NULL;
    sg_buf_t enc_inst, fields, out;
    sg_buf_init(&enc_inst);
    sg_buf_init(&fields);
    sg_buf_init(&out);
    int64_t ric = 0;
    int64_t base = q ? q->insert_count : 0;

    if (headers_crlf.data && headers_crlf.len > 0) {
        int64_t pos = 0;
        while (pos < headers_crlf.len) {
            int64_t eol = pos;
            while (eol < headers_crlf.len && headers_crlf.data[eol] != '\n') eol++;
            int64_t lend = eol;
            if (lend > pos && headers_crlf.data[lend - 1] == '\r') lend--;
            int64_t colon = -1;
            /* Skip leading ':' for pseudo-headers like :method, :path */
            for (int64_t p = pos + 1; p < lend; p++) {
                if (headers_crlf.data[p] == ':') { colon = p; break; }
            }
            if (colon > pos) {
                int64_t vs = colon + 1;
                while (vs < lend && (headers_crlf.data[vs] == ' ' || headers_crlf.data[vs] == '\t')) vs++;
                sg_qpack_encode_field(q,
                                      headers_crlf.data + pos, colon - pos,
                                      headers_crlf.data + vs, lend - vs,
                                      allow_dyn, base, &enc_inst,
                                      &fields, &ric);
            }
            pos = eol + 1;
        }
    }

    sg_qpack_encode_prefix(q, ric, base, &out);
    sg_buf_append(&out, fields.data, fields.len);

    if (enc_inst.len > 0) sg_rref_append(enc_stream_out, enc_inst.data, enc_inst.len);
    sg_rref_append(block_out, out.data, out.len);
    sg_buf_free(&enc_inst);
    sg_buf_free(&fields);
    sg_buf_free(&out);
}

void sagada_qpack_feed_encoder_stream(uint64_t qp_h, sagada_bytes_t data) {
    if (!qp_h || !data.data || data.len <= 0) return;
    sg_qpack_feed_encoder_stream((sg_qpack_t *)(uintptr_t)qp_h, data.data, data.len);
}

bool sagada_qpack_decode_to_text(uint64_t qp_h, sagada_bytes_t hdr_block, gs_rref out) {
    sg_qpack_t *q = qp_h ? (sg_qpack_t *)(uintptr_t)qp_h : NULL;
    sg_kv_list_t list;
    sg_kv_list_init(&list);
    bool ok = sg_qpack_decode_block(q, hdr_block.data, hdr_block.len, &list);
    if (ok) {
        sg_buf_t txt;
        sg_buf_init(&txt);
        for (int64_t i = 0; i < list.len; i++) {
            sg_buf_append(&txt, list.items[i].key.data, list.items[i].key.len);
            sg_buf_append(&txt, ": ", 2);
            sg_buf_append(&txt, list.items[i].val.data, list.items[i].val.len);
            sg_buf_append_u8(&txt, '\n');
        }
        sg_rref_append(out, txt.data, txt.len);
        sg_buf_free(&txt);
    }
    sg_kv_list_free(&list);
    return ok;
}

/* ==========================================================================
 * HTTP/3 + WebTransport Connection Engine
 * ========================================================================== */

#define SG_H3_ST_UNKNOWN  0
#define SG_H3_ST_REQ      1
#define SG_H3_ST_WT_CTRL  2 /* Extended CONNECT stream carrying WebTransport capsules */
#define SG_H3_ST_WT_BI    3
#define SG_H3_ST_UNI_CTRL 4
#define SG_H3_ST_UNI_QENC 5
#define SG_H3_ST_UNI_QDEC 6
#define SG_H3_ST_UNI_WT   7
#define SG_H3_ST_UNI_IGN  8

typedef struct {
    int64_t      stream_id;
    int          kind;
    int64_t      wt_session_id;
    bool         wt_header_parsed;

    /* HTTP/3 request/response state */
    sg_kv_list_t headers;
    sg_buf_t     body;
    bool         headers_done;
    bool         fin_seen;
    bool         dispatched;

    /* Client response tracking (including 1xx interim responses like 104!) */
    int64_t      resp_status;
    int64_t      interim_status;
    sg_buf_t     interim_hdrs_txt;
    sg_buf_t     resp_hdrs_txt;
    bool         resp_done;
} sg_h3_stream_t;

typedef struct {
    sg_buf_t payload;
} sg_wt_dgram_t;

typedef struct {
    int64_t        session_id; /* CONNECT stream ID */
    sg_buf_t       path;
    sg_buf_t       authority;
    bool           popped;
    bool           accepted;
    bool           draining;
    bool           closed;
    int64_t        close_err;
    sg_buf_t       close_reason;

    int64_t       *bi_queue;
    int64_t        bi_len, bi_cap;
    int64_t       *uni_queue;
    int64_t        uni_len, uni_cap;
    sg_wt_dgram_t *dg_queue;
    int64_t        dg_len, dg_cap;
} sg_wt_session_t;

typedef struct {
    uint64_t          quic_conn;
    bool              is_server;
    bool              ctrl_sent;
    bool              peer_settings_rx;
    bool              peer_h3_datagram;
    bool              peer_wt_enabled;
    int64_t           local_ctrl_sid;
    int64_t           local_qenc_sid;
    int64_t           local_qdec_sid;

    sg_qpack_t        qpack_enc;
    sg_qpack_t        qpack_dec;

    sg_h3_stream_t  **streams;
    int64_t           stream_len, stream_cap;

    sg_wt_session_t **wt_sessions;
    int64_t           wt_len, wt_cap;
} sg_h3_conn_t;

static void sg_h3_write_frame(sg_buf_t *out, uint64_t ftype, const uint8_t *payload, int64_t plen) {
    sg_quic_varint_encode(out, ftype);
    sg_quic_varint_encode(out, (uint64_t)plen);
    if (plen > 0 && payload) sg_buf_append(out, payload, plen);
}

static sg_h3_stream_t *sg_h3_find_stream(sg_h3_conn_t *h3, int64_t sid) {
    for (int64_t i = 0; i < h3->stream_len; i++) {
        if (h3->streams[i]->stream_id == sid) return h3->streams[i];
    }
    return NULL;
}

static sg_h3_stream_t *sg_h3_get_stream(sg_h3_conn_t *h3, int64_t sid) {
    sg_h3_stream_t *s = sg_h3_find_stream(h3, sid);
    if (s) return s;
    if (h3->stream_len == h3->stream_cap) {
        int64_t ncap = h3->stream_cap > 0 ? h3->stream_cap * 2 : 16;
        sg_h3_stream_t **p = (sg_h3_stream_t **)realloc(h3->streams, (size_t)ncap * sizeof(sg_h3_stream_t *));
        if (!p) return NULL;
        h3->streams = p;
        h3->stream_cap = ncap;
    }
    s = (sg_h3_stream_t *)calloc(1, sizeof(sg_h3_stream_t));
    if (!s) return NULL;
    s->stream_id = sid;
    s->wt_session_id = -1;
    sg_kv_list_init(&s->headers);
    sg_buf_init(&s->body);
    sg_buf_init(&s->interim_hdrs_txt);
    sg_buf_init(&s->resp_hdrs_txt);
    h3->streams[h3->stream_len++] = s;
    return s;
}

static sg_wt_session_t *sg_h3_find_wt(sg_h3_conn_t *h3, int64_t sess_id) {
    for (int64_t i = 0; i < h3->wt_len; i++) {
        if (h3->wt_sessions[i]->session_id == sess_id) return h3->wt_sessions[i];
    }
    return NULL;
}

static sg_wt_session_t *sg_h3_get_or_create_wt(sg_h3_conn_t *h3, int64_t sess_id) {
    sg_wt_session_t *ws = sg_h3_find_wt(h3, sess_id);
    if (ws) return ws;
    if (h3->wt_len == h3->wt_cap) {
        int64_t ncap = h3->wt_cap > 0 ? h3->wt_cap * 2 : 8;
        sg_wt_session_t **p = (sg_wt_session_t **)realloc(h3->wt_sessions, (size_t)ncap * sizeof(sg_wt_session_t *));
        if (!p) return NULL;
        h3->wt_sessions = p;
        h3->wt_cap = ncap;
    }
    ws = (sg_wt_session_t *)calloc(1, sizeof(sg_wt_session_t));
    if (!ws) return NULL;
    ws->session_id = sess_id;
    sg_buf_init(&ws->path);
    sg_buf_init(&ws->authority);
    sg_buf_init(&ws->close_reason);
    h3->wt_sessions[h3->wt_len++] = ws;
    return ws;
}

static void sg_wt_push_sid(int64_t **arr, int64_t *len, int64_t *cap, int64_t sid) {
    if (*len == *cap) {
        int64_t ncap = *cap > 0 ? *cap * 2 : 8;
        int64_t *p = (int64_t *)realloc(*arr, (size_t)ncap * sizeof(int64_t));
        if (!p) return;
        *arr = p;
        *cap = ncap;
    }
    (*arr)[(*len)++] = sid;
}

static int64_t sg_wt_pop_sid(int64_t *arr, int64_t *len) {
    if (*len <= 0) return -1;
    int64_t sid = arr[0];
    if (*len > 1) memmove(&arr[0], &arr[1], (size_t)(*len - 1) * sizeof(int64_t));
    (*len)--;
    return sid;
}

static void sg_wt_push_dgram(sg_wt_session_t *ws, const uint8_t *data, int64_t dlen) {
    if (ws->dg_len == ws->dg_cap) {
        int64_t ncap = ws->dg_cap > 0 ? ws->dg_cap * 2 : 16;
        sg_wt_dgram_t *p = (sg_wt_dgram_t *)realloc(ws->dg_queue, (size_t)ncap * sizeof(sg_wt_dgram_t));
        if (!p) return;
        ws->dg_queue = p;
        ws->dg_cap = ncap;
    }
    sg_wt_dgram_t *d = &ws->dg_queue[ws->dg_len++];
    sg_buf_init(&d->payload);
    sg_buf_append(&d->payload, data, dlen);
}

static void sg_h3_ensure_ctrl_streams(sg_h3_conn_t *h3) {
    if (h3->ctrl_sent || !sagada_quic_conn_is_established(h3->quic_conn)) return;
    h3->ctrl_sent = true;

    /* 1. Open Control Stream (0x00) and send HTTP/3 SETTINGS */
    h3->local_ctrl_sid = sagada_quic_stream_open(h3->quic_conn, false);
    if (h3->local_ctrl_sid >= 0) {
        sg_buf_t set_pay, wire;
        sg_buf_init(&set_pay);
        sg_buf_init(&wire);

        sg_quic_varint_encode(&set_pay, SG_H3_SET_QPACK_MAX_TABLE_CAP);
        sg_quic_varint_encode(&set_pay, 4096);
        sg_quic_varint_encode(&set_pay, SG_H3_SET_MAX_FIELD_SECTION_SIZE);
        sg_quic_varint_encode(&set_pay, 65536);
        sg_quic_varint_encode(&set_pay, SG_H3_SET_QPACK_BLOCKED_STREAMS);
        sg_quic_varint_encode(&set_pay, 16);
        sg_quic_varint_encode(&set_pay, SG_H3_SET_ENABLE_CONNECT_PROTO);
        sg_quic_varint_encode(&set_pay, 1);
        sg_quic_varint_encode(&set_pay, SG_H3_SET_H3_DATAGRAM);
        sg_quic_varint_encode(&set_pay, 1);
        sg_quic_varint_encode(&set_pay, SG_H3_SET_WT_MAX_SESSIONS);
        sg_quic_varint_encode(&set_pay, 64);
        sg_quic_varint_encode(&set_pay, SG_H3_SET_WT_MAX_SESSIONS_DRAFT);
        sg_quic_varint_encode(&set_pay, 64);

        sg_quic_varint_encode(&wire, SG_H3_UNI_CONTROL);
        sg_h3_write_frame(&wire, SG_H3_FRAME_SETTINGS, set_pay.data, set_pay.len);
        sagada_quic_stream_write(h3->quic_conn, h3->local_ctrl_sid,
                                 (sagada_bytes_t){ wire.data, wire.len }, false);
        sg_buf_free(&set_pay);
        sg_buf_free(&wire);
    }

    /* 2. Open QPACK Encoder (0x02) & Decoder (0x03) streams */
    h3->local_qenc_sid = sagada_quic_stream_open(h3->quic_conn, false);
    if (h3->local_qenc_sid >= 0) {
        uint8_t b = (uint8_t)SG_H3_UNI_QENC;
        sagada_quic_stream_write(h3->quic_conn, h3->local_qenc_sid, (sagada_bytes_t){ &b, 1 }, false);
    }
    h3->local_qdec_sid = sagada_quic_stream_open(h3->quic_conn, false);
    if (h3->local_qdec_sid >= 0) {
        uint8_t b = (uint8_t)SG_H3_UNI_QDEC;
        sagada_quic_stream_write(h3->quic_conn, h3->local_qdec_sid, (sagada_bytes_t){ &b, 1 }, false);
    }
}

static bool sg_h3_is_forbidden_resp_hdr(const uint8_t *k, int64_t klen) {
    return sg_ieq(k, klen, (const uint8_t *)"connection", 10) ||
           sg_ieq(k, klen, (const uint8_t *)"keep-alive", 10) ||
           sg_ieq(k, klen, (const uint8_t *)"transfer-encoding", 17) ||
           sg_ieq(k, klen, (const uint8_t *)"upgrade", 7);
}

static void sg_h3_parse_capsules(sg_wt_session_t *ws, const uint8_t *p, int64_t len) {
    int64_t pos = 0;
    while (pos < len) {
        uint64_t ctype = 0, clen = 0;
        int64_t n1 = sg_quic_varint_decode(p + pos, len - pos, &ctype);
        if (n1 < 0) break;
        int64_t n2 = sg_quic_varint_decode(p + pos + n1, len - pos - n1, &clen);
        if (n2 < 0 || pos + n1 + n2 + (int64_t)clen > len) break;
        pos += n1 + n2;
        if (ctype == SG_WT_CAPSULE_DRAIN) {
            ws->draining = true;
        } else if (ctype == SG_WT_CAPSULE_CLOSE) {
            ws->closed = true;
            if (clen >= 4) {
                uint32_t code = ((uint32_t)p[pos] << 24) | ((uint32_t)p[pos + 1] << 16) |
                                ((uint32_t)p[pos + 2] << 8) | (uint32_t)p[pos + 3];
                ws->close_err = (int64_t)code;
                if (clen > 4) {
                    sg_buf_set(&ws->close_reason, p + pos + 4, (int64_t)clen - 4);
                }
            }
        }
        pos += (int64_t)clen;
    }
}

static void sg_h3_process_stream(sg_h3_conn_t *h3, int64_t sid) {
    bool is_uni  = (sid & 2) != 0;
    bool is_peer = h3->is_server ? ((sid & 1) == 0) : ((sid & 1) != 0);

    const uint8_t *data = NULL;
    bool fin = false;
    int64_t avail = sg_quic_stream_peek_raw(h3->quic_conn, sid, &data, &fin);

    sg_h3_stream_t *st = sg_h3_get_stream(h3, sid);
    if (!st) return;

    /* 1. Peer-initiated Unidirectional Streams */
    if (is_uni) {
        if (!is_peer) return; /* local uni stream */
        if (st->kind == SG_H3_ST_UNKNOWN) {
            if (avail <= 0) return;
            uint64_t utype = 0;
            int64_t n = sg_quic_varint_decode(data, avail, &utype);
            if (n < 0) return;
            if (utype == SG_H3_UNI_CONTROL) {
                st->kind = SG_H3_ST_UNI_CTRL;
                sg_quic_stream_consume_raw(h3->quic_conn, sid, n);
            } else if (utype == SG_H3_UNI_QENC) {
                st->kind = SG_H3_ST_UNI_QENC;
                sg_quic_stream_consume_raw(h3->quic_conn, sid, n);
            } else if (utype == SG_H3_UNI_QDEC) {
                st->kind = SG_H3_ST_UNI_QDEC;
                sg_quic_stream_consume_raw(h3->quic_conn, sid, n);
            } else if (utype == SG_H3_UNI_WT) {
                uint64_t sess_id = 0;
                int64_t n2 = sg_quic_varint_decode(data + n, avail - n, &sess_id);
                if (n2 < 0) return; /* wait for complete session_id varint */
                sg_quic_stream_consume_raw(h3->quic_conn, sid, n + n2);
                st->kind = SG_H3_ST_UNI_WT;
                st->wt_session_id = (int64_t)sess_id;
                st->wt_header_parsed = true;
                sg_wt_session_t *ws = sg_h3_get_or_create_wt(h3, (int64_t)sess_id);
                if (ws) sg_wt_push_sid(&ws->uni_queue, &ws->uni_len, &ws->uni_cap, sid);
                return;
            } else {
                st->kind = SG_H3_ST_UNI_IGN;
                sg_quic_stream_consume_raw(h3->quic_conn, sid, n);
            }
            avail = sg_quic_stream_peek_raw(h3->quic_conn, sid, &data, &fin);
        }

        if (st->kind == SG_H3_ST_UNI_CTRL && avail > 0) {
            int64_t pos = 0;
            while (pos < avail) {
                uint64_t ftype = 0, flen = 0;
                int64_t n1 = sg_quic_varint_decode(data + pos, avail - pos, &ftype);
                if (n1 < 0) break;
                int64_t n2 = sg_quic_varint_decode(data + pos + n1, avail - pos - n1, &flen);
                if (n2 < 0 || pos + n1 + n2 + (int64_t)flen > avail) break;
                pos += n1 + n2;
                if (ftype == SG_H3_FRAME_SETTINGS) {
                    int64_t sp = 0;
                    while (sp < (int64_t)flen) {
                        uint64_t k = 0, v = 0;
                        int64_t a = sg_quic_varint_decode(data + pos + sp, (int64_t)flen - sp, &k);
                        if (a < 0) break;
                        sp += a;
                        int64_t b = sg_quic_varint_decode(data + pos + sp, (int64_t)flen - sp, &v);
                        if (b < 0) break;
                        sp += b;
                        if (k == SG_H3_SET_H3_DATAGRAM && v == 1) h3->peer_h3_datagram = true;
                        if ((k == SG_H3_SET_WT_MAX_SESSIONS || k == SG_H3_SET_WT_MAX_SESSIONS_DRAFT) && v > 0) {
                            h3->peer_wt_enabled = true;
                        }
                    }
                    h3->peer_settings_rx = true;
                }
                pos += (int64_t)flen;
            }
            if (pos > 0) sg_quic_stream_consume_raw(h3->quic_conn, sid, pos);
        } else if (st->kind == SG_H3_ST_UNI_QENC && avail > 0) {
            int64_t consumed = sg_qpack_feed_encoder_stream(&h3->qpack_dec, data, avail);
            if (consumed > 0) sg_quic_stream_consume_raw(h3->quic_conn, sid, consumed);
        } else if (st->kind == SG_H3_ST_UNI_QDEC && avail > 0) {
            sg_quic_stream_consume_raw(h3->quic_conn, sid, avail);
        } else if (st->kind == SG_H3_ST_UNI_IGN && avail > 0) {
            sg_quic_stream_consume_raw(h3->quic_conn, sid, avail);
        }
        return;
    }

    /* 2. Bidirectional Streams */
    if (st->kind == SG_H3_ST_UNKNOWN) {
        if (avail <= 0) {
            if (fin) st->fin_seen = true;
            return;
        }
        uint64_t first_v = 0;
        int64_t n1 = sg_quic_varint_decode(data, avail, &first_v);
        if (n1 < 0) return;
        if (first_v == SG_H3_BI_WT_SIGNAL) {
            uint64_t sess_id = 0;
            int64_t n2 = sg_quic_varint_decode(data + n1, avail - n1, &sess_id);
            if (n2 < 0) return; /* wait for session_id */
            sg_quic_stream_consume_raw(h3->quic_conn, sid, n1 + n2);
            st->kind = SG_H3_ST_WT_BI;
            st->wt_session_id = (int64_t)sess_id;
            st->wt_header_parsed = true;
            sg_wt_session_t *ws = sg_h3_get_or_create_wt(h3, (int64_t)sess_id);
            if (ws) sg_wt_push_sid(&ws->bi_queue, &ws->bi_len, &ws->bi_cap, sid);
            return;
        }
        st->kind = SG_H3_ST_REQ;
    }

    if (st->kind == SG_H3_ST_WT_BI) return; /* App reads raw WebTransport stream directly */

    /* Parse HTTP/3 frames (HEADERS / DATA) on request/response/CONNECT streams */
    int64_t pos = 0;
    while (pos < avail) {
        uint64_t ftype = 0, flen = 0;
        int64_t n1 = sg_quic_varint_decode(data + pos, avail - pos, &ftype);
        if (n1 < 0) break;
        int64_t n2 = sg_quic_varint_decode(data + pos + n1, avail - pos - n1, &flen);
        if (n2 < 0 || pos + n1 + n2 + (int64_t)flen > avail) break;
        pos += n1 + n2;

        if (ftype == SG_H3_FRAME_HEADERS) {
            sg_kv_list_t kvs;
            sg_kv_list_init(&kvs);
            if (sg_qpack_decode_block(&h3->qpack_dec, data + pos, (int64_t)flen, &kvs)) {
                if (h3->is_server) {
                    bool is_connect = false, is_wt = false;
                    const uint8_t *path_p = NULL, *auth_p = NULL;
                    int64_t path_l = 0, auth_l = 0;
                    for (int64_t i = 0; i < kvs.len; i++) {
                        sg_kv_list_push(&st->headers,
                                        kvs.items[i].key.data, kvs.items[i].key.len,
                                        kvs.items[i].val.data, kvs.items[i].val.len);
                        if (sg_eq(kvs.items[i].key.data, kvs.items[i].key.len, (const uint8_t *)":method", 7) &&
                            sg_eq(kvs.items[i].val.data, kvs.items[i].val.len, (const uint8_t *)"CONNECT", 7)) {
                            is_connect = true;
                        }
                        if (sg_eq(kvs.items[i].key.data, kvs.items[i].key.len, (const uint8_t *)":protocol", 9) &&
                            sg_ieq(kvs.items[i].val.data, kvs.items[i].val.len, (const uint8_t *)"webtransport", 12)) {
                            is_wt = true;
                        }
                        if (sg_eq(kvs.items[i].key.data, kvs.items[i].key.len, (const uint8_t *)":path", 5)) {
                            path_p = kvs.items[i].val.data; path_l = kvs.items[i].val.len;
                        }
                        if (sg_eq(kvs.items[i].key.data, kvs.items[i].key.len, (const uint8_t *)":authority", 10)) {
                            auth_p = kvs.items[i].val.data; auth_l = kvs.items[i].val.len;
                        }
                    }
                    st->headers_done = true;
                    if (is_connect && is_wt) {
                        st->kind = SG_H3_ST_WT_CTRL;
                        st->wt_session_id = sid;
                        sg_wt_session_t *ws = sg_h3_get_or_create_wt(h3, sid);
                        if (ws) {
                            if (path_p && path_l > 0) sg_buf_set(&ws->path, path_p, path_l);
                            if (auth_p && auth_l > 0) sg_buf_set(&ws->authority, auth_p, auth_l);
                        }
                    }
                } else {
                    /* Client receiving response HEADERS (1xx interim or final) */
                    int64_t code = 0;
                    sg_buf_t txt;
                    sg_buf_init(&txt);
                    for (int64_t i = 0; i < kvs.len; i++) {
                        if (sg_eq(kvs.items[i].key.data, kvs.items[i].key.len, (const uint8_t *)":status", 7)) {
                            sagada_parse_i64((sagada_bytes_t){ kvs.items[i].val.data, kvs.items[i].val.len }, &code);
                        }
                        sg_buf_append(&txt, kvs.items[i].key.data, kvs.items[i].key.len);
                        sg_buf_append(&txt, ": ", 2);
                        sg_buf_append(&txt, kvs.items[i].val.data, kvs.items[i].val.len);
                        sg_buf_append_u8(&txt, '\n');
                    }
                    if (code >= 100 && code < 200) {
                        st->interim_status = code;
                        sg_buf_set(&st->interim_hdrs_txt, txt.data, txt.len);
                    } else {
                        st->resp_status = code;
                        sg_buf_set(&st->resp_hdrs_txt, txt.data, txt.len);
                        st->headers_done = true;
                        if (st->kind == SG_H3_ST_WT_CTRL && code == 200) {
                            sg_wt_session_t *ws = sg_h3_get_or_create_wt(h3, sid);
                            if (ws) ws->accepted = true;
                        }
                    }
                    sg_buf_free(&txt);
                }
            }
            sg_kv_list_free(&kvs);
        } else if (ftype == SG_H3_FRAME_DATA) {
            if (st->kind == SG_H3_ST_WT_CTRL) {
                sg_wt_session_t *ws = sg_h3_find_wt(h3, st->wt_session_id);
                if (ws) sg_h3_parse_capsules(ws, data + pos, (int64_t)flen);
            } else if (flen > 0) {
                sg_buf_append(&st->body, data + pos, (int64_t)flen);
            }
        }
        pos += (int64_t)flen;
    }

    if (pos > 0) sg_quic_stream_consume_raw(h3->quic_conn, sid, pos);
    if (fin) {
        st->fin_seen = true;
        if (!h3->is_server && st->headers_done) st->resp_done = true;
        if (st->kind == SG_H3_ST_WT_CTRL) {
            sg_wt_session_t *ws = sg_h3_find_wt(h3, st->wt_session_id);
            if (ws) ws->closed = true;
        }
    }
}

/* ==========================================================================
 * Public C11 FFI — HTTP/3 & WebTransport Connection API
 * ========================================================================== */

uint64_t sagada_h3_conn_create(uint64_t quic_conn_h, bool is_server) {
    if (!quic_conn_h) return 0;
    sg_h3_conn_t *h3 = (sg_h3_conn_t *)calloc(1, sizeof(sg_h3_conn_t));
    if (!h3) return 0;
    h3->quic_conn = quic_conn_h;
    h3->is_server = is_server;
    h3->local_ctrl_sid = -1;
    h3->local_qenc_sid = -1;
    h3->local_qdec_sid = -1;
    sg_qpack_init(&h3->qpack_enc, 4096);
    sg_qpack_init(&h3->qpack_dec, 4096);
    sg_h3_ensure_ctrl_streams(h3);
    return (uint64_t)(uintptr_t)h3;
}

void sagada_h3_conn_destroy(uint64_t h3_h) {
    if (!h3_h) return;
    sg_h3_conn_t *h3 = (sg_h3_conn_t *)(uintptr_t)h3_h;
    sg_qpack_free(&h3->qpack_enc);
    sg_qpack_free(&h3->qpack_dec);
    for (int64_t i = 0; i < h3->stream_len; i++) {
        sg_kv_list_free(&h3->streams[i]->headers);
        sg_buf_free(&h3->streams[i]->body);
        sg_buf_free(&h3->streams[i]->interim_hdrs_txt);
        sg_buf_free(&h3->streams[i]->resp_hdrs_txt);
        free(h3->streams[i]);
    }
    free(h3->streams);
    for (int64_t i = 0; i < h3->wt_len; i++) {
        sg_wt_session_t *ws = h3->wt_sessions[i];
        sg_buf_free(&ws->path);
        sg_buf_free(&ws->authority);
        sg_buf_free(&ws->close_reason);
        free(ws->bi_queue);
        free(ws->uni_queue);
        for (int64_t d = 0; d < ws->dg_len; d++) sg_buf_free(&ws->dg_queue[d].payload);
        free(ws->dg_queue);
        free(ws);
    }
    free(h3->wt_sessions);
    free(h3);
}

void sagada_h3_conn_poll(uint64_t h3_h) {
    if (!h3_h) return;
    sg_h3_conn_t *h3 = (sg_h3_conn_t *)(uintptr_t)h3_h;
    sg_h3_ensure_ctrl_streams(h3);

    int64_t sc = sagada_quic_stream_count(h3->quic_conn);
    for (int64_t i = 0; i < sc; i++) {
        int64_t sid = sagada_quic_stream_id_at(h3->quic_conn, i);
        if (sid >= 0) sg_h3_process_stream(h3, sid);
    }

    /* Demultiplex RFC 9297 HTTP/3 Datagrams into WebTransport sessions by Quarter Stream ID */
    sg_buf_t dg;
    sg_buf_init(&dg);
    while (sg_quic_pop_datagram_buf(h3->quic_conn, &dg)) {
        uint64_t qsid = 0;
        int64_t n = sg_quic_varint_decode(dg.data, dg.len, &qsid);
        if (n > 0) {
            int64_t sess_id = (int64_t)(qsid * 4u);
            sg_wt_session_t *ws = sg_h3_find_wt(h3, sess_id);
            if (ws) {
                sg_wt_push_dgram(ws, dg.data + n, dg.len - n);
            }
        }
        sg_buf_clear(&dg);
    }
    sg_buf_free(&dg);
}

bool sagada_h3_conn_peer_settings_ready(uint64_t h3_h) {
    return h3_h ? ((sg_h3_conn_t *)(uintptr_t)h3_h)->peer_settings_rx : false;
}

uint64_t sagada_h3_pop_ready_request(uint64_t h3_h, int64_t *stream_id_out) {
    if (stream_id_out) *stream_id_out = -1;
    if (!h3_h) return 0;
    sg_h3_conn_t *h3 = (sg_h3_conn_t *)(uintptr_t)h3_h;
    for (int64_t i = 0; i < h3->stream_len; i++) {
        sg_h3_stream_t *s = h3->streams[i];
        if (s->kind != SG_H3_ST_REQ || !s->headers_done || !s->fin_seen || s->dispatched) continue;
        s->dispatched = true;

        int64_t method = SAGADA_METHOD_GET;
        const uint8_t *path_p = (const uint8_t *)"/";
        int64_t path_l = 1;
        const uint8_t *auth_p = NULL;
        int64_t auth_l = 0;

        for (int64_t k = 0; k < s->headers.len; k++) {
            sg_kv_t *kv = &s->headers.items[k];
            if (sg_eq(kv->key.data, kv->key.len, (const uint8_t *)":method", 7)) {
                int64_t m = sagada_method_parse((sagada_bytes_t){ kv->val.data, kv->val.len });
                if (m >= 0) method = m;
            } else if (sg_eq(kv->key.data, kv->key.len, (const uint8_t *)":path", 5) && kv->val.len > 0) {
                path_p = kv->val.data; path_l = kv->val.len;
            } else if (sg_eq(kv->key.data, kv->key.len, (const uint8_t *)":authority", 10)) {
                auth_p = kv->val.data; auth_l = kv->val.len;
            }
        }

        uint64_t req_h = sagada_req_create();
        if (req_h) sagada_req_set_proto(req_h, 3);
        if (!req_h) return 0;
        sagada_req_init_direct(req_h, method,
                               (sagada_bytes_t){ path_p, path_l },
                               (sagada_bytes_t){ s->body.data, s->body.len });
        bool has_host = false;
        for (int64_t k = 0; k < s->headers.len; k++) {
            sg_kv_t *kv = &s->headers.items[k];
            if (kv->key.len > 0 && kv->key.data[0] == ':') continue;
            if (sg_ieq(kv->key.data, kv->key.len, (const uint8_t *)"host", 4)) has_host = true;
            sagada_req_add_header(req_h,
                                  (sagada_bytes_t){ kv->key.data, kv->key.len },
                                  (sagada_bytes_t){ kv->val.data, kv->val.len });
        }
        if (!has_host && auth_p && auth_l > 0) {
            sagada_req_add_header(req_h,
                                  (sagada_bytes_t){ (const uint8_t *)"host", 4 },
                                  (sagada_bytes_t){ auth_p, auth_l });
        }
        if (stream_id_out) *stream_id_out = s->stream_id;
        return req_h;
    }
    return 0;
}

void sagada_h3_send_interim(uint64_t h3_h, int64_t stream_id, int64_t status_code,
                            sagada_bytes_t extra_headers_crlf) {
    if (!h3_h || stream_id < 0) return;
    sg_h3_conn_t *h3 = (sg_h3_conn_t *)(uintptr_t)h3_h;
    sg_buf_t fields, hblk, frame;
    sg_buf_init(&fields);
    sg_buf_init(&hblk);
    sg_buf_init(&frame);

    char sc[16];
    int slen = snprintf(sc, sizeof(sc), "%lld", (long long)status_code);
    sg_qpack_encode_field(&h3->qpack_enc, (const uint8_t *)":status", 7,
                          (const uint8_t *)sc, (int64_t)slen, false, 0, NULL, &fields, NULL);

    if (extra_headers_crlf.data && extra_headers_crlf.len > 0) {
        int64_t pos = 0;
        while (pos < extra_headers_crlf.len) {
            int64_t eol = pos;
            while (eol < extra_headers_crlf.len && extra_headers_crlf.data[eol] != '\n') eol++;
            int64_t lend = eol;
            if (lend > pos && extra_headers_crlf.data[lend - 1] == '\r') lend--;
            int64_t colon = -1;
            for (int64_t p = pos; p < lend; p++) {
                if (extra_headers_crlf.data[p] == ':') { colon = p; break; }
            }
            if (colon > pos) {
                int64_t vs = colon + 1;
                while (vs < lend && (extra_headers_crlf.data[vs] == ' ' || extra_headers_crlf.data[vs] == '\t')) vs++;
                sg_qpack_encode_field(&h3->qpack_enc,
                                      extra_headers_crlf.data + pos, colon - pos,
                                      extra_headers_crlf.data + vs, lend - vs,
                                      false, 0, NULL, &fields, NULL);
            }
            pos = eol + 1;
        }
    }

    sg_qpack_encode_prefix(&h3->qpack_enc, 0, 0, &hblk);
    sg_buf_append(&hblk, fields.data, fields.len);
    sg_h3_write_frame(&frame, SG_H3_FRAME_HEADERS, hblk.data, hblk.len);
    sagada_quic_stream_write(h3->quic_conn, stream_id, (sagada_bytes_t){ frame.data, frame.len }, false);

    sg_buf_free(&fields);
    sg_buf_free(&hblk);
    sg_buf_free(&frame);
}

void sagada_h3_send_response(uint64_t h3_h, int64_t stream_id, uint64_t resp_h, bool head_only) {
    if (!h3_h || stream_id < 0 || !resp_h) return;
    sg_h3_conn_t *h3 = (sg_h3_conn_t *)(uintptr_t)h3_h;
    sg_buf_t fields, hblk, wire;
    sg_buf_init(&fields);
    sg_buf_init(&hblk);
    sg_buf_init(&wire);

    int64_t status = sagada_resp_status(resp_h);
    char sc[16];
    int slen = snprintf(sc, sizeof(sc), "%lld", (long long)status);
    sg_qpack_encode_field(&h3->qpack_enc, (const uint8_t *)":status", 7,
                          (const uint8_t *)sc, (int64_t)slen, false, 0, NULL, &fields, NULL);

    bool has_cl = false;
    int64_t hc = sagada_resp_header_count(resp_h);
    for (int64_t i = 0; i < hc; i++) {
        const uint8_t *hk = NULL, *hv = NULL;
        int64_t hkl = 0, hvl = 0;
        if (!sg_resp_get_header_at_raw(resp_h, i, &hk, &hkl, &hv, &hvl)) continue;
        if (sg_h3_is_forbidden_resp_hdr(hk, hkl)) continue;
        if (sg_ieq(hk, hkl, (const uint8_t *)"content-length", 14)) has_cl = true;
        sg_qpack_encode_field(&h3->qpack_enc, hk, hkl, hv, hvl, false, 0, NULL, &fields, NULL);
    }

    const uint8_t *body_p = NULL;
    int64_t body_l = 0;
    sg_resp_get_body_raw(resp_h, &body_p, &body_l);
    bool no_body = (status >= 100 && status < 200) || status == 204 || status == 304;
    if (!has_cl && !no_body) {
        char cl[32];
        int cln = snprintf(cl, sizeof(cl), "%lld", (long long)body_l);
        sg_qpack_encode_field(&h3->qpack_enc, (const uint8_t *)"content-length", 14,
                              (const uint8_t *)cl, (int64_t)cln, false, 0, NULL, &fields, NULL);
    }

    sg_qpack_encode_prefix(&h3->qpack_enc, 0, 0, &hblk);
    sg_buf_append(&hblk, fields.data, fields.len);
    sg_h3_write_frame(&wire, SG_H3_FRAME_HEADERS, hblk.data, hblk.len);
    if (!no_body && !head_only && body_l > 0) {
        sg_h3_write_frame(&wire, SG_H3_FRAME_DATA, body_p, body_l);
    }
    sagada_quic_stream_write(h3->quic_conn, stream_id, (sagada_bytes_t){ wire.data, wire.len }, true);

    sg_buf_free(&fields);
    sg_buf_free(&hblk);
    sg_buf_free(&wire);
}

/* ==========================================================================
 * HTTP/3 Client Request/Response FFI
 * ========================================================================== */

int64_t sagada_h3_client_send_request(uint64_t h3_h, sagada_bytes_t method,
                                      sagada_bytes_t path, sagada_bytes_t authority,
                                      sagada_bytes_t extra_headers_crlf, sagada_bytes_t body) {
    if (!h3_h) return -1;
    sg_h3_conn_t *h3 = (sg_h3_conn_t *)(uintptr_t)h3_h;
    sg_h3_ensure_ctrl_streams(h3);

    int64_t sid = sagada_quic_stream_open(h3->quic_conn, true);
    if (sid < 0) return -1;
    sg_h3_stream_t *st = sg_h3_get_stream(h3, sid);
    if (st) st->kind = SG_H3_ST_REQ;

    sg_buf_t fields, hblk, wire;
    sg_buf_init(&fields);
    sg_buf_init(&hblk);
    sg_buf_init(&wire);

    sg_qpack_encode_field(&h3->qpack_enc, (const uint8_t *)":method", 7, method.data, method.len, false, 0, NULL, &fields, NULL);
    sg_qpack_encode_field(&h3->qpack_enc, (const uint8_t *)":scheme", 7, (const uint8_t *)"https", 5, false, 0, NULL, &fields, NULL);
    sg_qpack_encode_field(&h3->qpack_enc, (const uint8_t *)":path", 5, path.data, path.len, false, 0, NULL, &fields, NULL);
    if (authority.data && authority.len > 0) {
        sg_qpack_encode_field(&h3->qpack_enc, (const uint8_t *)":authority", 10, authority.data, authority.len, false, 0, NULL, &fields, NULL);
    }
    if (extra_headers_crlf.data && extra_headers_crlf.len > 0) {
        int64_t pos = 0;
        while (pos < extra_headers_crlf.len) {
            int64_t eol = pos;
            while (eol < extra_headers_crlf.len && extra_headers_crlf.data[eol] != '\n') eol++;
            int64_t lend = eol;
            if (lend > pos && extra_headers_crlf.data[lend - 1] == '\r') lend--;
            int64_t colon = -1;
            for (int64_t p = pos; p < lend; p++) {
                if (extra_headers_crlf.data[p] == ':') { colon = p; break; }
            }
            if (colon > pos) {
                int64_t vs = colon + 1;
                while (vs < lend && (extra_headers_crlf.data[vs] == ' ' || extra_headers_crlf.data[vs] == '\t')) vs++;
                sg_qpack_encode_field(&h3->qpack_enc,
                                      extra_headers_crlf.data + pos, colon - pos,
                                      extra_headers_crlf.data + vs, lend - vs,
                                      false, 0, NULL, &fields, NULL);
            }
            pos = eol + 1;
        }
    }

    sg_qpack_encode_prefix(&h3->qpack_enc, 0, 0, &hblk);
    sg_buf_append(&hblk, fields.data, fields.len);
    sg_h3_write_frame(&wire, SG_H3_FRAME_HEADERS, hblk.data, hblk.len);
    if (body.data && body.len > 0) {
        sg_h3_write_frame(&wire, SG_H3_FRAME_DATA, body.data, body.len);
    }
    sagada_quic_stream_write(h3->quic_conn, sid, (sagada_bytes_t){ wire.data, wire.len }, true);

    sg_buf_free(&fields);
    sg_buf_free(&hblk);
    sg_buf_free(&wire);
    return sid;
}

int64_t sagada_h3_client_poll_response(uint64_t h3_h, int64_t stream_id,
                                       int64_t *status_out, int64_t *interim_status_out,
                                       gs_rref interim_hdrs_out, gs_rref hdrs_out, gs_rref body_out) {
    if (status_out)         *status_out = 0;
    if (interim_status_out) *interim_status_out = 0;
    if (!h3_h || stream_id < 0) return -1;
    sg_h3_conn_t *h3 = (sg_h3_conn_t *)(uintptr_t)h3_h;
    sg_h3_stream_t *st = sg_h3_find_stream(h3, stream_id);
    if (!st || !st->resp_done) return 0;
    if (status_out)         *status_out = st->resp_status;
    if (interim_status_out) *interim_status_out = st->interim_status;
    if (st->interim_hdrs_txt.len > 0) {
        sg_rref_append(interim_hdrs_out, st->interim_hdrs_txt.data, st->interim_hdrs_txt.len);
    }
    if (st->resp_hdrs_txt.len > 0) {
        sg_rref_append(hdrs_out, st->resp_hdrs_txt.data, st->resp_hdrs_txt.len);
    }
    if (st->body.len > 0) {
        sg_rref_append(body_out, st->body.data, st->body.len);
    }
    return 1;
}

/* ==========================================================================
 * WebTransport over HTTP/3 Public FFI
 * ========================================================================== */

int64_t sagada_wt_pop_session(uint64_t h3_h, gs_rref path_out) {
    if (!h3_h) return -1;
    sg_h3_conn_t *h3 = (sg_h3_conn_t *)(uintptr_t)h3_h;
    for (int64_t i = 0; i < h3->wt_len; i++) {
        sg_wt_session_t *ws = h3->wt_sessions[i];
        if (!ws->popped) {
            ws->popped = true;
            if (ws->path.len > 0) sg_rref_append(path_out, ws->path.data, ws->path.len);
            return ws->session_id;
        }
    }
    return -1;
}

void sagada_wt_accept(uint64_t h3_h, int64_t session_id) {
    if (!h3_h || session_id < 0) return;
    sg_h3_conn_t *h3 = (sg_h3_conn_t *)(uintptr_t)h3_h;
    sg_wt_session_t *ws = sg_h3_get_or_create_wt(h3, session_id);
    if (ws) ws->accepted = true;

    sg_buf_t fields, hblk, frame;
    sg_buf_init(&fields);
    sg_buf_init(&hblk);
    sg_buf_init(&frame);
    sg_qpack_encode_field(&h3->qpack_enc, (const uint8_t *)":status", 7, (const uint8_t *)"200", 3, false, 0, NULL, &fields, NULL);
    sg_qpack_encode_field(&h3->qpack_enc, (const uint8_t *)"sec-webtransport-http3-draft", 28,
                          (const uint8_t *)"draft02", 7, false, 0, NULL, &fields, NULL);
    sg_qpack_encode_prefix(&h3->qpack_enc, 0, 0, &hblk);
    sg_buf_append(&hblk, fields.data, fields.len);
    sg_h3_write_frame(&frame, SG_H3_FRAME_HEADERS, hblk.data, hblk.len);
    /* Keep CONNECT stream open (fin=false) for WebTransport capsules! */
    sagada_quic_stream_write(h3->quic_conn, session_id, (sagada_bytes_t){ frame.data, frame.len }, false);

    sg_buf_free(&fields);
    sg_buf_free(&hblk);
    sg_buf_free(&frame);
}

void sagada_wt_reject(uint64_t h3_h, int64_t session_id, int64_t status_code) {
    if (!h3_h || session_id < 0) return;
    uint64_t r = sagada_resp_create(status_code > 0 ? status_code : 403);
    sagada_h3_send_response(h3_h, session_id, r, true);
    sagada_resp_destroy(r);
}

int64_t sagada_wt_client_connect(uint64_t h3_h, sagada_bytes_t path, sagada_bytes_t authority) {
    if (!h3_h) return -1;
    sg_h3_conn_t *h3 = (sg_h3_conn_t *)(uintptr_t)h3_h;
    sg_h3_ensure_ctrl_streams(h3);

    int64_t sid = sagada_quic_stream_open(h3->quic_conn, true);
    if (sid < 0) return -1;
    sg_h3_stream_t *st = sg_h3_get_stream(h3, sid);
    if (st) {
        st->kind = SG_H3_ST_WT_CTRL;
        st->wt_session_id = sid;
    }
    sg_wt_session_t *ws = sg_h3_get_or_create_wt(h3, sid);
    if (ws) {
        ws->popped = true;
        if (path.data && path.len > 0) sg_buf_set(&ws->path, path.data, path.len);
        if (authority.data && authority.len > 0) sg_buf_set(&ws->authority, authority.data, authority.len);
    }

    sg_buf_t fields, hblk, frame;
    sg_buf_init(&fields);
    sg_buf_init(&hblk);
    sg_buf_init(&frame);
    sg_qpack_encode_field(&h3->qpack_enc, (const uint8_t *)":method", 7, (const uint8_t *)"CONNECT", 7, false, 0, NULL, &fields, NULL);
    sg_qpack_encode_field(&h3->qpack_enc, (const uint8_t *)":protocol", 9, (const uint8_t *)"webtransport", 12, false, 0, NULL, &fields, NULL);
    sg_qpack_encode_field(&h3->qpack_enc, (const uint8_t *)":scheme", 7, (const uint8_t *)"https", 5, false, 0, NULL, &fields, NULL);
    sg_qpack_encode_field(&h3->qpack_enc, (const uint8_t *)":path", 5, path.data, path.len, false, 0, NULL, &fields, NULL);
    if (authority.data && authority.len > 0) {
        sg_qpack_encode_field(&h3->qpack_enc, (const uint8_t *)":authority", 10, authority.data, authority.len, false, 0, NULL, &fields, NULL);
    }
    sg_qpack_encode_field(&h3->qpack_enc, (const uint8_t *)"sec-webtransport-http3-draft02", 30,
                          (const uint8_t *)"1", 1, false, 0, NULL, &fields, NULL);
    sg_qpack_encode_prefix(&h3->qpack_enc, 0, 0, &hblk);
    sg_buf_append(&hblk, fields.data, fields.len);
    sg_h3_write_frame(&frame, SG_H3_FRAME_HEADERS, hblk.data, hblk.len);
    sagada_quic_stream_write(h3->quic_conn, sid, (sagada_bytes_t){ frame.data, frame.len }, false);

    sg_buf_free(&fields);
    sg_buf_free(&hblk);
    sg_buf_free(&frame);
    return sid;
}

bool sagada_wt_is_established(uint64_t h3_h, int64_t session_id) {
    if (!h3_h) return false;
    sg_wt_session_t *ws = sg_h3_find_wt((sg_h3_conn_t *)(uintptr_t)h3_h, session_id);
    return ws ? ws->accepted : false;
}

int64_t sagada_wt_open_bi(uint64_t h3_h, int64_t session_id) {
    if (!h3_h || session_id < 0) return -1;
    sg_h3_conn_t *h3 = (sg_h3_conn_t *)(uintptr_t)h3_h;
    int64_t sid = sagada_quic_stream_open(h3->quic_conn, true);
    if (sid < 0) return -1;
    sg_h3_stream_t *st = sg_h3_get_stream(h3, sid);
    if (st) { st->kind = SG_H3_ST_WT_BI; st->wt_session_id = session_id; st->wt_header_parsed = true; }
    sg_buf_t hdr;
    sg_buf_init(&hdr);
    sg_quic_varint_encode(&hdr, SG_H3_BI_WT_SIGNAL);
    sg_quic_varint_encode(&hdr, (uint64_t)session_id);
    sagada_quic_stream_write(h3->quic_conn, sid, (sagada_bytes_t){ hdr.data, hdr.len }, false);
    sg_buf_free(&hdr);
    return sid;
}

int64_t sagada_wt_pop_bi(uint64_t h3_h, int64_t session_id) {
    if (!h3_h || session_id < 0) return -1;
    sg_wt_session_t *ws = sg_h3_find_wt((sg_h3_conn_t *)(uintptr_t)h3_h, session_id);
    return ws ? sg_wt_pop_sid(ws->bi_queue, &ws->bi_len) : -1;
}

int64_t sagada_wt_open_uni(uint64_t h3_h, int64_t session_id) {
    if (!h3_h || session_id < 0) return -1;
    sg_h3_conn_t *h3 = (sg_h3_conn_t *)(uintptr_t)h3_h;
    int64_t sid = sagada_quic_stream_open(h3->quic_conn, false);
    if (sid < 0) return -1;
    sg_h3_stream_t *st = sg_h3_get_stream(h3, sid);
    if (st) { st->kind = SG_H3_ST_UNI_WT; st->wt_session_id = session_id; st->wt_header_parsed = true; }
    sg_buf_t hdr;
    sg_buf_init(&hdr);
    sg_quic_varint_encode(&hdr, SG_H3_UNI_WT);
    sg_quic_varint_encode(&hdr, (uint64_t)session_id);
    sagada_quic_stream_write(h3->quic_conn, sid, (sagada_bytes_t){ hdr.data, hdr.len }, false);
    sg_buf_free(&hdr);
    return sid;
}

int64_t sagada_wt_pop_uni(uint64_t h3_h, int64_t session_id) {
    if (!h3_h || session_id < 0) return -1;
    sg_wt_session_t *ws = sg_h3_find_wt((sg_h3_conn_t *)(uintptr_t)h3_h, session_id);
    return ws ? sg_wt_pop_sid(ws->uni_queue, &ws->uni_len) : -1;
}

bool sagada_wt_send_datagram(uint64_t h3_h, int64_t session_id, sagada_bytes_t data) {
    if (!h3_h || session_id < 0) return false;
    sg_h3_conn_t *h3 = (sg_h3_conn_t *)(uintptr_t)h3_h;
    sg_buf_t dg;
    sg_buf_init(&dg);
    sg_quic_varint_encode(&dg, (uint64_t)(session_id / 4)); /* RFC 9297 Quarter Stream ID */
    if (data.data && data.len > 0) sg_buf_append(&dg, data.data, data.len);
    bool ok = sagada_quic_send_datagram(h3->quic_conn, (sagada_bytes_t){ dg.data, dg.len });
    sg_buf_free(&dg);
    return ok;
}

int64_t sagada_wt_pop_datagram(uint64_t h3_h, int64_t session_id, gs_rref out) {
    if (!h3_h || session_id < 0) return 0;
    sg_wt_session_t *ws = sg_h3_find_wt((sg_h3_conn_t *)(uintptr_t)h3_h, session_id);
    if (!ws || ws->dg_len <= 0) return 0;
    sg_wt_dgram_t d = ws->dg_queue[0];
    if (ws->dg_len > 1) {
        memmove(&ws->dg_queue[0], &ws->dg_queue[1], (size_t)(ws->dg_len - 1) * sizeof(sg_wt_dgram_t));
    }
    ws->dg_len--;
    int64_t n = d.payload.len;
    if (n > 0) sg_rref_append(out, d.payload.data, n);
    sg_buf_free(&d.payload);
    return n;
}

void sagada_wt_send_drain(uint64_t h3_h, int64_t session_id) {
    if (!h3_h || session_id < 0) return;
    sg_h3_conn_t *h3 = (sg_h3_conn_t *)(uintptr_t)h3_h;
    sg_buf_t cap, frame;
    sg_buf_init(&cap);
    sg_buf_init(&frame);
    sg_quic_varint_encode(&cap, SG_WT_CAPSULE_DRAIN);
    sg_quic_varint_encode(&cap, 0);
    sg_h3_write_frame(&frame, SG_H3_FRAME_DATA, cap.data, cap.len);
    sagada_quic_stream_write(h3->quic_conn, session_id, (sagada_bytes_t){ frame.data, frame.len }, false);
    sg_buf_free(&cap);
    sg_buf_free(&frame);
}

void sagada_wt_send_close(uint64_t h3_h, int64_t session_id, int64_t err_code, sagada_bytes_t reason) {
    if (!h3_h || session_id < 0) return;
    sg_h3_conn_t *h3 = (sg_h3_conn_t *)(uintptr_t)h3_h;
    sg_wt_session_t *ws = sg_h3_find_wt(h3, session_id);
    if (ws) {
        ws->closed = true;
        ws->close_err = err_code;
        if (reason.data && reason.len > 0) sg_buf_set(&ws->close_reason, reason.data, reason.len);
    }
    sg_buf_t cap, frame;
    sg_buf_init(&cap);
    sg_buf_init(&frame);
    uint32_t c32 = (uint32_t)(err_code >= 0 ? err_code : 0);
    uint8_t eb[4] = {
        (uint8_t)((c32 >> 24) & 0xffu), (uint8_t)((c32 >> 16) & 0xffu),
        (uint8_t)((c32 >> 8) & 0xffu),  (uint8_t)(c32 & 0xffu)
    };
    sg_quic_varint_encode(&cap, SG_WT_CAPSULE_CLOSE);
    sg_quic_varint_encode(&cap, (uint64_t)(4 + (reason.data && reason.len > 0 ? reason.len : 0)));
    sg_buf_append(&cap, eb, 4);
    if (reason.data && reason.len > 0) sg_buf_append(&cap, reason.data, reason.len);
    sg_h3_write_frame(&frame, SG_H3_FRAME_DATA, cap.data, cap.len);
    sagada_quic_stream_write(h3->quic_conn, session_id, (sagada_bytes_t){ frame.data, frame.len }, true);
    sg_buf_free(&cap);
    sg_buf_free(&frame);
}

bool sagada_wt_is_draining(uint64_t h3_h, int64_t session_id) {
    if (!h3_h) return false;
    sg_wt_session_t *ws = sg_h3_find_wt((sg_h3_conn_t *)(uintptr_t)h3_h, session_id);
    return ws ? ws->draining : false;
}

bool sagada_wt_is_closed(uint64_t h3_h, int64_t session_id, int64_t *err_out, gs_rref reason_out) {
    if (err_out) *err_out = 0;
    if (!h3_h) return true;
    sg_wt_session_t *ws = sg_h3_find_wt((sg_h3_conn_t *)(uintptr_t)h3_h, session_id);
    if (!ws) return true;
    if (err_out) *err_out = ws->close_err;
    if (ws->close_reason.len > 0) {
        sg_rref_append(reason_out, ws->close_reason.data, ws->close_reason.len);
    }
    return ws->closed;
}

uint64_t sagada_h3_conn_quic(uint64_t h3_h) {
    return h3_h ? ((sg_h3_conn_t *)(uintptr_t)h3_h)->quic_conn : 0;
}

int64_t sagada_wt_session_count(uint64_t h3_h) {
    return h3_h ? ((sg_h3_conn_t *)(uintptr_t)h3_h)->wt_len : 0;
}

int64_t sagada_wt_session_id_at(uint64_t h3_h, int64_t idx) {
    if (!h3_h) return -1;
    sg_h3_conn_t *h3 = (sg_h3_conn_t *)(uintptr_t)h3_h;
    if (idx < 0 || idx >= h3->wt_len) return -1;
    return h3->wt_sessions[idx]->session_id;
}

void sagada_wt_session_path(uint64_t h3_h, int64_t session_id, gs_rref path_out) {
    if (!h3_h || session_id < 0) return;
    sg_wt_session_t *ws = sg_h3_find_wt((sg_h3_conn_t *)(uintptr_t)h3_h, session_id);
    if (ws && ws->path.len > 0) sg_rref_append(path_out, ws->path.data, ws->path.len);
}

/* ==========================================================================
 * Multi-Connection HTTP/3 + WebTransport Server Endpoint Manager
 * (Pairs with baguio::UdpSocket in server.goose — zero sockets inside C)
 * ========================================================================== */

typedef struct {
    uint64_t quic_conn;
    uint64_t h3_conn;
} sg_h3_srv_entry_t;

typedef struct {
    uint64_t           quic_ep;
    sg_h3_srv_entry_t *entries;
    int64_t            len;
    int64_t            cap;
} sg_h3_server_t;

static uint64_t sg_h3_srv_ensure_conn(sg_h3_server_t *srv, uint64_t qc) {
    if (!srv || !qc) return 0;
    for (int64_t i = 0; i < srv->len; i++) {
        if (srv->entries[i].quic_conn == qc) {
            if (!srv->entries[i].h3_conn && sagada_quic_conn_is_established(qc)) {
                srv->entries[i].h3_conn = sagada_h3_conn_create(qc, true);
            }
            if (srv->entries[i].h3_conn) {
                sagada_h3_conn_poll(srv->entries[i].h3_conn);
            }
            return srv->entries[i].h3_conn;
        }
    }
    if (srv->len == srv->cap) {
        int64_t ncap = srv->cap > 0 ? srv->cap * 2 : 16;
        sg_h3_srv_entry_t *np = (sg_h3_srv_entry_t *)realloc(
            srv->entries, (size_t)ncap * sizeof(sg_h3_srv_entry_t));
        if (!np) return 0;
        srv->entries = np;
        srv->cap = ncap;
    }
    uint64_t h3 = sagada_quic_conn_is_established(qc) ? sagada_h3_conn_create(qc, true) : 0;
    srv->entries[srv->len].quic_conn = qc;
    srv->entries[srv->len].h3_conn   = h3;
    srv->len++;
    if (h3) sagada_h3_conn_poll(h3);
    return h3;
}

uint64_t sagada_h3_server_create(uint64_t tls_ctx_h) {
    uint64_t ep = sagada_quic_endpoint_create(tls_ctx_h);
    if (!ep) return 0;
    sg_h3_server_t *srv = (sg_h3_server_t *)calloc(1, sizeof(sg_h3_server_t));
    if (!srv) {
        sagada_quic_endpoint_destroy(ep);
        return 0;
    }
    srv->quic_ep = ep;
    return (uint64_t)(uintptr_t)srv;
}

void sagada_h3_server_destroy(uint64_t srv_h) {
    if (!srv_h) return;
    sg_h3_server_t *srv = (sg_h3_server_t *)(uintptr_t)srv_h;
    for (int64_t i = 0; i < srv->len; i++) {
        if (srv->entries[i].h3_conn) sagada_h3_conn_destroy(srv->entries[i].h3_conn);
    }
    free(srv->entries);
    sagada_quic_endpoint_destroy(srv->quic_ep);
    free(srv);
}

uint64_t sagada_h3_server_feed_udp(uint64_t srv_h, sagada_bytes_t dgram,
                                   sagada_bytes_t peer_addr, int64_t peer_port) {
    if (!srv_h) return 0;
    sg_h3_server_t *srv = (sg_h3_server_t *)(uintptr_t)srv_h;
    uint64_t qc = sagada_quic_endpoint_feed_udp(srv->quic_ep, dgram, peer_addr, peer_port);
    if (!qc) return 0;
    return sg_h3_srv_ensure_conn(srv, qc);
}

int64_t sagada_h3_server_pop_tx(uint64_t srv_h, gs_rref pkt_out,
                                gs_rref peer_addr_out, int64_t *peer_port_out) {
    if (!srv_h) return 0;
    sg_h3_server_t *srv = (sg_h3_server_t *)(uintptr_t)srv_h;
    return sagada_quic_endpoint_pop_tx(srv->quic_ep, pkt_out, peer_addr_out, peer_port_out);
}

void sagada_h3_server_on_timeout(uint64_t srv_h) {
    if (!srv_h) return;
    sg_h3_server_t *srv = (sg_h3_server_t *)(uintptr_t)srv_h;
    sagada_quic_endpoint_on_timeout(srv->quic_ep);
    int64_t cc = sagada_quic_endpoint_conn_count(srv->quic_ep);
    for (int64_t i = 0; i < cc; i++) {
        uint64_t qc = sagada_quic_endpoint_conn_at(srv->quic_ep, i);
        sg_h3_srv_ensure_conn(srv, qc);
    }
}

uint64_t sagada_h3_server_pop_request(uint64_t srv_h, uint64_t *h3_conn_out, int64_t *stream_id_out) {
    if (h3_conn_out)   *h3_conn_out   = 0;
    if (stream_id_out) *stream_id_out = -1;
    if (!srv_h) return 0;
    sg_h3_server_t *srv = (sg_h3_server_t *)(uintptr_t)srv_h;
    for (int64_t i = 0; i < srv->len; i++) {
        uint64_t qc = srv->entries[i].quic_conn;
        uint64_t h3 = srv->entries[i].h3_conn;
        if (!h3 && sagada_quic_conn_is_established(qc)) {
            h3 = sagada_h3_conn_create(qc, true);
            srv->entries[i].h3_conn = h3;
        }
        if (!h3) continue;
        sagada_h3_conn_poll(h3);
        int64_t sid = -1;
        uint64_t req = sagada_h3_pop_ready_request(h3, &sid);
        if (req != 0) {
            if (h3_conn_out)   *h3_conn_out   = h3;
            if (stream_id_out) *stream_id_out = sid;
            return req;
        }
    }
    return 0;
}

int64_t sagada_h3_server_conn_count(uint64_t srv_h) {
    return srv_h ? ((sg_h3_server_t *)(uintptr_t)srv_h)->len : 0;
}

uint64_t sagada_h3_server_h3_at(uint64_t srv_h, int64_t idx) {
    if (!srv_h) return 0;
    sg_h3_server_t *srv = (sg_h3_server_t *)(uintptr_t)srv_h;
    if (idx < 0 || idx >= srv->len) return 0;
    if (!srv->entries[idx].h3_conn && sagada_quic_conn_is_established(srv->entries[idx].quic_conn)) {
        srv->entries[idx].h3_conn = sagada_h3_conn_create(srv->entries[idx].quic_conn, true);
    }
    return srv->entries[idx].h3_conn;
}

uint64_t sagada_h3_server_quic_at(uint64_t srv_h, int64_t idx) {
    if (!srv_h) return 0;
    sg_h3_server_t *srv = (sg_h3_server_t *)(uintptr_t)srv_h;
    if (idx < 0 || idx >= srv->len) return 0;
    return srv->entries[idx].quic_conn;
}
