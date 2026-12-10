/* sagada_h2.c — Self-contained C11 HTTP/2 (RFC 9113) & HPACK (RFC 7541) engine.
 *
 * Implements:
 *   - Complete RFC 7541 HPACK static table (61 entries), dynamic table (FIFO + eviction
 *     + size updates), prefix integer codec, and full RFC 7541 Appendix B Huffman codec.
 *   - Complete RFC 9113 HTTP/2 framing (DATA, HEADERS, PRIORITY, RST_STREAM, SETTINGS,
 *     PUSH_PROMISE, PING, GOAWAY, WINDOW_UPDATE, CONTINUATION), PADDED/PRIORITY flags,
 *     connection & per-stream flow-control windows with automatic WINDOW_UPDATE and
 *     send-window backpressure buffering.
 *   - Interim 1xx HEADERS frames (e.g., 104 Upload Resumption Supported for RUFH over HTTP/2).
 *   - Direct bridge into sagada::Request / sagada::Response so Router, extractors,
 *     middleware layers, compression, cookies, and RUFH work seamlessly over h2 & h2c.
 */

#include "sagada_internal.h"

/* ==========================================================================
 * RFC 7541 Appendix A — HPACK Static Table (1-indexed: 1..61)
 * ========================================================================== */

typedef struct {
    const char *name;
    const char *value;
} sg_hpack_static_t;

static const sg_hpack_static_t SG_HPACK_STATIC[62] = {
    { "", "" }, /* 0 unused */
    { ":authority", "" },
    { ":method", "GET" },
    { ":method", "POST" },
    { ":path", "/" },
    { ":path", "/index.html" },
    { ":scheme", "http" },
    { ":scheme", "https" },
    { ":status", "200" },
    { ":status", "204" },
    { ":status", "206" },
    { ":status", "304" },
    { ":status", "400" },
    { ":status", "404" },
    { ":status", "500" },
    { "accept-charset", "" },
    { "accept-encoding", "gzip, deflate" },
    { "accept-language", "" },
    { "accept-ranges", "" },
    { "accept", "" },
    { "access-control-allow-origin", "" },
    { "age", "" },
    { "allow", "" },
    { "authorization", "" },
    { "cache-control", "" },
    { "content-disposition", "" },
    { "content-encoding", "" },
    { "content-language", "" },
    { "content-length", "" },
    { "content-location", "" },
    { "content-range", "" },
    { "content-type", "" },
    { "cookie", "" },
    { "date", "" },
    { "etag", "" },
    { "expect", "" },
    { "expires", "" },
    { "from", "" },
    { "host", "" },
    { "if-match", "" },
    { "if-modified-since", "" },
    { "if-none-match", "" },
    { "if-range", "" },
    { "if-unmodified-since", "" },
    { "last-modified", "" },
    { "link", "" },
    { "location", "" },
    { "max-forwards", "" },
    { "proxy-authenticate", "" },
    { "proxy-authorization", "" },
    { "range", "" },
    { "referer", "" },
    { "refresh", "" },
    { "retry-after", "" },
    { "server", "" },
    { "set-cookie", "" },
    { "strict-transport-security", "" },
    { "transfer-encoding", "" },
    { "user-agent", "" },
    { "vary", "" },
    { "via", "" },
    { "www-authenticate", "" }
};

/* ==========================================================================
 * RFC 7541 Appendix B — Canonical HPACK Huffman Code Table (0..255 + EOS 256)
 * ========================================================================== */

typedef struct {
    uint32_t code;
    uint8_t  nbits;
} sg_hpack_huff_sym_t;

static const sg_hpack_huff_sym_t SG_HPACK_HUFF[257] = {
    {0x1ff8u,13},{0x7fffd8u,23},{0xfffffe2u,28},{0xfffffe3u,28},{0xfffffe4u,28},{0xfffffe5u,28},{0xfffffe6u,28},{0xfffffe7u,28},
    {0xfffffe8u,28},{0xffffeau,24},{0x3ffffffcu,30},{0xfffffe9u,28},{0xfffffeau,28},{0x3ffffffdu,30},{0xfffffebu,28},{0xfffffecu,28},
    {0xfffffedu,28},{0xfffffeeu,28},{0xfffffefu,28},{0xffffff0u,28},{0xffffff1u,28},{0xffffff2u,28},{0x3ffffffeu,30},{0xffffff3u,28},
    {0xffffff4u,28},{0xffffff5u,28},{0xffffff6u,28},{0xffffff7u,28},{0xffffff8u,28},{0xffffff9u,28},{0xffffffau,28},{0xffffffbu,28},
    {0x14u,6},{0x3f8u,10},{0x3f9u,10},{0xffau,12},{0x1ff9u,13},{0x15u,6},{0xf8u,8},{0x7fau,11},
    {0x3fau,10},{0x3fbu,10},{0xf9u,8},{0x7fbu,11},{0xfau,8},{0x16u,6},{0x17u,6},{0x18u,6},
    {0x0u,5},{0x1u,5},{0x2u,5},{0x19u,6},{0x1au,6},{0x1bu,6},{0x1cu,6},{0x1du,6},
    {0x1eu,6},{0x1fu,6},{0x5cu,7},{0xfbu,8},{0x7ffcu,15},{0x20u,6},{0xffbu,12},{0x3fcu,10},
    {0x1ffau,13},{0x21u,6},{0x5du,7},{0x5eu,7},{0x5fu,7},{0x60u,7},{0x61u,7},{0x62u,7},
    {0x63u,7},{0x64u,7},{0x65u,7},{0x66u,7},{0x67u,7},{0x68u,7},{0x69u,7},{0x6au,7},
    {0x6bu,7},{0x6cu,7},{0x6du,7},{0x6eu,7},{0x6fu,7},{0x70u,7},{0x71u,7},{0x72u,7},
    {0xfcu,8},{0x73u,7},{0xfdu,8},{0x1ffbu,13},{0x7fff0u,19},{0x1ffcu,13},{0x3ffcu,14},{0x22u,6},
    {0x7ffdu,15},{0x3u,5},{0x23u,6},{0x4u,5},{0x24u,6},{0x5u,5},{0x25u,6},{0x26u,6},
    {0x27u,6},{0x6u,5},{0x74u,7},{0x75u,7},{0x28u,6},{0x29u,6},{0x2au,6},{0x7u,5},
    {0x2bu,6},{0x76u,7},{0x2cu,6},{0x8u,5},{0x9u,5},{0x2du,6},{0x77u,7},{0x78u,7},
    {0x79u,7},{0x7au,7},{0x7bu,7},{0x7ffeu,15},{0x7fcu,11},{0x3ffdu,14},{0x1ffdu,13},{0xffffffcu,28},
    {0xfffe6u,20},{0x3fffd2u,22},{0xfffe7u,20},{0xfffe8u,20},{0x3fffd3u,22},{0x3fffd4u,22},{0x3fffd5u,22},{0x7fffd9u,23},
    {0x3fffd6u,22},{0x7fffdau,23},{0x7fffdbu,23},{0x7fffdcu,23},{0x7fffddu,23},{0x7fffdeu,23},{0xffffebu,24},{0x7fffdfu,23},
    {0xffffecu,24},{0xffffedu,24},{0x3fffd7u,22},{0x7fffe0u,23},{0xffffeeu,24},{0x7fffe1u,23},{0x7fffe2u,23},{0x7fffe3u,23},
    {0x7fffe4u,23},{0x1fffdcu,21},{0x3fffd8u,22},{0x7fffe5u,23},{0x3fffd9u,22},{0x7fffe6u,23},{0x7fffe7u,23},{0xffffefu,24},
    {0x3fffdau,22},{0x1fffddu,21},{0xfffe9u,20},{0x3fffdbu,22},{0x3fffdcu,22},{0x7fffe8u,23},{0x7fffe9u,23},{0x1fffdeu,21},
    {0x7fffeau,23},{0x3fffddu,22},{0x3fffdeu,22},{0xfffff0u,24},{0x1fffdfu,21},{0x3fffdfu,22},{0x7fffebu,23},{0x7fffecu,23},
    {0x1fffe0u,21},{0x1fffe1u,21},{0x3fffe0u,22},{0x1fffe2u,21},{0x7fffedu,23},{0x3fffe1u,22},{0x7fffeeu,23},{0x7fffefu,23},
    {0xfffeau,20},{0x3fffe2u,22},{0x3fffe3u,22},{0x3fffe4u,22},{0x7ffff0u,23},{0x3fffe5u,22},{0x3fffe6u,22},{0x7ffff1u,23},
    {0x3ffffe0u,26},{0x3ffffe1u,26},{0xfffebu,20},{0x7fff1u,19},{0x3fffe7u,22},{0x7ffff2u,23},{0x3fffe8u,22},{0x1ffffecu,25},
    {0x3ffffe2u,26},{0x3ffffe3u,26},{0x3ffffe4u,26},{0x7ffffdeu,27},{0x7ffffdfu,27},{0x3ffffe5u,26},{0xfffff1u,24},{0x1ffffedu,25},
    {0x7fff2u,19},{0x1fffe3u,21},{0x3ffffe6u,26},{0x7ffffe0u,27},{0x7ffffe1u,27},{0x3ffffe7u,26},{0x7ffffe2u,27},{0xfffff2u,24},
    {0x1fffe4u,21},{0x1fffe5u,21},{0x3ffffe8u,26},{0x3ffffe9u,26},{0xffffffdu,28},{0x7ffffe3u,27},{0x7ffffe4u,27},{0x7ffffe5u,27},
    {0xfffecu,20},{0xfffff3u,24},{0xfffedu,20},{0x1fffe6u,21},{0x3fffe9u,22},{0x1fffe7u,21},{0x1fffe8u,21},{0x7ffff3u,23},
    {0x3fffeau,22},{0x3fffebu,22},{0x1ffffeeu,25},{0x1ffffefu,25},{0xfffff4u,24},{0xfffff5u,24},{0x3ffffeau,26},{0x7ffff4u,23},
    {0x3ffffebu,26},{0x7ffffe6u,27},{0x3ffffecu,26},{0x3ffffedu,26},{0x7ffffe7u,27},{0x7ffffe8u,27},{0x7ffffe9u,27},{0x7ffffeau,27},
    {0x7ffffebu,27},{0xffffffeu,28},{0x7ffffecu,27},{0x7ffffedu,27},{0x7ffffeeu,27},{0x7ffffefu,27},{0x7fffff0u,27},{0x3ffffeeu,26},
    {0x3fffffffu,30} /* 256: EOS */
};

/* Binary trie for O(bit) RFC 7541 Huffman decoding (built once via pthread_once / atomic guard) */
typedef struct {
    int16_t child[2];
    int16_t sym; /* >= 0 if leaf, -1 if internal */
} sg_huff_node_t;

static sg_huff_node_t g_huff_trie[520];
static int            g_huff_nodes = 0;
static atomic_int     g_huff_ready = 0;

static void sg_huff_trie_init(void) {
    if (atomic_load_explicit(&g_huff_ready, memory_order_acquire) == 2) return;
    int expected = 0;
    if (atomic_compare_exchange_strong(&g_huff_ready, &expected, 1)) {
        g_huff_nodes = 1;
        g_huff_trie[0].child[0] = -1;
        g_huff_trie[0].child[1] = -1;
        g_huff_trie[0].sym      = -1;
        for (int sym = 0; sym < 257; sym++) {
            uint32_t code = SG_HPACK_HUFF[sym].code;
            int nbits     = SG_HPACK_HUFF[sym].nbits;
            int cur       = 0;
            for (int b = nbits - 1; b >= 0; b--) {
                int bit = (int)((code >> b) & 1u);
                int nxt = g_huff_trie[cur].child[bit];
                if (nxt < 0) {
                    nxt = g_huff_nodes++;
                    g_huff_trie[nxt].child[0] = -1;
                    g_huff_trie[nxt].child[1] = -1;
                    g_huff_trie[nxt].sym      = -1;
                    g_huff_trie[cur].child[bit] = (int16_t)nxt;
                }
                cur = nxt;
            }
            g_huff_trie[cur].sym = (int16_t)sym;
        }
        atomic_store_explicit(&g_huff_ready, 2, memory_order_release);
    } else {
        while (atomic_load_explicit(&g_huff_ready, memory_order_acquire) != 2) {
            /* spin briefly during one-time init */
        }
    }
}

static int64_t sg_hpack_huff_encoded_len(const uint8_t *src, int64_t len) {
    uint64_t bits = 0;
    for (int64_t i = 0; i < len; i++) {
        bits += SG_HPACK_HUFF[src[i]].nbits;
    }
    return (int64_t)((bits + 7ULL) / 8ULL);
}

static void sg_hpack_huff_encode(const uint8_t *src, int64_t len, sg_buf_t *out) {
    uint64_t acc = 0;
    int nbits = 0;
    for (int64_t i = 0; i < len; i++) {
        sg_hpack_huff_sym_t s = SG_HPACK_HUFF[src[i]];
        acc = (acc << s.nbits) | s.code;
        nbits += s.nbits;
        while (nbits >= 8) {
            nbits -= 8;
            sg_buf_append_u8(out, (uint8_t)((acc >> nbits) & 0xffu));
        }
    }
    if (nbits > 0) {
        /* Pad with 1-bits (prefix of EOS) per RFC 7541 §5.2 */
        uint8_t pad = (uint8_t)(((acc << (8 - nbits)) | ((1u << (8 - nbits)) - 1u)) & 0xffu);
        sg_buf_append_u8(out, pad);
    }
}

static bool sg_hpack_huff_decode(const uint8_t *src, int64_t len, sg_buf_t *out) {
    sg_huff_trie_init();
    int cur = 0;
    int cur_bits = 0;
    for (int64_t i = 0; i < len; i++) {
        uint8_t byte = src[i];
        for (int b = 7; b >= 0; b--) {
            int bit = (byte >> b) & 1;
            int nxt = g_huff_trie[cur].child[bit];
            if (nxt < 0) return false;
            cur = nxt;
            cur_bits++;
            if (g_huff_trie[cur].sym >= 0) {
                if (g_huff_trie[cur].sym == 256) return false; /* EOS forbidden in string */
                sg_buf_append_u8(out, (uint8_t)g_huff_trie[cur].sym);
                cur = 0;
                cur_bits = 0;
            }
        }
    }
    /* RFC 7541 §5.2: trailing padding must be <= 7 bits and strictly all-1s (prefix of EOS) */
    if (cur_bits > 7) return false;
    if (cur != 0) {
        /* Verify path from root to `cur` was all 1-bits by walking 1-edges from root */
        int check = 0;
        for (int k = 0; k < cur_bits; k++) {
            check = g_huff_trie[check].child[1];
            if (check < 0) return false;
        }
        if (check != cur) return false;
    }
    return true;
}

/* ==========================================================================
 * HPACK Dynamic Table & Block Encoder/Decoder (RFC 7541)
 * ========================================================================== */

typedef struct {
    sg_kv_t *dyn;
    int64_t  dyn_len;
    int64_t  dyn_cap;
    int64_t  dyn_bytes;
    int64_t  max_dyn_bytes;
} sg_hpack_t;

static void sg_hpack_init(sg_hpack_t *hp, int64_t max_bytes) {
    memset(hp, 0, sizeof(*hp));
    hp->max_dyn_bytes = max_bytes >= 0 ? max_bytes : 4096;
}

static void sg_hpack_free(sg_hpack_t *hp) {
    for (int64_t i = 0; i < hp->dyn_len; i++) {
        sg_buf_free(&hp->dyn[i].key);
        sg_buf_free(&hp->dyn[i].val);
    }
    free(hp->dyn);
    memset(hp, 0, sizeof(*hp));
}

static void sg_hpack_evict(sg_hpack_t *hp, int64_t target_bytes) {
    int64_t drop = 0;
    while (drop < hp->dyn_len && hp->dyn_bytes > target_bytes) {
        int64_t entry_sz = hp->dyn[drop].key.len + hp->dyn[drop].val.len + 32;
        sg_buf_free(&hp->dyn[drop].key);
        sg_buf_free(&hp->dyn[drop].val);
        hp->dyn_bytes -= entry_sz;
        drop++;
    }
    if (drop > 0) {
        int64_t rem = hp->dyn_len - drop;
        if (rem > 0) {
            memmove(hp->dyn, hp->dyn + drop, (size_t)rem * sizeof(sg_kv_t));
        }
        hp->dyn_len = rem;
    }
}

static void sg_hpack_set_max_size(sg_hpack_t *hp, int64_t new_max) {
    hp->max_dyn_bytes = new_max >= 0 ? new_max : 0;
    sg_hpack_evict(hp, hp->max_dyn_bytes);
}

static void sg_hpack_insert(sg_hpack_t *hp, const uint8_t *k, int64_t klen,
                            const uint8_t *v, int64_t vlen) {
    int64_t entry_sz = klen + vlen + 32;
    if (entry_sz > hp->max_dyn_bytes) {
        sg_hpack_evict(hp, 0);
        return;
    }
    sg_hpack_evict(hp, hp->max_dyn_bytes - entry_sz);
    if (hp->dyn_len == hp->dyn_cap) {
        int64_t nc = hp->dyn_cap > 0 ? hp->dyn_cap * 2 : 16;
        sg_kv_t *p = (sg_kv_t *)realloc(hp->dyn, (size_t)nc * sizeof(sg_kv_t));
        if (!p) return;
        hp->dyn = p;
        hp->dyn_cap = nc;
    }
    sg_kv_t *it = &hp->dyn[hp->dyn_len];
    sg_buf_init(&it->key);
    sg_buf_init(&it->val);
    sg_buf_append(&it->key, k, klen);
    sg_buf_append(&it->val, v, vlen);
    hp->dyn_len++;
    hp->dyn_bytes += entry_sz;
}

static bool sg_hpack_get(const sg_hpack_t *hp, int64_t idx,
                         const uint8_t **k_out, int64_t *klen_out,
                         const uint8_t **v_out, int64_t *vlen_out) {
    if (idx <= 0) return false;
    if (idx <= 61) {
        *k_out    = (const uint8_t *)SG_HPACK_STATIC[idx].name;
        *klen_out = (int64_t)strlen(SG_HPACK_STATIC[idx].name);
        *v_out    = (const uint8_t *)SG_HPACK_STATIC[idx].value;
        *vlen_out = (int64_t)strlen(SG_HPACK_STATIC[idx].value);
        return true;
    }
    int64_t di = idx - 62;
    if (di >= hp->dyn_len) return false;
    const sg_kv_t *it = &hp->dyn[hp->dyn_len - 1 - di];
    *k_out    = it->key.data ? it->key.data : (const uint8_t *)"";
    *klen_out = it->key.len;
    *v_out    = it->val.data ? it->val.data : (const uint8_t *)"";
    *vlen_out = it->val.len;
    return true;
}

static void sg_hpack_enc_int(sg_buf_t *out, uint8_t prefix_mask, int prefix_bits, uint64_t val) {
    uint64_t max_p = (1ULL << prefix_bits) - 1ULL;
    if (val < max_p) {
        sg_buf_append_u8(out, (uint8_t)(prefix_mask | (uint8_t)val));
        return;
    }
    sg_buf_append_u8(out, (uint8_t)(prefix_mask | (uint8_t)max_p));
    val -= max_p;
    while (val >= 128ULL) {
        sg_buf_append_u8(out, (uint8_t)((val & 0x7fu) | 0x80u));
        val >>= 7;
    }
    sg_buf_append_u8(out, (uint8_t)val);
}

static bool sg_hpack_dec_int(const uint8_t *buf, int64_t len, int64_t *pos,
                             int prefix_bits, uint64_t *val_out) {
    if (*pos >= len) return false;
    uint64_t max_p = (1ULL << prefix_bits) - 1ULL;
    uint64_t v = (uint64_t)(buf[*pos] & max_p);
    (*pos)++;
    if (v < max_p) {
        *val_out = v;
        return true;
    }
    unsigned int m = 0;
    for (;;) {
        if (*pos >= len || m > 28) return false;
        uint8_t b = buf[(*pos)++];
        v += ((uint64_t)(b & 0x7fu)) << m;
        if ((b & 0x80u) == 0) break;
        m += 7;
    }
    *val_out = v;
    return true;
}

static void sg_hpack_enc_str(sg_buf_t *out, const uint8_t *s, int64_t len, bool allow_huff) {
    if (allow_huff && len > 0) {
        int64_t hlen = sg_hpack_huff_encoded_len(s, len);
        if (hlen < len) {
            sg_hpack_enc_int(out, 0x80u, 7, (uint64_t)hlen);
            sg_hpack_huff_encode(s, len, out);
            return;
        }
    }
    sg_hpack_enc_int(out, 0x00u, 7, (uint64_t)(len > 0 ? len : 0));
    if (s && len > 0) sg_buf_append(out, s, len);
}

static bool sg_hpack_dec_str(const uint8_t *buf, int64_t len, int64_t *pos, sg_buf_t *out) {
    sg_buf_clear(out);
    if (*pos >= len) return false;
    bool huff = (buf[*pos] & 0x80u) != 0;
    uint64_t slen = 0;
    if (!sg_hpack_dec_int(buf, len, pos, 7, &slen)) return false;
    if (slen > (uint64_t)(len - *pos)) return false;
    const uint8_t *raw = buf + *pos;
    *pos += (int64_t)slen;
    if (huff) {
        return sg_hpack_huff_decode(raw, (int64_t)slen, out);
    }
    if (slen > 0) sg_buf_append(out, raw, (int64_t)slen);
    return true;
}

static void sg_hpack_encode_kv(sg_hpack_t *hp,
                               const uint8_t *k, int64_t klen,
                               const uint8_t *v, int64_t vlen,
                               bool allow_index, sg_buf_t *out) {
    /* Lowercase header name per RFC 9113 §8.2 */
    sg_buf_t lk;
    sg_buf_init(&lk);
    for (int64_t i = 0; i < klen; i++) sg_buf_append_u8(&lk, sg_tolower(k[i]));
    const uint8_t *kn = lk.data ? lk.data : (const uint8_t *)"";

    int64_t exact_idx = 0;
    int64_t name_idx  = 0;

    for (int64_t i = 1; i <= 61; i++) {
        const char *sn = SG_HPACK_STATIC[i].name;
        int64_t snl = (int64_t)strlen(sn);
        if (sg_eq(kn, klen, (const uint8_t *)sn, snl)) {
            if (name_idx == 0) name_idx = i;
            const char *sv = SG_HPACK_STATIC[i].value;
            int64_t svl = (int64_t)strlen(sv);
            if (sg_eq(v, vlen, (const uint8_t *)sv, svl)) {
                exact_idx = i;
                break;
            }
        }
    }
    if (exact_idx == 0) {
        for (int64_t d = 0; d < hp->dyn_len; d++) {
            const sg_kv_t *it = &hp->dyn[hp->dyn_len - 1 - d];
            if (sg_eq(kn, klen, it->key.data, it->key.len)) {
                if (name_idx == 0) name_idx = 62 + d;
                if (sg_eq(v, vlen, it->val.data, it->val.len)) {
                    exact_idx = 62 + d;
                    break;
                }
            }
        }
    }

    if (exact_idx > 0) {
        sg_hpack_enc_int(out, 0x80u, 7, (uint64_t)exact_idx);
        sg_buf_free(&lk);
        return;
    }

    if (allow_index && (klen + vlen + 32) <= hp->max_dyn_bytes) {
        if (name_idx > 0) {
            sg_hpack_enc_int(out, 0x40u, 6, (uint64_t)name_idx);
        } else {
            sg_buf_append_u8(out, 0x40u);
            sg_hpack_enc_str(out, kn, klen, true);
        }
        sg_hpack_enc_str(out, v, vlen, true);
        sg_hpack_insert(hp, kn, klen, v, vlen);
    } else {
        if (name_idx > 0) {
            sg_hpack_enc_int(out, 0x00u, 4, (uint64_t)name_idx);
        } else {
            sg_buf_append_u8(out, 0x00u);
            sg_hpack_enc_str(out, kn, klen, true);
        }
        sg_hpack_enc_str(out, v, vlen, true);
    }
    sg_buf_free(&lk);
}

static bool sg_hpack_decode_block(sg_hpack_t *hp, const uint8_t *buf, int64_t len, sg_kv_list_t *out) {
    int64_t pos = 0;
    sg_buf_t kb, vb;
    sg_buf_init(&kb);
    sg_buf_init(&vb);

    bool ok = true;
    while (pos < len) {
        uint8_t b = buf[pos];
        if (b & 0x80u) {
            /* Indexed Header Field (RFC 7541 §6.1) */
            uint64_t idx = 0;
            if (!sg_hpack_dec_int(buf, len, &pos, 7, &idx) || idx == 0) { ok = false; break; }
            const uint8_t *k = NULL, *v = NULL;
            int64_t klen = 0, vlen = 0;
            if (!sg_hpack_get(hp, (int64_t)idx, &k, &klen, &v, &vlen)) { ok = false; break; }
            sg_kv_list_push(out, k, klen, v, vlen);
        } else if (b & 0x40u) {
            /* Literal Header Field with Incremental Indexing (§6.2.1) */
            uint64_t idx = 0;
            if (!sg_hpack_dec_int(buf, len, &pos, 6, &idx)) { ok = false; break; }
            sg_buf_clear(&kb);
            if (idx > 0) {
                const uint8_t *k = NULL, *v = NULL;
                int64_t klen = 0, vlen = 0;
                if (!sg_hpack_get(hp, (int64_t)idx, &k, &klen, &v, &vlen)) { ok = false; break; }
                sg_buf_append(&kb, k, klen);
            } else {
                if (!sg_hpack_dec_str(buf, len, &pos, &kb)) { ok = false; break; }
            }
            if (!sg_hpack_dec_str(buf, len, &pos, &vb)) { ok = false; break; }
            const uint8_t *kd = kb.data ? kb.data : (const uint8_t *)"";
            const uint8_t *vd = vb.data ? vb.data : (const uint8_t *)"";
            sg_kv_list_push(out, kd, kb.len, vd, vb.len);
            sg_hpack_insert(hp, kd, kb.len, vd, vb.len);
        } else if (b & 0x20u) {
            /* Dynamic Table Size Update (§6.3) */
            uint64_t nsz = 0;
            if (!sg_hpack_dec_int(buf, len, &pos, 5, &nsz) || nsz > 1048576ULL) { ok = false; break; }
            sg_hpack_set_max_size(hp, (int64_t)nsz);
        } else {
            /* Literal Header Field Without Indexing (§6.2.2) or Never Indexed (§6.2.3) */
            uint64_t idx = 0;
            if (!sg_hpack_dec_int(buf, len, &pos, 4, &idx)) { ok = false; break; }
            sg_buf_clear(&kb);
            if (idx > 0) {
                const uint8_t *k = NULL, *v = NULL;
                int64_t klen = 0, vlen = 0;
                if (!sg_hpack_get(hp, (int64_t)idx, &k, &klen, &v, &vlen)) { ok = false; break; }
                sg_buf_append(&kb, k, klen);
            } else {
                if (!sg_hpack_dec_str(buf, len, &pos, &kb)) { ok = false; break; }
            }
            if (!sg_hpack_dec_str(buf, len, &pos, &vb)) { ok = false; break; }
            const uint8_t *kd = kb.data ? kb.data : (const uint8_t *)"";
            const uint8_t *vd = vb.data ? vb.data : (const uint8_t *)"";
            sg_kv_list_push(out, kd, kb.len, vd, vb.len);
        }
    }

    sg_buf_free(&kb);
    sg_buf_free(&vb);
    return ok;
}

/* Standalone HPACK FFI (used by HTTP/2 test client & unit tests) */
uint64_t sagada_hpack_create(int64_t max_table_bytes) {
    sg_hpack_t *hp = (sg_hpack_t *)calloc(1, sizeof(sg_hpack_t));
    if (!hp) return 0;
    sg_hpack_init(hp, max_table_bytes);
    return (uint64_t)(uintptr_t)hp;
}

void sagada_hpack_destroy(uint64_t hp_h) {
    if (!hp_h) return;
    sg_hpack_t *hp = (sg_hpack_t *)(uintptr_t)hp_h;
    sg_hpack_free(hp);
    free(hp);
}

void sagada_hpack_encode_kv(uint64_t hp_h, sagada_bytes_t key, sagada_bytes_t val,
                            bool allow_index, gs_rref out) {
    if (!hp_h) return;
    sg_hpack_t *hp = (sg_hpack_t *)(uintptr_t)hp_h;
    sg_buf_t b;
    sg_buf_init(&b);
    sg_hpack_encode_kv(hp,
                       key.data ? key.data : (const uint8_t *)"", key.len,
                       val.data ? val.data : (const uint8_t *)"", val.len,
                       allow_index, &b);
    sg_rref_append(out, b.data, b.len);
    sg_buf_free(&b);
}

bool sagada_hpack_decode_to_text(uint64_t hp_h, sagada_bytes_t block, gs_rref out) {
    if (!hp_h) return false;
    sg_hpack_t *hp = (sg_hpack_t *)(uintptr_t)hp_h;
    sg_kv_list_t kvs;
    sg_kv_list_init(&kvs);
    bool ok = sg_hpack_decode_block(hp, block.data, block.len, &kvs);
    if (ok) {
        sg_buf_t b;
        sg_buf_init(&b);
        for (int64_t i = 0; i < kvs.len; i++) {
            sg_buf_append(&b, kvs.items[i].key.data, kvs.items[i].key.len);
            sg_buf_append(&b, ": ", 2);
            sg_buf_append(&b, kvs.items[i].val.data, kvs.items[i].val.len);
            sg_buf_append(&b, "\n", 1);
        }
        sg_rref_append(out, b.data, b.len);
        sg_buf_free(&b);
    }
    sg_kv_list_free(&kvs);
    return ok;
}

/* ==========================================================================
 * RFC 9113 HTTP/2 Connection & Multiplexed Stream Engine
 * ========================================================================== */

static const uint8_t SG_H2_PREFACE[25] = "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";

static inline uint32_t sg_be24(const uint8_t *p) {
    return ((uint32_t)p[0] << 16) | ((uint32_t)p[1] << 8) | (uint32_t)p[2];
}
static inline uint32_t sg_be32(const uint8_t *p) {
    return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) |
           ((uint32_t)p[2] << 8)  | (uint32_t)p[3];
}
static inline uint16_t sg_be16(const uint8_t *p) {
    return (uint16_t)(((uint16_t)p[0] << 8) | (uint16_t)p[1]);
}
static inline void sg_put_be24(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)((v >> 16) & 0xffu);
    p[1] = (uint8_t)((v >> 8)  & 0xffu);
    p[2] = (uint8_t)(v & 0xffu);
}
static inline void sg_put_be32(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)((v >> 24) & 0xffu);
    p[1] = (uint8_t)((v >> 16) & 0xffu);
    p[2] = (uint8_t)((v >> 8)  & 0xffu);
    p[3] = (uint8_t)(v & 0xffu);
}
static inline void sg_put_be16(uint8_t *p, uint16_t v) {
    p[0] = (uint8_t)((v >> 8) & 0xffu);
    p[1] = (uint8_t)(v & 0xffu);
}

static void sg_h2_write_frame(sg_buf_t *out, uint8_t ftype, uint8_t flags,
                              uint32_t stream_id, const uint8_t *payload, int64_t plen) {
    uint8_t hdr[9];
    sg_put_be24(hdr, (uint32_t)plen);
    hdr[3] = ftype;
    hdr[4] = flags;
    sg_put_be32(hdr + 5, stream_id & 0x7fffffffu);
    sg_buf_append(out, hdr, 9);
    if (payload && plen > 0) sg_buf_append(out, payload, plen);
}

typedef struct {
    uint32_t     id;
    sg_buf_t     header_block;
    sg_kv_list_t req_headers;
    sg_buf_t     req_body;
    sg_buf_t     pending_body;
    int64_t      pending_off;
    bool         pending_end_stream;
    int64_t      send_window;
    int64_t      recv_window;
    int64_t      recv_unacked;
    bool         headers_done;
    bool         end_stream_recv;
    bool         dispatched;
    bool         resp_sent;
    bool         reset;
} sg_h2_stream_t;

typedef struct {
    sg_hpack_t      hpack_dec;
    sg_hpack_t      hpack_enc;
    sg_buf_t        rx_buf;
    sg_buf_t        tx_buf;
    bool            preface_done;
    bool            goaway_sent;
    bool            goaway_received;
    bool            closed;
    uint32_t        last_stream_id;
    uint32_t        cont_stream_id;
    int64_t         max_concurrent_streams;
    int64_t         local_max_frame_size;
    int64_t         peer_max_frame_size;
    int64_t         local_initial_window;
    int64_t         peer_initial_window;
    int64_t         conn_send_window;
    int64_t         conn_recv_window;
    int64_t         conn_recv_unacked;
    int64_t         rst_count;
    sg_h2_stream_t *streams;
    int64_t         stream_len;
    int64_t         stream_cap;
} sg_h2_conn_t;

static void sg_h2_stream_free(sg_h2_stream_t *s) {
    sg_buf_free(&s->header_block);
    sg_kv_list_free(&s->req_headers);
    sg_buf_free(&s->req_body);
    sg_buf_free(&s->pending_body);
}

static sg_h2_stream_t *sg_h2_find_stream(sg_h2_conn_t *c, uint32_t sid) {
    for (int64_t i = 0; i < c->stream_len; i++) {
        if (c->streams[i].id == sid) return &c->streams[i];
    }
    return NULL;
}

static void sg_h2_gc_streams(sg_h2_conn_t *c) {
    int64_t w = 0;
    for (int64_t i = 0; i < c->stream_len; i++) {
        sg_h2_stream_t *s = &c->streams[i];
        bool done = s->reset || (s->dispatched && s->resp_sent && s->pending_off >= s->pending_body.len);
        if (done) {
            sg_h2_stream_free(s);
        } else {
            if (w != i) c->streams[w] = *s;
            w++;
        }
    }
    c->stream_len = w;
}

static sg_h2_stream_t *sg_h2_create_stream(sg_h2_conn_t *c, uint32_t sid) {
    sg_h2_gc_streams(c);
    if (c->stream_len == c->stream_cap) {
        int64_t nc = c->stream_cap > 0 ? c->stream_cap * 2 : 16;
        sg_h2_stream_t *p = (sg_h2_stream_t *)realloc(c->streams, (size_t)nc * sizeof(sg_h2_stream_t));
        if (!p) return NULL;
        c->streams = p;
        c->stream_cap = nc;
    }
    sg_h2_stream_t *s = &c->streams[c->stream_len++];
    memset(s, 0, sizeof(*s));
    s->id          = sid;
    s->send_window = c->peer_initial_window;
    s->recv_window = c->local_initial_window;
    if (sid > c->last_stream_id) c->last_stream_id = sid;
    return s;
}

static void sg_h2_queue_goaway(sg_h2_conn_t *c, uint32_t err_code, const char *debug) {
    if (c->goaway_sent) return;
    c->goaway_sent = true;
    sg_buf_t pl;
    sg_buf_init(&pl);
    uint8_t fixed[8];
    sg_put_be32(fixed, c->last_stream_id & 0x7fffffffu);
    sg_put_be32(fixed + 4, err_code);
    sg_buf_append(&pl, fixed, 8);
    if (debug && debug[0]) sg_buf_append_cstr(&pl, debug);
    sg_h2_write_frame(&c->tx_buf, SAGADA_H2_GOAWAY, 0, 0, pl.data, pl.len);
    sg_buf_free(&pl);
}

static void sg_h2_queue_rst(sg_h2_conn_t *c, uint32_t sid, uint32_t err_code) {
    uint8_t pl[4];
    sg_put_be32(pl, err_code);
    sg_h2_write_frame(&c->tx_buf, SAGADA_H2_RST_STREAM, 0, sid, pl, 4);
}

static void sg_h2_queue_window_update(sg_h2_conn_t *c, uint32_t sid, uint32_t inc) {
    if (inc == 0) return;
    uint8_t pl[4];
    sg_put_be32(pl, inc & 0x7fffffffu);
    sg_h2_write_frame(&c->tx_buf, SAGADA_H2_WINDOW_UPDATE, 0, sid, pl, 4);
}

static void sg_h2_flush_pending_data(sg_h2_conn_t *c) {
    for (int64_t i = 0; i < c->stream_len; i++) {
        sg_h2_stream_t *s = &c->streams[i];
        if (s->reset || s->pending_off >= s->pending_body.len) continue;
        while (s->pending_off < s->pending_body.len && c->conn_send_window > 0 && s->send_window > 0) {
            int64_t rem = s->pending_body.len - s->pending_off;
            int64_t avail = c->conn_send_window < s->send_window ? c->conn_send_window : s->send_window;
            int64_t take = rem < avail ? rem : avail;
            if (take > c->peer_max_frame_size) take = c->peer_max_frame_size;
            uint8_t flags = 0;
            if (s->pending_off + take == s->pending_body.len && s->pending_end_stream) {
                flags |= SAGADA_H2_FLAG_END_STREAM;
            }
            sg_h2_write_frame(&c->tx_buf, SAGADA_H2_DATA, flags, s->id,
                              s->pending_body.data + s->pending_off, take);
            s->pending_off += take;
            c->conn_send_window -= take;
            s->send_window -= take;
        }
    }
    sg_h2_gc_streams(c);
}

uint64_t sagada_h2_conn_create(int64_t max_concurrent_streams,
                               int64_t max_frame_size,
                               int64_t initial_window_size) {
    sg_h2_conn_t *c = (sg_h2_conn_t *)calloc(1, sizeof(sg_h2_conn_t));
    if (!c) return 0;
    sg_hpack_init(&c->hpack_dec, 4096);
    sg_hpack_init(&c->hpack_enc, 4096);
    sg_buf_init(&c->rx_buf);
    sg_buf_init(&c->tx_buf);

    c->max_concurrent_streams = max_concurrent_streams > 0 ? max_concurrent_streams : 128;
    c->local_max_frame_size   = (max_frame_size >= 16384 && max_frame_size <= 16777215) ? max_frame_size : 16384;
    c->peer_max_frame_size    = 16384;
    c->local_initial_window   = initial_window_size > 0 ? initial_window_size : 65535;
    c->peer_initial_window    = 65535;
    c->conn_send_window       = 65535;
    c->conn_recv_window       = c->local_initial_window;

    /* Queue initial server SETTINGS frame per RFC 9113 §3.4 */
    uint8_t set_pl[18];
    sg_put_be16(set_pl + 0,  3u); /* SETTINGS_MAX_CONCURRENT_STREAMS */
    sg_put_be32(set_pl + 2,  (uint32_t)c->max_concurrent_streams);
    sg_put_be16(set_pl + 6,  4u); /* SETTINGS_INITIAL_WINDOW_SIZE */
    sg_put_be32(set_pl + 8,  (uint32_t)c->local_initial_window);
    sg_put_be16(set_pl + 12, 5u); /* SETTINGS_MAX_FRAME_SIZE */
    sg_put_be32(set_pl + 14, (uint32_t)c->local_max_frame_size);
    sg_h2_write_frame(&c->tx_buf, SAGADA_H2_SETTINGS, 0, 0, set_pl, 18);

    if (c->local_initial_window > 65535) {
        sg_h2_queue_window_update(c, 0, (uint32_t)(c->local_initial_window - 65535));
    }

    return (uint64_t)(uintptr_t)c;
}

void sagada_h2_conn_destroy(uint64_t h2_h) {
    if (!h2_h) return;
    sg_h2_conn_t *c = (sg_h2_conn_t *)(uintptr_t)h2_h;
    for (int64_t i = 0; i < c->stream_len; i++) sg_h2_stream_free(&c->streams[i]);
    free(c->streams);
    sg_hpack_free(&c->hpack_dec);
    sg_hpack_free(&c->hpack_enc);
    sg_buf_free(&c->rx_buf);
    sg_buf_free(&c->tx_buf);
    free(c);
}

int64_t sagada_h2_conn_feed(uint64_t h2_h, sagada_bytes_t data) {
    if (!h2_h) return -1;
    sg_h2_conn_t *c = (sg_h2_conn_t *)(uintptr_t)h2_h;
    if (c->closed) return -1;
    if (data.data && data.len > 0) {
        if (!sg_buf_append(&c->rx_buf, data.data, data.len)) return -1;
    }

    int64_t off = 0;
    if (!c->preface_done) {
        if (c->rx_buf.len < 24) return 0;
        if (memcmp(c->rx_buf.data, SG_H2_PREFACE, 24) != 0) {
            sg_h2_queue_goaway(c, 0x1u, "invalid HTTP/2 preface");
            c->closed = true;
            return -1;
        }
        off = 24;
        c->preface_done = true;
    }

    while (c->rx_buf.len - off >= 9) {
        const uint8_t *fh = c->rx_buf.data + off;
        uint32_t plen  = sg_be24(fh);
        uint8_t  ftype = fh[3];
        uint8_t  flags = fh[4];
        uint32_t sid   = sg_be32(fh + 5) & 0x7fffffffu;

        if ((int64_t)plen > c->local_max_frame_size) {
            sg_h2_queue_goaway(c, 0x6u, "frame too large");
            c->closed = true;
            return -1;
        }
        if (c->rx_buf.len - off < 9 + (int64_t)plen) break;

        const uint8_t *pl = fh + 9;
        off += 9 + (int64_t)plen;

        /* Enforce CONTINUATION sequence */
        if (c->cont_stream_id != 0 && (ftype != SAGADA_H2_CONTINUATION || sid != c->cont_stream_id)) {
            sg_h2_queue_goaway(c, 0x1u, "expected CONTINUATION");
            c->closed = true;
            return -1;
        }

        switch (ftype) {
            case SAGADA_H2_SETTINGS: {
                if (sid != 0) {
                    sg_h2_queue_goaway(c, 0x1u, "SETTINGS on non-zero stream");
                    c->closed = true;
                    return -1;
                }
                if (flags & SAGADA_H2_FLAG_ACK) {
                    if (plen != 0) {
                        sg_h2_queue_goaway(c, 0x6u, "SETTINGS ACK with payload");
                        c->closed = true;
                        return -1;
                    }
                    break;
                }
                if (plen % 6 != 0) {
                    sg_h2_queue_goaway(c, 0x6u, "SETTINGS length not multiple of 6");
                    c->closed = true;
                    return -1;
                }
                for (uint32_t p = 0; p < plen; p += 6) {
                    uint16_t id  = sg_be16(pl + p);
                    uint32_t val = sg_be32(pl + p + 2);
                    if (id == 1u) { /* HEADER_TABLE_SIZE */
                        sg_hpack_set_max_size(&c->hpack_enc, (int64_t)val);
                    } else if (id == 4u) { /* INITIAL_WINDOW_SIZE */
                        if (val > 0x7fffffffu) {
                            sg_h2_queue_goaway(c, 0x3u, "invalid initial window");
                            c->closed = true;
                            return -1;
                        }
                        int64_t delta = (int64_t)val - c->peer_initial_window;
                        c->peer_initial_window = (int64_t)val;
                        for (int64_t k = 0; k < c->stream_len; k++) {
                            c->streams[k].send_window += delta;
                        }
                        sg_h2_flush_pending_data(c);
                    } else if (id == 5u) { /* MAX_FRAME_SIZE */
                        if (val < 16384u || val > 16777215u) {
                            sg_h2_queue_goaway(c, 0x1u, "invalid max frame size");
                            c->closed = true;
                            return -1;
                        }
                        c->peer_max_frame_size = (int64_t)val;
                    }
                }
                sg_h2_write_frame(&c->tx_buf, SAGADA_H2_SETTINGS, SAGADA_H2_FLAG_ACK, 0, NULL, 0);
                break;
            }
            case SAGADA_H2_PING: {
                if (sid != 0 || plen != 8) {
                    sg_h2_queue_goaway(c, plen != 8 ? 0x6u : 0x1u, "invalid PING");
                    c->closed = true;
                    return -1;
                }
                if (!(flags & SAGADA_H2_FLAG_ACK)) {
                    sg_h2_write_frame(&c->tx_buf, SAGADA_H2_PING, SAGADA_H2_FLAG_ACK, 0, pl, 8);
                }
                break;
            }
            case SAGADA_H2_WINDOW_UPDATE: {
                if (plen != 4) {
                    sg_h2_queue_goaway(c, 0x6u, "invalid WINDOW_UPDATE");
                    c->closed = true;
                    return -1;
                }
                uint32_t inc = sg_be32(pl) & 0x7fffffffu;
                if (inc == 0) {
                    if (sid == 0) {
                        sg_h2_queue_goaway(c, 0x1u, "zero WINDOW_UPDATE");
                        c->closed = true;
                        return -1;
                    }
                    sg_h2_queue_rst(c, sid, 0x1u);
                    break;
                }
                if (sid == 0) {
                    c->conn_send_window += (int64_t)inc;
                    if (c->conn_send_window > 0x7fffffffLL) {
                        sg_h2_queue_goaway(c, 0x3u, "conn window overflow");
                        c->closed = true;
                        return -1;
                    }
                } else {
                    sg_h2_stream_t *s = sg_h2_find_stream(c, sid);
                    if (s) {
                        s->send_window += (int64_t)inc;
                        if (s->send_window > 0x7fffffffLL) {
                            sg_h2_queue_rst(c, sid, 0x3u);
                            s->reset = true;
                        }
                    }
                }
                sg_h2_flush_pending_data(c);
                break;
            }
            case SAGADA_H2_PRIORITY: {
                if (sid == 0 || plen != 5) {
                    sg_h2_queue_goaway(c, plen != 5 ? 0x6u : 0x1u, "invalid PRIORITY");
                    c->closed = true;
                    return -1;
                }
                break;
            }
            case SAGADA_H2_RST_STREAM: {
                if (sid == 0 || plen != 4) {
                    sg_h2_queue_goaway(c, plen != 4 ? 0x6u : 0x1u, "invalid RST_STREAM");
                    c->closed = true;
                    return -1;
                }
                c->rst_count++;
                sg_h2_stream_t *s = sg_h2_find_stream(c, sid);
                if (s) s->reset = true;
                sg_h2_gc_streams(c);
                break;
            }
            case SAGADA_H2_GOAWAY: {
                if (sid != 0 || plen < 8) {
                    sg_h2_queue_goaway(c, 0x6u, "invalid GOAWAY");
                    c->closed = true;
                    return -1;
                }
                c->goaway_received = true;
                break;
            }
            case SAGADA_H2_HEADERS: {
                if (sid == 0 || (sid & 1u) == 0) {
                    sg_h2_queue_goaway(c, 0x1u, "invalid HEADERS stream id");
                    c->closed = true;
                    return -1;
                }
                if (c->goaway_sent) {
                    sg_h2_queue_rst(c, sid, 0x7u); /* REFUSED_STREAM */
                    break;
                }
                int64_t pos = 0;
                int64_t pad = 0;
                if (flags & SAGADA_H2_FLAG_PADDED) {
                    if (plen < 1) { sg_h2_queue_goaway(c, 0x1u, "short padded HEADERS"); c->closed = true; return -1; }
                    pad = pl[pos++];
                }
                if (flags & SAGADA_H2_FLAG_PRIORITY) {
                    if ((int64_t)plen - pos < 5) { sg_h2_queue_goaway(c, 0x1u, "short priority HEADERS"); c->closed = true; return -1; }
                    pos += 5;
                }
                if (pos + pad > (int64_t)plen) {
                    sg_h2_queue_goaway(c, 0x1u, "padding exceeds HEADERS");
                    c->closed = true;
                    return -1;
                }
                int64_t frag_len = (int64_t)plen - pos - pad;
                sg_h2_stream_t *s = sg_h2_find_stream(c, sid);
                if (!s) {
                    s = sg_h2_create_stream(c, sid);
                    if (!s) return -1;
                }
                sg_buf_append(&s->header_block, pl + pos, frag_len);
                if (flags & SAGADA_H2_FLAG_END_STREAM) s->end_stream_recv = true;
                if (flags & SAGADA_H2_FLAG_END_HEADERS) {
                    if (!sg_hpack_decode_block(&c->hpack_dec, s->header_block.data, s->header_block.len, &s->req_headers)) {
                        sg_h2_queue_goaway(c, 0x9u, "HPACK compression error");
                        c->closed = true;
                        return -1;
                    }
                    sg_buf_clear(&s->header_block);
                    s->headers_done = true;
                } else {
                    c->cont_stream_id = sid;
                }
                break;
            }
            case SAGADA_H2_CONTINUATION: {
                sg_h2_stream_t *s = sg_h2_find_stream(c, sid);
                if (!s || c->cont_stream_id != sid) {
                    sg_h2_queue_goaway(c, 0x1u, "unexpected CONTINUATION");
                    c->closed = true;
                    return -1;
                }
                sg_buf_append(&s->header_block, pl, (int64_t)plen);
                if (flags & SAGADA_H2_FLAG_END_HEADERS) {
                    c->cont_stream_id = 0;
                    if (!sg_hpack_decode_block(&c->hpack_dec, s->header_block.data, s->header_block.len, &s->req_headers)) {
                        sg_h2_queue_goaway(c, 0x9u, "HPACK compression error");
                        c->closed = true;
                        return -1;
                    }
                    sg_buf_clear(&s->header_block);
                    s->headers_done = true;
                }
                break;
            }
            case SAGADA_H2_DATA: {
                if (sid == 0) {
                    sg_h2_queue_goaway(c, 0x1u, "DATA on stream 0");
                    c->closed = true;
                    return -1;
                }
                int64_t pos = 0;
                int64_t pad = 0;
                if (flags & SAGADA_H2_FLAG_PADDED) {
                    if (plen < 1) { sg_h2_queue_goaway(c, 0x1u, "short padded DATA"); c->closed = true; return -1; }
                    pad = pl[pos++];
                }
                if (pos + pad > (int64_t)plen) {
                    sg_h2_queue_goaway(c, 0x1u, "padding exceeds DATA");
                    c->closed = true;
                    return -1;
                }
                int64_t dlen = (int64_t)plen - pos - pad;
                sg_h2_stream_t *s = sg_h2_find_stream(c, sid);
                if (!s || s->reset) {
                    sg_h2_queue_rst(c, sid, 0x5u); /* STREAM_CLOSED */
                    break;
                }
                if (dlen > 0) {
                    sg_buf_append(&s->req_body, pl + pos, dlen);
                    c->conn_recv_unacked += (int64_t)plen;
                    s->recv_unacked      += (int64_t)plen;
                    if (c->conn_recv_unacked >= c->local_initial_window / 2) {
                        sg_h2_queue_window_update(c, 0, (uint32_t)c->conn_recv_unacked);
                        c->conn_recv_unacked = 0;
                    }
                    if (!(flags & SAGADA_H2_FLAG_END_STREAM) && s->recv_unacked >= c->local_initial_window / 2) {
                        sg_h2_queue_window_update(c, sid, (uint32_t)s->recv_unacked);
                        s->recv_unacked = 0;
                    }
                }
                if (flags & SAGADA_H2_FLAG_END_STREAM) {
                    s->end_stream_recv = true;
                }
                break;
            }
            default:
                /* RFC 9113 §4.1: ignore unknown frame types */
                break;
        }
    }

    if (off > 0) {
        int64_t rem = c->rx_buf.len - off;
        if (rem > 0) {
            memmove(c->rx_buf.data, c->rx_buf.data + off, (size_t)rem);
        }
        c->rx_buf.len = rem;
        if (c->rx_buf.data) c->rx_buf.data[rem] = 0;
    }
    return 0;
}

uint64_t sagada_h2_conn_pop_ready_stream(uint64_t h2_h, int64_t *stream_id_out) {
    if (stream_id_out) *stream_id_out = 0;
    if (!h2_h) return 0;
    sg_h2_conn_t *c = (sg_h2_conn_t *)(uintptr_t)h2_h;

    for (int64_t i = 0; i < c->stream_len; i++) {
        sg_h2_stream_t *s = &c->streams[i];
        if (!s->reset && !s->dispatched && s->headers_done && s->end_stream_recv) {
            s->dispatched = true;
            if (stream_id_out) *stream_id_out = (int64_t)s->id;

            int64_t method = SAGADA_METHOD_GET;
            const uint8_t *path = (const uint8_t *)"/";
            int64_t path_len = 1;
            const uint8_t *authority = NULL;
            int64_t auth_len = 0;
            bool has_host = false;

            for (int64_t k = 0; k < s->req_headers.len; k++) {
                sg_kv_t *kv = &s->req_headers.items[k];
                if (sg_eq(kv->key.data, kv->key.len, (const uint8_t *)":method", 7)) {
                    sagada_bytes_t mb = { kv->val.data, kv->val.len };
                    int64_t m = sagada_method_parse(mb);
                    if (m > 0) method = m;
                } else if (sg_eq(kv->key.data, kv->key.len, (const uint8_t *)":path", 5)) {
                    if (kv->val.len > 0) { path = kv->val.data; path_len = kv->val.len; }
                } else if (sg_eq(kv->key.data, kv->key.len, (const uint8_t *)":authority", 10)) {
                    authority = kv->val.data; auth_len = kv->val.len;
                } else if (sg_ieq(kv->key.data, kv->key.len, (const uint8_t *)"host", 4)) {
                    has_host = true;
                }
            }

            uint64_t req_h = sagada_req_create();
            if (req_h) sagada_req_set_proto(req_h, 2);
            sagada_bytes_t tb = { path, path_len };
            sagada_bytes_t bb = { s->req_body.data ? s->req_body.data : (const uint8_t *)"", s->req_body.len };
            sagada_req_init_direct(req_h, method, tb, bb);
            if (!has_host && authority && auth_len > 0) {
                sagada_bytes_t hk = { (const uint8_t *)"host", 4 };
                sagada_bytes_t hv = { authority, auth_len };
                sagada_req_add_header(req_h, hk, hv);
            }
            for (int64_t k = 0; k < s->req_headers.len; k++) {
                sg_kv_t *kv = &s->req_headers.items[k];
                if (kv->key.len > 0 && kv->key.data[0] == ':') continue;
                sagada_bytes_t hk = { kv->key.data, kv->key.len };
                sagada_bytes_t hv = { kv->val.data, kv->val.len };
                sagada_req_add_header(req_h, hk, hv);
            }
            return req_h;
        }
    }
    return 0;
}

/* Queue an interim 1xx HEADERS frame (e.g., 104 Upload Resumption Supported) WITHOUT END_STREAM */
void sagada_h2_conn_send_interim(uint64_t h2_h, int64_t stream_id, int64_t status_code,
                                 sagada_bytes_t extra_headers_crlf) {
    if (!h2_h || stream_id <= 0) return;
    sg_h2_conn_t *c = (sg_h2_conn_t *)(uintptr_t)h2_h;
    sg_h2_stream_t *s = sg_h2_find_stream(c, (uint32_t)stream_id);
    if (!s || s->reset) return;

    sg_buf_t hblk;
    sg_buf_init(&hblk);
    char sbuf[16];
    int sn = snprintf(sbuf, sizeof(sbuf), "%lld", (long long)status_code);
    if (sn > 0) {
        sg_hpack_encode_kv(&c->hpack_enc, (const uint8_t *)":status", 7,
                           (const uint8_t *)sbuf, (int64_t)sn, false, &hblk);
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
                sg_hpack_encode_kv(&c->hpack_enc,
                                   extra_headers_crlf.data + pos, colon - pos,
                                   extra_headers_crlf.data + vs, lend - vs,
                                   false, &hblk);
            }
            pos = eol + 1;
        }
    }

    sg_h2_write_frame(&c->tx_buf, SAGADA_H2_HEADERS, SAGADA_H2_FLAG_END_HEADERS,
                      (uint32_t)stream_id, hblk.data, hblk.len);
    sg_buf_free(&hblk);
}

static bool sg_h2_is_forbidden_resp_header(const uint8_t *k, int64_t klen) {
    return sg_ieq(k, klen, (const uint8_t *)"connection", 10) ||
           sg_ieq(k, klen, (const uint8_t *)"keep-alive", 10) ||
           sg_ieq(k, klen, (const uint8_t *)"transfer-encoding", 17) ||
           sg_ieq(k, klen, (const uint8_t *)"upgrade", 7) ||
           sg_ieq(k, klen, (const uint8_t *)"proxy-connection", 16);
}

/* Queue final HTTP/2 response HEADERS (+ DATA frames respecting flow control windows) */
void sagada_h2_conn_send_response(uint64_t h2_h, int64_t stream_id, uint64_t resp_h, bool head_only) {
    if (!h2_h || !resp_h || stream_id <= 0) return;
    sg_h2_conn_t *c = (sg_h2_conn_t *)(uintptr_t)h2_h;
    sg_h2_stream_t *s = sg_h2_find_stream(c, (uint32_t)stream_id);
    if (!s || s->reset) return;

    int64_t status = sagada_resp_status(resp_h);
    const uint8_t *body = NULL;
    int64_t blen = 0;
    sg_resp_get_body_raw(resp_h, &body, &blen);
    bool no_body = head_only || (status >= 100 && status < 200) || status == 204 || status == 304;
    int64_t send_blen = no_body ? 0 : blen;

    sg_buf_t hblk;
    sg_buf_init(&hblk);
    char sbuf[16];
    int sn = snprintf(sbuf, sizeof(sbuf), "%lld", (long long)status);
    if (sn > 0) {
        sg_hpack_encode_kv(&c->hpack_enc, (const uint8_t *)":status", 7,
                           (const uint8_t *)sbuf, (int64_t)sn, false, &hblk);
    }

    bool has_cl = false;
    int64_t hc = sagada_resp_header_count(resp_h);
    /* We need raw header key/val access via internal loop — let's use internal bridge?
     * Even simpler: sagada_http.c exposes sg_resp_get_header_at_raw! */
    for (int64_t i = 0; i < hc; i++) {
        const uint8_t *hk = NULL, *hv = NULL;
        int64_t hkl = 0, hvl = 0;
        if (!sg_resp_get_header_at_raw(resp_h, i, &hk, &hkl, &hv, &hvl)) continue;
        if (sg_h2_is_forbidden_resp_header(hk, hkl)) continue;
        if (sg_ieq(hk, hkl, (const uint8_t *)"content-length", 14)) has_cl = true;
        sg_hpack_encode_kv(&c->hpack_enc, hk, hkl, hv, hvl, true, &hblk);
    }
    if (!has_cl && !(status >= 100 && status < 200) && status != 204 && status != 304) {
        char clbuf[32];
        int cn = snprintf(clbuf, sizeof(clbuf), "%lld", (long long)blen);
        if (cn > 0) {
            sg_hpack_encode_kv(&c->hpack_enc, (const uint8_t *)"content-length", 14,
                               (const uint8_t *)clbuf, (int64_t)cn, false, &hblk);
        }
    }

    uint8_t hflags = SAGADA_H2_FLAG_END_HEADERS;
    if (send_blen == 0) hflags |= SAGADA_H2_FLAG_END_STREAM;

    /* Split HEADERS + CONTINUATION if header block exceeds peer_max_frame_size */
    if (hblk.len <= c->peer_max_frame_size) {
        sg_h2_write_frame(&c->tx_buf, SAGADA_H2_HEADERS, hflags, (uint32_t)stream_id, hblk.data, hblk.len);
    } else {
        int64_t pos = 0;
        bool first = true;
        while (pos < hblk.len) {
            int64_t take = hblk.len - pos;
            if (take > c->peer_max_frame_size) take = c->peer_max_frame_size;
            bool last = (pos + take == hblk.len);
            uint8_t f = 0;
            if (first && send_blen == 0) f |= SAGADA_H2_FLAG_END_STREAM;
            if (last) f |= SAGADA_H2_FLAG_END_HEADERS;
            sg_h2_write_frame(&c->tx_buf, first ? SAGADA_H2_HEADERS : SAGADA_H2_CONTINUATION,
                              f, (uint32_t)stream_id, hblk.data + pos, take);
            pos += take;
            first = false;
        }
    }
    sg_buf_free(&hblk);

    s->resp_sent = true;
    if (send_blen > 0) {
        sg_buf_set(&s->pending_body, body, send_blen);
        s->pending_off = 0;
        s->pending_end_stream = true;
        sg_h2_flush_pending_data(c);
    } else {
        sg_h2_gc_streams(c);
    }
}

void sagada_h2_conn_send_goaway(uint64_t h2_h, int64_t error_code, sagada_bytes_t debug_msg) {
    if (!h2_h) return;
    sg_h2_conn_t *c = (sg_h2_conn_t *)(uintptr_t)h2_h;
    sg_buf_t db;
    sg_buf_init(&db);
    if (debug_msg.data && debug_msg.len > 0) sg_buf_set(&db, debug_msg.data, debug_msg.len);
    sg_h2_queue_goaway(c, (uint32_t)error_code, db.data ? (const char *)db.data : "");
    sg_buf_free(&db);
}

int64_t sagada_h2_conn_drain_out(uint64_t h2_h, gs_rref out) {
    if (!h2_h) return 0;
    sg_h2_conn_t *c = (sg_h2_conn_t *)(uintptr_t)h2_h;
    int64_t n = c->tx_buf.len;
    if (n > 0) {
        sg_rref_append(out, c->tx_buf.data, n);
        sg_buf_clear(&c->tx_buf);
    }
    return n;
}

bool sagada_h2_conn_is_closed(uint64_t h2_h) {
    return h2_h ? ((sg_h2_conn_t *)(uintptr_t)h2_h)->closed : true;
}

int64_t sagada_h2_conn_active_streams(uint64_t h2_h) {
    return h2_h ? ((sg_h2_conn_t *)(uintptr_t)h2_h)->stream_len : 0;
}

bool sagada_h2_conn_goaway_received(uint64_t h2_h) {
    return h2_h ? ((sg_h2_conn_t *)(uintptr_t)h2_h)->goaway_received : false;
}

int64_t sagada_h2_conn_rst_count(uint64_t h2_h) {
    return h2_h ? ((sg_h2_conn_t *)(uintptr_t)h2_h)->rst_count : 0;
}

/* ==========================================================================
 * HTTP/2 Client Frame Builder & Parser Helpers (for Tests & Clients)
 * ========================================================================== */

void sagada_h2_client_preface(gs_rref out) {
    sg_buf_t b;
    sg_buf_init(&b);
    sg_buf_append(&b, SG_H2_PREFACE, 24);
    sg_h2_write_frame(&b, SAGADA_H2_SETTINGS, 0, 0, NULL, 0);
    sg_rref_append(out, b.data, b.len);
    sg_buf_free(&b);
}

void sagada_h2_client_encode_frame(int64_t frame_type, int64_t flags, int64_t stream_id,
                                   sagada_bytes_t payload, gs_rref out) {
    sg_buf_t b;
    sg_buf_init(&b);
    sg_h2_write_frame(&b, (uint8_t)frame_type, (uint8_t)flags, (uint32_t)stream_id,
                      payload.data, payload.len);
    sg_rref_append(out, b.data, b.len);
    sg_buf_free(&b);
}

void sagada_h2_client_encode_request(uint64_t hpack_h, int64_t stream_id,
                                     sagada_bytes_t method, sagada_bytes_t path,
                                     sagada_bytes_t authority, sagada_bytes_t extra_headers_crlf,
                                     sagada_bytes_t body, bool end_stream, gs_rref out) {
    if (!hpack_h) return;
    sg_hpack_t *hp = (sg_hpack_t *)(uintptr_t)hpack_h;
    sg_buf_t hblk, wire;
    sg_buf_init(&hblk);
    sg_buf_init(&wire);

    sg_hpack_encode_kv(hp, (const uint8_t *)":method", 7, method.data, method.len, false, &hblk);
    sg_hpack_encode_kv(hp, (const uint8_t *)":scheme", 7, (const uint8_t *)"https", 5, false, &hblk);
    sg_hpack_encode_kv(hp, (const uint8_t *)":path", 5, path.data, path.len, false, &hblk);
    if (authority.data && authority.len > 0) {
        sg_hpack_encode_kv(hp, (const uint8_t *)":authority", 10, authority.data, authority.len, false, &hblk);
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
                sg_hpack_encode_kv(hp,
                                   extra_headers_crlf.data + pos, colon - pos,
                                   extra_headers_crlf.data + vs, lend - vs,
                                   true, &hblk);
            }
            pos = eol + 1;
        }
    }

    bool has_body = (body.data && body.len > 0);
    uint8_t hflags = SAGADA_H2_FLAG_END_HEADERS | ((!has_body && end_stream) ? SAGADA_H2_FLAG_END_STREAM : 0);
    sg_h2_write_frame(&wire, SAGADA_H2_HEADERS, hflags, (uint32_t)stream_id, hblk.data, hblk.len);
    if (has_body) {
        int64_t pos = 0;
        while (pos < body.len) {
            int64_t take = body.len - pos;
            if (take > 16384) take = 16384;
            uint8_t dflags = (pos + take == body.len && end_stream) ? SAGADA_H2_FLAG_END_STREAM : 0;
            sg_h2_write_frame(&wire, SAGADA_H2_DATA, dflags, (uint32_t)stream_id, body.data + pos, take);
            pos += take;
        }
    }

    sg_rref_append(out, wire.data, wire.len);
    sg_buf_free(&hblk);
    sg_buf_free(&wire);
}

int64_t sagada_h2_client_parse_frame(sagada_bytes_t buf, int64_t offset,
                                     int64_t *type_out, int64_t *flags_out,
                                     int64_t *stream_id_out, gs_rref payload_out) {
    if (type_out)      *type_out      = 0;
    if (flags_out)     *flags_out     = 0;
    if (stream_id_out) *stream_id_out = 0;
    if (!buf.data || offset < 0 || offset > buf.len) return -1;
    int64_t avail = buf.len - offset;
    if (avail < 9) return 0;
    const uint8_t *fh = buf.data + offset;
    uint32_t plen = sg_be24(fh);
    if (avail < 9 + (int64_t)plen) return 0;
    if (type_out)      *type_out      = fh[3];
    if (flags_out)     *flags_out     = fh[4];
    if (stream_id_out) *stream_id_out = (int64_t)(sg_be32(fh + 5) & 0x7fffffffu);
    if (plen > 0) sg_rref_append(payload_out, fh + 9, (int64_t)plen);
    return 9 + (int64_t)plen;
}

int64_t sg_hp_huff_encoded_len(const uint8_t *src, int64_t len) {
    return sg_hpack_huff_encoded_len(src, len);
}
void sg_hp_huff_encode(const uint8_t *src, int64_t len, sg_buf_t *out) {
    sg_hpack_huff_encode(src, len, out);
}
bool sg_hp_huff_decode(const uint8_t *src, int64_t len, sg_buf_t *out) {
    return sg_hpack_huff_decode(src, len, out);
}
