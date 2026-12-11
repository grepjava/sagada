/* sagada_quic.c — RFC 9000 / 9001 / 9002 / 9221 QUIC v1 Transport Engine.
 *
 * Pure non-blocking packet-in / packet-out state machine driven over
 * `baguio::UdpSocket` (zero raw sockets or OS threads inside C).
 *
 * Implements:
 *   - QUIC v1 (0x00000001) Long Header (Initial, Handshake) & Short Header (1-RTT)
 *     framing, coalesced UDP datagrams, and 1200-byte client Initial padding.
 *   - RFC 9001 TLS 1.3 integration via OpenSSL `SSL_set_quic_tls_cbs`, HKDF-SHA256
 *     & HKDF-SHA384 key derivation, AEAD packet protection (AES-128-GCM, AES-256-GCM,
 *     ChaCha20-Poly1305), and AES-ECB / ChaCha20 Header Protection.
 *   - RFC 9000 variable-length integer codec, transport parameters (including
 *     RFC 9221 `max_datagram_frame_size`), out-of-order CRYPTO & STREAM offset
 *     reassembly, bidirectional & unidirectional streams, ACK, PING, RESET_STREAM,
 *     MAX_DATA/MAX_STREAM_DATA/MAX_STREAMS, HANDSHAKE_DONE, CONNECTION_CLOSE,
 *     and RFC 9221 unreliable DATAGRAM frames.
 *   - RFC 9002 ACK-based packet retirement, RTT estimation, and PTO loss-recovery
 *     retransmission for CRYPTO, STREAM, and HANDSHAKE_DONE frames.
 *   - Server Endpoint with DCID routing & seamless Connection Migration on
 *     authenticated 1-RTT packets from a new peer address/port.
 */

#include "sagada_internal.h"

#include <openssl/core_dispatch.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/hmac.h>
#include <openssl/ssl.h>

#define SG_QUIC_VERSION_1 0x00000001u
#define SG_QUIC_CID_LEN   8
#define SG_QUIC_MAX_UDP   1280

#define SG_QSPACE_INITIAL   0
#define SG_QSPACE_HANDSHAKE 1
#define SG_QSPACE_APP       2

#define SG_QCIPHER_AES128   1
#define SG_QCIPHER_AES256   2
#define SG_QCIPHER_CHACHA20 3

static const uint8_t SG_QUIC_V1_INITIAL_SALT[20] = {
    0x38, 0x76, 0x2c, 0xf7, 0xf5, 0x59, 0x34, 0xb3, 0x4d, 0x17,
    0x9a, 0xe6, 0xa4, 0xc8, 0x0c, 0xad, 0xcc, 0xbb, 0x7f, 0x0a
};

/* ==========================================================================
 * RFC 9000 Section 16 Variable-Length Integer Codec
 * ========================================================================== */

int64_t sg_quic_varint_len(uint64_t v) {
    if (v < (1ULL << 6))  return 1;
    if (v < (1ULL << 14)) return 2;
    if (v < (1ULL << 30)) return 4;
    return 8;
}

bool sg_quic_varint_encode(sg_buf_t *out, uint64_t v) {
    uint8_t tmp[8];
    if (v < (1ULL << 6)) {
        tmp[0] = (uint8_t)v;
        return sg_buf_append(out, tmp, 1);
    }
    if (v < (1ULL << 14)) {
        tmp[0] = (uint8_t)(0x40u | ((v >> 8) & 0x3fu));
        tmp[1] = (uint8_t)(v & 0xffu);
        return sg_buf_append(out, tmp, 2);
    }
    if (v < (1ULL << 30)) {
        tmp[0] = (uint8_t)(0x80u | ((v >> 24) & 0x3fu));
        tmp[1] = (uint8_t)((v >> 16) & 0xffu);
        tmp[2] = (uint8_t)((v >> 8) & 0xffu);
        tmp[3] = (uint8_t)(v & 0xffu);
        return sg_buf_append(out, tmp, 4);
    }
    if (v < (1ULL << 62)) {
        tmp[0] = (uint8_t)(0xc0u | ((v >> 56) & 0x3fu));
        tmp[1] = (uint8_t)((v >> 48) & 0xffu);
        tmp[2] = (uint8_t)((v >> 40) & 0xffu);
        tmp[3] = (uint8_t)((v >> 32) & 0xffu);
        tmp[4] = (uint8_t)((v >> 24) & 0xffu);
        tmp[5] = (uint8_t)((v >> 16) & 0xffu);
        tmp[6] = (uint8_t)((v >> 8) & 0xffu);
        tmp[7] = (uint8_t)(v & 0xffu);
        return sg_buf_append(out, tmp, 8);
    }
    return false;
}

int64_t sg_quic_varint_decode(const uint8_t *buf, int64_t len, uint64_t *val_out) {
    if (!buf || len <= 0) return -1;
    uint8_t prefix = (uint8_t)(buf[0] >> 6);
    int64_t n = 1LL << prefix;
    if (len < n) return -1;
    uint64_t v = (uint64_t)(buf[0] & 0x3fu);
    for (int64_t i = 1; i < n; i++) {
        v = (v << 8) | (uint64_t)buf[i];
    }
    if (val_out) *val_out = v;
    return n;
}

static inline uint32_t sg_q_be32(const uint8_t *p) {
    return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) |
           ((uint32_t)p[2] << 8)  | (uint32_t)p[3];
}
static inline void sg_q_put_be32(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)((v >> 24) & 0xffu);
    p[1] = (uint8_t)((v >> 16) & 0xffu);
    p[2] = (uint8_t)((v >> 8)  & 0xffu);
    p[3] = (uint8_t)(v & 0xffu);
}

/* ==========================================================================
 * RFC 9001 HKDF, AEAD Packet Protection & Header Protection
 * ========================================================================== */

typedef struct {
    bool    valid;
    int     cipher_kind; /* SG_QCIPHER_* */
    uint8_t key[32];
    int     key_len;
    uint8_t iv[12];
    uint8_t hp[32];
    int     hp_len;
} sg_quic_keys_t;

static bool sg_hkdf_extract(const EVP_MD *md, const uint8_t *salt, size_t salt_len,
                            const uint8_t *ikm, size_t ikm_len,
                            uint8_t *prk_out, size_t *prk_len) {
    unsigned int olen = 0;
    if (!HMAC(md, salt, (int)salt_len, ikm, ikm_len, prk_out, &olen)) return false;
    if (prk_len) *prk_len = (size_t)olen;
    return true;
}

static bool sg_hkdf_expand_label(const EVP_MD *md,
                                 const uint8_t *secret, size_t secret_len,
                                 const char *label,
                                 uint8_t *out, size_t out_len) {
    size_t l_len = strlen(label);
    uint8_t info[128];
    size_t pos = 0;
    info[pos++] = (uint8_t)((out_len >> 8) & 0xffu);
    info[pos++] = (uint8_t)(out_len & 0xffu);
    info[pos++] = (uint8_t)(6u + l_len);
    memcpy(info + pos, "tls13 ", 6); pos += 6;
    memcpy(info + pos, label, l_len); pos += l_len;
    info[pos++] = 0; /* empty context */

    uint8_t t[64];
    size_t t_len = 0;
    size_t done = 0;
    uint8_t counter = 1;
    while (done < out_len) {
        uint8_t msg[256];
        size_t mlen = 0;
        if (t_len > 0) { memcpy(msg + mlen, t, t_len); mlen += t_len; }
        memcpy(msg + mlen, info, pos); mlen += pos;
        msg[mlen++] = counter++;
        unsigned int olen = 0;
        if (!HMAC(md, secret, (int)secret_len, msg, mlen, t, &olen)) return false;
        t_len = (size_t)olen;
        size_t take = out_len - done;
        if (take > t_len) take = t_len;
        memcpy(out + done, t, take);
        done += take;
    }
    return true;
}

static bool sg_quic_keys_derive(sg_quic_keys_t *k, int cipher_kind,
                                const uint8_t *secret, size_t secret_len) {
    memset(k, 0, sizeof(*k));
    const EVP_MD *md = (secret_len == 48) ? EVP_sha384() : EVP_sha256();
    k->cipher_kind = cipher_kind;
    if (cipher_kind == SG_QCIPHER_AES128) {
        k->key_len = 16;
        k->hp_len  = 16;
    } else if (cipher_kind == SG_QCIPHER_AES256) {
        k->key_len = 32;
        k->hp_len  = 32;
    } else {
        k->key_len = 32;
        k->hp_len  = 32;
    }
    if (!sg_hkdf_expand_label(md, secret, secret_len, "quic key", k->key, (size_t)k->key_len)) return false;
    if (!sg_hkdf_expand_label(md, secret, secret_len, "quic iv",  k->iv, 12)) return false;
    if (!sg_hkdf_expand_label(md, secret, secret_len, "quic hp",  k->hp, (size_t)k->hp_len)) return false;
    k->valid = true;
    return true;
}

static bool sg_quic_derive_initial_keys(const uint8_t *dcid, size_t dcid_len,
                                        bool is_server,
                                        sg_quic_keys_t *rx_out, sg_quic_keys_t *tx_out) {
    uint8_t init_sec[32], cli_sec[32], srv_sec[32];
    size_t slen = 0;
    if (!sg_hkdf_extract(EVP_sha256(), SG_QUIC_V1_INITIAL_SALT, sizeof(SG_QUIC_V1_INITIAL_SALT),
                         dcid, dcid_len, init_sec, &slen)) return false;
    if (!sg_hkdf_expand_label(EVP_sha256(), init_sec, 32, "client in", cli_sec, 32)) return false;
    if (!sg_hkdf_expand_label(EVP_sha256(), init_sec, 32, "server in", srv_sec, 32)) return false;
    const uint8_t *rx_s = is_server ? cli_sec : srv_sec;
    const uint8_t *tx_s = is_server ? srv_sec : cli_sec;
    return sg_quic_keys_derive(rx_out, SG_QCIPHER_AES128, rx_s, 32) &&
           sg_quic_keys_derive(tx_out, SG_QCIPHER_AES128, tx_s, 32);
}

static void sg_quic_make_nonce(const uint8_t iv[12], uint64_t pn, uint8_t nonce[12]) {
    memcpy(nonce, iv, 12);
    for (int i = 0; i < 8; i++) {
        nonce[11 - i] ^= (uint8_t)((pn >> (i * 8)) & 0xffu);
    }
}

static const EVP_CIPHER *sg_quic_aead_cipher(int cipher_kind) {
    if (cipher_kind == SG_QCIPHER_AES256)   return EVP_aes_256_gcm();
    if (cipher_kind == SG_QCIPHER_CHACHA20) return EVP_chacha20_poly1305();
    return EVP_aes_128_gcm();
}

static bool sg_quic_hp_mask(const sg_quic_keys_t *k, const uint8_t sample[16], uint8_t mask[5]) {
    EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
    if (!ctx) return false;
    bool ok = false;
    if (k->cipher_kind == SG_QCIPHER_CHACHA20) {
        uint8_t zeros[5] = { 0, 0, 0, 0, 0 };
        int olen = 0;
        if (EVP_EncryptInit_ex(ctx, EVP_chacha20(), NULL, k->hp, sample) == 1 &&
            EVP_EncryptUpdate(ctx, mask, &olen, zeros, 5) == 1 && olen == 5) {
            ok = true;
        }
    } else {
        const EVP_CIPHER *ecb = (k->cipher_kind == SG_QCIPHER_AES256) ? EVP_aes_256_ecb() : EVP_aes_128_ecb();
        uint8_t block[16];
        int olen = 0;
        if (EVP_EncryptInit_ex(ctx, ecb, NULL, k->hp, NULL) == 1 &&
            EVP_CIPHER_CTX_set_padding(ctx, 0) == 1 &&
            EVP_EncryptUpdate(ctx, block, &olen, sample, 16) == 1 && olen == 16) {
            memcpy(mask, block, 5);
            ok = true;
        }
    }
    EVP_CIPHER_CTX_free(ctx);
    return ok;
}

static bool sg_quic_aead_seal(const sg_quic_keys_t *k, uint64_t pn,
                              const uint8_t *aad, int aad_len,
                              const uint8_t *pt, int pt_len,
                              uint8_t *ct_out) {
    uint8_t nonce[12];
    sg_quic_make_nonce(k->iv, pn, nonce);
    EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
    if (!ctx) return false;
    int len = 0, flen = 0;
    bool ok = EVP_EncryptInit_ex(ctx, sg_quic_aead_cipher(k->cipher_kind), NULL, NULL, NULL) == 1 &&
              EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_AEAD_SET_IVLEN, 12, NULL) == 1 &&
              EVP_EncryptInit_ex(ctx, NULL, NULL, k->key, nonce) == 1 &&
              EVP_EncryptUpdate(ctx, NULL, &len, aad, aad_len) == 1 &&
              (pt_len == 0 || EVP_EncryptUpdate(ctx, ct_out, &len, pt, pt_len) == 1) &&
              EVP_EncryptFinal_ex(ctx, ct_out + len, &flen) == 1 &&
              EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_AEAD_GET_TAG, 16, ct_out + pt_len) == 1;
    EVP_CIPHER_CTX_free(ctx);
    return ok;
}

static bool sg_quic_aead_open(const sg_quic_keys_t *k, uint64_t pn,
                              const uint8_t *aad, int aad_len,
                              const uint8_t *ct_and_tag, int ct_total_len,
                              uint8_t *pt_out) {
    if (ct_total_len < 16) return false;
    int ct_len = ct_total_len - 16;
    uint8_t nonce[12];
    sg_quic_make_nonce(k->iv, pn, nonce);
    EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
    if (!ctx) return false;
    int len = 0, flen = 0;
    uint8_t tag[16];
    memcpy(tag, ct_and_tag + ct_len, 16);
    bool ok = EVP_DecryptInit_ex(ctx, sg_quic_aead_cipher(k->cipher_kind), NULL, NULL, NULL) == 1 &&
              EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_AEAD_SET_IVLEN, 12, NULL) == 1 &&
              EVP_DecryptInit_ex(ctx, NULL, NULL, k->key, nonce) == 1 &&
              EVP_DecryptUpdate(ctx, NULL, &len, aad, aad_len) == 1 &&
              (ct_len == 0 || EVP_DecryptUpdate(ctx, pt_out, &len, ct_and_tag, ct_len) == 1) &&
              EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_AEAD_SET_TAG, 16, tag) == 1 &&
              EVP_DecryptFinal_ex(ctx, pt_out + len, &flen) == 1;
    EVP_CIPHER_CTX_free(ctx);
    return ok;
}

/* RFC 9000 Appendix A.3 Packet Number Decoding */
static uint64_t sg_quic_decode_pn(uint64_t largest_pn, uint32_t truncated_pn, int pn_nbits) {
    uint64_t expected_pn = largest_pn + 1u;
    uint64_t pn_win      = 1ULL << pn_nbits;
    uint64_t pn_hwin     = pn_win / 2u;
    uint64_t pn_mask     = pn_win - 1u;
    uint64_t cand = (expected_pn & ~pn_mask) | (uint64_t)truncated_pn;
    if (cand + pn_hwin <= expected_pn && cand < ((1ULL << 62) - pn_win)) {
        return cand + pn_win;
    }
    if (cand > expected_pn + pn_hwin && cand >= pn_win) {
        return cand - pn_win;
    }
    return cand;
}

/* ==========================================================================
 * Ordered Byte Stream Reassembly Buffer (for CRYPTO & STREAM frames)
 * ========================================================================== */

typedef struct {
    uint64_t offset;
    sg_buf_t data;
} sg_qchunk_t;

typedef struct {
    sg_buf_t     ordered;     /* unread contiguous bytes starting at read_offset */
    uint64_t     read_offset; /* offset of ordered.data[0] */
    uint64_t     contig_end;  /* read_offset + ordered.len */
    sg_qchunk_t *ooo;
    int64_t      ooo_len;
    int64_t      ooo_cap;
} sg_qrx_stream_t;

static void sg_qrx_init(sg_qrx_stream_t *r) {
    memset(r, 0, sizeof(*r));
    sg_buf_init(&r->ordered);
}

static void sg_qrx_free(sg_qrx_stream_t *r) {
    sg_buf_free(&r->ordered);
    for (int64_t i = 0; i < r->ooo_len; i++) sg_buf_free(&r->ooo[i].data);
    free(r->ooo);
    memset(r, 0, sizeof(*r));
}

static void sg_qrx_push(sg_qrx_stream_t *r, uint64_t off, const uint8_t *data, int64_t len) {
    if (len <= 0 || !data) return;
    uint64_t end = off + (uint64_t)len;
    if (end <= r->contig_end) return; /* duplicate */

    if (off <= r->contig_end) {
        uint64_t skip = r->contig_end - off;
        sg_buf_append(&r->ordered, data + skip, len - (int64_t)skip);
        r->contig_end = end;
        /* Merge any waiting OOO chunks */
        bool merged = true;
        while (merged) {
            merged = false;
            for (int64_t i = 0; i < r->ooo_len; i++) {
                uint64_t co = r->ooo[i].offset;
                uint64_t ce = co + (uint64_t)r->ooo[i].data.len;
                if (ce <= r->contig_end) {
                    sg_buf_free(&r->ooo[i].data);
                    r->ooo[i] = r->ooo[--r->ooo_len];
                    merged = true;
                    break;
                }
                if (co <= r->contig_end) {
                    uint64_t sk = r->contig_end - co;
                    sg_buf_append(&r->ordered, r->ooo[i].data.data + sk,
                                  r->ooo[i].data.len - (int64_t)sk);
                    r->contig_end = ce;
                    sg_buf_free(&r->ooo[i].data);
                    r->ooo[i] = r->ooo[--r->ooo_len];
                    merged = true;
                    break;
                }
            }
        }
        return;
    }

    /* Out-of-order: stash (bounded to prevent memory exhaustion) */
    if (r->ooo_len >= 256) return;
    if (r->ooo_len == r->ooo_cap) {
        int64_t ncap = r->ooo_cap > 0 ? r->ooo_cap * 2 : 8;
        sg_qchunk_t *p = (sg_qchunk_t *)realloc(r->ooo, (size_t)ncap * sizeof(sg_qchunk_t));
        if (!p) return;
        r->ooo = p;
        r->ooo_cap = ncap;
    }
    sg_qchunk_t *c = &r->ooo[r->ooo_len++];
    c->offset = off;
    sg_buf_init(&c->data);
    sg_buf_append(&c->data, data, len);
}

static void sg_qrx_consume(sg_qrx_stream_t *r, int64_t n) {
    if (n <= 0) return;
    if (n >= r->ordered.len) {
        r->read_offset += (uint64_t)r->ordered.len;
        sg_buf_clear(&r->ordered);
        return;
    }
    int64_t rem = r->ordered.len - n;
    memmove(r->ordered.data, r->ordered.data + n, (size_t)rem);
    r->ordered.len = rem;
    r->ordered.data[rem] = 0;
    r->read_offset += (uint64_t)n;
}

/* ==========================================================================
 * QUIC Stream, Sent-Packet Recovery & Connection Structures
 * ========================================================================== */

typedef struct {
    uint64_t        id;
    sg_qrx_stream_t rx;
    bool            rx_fin;
    uint64_t        rx_final_size;
    bool            rx_reset;
    uint64_t        rx_reset_err;

    sg_buf_t        tx;          /* full unsent/unacked stream payload starting at offset 0 */
    uint64_t        tx_sent_off; /* next offset to transmit */
    bool            tx_fin;
    bool            tx_fin_sent;
    bool            tx_reset;
    uint64_t        tx_reset_err;

    /* Pending retransmissions (slices of tx) */
    uint64_t        retx_off;
    int64_t         retx_len;
    bool            retx_fin;
    bool            has_retx;
} sg_quic_stream_t;

typedef struct {
    uint64_t pn;
    int64_t  sent_ns;
    bool     ack_eliciting;
    /* Retransmittable payload descriptor */
    bool     has_crypto;
    uint64_t crypto_off;
    int64_t  crypto_len;
    bool     has_stream;
    uint64_t stream_id;
    uint64_t stream_off;
    int64_t  stream_len;
    bool     stream_fin;
    bool     has_hs_done;
} sg_quic_sent_pkt_t;

typedef struct {
    uint64_t            next_pn;
    bool                has_recv_pn;
    uint64_t            largest_recv_pn;
    bool                ack_needed;

    sg_quic_keys_t      rx_keys;
    sg_quic_keys_t      tx_keys;

    sg_qrx_stream_t     crypto_rx;
    sg_buf_t            crypto_tx;
    uint64_t            crypto_tx_sent;
    bool                crypto_retx_needed;
    uint64_t            crypto_retx_off;
    int64_t             crypto_retx_len;

    sg_quic_sent_pkt_t *sent;
    int64_t             sent_len;
    int64_t             sent_cap;
} sg_quic_space_t;

typedef struct {
    sg_buf_t data;
    sg_buf_t addr;
    int64_t  port;
} sg_quic_dgram_item_t;

typedef struct {
    sg_quic_dgram_item_t *items;
    int64_t               len;
    int64_t               cap;
} sg_quic_dgram_q_t;

static void sg_qdgram_q_free(sg_quic_dgram_q_t *q) {
    for (int64_t i = 0; i < q->len; i++) {
        sg_buf_free(&q->items[i].data);
        sg_buf_free(&q->items[i].addr);
    }
    free(q->items);
    memset(q, 0, sizeof(*q));
}

static void sg_qdgram_q_push(sg_quic_dgram_q_t *q,
                             const uint8_t *data, int64_t dlen,
                             const char *addr, int64_t port) {
    if (q->len == q->cap) {
        int64_t ncap = q->cap > 0 ? q->cap * 2 : 16;
        sg_quic_dgram_item_t *p = (sg_quic_dgram_item_t *)realloc(q->items, (size_t)ncap * sizeof(sg_quic_dgram_item_t));
        if (!p) return;
        q->items = p;
        q->cap = ncap;
    }
    sg_quic_dgram_item_t *it = &q->items[q->len++];
    sg_buf_init(&it->data);
    sg_buf_init(&it->addr);
    sg_buf_append(&it->data, data, dlen);
    if (addr && addr[0]) sg_buf_append_cstr(&it->addr, addr);
    it->port = port;
}

static bool sg_qdgram_q_pop(sg_quic_dgram_q_t *q, sg_buf_t *data_out, sg_buf_t *addr_out, int64_t *port_out) {
    if (q->len <= 0) return false;
    sg_quic_dgram_item_t it = q->items[0];
    if (q->len > 1) {
        memmove(&q->items[0], &q->items[1], (size_t)(q->len - 1) * sizeof(sg_quic_dgram_item_t));
    }
    q->len--;
    if (data_out) { sg_buf_set(data_out, it.data.data, it.data.len); }
    if (addr_out) { sg_buf_set(addr_out, it.addr.data, it.addr.len); }
    if (port_out) { *port_out = it.port; }
    sg_buf_free(&it.data);
    sg_buf_free(&it.addr);
    return true;
}

typedef struct sg_quic_conn {
    bool               is_server;
    SSL               *ssl;
    uint32_t           tls_read_lvl;
    uint32_t           tls_write_lvl;
    bool               handshake_done;
    bool               hs_done_sent;
    bool               closed;
    uint64_t           close_err_code;
    sg_buf_t           close_reason;
    sg_buf_t           local_tp;
    bool               close_queued;
    bool               close_is_app;

    uint8_t            local_cid[SG_QUIC_CID_LEN];
    uint8_t            peer_cid[20];
    int64_t            peer_cid_len;
    uint8_t            orig_dcid[20];
    int64_t            orig_dcid_len;
    bool               initial_keys_ready;

    sg_buf_t           peer_addr;
    int64_t            peer_port;
    int64_t            migration_count;

    uint64_t           peer_max_datagram_size;
    bool               got_peer_tp;

    sg_quic_space_t    spaces[3];
    sg_quic_stream_t **streams;
    int64_t            stream_len;
    int64_t            stream_cap;
    uint64_t           next_bidi_id;
    uint64_t           next_uni_id;

    sg_quic_dgram_q_t  app_dgram_tx; /* RFC 9221 DATAGRAM frames to send */
    sg_quic_dgram_q_t  app_dgram_rx; /* RFC 9221 DATAGRAM frames received */
    sg_quic_dgram_q_t  udp_tx_q;     /* Encoded UDP datagrams ready for baguio::UdpSocket */

    int64_t            pto_ns;
    int64_t            smoothed_rtt_ns;
    int64_t            retx_count;
    int64_t            pkts_sent;
    int64_t            pkts_recv;
    int64_t            drop_next_tx; /* test hook: simulate UDP packet loss */
} sg_quic_conn_t;

typedef struct {
    uint64_t         tls_ctx_h;
    sg_quic_conn_t **conns;
    int64_t          conn_len;
    int64_t          conn_cap;
} sg_quic_endpoint_t;

/* ==========================================================================
 * Stream Helpers
 * ========================================================================== */

static sg_quic_stream_t *sg_qconn_find_stream(sg_quic_conn_t *c, uint64_t sid) {
    for (int64_t i = 0; i < c->stream_len; i++) {
        if (c->streams[i]->id == sid) return c->streams[i];
    }
    return NULL;
}

static sg_quic_stream_t *sg_qconn_get_or_create_stream(sg_quic_conn_t *c, uint64_t sid) {
    sg_quic_stream_t *s = sg_qconn_find_stream(c, sid);
    if (s) return s;
    if (c->stream_len == c->stream_cap) {
        int64_t ncap = c->stream_cap > 0 ? c->stream_cap * 2 : 16;
        sg_quic_stream_t **p = (sg_quic_stream_t **)realloc(c->streams, (size_t)ncap * sizeof(sg_quic_stream_t *));
        if (!p) return NULL;
        c->streams = p;
        c->stream_cap = ncap;
    }
    s = (sg_quic_stream_t *)calloc(1, sizeof(sg_quic_stream_t));
    if (!s) return NULL;
    s->id = sid;
    sg_qrx_init(&s->rx);
    sg_buf_init(&s->tx);
    c->streams[c->stream_len++] = s;
    return s;
}

static void sg_qstream_free(sg_quic_stream_t *s) {
    if (!s) return;
    sg_qrx_free(&s->rx);
    sg_buf_free(&s->tx);
    free(s);
}

/* ==========================================================================
 * OpenSSL 4.0 QUIC-TLS Callbacks (RFC 9001)
 * ========================================================================== */

static int sg_qlevel_to_space(uint32_t lvl) {
    if (lvl == OSSL_RECORD_PROTECTION_LEVEL_NONE)      return SG_QSPACE_INITIAL;
    if (lvl == OSSL_RECORD_PROTECTION_LEVEL_HANDSHAKE) return SG_QSPACE_HANDSHAKE;
    return SG_QSPACE_APP;
}

static int sg_qtls_crypto_send(SSL *ssl, const unsigned char *buf, size_t len,
                               size_t *consumed, void *arg) {
    (void)ssl;
    sg_quic_conn_t *c = (sg_quic_conn_t *)arg;
    int sp = sg_qlevel_to_space(c->tls_write_lvl);
    if (!sg_buf_append(&c->spaces[sp].crypto_tx, buf, (int64_t)len)) return 0;
    *consumed = len;
    return 1;
}

static int sg_qtls_crypto_recv_rcd(SSL *ssl, const unsigned char **buf,
                                   size_t *bytes_read, void *arg) {
    (void)ssl;
    sg_quic_conn_t *c = (sg_quic_conn_t *)arg;
    int sp = sg_qlevel_to_space(c->tls_read_lvl);
    sg_qrx_stream_t *rx = &c->spaces[sp].crypto_rx;
    if (rx->ordered.len <= 0) {
        *buf = NULL;
        *bytes_read = 0;
        return 1;
    }
    *buf = rx->ordered.data;
    *bytes_read = (size_t)rx->ordered.len;
    return 1;
}

static int sg_qtls_crypto_release_rcd(SSL *ssl, size_t bytes_read, void *arg) {
    (void)ssl;
    sg_quic_conn_t *c = (sg_quic_conn_t *)arg;
    int sp = sg_qlevel_to_space(c->tls_read_lvl);
    sg_qrx_consume(&c->spaces[sp].crypto_rx, (int64_t)bytes_read);
    return 1;
}

static int sg_qtls_cipher_kind(SSL *ssl, size_t secret_len) {
    const SSL_CIPHER *ci = SSL_get_current_cipher(ssl);
    if (!ci) ci = SSL_get_pending_cipher(ssl);
    if (ci) {
        uint32_t id = (uint32_t)SSL_CIPHER_get_id(ci) & 0xffffu;
        if (id == 0x1301u) return SG_QCIPHER_AES128;
        if (id == 0x1302u) return SG_QCIPHER_AES256;
        if (id == 0x1303u) return SG_QCIPHER_CHACHA20;
    }
    return (secret_len == 48) ? SG_QCIPHER_AES256 : SG_QCIPHER_AES128;
}

static int sg_qtls_yield_secret(SSL *ssl, uint32_t prot_level, int direction,
                                const unsigned char *secret, size_t secret_len,
                                void *arg) {
    sg_quic_conn_t *c = (sg_quic_conn_t *)arg;
    if (prot_level == OSSL_RECORD_PROTECTION_LEVEL_EARLY) return 1;
    int sp = sg_qlevel_to_space(prot_level);
    int ck = sg_qtls_cipher_kind(ssl, secret_len);
    if (direction == 0) {
        c->tls_read_lvl = prot_level;
        if (!sg_quic_keys_derive(&c->spaces[sp].rx_keys, ck, secret, secret_len)) return 0;
    } else {
        c->tls_write_lvl = prot_level;
        if (!sg_quic_keys_derive(&c->spaces[sp].tx_keys, ck, secret, secret_len)) return 0;
    }
    return 1;
}

static void sg_quic_parse_transport_params(sg_quic_conn_t *c, const uint8_t *p, int64_t len) {
    int64_t pos = 0;
    while (pos < len) {
        uint64_t id = 0, plen = 0;
        int64_t n1 = sg_quic_varint_decode(p + pos, len - pos, &id);
        if (n1 < 0) break;
        pos += n1;
        int64_t n2 = sg_quic_varint_decode(p + pos, len - pos, &plen);
        if (n2 < 0 || pos + n2 + (int64_t)plen > len) break;
        pos += n2;
        if (id == 0x20u) { /* max_datagram_frame_size (RFC 9221) */
            uint64_t v = 0;
            if (sg_quic_varint_decode(p + pos, (int64_t)plen, &v) > 0) {
                c->peer_max_datagram_size = v;
            }
        }
        pos += (int64_t)plen;
    }
    c->got_peer_tp = true;
}

static int sg_qtls_got_tp(SSL *ssl, const unsigned char *params, size_t params_len, void *arg) {
    (void)ssl;
    sg_quic_conn_t *c = (sg_quic_conn_t *)arg;
    sg_quic_parse_transport_params(c, params, (int64_t)params_len);
    return 1;
}

static int sg_qtls_alert(SSL *ssl, unsigned char alert_code, void *arg) {
    (void)ssl;
    sg_quic_conn_t *c = (sg_quic_conn_t *)arg;
    c->closed = true;
    c->close_err_code = 0x0100u + (uint64_t)alert_code;
    c->close_is_app = false;
    c->close_queued = true;
    return 1;
}

static const OSSL_DISPATCH SG_QUIC_TLS_DISPATCH[] = {
    { OSSL_FUNC_SSL_QUIC_TLS_CRYPTO_SEND,          (void (*)(void))sg_qtls_crypto_send },
    { OSSL_FUNC_SSL_QUIC_TLS_CRYPTO_RECV_RCD,      (void (*)(void))sg_qtls_crypto_recv_rcd },
    { OSSL_FUNC_SSL_QUIC_TLS_CRYPTO_RELEASE_RCD,   (void (*)(void))sg_qtls_crypto_release_rcd },
    { OSSL_FUNC_SSL_QUIC_TLS_YIELD_SECRET,         (void (*)(void))sg_qtls_yield_secret },
    { OSSL_FUNC_SSL_QUIC_TLS_GOT_TRANSPORT_PARAMS, (void (*)(void))sg_qtls_got_tp },
    { OSSL_FUNC_SSL_QUIC_TLS_ALERT,                (void (*)(void))sg_qtls_alert },
    { 0, NULL }
};

static void sg_quic_encode_tp_varint(sg_buf_t *out, uint64_t id, uint64_t val) {
    sg_buf_t vb;
    sg_buf_init(&vb);
    sg_quic_varint_encode(&vb, val);
    sg_quic_varint_encode(out, id);
    sg_quic_varint_encode(out, (uint64_t)vb.len);
    sg_buf_append(out, vb.data, vb.len);
    sg_buf_free(&vb);
}

static void sg_quic_encode_tp_bytes(sg_buf_t *out, uint64_t id, const uint8_t *b, int64_t len) {
    sg_quic_varint_encode(out, id);
    sg_quic_varint_encode(out, (uint64_t)len);
    if (len > 0 && b) sg_buf_append(out, b, len);
}

static void sg_quic_set_local_transport_params(sg_quic_conn_t *c) {
    sg_buf_clear(&c->local_tp);
    if (c->is_server && c->orig_dcid_len > 0) {
        sg_quic_encode_tp_bytes(&c->local_tp, 0x00u, c->orig_dcid, c->orig_dcid_len);
    }
    sg_quic_encode_tp_varint(&c->local_tp, 0x01u, 30000u);       /* max_idle_timeout: 30s */
    sg_quic_encode_tp_varint(&c->local_tp, 0x04u, 4u * 1024u * 1024u); /* initial_max_data */
    sg_quic_encode_tp_varint(&c->local_tp, 0x05u, 1024u * 1024u); /* initial_max_stream_data_bidi_local */
    sg_quic_encode_tp_varint(&c->local_tp, 0x06u, 1024u * 1024u); /* initial_max_stream_data_bidi_remote */
    sg_quic_encode_tp_varint(&c->local_tp, 0x07u, 1024u * 1024u); /* initial_max_stream_data_uni */
    sg_quic_encode_tp_varint(&c->local_tp, 0x08u, 256u);          /* initial_max_streams_bidi */
    sg_quic_encode_tp_varint(&c->local_tp, 0x09u, 256u);          /* initial_max_streams_uni */
    sg_quic_encode_tp_bytes(&c->local_tp,  0x0fu, c->local_cid, SG_QUIC_CID_LEN);
    sg_quic_encode_tp_varint(&c->local_tp, 0x20u, 65535u);        /* RFC 9221 max_datagram_frame_size */
    (void)SSL_set_quic_tls_transport_params(c->ssl, c->local_tp.data, (size_t)c->local_tp.len);
}

/* ==========================================================================
 * Connection Lifecycle
 * ========================================================================== */

static sg_quic_conn_t *sg_qconn_create(uint64_t tls_ctx_h, bool is_server,
                                       const uint8_t *sni, int64_t sni_len,
                                       const uint8_t *peer_cid, int64_t peer_cid_len,
                                       const uint8_t *orig_dcid, int64_t orig_dcid_len,
                                       const char *peer_addr, int64_t peer_port) {
    SSL *ssl = (SSL *)sg_tls_ctx_new_ssl(tls_ctx_h);
    if (!ssl) return NULL;

    sg_quic_conn_t *c = (sg_quic_conn_t *)calloc(1, sizeof(sg_quic_conn_t));
    if (!c) { SSL_free(ssl); return NULL; }

    c->is_server = is_server;
    c->ssl       = ssl;
    c->next_bidi_id = is_server ? 1u : 0u;
    c->next_uni_id  = is_server ? 3u : 2u;
    c->pto_ns       = 60LL * 1000000LL; /* 60ms initial PTO for crisp local/LAN recovery */
    c->smoothed_rtt_ns = 20LL * 1000000LL;
    sg_buf_init(&c->peer_addr);
    sg_buf_init(&c->close_reason);
    sg_buf_init(&c->local_tp);
    if (peer_addr && peer_addr[0]) sg_buf_append_cstr(&c->peer_addr, peer_addr);
    c->peer_port = peer_port;

    for (int i = 0; i < 3; i++) {
        sg_qrx_init(&c->spaces[i].crypto_rx);
        sg_buf_init(&c->spaces[i].crypto_tx);
    }

    if (!sg_random_bytes(c->local_cid, SG_QUIC_CID_LEN)) {
        sg_buf_free(&c->peer_addr);
        SSL_free(ssl);
        free(c);
        return NULL;
    }
    if (is_server) {
        if (peer_cid && peer_cid_len > 0 && peer_cid_len <= 20) {
            memcpy(c->peer_cid, peer_cid, (size_t)peer_cid_len);
            c->peer_cid_len = peer_cid_len;
        }
        if (orig_dcid && orig_dcid_len > 0 && orig_dcid_len <= 20) {
            memcpy(c->orig_dcid, orig_dcid, (size_t)orig_dcid_len);
            c->orig_dcid_len = orig_dcid_len;
            c->initial_keys_ready = sg_quic_derive_initial_keys(
                orig_dcid, (size_t)orig_dcid_len, true,
                &c->spaces[SG_QSPACE_INITIAL].rx_keys,
                &c->spaces[SG_QSPACE_INITIAL].tx_keys
            );
        }
        SSL_set_accept_state(ssl);
    } else {
        /* Client generates random 8-byte initial DCID */
        if (!sg_random_bytes(c->orig_dcid, SG_QUIC_CID_LEN)) {
            sg_buf_free(&c->peer_addr);
            SSL_free(ssl);
            free(c);
            return NULL;
        }
        c->orig_dcid_len = SG_QUIC_CID_LEN;
        memcpy(c->peer_cid, c->orig_dcid, SG_QUIC_CID_LEN);
        c->peer_cid_len = SG_QUIC_CID_LEN;
        c->initial_keys_ready = sg_quic_derive_initial_keys(
            c->orig_dcid, SG_QUIC_CID_LEN, false,
            &c->spaces[SG_QSPACE_INITIAL].rx_keys,
            &c->spaces[SG_QSPACE_INITIAL].tx_keys
        );
        SSL_set_connect_state(ssl);
        if (sni && sni_len > 0) {
            sg_buf_t sb;
            sg_buf_init(&sb);
            sg_buf_set(&sb, sni, sni_len);
            (void)SSL_set_tlsext_host_name(ssl, (const char *)sb.data);
            sg_buf_free(&sb);
        }
    }

    if (SSL_set_quic_tls_cbs(ssl, SG_QUIC_TLS_DISPATCH, c) != 1) {
        SSL_free(ssl);
        free(c);
        return NULL;
    }
    sg_quic_set_local_transport_params(c);
    return c;
}

static void sg_qconn_free(sg_quic_conn_t *c) {
    if (!c) return;
    if (c->ssl) SSL_free(c->ssl);
    for (int i = 0; i < 3; i++) {
        sg_qrx_free(&c->spaces[i].crypto_rx);
        sg_buf_free(&c->spaces[i].crypto_tx);
        free(c->spaces[i].sent);
    }
    for (int64_t i = 0; i < c->stream_len; i++) sg_qstream_free(c->streams[i]);
    free(c->streams);
    sg_qdgram_q_free(&c->app_dgram_tx);
    sg_qdgram_q_free(&c->app_dgram_rx);
    sg_qdgram_q_free(&c->udp_tx_q);
    sg_buf_free(&c->peer_addr);
    sg_buf_free(&c->close_reason);
    sg_buf_free(&c->local_tp);
    free(c);
}

/* ==========================================================================
 * Packet Recording, ACK Processing & PTO Loss Recovery (RFC 9002)
 * ========================================================================== */

static void sg_qspace_record_sent(sg_quic_space_t *sp, const sg_quic_sent_pkt_t *pkt) {
    if (!pkt->ack_eliciting) return;
    if (sp->sent_len == sp->sent_cap) {
        int64_t ncap = sp->sent_cap > 0 ? sp->sent_cap * 2 : 32;
        sg_quic_sent_pkt_t *p = (sg_quic_sent_pkt_t *)realloc(sp->sent, (size_t)ncap * sizeof(sg_quic_sent_pkt_t));
        if (!p) return;
        sp->sent = p;
        sp->sent_cap = ncap;
    }
    sp->sent[sp->sent_len++] = *pkt;
}

static void sg_qspace_on_ack_range(sg_quic_conn_t *c, int sp_idx, uint64_t lo, uint64_t hi) {
    sg_quic_space_t *sp = &c->spaces[sp_idx];
    int64_t now = sagada_monotonic_ns();
    int64_t w = 0;
    for (int64_t i = 0; i < sp->sent_len; i++) {
        uint64_t pn = sp->sent[i].pn;
        if (pn >= lo && pn <= hi) {
            int64_t rtt = now - sp->sent[i].sent_ns;
            if (rtt > 0 && rtt < 5000000000LL) {
                c->smoothed_rtt_ns = (c->smoothed_rtt_ns * 7 + rtt) / 8;
                int64_t pto = c->smoothed_rtt_ns * 3;
                if (pto < 30LL * 1000000LL) pto = 30LL * 1000000LL;
                if (pto > 500LL * 1000000LL) pto = 500LL * 1000000LL;
                c->pto_ns = pto;
            }
            continue; /* retired! */
        }
        sp->sent[w++] = sp->sent[i];
    }
    sp->sent_len = w;
}

/* ==========================================================================
 * Packet Builder (Long Header Initial/Handshake + Short Header 1-RTT)
 * ========================================================================== */

static bool sg_qconn_build_packet(sg_quic_conn_t *c, int sp_idx,
                                  const uint8_t *frames, int64_t flen,
                                  int64_t pad_to_min_udp,
                                  sg_quic_sent_pkt_t *sent_meta,
                                  sg_buf_t *pkt_out) {
    sg_quic_space_t *sp = &c->spaces[sp_idx];
    if (!sp->tx_keys.valid) return false;

    uint64_t pn = sp->next_pn++;
    const int pn_len = 4; /* 4-byte PN ensures safe HP sample offset on any payload */

    sg_buf_t hdr, payload;
    sg_buf_init(&hdr);
    sg_buf_init(&payload);
    sg_buf_append(&payload, frames, flen);

    /* Ensure payload + 16-byte AEAD tag + pn_len leaves >= 16 bytes after pn_off + 4 */
    if (sp_idx == SG_QSPACE_INITIAL) {
        sg_buf_append_u8(&hdr, 0xc3u); /* Long Header | Fixed | Initial (00) | pn_len=4 (11) */
        uint8_t ver[4]; sg_q_put_be32(ver, SG_QUIC_VERSION_1);
        sg_buf_append(&hdr, ver, 4);
        sg_buf_append_u8(&hdr, (uint8_t)c->peer_cid_len);
        sg_buf_append(&hdr, c->peer_cid, c->peer_cid_len);
        sg_buf_append_u8(&hdr, (uint8_t)SG_QUIC_CID_LEN);
        sg_buf_append(&hdr, c->local_cid, SG_QUIC_CID_LEN);
        sg_quic_varint_encode(&hdr, 0); /* token length = 0 */
    } else if (sp_idx == SG_QSPACE_HANDSHAKE) {
        sg_buf_append_u8(&hdr, 0xe3u); /* Long Header | Fixed | Handshake (10) | pn_len=4 (11) */
        uint8_t ver[4]; sg_q_put_be32(ver, SG_QUIC_VERSION_1);
        sg_buf_append(&hdr, ver, 4);
        sg_buf_append_u8(&hdr, (uint8_t)c->peer_cid_len);
        sg_buf_append(&hdr, c->peer_cid, c->peer_cid_len);
        sg_buf_append_u8(&hdr, (uint8_t)SG_QUIC_CID_LEN);
        sg_buf_append(&hdr, c->local_cid, SG_QUIC_CID_LEN);
    } else {
        sg_buf_append_u8(&hdr, 0x43u); /* Short Header | Fixed | pn_len=4 (11) */
        sg_buf_append(&hdr, c->peer_cid, c->peer_cid_len);
    }

    /* Pad Initial client packets to >= 1200 bytes (RFC 9000 §14.1) */
    if (pad_to_min_udp > 0) {
        int64_t approx = hdr.len + 2 + pn_len + payload.len + 16;
        if (approx < pad_to_min_udp) {
            int64_t need = pad_to_min_udp - approx;
            for (int64_t i = 0; i < need; i++) sg_buf_append_u8(&payload, 0x00u);
        }
    }
    if (payload.len < 1) sg_buf_append_u8(&payload, 0x00u);

    if (sp_idx != SG_QSPACE_APP) {
        sg_quic_varint_encode(&hdr, (uint64_t)(pn_len + payload.len + 16));
    }

    int64_t pn_off = hdr.len;
    uint8_t pnb[4];
    sg_q_put_be32(pnb, (uint32_t)pn);
    sg_buf_append(&hdr, pnb, 4);

    int64_t pkt_start = pkt_out->len;
    sg_buf_append(pkt_out, hdr.data, hdr.len);
    if (!sg_buf_reserve(pkt_out, payload.len + 16)) {
        sg_buf_free(&hdr); sg_buf_free(&payload); return false;
    }
    uint8_t *ct = pkt_out->data + pkt_out->len;
    bool ok = sg_quic_aead_seal(&sp->tx_keys, pn, hdr.data, (int)hdr.len,
                                payload.data, (int)payload.len, ct);
    if (ok) {
        pkt_out->len += payload.len + 16;
        pkt_out->data[pkt_out->len] = 0;

        /* Apply Header Protection (sample starts at pn_off + 4 == start of ciphertext!) */
        uint8_t mask[5];
        ok = sg_quic_hp_mask(&sp->tx_keys, pkt_out->data + pkt_start + pn_off + 4, mask);
        if (ok) {
            uint8_t *p0 = pkt_out->data + pkt_start;
            if (p0[0] & 0x80u) p0[0] ^= (uint8_t)(mask[0] & 0x0fu);
            else               p0[0] ^= (uint8_t)(mask[0] & 0x1fu);
            for (int i = 0; i < pn_len; i++) {
                p0[pn_off + i] ^= mask[1 + i];
            }
        }
    }

    if (ok && sent_meta) {
        sent_meta->pn = pn;
        sent_meta->sent_ns = sagada_monotonic_ns();
        sg_qspace_record_sent(sp, sent_meta);
        c->pkts_sent++;
    }

    sg_buf_free(&hdr);
    sg_buf_free(&payload);
    return ok;
}

/* ==========================================================================
 * Drive TLS Handshake & Flush Outbound QUIC Packets
 * ========================================================================== */

static void sg_qconn_step_tls(sg_quic_conn_t *c) {
    if (c->closed || c->handshake_done) return;
    ERR_clear_error();
    int rc = SSL_do_handshake(c->ssl);
    if (rc == 1) {
        c->handshake_done = true;
    } else {
        int err = SSL_get_error(c->ssl, rc);
        if (err != SSL_ERROR_WANT_READ && err != SSL_ERROR_WANT_WRITE) {
            c->closed = true;
            if (c->close_err_code == 0) c->close_err_code = 0x0100u + 80u;
            c->close_queued = true;
        }
    }
}

static void sg_qconn_emit_udp(sg_quic_conn_t *c, const uint8_t *data, int64_t len) {
    if (len <= 0) return;
    if (c->drop_next_tx > 0) {
        c->drop_next_tx--;
        return; /* simulated UDP drop for loss-recovery tests! */
    }
    sg_qdgram_q_push(&c->udp_tx_q, data, len,
                     c->peer_addr.data ? (const char *)c->peer_addr.data : "",
                     c->peer_port);
}

static void sg_qconn_append_ack_frame(sg_buf_t *f, sg_quic_space_t *sp) {
    sg_buf_append_u8(f, 0x02u); /* ACK */
    sg_quic_varint_encode(f, sp->largest_recv_pn);
    sg_quic_varint_encode(f, 0); /* ack delay */
    sg_quic_varint_encode(f, 0); /* range count */
    sg_quic_varint_encode(f, sp->largest_recv_pn); /* first ack range (covers 0..largest) */
    sp->ack_needed = false;
}

static void sg_qconn_flush(sg_quic_conn_t *c) {
    sg_qconn_step_tls(c);

    /* 1. Coalesce Initial + Handshake + CONNECTION_CLOSE / HANDSHAKE_DONE packets */
    for (int sp_idx = 0; sp_idx < 3; sp_idx++) {
        sg_quic_space_t *sp = &c->spaces[sp_idx];
        if (!sp->tx_keys.valid) continue;

        /* Transmit pending CRYPTO data or retransmissions in chunks <= 1024 */
        while (sp->crypto_retx_needed ||
               (uint64_t)sp->crypto_tx.len > sp->crypto_tx_sent ||
               sp->ack_needed ||
               (sp_idx == SG_QSPACE_APP && c->is_server && c->handshake_done && !c->hs_done_sent) ||
               (sp_idx == SG_QSPACE_APP && c->close_queued)) {
            sg_buf_t f, pkt;
            sg_buf_init(&f);
            sg_buf_init(&pkt);
            sg_quic_sent_pkt_t meta;
            memset(&meta, 0, sizeof(meta));

            if (sp->ack_needed && sp->has_recv_pn) {
                sg_qconn_append_ack_frame(&f, sp);
            }
            if (sp->crypto_retx_needed) {
                int64_t take = sp->crypto_retx_len;
                if (take > 1000) take = 1000;
                if (sp->crypto_retx_off + (uint64_t)take <= (uint64_t)sp->crypto_tx.len) {
                    sg_buf_append_u8(&f, 0x06u); /* CRYPTO */
                    sg_quic_varint_encode(&f, sp->crypto_retx_off);
                    sg_quic_varint_encode(&f, (uint64_t)take);
                    sg_buf_append(&f, sp->crypto_tx.data + sp->crypto_retx_off, take);
                    meta.ack_eliciting = true;
                    meta.has_crypto = true;
                    meta.crypto_off = sp->crypto_retx_off;
                    meta.crypto_len = take;
                }
                sp->crypto_retx_off += (uint64_t)take;
                sp->crypto_retx_len -= take;
                if (sp->crypto_retx_len <= 0) sp->crypto_retx_needed = false;
            } else if ((uint64_t)sp->crypto_tx.len > sp->crypto_tx_sent) {
                int64_t avail = sp->crypto_tx.len - (int64_t)sp->crypto_tx_sent;
                int64_t take = avail > 1000 ? 1000 : avail;
                sg_buf_append_u8(&f, 0x06u); /* CRYPTO */
                sg_quic_varint_encode(&f, sp->crypto_tx_sent);
                sg_quic_varint_encode(&f, (uint64_t)take);
                sg_buf_append(&f, sp->crypto_tx.data + sp->crypto_tx_sent, take);
                meta.ack_eliciting = true;
                meta.has_crypto = true;
                meta.crypto_off = sp->crypto_tx_sent;
                meta.crypto_len = take;
                sp->crypto_tx_sent += (uint64_t)take;
            }
            if (sp_idx == SG_QSPACE_APP && c->is_server && c->handshake_done && !c->hs_done_sent) {
                sg_buf_append_u8(&f, 0x1eu); /* HANDSHAKE_DONE */
                c->hs_done_sent = true;
                meta.ack_eliciting = true;
                meta.has_hs_done = true;
            }
            if (sp_idx == SG_QSPACE_APP && c->close_queued) {
                sg_buf_append_u8(&f, c->close_is_app ? 0x1du : 0x1cu);
                sg_quic_varint_encode(&f, c->close_err_code);
                if (!c->close_is_app) sg_quic_varint_encode(&f, 0);
                sg_quic_varint_encode(&f, (uint64_t)c->close_reason.len);
                if (c->close_reason.len > 0) {
                    sg_buf_append(&f, c->close_reason.data, c->close_reason.len);
                }
                c->close_queued = false;
            }

            if (f.len > 0) {
                int64_t pad = (!c->is_server && sp_idx == SG_QSPACE_INITIAL) ? 1200 : 0;
                if (sg_qconn_build_packet(c, sp_idx, f.data, f.len, pad, &meta, &pkt)) {
                    sg_qconn_emit_udp(c, pkt.data, pkt.len);
                }
            }
            sg_buf_free(&f);
            sg_buf_free(&pkt);
            if (!sp->crypto_retx_needed && (uint64_t)sp->crypto_tx.len <= sp->crypto_tx_sent && !sp->ack_needed) {
                break;
            }
        }
    }

    /* 2. Application 1-RTT STREAM frames & RFC 9221 DATAGRAM frames */
    if (!c->spaces[SG_QSPACE_APP].tx_keys.valid || c->closed) return;

    /* 2a. Streams (new data, FIN, RESET_STREAM, and retransmissions) */
    for (int64_t i = 0; i < c->stream_len; i++) {
        sg_quic_stream_t *s = c->streams[i];
        while (s->has_retx ||
               (uint64_t)s->tx.len > s->tx_sent_off ||
               (s->tx_fin && !s->tx_fin_sent) ||
               s->tx_reset) {
            sg_buf_t f, pkt;
            sg_buf_init(&f);
            sg_buf_init(&pkt);
            sg_quic_sent_pkt_t meta;
            memset(&meta, 0, sizeof(meta));

            if (c->spaces[SG_QSPACE_APP].ack_needed && c->spaces[SG_QSPACE_APP].has_recv_pn) {
                sg_qconn_append_ack_frame(&f, &c->spaces[SG_QSPACE_APP]);
            }

            if (s->tx_reset) {
                sg_buf_append_u8(&f, 0x04u); /* RESET_STREAM */
                sg_quic_varint_encode(&f, s->id);
                sg_quic_varint_encode(&f, s->tx_reset_err);
                sg_quic_varint_encode(&f, s->tx_sent_off);
                s->tx_reset = false;
                meta.ack_eliciting = true;
            } else if (s->has_retx) {
                int64_t take = s->retx_len;
                if (take > 1100) take = 1100;
                bool send_fin = (take == s->retx_len) && s->retx_fin;
                uint8_t ftype = 0x08u | 0x04u | 0x02u | (send_fin ? 0x01u : 0x00u);
                sg_buf_append_u8(&f, ftype);
                sg_quic_varint_encode(&f, s->id);
                sg_quic_varint_encode(&f, s->retx_off);
                sg_quic_varint_encode(&f, (uint64_t)take);
                if (take > 0 && s->retx_off + (uint64_t)take <= (uint64_t)s->tx.len) {
                    sg_buf_append(&f, s->tx.data + s->retx_off, take);
                }
                meta.ack_eliciting = true;
                meta.has_stream = true;
                meta.stream_id  = s->id;
                meta.stream_off = s->retx_off;
                meta.stream_len = take;
                meta.stream_fin = send_fin;
                s->retx_off += (uint64_t)take;
                s->retx_len -= take;
                if (s->retx_len <= 0) s->has_retx = false;
            } else {
                int64_t avail = s->tx.len - (int64_t)s->tx_sent_off;
                int64_t take = avail > 1100 ? 1100 : avail;
                bool is_end = ((uint64_t)s->tx.len == s->tx_sent_off + (uint64_t)take) && s->tx_fin;
                uint8_t ftype = 0x08u | 0x04u | 0x02u | (is_end ? 0x01u : 0x00u);
                sg_buf_append_u8(&f, ftype);
                sg_quic_varint_encode(&f, s->id);
                sg_quic_varint_encode(&f, s->tx_sent_off);
                sg_quic_varint_encode(&f, (uint64_t)take);
                if (take > 0) {
                    sg_buf_append(&f, s->tx.data + s->tx_sent_off, take);
                }
                meta.ack_eliciting = true;
                meta.has_stream = true;
                meta.stream_id  = s->id;
                meta.stream_off = s->tx_sent_off;
                meta.stream_len = take;
                meta.stream_fin = is_end;
                s->tx_sent_off += (uint64_t)take;
                if (is_end) s->tx_fin_sent = true;
            }

            if (f.len > 0 && sg_qconn_build_packet(c, SG_QSPACE_APP, f.data, f.len, 0, &meta, &pkt)) {
                sg_qconn_emit_udp(c, pkt.data, pkt.len);
            }
            sg_buf_free(&f);
            sg_buf_free(&pkt);
        }
    }

    /* 2b. RFC 9221 Unreliable DATAGRAM frames */
    while (c->app_dgram_tx.len > 0) {
        sg_buf_t dg;
        sg_buf_init(&dg);
        if (!sg_qdgram_q_pop(&c->app_dgram_tx, &dg, NULL, NULL)) {
            sg_buf_free(&dg);
            break;
        }
        sg_buf_t f, pkt;
        sg_buf_init(&f);
        sg_buf_init(&pkt);
        sg_quic_sent_pkt_t meta;
        memset(&meta, 0, sizeof(meta));
        sg_buf_append_u8(&f, 0x31u); /* DATAGRAM with length */
        sg_quic_varint_encode(&f, (uint64_t)dg.len);
        sg_buf_append(&f, dg.data, dg.len);
        /* DATAGRAM is unreliable: not recorded for retransmission */
        if (sg_qconn_build_packet(c, SG_QSPACE_APP, f.data, f.len, 0, &meta, &pkt)) {
            sg_qconn_emit_udp(c, pkt.data, pkt.len);
        }
        sg_buf_free(&dg);
        sg_buf_free(&f);
        sg_buf_free(&pkt);
    }
}

/* ==========================================================================
 * Frame Parsing (RFC 9000 + RFC 9221)
 * ========================================================================== */

static bool sg_qconn_parse_frames(sg_quic_conn_t *c, int sp_idx, const uint8_t *p, int64_t len) {
    int64_t pos = 0;
    bool ack_eliciting = false;

    while (pos < len) {
        uint64_t ftype = 0;
        int64_t fn = sg_quic_varint_decode(p + pos, len - pos, &ftype);
        if (fn < 0) return false;
        pos += fn;

        if (ftype == 0x00u) { /* PADDING */
            while (pos < len && p[pos] == 0x00u) pos++;
            continue;
        }
        if (ftype == 0x01u) { /* PING */
            ack_eliciting = true;
            continue;
        }
        if (ftype == 0x02u || ftype == 0x03u) { /* ACK */
            uint64_t largest = 0, delay = 0, rcnt = 0, first_r = 0;
            int64_t n = 0;
            if ((n = sg_quic_varint_decode(p + pos, len - pos, &largest)) < 0) return false;
            pos += n;
            if ((n = sg_quic_varint_decode(p + pos, len - pos, &delay))   < 0) return false;
            pos += n;
            if ((n = sg_quic_varint_decode(p + pos, len - pos, &rcnt))    < 0) return false;
            pos += n;
            if ((n = sg_quic_varint_decode(p + pos, len - pos, &first_r)) < 0) return false;
            pos += n;
            uint64_t lo = (largest >= first_r) ? (largest - first_r) : 0;
            sg_qspace_on_ack_range(c, sp_idx, lo, largest);
            uint64_t smallest = lo;
            for (uint64_t r = 0; r < rcnt; r++) {
                uint64_t gap = 0, ar = 0;
                if ((n = sg_quic_varint_decode(p + pos, len - pos, &gap)) < 0) return false;
                pos += n;
                if ((n = sg_quic_varint_decode(p + pos, len - pos, &ar))  < 0) return false;
                pos += n;
                if (smallest >= gap + 2u) {
                    uint64_t hi = smallest - gap - 2u;
                    uint64_t rlo = (hi >= ar) ? (hi - ar) : 0;
                    sg_qspace_on_ack_range(c, sp_idx, rlo, hi);
                    smallest = rlo;
                }
            }
            if (ftype == 0x03u) { /* ECN counts */
                for (int e = 0; e < 3; e++) {
                    uint64_t tmp = 0;
                    if ((n = sg_quic_varint_decode(p + pos, len - pos, &tmp)) < 0) return false;
                    pos += n;
                }
            }
            continue;
        }
        if (ftype == 0x04u) { /* RESET_STREAM */
            ack_eliciting = true;
            uint64_t sid = 0, aerr = 0, fsz = 0;
            int64_t n = 0;
            if ((n = sg_quic_varint_decode(p + pos, len - pos, &sid))  < 0) return false;
            pos += n;
            if ((n = sg_quic_varint_decode(p + pos, len - pos, &aerr)) < 0) return false;
            pos += n;
            if ((n = sg_quic_varint_decode(p + pos, len - pos, &fsz))  < 0) return false;
            pos += n;
            sg_quic_stream_t *s = sg_qconn_get_or_create_stream(c, sid);
            if (s) { s->rx_reset = true; s->rx_reset_err = aerr; s->rx_fin = true; }
            continue;
        }
        if (ftype == 0x05u) { /* STOP_SENDING */
            ack_eliciting = true;
            uint64_t sid = 0, aerr = 0;
            int64_t n = 0;
            if ((n = sg_quic_varint_decode(p + pos, len - pos, &sid))  < 0) return false;
            pos += n;
            if ((n = sg_quic_varint_decode(p + pos, len - pos, &aerr)) < 0) return false;
            pos += n;
            continue;
        }
        if (ftype == 0x06u) { /* CRYPTO */
            ack_eliciting = true;
            uint64_t off = 0, clen = 0;
            int64_t n = 0;
            if ((n = sg_quic_varint_decode(p + pos, len - pos, &off))  < 0) return false;
            pos += n;
            if ((n = sg_quic_varint_decode(p + pos, len - pos, &clen)) < 0) return false;
            pos += n;
            if (pos + (int64_t)clen > len) return false;
            sg_qrx_push(&c->spaces[sp_idx].crypto_rx, off, p + pos, (int64_t)clen);
            pos += (int64_t)clen;
            sg_qconn_step_tls(c);
            continue;
        }
        if (ftype >= 0x08u && ftype <= 0x0fu) { /* STREAM */
            ack_eliciting = true;
            bool has_off = (ftype & 0x04u) != 0;
            bool has_len = (ftype & 0x02u) != 0;
            bool has_fin = (ftype & 0x01u) != 0;
            uint64_t sid = 0, off = 0, slen = 0;
            int64_t n = 0;
            if ((n = sg_quic_varint_decode(p + pos, len - pos, &sid)) < 0) return false;
            pos += n;
            if (has_off) {
                if ((n = sg_quic_varint_decode(p + pos, len - pos, &off)) < 0) return false;
                pos += n;
            }
            if (has_len) {
                if ((n = sg_quic_varint_decode(p + pos, len - pos, &slen)) < 0) return false;
                pos += n;
                if (pos + (int64_t)slen > len) return false;
            } else {
                slen = (uint64_t)(len - pos);
            }
            sg_quic_stream_t *s = sg_qconn_get_or_create_stream(c, sid);
            if (s) {
                if (slen > 0) sg_qrx_push(&s->rx, off, p + pos, (int64_t)slen);
                if (has_fin) {
                    s->rx_fin = true;
                    s->rx_final_size = off + slen;
                }
            }
            pos += (int64_t)slen;
            continue;
        }
        if (ftype == 0x10u || ftype == 0x12u || ftype == 0x13u ||
            ftype == 0x14u || ftype == 0x16u || ftype == 0x17u) {
            ack_eliciting = true;
            uint64_t tmp = 0;
            int64_t n = sg_quic_varint_decode(p + pos, len - pos, &tmp);
            if (n < 0) return false;
            pos += n;
            continue;
        }
        if (ftype == 0x11u || ftype == 0x15u) { /* MAX_STREAM_DATA / STREAM_DATA_BLOCKED */
            ack_eliciting = true;
            uint64_t a = 0, b = 0;
            int64_t n = 0;
            if ((n = sg_quic_varint_decode(p + pos, len - pos, &a)) < 0) return false;
            pos += n;
            if ((n = sg_quic_varint_decode(p + pos, len - pos, &b)) < 0) return false;
            pos += n;
            continue;
        }
        if (ftype == 0x18u) { /* NEW_CONNECTION_ID */
            ack_eliciting = true;
            uint64_t seq = 0, rpt = 0;
            int64_t n = 0;
            if ((n = sg_quic_varint_decode(p + pos, len - pos, &seq)) < 0) return false;
            pos += n;
            if ((n = sg_quic_varint_decode(p + pos, len - pos, &rpt)) < 0) return false;
            pos += n;
            if (pos >= len) return false;
            int64_t cl = p[pos++];
            if (pos + cl + 16 > len) return false;
            pos += cl + 16;
            continue;
        }
        if (ftype == 0x19u) { /* RETIRE_CONNECTION_ID */
            ack_eliciting = true;
            uint64_t seq = 0;
            int64_t n = sg_quic_varint_decode(p + pos, len - pos, &seq);
            if (n < 0) return false;
            pos += n;
            continue;
        }
        if (ftype == 0x1au || ftype == 0x1bu) { /* PATH_CHALLENGE / PATH_RESPONSE */
            ack_eliciting = true;
            if (pos + 8 > len) return false;
            pos += 8;
            continue;
        }
        if (ftype == 0x1cu || ftype == 0x1du) { /* CONNECTION_CLOSE */
            uint64_t err = 0, ft = 0, rlen = 0;
            int64_t n = 0;
            if ((n = sg_quic_varint_decode(p + pos, len - pos, &err)) < 0) return false;
            pos += n;
            if (ftype == 0x1cu) {
                if ((n = sg_quic_varint_decode(p + pos, len - pos, &ft)) < 0) return false;
                pos += n;
            }
            if ((n = sg_quic_varint_decode(p + pos, len - pos, &rlen)) < 0) return false;
            pos += n;
            if (pos + (int64_t)rlen > len) return false;
            c->closed = true;
            c->close_err_code = err;
            sg_buf_set(&c->close_reason, p + pos, (int64_t)rlen);
            pos += (int64_t)rlen;
            continue;
        }
        if (ftype == 0x1eu) { /* HANDSHAKE_DONE */
            ack_eliciting = true;
            c->handshake_done = true;
            continue;
        }
        if (ftype == 0x30u || ftype == 0x31u) { /* RFC 9221 DATAGRAM */
            ack_eliciting = true;
            uint64_t dlen = 0;
            if (ftype == 0x31u) {
                int64_t n = sg_quic_varint_decode(p + pos, len - pos, &dlen);
                if (n < 0 || pos + n + (int64_t)dlen > len) return false;
                pos += n;
            } else {
                dlen = (uint64_t)(len - pos);
            }
            sg_qdgram_q_push(&c->app_dgram_rx, p + pos, (int64_t)dlen, "", 0);
            pos += (int64_t)dlen;
            continue;
        }
        return false; /* unknown frame type */
    }

    if (ack_eliciting) {
        c->spaces[sp_idx].ack_needed = true;
    }
    return true;
}

/* ==========================================================================
 * Incoming UDP Datagram Processing (Coalesced Long & Short Headers)
 * ========================================================================== */

static bool sg_qconn_feed_datagram(sg_quic_conn_t *c, const uint8_t *dgram, int64_t dlen,
                                   const char *peer_addr, int64_t peer_port) {
    if (!c || !dgram || dlen <= 0) return false;
    int64_t off = 0;
    bool any_ok = false;

    while (off < dlen) {
        const uint8_t *p = dgram + off;
        int64_t rem = dlen - off;
        if (rem < 2) break;

        bool is_long = (p[0] & 0x80u) != 0;
        int sp_idx = SG_QSPACE_APP;
        int64_t pn_off = 0;
        int64_t pkt_len = rem;

        if (is_long) {
            if (rem < 7) break;
            uint8_t ltype = (uint8_t)((p[0] >> 4) & 0x03u);
            uint32_t ver  = sg_q_be32(p + 1);
            if (ver != SG_QUIC_VERSION_1) break;
            int64_t pos = 5;
            int64_t dcid_len = p[pos++];
            if (pos + dcid_len >= rem) break;
            pos += dcid_len;
            int64_t scid_len = p[pos++];
            if (pos + scid_len > rem) break;
            const uint8_t *scid = p + pos;
            pos += scid_len;

            if (ltype == 0x00u) { /* Initial */
                sp_idx = SG_QSPACE_INITIAL;
                uint64_t tok_len = 0;
                int64_t tn = sg_quic_varint_decode(p + pos, rem - pos, &tok_len);
                if (tn < 0 || pos + tn + (int64_t)tok_len > rem) break;
                pos += tn + (int64_t)tok_len;
            } else if (ltype == 0x02u) { /* Handshake */
                sp_idx = SG_QSPACE_HANDSHAKE;
            } else {
                break;
            }

            uint64_t payload_len = 0;
            int64_t ln = sg_quic_varint_decode(p + pos, rem - pos, &payload_len);
            if (ln < 0 || pos + ln + (int64_t)payload_len > rem) break;
            pos += ln;
            pn_off = pos;
            pkt_len = pn_off + (int64_t)payload_len;

            /* On client receiving first server Initial, adopt server's SCID as our peer_cid */
            if (!c->is_server && sp_idx == SG_QSPACE_INITIAL && scid_len > 0 && scid_len <= 20) {
                memcpy(c->peer_cid, scid, (size_t)scid_len);
                c->peer_cid_len = scid_len;
            }
        } else {
            sp_idx = SG_QSPACE_APP;
            pn_off = 1 + SG_QUIC_CID_LEN;
            pkt_len = rem;
        }

        sg_quic_space_t *sp = &c->spaces[sp_idx];
        if (!sp->rx_keys.valid) {
            off += pkt_len;
            continue;
        }
        if (pn_off + 4 + 16 > pkt_len) break;

        /* Unmask Header Protection on a mutable copy of the packet header */
        uint8_t hdr_copy[128];
        if (pn_off + 4 > (int64_t)sizeof(hdr_copy)) break;
        memcpy(hdr_copy, p, (size_t)(pn_off + 4));

        uint8_t mask[5];
        if (!sg_quic_hp_mask(&sp->rx_keys, p + pn_off + 4, mask)) break;
        if (is_long) hdr_copy[0] ^= (uint8_t)(mask[0] & 0x0fu);
        else         hdr_copy[0] ^= (uint8_t)(mask[0] & 0x1fu);
        int pn_len = (int)(hdr_copy[0] & 0x03u) + 1;
        uint32_t trunc_pn = 0;
        for (int i = 0; i < pn_len; i++) {
            hdr_copy[pn_off + i] ^= mask[1 + i];
            trunc_pn = (trunc_pn << 8) | hdr_copy[pn_off + i];
        }

        uint64_t pn = sp->has_recv_pn
            ? sg_quic_decode_pn(sp->largest_recv_pn, trunc_pn, pn_len * 8)
            : (uint64_t)trunc_pn;

        int64_t ct_off = pn_off + pn_len;
        int64_t ct_len = pkt_len - ct_off;
        if (ct_len < 16) break;

        uint8_t *pt = (uint8_t *)malloc((size_t)ct_len);
        if (!pt) break;
        bool dec_ok = sg_quic_aead_open(&sp->rx_keys, pn, hdr_copy, (int)ct_off,
                                        p + ct_off, (int)ct_len, pt);
        if (dec_ok) {
            any_ok = true;
            c->pkts_recv++;
            if (!sp->has_recv_pn || pn > sp->largest_recv_pn) {
                sp->largest_recv_pn = pn;
                sp->has_recv_pn = true;
            }
            /* RFC 9000 §9: Connection Migration on valid authenticated 1-RTT packet */
            if (c->is_server && sp_idx == SG_QSPACE_APP && peer_addr && peer_addr[0]) {
                bool addr_changed = (c->peer_port != peer_port) ||
                    (c->peer_addr.len != (int64_t)strlen(peer_addr)) ||
                    (memcmp(c->peer_addr.data, peer_addr, (size_t)c->peer_addr.len) != 0);
                if (addr_changed) {
                    sg_buf_set(&c->peer_addr, peer_addr, (int64_t)strlen(peer_addr));
                    c->peer_port = peer_port;
                    c->migration_count++;
                }
            }
            sg_qconn_parse_frames(c, sp_idx, pt, ct_len - 16);
        }
        free(pt);
        off += pkt_len;
    }

    if (any_ok) {
        sg_qconn_flush(c);
    }
    return any_ok;
}

static void sg_qconn_on_timeout(sg_quic_conn_t *c) {
    if (!c || c->closed) return;
    int64_t now = sagada_monotonic_ns();
    bool triggered = false;

    for (int sp_idx = 0; sp_idx < 3; sp_idx++) {
        sg_quic_space_t *sp = &c->spaces[sp_idx];
        for (int64_t i = 0; i < sp->sent_len; i++) {
            sg_quic_sent_pkt_t *p = &sp->sent[i];
            if (now - p->sent_ns < c->pto_ns) continue;
            p->sent_ns = now; /* reset timer for this entry */
            triggered = true;
            c->retx_count++;
            if (p->has_crypto) {
                sp->crypto_retx_needed = true;
                sp->crypto_retx_off = p->crypto_off;
                sp->crypto_retx_len = p->crypto_len;
            }
            if (p->has_hs_done) {
                c->hs_done_sent = false;
            }
            if (p->has_stream) {
                sg_quic_stream_t *s = sg_qconn_find_stream(c, p->stream_id);
                if (s && !s->has_retx) {
                    s->has_retx = true;
                    s->retx_off = p->stream_off;
                    s->retx_len = p->stream_len;
                    s->retx_fin = p->stream_fin;
                }
            }
        }
    }

    if (triggered) {
        sg_qconn_flush(c);
    }
}

/* ==========================================================================
 * Public C11 FFI — QUIC Varint & RFC 9001 Test Vector Helpers
 * ========================================================================== */

bool sagada_quic_test_initial_vector(void) {
    /* RFC 9001 Appendix A.1 exact client DCID = 0x8394c8f03e515708 */
    static const uint8_t dcid[8] = { 0x83, 0x94, 0xc8, 0xf0, 0x3e, 0x51, 0x57, 0x08 };
    static const uint8_t exp_cli_key[16] = {
        0x1f, 0x36, 0x96, 0x13, 0xdd, 0x76, 0xd5, 0x46,
        0x77, 0x30, 0xef, 0xcb, 0xe3, 0xb1, 0xa2, 0x2d
    };
    static const uint8_t exp_cli_iv[12] = {
        0xfa, 0x04, 0x4b, 0x2f, 0x42, 0xa3, 0xfd, 0x3b, 0x46, 0xfb, 0x25, 0x5c
    };
    static const uint8_t exp_cli_hp[16] = {
        0x9f, 0x50, 0x44, 0x9e, 0x04, 0xa0, 0xe8, 0x10,
        0x28, 0x3a, 0x1e, 0x99, 0x33, 0xad, 0xed, 0xd2
    };
    sg_quic_keys_t rx, tx;
    if (!sg_quic_derive_initial_keys(dcid, 8, false, &rx, &tx)) return false;
    return memcmp(tx.key, exp_cli_key, 16) == 0 &&
           memcmp(tx.iv,  exp_cli_iv,  12) == 0 &&
           memcmp(tx.hp,  exp_cli_hp,  16) == 0;
}

/* ==========================================================================
 * Public C11 FFI — QUIC Server Endpoint
 * ========================================================================== */

uint64_t sagada_quic_endpoint_create(uint64_t tls_ctx_h) {
    if (!tls_ctx_h) return 0;
    sg_quic_endpoint_t *ep = (sg_quic_endpoint_t *)calloc(1, sizeof(sg_quic_endpoint_t));
    if (!ep) return 0;
    ep->tls_ctx_h = tls_ctx_h;
    return (uint64_t)(uintptr_t)ep;
}

void sagada_quic_endpoint_destroy(uint64_t ep_h) {
    if (!ep_h) return;
    sg_quic_endpoint_t *ep = (sg_quic_endpoint_t *)(uintptr_t)ep_h;
    for (int64_t i = 0; i < ep->conn_len; i++) sg_qconn_free(ep->conns[i]);
    free(ep->conns);
    free(ep);
}

static sg_quic_conn_t *sg_qep_find_by_dcid(sg_quic_endpoint_t *ep, const uint8_t *dcid, int64_t dlen) {
    if (dlen != SG_QUIC_CID_LEN) return NULL;
    for (int64_t i = 0; i < ep->conn_len; i++) {
        if (memcmp(ep->conns[i]->local_cid, dcid, SG_QUIC_CID_LEN) == 0) {
            return ep->conns[i];
        }
    }
    return NULL;
}

static sg_quic_conn_t *sg_qep_find_by_orig_dcid(sg_quic_endpoint_t *ep, const uint8_t *dcid, int64_t dlen) {
    for (int64_t i = 0; i < ep->conn_len; i++) {
        if (ep->conns[i]->orig_dcid_len == dlen &&
            memcmp(ep->conns[i]->orig_dcid, dcid, (size_t)dlen) == 0) {
            return ep->conns[i];
        }
    }
    return NULL;
}

/* Feed a raw UDP datagram from `peer_addr:peer_port`.
 * Returns the QUIC connection handle (u64) that handled the datagram, or 0 if ignored. */
uint64_t sagada_quic_endpoint_feed_udp(uint64_t ep_h, sagada_bytes_t dgram,
                                       sagada_bytes_t peer_addr, int64_t peer_port) {
    if (!ep_h || !dgram.data || dgram.len < 2) return 0;
    sg_quic_endpoint_t *ep = (sg_quic_endpoint_t *)(uintptr_t)ep_h;

    sg_buf_t addr_z;
    sg_buf_init(&addr_z);
    if (peer_addr.data && peer_addr.len > 0) sg_buf_set(&addr_z, peer_addr.data, peer_addr.len);
    const char *ac = addr_z.data ? (const char *)addr_z.data : "";

    const uint8_t *p = dgram.data;
    bool is_long = (p[0] & 0x80u) != 0;
    sg_quic_conn_t *c = NULL;

    if (is_long) {
        if (dgram.len < 7) { sg_buf_free(&addr_z); return 0; }
        uint8_t ltype = (uint8_t)((p[0] >> 4) & 0x03u);
        uint32_t ver  = sg_q_be32(p + 1);
        if (ver != SG_QUIC_VERSION_1) { sg_buf_free(&addr_z); return 0; }
        int64_t dcid_len = p[5];
        if (6 + dcid_len >= dgram.len) { sg_buf_free(&addr_z); return 0; }
        const uint8_t *dcid = p + 6;
        int64_t scid_len = p[6 + dcid_len];
        if (7 + dcid_len + scid_len > dgram.len) { sg_buf_free(&addr_z); return 0; }
        const uint8_t *scid = p + 7 + dcid_len;

        c = sg_qep_find_by_dcid(ep, dcid, dcid_len);
        if (!c) c = sg_qep_find_by_orig_dcid(ep, dcid, dcid_len);
        if (!c && ltype == 0x00u && dgram.len >= 1200) {
            c = sg_qconn_create(ep->tls_ctx_h, true, NULL, 0,
                                scid, scid_len, dcid, dcid_len, ac, peer_port);
            if (c) {
                if (ep->conn_len == ep->conn_cap) {
                    int64_t ncap = ep->conn_cap > 0 ? ep->conn_cap * 2 : 16;
                    sg_quic_conn_t **np = (sg_quic_conn_t **)realloc(ep->conns, (size_t)ncap * sizeof(sg_quic_conn_t *));
                    if (np) { ep->conns = np; ep->conn_cap = ncap; }
                }
                if (ep->conn_len < ep->conn_cap) {
                    ep->conns[ep->conn_len++] = c;
                } else {
                    sg_qconn_free(c);
                    c = NULL;
                }
            }
        }
    } else {
        if (dgram.len < 1 + SG_QUIC_CID_LEN) { sg_buf_free(&addr_z); return 0; }
        c = sg_qep_find_by_dcid(ep, p + 1, SG_QUIC_CID_LEN);
    }

    bool ok = c ? sg_qconn_feed_datagram(c, dgram.data, dgram.len, ac, peer_port) : false;
    sg_buf_free(&addr_z);
    return ok ? (uint64_t)(uintptr_t)c : 0;
}

int64_t sagada_quic_endpoint_pop_tx(uint64_t ep_h, gs_rref pkt_out,
                                    gs_rref peer_addr_out, int64_t *peer_port_out) {
    if (!ep_h) return 0;
    sg_quic_endpoint_t *ep = (sg_quic_endpoint_t *)(uintptr_t)ep_h;
    for (int64_t i = 0; i < ep->conn_len; i++) {
        sg_quic_conn_t *c = ep->conns[i];
        sg_qconn_flush(c);
        if (c->udp_tx_q.len > 0) {
            sg_buf_t pkt, addr;
            sg_buf_init(&pkt);
            sg_buf_init(&addr);
            int64_t port = 0;
            bool ok = sg_qdgram_q_pop(&c->udp_tx_q, &pkt, &addr, &port);
            if (ok) {
                sg_rref_append(pkt_out, pkt.data, pkt.len);
                sg_rref_append(peer_addr_out, addr.data, addr.len);
                if (peer_port_out) *peer_port_out = port;
                int64_t n = pkt.len;
                sg_buf_free(&pkt);
                sg_buf_free(&addr);
                return n;
            }
            sg_buf_free(&pkt);
            sg_buf_free(&addr);
        }
    }
    return 0;
}

void sagada_quic_endpoint_on_timeout(uint64_t ep_h) {
    if (!ep_h) return;
    sg_quic_endpoint_t *ep = (sg_quic_endpoint_t *)(uintptr_t)ep_h;
    for (int64_t i = 0; i < ep->conn_len; i++) {
        sg_qconn_on_timeout(ep->conns[i]);
    }
}

int64_t sagada_quic_endpoint_conn_count(uint64_t ep_h) {
    return ep_h ? ((sg_quic_endpoint_t *)(uintptr_t)ep_h)->conn_len : 0;
}

uint64_t sagada_quic_endpoint_conn_at(uint64_t ep_h, int64_t idx) {
    if (!ep_h) return 0;
    sg_quic_endpoint_t *ep = (sg_quic_endpoint_t *)(uintptr_t)ep_h;
    if (idx < 0 || idx >= ep->conn_len) return 0;
    return (uint64_t)(uintptr_t)ep->conns[idx];
}

/* ==========================================================================
 * Public C11 FFI — QUIC Client & Per-Connection Operations
 * ========================================================================== */

uint64_t sagada_quic_client_create(uint64_t tls_ctx_h, sagada_bytes_t sni) {
    sg_quic_conn_t *c = sg_qconn_create(tls_ctx_h, false, sni.data, sni.len,
                                        NULL, 0, NULL, 0, "", 0);
    if (!c) return 0;
    sg_qconn_flush(c); /* generate Initial ClientHello immediately */
    return (uint64_t)(uintptr_t)c;
}

void sagada_quic_conn_destroy(uint64_t conn_h) {
    if (!conn_h) return;
    sg_qconn_free((sg_quic_conn_t *)(uintptr_t)conn_h);
}

bool sagada_quic_conn_feed_udp(uint64_t conn_h, sagada_bytes_t dgram) {
    if (!conn_h || !dgram.data || dgram.len <= 0) return false;
    return sg_qconn_feed_datagram((sg_quic_conn_t *)(uintptr_t)conn_h, dgram.data, dgram.len, "", 0);
}

int64_t sagada_quic_conn_pop_tx(uint64_t conn_h, gs_rref pkt_out) {
    if (!conn_h) return 0;
    sg_quic_conn_t *c = (sg_quic_conn_t *)(uintptr_t)conn_h;
    sg_qconn_flush(c);
    if (c->udp_tx_q.len <= 0) return 0;
    sg_buf_t pkt;
    sg_buf_init(&pkt);
    if (!sg_qdgram_q_pop(&c->udp_tx_q, &pkt, NULL, NULL)) {
        sg_buf_free(&pkt);
        return 0;
    }
    sg_rref_append(pkt_out, pkt.data, pkt.len);
    int64_t n = pkt.len;
    sg_buf_free(&pkt);
    return n;
}

void sagada_quic_conn_on_timeout(uint64_t conn_h) {
    if (conn_h) sg_qconn_on_timeout((sg_quic_conn_t *)(uintptr_t)conn_h);
}

bool sagada_quic_conn_is_established(uint64_t conn_h) {
    if (!conn_h) return false;
    sg_quic_conn_t *c = (sg_quic_conn_t *)(uintptr_t)conn_h;
    return c->handshake_done && c->spaces[SG_QSPACE_APP].tx_keys.valid &&
           c->spaces[SG_QSPACE_APP].rx_keys.valid;
}

bool sagada_quic_conn_is_closed(uint64_t conn_h) {
    return conn_h ? ((sg_quic_conn_t *)(uintptr_t)conn_h)->closed : true;
}

void sagada_quic_conn_alpn(uint64_t conn_h, gs_rref out) {
    if (!conn_h) return;
    sg_quic_conn_t *c = (sg_quic_conn_t *)(uintptr_t)conn_h;
    const unsigned char *proto = NULL;
    unsigned int plen = 0;
    SSL_get0_alpn_selected(c->ssl, &proto, &plen);
    if (proto && plen > 0) sg_rref_append(out, proto, (int64_t)plen);
}

int64_t sagada_quic_conn_peer_max_datagram(uint64_t conn_h) {
    return conn_h ? (int64_t)((sg_quic_conn_t *)(uintptr_t)conn_h)->peer_max_datagram_size : 0;
}

int64_t sagada_quic_conn_retx_count(uint64_t conn_h) {
    return conn_h ? ((sg_quic_conn_t *)(uintptr_t)conn_h)->retx_count : 0;
}

int64_t sagada_quic_conn_migration_count(uint64_t conn_h) {
    return conn_h ? ((sg_quic_conn_t *)(uintptr_t)conn_h)->migration_count : 0;
}

void sagada_quic_conn_drop_next_tx(uint64_t conn_h, int64_t count) {
    if (conn_h) ((sg_quic_conn_t *)(uintptr_t)conn_h)->drop_next_tx = count;
}

void sagada_quic_conn_close(uint64_t conn_h, int64_t app_err, sagada_bytes_t reason) {
    if (!conn_h) return;
    sg_quic_conn_t *c = (sg_quic_conn_t *)(uintptr_t)conn_h;
    c->closed = true;
    c->close_is_app = true;
    c->close_err_code = (uint64_t)(app_err >= 0 ? app_err : 0);
    sg_buf_set(&c->close_reason, reason.data ? reason.data : (const uint8_t *)"", reason.len);
    c->close_queued = true;
    sg_qconn_flush(c);
}

int64_t sagada_quic_stream_open(uint64_t conn_h, bool bidirectional) {
    if (!conn_h) return -1;
    sg_quic_conn_t *c = (sg_quic_conn_t *)(uintptr_t)conn_h;
    uint64_t sid = bidirectional ? c->next_bidi_id : c->next_uni_id;
    if (bidirectional) c->next_bidi_id += 4u;
    else               c->next_uni_id  += 4u;
    if (!sg_qconn_get_or_create_stream(c, sid)) return -1;
    return (int64_t)sid;
}

int64_t sagada_quic_stream_write(uint64_t conn_h, int64_t stream_id,
                                 sagada_bytes_t data, bool fin) {
    if (!conn_h || stream_id < 0) return -1;
    sg_quic_conn_t *c = (sg_quic_conn_t *)(uintptr_t)conn_h;
    sg_quic_stream_t *s = sg_qconn_get_or_create_stream(c, (uint64_t)stream_id);
    if (!s) return -1;
    if (data.data && data.len > 0) {
        if (!sg_buf_append(&s->tx, data.data, data.len)) return -1;
    }
    if (fin) s->tx_fin = true;
    sg_qconn_flush(c);
    return data.len;
}

int64_t sagada_quic_stream_read(uint64_t conn_h, int64_t stream_id,
                                int64_t max_bytes, gs_rref out, bool *fin_out) {
    if (fin_out) *fin_out = false;
    if (!conn_h || stream_id < 0) return -1;
    sg_quic_conn_t *c = (sg_quic_conn_t *)(uintptr_t)conn_h;
    sg_quic_stream_t *s = sg_qconn_find_stream(c, (uint64_t)stream_id);
    if (!s) return 0;
    int64_t avail = s->rx.ordered.len;
    int64_t take = (max_bytes > 0 && avail > max_bytes) ? max_bytes : avail;
    if (take > 0) {
        sg_rref_append(out, s->rx.ordered.data, take);
        sg_qrx_consume(&s->rx, take);
    }
    if (fin_out) {
        *fin_out = s->rx_fin && s->rx.ordered.len == 0 && s->rx.contig_end >= s->rx_final_size;
    }
    return take;
}

void sagada_quic_stream_reset(uint64_t conn_h, int64_t stream_id, int64_t app_err) {
    if (!conn_h || stream_id < 0) return;
    sg_quic_conn_t *c = (sg_quic_conn_t *)(uintptr_t)conn_h;
    sg_quic_stream_t *s = sg_qconn_get_or_create_stream(c, (uint64_t)stream_id);
    if (!s) return;
    s->tx_reset = true;
    s->tx_reset_err = (uint64_t)(app_err >= 0 ? app_err : 0);
    sg_qconn_flush(c);
}

int64_t sagada_quic_stream_count(uint64_t conn_h) {
    return conn_h ? ((sg_quic_conn_t *)(uintptr_t)conn_h)->stream_len : 0;
}

int64_t sagada_quic_stream_id_at(uint64_t conn_h, int64_t idx) {
    if (!conn_h) return -1;
    sg_quic_conn_t *c = (sg_quic_conn_t *)(uintptr_t)conn_h;
    if (idx < 0 || idx >= c->stream_len) return -1;
    return (int64_t)c->streams[idx]->id;
}

bool sagada_quic_stream_has_data(uint64_t conn_h, int64_t stream_id) {
    if (!conn_h || stream_id < 0) return false;
    sg_quic_stream_t *s = sg_qconn_find_stream((sg_quic_conn_t *)(uintptr_t)conn_h, (uint64_t)stream_id);
    return s ? (s->rx.ordered.len > 0 || s->rx_fin) : false;
}

bool sagada_quic_send_datagram(uint64_t conn_h, sagada_bytes_t data) {
    if (!conn_h || !data.data || data.len < 0) return false;
    sg_quic_conn_t *c = (sg_quic_conn_t *)(uintptr_t)conn_h;
    if (data.len > 1180) return false;
    sg_qdgram_q_push(&c->app_dgram_tx, data.data, data.len, "", 0);
    sg_qconn_flush(c);
    return true;
}

int64_t sagada_quic_pop_datagram(uint64_t conn_h, gs_rref out) {
    if (!conn_h) return 0;
    sg_quic_conn_t *c = (sg_quic_conn_t *)(uintptr_t)conn_h;
    if (c->app_dgram_rx.len <= 0) return 0;
    sg_buf_t dg;
    sg_buf_init(&dg);
    if (!sg_qdgram_q_pop(&c->app_dgram_rx, &dg, NULL, NULL)) {
        sg_buf_free(&dg);
        return 0;
    }
    sg_rref_append(out, dg.data, dg.len);
    int64_t n = dg.len;
    sg_buf_free(&dg);
    return n;
}

/* Internal C-to-C bridges used by src/sagada_h3.c (zero copy overhead!) */
int64_t sg_quic_stream_peek_raw(uint64_t conn_h, int64_t stream_id,
                                const uint8_t **data_out, bool *fin_out) {
    if (data_out) *data_out = NULL;
    if (fin_out)  *fin_out  = false;
    if (!conn_h || stream_id < 0) return 0;
    sg_quic_stream_t *s = sg_qconn_find_stream((sg_quic_conn_t *)(uintptr_t)conn_h, (uint64_t)stream_id);
    if (!s) return 0;
    if (data_out) *data_out = s->rx.ordered.data;
    if (fin_out)  *fin_out  = s->rx_fin && s->rx.contig_end >= s->rx_final_size;
    return s->rx.ordered.len;
}

void sg_quic_stream_consume_raw(uint64_t conn_h, int64_t stream_id, int64_t n) {
    if (!conn_h || stream_id < 0 || n <= 0) return;
    sg_quic_stream_t *s = sg_qconn_find_stream((sg_quic_conn_t *)(uintptr_t)conn_h, (uint64_t)stream_id);
    if (s) sg_qrx_consume(&s->rx, n);
}

bool sg_quic_pop_datagram_buf(uint64_t conn_h, sg_buf_t *out) {
    if (!conn_h || !out) return false;
    sg_quic_conn_t *c = (sg_quic_conn_t *)(uintptr_t)conn_h;
    return sg_qdgram_q_pop(&c->app_dgram_rx, out, NULL, NULL);
}
