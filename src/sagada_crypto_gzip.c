/* sagada_crypto_gzip.c — Thin OpenSSL EVP cryptographic & CSPRNG shim:
 *   - CSPRNG (`sg_random_bytes` / `sagada_random_bytes`) via OpenSSL `RAND_bytes`
 *   - FIPS 180-4 SHA-256 (`sagada_sha256`) via `EVP_Digest`
 *   - RFC 2104 HMAC-SHA256 (`sagada_hmac_sha256`) via `HMAC`
 *   - RFC 8439 ChaCha20-Poly1305 AEAD (`sagada_aead_seal` / `sagada_aead_open`)
 *
 * Cookie wire formats (Base64URL) live in cookies.goose; RFC 1951/1952
 * Deflate & GZIP live in compression.goose.
 */

#include "sagada_internal.h"

#include <openssl/evp.h>
#include <openssl/hmac.h>
#include <openssl/rand.h>

static atomic_uint_fast64_t g_nonce_fallback = 0x9e3779b97f4a7c15ULL;

void sg_random_bytes(uint8_t *out, size_t n) {
    if (!out || n == 0) return;
    if (n <= (size_t)INT32_MAX && RAND_bytes(out, (int)n) == 1) {
        return;
    }
    /* Fallback: splitmix64 seeded with monotonic clock + atomic counter */
    uint64_t s = (uint64_t)sagada_monotonic_ns() ^
                 atomic_fetch_add_explicit(&g_nonce_fallback, 1, memory_order_relaxed);
    for (size_t i = 0; i < n; i++) {
        s += 0x9e3779b97f4a7c15ULL;
        uint64_t z = s;
        z = (z ^ (z >> 30)) * 0xbf58476d1ce4e5b9ULL;
        z = (z ^ (z >> 27)) * 0x94d049bb133111ebULL;
        out[i] = (uint8_t)(z ^ (z >> 31));
    }
}

void sagada_random_bytes(int64_t n, gs_rref out) {
    if (n <= 0 || n > 65536) return;
    uint8_t stack_buf[256];
    uint8_t *buf = (n <= (int64_t)sizeof(stack_buf)) ? stack_buf : (uint8_t *)malloc((size_t)n);
    if (!buf) return;
    sg_random_bytes(buf, (size_t)n);
    sg_rref_append(out, buf, n);
    if (buf != stack_buf) free(buf);
}

void sagada_sha256(sagada_bytes_t data, gs_rref out) {
    uint8_t digest[32];
    unsigned int dlen = 0;
    const uint8_t *p = (data.data && data.len > 0) ? data.data : (const uint8_t *)"";
    size_t len = data.len > 0 ? (size_t)data.len : 0;
    if (EVP_Digest(p, len, digest, &dlen, EVP_sha256(), NULL) == 1 && dlen == 32) {
        sg_rref_append(out, digest, 32);
    }
}

void sagada_hmac_sha256(sagada_bytes_t key, sagada_bytes_t data, gs_rref out) {
    uint8_t mac[32];
    unsigned int mlen = 0;
    const uint8_t *kp = (key.data && key.len > 0) ? key.data : (const uint8_t *)"";
    int klen = key.len > 0 ? (int)key.len : 0;
    const uint8_t *dp = (data.data && data.len > 0) ? data.data : (const uint8_t *)"";
    size_t dlen = data.len > 0 ? (size_t)data.len : 0;
    if (HMAC(EVP_sha256(), kp, klen, dp, dlen, mac, &mlen) != NULL && mlen == 32) {
        sg_rref_append(out, mac, 32);
    }
}

bool sagada_aead_seal(sagada_bytes_t key32, sagada_bytes_t nonce12,
                      sagada_bytes_t aad, sagada_bytes_t plaintext, gs_rref out) {
    if (!key32.data || key32.len != 32 || !nonce12.data || nonce12.len != 12) return false;
    if (plaintext.len < 0 || aad.len < 0) return false;

    EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
    if (!ctx) return false;

    bool ok = false;
    size_t plen = (size_t)plaintext.len;
    uint8_t *buf = (uint8_t *)malloc(plen + 16);
    if (!buf) { EVP_CIPHER_CTX_free(ctx); return false; }

    int outl = 0, finl = 0;
    if (EVP_EncryptInit_ex(ctx, EVP_chacha20_poly1305(), NULL, NULL, NULL) == 1 &&
        EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_AEAD_SET_IVLEN, 12, NULL) == 1 &&
        EVP_EncryptInit_ex(ctx, NULL, NULL, key32.data, nonce12.data) == 1) {
        bool aad_ok = true;
        if (aad.data && aad.len > 0) {
            aad_ok = (EVP_EncryptUpdate(ctx, NULL, &outl, aad.data, (int)aad.len) == 1);
        }
        bool enc_ok = aad_ok;
        outl = 0;
        if (enc_ok && plen > 0 && plaintext.data) {
            enc_ok = (EVP_EncryptUpdate(ctx, buf, &outl, plaintext.data, (int)plen) == 1);
        }
        if (enc_ok &&
            EVP_EncryptFinal_ex(ctx, buf + outl, &finl) == 1 &&
            EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_AEAD_GET_TAG, 16, buf + outl + finl) == 1) {
            sg_rref_append(out, buf, (int64_t)(outl + finl + 16));
            ok = true;
        }
    }

    free(buf);
    EVP_CIPHER_CTX_free(ctx);
    return ok;
}

bool sagada_aead_open(sagada_bytes_t key32, sagada_bytes_t nonce12,
                      sagada_bytes_t aad, sagada_bytes_t ct_and_tag, gs_rref out) {
    if (!key32.data || key32.len != 32 || !nonce12.data || nonce12.len != 12) return false;
    if (!ct_and_tag.data || ct_and_tag.len < 16 || aad.len < 0) return false;

    EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
    if (!ctx) return false;

    bool ok = false;
    size_t ct_len = (size_t)(ct_and_tag.len - 16);
    uint8_t tag[16];
    memcpy(tag, ct_and_tag.data + ct_len, 16);
    uint8_t *pt = ct_len > 0 ? (uint8_t *)malloc(ct_len) : NULL;
    if (ct_len > 0 && !pt) { EVP_CIPHER_CTX_free(ctx); return false; }

    int outl = 0, finl = 0;
    if (EVP_DecryptInit_ex(ctx, EVP_chacha20_poly1305(), NULL, NULL, NULL) == 1 &&
        EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_AEAD_SET_IVLEN, 12, NULL) == 1 &&
        EVP_DecryptInit_ex(ctx, NULL, NULL, key32.data, nonce12.data) == 1) {
        bool aad_ok = true;
        if (aad.data && aad.len > 0) {
            aad_ok = (EVP_DecryptUpdate(ctx, NULL, &outl, aad.data, (int)aad.len) == 1);
        }
        bool dec_ok = aad_ok;
        outl = 0;
        if (dec_ok && ct_len > 0) {
            dec_ok = (EVP_DecryptUpdate(ctx, pt, &outl, ct_and_tag.data, (int)ct_len) == 1);
        }
        uint8_t dummy = 0;
        uint8_t *fin_dst = pt ? (pt + outl) : &dummy;
        if (dec_ok &&
            EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_AEAD_SET_TAG, 16, tag) == 1 &&
            EVP_DecryptFinal_ex(ctx, fin_dst, &finl) == 1) {
            if (outl + finl > 0) sg_rref_append(out, pt, (int64_t)(outl + finl));
            ok = true;
        }
    }

    free(pt);
    EVP_CIPHER_CTX_free(ctx);
    return ok;
}
