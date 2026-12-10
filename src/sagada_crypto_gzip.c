/* sagada_crypto_gzip.c — Self-contained C11 cryptographic & compression engine:
 *   - FIPS 180-4 SHA-256 & RFC 2104 HMAC-SHA256
 *   - RFC 8439 ChaCha20-Poly1305 AEAD
 *   - RFC 4648 §5 Base64url (unpadded) for Signed & Private (Encrypted) CookieJar
 *   - RFC 1951 Deflate (LZ77 hash-chain + fixed-Huffman encoder; full stored/fixed/dynamic decoder)
 *   - RFC 1952 GZIP (IEEE CRC-32 + header/trailer)
 * Zero external library dependencies; compiles cleanly on Linux, macOS, and Windows.
 */

#include "sagada_internal.h"

#ifdef _WIN32
#include <bcrypt.h>
#else
#include <fcntl.h>
#include <unistd.h>
#endif

/* ==========================================================================
 * Constant-Time Compare & OS CSPRNG
 * ========================================================================== */

static bool sg_ct_eq(const uint8_t *a, const uint8_t *b, size_t n) {
    uint8_t diff = 0;
    for (size_t i = 0; i < n; i++) {
        diff |= (uint8_t)(a[i] ^ b[i]);
    }
    return diff == 0;
}

static atomic_uint_fast64_t g_nonce_fallback = 0x9e3779b97f4a7c15ULL;

void sg_random_bytes(uint8_t *out, size_t n) {
    if (!out || n == 0) return;
#ifdef _WIN32
    if (BCryptGenRandom(NULL, out, (ULONG)n, BCRYPT_USE_SYSTEM_PREFERRED_RNG) == 0) {
        return;
    }
#else
    int fd = open("/dev/urandom", O_RDONLY);
    if (fd >= 0) {
        size_t got = 0;
        while (got < n) {
            ssize_t r = read(fd, out + got, n - got);
            if (r <= 0) break;
            got += (size_t)r;
        }
        close(fd);
        if (got == n) return;
    }
#endif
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

/* ==========================================================================
 * FIPS 180-4 SHA-256 & RFC 2104 HMAC-SHA256
 * ========================================================================== */

typedef struct {
    uint32_t state[8];
    uint64_t bitlen;
    uint8_t  buf[64];
    size_t   buflen;
} sg_sha256_ctx_t;

static const uint32_t SG_SHA256_K[64] = {
    0x428a2f98u, 0x71374491u, 0xb5c0fbcfu, 0xe9b5dba5u,
    0x3956c25bu, 0x59f111f1u, 0x923f82a4u, 0xab1c5ed5u,
    0xd807aa98u, 0x12835b01u, 0x243185beu, 0x550c7dc3u,
    0x72be5d74u, 0x80deb1feu, 0x9bdc06a7u, 0xc19bf174u,
    0xe49b69c1u, 0xefbe4786u, 0x0fc19dc6u, 0x240ca1ccu,
    0x2de92c6fu, 0x4a7484aau, 0x5cb0a9dcu, 0x76f988dau,
    0x983e5152u, 0xa831c66du, 0xb00327c8u, 0xbf597fc7u,
    0xc6e00bf3u, 0xd5a79147u, 0x06ca6351u, 0x14292967u,
    0x27b70a85u, 0x2e1b2138u, 0x4d2c6dfcu, 0x53380d13u,
    0x650a7354u, 0x766a0abbu, 0x81c2c92eu, 0x92722c85u,
    0xa2bfe8a1u, 0xa81a664bu, 0xc24b8b70u, 0xc76c51a3u,
    0xd192e819u, 0xd6990624u, 0xf40e3585u, 0x106aa070u,
    0x19a4c116u, 0x1e376c08u, 0x2748774cu, 0x34b0bcb5u,
    0x391c0cb3u, 0x4ed8aa4au, 0x5b9cca4fu, 0x682e6ff3u,
    0x748f82eeu, 0x78a5636fu, 0x84c87814u, 0x8cc70208u,
    0x90befffau, 0xa4506cebu, 0xbef9a3f7u, 0xc67178f2u
};

static inline uint32_t sg_rotr32(uint32_t x, unsigned int n) {
    return (x >> n) | (x << (32u - n));
}

static void sg_sha256_transform(sg_sha256_ctx_t *ctx, const uint8_t block[64]) {
    uint32_t w[64];
    for (int i = 0; i < 16; i++) {
        w[i] = ((uint32_t)block[i * 4] << 24) |
               ((uint32_t)block[i * 4 + 1] << 16) |
               ((uint32_t)block[i * 4 + 2] << 8) |
               (uint32_t)block[i * 4 + 3];
    }
    for (int i = 16; i < 64; i++) {
        uint32_t s0 = sg_rotr32(w[i - 15], 7) ^ sg_rotr32(w[i - 15], 18) ^ (w[i - 15] >> 3);
        uint32_t s1 = sg_rotr32(w[i - 2], 17) ^ sg_rotr32(w[i - 2], 19) ^ (w[i - 2] >> 10);
        w[i] = w[i - 16] + s0 + w[i - 7] + s1;
    }
    uint32_t a = ctx->state[0], b = ctx->state[1], c = ctx->state[2], d = ctx->state[3];
    uint32_t e = ctx->state[4], f = ctx->state[5], g = ctx->state[6], h = ctx->state[7];
    for (int i = 0; i < 64; i++) {
        uint32_t S1 = sg_rotr32(e, 6) ^ sg_rotr32(e, 11) ^ sg_rotr32(e, 25);
        uint32_t ch = (e & f) ^ ((~e) & g);
        uint32_t t1 = h + S1 + ch + SG_SHA256_K[i] + w[i];
        uint32_t S0 = sg_rotr32(a, 2) ^ sg_rotr32(a, 13) ^ sg_rotr32(a, 22);
        uint32_t maj = (a & b) ^ (a & c) ^ (b & c);
        uint32_t t2 = S0 + maj;
        h = g; g = f; f = e; e = d + t1;
        d = c; c = b; b = a; a = t1 + t2;
    }
    ctx->state[0] += a; ctx->state[1] += b; ctx->state[2] += c; ctx->state[3] += d;
    ctx->state[4] += e; ctx->state[5] += f; ctx->state[6] += g; ctx->state[7] += h;
}

static void sg_sha256_init(sg_sha256_ctx_t *ctx) {
    ctx->state[0] = 0x6a09e667u; ctx->state[1] = 0xbb67ae85u;
    ctx->state[2] = 0x3c6ef372u; ctx->state[3] = 0xa54ff53au;
    ctx->state[4] = 0x510e527fu; ctx->state[5] = 0x9b05688cu;
    ctx->state[6] = 0x1f83d9abu; ctx->state[7] = 0x5be0cd19u;
    ctx->bitlen = 0;
    ctx->buflen = 0;
}

static void sg_sha256_update(sg_sha256_ctx_t *ctx, const uint8_t *data, size_t len) {
    if (!data || len == 0) return;
    ctx->bitlen += (uint64_t)len * 8ULL;
    size_t i = 0;
    if (ctx->buflen > 0) {
        size_t take = 64 - ctx->buflen;
        if (take > len) take = len;
        memcpy(ctx->buf + ctx->buflen, data, take);
        ctx->buflen += take;
        i += take;
        if (ctx->buflen == 64) {
            sg_sha256_transform(ctx, ctx->buf);
            ctx->buflen = 0;
        }
    }
    while (i + 64 <= len) {
        sg_sha256_transform(ctx, data + i);
        i += 64;
    }
    if (i < len) {
        ctx->buflen = len - i;
        memcpy(ctx->buf, data + i, ctx->buflen);
    }
}

static void sg_sha256_final(sg_sha256_ctx_t *ctx, uint8_t digest[32]) {
    ctx->buf[ctx->buflen++] = 0x80u;
    if (ctx->buflen > 56) {
        memset(ctx->buf + ctx->buflen, 0, 64 - ctx->buflen);
        sg_sha256_transform(ctx, ctx->buf);
        ctx->buflen = 0;
    }
    memset(ctx->buf + ctx->buflen, 0, 56 - ctx->buflen);
    for (int i = 0; i < 8; i++) {
        ctx->buf[56 + i] = (uint8_t)(ctx->bitlen >> (56 - i * 8));
    }
    sg_sha256_transform(ctx, ctx->buf);
    for (int i = 0; i < 8; i++) {
        digest[i * 4]     = (uint8_t)(ctx->state[i] >> 24);
        digest[i * 4 + 1] = (uint8_t)(ctx->state[i] >> 16);
        digest[i * 4 + 2] = (uint8_t)(ctx->state[i] >> 8);
        digest[i * 4 + 3] = (uint8_t)(ctx->state[i]);
    }
}

static void sg_hmac_sha256_raw(const uint8_t *key, size_t key_len,
                               const uint8_t *msg1, size_t len1,
                               const uint8_t *msg2, size_t len2,
                               const uint8_t *msg3, size_t len3,
                               uint8_t mac[32]) {
    uint8_t kpad[64];
    memset(kpad, 0, sizeof(kpad));
    if (key_len > 64) {
        sg_sha256_ctx_t kh;
        sg_sha256_init(&kh);
        sg_sha256_update(&kh, key, key_len);
        sg_sha256_final(&kh, kpad);
    } else if (key_len > 0) {
        memcpy(kpad, key, key_len);
    }
    uint8_t ipad[64], opad[64];
    for (int i = 0; i < 64; i++) {
        ipad[i] = (uint8_t)(kpad[i] ^ 0x36u);
        opad[i] = (uint8_t)(kpad[i] ^ 0x5cu);
    }
    uint8_t inner[32];
    sg_sha256_ctx_t ctx;
    sg_sha256_init(&ctx);
    sg_sha256_update(&ctx, ipad, 64);
    if (msg1 && len1) sg_sha256_update(&ctx, msg1, len1);
    if (msg2 && len2) sg_sha256_update(&ctx, msg2, len2);
    if (msg3 && len3) sg_sha256_update(&ctx, msg3, len3);
    sg_sha256_final(&ctx, inner);

    sg_sha256_init(&ctx);
    sg_sha256_update(&ctx, opad, 64);
    sg_sha256_update(&ctx, inner, 32);
    sg_sha256_final(&ctx, mac);
}

void sagada_sha256(sagada_bytes_t data, gs_rref out) {
    uint8_t digest[32];
    sg_sha256_ctx_t ctx;
    sg_sha256_init(&ctx);
    if (data.data && data.len > 0) sg_sha256_update(&ctx, data.data, (size_t)data.len);
    sg_sha256_final(&ctx, digest);
    sg_rref_append(out, digest, 32);
}

void sagada_hmac_sha256(sagada_bytes_t key, sagada_bytes_t data, gs_rref out) {
    uint8_t mac[32];
    sg_hmac_sha256_raw(key.data, key.len > 0 ? (size_t)key.len : 0,
                       data.data, data.len > 0 ? (size_t)data.len : 0,
                       NULL, 0, NULL, 0, mac);
    sg_rref_append(out, mac, 32);
}

/* ==========================================================================
 * RFC 8439 ChaCha20-Poly1305 AEAD
 * ========================================================================== */

static inline uint32_t sg_le32(const uint8_t *p) {
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) |
           ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}

static inline void sg_put_le32(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)(v & 0xffu);
    p[1] = (uint8_t)((v >> 8) & 0xffu);
    p[2] = (uint8_t)((v >> 16) & 0xffu);
    p[3] = (uint8_t)((v >> 24) & 0xffu);
}

static inline void sg_put_le64(uint8_t *p, uint64_t v) {
    for (int i = 0; i < 8; i++) p[i] = (uint8_t)((v >> (i * 8)) & 0xffu);
}

static inline uint32_t sg_rotl32(uint32_t x, unsigned int n) {
    return (x << n) | (x >> (32u - n));
}

#define SG_QR(a, b, c, d) do { \
    (a) += (b); (d) ^= (a); (d) = sg_rotl32((d), 16); \
    (c) += (d); (b) ^= (c); (b) = sg_rotl32((b), 12); \
    (a) += (b); (d) ^= (a); (d) = sg_rotl32((d), 8);  \
    (c) += (d); (b) ^= (c); (b) = sg_rotl32((b), 7);  \
} while (0)

static void sg_chacha20_block(const uint8_t key[32], uint32_t counter,
                              const uint8_t nonce[12], uint8_t out[64]) {
    uint32_t st[16];
    st[0]  = 0x61707865u; st[1]  = 0x3320646eu;
    st[2]  = 0x79622d32u; st[3]  = 0x6b206574u;
    for (int i = 0; i < 8; i++) st[4 + i] = sg_le32(key + i * 4);
    st[12] = counter;
    st[13] = sg_le32(nonce);
    st[14] = sg_le32(nonce + 4);
    st[15] = sg_le32(nonce + 8);

    uint32_t x[16];
    memcpy(x, st, sizeof(st));
    for (int i = 0; i < 10; i++) {
        SG_QR(x[0], x[4], x[8],  x[12]);
        SG_QR(x[1], x[5], x[9],  x[13]);
        SG_QR(x[2], x[6], x[10], x[14]);
        SG_QR(x[3], x[7], x[11], x[15]);
        SG_QR(x[0], x[5], x[10], x[15]);
        SG_QR(x[1], x[6], x[11], x[12]);
        SG_QR(x[2], x[7], x[8],  x[13]);
        SG_QR(x[3], x[4], x[9],  x[14]);
    }
    for (int i = 0; i < 16; i++) {
        sg_put_le32(out + i * 4, x[i] + st[i]);
    }
}

static void sg_chacha20_xor(const uint8_t key[32], uint32_t counter,
                            const uint8_t nonce[12],
                            const uint8_t *in, uint8_t *out, size_t len) {
    uint8_t ks[64];
    size_t off = 0;
    while (off < len) {
        sg_chacha20_block(key, counter++, nonce, ks);
        size_t take = len - off;
        if (take > 64) take = 64;
        for (size_t i = 0; i < take; i++) {
            out[off + i] = (uint8_t)(in[off + i] ^ ks[i]);
        }
        off += take;
    }
}

/* Poly1305 (Donna-style 26-bit limbs, pure C11 uint64_t arithmetic) */
typedef struct {
    uint32_t r[5];
    uint32_t h[5];
    uint32_t pad[4];
    uint8_t  buf[16];
    size_t   leftover;
} sg_poly1305_t;

static void sg_poly1305_init(sg_poly1305_t *st, const uint8_t key[32]) {
    st->r[0] = (sg_le32(&key[0])) & 0x3ffffffu;
    st->r[1] = (sg_le32(&key[3]) >> 2) & 0x3ffff03u;
    st->r[2] = (sg_le32(&key[6]) >> 4) & 0x3ffc0ffu;
    st->r[3] = (sg_le32(&key[9]) >> 6) & 0x3f03fffu;
    st->r[4] = (sg_le32(&key[12]) >> 8) & 0x00fffffu;
    for (int i = 0; i < 5; i++) st->h[i] = 0;
    for (int i = 0; i < 4; i++) st->pad[i] = sg_le32(&key[16 + i * 4]);
    st->leftover = 0;
}

static void sg_poly1305_blocks(sg_poly1305_t *st, const uint8_t *m, size_t bytes, bool final_block) {
    uint32_t hibit = final_block ? 0u : (1u << 24);
    uint32_t r0 = st->r[0], r1 = st->r[1], r2 = st->r[2], r3 = st->r[3], r4 = st->r[4];
    uint32_t s1 = r1 * 5u, s2 = r2 * 5u, s3 = r3 * 5u, s4 = r4 * 5u;
    uint32_t h0 = st->h[0], h1 = st->h[1], h2 = st->h[2], h3 = st->h[3], h4 = st->h[4];

    while (bytes >= 16) {
        h0 += (sg_le32(m + 0)) & 0x3ffffffu;
        h1 += (sg_le32(m + 3) >> 2) & 0x3ffffffu;
        h2 += (sg_le32(m + 6) >> 4) & 0x3ffffffu;
        h3 += (sg_le32(m + 9) >> 6) & 0x3ffffffu;
        h4 += (sg_le32(m + 12) >> 8) | hibit;

        uint64_t d0 = (uint64_t)h0 * r0 + (uint64_t)h1 * s4 + (uint64_t)h2 * s3 + (uint64_t)h3 * s2 + (uint64_t)h4 * s1;
        uint64_t d1 = (uint64_t)h0 * r1 + (uint64_t)h1 * r0 + (uint64_t)h2 * s4 + (uint64_t)h3 * s3 + (uint64_t)h4 * s2;
        uint64_t d2 = (uint64_t)h0 * r2 + (uint64_t)h1 * r1 + (uint64_t)h2 * r0 + (uint64_t)h3 * s4 + (uint64_t)h4 * s3;
        uint64_t d3 = (uint64_t)h0 * r3 + (uint64_t)h1 * r2 + (uint64_t)h2 * r1 + (uint64_t)h3 * r0 + (uint64_t)h4 * s4;
        uint64_t d4 = (uint64_t)h0 * r4 + (uint64_t)h1 * r3 + (uint64_t)h2 * r2 + (uint64_t)h3 * r1 + (uint64_t)h4 * r0;

        uint32_t c;
        c = (uint32_t)(d0 >> 26); h0 = (uint32_t)d0 & 0x3ffffffu; d1 += c;
        c = (uint32_t)(d1 >> 26); h1 = (uint32_t)d1 & 0x3ffffffu; d2 += c;
        c = (uint32_t)(d2 >> 26); h2 = (uint32_t)d2 & 0x3ffffffu; d3 += c;
        c = (uint32_t)(d3 >> 26); h3 = (uint32_t)d3 & 0x3ffffffu; d4 += c;
        c = (uint32_t)(d4 >> 26); h4 = (uint32_t)d4 & 0x3ffffffu; h0 += c * 5u;
        c = h0 >> 26; h0 &= 0x3ffffffu; h1 += c;

        m += 16;
        bytes -= 16;
    }
    st->h[0] = h0; st->h[1] = h1; st->h[2] = h2; st->h[3] = h3; st->h[4] = h4;
}

static void sg_poly1305_update(sg_poly1305_t *st, const uint8_t *m, size_t bytes) {
    if (!m || bytes == 0) return;
    if (st->leftover > 0) {
        size_t want = 16 - st->leftover;
        if (want > bytes) want = bytes;
        memcpy(st->buf + st->leftover, m, want);
        bytes -= want;
        m += want;
        st->leftover += want;
        if (st->leftover < 16) return;
        sg_poly1305_blocks(st, st->buf, 16, false);
        st->leftover = 0;
    }
    if (bytes >= 16) {
        size_t want = bytes & ~(size_t)15;
        sg_poly1305_blocks(st, m, want, false);
        m += want;
        bytes -= want;
    }
    if (bytes > 0) {
        memcpy(st->buf, m, bytes);
        st->leftover = bytes;
    }
}

static void sg_poly1305_finish(sg_poly1305_t *st, uint8_t mac[16]) {
    if (st->leftover > 0) {
        st->buf[st->leftover] = 1;
        for (size_t i = st->leftover + 1; i < 16; i++) st->buf[i] = 0;
        sg_poly1305_blocks(st, st->buf, 16, true);
    }
    uint32_t h0 = st->h[0], h1 = st->h[1], h2 = st->h[2], h3 = st->h[3], h4 = st->h[4];
    uint32_t c;
    c = h1 >> 26; h1 &= 0x3ffffffu; h2 += c;
    c = h2 >> 26; h2 &= 0x3ffffffu; h3 += c;
    c = h3 >> 26; h3 &= 0x3ffffffu; h4 += c;
    c = h4 >> 26; h4 &= 0x3ffffffu; h0 += c * 5u;
    c = h0 >> 26; h0 &= 0x3ffffffu; h1 += c;

    uint32_t g0 = h0 + 5u; c = g0 >> 26; g0 &= 0x3ffffffu;
    uint32_t g1 = h1 + c;  c = g1 >> 26; g1 &= 0x3ffffffu;
    uint32_t g2 = h2 + c;  c = g2 >> 26; g2 &= 0x3ffffffu;
    uint32_t g3 = h3 + c;  c = g3 >> 26; g3 &= 0x3ffffffu;
    uint32_t g4 = h4 + c - (1u << 26);

    uint32_t mask = (g4 >> 31) - 1u;
    g0 &= mask; g1 &= mask; g2 &= mask; g3 &= mask; g4 &= mask;
    mask = ~mask;
    h0 = (h0 & mask) | g0; h1 = (h1 & mask) | g1;
    h2 = (h2 & mask) | g2; h3 = (h3 & mask) | g3; h4 = (h4 & mask) | g4;

    h0 = (h0) | (h1 << 26);
    h1 = (h1 >> 6) | (h2 << 20);
    h2 = (h2 >> 12) | (h3 << 14);
    h3 = (h3 >> 18) | (h4 << 8);

    uint64_t f;
    f = (uint64_t)h0 + st->pad[0]; h0 = (uint32_t)f;
    f = (uint64_t)h1 + st->pad[1] + (f >> 32); h1 = (uint32_t)f;
    f = (uint64_t)h2 + st->pad[2] + (f >> 32); h2 = (uint32_t)f;
    f = (uint64_t)h3 + st->pad[3] + (f >> 32); h3 = (uint32_t)f;

    sg_put_le32(mac + 0, h0);
    sg_put_le32(mac + 4, h1);
    sg_put_le32(mac + 8, h2);
    sg_put_le32(mac + 12, h3);
}

static void sg_aead_poly1305_tag(const uint8_t key[32], const uint8_t nonce[12],
                                 const uint8_t *aad, size_t aad_len,
                                 const uint8_t *ct, size_t ct_len,
                                 uint8_t tag[16]) {
    uint8_t otk[64];
    sg_chacha20_block(key, 0, nonce, otk);
    sg_poly1305_t p;
    sg_poly1305_init(&p, otk);

    static const uint8_t zeros[16] = {0};
    if (aad && aad_len > 0) {
        sg_poly1305_update(&p, aad, aad_len);
        size_t pad = (16 - (aad_len & 15)) & 15;
        if (pad) sg_poly1305_update(&p, zeros, pad);
    }
    if (ct && ct_len > 0) {
        sg_poly1305_update(&p, ct, ct_len);
        size_t pad = (16 - (ct_len & 15)) & 15;
        if (pad) sg_poly1305_update(&p, zeros, pad);
    }
    uint8_t lens[16];
    sg_put_le64(lens, (uint64_t)aad_len);
    sg_put_le64(lens + 8, (uint64_t)ct_len);
    sg_poly1305_update(&p, lens, 16);
    sg_poly1305_finish(&p, tag);
}

/* Derive a clean 32-byte key from arbitrary-length secret via SHA-256 */
static void sg_derive_key32(const uint8_t *key, int64_t key_len, uint8_t out[32]) {
    if (key && key_len == 32) {
        memcpy(out, key, 32);
        return;
    }
    sg_sha256_ctx_t ctx;
    sg_sha256_init(&ctx);
    if (key && key_len > 0) sg_sha256_update(&ctx, key, (size_t)key_len);
    sg_sha256_final(&ctx, out);
}

/* ==========================================================================
 * Base64url (RFC 4648 §5, unpadded) & Signed / Encrypted Cookie Jar API
 * ========================================================================== */

static const char SG_B64URL[65] =
    "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

static void sg_b64url_encode(const uint8_t *in, size_t len, sg_buf_t *out) {
    size_t i = 0;
    while (i + 3 <= len) {
        uint32_t v = ((uint32_t)in[i] << 16) | ((uint32_t)in[i + 1] << 8) | in[i + 2];
        char tmp[4] = {
            SG_B64URL[(v >> 18) & 63], SG_B64URL[(v >> 12) & 63],
            SG_B64URL[(v >> 6) & 63],  SG_B64URL[v & 63]
        };
        sg_buf_append(out, tmp, 4);
        i += 3;
    }
    size_t rem = len - i;
    if (rem == 1) {
        uint32_t v = (uint32_t)in[i] << 16;
        char tmp[2] = { SG_B64URL[(v >> 18) & 63], SG_B64URL[(v >> 12) & 63] };
        sg_buf_append(out, tmp, 2);
    } else if (rem == 2) {
        uint32_t v = ((uint32_t)in[i] << 16) | ((uint32_t)in[i + 1] << 8);
        char tmp[3] = {
            SG_B64URL[(v >> 18) & 63], SG_B64URL[(v >> 12) & 63], SG_B64URL[(v >> 6) & 63]
        };
        sg_buf_append(out, tmp, 3);
    }
}

static int sg_b64url_val(uint8_t c) {
    if (c >= 'A' && c <= 'Z') return c - 'A';
    if (c >= 'a' && c <= 'z') return c - 'a' + 26;
    if (c >= '0' && c <= '9') return c - '0' + 52;
    if (c == '-') return 62;
    if (c == '_') return 63;
    return -1;
}

static bool sg_b64url_decode(const uint8_t *in, size_t len, sg_buf_t *out) {
    if (len % 4 == 1) return false;
    size_t i = 0;
    while (i + 4 <= len) {
        int a = sg_b64url_val(in[i]),     b = sg_b64url_val(in[i + 1]);
        int c = sg_b64url_val(in[i + 2]), d = sg_b64url_val(in[i + 3]);
        if (a < 0 || b < 0 || c < 0 || d < 0) return false;
        uint32_t v = ((uint32_t)a << 18) | ((uint32_t)b << 12) | ((uint32_t)c << 6) | (uint32_t)d;
        uint8_t tmp[3] = { (uint8_t)(v >> 16), (uint8_t)(v >> 8), (uint8_t)v };
        sg_buf_append(out, tmp, 3);
        i += 4;
    }
    size_t rem = len - i;
    if (rem == 2) {
        int a = sg_b64url_val(in[i]), b = sg_b64url_val(in[i + 1]);
        if (a < 0 || b < 0) return false;
        uint8_t byte0 = (uint8_t)((a << 2) | (b >> 4));
        sg_buf_append_u8(out, byte0);
    } else if (rem == 3) {
        int a = sg_b64url_val(in[i]), b = sg_b64url_val(in[i + 1]), c = sg_b64url_val(in[i + 2]);
        if (a < 0 || b < 0 || c < 0) return false;
        uint8_t tmp[2] = { (uint8_t)((a << 2) | (b >> 4)), (uint8_t)(((b & 15) << 4) | (c >> 2)) };
        sg_buf_append(out, tmp, 2);
    }
    return true;
}

/* Signed cookie wire format: `<base64url(hmac_sha256(key, name + "=" + value))>.<value>` */
void sagada_cookie_sign(sagada_bytes_t key, sagada_bytes_t name,
                        sagada_bytes_t value, gs_rref out) {
    uint8_t k32[32], mac[32];
    sg_derive_key32(key.data, key.len, k32);
    static const uint8_t eq = '=';
    sg_hmac_sha256_raw(k32, 32,
                       name.data, name.len > 0 ? (size_t)name.len : 0,
                       &eq, 1,
                       value.data, value.len > 0 ? (size_t)value.len : 0,
                       mac);
    sg_buf_t b;
    sg_buf_init(&b);
    sg_b64url_encode(mac, 32, &b);
    sg_buf_append_u8(&b, '.');
    if (value.data && value.len > 0) sg_buf_append(&b, value.data, value.len);
    sg_rref_append(out, b.data, b.len);
    sg_buf_free(&b);
}

bool sagada_cookie_verify(sagada_bytes_t key, sagada_bytes_t name,
                          sagada_bytes_t signed_val, gs_rref out) {
    if (!signed_val.data || signed_val.len < 44) return false;
    /* 32-byte HMAC in unpadded base64url is always 43 chars followed by '.' */
    if (signed_val.data[43] != '.') return false;
    sg_buf_t got_mac;
    sg_buf_init(&got_mac);
    if (!sg_b64url_decode(signed_val.data, 43, &got_mac) || got_mac.len != 32) {
        sg_buf_free(&got_mac);
        return false;
    }
    const uint8_t *val = signed_val.data + 44;
    int64_t val_len = signed_val.len - 44;

    uint8_t k32[32], exp_mac[32];
    sg_derive_key32(key.data, key.len, k32);
    static const uint8_t eq = '=';
    sg_hmac_sha256_raw(k32, 32,
                       name.data, name.len > 0 ? (size_t)name.len : 0,
                       &eq, 1,
                       val, val_len > 0 ? (size_t)val_len : 0,
                       exp_mac);
    bool ok = sg_ct_eq(got_mac.data, exp_mac, 32);
    sg_buf_free(&got_mac);
    if (ok && val_len > 0) {
        sg_rref_append(out, val, val_len);
    }
    return ok;
}

/* Private (encrypted) cookie wire format: `base64url(nonce[12] || ciphertext || tag[16])`
 * with AAD = cookie name (prevents cross-cookie transplant attacks). */
void sagada_cookie_encrypt(sagada_bytes_t key, sagada_bytes_t name,
                           sagada_bytes_t plaintext, gs_rref out) {
    uint8_t k32[32], nonce[12], tag[16];
    sg_derive_key32(key.data, key.len, k32);
    sg_random_bytes(nonce, 12);

    size_t plen = plaintext.len > 0 ? (size_t)plaintext.len : 0;
    size_t raw_len = 12 + plen + 16;
    uint8_t *raw = (uint8_t *)malloc(raw_len);
    if (!raw) return;
    memcpy(raw, nonce, 12);
    if (plen > 0) {
        sg_chacha20_xor(k32, 1, nonce, plaintext.data, raw + 12, plen);
    }
    sg_aead_poly1305_tag(k32, nonce,
                         name.data, name.len > 0 ? (size_t)name.len : 0,
                         raw + 12, plen, tag);
    memcpy(raw + 12 + plen, tag, 16);

    sg_buf_t b;
    sg_buf_init(&b);
    sg_b64url_encode(raw, raw_len, &b);
    sg_rref_append(out, b.data, b.len);
    sg_buf_free(&b);
    free(raw);
}

bool sagada_cookie_decrypt(sagada_bytes_t key, sagada_bytes_t name,
                           sagada_bytes_t sealed, gs_rref out) {
    if (!sealed.data || sealed.len <= 0) return false;
    sg_buf_t raw;
    sg_buf_init(&raw);
    if (!sg_b64url_decode(sealed.data, (size_t)sealed.len, &raw) || raw.len < 28) {
        sg_buf_free(&raw);
        return false;
    }
    const uint8_t *nonce = raw.data;
    size_t ct_len = (size_t)(raw.len - 28);
    const uint8_t *ct = raw.data + 12;
    const uint8_t *got_tag = raw.data + 12 + ct_len;

    uint8_t k32[32], exp_tag[16];
    sg_derive_key32(key.data, key.len, k32);
    sg_aead_poly1305_tag(k32, nonce,
                         name.data, name.len > 0 ? (size_t)name.len : 0,
                         ct, ct_len, exp_tag);
    if (!sg_ct_eq(got_tag, exp_tag, 16)) {
        sg_buf_free(&raw);
        return false;
    }
    if (ct_len > 0) {
        uint8_t *pt = (uint8_t *)malloc(ct_len);
        if (!pt) { sg_buf_free(&raw); return false; }
        sg_chacha20_xor(k32, 1, nonce, ct, pt, ct_len);
        sg_rref_append(out, pt, (int64_t)ct_len);
        free(pt);
    }
    sg_buf_free(&raw);
    return true;
}

/* ==========================================================================
 * IEEE CRC-32 + RFC 1951 Deflate (LZ77 + Fixed Huffman) + RFC 1952 GZIP
 * ========================================================================== */

static uint32_t sg_crc32(const uint8_t *data, size_t len) {
    uint32_t crc = 0xffffffffu;
    for (size_t i = 0; i < len; i++) {
        crc ^= data[i];
        for (int b = 0; b < 8; b++) {
            uint32_t mask = 0u - (crc & 1u);
            crc = (crc >> 1) ^ (0xedb88320u & mask);
        }
    }
    return ~crc;
}

typedef struct {
    sg_buf_t *out;
    uint32_t  bitbuf;
    int       bitcnt;
} sg_bitw_t;

static void sg_bitw_put(sg_bitw_t *bw, uint32_t bits, int nbits) {
    bw->bitbuf |= (bits << bw->bitcnt);
    bw->bitcnt += nbits;
    while (bw->bitcnt >= 8) {
        sg_buf_append_u8(bw->out, (uint8_t)(bw->bitbuf & 0xffu));
        bw->bitbuf >>= 8;
        bw->bitcnt -= 8;
    }
}

static void sg_bitw_flush(sg_bitw_t *bw) {
    if (bw->bitcnt > 0) {
        sg_buf_append_u8(bw->out, (uint8_t)(bw->bitbuf & 0xffu));
        bw->bitbuf = 0;
        bw->bitcnt = 0;
    }
}

static uint32_t sg_revbits(uint32_t v, int n) {
    uint32_t r = 0;
    for (int i = 0; i < n; i++) {
        r = (r << 1) | (v & 1u);
        v >>= 1;
    }
    return r;
}

/* Fixed Huffman literal/length symbol emission (RFC 1951 §3.2.6) */
static void sg_put_fixed_litlen(sg_bitw_t *bw, int sym) {
    if (sym <= 143) {
        sg_bitw_put(bw, sg_revbits((uint32_t)(0x30 + sym), 8), 8);
    } else if (sym <= 255) {
        sg_bitw_put(bw, sg_revbits((uint32_t)(0x190 + (sym - 144)), 9), 9);
    } else if (sym <= 279) {
        sg_bitw_put(bw, sg_revbits((uint32_t)(sym - 256), 7), 7);
    } else {
        sg_bitw_put(bw, sg_revbits((uint32_t)(0xc0 + (sym - 280)), 8), 8);
    }
}

static const uint16_t SG_LEN_BASE[29] = {
    3, 4, 5, 6, 7, 8, 9, 10, 11, 13, 15, 17, 19, 23, 27, 31,
    35, 43, 51, 59, 67, 83, 99, 115, 131, 163, 195, 227, 258
};
static const uint8_t SG_LEN_EXTRA[29] = {
    0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 2, 2,
    3, 3, 3, 3, 4, 4, 4, 4, 5, 5, 5, 5, 0
};
static const uint16_t SG_DIST_BASE[30] = {
    1, 2, 3, 4, 5, 7, 9, 13, 17, 25, 33, 49, 65, 97, 129, 193,
    257, 385, 513, 769, 1025, 1537, 2049, 3073, 4097, 6145, 8193, 12289, 16385, 24577
};
static const uint8_t SG_DIST_EXTRA[30] = {
    0, 0, 0, 0, 1, 1, 2, 2, 3, 3, 4, 4, 5, 5, 6, 6,
    7, 7, 8, 8, 9, 9, 10, 10, 11, 11, 12, 12, 13, 13
};

static void sg_put_match(sg_bitw_t *bw, int match_len, int match_dist) {
    int li = 0;
    while (li < 28 && SG_LEN_BASE[li + 1] <= match_len) li++;
    sg_put_fixed_litlen(bw, 257 + li);
    if (SG_LEN_EXTRA[li] > 0) {
        sg_bitw_put(bw, (uint32_t)(match_len - SG_LEN_BASE[li]), SG_LEN_EXTRA[li]);
    }
    int di = 0;
    while (di < 29 && SG_DIST_BASE[di + 1] <= match_dist) di++;
    sg_bitw_put(bw, sg_revbits((uint32_t)di, 5), 5);
    if (SG_DIST_EXTRA[di] > 0) {
        sg_bitw_put(bw, (uint32_t)(match_dist - SG_DIST_BASE[di]), SG_DIST_EXTRA[di]);
    }
}

/* Fast LZ77 + Fixed Huffman RFC 1951 raw deflate encoder */
void sg_deflate_compress_buf(const uint8_t *in, int64_t in_len, sg_buf_t *out) {
    sg_bitw_t bw = { out, 0, 0 };
    /* BFINAL=1, BTYPE=01 (fixed Huffman) */
    sg_bitw_put(&bw, 1, 1);
    sg_bitw_put(&bw, 1, 2);

    if (in && in_len > 0) {
        /* 8192-entry single-slot hash table for 3-byte LZ77 matching */
        enum { HASH_BITS = 13, HASH_SIZE = 1 << HASH_BITS };
        int32_t *head = (int32_t *)malloc(HASH_SIZE * sizeof(int32_t));
        if (head) {
            for (int i = 0; i < HASH_SIZE; i++) head[i] = -1;
        }
        int64_t pos = 0;
        while (pos < in_len) {
            int best_len = 0;
            int best_dist = 0;
            if (head && pos + 3 <= in_len) {
                uint32_t h = (((uint32_t)in[pos] << 10) ^
                              ((uint32_t)in[pos + 1] << 5) ^
                              (uint32_t)in[pos + 2]) & (HASH_SIZE - 1);
                int32_t prev = head[h];
                head[h] = (int32_t)pos;
                if (prev >= 0) {
                    int64_t dist = pos - prev;
                    if (dist >= 1 && dist <= 32768) {
                        int64_t max_l = in_len - pos;
                        if (max_l > 258) max_l = 258;
                        int ml = 0;
                        while (ml < max_l && in[prev + ml] == in[pos + ml]) ml++;
                        if (ml >= 3) {
                            best_len = ml;
                            best_dist = (int)dist;
                        }
                    }
                }
            }
            if (best_len >= 3) {
                sg_put_match(&bw, best_len, best_dist);
                if (head) {
                    for (int k = 1; k < best_len && pos + k + 3 <= in_len; k++) {
                        uint32_t hk = (((uint32_t)in[pos + k] << 10) ^
                                       ((uint32_t)in[pos + k + 1] << 5) ^
                                       (uint32_t)in[pos + k + 2]) & (HASH_SIZE - 1);
                        head[hk] = (int32_t)(pos + k);
                    }
                }
                pos += best_len;
            } else {
                sg_put_fixed_litlen(&bw, in[pos]);
                pos++;
            }
        }
        free(head);
    }

    sg_put_fixed_litlen(&bw, 256); /* End of block */
    sg_bitw_flush(&bw);
}

void sg_gzip_compress_buf(const uint8_t *in, int64_t in_len, sg_buf_t *out) {
    /* RFC 1952 10-byte GZIP header */
    static const uint8_t hdr[10] = { 0x1f, 0x8b, 0x08, 0x00, 0, 0, 0, 0, 0x00, 0xff };
    sg_buf_append(out, hdr, 10);
    sg_deflate_compress_buf(in, in_len, out);
    uint32_t crc = sg_crc32(in ? in : (const uint8_t *)"", in_len > 0 ? (size_t)in_len : 0);
    uint32_t isize = (uint32_t)(in_len > 0 ? (uint64_t)in_len : 0ULL);
    uint8_t trl[8];
    sg_put_le32(trl, crc);
    sg_put_le32(trl + 4, isize);
    sg_buf_append(out, trl, 8);
}

/* Full RFC 1951 Deflate Decompressor (Stored + Fixed Huffman + Dynamic Huffman) */
typedef struct {
    const uint8_t *in;
    size_t         len;
    size_t         pos;
    uint32_t       bitbuf;
    int            bitcnt;
    bool           err;
} sg_bitr_t;

static uint32_t sg_bitr_get(sg_bitr_t *br, int n) {
    while (br->bitcnt < n) {
        if (br->pos >= br->len) { br->err = true; return 0; }
        br->bitbuf |= ((uint32_t)br->in[br->pos++] << br->bitcnt);
        br->bitcnt += 8;
    }
    uint32_t v = br->bitbuf & ((1u << n) - 1u);
    br->bitbuf >>= n;
    br->bitcnt -= n;
    return v;
}

typedef struct {
    uint16_t count[16];
    uint16_t symbol[288];
} sg_huff_t;

static bool sg_huff_build(sg_huff_t *h, const uint8_t *lengths, int nsyms) {
    for (int i = 0; i < 16; i++) h->count[i] = 0;
    for (int i = 0; i < nsyms; i++) {
        if (lengths[i] > 15) return false;
        h->count[lengths[i]]++;
    }
    if (h->count[0] == nsyms) return true;
    int left = 1;
    for (int len = 1; len <= 15; len++) {
        left <<= 1;
        left -= h->count[len];
        if (left < 0) return false;
    }
    uint16_t offs[16];
    offs[1] = 0;
    for (int len = 1; len < 15; len++) offs[len + 1] = (uint16_t)(offs[len] + h->count[len]);
    for (int sym = 0; sym < nsyms; sym++) {
        if (lengths[sym] != 0) h->symbol[offs[lengths[sym]]++] = (uint16_t)sym;
    }
    return true;
}

static int sg_huff_decode(sg_bitr_t *br, const sg_huff_t *h) {
    int code = 0, first = 0, index = 0;
    for (int len = 1; len <= 15; len++) {
        code |= (int)sg_bitr_get(br, 1);
        if (br->err) return -1;
        int cnt = h->count[len];
        if (code - cnt < first) {
            return h->symbol[index + (code - first)];
        }
        index += cnt;
        first = (first + cnt) << 1;
        code <<= 1;
    }
    br->err = true;
    return -1;
}

static bool sg_inflate_codes(sg_bitr_t *br, const sg_huff_t *lencode, const sg_huff_t *distcode,
                             sg_buf_t *out, int64_t max_out) {
    for (;;) {
        int sym = sg_huff_decode(br, lencode);
        if (sym < 0) return false;
        if (sym < 256) {
            if (max_out > 0 && out->len >= max_out) return false;
            sg_buf_append_u8(out, (uint8_t)sym);
        } else if (sym == 256) {
            return true;
        } else {
            sym -= 257;
            if (sym >= 29) return false;
            int mlen = (int)SG_LEN_BASE[sym] + (int)sg_bitr_get(br, SG_LEN_EXTRA[sym]);
            int dsym = sg_huff_decode(br, distcode);
            if (dsym < 0 || dsym >= 30 || br->err) return false;
            int dist = (int)SG_DIST_BASE[dsym] + (int)sg_bitr_get(br, SG_DIST_EXTRA[dsym]);
            if (br->err || dist <= 0 || dist > out->len) return false;
            if (max_out > 0 && out->len + mlen > max_out) return false;
            for (int i = 0; i < mlen; i++) {
                uint8_t b = out->data[out->len - dist];
                sg_buf_append_u8(out, b);
            }
        }
    }
}

bool sg_deflate_decompress_buf(const uint8_t *in, int64_t in_len, sg_buf_t *out, int64_t max_out) {
    if (!in || in_len <= 0) return false;
    sg_bitr_t br = { in, (size_t)in_len, 0, 0, 0, false };
    uint32_t bfinal = 0;
    do {
        bfinal = sg_bitr_get(&br, 1);
        uint32_t btype = sg_bitr_get(&br, 2);
        if (br.err) return false;
        if (btype == 0) {
            br.bitbuf = 0; br.bitcnt = 0;
            if (br.pos + 4 > br.len) return false;
            uint16_t len = (uint16_t)(br.in[br.pos] | ((uint16_t)br.in[br.pos + 1] << 8));
            uint16_t nlen = (uint16_t)(br.in[br.pos + 2] | ((uint16_t)br.in[br.pos + 3] << 8));
            br.pos += 4;
            if ((uint16_t)(len ^ 0xffffu) != nlen || br.pos + len > br.len) return false;
            if (max_out > 0 && out->len + len > max_out) return false;
            sg_buf_append(out, br.in + br.pos, len);
            br.pos += len;
        } else if (btype == 1) {
            uint8_t ll[288], dl[30];
            for (int i = 0; i <= 143; i++) ll[i] = 8;
            for (int i = 144; i <= 255; i++) ll[i] = 9;
            for (int i = 256; i <= 279; i++) ll[i] = 7;
            for (int i = 280; i <= 287; i++) ll[i] = 8;
            for (int i = 0; i < 30; i++) dl[i] = 5;
            sg_huff_t lh, dh;
            if (!sg_huff_build(&lh, ll, 288) || !sg_huff_build(&dh, dl, 30)) return false;
            if (!sg_inflate_codes(&br, &lh, &dh, out, max_out)) return false;
        } else if (btype == 2) {
            int nlen  = (int)sg_bitr_get(&br, 5) + 257;
            int ndist = (int)sg_bitr_get(&br, 5) + 1;
            int ncode = (int)sg_bitr_get(&br, 4) + 4;
            if (br.err || nlen > 286 || ndist > 30) return false;
            static const uint8_t order[19] = {
                16, 17, 18, 0, 8, 7, 9, 6, 10, 5, 11, 4, 12, 3, 13, 2, 14, 1, 15
            };
            uint8_t clen[19];
            memset(clen, 0, sizeof(clen));
            for (int i = 0; i < ncode; i++) clen[order[i]] = (uint8_t)sg_bitr_get(&br, 3);
            if (br.err) return false;
            sg_huff_t ch;
            if (!sg_huff_build(&ch, clen, 19)) return false;
            uint8_t lengths[320];
            int idx = 0;
            while (idx < nlen + ndist) {
                int sym = sg_huff_decode(&br, &ch);
                if (sym < 0) return false;
                if (sym < 16) {
                    lengths[idx++] = (uint8_t)sym;
                } else {
                    uint8_t rep_val = 0;
                    int rep_cnt = 0;
                    if (sym == 16) {
                        if (idx == 0) return false;
                        rep_val = lengths[idx - 1];
                        rep_cnt = 3 + (int)sg_bitr_get(&br, 2);
                    } else if (sym == 17) {
                        rep_cnt = 3 + (int)sg_bitr_get(&br, 3);
                    } else {
                        rep_cnt = 11 + (int)sg_bitr_get(&br, 7);
                    }
                    if (br.err || idx + rep_cnt > nlen + ndist) return false;
                    while (rep_cnt-- > 0) lengths[idx++] = rep_val;
                }
            }
            sg_huff_t lh, dh;
            if (!sg_huff_build(&lh, lengths, nlen) ||
                !sg_huff_build(&dh, lengths + nlen, ndist)) return false;
            if (!sg_inflate_codes(&br, &lh, &dh, out, max_out)) return false;
        } else {
            return false;
        }
    } while (!bfinal);
    return !br.err;
}

bool sg_gzip_decompress_buf(const uint8_t *in, int64_t in_len, sg_buf_t *out, int64_t max_out) {
    if (!in || in_len < 18) return false;
    if (in[0] != 0x1f || in[1] != 0x8b || in[2] != 0x08) return false;
    uint8_t flg = in[3];
    int64_t pos = 10;
    if (flg & 0x04) { /* FEXTRA */
        if (pos + 2 > in_len) return false;
        int64_t xlen = (int64_t)in[pos] | ((int64_t)in[pos + 1] << 8);
        pos += 2 + xlen;
    }
    if (flg & 0x08) { /* FNAME */
        while (pos < in_len && in[pos] != 0) pos++;
        pos++;
    }
    if (flg & 0x10) { /* FCOMMENT */
        while (pos < in_len && in[pos] != 0) pos++;
        pos++;
    }
    if (flg & 0x02) { /* FHCRC */
        pos += 2;
    }
    if (pos + 8 > in_len) return false;
    int64_t start_len = out->len;
    if (!sg_deflate_decompress_buf(in + pos, in_len - pos - 8, out, max_out)) return false;
    int64_t produced = out->len - start_len;
    uint32_t exp_crc   = sg_le32(in + in_len - 8);
    uint32_t exp_isize = sg_le32(in + in_len - 4);
    uint32_t got_crc   = sg_crc32(produced > 0 ? (out->data + start_len) : (const uint8_t *)"", (size_t)produced);
    if (got_crc != exp_crc || (uint32_t)produced != exp_isize) return false;
    return true;
}

void sagada_deflate_compress(sagada_bytes_t in, gs_rref out) {
    sg_buf_t b;
    sg_buf_init(&b);
    sg_deflate_compress_buf(in.data, in.len, &b);
    sg_rref_append(out, b.data, b.len);
    sg_buf_free(&b);
}

bool sagada_deflate_decompress(sagada_bytes_t in, int64_t max_out, gs_rref out) {
    sg_buf_t b;
    sg_buf_init(&b);
    bool ok = sg_deflate_decompress_buf(in.data, in.len, &b, max_out);
    if (ok && b.len > 0) sg_rref_append(out, b.data, b.len);
    sg_buf_free(&b);
    return ok;
}

void sagada_gzip_compress(sagada_bytes_t in, gs_rref out) {
    sg_buf_t b;
    sg_buf_init(&b);
    sg_gzip_compress_buf(in.data, in.len, &b);
    sg_rref_append(out, b.data, b.len);
    sg_buf_free(&b);
}

bool sagada_gzip_decompress(sagada_bytes_t in, int64_t max_out, gs_rref out) {
    sg_buf_t b;
    sg_buf_init(&b);
    bool ok = sg_gzip_decompress_buf(in.data, in.len, &b, max_out);
    if (ok && b.len > 0) sg_rref_append(out, b.data, b.len);
    sg_buf_free(&b);
    return ok;
}
