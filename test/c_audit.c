/* test/c_audit.c — Standalone C11 sanitizer harness (ASan + UBSan + TSan)
 * exercising all 4 native sagada engine modules under single- and multi-threaded stress:
 *   - src/sagada_http.c   (request/response, chunked, query, form, cookies, multipart, base64, url)
 *   - src/sagada_router.c (radix tree, nest/merge, 405+Allow, HEAD, CORS, NormalizePath, concurrent reads)
 *   - src/sagada_state.c  (concurrent StateStore rwlock, RateLimiter, ServerMetrics, request IDs)
 *   - src/sagada_ws.c     (RFC 6455 SHA-1+Base64, masked/fragmented frame reassembly, ping/pong/close)
 */
#define _POSIX_C_SOURCE 200809L
#include "sagada.h"

#include <assert.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* Minimal gs_bld_append implementation backed by a dynamic test buffer */
struct audit_buf {
    uint8_t *data;
    int64_t  len;
    int64_t  cap;
};

void gs_bld_append(gs_rref out, const void *data, int64_t len) {
    struct audit_buf *b = (struct audit_buf *)out;
    if (!b || !data || len <= 0) return;
    if (b->len + len + 1 > b->cap) {
        int64_t nc = b->cap ? b->cap * 2 : 64;
        while (nc < b->len + len + 1) nc *= 2;
        uint8_t *p = (uint8_t *)realloc(b->data, (size_t)nc);
        assert(p != NULL);
        b->data = p;
        b->cap  = nc;
    }
    memcpy(b->data + b->len, data, (size_t)len);
    b->len += len;
    b->data[b->len] = 0;
}

static void ab_reset(struct audit_buf *b) {
    b->len = 0;
    if (b->data) b->data[0] = 0;
}

static void ab_free(struct audit_buf *b) {
    free(b->data);
    b->data = NULL;
    b->len = b->cap = 0;
}

static sagada_bytes_t sb(const char *s) {
    sagada_bytes_t r;
    r.data = (const uint8_t *)s;
    r.len  = (int64_t)strlen(s);
    return r;
}

static void test_http_engine(void) {
    struct audit_buf out = {0};

    uint64_t req = sagada_req_create();
    const char *raw =
        "POST /api/upload?tag=a%20b&tag=c&n=42 HTTP/1.1\r\n"
        "Host: localhost\r\n"
        "Cookie: sid=xyz123; theme=dark\r\n"
        "Transfer-Encoding: chunked\r\n"
        "Expect: 100-continue\r\n"
        "Content-Type: multipart/form-data; boundary=----B\r\n\r\n";

    int64_t consumed = sagada_req_parse_head(req, sb(raw), 100, 65536, 8192);
    assert(consumed == (int64_t)strlen(raw));
    assert(sagada_req_method(req) == SAGADA_METHOD_POST);
    assert(sagada_req_is_chunked(req));
    assert(sagada_req_expect_continue(req));

    /* Feed multipart body via chunked encoding (split across two chunks) */
    const char *mp =
        "------B\r\n"
        "Content-Disposition: form-data; name=\"title\"\r\n\r\n"
        "Sagada\r\n"
        "------B\r\n"
        "Content-Disposition: form-data; name=\"file\"; filename=\"a.txt\"\r\n"
        "Content-Type: text/plain\r\n\r\n"
        "HELLO\r\n"
        "------B--\r\n";
    size_t mp_len = strlen(mp);
    char chunked[1024];
    int n = snprintf(chunked, sizeof(chunked), "%zx\r\n%s\r\n0\r\n\r\n", mp_len, mp);
    assert(n > 0 && (size_t)n < sizeof(chunked));

    /* Feed byte-by-byte to stress incremental chunked parser */
    int64_t chk_rc = 0;
    for (int i = 0; i < n; i++) {
        sagada_bytes_t one = { (const uint8_t *)&chunked[i], 1 };
        int64_t c = 0;
        chk_rc = sagada_req_feed_chunked(req, one, 1024 * 1024, &c);
        assert(chk_rc >= 0);
    }
    assert(chk_rc == 1);

    /* Query & cookies & multipart */
    ab_reset(&out);
    assert(sagada_req_query_get(req, sb("tag"), &out));
    assert(strcmp((char *)out.data, "a b") == 0);
    assert(sagada_req_query_count_for(req, sb("tag")) == 2);

    ab_reset(&out);
    assert(sagada_req_cookie_get(req, sb("sid"), &out));
    assert(strcmp((char *)out.data, "xyz123") == 0);

    assert(sagada_req_multipart_count(req) == 2);
    ab_reset(&out);
    assert(sagada_req_multipart_filename(req, 1, &out));
    assert(strcmp((char *)out.data, "a.txt") == 0);
    ab_reset(&out);
    assert(sagada_req_multipart_data(req, 1, &out));
    assert(strcmp((char *)out.data, "HELLO") == 0);

    /* Extensions & Base64 */
    sagada_req_ext_set(req, sb("user"), sb("alice"));
    sagada_req_ext_set_i64(req, sb("uid"), 7);
    int64_t uid = 0;
    assert(sagada_req_ext_get_i64(req, sb("uid"), &uid) && uid == 7);

    ab_reset(&out);
    sagada_base64_encode(sb("sagada:goose"), &out);
    struct audit_buf dec = {0};
    assert(sagada_base64_decode((sagada_bytes_t){ out.data, out.len }, &dec));
    assert(strcmp((char *)dec.data, "sagada:goose") == 0);
    ab_free(&dec);

    /* Response serialization & HEAD stripping */
    uint64_t resp = sagada_resp_create(200);
    sagada_resp_set_header(resp, sb("Content-Type"), sb("text/plain"));
    sagada_resp_set_body(resp, sb("hello world"));
    sagada_resp_set_head_only(resp, true);
    ab_reset(&out);
    sagada_resp_serialize(resp, true, &out);
    assert(strstr((char *)out.data, "Content-Length: 11\r\n") != NULL);
    assert(strstr((char *)out.data, "hello world") == NULL);

    sagada_resp_destroy(resp);
    sagada_req_destroy(req);
    ab_free(&out);
}

static void test_ws_engine(void) {
    struct audit_buf out = {0};
    sagada_ws_accept_key(sb("dGhlIHNhbXBsZSBub25jZQ=="), &out);
    assert(strcmp((char *)out.data, "s3pPLMBiTxaQ9kYGzzhZRbK+xOo=") == 0);

    uint64_t dec = sagada_ws_decoder_create(1024 * 1024);
    struct audit_buf wire = {0};
    sagada_ws_encode_frame(SAGADA_WS_TEXT, sb("hello "), false, true, 0x12345678u, &wire);
    sagada_ws_encode_frame(0, sb("world!"), true, true, 0x9abcdef0u, &wire);
    sagada_ws_encode_close(1000, sb("bye"), true, 0x11223344u, &wire);

    /* Feed 1 byte at a time to verify incremental reassembly */
    int messages = 0;
    for (int64_t i = 0; i < wire.len; i++) {
        sagada_bytes_t one = { wire.data + i, 1 };
        sagada_ws_decoder_feed(dec, one);
        for (;;) {
            int64_t code = 0, plen = 0;
            int64_t kind = sagada_ws_decoder_poll(dec, &code, &plen);
            if (kind == SAGADA_WS_INCOMPLETE) break;
            assert(kind > 0);
            ab_reset(&out);
            sagada_ws_decoder_payload(dec, &out);
            if (messages == 0) {
                assert(kind == SAGADA_WS_TEXT);
                assert(plen == 12 && strcmp((char *)out.data, "hello world!") == 0);
            } else if (messages == 1) {
                assert(kind == SAGADA_WS_CLOSE && code == 1000);
                assert(strcmp((char *)out.data, "bye") == 0);
            }
            messages++;
        }
    }
    assert(messages == 2);

    sagada_ws_decoder_destroy(dec);
    ab_free(&wire);
    ab_free(&out);
}

struct stress_ctx {
    uint64_t router;
    uint64_t state;
    uint64_t limiter;
    uint64_t metrics;
    int      tid;
};

static void *stress_worker(void *arg) {
    struct stress_ctx *sc = (struct stress_ctx *)arg;
    struct audit_buf out = {0};
    uint64_t req = sagada_req_create();

    for (int i = 0; i < 1500; i++) {
        sagada_req_reset(req);
        char path[64];
        if ((i & 3) == 0) {
            snprintf(path, sizeof(path), "/api/v1/users/%d/", sc->tid * 1000 + i);
            sagada_req_init_direct(req, SAGADA_METHOD_GET, sb(path), sb(""));
        } else if ((i & 3) == 1) {
            sagada_req_init_direct(req, SAGADA_METHOD_GET, sb("/files/a/b/c.txt"), sb(""));
        } else if ((i & 3) == 2) {
            sagada_req_init_direct(req, SAGADA_METHOD_OPTIONS, sb("/api/v1/users/1"), sb(""));
            sagada_req_add_header(req, sb("Origin"), sb("https://example.com"));
            sagada_req_add_header(req, sb("Access-Control-Request-Method"), sb("GET"));
        } else {
            sagada_req_init_direct(req, SAGADA_METHOD_HEAD, sb("/api/v1/users/9"), sb(""));
        }

        int64_t hid = 0, rid = 0, allow = 0;
        bool head_fb = false;
        int64_t rc = sagada_router_match(sc->router, req, &hid, &rid, &allow, &head_fb);
        assert(rc == SAGADA_MATCH_OK || rc == SAGADA_MATCH_METHOD_NA);

        int64_t lc = sagada_router_layer_count(sc->router, rc == SAGADA_MATCH_OK ? rid : 0);
        uint64_t short_resp = 0;
        int64_t entered = 0;
        for (int64_t k = 0; k < lc; k++) {
            short_resp = sagada_router_run_layer_before(
                sc->router, rc == SAGADA_MATCH_OK ? rid : 0, k, req, sc->metrics
            );
            entered++;
            if (short_resp != 0) break;
        }
        uint64_t resp = short_resp ? short_resp : sagada_resp_create(200);
        for (int64_t k = entered - 1; k >= 0; k--) {
            sagada_router_run_layer_after(
                sc->router, rc == SAGADA_MATCH_OK ? rid : 0, k, req, resp, 42
            );
        }
        sagada_resp_destroy(resp);

        /* Concurrent StateStore, RateLimiter, Metrics, RequestId */
        sagada_state_incr(sc->state, sb("hits"), 1);
        char kbuf[32];
        snprintf(kbuf, sizeof(kbuf), "k_%d_%d", sc->tid, i & 15);
        sagada_state_set_str(sc->state, sb(kbuf), sb("val"));
        ab_reset(&out);
        (void)sagada_state_get_str(sc->state, sb(kbuf), &out);
        (void)sagada_limiter_try_acquire(sc->limiter, 1);
        sagada_metrics_on_request(sc->metrics, 200, 64, 128);
        ab_reset(&out);
        sagada_next_request_id(&out);
        assert(out.len > 0);
    }

    sagada_req_destroy(req);
    ab_free(&out);
    return NULL;
}

static void test_concurrent_router_and_state(void) {
    uint64_t sub = sagada_router_create();
    sagada_router_add(sub, SAGADA_METHOD_GET, sb("/users/:id"), 10);

    uint64_t rt = sagada_router_create();
    assert(sagada_router_nest(rt, sb("/api/v1"), sub));
    sagada_router_destroy(sub);

    sagada_router_add(rt, SAGADA_METHOD_GET, sb("/files/{*path}"), 20);
    sagada_router_add_normalize_path_layer(rt, 0);
    sagada_router_add_request_id_layer(rt, 0, sb("x-request-id"));
    sagada_router_add_cors_layer(rt, 0, sb("*"), sb("GET,POST"), sb("Content-Type"), sb(""), false, 300);

    uint64_t st  = sagada_state_create();
    uint64_t lim = sagada_limiter_create(10000, 10000);
    uint64_t met = sagada_metrics_create();

    pthread_t th[4];
    struct stress_ctx ctxs[4];
    for (int t = 0; t < 4; t++) {
        ctxs[t].router  = rt;
        ctxs[t].state   = st;
        ctxs[t].limiter = lim;
        ctxs[t].metrics = met;
        ctxs[t].tid     = t;
        assert(pthread_create(&th[t], NULL, stress_worker, &ctxs[t]) == 0);
    }
    for (int t = 0; t < 4; t++) {
        pthread_join(th[t], NULL);
    }

    int64_t hits = 0;
    assert(sagada_state_get_i64(st, sb("hits"), &hits) && hits == 6000);
    assert(sagada_metrics_total_requests(met) == 6000);

    sagada_metrics_destroy(met);
    sagada_limiter_destroy(lim);
    sagada_state_destroy(st);
    sagada_router_destroy(rt);
}


static void test_crypto_gzip_engine(void) {
    struct audit_buf out = {0};
    struct audit_buf out2 = {0};

    /* NIST FIPS 180-4 SHA-256("abc") = ba7816bf8f01cfea414140de5dae2223... */
    sagada_sha256(sb("abc"), &out);
    assert(out.len == 32);
    assert(out.data[0] == 0xba && out.data[1] == 0x78 && out.data[2] == 0x16 && out.data[3] == 0xbf);
    assert(out.data[31] == 0xad);

    /* Signed cookie sign / verify / tamper / name-swap */
    ab_reset(&out);
    sagada_cookie_sign(sb("key-secret-1"), sb("sid"), sb("user=42"), &out);
    assert(out.len > 44);
    ab_reset(&out2);
    assert(sagada_cookie_verify(sb("key-secret-1"), sb("sid"), (sagada_bytes_t){ out.data, out.len }, &out2));
    assert(strcmp((char *)out2.data, "user=42") == 0);
    ab_reset(&out2);
    assert(!sagada_cookie_verify(sb("key-secret-1"), sb("other"), (sagada_bytes_t){ out.data, out.len }, &out2));

    /* Private AEAD cookie encrypt / decrypt / AAD-swap / tag-tamper */
    ab_reset(&out);
    sagada_cookie_encrypt(sb("key-secret-2"), sb("tok"), sb("super-secret-payload"), &out);
    ab_reset(&out2);
    assert(sagada_cookie_decrypt(sb("key-secret-2"), sb("tok"), (sagada_bytes_t){ out.data, out.len }, &out2));
    assert(strcmp((char *)out2.data, "super-secret-payload") == 0);
    ab_reset(&out2);
    assert(!sagada_cookie_decrypt(sb("key-secret-2"), sb("wrong"), (sagada_bytes_t){ out.data, out.len }, &out2));
    out.data[out.len - 2] ^= 1;
    ab_reset(&out2);
    assert(!sagada_cookie_decrypt(sb("key-secret-2"), sb("tok"), (sagada_bytes_t){ out.data, out.len }, &out2));

    /* GZIP & Deflate round-trip (empty + multi-KB repetitive payload) */
    ab_reset(&out);
    sagada_gzip_compress(sb(""), &out);
    ab_reset(&out2);
    assert(sagada_gzip_decompress((sagada_bytes_t){ out.data, out.len }, 65536, &out2));
    assert(out2.len == 0);

    char big[4096];
    for (int i = 0; i < (int)sizeof(big); i++) big[i] = (char)('a' + (i % 23));
    sagada_bytes_t big_b = { (const uint8_t *)big, (int64_t)sizeof(big) };
    ab_reset(&out);
    sagada_gzip_compress(big_b, &out);
    assert(out.len > 18 && out.len < 512);
    ab_reset(&out2);
    assert(sagada_gzip_decompress((sagada_bytes_t){ out.data, out.len }, 65536, &out2));
    assert(out2.len == big_b.len && memcmp(out2.data, big, sizeof(big)) == 0);

    ab_reset(&out);
    sagada_deflate_compress(big_b, &out);
    ab_reset(&out2);
    assert(sagada_deflate_decompress((sagada_bytes_t){ out.data, out.len }, 65536, &out2));
    assert(out2.len == big_b.len && memcmp(out2.data, big, sizeof(big)) == 0);

    ab_free(&out);
    ab_free(&out2);
}

struct rufh_stress_ctx {
    uint64_t store;
    int      tid;
};

static void *rufh_stress_worker(void *arg) {
    struct rufh_stress_ctx *rc = (struct rufh_stress_ctx *)arg;
    struct audit_buf id = {0};
    struct audit_buf data = {0};
    for (int i = 0; i < 100; i++) {
        ab_reset(&id);
        int64_t off = 0;
        int64_t st = sagada_rufh_create(rc->store, 10, sb("application/octet-stream"), sb("12345"), false, &id, &off);
        assert(st == 201 && off == 5 && id.len == 32);
        sagada_bytes_t idb = { id.data, id.len };
        /* Offset mismatch -> 409 */
        int64_t noff = 0;
        assert(sagada_rufh_append(rc->store, idb, 99, sb("x"), false, &noff) == 409 && noff == 5);
        /* Valid final append -> 200 */
        assert(sagada_rufh_append(rc->store, idb, 5, sb("67890"), true, &noff) == 200 && noff == 10);
        ab_reset(&data);
        assert(sagada_rufh_read_data(rc->store, idb, &data) && data.len == 10 && memcmp(data.data, "1234567890", 10) == 0);
        assert(sagada_rufh_cancel(rc->store, idb));
    }
    ab_free(&id);
    ab_free(&data);
    return NULL;
}

static void test_rufh_engine(void) {
    assert(sagada_rufh_parse_complete(sb("?1")) == 1);
    assert(sagada_rufh_parse_complete(sb(" ?0 ")) == 0);
    assert(sagada_rufh_parse_complete(sb("true")) == -1);

    uint64_t store = sagada_rufh_store_create(sb(""), 1024, 60);
    assert(store != 0);
    pthread_t th[4];
    struct rufh_stress_ctx ctxs[4];
    for (int t = 0; t < 4; t++) {
        ctxs[t].store = store;
        ctxs[t].tid   = t;
        assert(pthread_create(&th[t], NULL, rufh_stress_worker, &ctxs[t]) == 0);
    }
    for (int t = 0; t < 4; t++) pthread_join(th[t], NULL);
    assert(sagada_rufh_count(store) == 0);
    sagada_rufh_store_destroy(store);
}

int main(void) {
    test_http_engine();
    test_ws_engine();
    test_concurrent_router_and_state();
    test_crypto_gzip_engine();
    test_rufh_engine();
    printf("c_audit: ALL C11 ENGINE & CONCURRENCY CHECKS PASSED!\n");
    return 0;
}
