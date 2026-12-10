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


static void test_hpack_and_h2_engine(void) {
    struct audit_buf out = {0};
    struct audit_buf out2 = {0};

    /* 1. RFC 7541 Appendix C.4.1 / C.4.2 / C.4.3 exact Huffman + Dynamic Table vectors */
    uint64_t hp_dec = sagada_hpack_create(4096);
    assert(hp_dec != 0);

    /* C.4.1: :method GET, :scheme http, :path /, :authority www.example.com */
    static const uint8_t c41[] = {
        0x82, 0x86, 0x84, 0x41, 0x8c, 0xf1, 0xe3, 0xc2,
        0xe5, 0xf2, 0x3a, 0x6b, 0xa0, 0xab, 0x90, 0xf4, 0xff
    };
    ab_reset(&out);
    assert(sagada_hpack_decode_to_text(hp_dec, (sagada_bytes_t){ c41, (int64_t)sizeof(c41) }, &out));
    assert(strstr((const char *)out.data, ":method: GET\n") != NULL);
    assert(strstr((const char *)out.data, ":scheme: http\n") != NULL);
    assert(strstr((const char *)out.data, ":path: /\n") != NULL);
    assert(strstr((const char *)out.data, ":authority: www.example.com\n") != NULL);

    /* C.4.2: reuses dynamic index 62 (:authority www.example.com) + cache-control: no-cache */
    static const uint8_t c42[] = {
        0x82, 0x86, 0x84, 0xbe, 0x58, 0x86, 0xa8, 0xeb, 0x10, 0x64, 0x9c, 0xbf
    };
    ab_reset(&out);
    assert(sagada_hpack_decode_to_text(hp_dec, (sagada_bytes_t){ c42, (int64_t)sizeof(c42) }, &out));
    assert(strstr((const char *)out.data, ":authority: www.example.com\n") != NULL);
    assert(strstr((const char *)out.data, "cache-control: no-cache\n") != NULL);

    /* C.4.3: :method GET, :scheme https, :path /index.html, :authority (idx 63), custom-key: custom-value */
    static const uint8_t c43[] = {
        0x82, 0x87, 0x85, 0xbf, 0x40, 0x88, 0x25, 0xa8, 0x49, 0xe9, 0x5b, 0xa9,
        0x7d, 0x7f, 0x89, 0x25, 0xa8, 0x49, 0xe9, 0x5b, 0xb8, 0xe8, 0xb4, 0xbf
    };
    ab_reset(&out);
    assert(sagada_hpack_decode_to_text(hp_dec, (sagada_bytes_t){ c43, (int64_t)sizeof(c43) }, &out));
    assert(strstr((const char *)out.data, ":path: /index.html\n") != NULL);
    assert(strstr((const char *)out.data, ":authority: www.example.com\n") != NULL);
    assert(strstr((const char *)out.data, "custom-key: custom-value\n") != NULL);
    sagada_hpack_destroy(hp_dec);

    /* 2. HPACK encode -> decode round-trip with dynamic table reuse */
    uint64_t enc = sagada_hpack_create(4096);
    uint64_t dec = sagada_hpack_create(4096);
    ab_reset(&out);
    sagada_hpack_encode_kv(enc, sb(":method"), sb("POST"), true, &out);
    sagada_hpack_encode_kv(enc, sb(":path"), sb("/uploads/42"), true, &out);
    sagada_hpack_encode_kv(enc, sb("x-custom-token"), sb("secret-val-123"), false, &out);
    ab_reset(&out2);
    assert(sagada_hpack_decode_to_text(dec, (sagada_bytes_t){ out.data, out.len }, &out2));
    assert(strstr((const char *)out2.data, ":method: POST\n") != NULL);
    assert(strstr((const char *)out2.data, ":path: /uploads/42\n") != NULL);
    assert(strstr((const char *)out2.data, "x-custom-token: secret-val-123\n") != NULL);

    /* 3. HTTP/2 Server Connection: preface, SETTINGS, PING, multiplexed streams, 104 interim, flow control */
    uint64_t h2 = sagada_h2_conn_create(100, 16384, 65535);
    assert(h2 != 0);
    ab_reset(&out);
    /* Drain server initial SETTINGS */
    assert(sagada_h2_conn_drain_out(h2, &out) > 0);

    /* Build client preface + SETTINGS(INITIAL_WINDOW_SIZE=64) + PING + Stream 1 GET + Stream 3 POST */
    struct audit_buf wire = {0};
    sagada_h2_client_preface(&wire);
    /* SETTINGS_INITIAL_WINDOW_SIZE (0x0004) = 64 */
    uint8_t set_pay[6] = { 0x00, 0x04, 0x00, 0x00, 0x00, 0x40 };
    sagada_h2_client_encode_frame(SAGADA_H2_SETTINGS, 0, 0, (sagada_bytes_t){ set_pay, 6 }, &wire);
    uint8_t ping_pay[8] = { 'S','A','G','A','D','A','H','2' };
    sagada_h2_client_encode_frame(SAGADA_H2_PING, 0, 0, (sagada_bytes_t){ ping_pay, 8 }, &wire);

    uint64_t cli_hp = sagada_hpack_create(4096);
    sagada_h2_client_encode_request(cli_hp, 1, sb("GET"), sb("/big"), sb("localhost"), sb(""), sb(""), true, &wire);
    sagada_h2_client_encode_request(cli_hp, 3, sb("POST"), sb("/uploads"), sb("localhost"),
                                    sb("Upload-Complete: ?0\r\n"), sb("chunk1"), true, &wire);
    /* Stream 5 opened then immediately cancelled via RST_STREAM */
    sagada_h2_client_encode_request(cli_hp, 5, sb("POST"), sb("/abort"), sb("localhost"), sb(""), sb(""), false, &wire);
    uint8_t rst_pay[4] = { 0, 0, 0, 8 }; /* CANCEL */
    sagada_h2_client_encode_frame(SAGADA_H2_RST_STREAM, 0, 5, (sagada_bytes_t){ rst_pay, 4 }, &wire);

    assert(sagada_h2_conn_feed(h2, (sagada_bytes_t){ wire.data, wire.len }) == 0);
    assert(sagada_h2_conn_rst_count(h2) == 1);

    /* Pop stream 1 and send a 200-byte response (exceeds peer's 64-byte initial window!) */
    int64_t sid1 = 0;
    uint64_t req1 = sagada_h2_conn_pop_ready_stream(h2, &sid1);
    assert(req1 != 0 && sid1 == 1);
    assert(sagada_req_method(req1) == SAGADA_METHOD_GET);
    sagada_req_destroy(req1);

    char big200[200];
    memset(big200, 'Z', sizeof(big200));
    uint64_t resp1 = sagada_resp_create(200);
    sagada_resp_set_body(resp1, (sagada_bytes_t){ (const uint8_t *)big200, 200 });
    sagada_h2_conn_send_response(h2, 1, resp1, false);
    sagada_resp_destroy(resp1);

    /* Pop stream 3, emit 104 Upload Resumption Supported interim HEADERS, then 201 final */
    int64_t sid3 = 0;
    uint64_t req3 = sagada_h2_conn_pop_ready_stream(h2, &sid3);
    assert(req3 != 0 && sid3 == 3);
    assert(sagada_req_method(req3) == SAGADA_METHOD_POST);
    assert(sagada_req_body_len(req3) == 6);
    sagada_req_destroy(req3);

    sagada_h2_conn_send_interim(h2, 3, 104, sb("Location: /uploads/abc\r\n"));
    uint64_t resp3 = sagada_resp_create(201);
    sagada_resp_set_header(resp3, sb("Location"), sb("/uploads/abc"));
    sagada_h2_conn_send_response(h2, 3, resp3, false);
    sagada_resp_destroy(resp3);

    /* Drain frames and parse them: expect SETTINGS ACK, PING ACK, stream 1 HEADERS + 64B DATA (no END_STREAM yet), stream 3 104 HEADERS + 201 HEADERS */
    ab_reset(&out);
    assert(sagada_h2_conn_drain_out(h2, &out) > 0);
    int64_t off = 0;
    int got_ping_ack = 0, s1_data_bytes = 0, s1_ended = 0, s3_hdr_frames = 0;
    while (off < out.len) {
        int64_t ft = 0, fl = 0, st = 0;
        ab_reset(&out2);
        int64_t consumed = sagada_h2_client_parse_frame((sagada_bytes_t){ out.data, out.len }, off, &ft, &fl, &st, &out2);
        assert(consumed > 0);
        off += consumed;
        if (ft == SAGADA_H2_PING && (fl & SAGADA_H2_FLAG_ACK) && out2.len == 8 && memcmp(out2.data, ping_pay, 8) == 0) {
            got_ping_ack = 1;
        }
        if (st == 1 && ft == SAGADA_H2_DATA) {
            s1_data_bytes += (int)out2.len;
            if (fl & SAGADA_H2_FLAG_END_STREAM) s1_ended = 1;
        }
        if (st == 3 && ft == SAGADA_H2_HEADERS) {
            s3_hdr_frames++;
        }
    }
    assert(got_ping_ack == 1);
    assert(s1_data_bytes == 64 && s1_ended == 0);
    assert(s3_hdr_frames == 2); /* 104 interim + 201 final! */

    /* Feed WINDOW_UPDATE (+256) on stream 1 and conn 0 -> remaining 136 bytes + END_STREAM must flush! */
    ab_reset(&wire);
    uint8_t wu[4] = { 0x00, 0x00, 0x01, 0x00 }; /* 256 */
    sagada_h2_client_encode_frame(SAGADA_H2_WINDOW_UPDATE, 0, 0, (sagada_bytes_t){ wu, 4 }, &wire);
    sagada_h2_client_encode_frame(SAGADA_H2_WINDOW_UPDATE, 0, 1, (sagada_bytes_t){ wu, 4 }, &wire);
    assert(sagada_h2_conn_feed(h2, (sagada_bytes_t){ wire.data, wire.len }) >= 0);

    ab_reset(&out);
    assert(sagada_h2_conn_drain_out(h2, &out) > 0);
    off = 0;
    while (off < out.len) {
        int64_t ft = 0, fl = 0, st = 0;
        ab_reset(&out2);
        int64_t consumed = sagada_h2_client_parse_frame((sagada_bytes_t){ out.data, out.len }, off, &ft, &fl, &st, &out2);
        assert(consumed > 0);
        off += consumed;
        if (st == 1 && ft == SAGADA_H2_DATA) {
            s1_data_bytes += (int)out2.len;
            if (fl & SAGADA_H2_FLAG_END_STREAM) s1_ended = 1;
        }
    }
    assert(s1_data_bytes == 200 && s1_ended == 1);

    /* Send graceful GOAWAY & verify frame + REFUSED_STREAM for subsequent stream 7 */
    sagada_h2_conn_send_goaway(h2, 0, sb("shutdown"));
    ab_reset(&out);
    assert(sagada_h2_conn_drain_out(h2, &out) > 0);
    {
        int64_t ft = 0, fl = 0, st = 0;
        ab_reset(&out2);
        assert(sagada_h2_client_parse_frame((sagada_bytes_t){ out.data, out.len }, 0, &ft, &fl, &st, &out2) > 0);
        assert(ft == SAGADA_H2_GOAWAY && st == 0 && out2.len == 16);
        assert(memcmp(out2.data + 8, "shutdown", 8) == 0);
    }
    ab_reset(&wire);
    sagada_h2_client_encode_request(cli_hp, 7, sb("GET"), sb("/late"), sb("localhost"), sb(""), sb(""), true, &wire);
    assert(sagada_h2_conn_feed(h2, (sagada_bytes_t){ wire.data, wire.len }) == 0);
    ab_reset(&out);
    assert(sagada_h2_conn_drain_out(h2, &out) > 0);
    {
        int64_t ft = 0, fl = 0, st = 0;
        ab_reset(&out2);
        assert(sagada_h2_client_parse_frame((sagada_bytes_t){ out.data, out.len }, 0, &ft, &fl, &st, &out2) > 0);
        assert(ft == SAGADA_H2_RST_STREAM && st == 7);
    }

    sagada_h2_conn_destroy(h2);
    sagada_hpack_destroy(cli_hp);
    sagada_hpack_destroy(enc);
    sagada_hpack_destroy(dec);
    ab_free(&wire);
    ab_free(&out);
    ab_free(&out2);
}

static void tls_pump_pair(uint64_t cli, uint64_t srv) {
    struct audit_buf buf = {0};
    for (int round = 0; round < 32; round++) {
        int64_t cr = sagada_tls_handshake(cli);
        ab_reset(&buf);
        if (sagada_tls_drain_encrypted(cli, &buf) > 0) {
            sagada_tls_feed_encrypted(srv, (sagada_bytes_t){ buf.data, buf.len });
        }
        int64_t sr = sagada_tls_handshake(srv);
        ab_reset(&buf);
        if (sagada_tls_drain_encrypted(srv, &buf) > 0) {
            sagada_tls_feed_encrypted(cli, (sagada_bytes_t){ buf.data, buf.len });
        }
        assert(cr >= 0 && sr >= 0);
        if (cr == 1 && sr == 1) break;
    }
    ab_free(&buf);
}

static void test_tls_engine(void) {
    struct audit_buf cert = {0}, key = {0};
    assert(sagada_tls_generate_self_signed(sb("sagada.test"), &cert, &key));
    assert(cert.len > 100 && strstr((const char *)cert.data, "BEGIN CERTIFICATE") != NULL);
    assert(key.len > 100 && strstr((const char *)key.data, "BEGIN PRIVATE KEY") != NULL);

    uint64_t sctx = sagada_tls_ctx_create_server(
        (sagada_bytes_t){ cert.data, cert.len },
        (sagada_bytes_t){ key.data, key.len },
        sb("h2,http/1.1"), true
    );
    assert(sctx != 0);

    uint64_t cctx = sagada_tls_ctx_create_client(
        sb("h2"), (sagada_bytes_t){ cert.data, cert.len }, false
    );
    assert(cctx != 0);

    uint64_t srv = sagada_tls_conn_create_server(sctx);
    uint64_t cli = sagada_tls_conn_create_client(cctx, sb("sagada.test"));
    assert(srv != 0 && cli != 0);

    tls_pump_pair(cli, srv);
    assert(sagada_tls_handshake(cli) == 1);
    assert(sagada_tls_handshake(srv) == 1);

    struct audit_buf info = {0};
    sagada_tls_version(cli, &info);
    assert(strcmp((const char *)info.data, "TLSv1.3") == 0);
    ab_reset(&info);
    sagada_tls_alpn(srv, &info);
    assert(strcmp((const char *)info.data, "h2") == 0);
    ab_reset(&info);
    sagada_tls_sni(srv, &info);
    assert(strcmp((const char *)info.data, "sagada.test") == 0);

    /* Exchange encrypted app data */
    assert(sagada_tls_write_plain(cli, sb("hello tls 1.3!")) == 14);
    ab_reset(&info);
    assert(sagada_tls_drain_encrypted(cli, &info) > 0);
    sagada_tls_feed_encrypted(srv, (sagada_bytes_t){ info.data, info.len });
    ab_reset(&info);
    assert(sagada_tls_read_plain(srv, 1024, &info) == 14);
    assert(memcmp(info.data, "hello tls 1.3!", 14) == 0);

    sagada_tls_shutdown(cli);
    sagada_tls_conn_destroy(cli);
    sagada_tls_conn_destroy(srv);

    /* Hot-reload cert/key and verify new connection against new CA */
    struct audit_buf cert2 = {0}, key2 = {0};
    assert(sagada_tls_generate_self_signed(sb("reloaded.test"), &cert2, &key2));
    assert(sagada_tls_ctx_reload(sctx, (sagada_bytes_t){ cert2.data, cert2.len },
                                 (sagada_bytes_t){ key2.data, key2.len }));

    uint64_t cctx2 = sagada_tls_ctx_create_client(
        sb("http/1.1"), (sagada_bytes_t){ cert2.data, cert2.len }, false
    );
    assert(cctx2 != 0);
    uint64_t srv2 = sagada_tls_conn_create_server(sctx);
    uint64_t cli2 = sagada_tls_conn_create_client(cctx2, sb("reloaded.test"));
    tls_pump_pair(cli2, srv2);
    assert(sagada_tls_handshake(cli2) == 1 && sagada_tls_handshake(srv2) == 1);
    ab_reset(&info);
    sagada_tls_alpn(cli2, &info);
    assert(strcmp((const char *)info.data, "http/1.1") == 0);

    sagada_tls_conn_destroy(cli2);
    sagada_tls_conn_destroy(srv2);
    sagada_tls_ctx_destroy(cctx2);
    sagada_tls_ctx_destroy(cctx);
    sagada_tls_ctx_destroy(sctx);
    ab_free(&cert); ab_free(&key);
    ab_free(&cert2); ab_free(&key2);
    ab_free(&info);
}


static void h3_pump_pair(uint64_t cli_q, uint64_t cli_h3, uint64_t h3_srv,
                         const char *cli_addr, int64_t cli_port, int64_t *last_srv_tx_port) {
    struct audit_buf pkt = {0};
    struct audit_buf paddr = {0};
    for (int r = 0; r < 16; r++) {
        int moved = 0;
        for (;;) {
            ab_reset(&pkt);
            if (sagada_quic_conn_pop_tx(cli_q, &pkt) <= 0) break;
            sagada_h3_server_feed_udp(h3_srv, (sagada_bytes_t){ pkt.data, pkt.len },
                                      sb(cli_addr), cli_port);
            moved = 1;
        }
        for (;;) {
            ab_reset(&pkt);
            ab_reset(&paddr);
            int64_t pport = 0;
            if (sagada_h3_server_pop_tx(h3_srv, &pkt, &paddr, &pport) <= 0) break;
            if (last_srv_tx_port) *last_srv_tx_port = pport;
            sagada_quic_conn_feed_udp(cli_q, (sagada_bytes_t){ pkt.data, pkt.len });
            moved = 1;
        }
        if (cli_h3) sagada_h3_conn_poll(cli_h3);
        int64_t cc = sagada_h3_server_conn_count(h3_srv);
        for (int64_t i = 0; i < cc; i++) {
            uint64_t sh3 = sagada_h3_server_h3_at(h3_srv, i);
            if (sh3) sagada_h3_conn_poll(sh3);
        }
        if (!moved) break;
    }
    ab_free(&pkt);
    ab_free(&paddr);
}

static void test_quic_h3_wt_engine(void) {
    struct audit_buf out = {0}, out2 = {0}, out3 = {0};

    /* 1. RFC 9001 Appendix A.1 Initial Key Vector */
    assert(sagada_quic_test_initial_vector());

    /* 2. RFC 9204 QPACK Static + Dynamic Table + Huffman round-trip */
    uint64_t qenc = sagada_qpack_create(4096);
    uint64_t qdec = sagada_qpack_create(4096);
    assert(qenc != 0 && qdec != 0);
    ab_reset(&out);
    ab_reset(&out2);
    sagada_qpack_encode_headers(
        qenc,
        sb(":method: POST\r\n:scheme: https\r\n:path: /uploads/99\r\n:authority: sagada.test\r\nx-custom-qpack: hello-dynamic-world\r\n"),
        true, &out, &out2
    );
    assert(out.len > 0 && out2.len > 0);
    sagada_qpack_feed_encoder_stream(qdec, (sagada_bytes_t){ out.data, out.len });
    ab_reset(&out3);
    assert(sagada_qpack_decode_to_text(qdec, (sagada_bytes_t){ out2.data, out2.len }, &out3));
    assert(strstr((const char *)out3.data, ":method: POST\n") != NULL);
    assert(strstr((const char *)out3.data, ":path: /uploads/99\n") != NULL);
    assert(strstr((const char *)out3.data, "x-custom-qpack: hello-dynamic-world\n") != NULL);

    /* Second encode reuses dynamic table entry! */
    ab_reset(&out);
    ab_reset(&out2);
    sagada_qpack_encode_headers(qenc, sb("x-custom-qpack: hello-dynamic-world\r\n"), true, &out, &out2);
    if (out.len > 0) sagada_qpack_feed_encoder_stream(qdec, (sagada_bytes_t){ out.data, out.len });
    ab_reset(&out3);
    assert(sagada_qpack_decode_to_text(qdec, (sagada_bytes_t){ out2.data, out2.len }, &out3));
    assert(strstr((const char *)out3.data, "x-custom-qpack: hello-dynamic-world\n") != NULL);
    sagada_qpack_destroy(qenc);
    sagada_qpack_destroy(qdec);

    /* 3. QUIC v1 TLS 1.3 Handshake (real CA verification, ALPN h3, RFC 9221 datagrams) */
    struct audit_buf cert = {0}, key = {0};
    assert(sagada_tls_generate_self_signed(sb("sagada.test"), &cert, &key));
    uint64_t sctx = sagada_tls_ctx_create_server(
        (sagada_bytes_t){ cert.data, cert.len },
        (sagada_bytes_t){ key.data, key.len },
        sb("h3"), true
    );
    uint64_t cctx = sagada_tls_ctx_create_client(
        sb("h3"), (sagada_bytes_t){ cert.data, cert.len }, false
    );
    assert(sctx != 0 && cctx != 0);

    uint64_t h3_srv = sagada_h3_server_create(sctx);
    uint64_t cli_q  = sagada_quic_client_create(cctx, sb("sagada.test"));
    assert(h3_srv != 0 && cli_q != 0);

    int64_t tx_port = 0;
    h3_pump_pair(cli_q, 0, h3_srv, "127.0.0.1", 50001, &tx_port);
    assert(sagada_quic_conn_is_established(cli_q));
    assert(sagada_h3_server_conn_count(h3_srv) == 1);
    uint64_t srv_q = sagada_h3_server_quic_at(h3_srv, 0);
    assert(sagada_quic_conn_is_established(srv_q));
    assert(sagada_quic_conn_peer_max_datagram(cli_q) == 65535);
    assert(sagada_quic_conn_peer_max_datagram(srv_q) == 65535);
    ab_reset(&out);
    sagada_quic_conn_alpn(cli_q, &out);
    assert(strcmp((const char *)out.data, "h3") == 0);

    uint64_t cli_h3 = sagada_h3_conn_create(cli_q, false);
    assert(cli_h3 != 0);
    h3_pump_pair(cli_q, cli_h3, h3_srv, "127.0.0.1", 50001, &tx_port);
    uint64_t srv_h3 = sagada_h3_server_h3_at(h3_srv, 0);
    assert(srv_h3 != 0);
    assert(sagada_h3_conn_peer_settings_ready(cli_h3));
    assert(sagada_h3_conn_peer_settings_ready(srv_h3));

    /* 4. Multiplexed HTTP/3 GET + POST with 104 Interim + 201 Final */
    int64_t s_get  = sagada_h3_client_send_request(cli_h3, sb("GET"), sb("/hello"), sb("sagada.test"), sb(""), sb(""));
    int64_t s_post = sagada_h3_client_send_request(cli_h3, sb("POST"), sb("/uploads"), sb("sagada.test"),
                                                   sb("Upload-Complete: ?0\r\n"), sb("chunk-one"));
    assert(s_get >= 0 && s_post >= 0 && s_get != s_post);
    h3_pump_pair(cli_q, cli_h3, h3_srv, "127.0.0.1", 50001, &tx_port);

    for (int handled = 0; handled < 2; handled++) {
        uint64_t rh3 = 0;
        int64_t rsid = -1;
        uint64_t req = sagada_h3_server_pop_request(h3_srv, &rh3, &rsid);
        assert(req != 0 && rh3 == srv_h3);
        ab_reset(&out);
        sagada_req_path(req, &out);
        if (strcmp((const char *)out.data, "/hello") == 0) {
            uint64_t r = sagada_resp_create(200);
            sagada_resp_set_body(r, sb("Hello HTTP/3!"));
            sagada_h3_send_response(rh3, rsid, r, false);
            sagada_resp_destroy(r);
        } else {
            assert(strcmp((const char *)out.data, "/uploads") == 0);
            assert(sagada_req_body_len(req) == 9);
            sagada_h3_send_interim(rh3, rsid, 104, sb("Location: /uploads/abc\r\n"));
            uint64_t r = sagada_resp_create(201);
            sagada_resp_set_header(r, sb("Location"), sb("/uploads/abc"));
            sagada_h3_send_response(rh3, rsid, r, false);
            sagada_resp_destroy(r);
        }
        sagada_req_destroy(req);
    }
    h3_pump_pair(cli_q, cli_h3, h3_srv, "127.0.0.1", 50001, &tx_port);

    int64_t st = 0, ist = 0;
    ab_reset(&out); ab_reset(&out2); ab_reset(&out3);
    assert(sagada_h3_client_poll_response(cli_h3, s_get, &st, &ist, &out, &out2, &out3) == 1);
    assert(st == 200 && ist == 0 && out3.len == 13 && memcmp(out3.data, "Hello HTTP/3!", 13) == 0);

    st = 0; ist = 0;
    ab_reset(&out); ab_reset(&out2); ab_reset(&out3);
    assert(sagada_h3_client_poll_response(cli_h3, s_post, &st, &ist, &out, &out2, &out3) == 1);
    assert(ist == 104 && st == 201);
    assert(strstr((const char *)out.data, "location: /uploads/abc") != NULL);

    /* 5. Simulated UDP Packet Drop + RFC 9002 PTO Retransmission Recovery */
    sagada_quic_conn_drop_next_tx(cli_q, 1);
    int64_t s_drop = sagada_h3_client_send_request(cli_h3, sb("GET"), sb("/after-drop"), sb("sagada.test"), sb(""), sb(""));
    h3_pump_pair(cli_q, cli_h3, h3_srv, "127.0.0.1", 50001, &tx_port);
    {
        uint64_t rh3 = 0;
        int64_t rsid = -1;
        assert(sagada_h3_server_pop_request(h3_srv, &rh3, &rsid) == 0);
    }
    /* Wait past PTO and trigger loss recovery */
    struct timespec ts = { 0, 220000000L };
    nanosleep(&ts, NULL);
    sagada_quic_conn_on_timeout(cli_q);
    assert(sagada_quic_conn_retx_count(cli_q) >= 1);
    h3_pump_pair(cli_q, cli_h3, h3_srv, "127.0.0.1", 50001, &tx_port);
    {
        uint64_t rh3 = 0;
        int64_t rsid = -1;
        uint64_t req = sagada_h3_server_pop_request(h3_srv, &rh3, &rsid);
        assert(req != 0);
        sagada_req_destroy(req);
        uint64_t r = sagada_resp_create(200);
        sagada_resp_set_body(r, sb("recovered!"));
        sagada_h3_send_response(rh3, rsid, r, false);
        sagada_resp_destroy(r);
    }
    h3_pump_pair(cli_q, cli_h3, h3_srv, "127.0.0.1", 50001, &tx_port);
    ab_reset(&out); ab_reset(&out2); ab_reset(&out3);
    assert(sagada_h3_client_poll_response(cli_h3, s_drop, &st, &ist, &out, &out2, &out3) == 1);
    assert(st == 200 && out3.len == 10 && memcmp(out3.data, "recovered!", 10) == 0);

    /* 6. QUIC Connection Migration to new peer port 59999 */
    int64_t s_mig = sagada_h3_client_send_request(cli_h3, sb("GET"), sb("/migrated"), sb("sagada.test"), sb(""), sb(""));
    tx_port = 0;
    h3_pump_pair(cli_q, cli_h3, h3_srv, "127.0.0.1", 59999, &tx_port);
    assert(sagada_quic_conn_migration_count(srv_q) >= 1);
    {
        uint64_t rh3 = 0;
        int64_t rsid = -1;
        uint64_t req = sagada_h3_server_pop_request(h3_srv, &rh3, &rsid);
        assert(req != 0);
        sagada_req_destroy(req);
        uint64_t r = sagada_resp_create(200);
        sagada_resp_set_body(r, sb("migrated!"));
        sagada_h3_send_response(rh3, rsid, r, false);
        sagada_resp_destroy(r);
    }
    tx_port = 0;
    h3_pump_pair(cli_q, cli_h3, h3_srv, "127.0.0.1", 59999, &tx_port);
    assert(tx_port == 59999);
    ab_reset(&out); ab_reset(&out2); ab_reset(&out3);
    assert(sagada_h3_client_poll_response(cli_h3, s_mig, &st, &ist, &out, &out2, &out3) == 1);
    assert(st == 200 && out3.len == 9 && memcmp(out3.data, "migrated!", 9) == 0);

    /* 7. WebTransport over HTTP/3: Extended CONNECT, Bi, Uni, RFC 9297 Datagrams, Drain & Close Capsules */
    int64_t wt_sid = sagada_wt_client_connect(cli_h3, sb("/wt/echo"), sb("sagada.test"));
    assert(wt_sid >= 0);
    h3_pump_pair(cli_q, cli_h3, h3_srv, "127.0.0.1", 59999, &tx_port);

    ab_reset(&out);
    int64_t pop_wt = sagada_wt_pop_session(srv_h3, &out);
    assert(pop_wt == wt_sid && strcmp((const char *)out.data, "/wt/echo") == 0);
    sagada_wt_accept(srv_h3, pop_wt);
    h3_pump_pair(cli_q, cli_h3, h3_srv, "127.0.0.1", 59999, &tx_port);
    assert(sagada_wt_is_established(cli_h3, wt_sid));

    /* WebTransport Bidirectional Stream */
    int64_t cbi = sagada_wt_open_bi(cli_h3, wt_sid);
    assert(cbi >= 0);
    sagada_quic_stream_write(cli_q, cbi, sb("wt-bi-ping"), true);
    h3_pump_pair(cli_q, cli_h3, h3_srv, "127.0.0.1", 59999, &tx_port);
    int64_t sbi = sagada_wt_pop_bi(srv_h3, wt_sid);
    assert(sbi == cbi);
    bool fin = false;
    ab_reset(&out);
    assert(sagada_quic_stream_read(srv_q, sbi, 1024, &out, &fin) == 10 && fin);
    assert(memcmp(out.data, "wt-bi-ping", 10) == 0);
    sagada_quic_stream_write(srv_q, sbi, sb("wt-bi-pong"), true);
    h3_pump_pair(cli_q, cli_h3, h3_srv, "127.0.0.1", 59999, &tx_port);
    ab_reset(&out);
    assert(sagada_quic_stream_read(cli_q, cbi, 1024, &out, &fin) == 10 && fin);
    assert(memcmp(out.data, "wt-bi-pong", 10) == 0);

    /* WebTransport Unidirectional Stream (server -> client) */
    int64_t suni = sagada_wt_open_uni(srv_h3, wt_sid);
    assert(suni >= 0);
    sagada_quic_stream_write(srv_q, suni, sb("wt-uni-push"), true);
    h3_pump_pair(cli_q, cli_h3, h3_srv, "127.0.0.1", 59999, &tx_port);
    int64_t cuni = sagada_wt_pop_uni(cli_h3, wt_sid);
    assert(cuni == suni);
    ab_reset(&out);
    assert(sagada_quic_stream_read(cli_q, cuni, 1024, &out, &fin) == 11 && fin);
    assert(memcmp(out.data, "wt-uni-push", 11) == 0);

    /* WebTransport RFC 9297 Datagram */
    assert(sagada_wt_send_datagram(cli_h3, wt_sid, sb("dg-hello")));
    h3_pump_pair(cli_q, cli_h3, h3_srv, "127.0.0.1", 59999, &tx_port);
    ab_reset(&out);
    assert(sagada_wt_pop_datagram(srv_h3, wt_sid, &out) == 8 && memcmp(out.data, "dg-hello", 8) == 0);
    assert(sagada_wt_send_datagram(srv_h3, wt_sid, sb("dg-echo")));
    h3_pump_pair(cli_q, cli_h3, h3_srv, "127.0.0.1", 59999, &tx_port);
    ab_reset(&out);
    assert(sagada_wt_pop_datagram(cli_h3, wt_sid, &out) == 7 && memcmp(out.data, "dg-echo", 7) == 0);

    /* WebTransport Capsules: DRAIN + CLOSE */
    sagada_wt_send_drain(srv_h3, wt_sid);
    h3_pump_pair(cli_q, cli_h3, h3_srv, "127.0.0.1", 59999, &tx_port);
    assert(sagada_wt_is_draining(cli_h3, wt_sid));

    sagada_wt_send_close(srv_h3, wt_sid, 42, sb("bye-wt"));
    h3_pump_pair(cli_q, cli_h3, h3_srv, "127.0.0.1", 59999, &tx_port);
    int64_t cerr = 0;
    ab_reset(&out);
    assert(sagada_wt_is_closed(cli_h3, wt_sid, &cerr, &out) && cerr == 42 && strcmp((const char *)out.data, "bye-wt") == 0);

    sagada_h3_conn_destroy(cli_h3);
    sagada_quic_conn_destroy(cli_q);
    sagada_h3_server_destroy(h3_srv);
    sagada_tls_ctx_destroy(cctx);
    sagada_tls_ctx_destroy(sctx);
    ab_free(&cert); ab_free(&key);
    ab_free(&out); ab_free(&out2); ab_free(&out3);
}


static void test_observability_engine(void) {
    struct audit_buf b1 = {0}, b2 = {0}, b3 = {0};

    /* 1. W3C traceparent parsing (strict RFC / W3C Trace Context Level 1) */
    assert(sagada_w3c_parse_traceparent(
        sb("00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01"),
        &b1, &b2, &b3));
    assert(strcmp((const char *)b1.data, "4bf92f3577b34da6a3ce929d0e0e4736") == 0);
    assert(strcmp((const char *)b2.data, "00f067aa0ba902b7") == 0);
    assert(strcmp((const char *)b3.data, "01") == 0);

    /* OWS trimmed + future version 01 with trailing extension accepted */
    ab_reset(&b1); ab_reset(&b2); ab_reset(&b3);
    assert(sagada_w3c_parse_traceparent(
        sb("  01-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-00-future  "),
        &b1, &b2, &b3));
    assert(strcmp((const char *)b3.data, "00") == 0);

    /* Reject version ff, uppercase hex, all-zero trace-id, all-zero parent-id, bad v00 length */
    ab_reset(&b1); ab_reset(&b2); ab_reset(&b3);
    assert(!sagada_w3c_parse_traceparent(sb("ff-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01"), &b1, &b2, &b3));
    assert(!sagada_w3c_parse_traceparent(sb("00-4BF92F3577B34DA6A3CE929D0E0E4736-00f067aa0ba902b7-01"), &b1, &b2, &b3));
    assert(!sagada_w3c_parse_traceparent(sb("00-00000000000000000000000000000000-00f067aa0ba902b7-01"), &b1, &b2, &b3));
    assert(!sagada_w3c_parse_traceparent(sb("00-4bf92f3577b34da6a3ce929d0e0e4736-0000000000000000-01"), &b1, &b2, &b3));
    assert(!sagada_w3c_parse_traceparent(sb("00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01-extra"), &b1, &b2, &b3));

    /* Generate + re-parse + format */
    ab_reset(&b1);
    sagada_w3c_generate_traceparent(&b1);
    assert(b1.len == 55);
    ab_reset(&b2); ab_reset(&b3);
    struct audit_buf b4 = {0};
    assert(sagada_w3c_parse_traceparent((sagada_bytes_t){ b1.data, b1.len }, &b2, &b3, &b4));
    assert(b2.len == 32 && b3.len == 16 && strcmp((const char *)b4.data, "01") == 0);
    ab_reset(&b4);
    assert(sagada_w3c_format_traceparent((sagada_bytes_t){ b2.data, b2.len }, (sagada_bytes_t){ b3.data, b3.len }, sb("01"), &b4));
    assert(memcmp(b1.data, b4.data, 55) == 0);

    /* W3C tracestate upsert (prepend/replace) */
    ab_reset(&b1);
    sagada_w3c_tracestate_upsert(sb("rojo=00f067aa,congo=t61rcWkgMzE"), sb("congo"), sb("newval"), &b1);
    assert(strcmp((const char *)b1.data, "congo=newval,rojo=00f067aa") == 0);

    /* 2. Structured JSON access log layer + W3C propagation + ring-buffer sink */
    uint64_t sink = sagada_log_sink_create(2);
    uint64_t rt   = sagada_router_create();
    sagada_router_add(rt, SAGADA_METHOD_GET, sb("/items/:id"), 1);
    sagada_router_add_trace_json_layer(rt, 0, sink, false);
    sagada_router_add_request_id_layer(rt, 0, sb("X-Request-Id"));

    for (int i = 0; i < 3; i++) {
        uint64_t req = sagada_req_create();
        sagada_req_init_direct(req, SAGADA_METHOD_GET, sb("/items/42\"quoted"), sb(""));
        sagada_req_set_proto(req, (i == 0) ? 1 : (i == 1 ? 2 : 3));
        sagada_req_add_header(req, sb("traceparent"), sb("00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01"));
        sagada_req_add_header(req, sb("tracestate"), sb("rojo=00f067aa"));

        int64_t hid = 0, rid = 0, amask = 0;
        bool hfb = false;
        assert(sagada_router_match(rt, req, &hid, &rid, &amask, &hfb) == SAGADA_MATCH_OK);
        int64_t lcnt = sagada_router_layer_count(rt, rid);
        for (int64_t li = 0; li < lcnt; li++) {
            assert(sagada_router_run_layer_before(rt, rid, li, req, 0) == 0);
        }
        uint64_t resp = sagada_resp_create(i == 2 ? 500 : 200);
        sagada_resp_set_body(resp, sb("ok"));
        for (int64_t li = lcnt - 1; li >= 0; li--) {
            sagada_router_run_layer_after(rt, rid, li, req, resp, 123);
        }
        /* Verify response traceparent header preserves incoming trace-id and generates new span-id */
        ab_reset(&b1);
        assert(sagada_resp_header_get(resp, sb("traceparent"), &b1) && b1.len == 55);
        assert(memcmp(b1.data + 3, "4bf92f3577b34da6a3ce929d0e0e4736", 32) == 0);
        assert(memcmp(b1.data + 36, "00f067aa0ba902b7", 16) != 0);
        ab_reset(&b1);
        assert(sagada_resp_header_get(resp, sb("tracestate"), &b1));
        assert(strcmp((const char *)b1.data, "rojo=00f067aa") == 0);

        sagada_resp_destroy(resp);
        sagada_req_destroy(req);
    }

    /* Ring buffer cap = 2 -> oldest evicted, entries are HTTP/2 and HTTP/3 */
    assert(sagada_log_sink_count(sink) == 2);
    ab_reset(&b1);
    assert(sagada_log_sink_get(sink, 0, &b1));
    assert(strstr((const char *)b1.data, "\"proto\":\"HTTP/2\"") != NULL);
    assert(strstr((const char *)b1.data, "\"level\":\"info\"") != NULL);
    assert(strstr((const char *)b1.data, "\"trace_id\":\"4bf92f3577b34da6a3ce929d0e0e4736\"") != NULL);
    assert(strstr((const char *)b1.data, "\"parent_span_id\":\"00f067aa0ba902b7\"") != NULL);
    ab_reset(&b1);
    assert(sagada_log_sink_get(sink, 1, &b1));
    assert(strstr((const char *)b1.data, "\"proto\":\"HTTP/3\"") != NULL);
    assert(strstr((const char *)b1.data, "\"level\":\"error\"") != NULL);
    assert(strstr((const char *)b1.data, "\"status\":500") != NULL);

    sagada_router_destroy(rt);
    sagada_log_sink_destroy(sink);

    /* 3. Extended ServerMetrics + Prometheus Text Exposition 0.0.4 */
    uint64_t m = sagada_metrics_create();
    sagada_metrics_on_conn_open(m);
    sagada_metrics_on_request_proto(m, 1, 200, 128, 256, 450);
    sagada_metrics_on_request_proto(m, 2, 201, 64, 512, 1800);
    sagada_metrics_on_request_proto(m, 3, 503, 32, 64, 12000);
    sagada_metrics_on_wt_session(m);
    sagada_metrics_on_wt_datagram(m, false);
    sagada_metrics_on_wt_datagram(m, true);
    sagada_metrics_on_rufh_event(m, 1);
    sagada_metrics_on_rufh_event(m, 3);
    sagada_metrics_on_rufh_event(m, 2);
    assert(sagada_metrics_http1_requests(m) == 1);
    assert(sagada_metrics_http2_requests(m) == 1);
    assert(sagada_metrics_http3_requests(m) == 1);
    assert(sagada_metrics_wt_sessions(m) == 1);
    assert(sagada_metrics_wt_datagrams_in(m) == 1);
    assert(sagada_metrics_wt_datagrams_out(m) == 1);
    assert(sagada_metrics_rufh_created(m) == 1);
    assert(sagada_metrics_rufh_resumed(m) == 1);
    assert(sagada_metrics_rufh_completed(m) == 1);
    assert(sagada_metrics_latency_count(m) == 3);
    assert(sagada_metrics_latency_bucket(m, 1) == 1); /* <= 500us */
    assert(sagada_metrics_latency_bucket(m, 3) == 2); /* <= 2500us */
    assert(sagada_metrics_latency_bucket(m, 6) == 3); /* <= 25000us */

    ab_reset(&b1);
    sagada_metrics_render_prometheus(m, &b1);
    assert(strstr((const char *)b1.data, "sagada_http_requests_total 3") != NULL);
    assert(strstr((const char *)b1.data, "sagada_http_requests_by_protocol_total{protocol=\"http/3\"} 1") != NULL);
    assert(strstr((const char *)b1.data, "sagada_webtransport_sessions_total 1") != NULL);
    assert(strstr((const char *)b1.data, "sagada_rufh_uploads_total{event=\"completed\"} 1") != NULL);
    assert(strstr((const char *)b1.data, "sagada_http_request_duration_seconds_bucket{le=\"+Inf\"} 3") != NULL);
    assert(sagada_unix_time_ms() > 1700000000000LL);

    sagada_metrics_destroy(m);
    ab_free(&b1); ab_free(&b2); ab_free(&b3); ab_free(&b4);
}

int main(void) {
    test_http_engine();
    test_ws_engine();
    test_concurrent_router_and_state();
    test_crypto_gzip_engine();
    test_rufh_engine();
    test_hpack_and_h2_engine();
    test_tls_engine();
    test_quic_h3_wt_engine();
    test_observability_engine();
    printf("c_audit: ALL C11 ENGINE & CONCURRENCY CHECKS PASSED!\n");
    return 0;
}
