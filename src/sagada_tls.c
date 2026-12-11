/* sagada_tls.c — Non-blocking TLS 1.3 / ALPN / SNI transport engine backed by
 * OpenSSL memory BIOs (`BIO_s_mem`) so 100% of socket I/O remains on baguio's
 * non-blocking reactor (`baguio::TcpStream` + `baguio::CoroRuntime`).
 *
 * Features:
 *   - TLS 1.3 preferred (configurable min TLS 1.2 or TLS 1.3)
 *   - ALPN server selection & client advertisement (`h2`, `http/1.1`, etc.)
 *   - SNI capture (server) & SNI emission (client)
 *   - Zero-downtime certificate reload via rwlock-protected `SSL_CTX` swap
 *   - In-memory ephemeral ECDSA P-256 self-signed X.509 cert/key generator
 */

#include "sagada_internal.h"

#include <openssl/bio.h>
#include <openssl/bn.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/pem.h>
#include <openssl/ssl.h>
#include <openssl/x509.h>

typedef struct {
    sg_rwlock_t lock;
    SSL_CTX    *ctx;
    bool        is_server;
    sg_buf_t    alpn_wire; /* length-prefixed wire format for ALPN */
} sg_tls_ctx_t;

typedef struct {
    SSL     *ssl;
    BIO     *rbio; /* owned by ssl */
    BIO     *wbio; /* owned by ssl */
    bool     is_server;
    sg_buf_t plain_rx;
} sg_tls_conn_t;

/* Convert comma-separated ALPN list (e.g. "h2,http/1.1") to wire format
 * (length-prefixed bytes: "\x02h2\x08http/1.1"). */
static void sg_alpn_csv_to_wire(const uint8_t *csv, int64_t len, sg_buf_t *out) {
    sg_buf_clear(out);
    if (!csv || len <= 0) return;
    int64_t i = 0;
    while (i < len) {
        while (i < len && (csv[i] == ' ' || csv[i] == '\t' || csv[i] == ',')) i++;
        int64_t start = i;
        while (i < len && csv[i] != ',') i++;
        int64_t end = i;
        while (end > start && (csv[end - 1] == ' ' || csv[end - 1] == '\t')) end--;
        int64_t plen = end - start;
        if (plen > 0 && plen <= 255) {
            sg_buf_append_u8(out, (uint8_t)plen);
            sg_buf_append(out, csv + start, plen);
        }
    }
}

static int sg_alpn_select_cb(SSL *ssl, const unsigned char **out, unsigned char *outlen,
                             const unsigned char *in, unsigned int inlen, void *arg) {
    (void)ssl;
    sg_tls_ctx_t *tc = (sg_tls_ctx_t *)arg;
    if (!tc || tc->alpn_wire.len <= 0) {
        return SSL_TLSEXT_ERR_NOACK;
    }
    unsigned char *selected = NULL;
    unsigned char  sel_len  = 0;
    int rc = SSL_select_next_proto(&selected, &sel_len,
                                   tc->alpn_wire.data, (unsigned int)tc->alpn_wire.len,
                                   in, inlen);
    if (rc != OPENSSL_NPN_NEGOTIATED) {
        return SSL_TLSEXT_ERR_NOACK;
    }
    *out    = selected;
    *outlen = sel_len;
    return SSL_TLSEXT_ERR_OK;
}

static bool sg_load_cert_key_pem(SSL_CTX *ctx,
                                 const uint8_t *cert_pem, int64_t cert_len,
                                 const uint8_t *key_pem, int64_t key_len) {
    if (!ctx || !cert_pem || cert_len <= 0 || !key_pem || key_len <= 0) return false;

    BIO *cbio = BIO_new_mem_buf(cert_pem, (int)cert_len);
    if (!cbio) return false;
    X509 *cert = PEM_read_bio_X509_AUX(cbio, NULL, NULL, NULL);
    if (!cert) {
        BIO_free(cbio);
        return false;
    }
    bool ok = (SSL_CTX_use_certificate(ctx, cert) == 1);
    X509_free(cert);
    if (ok) {
        /* Load any intermediate chain certificates present in cert_pem */
        ERR_clear_error();
        X509 *ca = NULL;
        while ((ca = PEM_read_bio_X509(cbio, NULL, NULL, NULL)) != NULL) {
            if (SSL_CTX_add_extra_chain_cert(ctx, ca) != 1) {
                X509_free(ca);
                ok = false;
                break;
            }
        }
        ERR_clear_error();
    }
    BIO_free(cbio);
    if (!ok) return false;

    BIO *kbio = BIO_new_mem_buf(key_pem, (int)key_len);
    if (!kbio) return false;
    EVP_PKEY *pkey = PEM_read_bio_PrivateKey(kbio, NULL, NULL, NULL);
    BIO_free(kbio);
    if (!pkey) return false;

    ok = (SSL_CTX_use_PrivateKey(ctx, pkey) == 1) && (SSL_CTX_check_private_key(ctx) == 1);
    EVP_PKEY_free(pkey);
    return ok;
}

static SSL_CTX *sg_build_server_ssl_ctx(sg_tls_ctx_t *tc,
                                        const uint8_t *cert_pem, int64_t cert_len,
                                        const uint8_t *key_pem, int64_t key_len,
                                        bool tls13_only) {
    SSL_CTX *ctx = SSL_CTX_new(TLS_server_method());
    if (!ctx) return NULL;
    SSL_CTX_set_min_proto_version(ctx, tls13_only ? TLS1_3_VERSION : TLS1_2_VERSION);
    SSL_CTX_set_options(ctx, SSL_OP_NO_COMPRESSION);
    if (!sg_load_cert_key_pem(ctx, cert_pem, cert_len, key_pem, key_len)) {
        SSL_CTX_free(ctx);
        return NULL;
    }
    if (tc->alpn_wire.len > 0) {
        SSL_CTX_set_alpn_select_cb(ctx, sg_alpn_select_cb, tc);
    }
    return ctx;
}

uint64_t sagada_tls_ctx_create_server(sagada_bytes_t cert_pem, sagada_bytes_t key_pem,
                                      sagada_bytes_t alpn_csv, bool tls13_only) {
    sg_tls_ctx_t *tc = (sg_tls_ctx_t *)calloc(1, sizeof(sg_tls_ctx_t));
    if (!tc) return 0;
    sg_rwlock_init(&tc->lock);
    sg_buf_init(&tc->alpn_wire);
    tc->is_server = true;
    sg_alpn_csv_to_wire(alpn_csv.data, alpn_csv.len, &tc->alpn_wire);

    tc->ctx = sg_build_server_ssl_ctx(tc, cert_pem.data, cert_pem.len,
                                      key_pem.data, key_pem.len, tls13_only);
    if (!tc->ctx) {
        sg_buf_free(&tc->alpn_wire);
        sg_rwlock_destroy(&tc->lock);
        free(tc);
        return 0;
    }
    return (uint64_t)(uintptr_t)tc;
}

bool sagada_tls_ctx_reload(uint64_t ctx_h, sagada_bytes_t cert_pem, sagada_bytes_t key_pem) {
    if (!ctx_h) return false;
    sg_tls_ctx_t *tc = (sg_tls_ctx_t *)(uintptr_t)ctx_h;
    if (!tc->is_server) return false;

    sg_rwlock_rdlock(&tc->lock);
    bool tls13_only = (SSL_CTX_get_min_proto_version(tc->ctx) >= TLS1_3_VERSION);
    sg_rwlock_rdunlock(&tc->lock);

    SSL_CTX *fresh = sg_build_server_ssl_ctx(tc, cert_pem.data, cert_pem.len,
                                             key_pem.data, key_pem.len, tls13_only);
    if (!fresh) return false;

    sg_rwlock_wrlock(&tc->lock);
    SSL_CTX *old = tc->ctx;
    tc->ctx = fresh;
    sg_rwlock_wrunlock(&tc->lock);

    if (old) SSL_CTX_free(old);
    return true;
}

uint64_t sagada_tls_ctx_create_client(sagada_bytes_t alpn_csv, sagada_bytes_t ca_pem,
                                      bool insecure_skip_verify) {
    sg_tls_ctx_t *tc = (sg_tls_ctx_t *)calloc(1, sizeof(sg_tls_ctx_t));
    if (!tc) return 0;
    sg_rwlock_init(&tc->lock);
    sg_buf_init(&tc->alpn_wire);
    tc->is_server = false;
    sg_alpn_csv_to_wire(alpn_csv.data, alpn_csv.len, &tc->alpn_wire);

    SSL_CTX *ctx = SSL_CTX_new(TLS_client_method());
    if (!ctx) {
        sg_buf_free(&tc->alpn_wire);
        sg_rwlock_destroy(&tc->lock);
        free(tc);
        return 0;
    }
    SSL_CTX_set_min_proto_version(ctx, TLS1_2_VERSION);
    if (tc->alpn_wire.len > 0) {
        (void)SSL_CTX_set_alpn_protos(ctx, tc->alpn_wire.data, (unsigned int)tc->alpn_wire.len);
    }
    if (insecure_skip_verify) {
        SSL_CTX_set_verify(ctx, SSL_VERIFY_NONE, NULL);
    } else {
        SSL_CTX_set_verify(ctx, SSL_VERIFY_PEER, NULL);
        if (ca_pem.data && ca_pem.len > 0) {
            X509_STORE *store = SSL_CTX_get_cert_store(ctx);
            BIO *cbio = BIO_new_mem_buf(ca_pem.data, (int)ca_pem.len);
            if (store && cbio) {
                X509 *cert = NULL;
                while ((cert = PEM_read_bio_X509(cbio, NULL, NULL, NULL)) != NULL) {
                    (void)X509_STORE_add_cert(store, cert);
                    X509_free(cert);
                }
                ERR_clear_error();
            }
            if (cbio) BIO_free(cbio);
        } else {
            (void)SSL_CTX_set_default_verify_paths(ctx);
        }
    }
    tc->ctx = ctx;
    return (uint64_t)(uintptr_t)tc;
}

void sagada_tls_ctx_destroy(uint64_t ctx_h) {
    if (!ctx_h) return;
    sg_tls_ctx_t *tc = (sg_tls_ctx_t *)(uintptr_t)ctx_h;
    sg_rwlock_wrlock(&tc->lock);
    if (tc->ctx) {
        SSL_CTX_free(tc->ctx);
        tc->ctx = NULL;
    }
    sg_rwlock_wrunlock(&tc->lock);
    sg_buf_free(&tc->alpn_wire);
    sg_rwlock_destroy(&tc->lock);
    free(tc);
}

/* Generate an in-memory ephemeral ECDSA P-256 self-signed X.509v3 cert + PEM key */
bool sagada_tls_generate_self_signed(sagada_bytes_t cn, gs_rref cert_pem_out, gs_rref key_pem_out) {
    EVP_PKEY *pkey = EVP_EC_gen("P-256");
    if (!pkey) return false;

    X509 *x509 = X509_new();
    if (!x509) {
        EVP_PKEY_free(pkey);
        return false;
    }
    bool ok = true;
    if (X509_set_version(x509, 2) != 1) ok = false;
    uint8_t ser_raw[8];
    if (!sg_random_bytes(ser_raw, sizeof(ser_raw))) ok = false;
    ser_raw[0] &= 0x7f; /* positive serial */
    BIGNUM *bn = BN_bin2bn(ser_raw, (int)sizeof(ser_raw), NULL);
    if (bn) {
        BN_to_ASN1_INTEGER(bn, X509_get_serialNumber(x509));
        BN_free(bn);
    }
    X509_gmtime_adj(X509_getm_notBefore(x509), -60);
    X509_gmtime_adj(X509_getm_notAfter(x509), 365L * 24 * 3600);
    if (X509_set_pubkey(x509, pkey) != 1) ok = false;

    X509_NAME *name = X509_NAME_new();
    const char *cn_c = "localhost";
    sg_buf_t cn_buf;
    sg_buf_init(&cn_buf);
    if (cn.data && cn.len > 0) {
        sg_buf_set(&cn_buf, cn.data, cn.len);
        cn_c = (const char *)cn_buf.data;
    }
    if (name) {
        X509_NAME_add_entry_by_txt(name, "CN", MBSTRING_ASC,
                                   (const unsigned char *)cn_c, -1, -1, 0);
        if (X509_set_subject_name(x509, name) != 1) ok = false;
        if (X509_set_issuer_name(x509, name) != 1) ok = false;
        X509_NAME_free(name);
    } else {
        ok = false;
    }
    sg_buf_free(&cn_buf);

    if (ok && X509_sign(x509, pkey, EVP_sha256()) == 0) ok = false;

    BIO *cbio = BIO_new(BIO_s_mem());
    BIO *kbio = BIO_new(BIO_s_mem());
    if (!cbio || !kbio) ok = false;
    if (ok && PEM_write_bio_X509(cbio, x509) != 1) ok = false;
    if (ok && PEM_write_bio_PrivateKey(kbio, pkey, NULL, NULL, 0, NULL, NULL) != 1) ok = false;

    if (ok) {
        char *cdata = NULL, *kdata = NULL;
        long clen = BIO_get_mem_data(cbio, &cdata);
        long klen = BIO_get_mem_data(kbio, &kdata);
        if (clen > 0 && cdata) sg_rref_append(cert_pem_out, cdata, (int64_t)clen);
        if (klen > 0 && kdata) sg_rref_append(key_pem_out, kdata, (int64_t)klen);
    }

    if (cbio) BIO_free(cbio);
    if (kbio) BIO_free(kbio);
    X509_free(x509);
    EVP_PKEY_free(pkey);
    return ok;
}

static uint64_t sg_tls_conn_new(uint64_t ctx_h, bool is_server, sagada_bytes_t sni) {
    if (!ctx_h) return 0;
    sg_tls_ctx_t *tc = (sg_tls_ctx_t *)(uintptr_t)ctx_h;

    sg_rwlock_rdlock(&tc->lock);
    SSL *ssl = tc->ctx ? SSL_new(tc->ctx) : NULL;
    sg_rwlock_rdunlock(&tc->lock);
    if (!ssl) return 0;

    BIO *rbio = BIO_new(BIO_s_mem());
    BIO *wbio = BIO_new(BIO_s_mem());
    if (!rbio || !wbio) {
        if (rbio) BIO_free(rbio);
        if (wbio) BIO_free(wbio);
        SSL_free(ssl);
        return 0;
    }
    BIO_set_mem_eof_return(rbio, -1);
    BIO_set_mem_eof_return(wbio, -1);
    SSL_set_bio(ssl, rbio, wbio);

    if (is_server) {
        SSL_set_accept_state(ssl);
    } else {
        SSL_set_connect_state(ssl);
        if (sni.data && sni.len > 0) {
            sg_buf_t sb;
            sg_buf_init(&sb);
            sg_buf_set(&sb, sni.data, sni.len);
            (void)SSL_set_tlsext_host_name(ssl, (const char *)sb.data);
            sg_buf_free(&sb);
        }
    }

    sg_tls_conn_t *c = (sg_tls_conn_t *)calloc(1, sizeof(sg_tls_conn_t));
    if (!c) {
        SSL_free(ssl);
        return 0;
    }
    c->ssl       = ssl;
    c->rbio      = rbio;
    c->wbio      = wbio;
    c->is_server = is_server;
    sg_buf_init(&c->plain_rx);
    return (uint64_t)(uintptr_t)c;
}

uint64_t sagada_tls_conn_create_server(uint64_t ctx_h) {
    sagada_bytes_t empty = { NULL, 0 };
    return sg_tls_conn_new(ctx_h, true, empty);
}

uint64_t sagada_tls_conn_create_client(uint64_t ctx_h, sagada_bytes_t sni) {
    return sg_tls_conn_new(ctx_h, false, sni);
}

void sagada_tls_conn_destroy(uint64_t conn_h) {
    if (!conn_h) return;
    sg_tls_conn_t *c = (sg_tls_conn_t *)(uintptr_t)conn_h;
    if (c->ssl) SSL_free(c->ssl); /* frees rbio & wbio */
    sg_buf_free(&c->plain_rx);
    free(c);
}

int64_t sagada_tls_feed_encrypted(uint64_t conn_h, sagada_bytes_t data) {
    if (!conn_h || !data.data || data.len <= 0) return 0;
    sg_tls_conn_t *c = (sg_tls_conn_t *)(uintptr_t)conn_h;
    int w = BIO_write(c->rbio, data.data, (int)data.len);
    return w > 0 ? (int64_t)w : 0;
}

int64_t sagada_tls_drain_encrypted(uint64_t conn_h, gs_rref out) {
    if (!conn_h) return 0;
    sg_tls_conn_t *c = (sg_tls_conn_t *)(uintptr_t)conn_h;
    int64_t total = 0;
    uint8_t tmp[4096];
    for (;;) {
        int pend = BIO_pending(c->wbio);
        if (pend <= 0) break;
        int want = pend > (int)sizeof(tmp) ? (int)sizeof(tmp) : pend;
        int n = BIO_read(c->wbio, tmp, want);
        if (n <= 0) break;
        sg_rref_append(out, tmp, (int64_t)n);
        total += n;
    }
    return total;
}

/* Returns: 1 = handshake complete, 0 = need more I/O (drain wbio & feed rbio), -1 = error */
int64_t sagada_tls_handshake(uint64_t conn_h) {
    if (!conn_h) return -1;
    sg_tls_conn_t *c = (sg_tls_conn_t *)(uintptr_t)conn_h;
    if (SSL_is_init_finished(c->ssl)) return 1;
    ERR_clear_error();
    int rc = SSL_do_handshake(c->ssl);
    if (rc == 1) return 1;
    int err = SSL_get_error(c->ssl, rc);
    if (err == SSL_ERROR_WANT_READ || err == SSL_ERROR_WANT_WRITE) return 0;
    return -1;
}

void sagada_tls_alpn(uint64_t conn_h, gs_rref out) {
    if (!conn_h) return;
    sg_tls_conn_t *c = (sg_tls_conn_t *)(uintptr_t)conn_h;
    const unsigned char *proto = NULL;
    unsigned int plen = 0;
    SSL_get0_alpn_selected(c->ssl, &proto, &plen);
    if (proto && plen > 0) sg_rref_append(out, proto, (int64_t)plen);
}

void sagada_tls_sni(uint64_t conn_h, gs_rref out) {
    if (!conn_h) return;
    sg_tls_conn_t *c = (sg_tls_conn_t *)(uintptr_t)conn_h;
    const char *sni = SSL_get_servername(c->ssl, TLSEXT_NAMETYPE_host_name);
    if (sni && sni[0]) sg_rref_append(out, sni, (int64_t)strlen(sni));
}

void sagada_tls_version(uint64_t conn_h, gs_rref out) {
    if (!conn_h) return;
    sg_tls_conn_t *c = (sg_tls_conn_t *)(uintptr_t)conn_h;
    const char *v = SSL_get_version(c->ssl);
    if (v && v[0]) sg_rref_append(out, v, (int64_t)strlen(v));
}

/* Returns: > 0 bytes read, 0 = want I/O, -1 = clean EOF (close_notify), -2 = error */
int64_t sagada_tls_read_plain(uint64_t conn_h, int64_t max_bytes, gs_rref out) {
    if (!conn_h) return -2;
    sg_tls_conn_t *c = (sg_tls_conn_t *)(uintptr_t)conn_h;
    if (max_bytes <= 0) max_bytes = 16384;
    int64_t total = 0;
    uint8_t tmp[4096];
    while (total < max_bytes) {
        int want = (int)(max_bytes - total);
        if (want > (int)sizeof(tmp)) want = (int)sizeof(tmp);
        ERR_clear_error();
        int n = SSL_read(c->ssl, tmp, want);
        if (n > 0) {
            sg_rref_append(out, tmp, (int64_t)n);
            total += n;
            continue;
        }
        int err = SSL_get_error(c->ssl, n);
        if (err == SSL_ERROR_WANT_READ || err == SSL_ERROR_WANT_WRITE) {
            return total;
        }
        if (err == SSL_ERROR_ZERO_RETURN) {
            return total > 0 ? total : -1;
        }
        return total > 0 ? total : -2;
    }
    return total;
}

/* Returns: >= 0 bytes written, -1 = error */
int64_t sagada_tls_write_plain(uint64_t conn_h, sagada_bytes_t data) {
    if (!conn_h) return -1;
    if (!data.data || data.len <= 0) return 0;
    sg_tls_conn_t *c = (sg_tls_conn_t *)(uintptr_t)conn_h;
    int64_t total = 0;
    while (total < data.len) {
        int chunk = (data.len - total > 16384) ? 16384 : (int)(data.len - total);
        ERR_clear_error();
        int n = SSL_write(c->ssl, data.data + total, chunk);
        if (n > 0) {
            total += n;
            continue;
        }
        int err = SSL_get_error(c->ssl, n);
        if (err == SSL_ERROR_WANT_READ || err == SSL_ERROR_WANT_WRITE) {
            break;
        }
        return -1;
    }
    return total;
}

void sagada_tls_shutdown(uint64_t conn_h) {
    if (!conn_h) return;
    sg_tls_conn_t *c = (sg_tls_conn_t *)(uintptr_t)conn_h;
    (void)SSL_shutdown(c->ssl);
}

void sagada_tls_rx_append(uint64_t conn_h, sagada_bytes_t data) {
    if (!conn_h || !data.data || data.len <= 0) return;
    sg_tls_conn_t *c = (sg_tls_conn_t *)(uintptr_t)conn_h;
    sg_buf_append(&c->plain_rx, data.data, data.len);
}

int64_t sagada_tls_rx_len(uint64_t conn_h) {
    return conn_h ? ((sg_tls_conn_t *)(uintptr_t)conn_h)->plain_rx.len : 0;
}

void sagada_tls_rx_peek(uint64_t conn_h, gs_rref out) {
    if (!conn_h) return;
    sg_tls_conn_t *c = (sg_tls_conn_t *)(uintptr_t)conn_h;
    sg_rref_append(out, c->plain_rx.data, c->plain_rx.len);
}

void sagada_tls_rx_consume(uint64_t conn_h, int64_t n) {
    if (!conn_h || n <= 0) return;
    sg_tls_conn_t *c = (sg_tls_conn_t *)(uintptr_t)conn_h;
    if (n >= c->plain_rx.len) {
        sg_buf_clear(&c->plain_rx);
        return;
    }
    int64_t rem = c->plain_rx.len - n;
    memmove(c->plain_rx.data, c->plain_rx.data + n, (size_t)rem);
    c->plain_rx.len = rem;
    c->plain_rx.data[rem] = 0;
}

void *sg_tls_ctx_new_ssl(uint64_t ctx_h) {
    if (!ctx_h) return NULL;
    sg_tls_ctx_t *tc = (sg_tls_ctx_t *)(uintptr_t)ctx_h;
    sg_rwlock_rdlock(&tc->lock);
    SSL *ssl = tc->ctx ? SSL_new(tc->ctx) : NULL;
    sg_rwlock_rdunlock(&tc->lock);
    return (void *)ssl;
}
