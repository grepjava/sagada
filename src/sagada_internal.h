/* sagada_internal.h — Shared internal C11 structures, buffers, locks, and helpers. */

#ifndef SAGADA_INTERNAL_H
#define SAGADA_INTERNAL_H

#ifndef _POSIX_C_SOURCE
#define _POSIX_C_SOURCE 200809L
#endif

#include "sagada.h"

#include <stdatomic.h>
#include <stdlib.h>
#include <string.h>
#include <stdio.h>
#include <time.h>

#ifdef _WIN32
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
typedef SRWLOCK sg_rwlock_t;
typedef CRITICAL_SECTION sg_mutex_t;

static inline void sg_rwlock_init(sg_rwlock_t *l)    { InitializeSRWLock(l); }
static inline void sg_rwlock_destroy(sg_rwlock_t *l) { (void)l; }
static inline void sg_rwlock_rdlock(sg_rwlock_t *l)  { AcquireSRWLockShared(l); }
static inline void sg_rwlock_rdunlock(sg_rwlock_t *l){ ReleaseSRWLockShared(l); }
static inline void sg_rwlock_wrlock(sg_rwlock_t *l)  { AcquireSRWLockExclusive(l); }
static inline void sg_rwlock_wrunlock(sg_rwlock_t *l){ ReleaseSRWLockExclusive(l); }

static inline void sg_mutex_init(sg_mutex_t *m)      { InitializeCriticalSection(m); }
static inline void sg_mutex_destroy(sg_mutex_t *m)   { DeleteCriticalSection(m); }
static inline void sg_mutex_lock(sg_mutex_t *m)      { EnterCriticalSection(m); }
static inline void sg_mutex_unlock(sg_mutex_t *m)    { LeaveCriticalSection(m); }
#else
#include <pthread.h>
typedef pthread_rwlock_t sg_rwlock_t;
typedef pthread_mutex_t  sg_mutex_t;

static inline void sg_rwlock_init(sg_rwlock_t *l)    { pthread_rwlock_init(l, NULL); }
static inline void sg_rwlock_destroy(sg_rwlock_t *l) { pthread_rwlock_destroy(l); }
static inline void sg_rwlock_rdlock(sg_rwlock_t *l)  { pthread_rwlock_rdlock(l); }
static inline void sg_rwlock_rdunlock(sg_rwlock_t *l){ pthread_rwlock_unlock(l); }
static inline void sg_rwlock_wrlock(sg_rwlock_t *l)  { pthread_rwlock_wrlock(l); }
static inline void sg_rwlock_wrunlock(sg_rwlock_t *l){ pthread_rwlock_unlock(l); }

static inline void sg_mutex_init(sg_mutex_t *m)      { pthread_mutex_init(m, NULL); }
static inline void sg_mutex_destroy(sg_mutex_t *m)   { pthread_mutex_destroy(m); }
static inline void sg_mutex_lock(sg_mutex_t *m)      { pthread_mutex_lock(m); }
static inline void sg_mutex_unlock(sg_mutex_t *m)    { pthread_mutex_unlock(m); }
#endif

/* ==========================================================================
 * Growable Byte Buffer (NUL-terminated for convenience)
 * ========================================================================== */

typedef struct {
    uint8_t *data;
    int64_t  len;
    int64_t  cap;
} sg_buf_t;

static inline void sg_buf_init(sg_buf_t *b) {
    b->data = NULL;
    b->len  = 0;
    b->cap  = 0;
}

static inline void sg_buf_free(sg_buf_t *b) {
    free(b->data);
    b->data = NULL;
    b->len  = 0;
    b->cap  = 0;
}

static inline void sg_buf_clear(sg_buf_t *b) {
    b->len = 0;
    if (b->data) b->data[0] = 0;
}

static inline bool sg_buf_reserve(sg_buf_t *b, int64_t extra) {
    if (extra <= 0) return true;
    int64_t need = b->len + extra + 1;
    if (need <= b->cap) return true;
    int64_t new_cap = b->cap > 0 ? b->cap * 2 : 64;
    while (new_cap < need) {
        if (new_cap > (1LL << 30)) return false;
        new_cap *= 2;
    }
    uint8_t *p = (uint8_t *)realloc(b->data, (size_t)new_cap);
    if (!p) return false;
    b->data = p;
    b->cap  = new_cap;
    return true;
}

static inline bool sg_buf_append(sg_buf_t *b, const void *src, int64_t n) {
    if (n <= 0) return true;
    if (!sg_buf_reserve(b, n)) return false;
    memcpy(b->data + b->len, src, (size_t)n);
    b->len += n;
    b->data[b->len] = 0;
    return true;
}

static inline bool sg_buf_append_cstr(sg_buf_t *b, const char *s) {
    return sg_buf_append(b, s, (int64_t)strlen(s));
}

static inline bool sg_buf_append_u8(sg_buf_t *b, uint8_t c) {
    if (!sg_buf_reserve(b, 1)) return false;
    b->data[b->len++] = c;
    b->data[b->len]   = 0;
    return true;
}

static inline bool sg_buf_set(sg_buf_t *b, const void *src, int64_t n) {
    if (n <= 0 || !src) {
        sg_buf_clear(b);
        return true;
    }
    if (b->data && (const uint8_t *)src >= b->data && (const uint8_t *)src < b->data + b->cap) {
        if ((const uint8_t *)src != b->data) {
            memmove(b->data, src, (size_t)n);
        }
        b->len = n;
        b->data[n] = 0;
        return true;
    }
    sg_buf_clear(b);
    return sg_buf_append(b, src, n);
}

/* ==========================================================================
 * Key-Value Pair List
 * ========================================================================== */

typedef struct {
    sg_buf_t key;
    sg_buf_t val;
} sg_kv_t;

typedef struct {
    sg_kv_t *items;
    int64_t  len;
    int64_t  cap;
} sg_kv_list_t;

static inline void sg_kv_list_init(sg_kv_list_t *l) {
    l->items = NULL;
    l->len   = 0;
    l->cap   = 0;
}

static inline void sg_kv_list_clear(sg_kv_list_t *l) {
    for (int64_t i = 0; i < l->len; i++) {
        sg_buf_free(&l->items[i].key);
        sg_buf_free(&l->items[i].val);
    }
    l->len = 0;
}

static inline void sg_kv_list_free(sg_kv_list_t *l) {
    sg_kv_list_clear(l);
    free(l->items);
    l->items = NULL;
    l->cap   = 0;
}

static inline bool sg_kv_list_push(sg_kv_list_t *l,
                                   const uint8_t *k, int64_t klen,
                                   const uint8_t *v, int64_t vlen) {
    if (l->len == l->cap) {
        int64_t new_cap = l->cap > 0 ? l->cap * 2 : 8;
        sg_kv_t *p = (sg_kv_t *)realloc(l->items, (size_t)new_cap * sizeof(sg_kv_t));
        if (!p) return false;
        l->items = p;
        l->cap   = new_cap;
    }
    sg_kv_t *it = &l->items[l->len];
    sg_buf_init(&it->key);
    sg_buf_init(&it->val);
    if (!sg_buf_append(&it->key, k, klen) || !sg_buf_append(&it->val, v, vlen)) {
        sg_buf_free(&it->key);
        sg_buf_free(&it->val);
        return false;
    }
    l->len++;
    return true;
}

/* ==========================================================================
 * ASCII & Utility Helpers
 * ========================================================================== */

static inline uint8_t sg_tolower(uint8_t c) {
    return (c >= 'A' && c <= 'Z') ? (uint8_t)(c + ('a' - 'A')) : c;
}

static inline bool sg_ieq(const uint8_t *a, int64_t alen, const uint8_t *b, int64_t blen) {
    if (alen != blen) return false;
    for (int64_t i = 0; i < alen; i++) {
        if (sg_tolower(a[i]) != sg_tolower(b[i])) return false;
    }
    return true;
}

static inline bool sg_eq(const uint8_t *a, int64_t alen, const uint8_t *b, int64_t blen) {
    if (alen != blen) return false;
    if (alen == 0) return true;
    return memcmp(a, b, (size_t)alen) == 0;
}

static inline int sg_hex_val(uint8_t c) {
    if (c >= '0' && c <= '9') return (int)(c - '0');
    if (c >= 'a' && c <= 'f') return (int)(c - 'a' + 10);
    if (c >= 'A' && c <= 'F') return (int)(c - 'A' + 10);
    return -1;
}

static inline void sg_url_decode_buf(const uint8_t *src, int64_t len, bool plus_as_space, sg_buf_t *dst) {
    sg_buf_reserve(dst, len);
    for (int64_t i = 0; i < len; i++) {
        uint8_t c = src[i];
        if (c == '%' && i + 2 < len) {
            int hi = sg_hex_val(src[i + 1]);
            int lo = sg_hex_val(src[i + 2]);
            if (hi >= 0 && lo >= 0) {
                sg_buf_append_u8(dst, (uint8_t)((hi << 4) | lo));
                i += 2;
                continue;
            }
        } else if (plus_as_space && c == '+') {
            sg_buf_append_u8(dst, ' ');
            continue;
        }
        sg_buf_append_u8(dst, c);
    }
}

static inline void sg_rref_append(gs_rref out, const void *data, int64_t len) {
    if (len > 0 && data != NULL) {
        gs_bld_append(out, data, len);
    }
}

/* Internal bridge between sagada_http.c and sagada_router.c */
void sg_req_get_path_raw(uint64_t req_h, const uint8_t **data_out, int64_t *len_out);
void sg_req_get_matched_path_raw(uint64_t req_h, const uint8_t **data_out, int64_t *len_out);
bool sg_req_get_header_raw(uint64_t req_h, const char *key,
                           const uint8_t **val_out, int64_t *len_out);
void sg_req_set_path_internal(uint64_t req_h, const uint8_t *data, int64_t len);
void sg_req_clear_params_internal(uint64_t req_h);
void sg_req_add_param_internal(uint64_t req_h,
                               const uint8_t *k, int64_t klen,
                               const uint8_t *v, int64_t vlen);
void sg_req_set_matched_path_internal(uint64_t req_h, const uint8_t *data, int64_t len);
void sg_req_ext_set_internal(uint64_t req_h,
                             const uint8_t *k, int64_t klen,
                             const uint8_t *v, int64_t vlen);
bool sg_req_ext_get_internal(uint64_t req_h, const char *key,
                             const uint8_t **val_out, int64_t *len_out);
void sg_resp_set_header_cstr(uint64_t resp_h, const char *key, const uint8_t *val, int64_t vlen);
bool sg_resp_has_header_cstr(uint64_t resp_h, const char *key);
void sg_next_request_id_buf(sg_buf_t *out);
const char *sg_method_name_cstr(int64_t method);

void sg_resp_get_body_raw(uint64_t resp_h, const uint8_t **data_out, int64_t *len_out);
void sg_resp_set_body_internal(uint64_t resp_h, const uint8_t *data, int64_t len);
bool sg_resp_get_header_raw(uint64_t resp_h, const char *key,
                            const uint8_t **val_out, int64_t *len_out);
bool sg_resp_get_header_at_raw(uint64_t resp_h, int64_t idx,
                               const uint8_t **k_out, int64_t *klen_out,
                               const uint8_t **v_out, int64_t *vlen_out);
void sg_random_bytes(uint8_t *out, size_t n);
void sg_deflate_compress_buf(const uint8_t *in, int64_t in_len, sg_buf_t *out);
void sg_gzip_compress_buf(const uint8_t *in, int64_t in_len, sg_buf_t *out);
bool sg_deflate_decompress_buf(const uint8_t *in, int64_t in_len, sg_buf_t *out, int64_t max_out);
bool sg_gzip_decompress_buf(const uint8_t *in, int64_t in_len, sg_buf_t *out, int64_t max_out);


/* Shared internal bridges for QUIC / HTTP/3 / QPACK */
void   *sg_tls_ctx_new_ssl(uint64_t ctx_h);
int64_t sg_hp_huff_encoded_len(const uint8_t *src, int64_t len);
void    sg_hp_huff_encode(const uint8_t *src, int64_t len, sg_buf_t *out);
bool    sg_hp_huff_decode(const uint8_t *src, int64_t len, sg_buf_t *out);

/* Shared internal bridges for Phase 10 Observability (sagada_obs.c) */
bool sg_w3c_parse_traceparent_raw(const uint8_t *hdr, int64_t len,
                                  char trace_id_out[33],
                                  char parent_id_out[17],
                                  char flags_out[3]);
void sg_w3c_apply_before(uint64_t req_h);
void sg_w3c_apply_after(uint64_t req_h, uint64_t resp_h);
void sg_log_sink_push_internal(uint64_t sink_h, const uint8_t *data, int64_t len);
void sg_trace_emit_json(uint64_t req_h, uint64_t resp_h, int64_t elapsed_us,
                        uint64_t sink_h, bool emit_stderr);

#endif /* SAGADA_INTERNAL_H */
