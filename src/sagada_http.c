/* sagada_http.c — Thin flat cross-yield storage handles for HTTP Request & Response.
 *
 * HTTP/1.1 request-line/header/chunked parsing, URL/Base64/ASCII codecs,
 * query/form/cookie/multipart extraction, and HTTP/1.1 response wire serialization
 * live in pure Goose in http.goose.
 */

#include "sagada_internal.h"

/* ==========================================================================
 * Request Storage & Lifecycle
 * ========================================================================== */

typedef struct {
    sg_buf_t key;
    int64_t  val;
} sg_kv_i64_t;

typedef struct {
    sg_kv_i64_t *items;
    int64_t      len;
    int64_t      cap;
} sg_kv_i64_list_t;

#define SAGADA_MAX_CACHE_ENTRIES 65536

/* Compact single-arena KV cache: avoids per-field heap allocations (16 bytes/entry). */
typedef struct {
    uint32_t k_off;
    uint32_t k_len;
    uint32_t v_off;
    uint32_t v_len;
} sg_kv_span_t;

typedef struct {
    sg_buf_t      arena;
    sg_kv_span_t *items;
    int64_t       len;
    int64_t       cap;
} sg_kv_cache_t;

/* Compact single-arena multipart part cache (metadata in one arena, body slices by offset). */
typedef struct {
    uint32_t name_off;
    uint32_t name_len;
    uint32_t fname_off;
    uint32_t fname_len;
    uint32_t ct_off;
    uint32_t ct_len;
    int64_t  data_off;
    int64_t  data_len;
} sg_mp_span_t;

typedef struct {
    sg_buf_t      arena;
    sg_mp_span_t *items;
    int64_t       len;
    int64_t       cap;
} sg_mp_cache_t;

typedef struct {
    int64_t          method;
    int64_t          http_minor;
    int64_t          proto_ver;
    bool             keep_alive;
    bool             is_chunked;
    bool             expect_continue;
    int64_t          content_length;
    int64_t          peer_port;
    int64_t          start_ns;

    sg_buf_t         uri;
    sg_buf_t         path;
    sg_buf_t         raw_query;
    sg_buf_t         matched_path;
    sg_buf_t         body;

    sg_kv_list_t     headers;
    sg_kv_list_t     params;
    sg_kv_list_t     ext_str;
    sg_kv_i64_list_t ext_i64;

    /* Parse-once compact arena caches for query, form, and multipart extractors */
    bool             query_parsed;
    bool             query_overflow;
    sg_kv_cache_t    query_cache;
    bool             form_parsed;
    bool             form_overflow;
    sg_kv_cache_t    form_cache;
    bool             mp_parsed;
    bool             mp_overflow;
    sg_mp_cache_t    mp_cache;
    bool             param_limits_checked;

    /* Transient borrowed config slice set around custom enum middleware calls */
    const uint8_t   *mw_cfg_ptr;
    int64_t          mw_cfg_len;

    /* Cross-yield incremental HTTP/1.1 head & chunked buffers */
    sg_buf_t         head_acc;
    int64_t          chk_state;
    int64_t          chk_rem;
    sg_buf_t         chk_line;
} sg_request_t;

static void sg_kv_i64_list_clear(sg_kv_i64_list_t *l) {
    for (int64_t i = 0; i < l->len; i++) {
        sg_buf_free(&l->items[i].key);
    }
    l->len = 0;
}

static void sg_kv_i64_list_free(sg_kv_i64_list_t *l) {
    sg_kv_i64_list_clear(l);
    free(l->items);
    l->items = NULL;
    l->cap   = 0;
}

static void sg_kv_cache_clear(sg_kv_cache_t *c) {
    sg_buf_clear(&c->arena);
    c->len = 0;
}

static void sg_kv_cache_free(sg_kv_cache_t *c) {
    sg_buf_free(&c->arena);
    free(c->items);
    c->items = NULL;
    c->len   = 0;
    c->cap   = 0;
}

static bool sg_kv_cache_push(sg_kv_cache_t *c,
                             const uint8_t *k, int64_t klen,
                             const uint8_t *v, int64_t vlen) {
    if (c->len >= SAGADA_MAX_CACHE_ENTRIES) return false;
    if (klen < 0) klen = 0;
    if (vlen < 0) vlen = 0;
    if (klen > (int64_t)UINT32_MAX || vlen > (int64_t)UINT32_MAX) return false;
    if (c->arena.len > (int64_t)UINT32_MAX - klen - vlen) return false;
    if (c->len == c->cap) {
        int64_t ncap = c->cap > 0 ? c->cap * 2 : 16;
        if (ncap > SAGADA_MAX_CACHE_ENTRIES) ncap = SAGADA_MAX_CACHE_ENTRIES;
        sg_kv_span_t *np = (sg_kv_span_t *)realloc(c->items, (size_t)ncap * sizeof(sg_kv_span_t));
        if (!np) return false;
        c->items = np;
        c->cap   = ncap;
    }
    int64_t saved_len = c->arena.len;
    uint32_t k_off = (uint32_t)c->arena.len;
    if (klen > 0 && !sg_buf_append(&c->arena, k, klen)) return false;
    uint32_t v_off = (uint32_t)c->arena.len;
    if (vlen > 0 && !sg_buf_append(&c->arena, v, vlen)) {
        c->arena.len = saved_len;
        if (c->arena.data) c->arena.data[saved_len] = 0;
        return false;
    }
    sg_kv_span_t *sp = &c->items[c->len++];
    sp->k_off = k_off;
    sp->k_len = (uint32_t)klen;
    sp->v_off = v_off;
    sp->v_len = (uint32_t)vlen;
    return true;
}

static void sg_mp_cache_clear(sg_mp_cache_t *c) {
    sg_buf_clear(&c->arena);
    c->len = 0;
}

static void sg_mp_cache_free(sg_mp_cache_t *c) {
    sg_buf_free(&c->arena);
    free(c->items);
    c->items = NULL;
    c->len   = 0;
    c->cap   = 0;
}

static void sg_req_split_target(sg_request_t *r, const uint8_t *target, int64_t len) {
    sg_buf_set(&r->uri, target, len);
    int64_t qpos = -1;
    for (int64_t i = 0; i < len; i++) {
        if (target[i] == '?') {
            qpos = i;
            break;
        }
    }
    if (qpos >= 0) {
        sg_buf_set(&r->path, target, qpos);
        sg_buf_set(&r->raw_query, target + qpos + 1, len - qpos - 1);
    } else {
        sg_buf_set(&r->path, target, len);
        sg_buf_clear(&r->raw_query);
    }
    r->query_parsed         = false;
    r->query_overflow       = false;
    r->param_limits_checked = false;
    sg_kv_cache_clear(&r->query_cache);
}

uint64_t sagada_req_create(void) {
    sg_request_t *r = (sg_request_t *)calloc(1, sizeof(sg_request_t));
    if (!r) return 0;
    r->method         = SAGADA_METHOD_GET;
    r->http_minor     = 1;
    r->proto_ver      = 1;
    r->keep_alive     = true;
    r->content_length = 0;
    return (uint64_t)(uintptr_t)r;
}

void sagada_req_reset(uint64_t req_h) {
    if (!req_h) return;
    sg_request_t *r = (sg_request_t *)(uintptr_t)req_h;
    r->method          = SAGADA_METHOD_GET;
    r->http_minor      = 1;
    r->proto_ver       = 1;
    r->keep_alive      = true;
    r->is_chunked      = false;
    r->expect_continue = false;
    r->content_length  = 0;
    r->start_ns        = 0;
    sg_buf_clear(&r->uri);
    sg_buf_clear(&r->path);
    sg_buf_clear(&r->raw_query);
    sg_buf_clear(&r->matched_path);
    sg_buf_clear(&r->body);
    sg_kv_list_clear(&r->headers);
    sg_kv_list_clear(&r->params);
    sg_kv_list_clear(&r->ext_str);
    sg_kv_i64_list_clear(&r->ext_i64);
    r->query_parsed   = false;
    r->query_overflow = false;
    sg_kv_cache_clear(&r->query_cache);
    r->form_parsed    = false;
    r->form_overflow  = false;
    sg_kv_cache_clear(&r->form_cache);
    r->mp_parsed            = false;
    r->mp_overflow          = false;
    r->param_limits_checked = false;
    sg_mp_cache_clear(&r->mp_cache);
    sg_buf_clear(&r->head_acc);
    r->mw_cfg_ptr = NULL;
    r->mw_cfg_len = 0;
    r->chk_state = 0;
    r->chk_rem   = 0;
    sg_buf_clear(&r->chk_line);
}

void sagada_req_destroy(uint64_t req_h) {
    if (!req_h) return;
    sg_request_t *r = (sg_request_t *)(uintptr_t)req_h;
    sg_buf_free(&r->uri);
    sg_buf_free(&r->path);
    sg_buf_free(&r->raw_query);
    sg_buf_free(&r->matched_path);
    sg_buf_free(&r->body);
    sg_kv_list_free(&r->headers);
    sg_kv_list_free(&r->params);
    sg_kv_list_free(&r->ext_str);
    sg_kv_i64_list_free(&r->ext_i64);
    sg_kv_cache_free(&r->query_cache);
    sg_kv_cache_free(&r->form_cache);
    sg_mp_cache_free(&r->mp_cache);
    sg_buf_free(&r->head_acc);
    sg_buf_free(&r->chk_line);
    free(r);
}

void sagada_req_set_head_meta(uint64_t req_h, int64_t method, int64_t http_minor,
                              bool keep_alive, bool is_chunked, bool expect_continue,
                              int64_t content_length, sagada_bytes_t target) {
    if (!req_h) return;
    sg_request_t *r = (sg_request_t *)(uintptr_t)req_h;
    r->method          = method;
    r->http_minor      = http_minor;
    r->keep_alive      = keep_alive;
    r->is_chunked      = is_chunked;
    r->expect_continue = expect_continue;
    r->content_length  = content_length;
    if (target.len > 0 && target.data) {
        sg_req_split_target(r, target.data, target.len);
    } else {
        sg_req_split_target(r, (const uint8_t *)"/", 1);
    }
}

void sagada_req_init_direct(uint64_t req_h, int64_t method,
                            sagada_bytes_t target, sagada_bytes_t body) {
    if (!req_h) return;
    sagada_req_reset(req_h);
    sg_request_t *r = (sg_request_t *)(uintptr_t)req_h;
    r->method = method;
    if (target.len > 0 && target.data) {
        sg_req_split_target(r, target.data, target.len);
    } else {
        sg_req_split_target(r, (const uint8_t *)"/", 1);
    }
    if (body.len > 0 && body.data) {
        sg_buf_set(&r->body, body.data, body.len);
        r->content_length = body.len;
    }
}

void sagada_req_add_header(uint64_t req_h, sagada_bytes_t key, sagada_bytes_t val) {
    if (!req_h || !key.data || key.len <= 0) return;
    sg_request_t *r = (sg_request_t *)(uintptr_t)req_h;
    sg_kv_list_push(&r->headers, key.data, key.len,
                    val.data ? val.data : (const uint8_t *)"", val.len);
    if (r->form_parsed || r->form_overflow) {
        r->form_parsed   = false;
        r->form_overflow = false;
        sg_kv_cache_clear(&r->form_cache);
    }
    if (r->mp_parsed || r->mp_overflow) {
        r->mp_parsed   = false;
        r->mp_overflow = false;
        sg_mp_cache_clear(&r->mp_cache);
    }
    r->param_limits_checked = false;
}

int64_t sagada_req_append_body(uint64_t req_h, sagada_bytes_t data, int64_t max_body_bytes) {
    if (!req_h || data.len < 0) return -400;
    sg_request_t *r = (sg_request_t *)(uintptr_t)req_h;
    if (max_body_bytes > 0 &&
        (r->body.len > max_body_bytes || data.len > max_body_bytes - r->body.len)) {
        return -413;
    }
    if (data.len > 0 && data.data) {
        if (!sg_buf_append(&r->body, data.data, data.len)) return -500;
        if (r->form_parsed || r->form_overflow) {
            r->form_parsed   = false;
            r->form_overflow = false;
            sg_kv_cache_clear(&r->form_cache);
        }
        if (r->mp_parsed || r->mp_overflow) {
            r->mp_parsed   = false;
            r->mp_overflow = false;
            sg_mp_cache_clear(&r->mp_cache);
        }
        r->param_limits_checked = false;
    }
    return r->body.len;
}

int64_t sagada_req_head_acc_append(uint64_t req_h, sagada_bytes_t data, int64_t max_header_bytes) {
    if (!req_h || data.len < 0) return -400;
    sg_request_t *r = (sg_request_t *)(uintptr_t)req_h;
    if (max_header_bytes > 0 &&
        (r->head_acc.len > max_header_bytes || data.len > max_header_bytes - r->head_acc.len)) {
        sg_buf_clear(&r->head_acc);
        return -431;
    }
    if (data.len > 0 && data.data) {
        if (!sg_buf_append(&r->head_acc, data.data, data.len)) return -500;
    }
    return r->head_acc.len;
}

void sagada_req_head_acc_read(uint64_t req_h, gs_rref out) {
    if (!req_h) return;
    sg_request_t *r = (sg_request_t *)(uintptr_t)req_h;
    sg_rref_append(out, r->head_acc.data, r->head_acc.len);
}

void sagada_req_head_acc_clear(uint64_t req_h) {
    if (!req_h) return;
    sg_request_t *r = (sg_request_t *)(uintptr_t)req_h;
    sg_buf_clear(&r->head_acc);
}

void sagada_req_chk_get(uint64_t req_h, int64_t *state_out, int64_t *rem_out, gs_rref line_out) {
    if (!req_h) {
        if (state_out) *state_out = 0;
        if (rem_out)   *rem_out   = 0;
        return;
    }
    sg_request_t *r = (sg_request_t *)(uintptr_t)req_h;
    if (state_out) *state_out = r->chk_state;
    if (rem_out)   *rem_out   = r->chk_rem;
    sg_rref_append(line_out, r->chk_line.data, r->chk_line.len);
}

void sagada_req_chk_set(uint64_t req_h, int64_t state, int64_t rem, sagada_bytes_t line) {
    if (!req_h) return;
    sg_request_t *r = (sg_request_t *)(uintptr_t)req_h;
    r->chk_state = state;
    r->chk_rem   = rem;
    sg_buf_set(&r->chk_line, line.data, line.len);
}

/* ==========================================================================
 * Parse-Once Query / Form / Multipart Caches
 * ========================================================================== */

bool sagada_req_qcache_ready(uint64_t req_h) {
    return req_h ? ((sg_request_t *)(uintptr_t)req_h)->query_parsed : true;
}

void sagada_req_qcache_mark_ready(uint64_t req_h) {
    if (req_h) ((sg_request_t *)(uintptr_t)req_h)->query_parsed = true;
}

bool sagada_req_qcache_push(uint64_t req_h, sagada_bytes_t key, sagada_bytes_t val) {
    if (!req_h) return false;
    sg_request_t *r = (sg_request_t *)(uintptr_t)req_h;
    if (r->query_overflow) return false;
    if (!sg_kv_cache_push(&r->query_cache,
                          key.data ? key.data : (const uint8_t *)"", key.len,
                          val.data ? val.data : (const uint8_t *)"", val.len)) {
        r->query_overflow = true;
        sg_kv_cache_clear(&r->query_cache);
        return false;
    }
    return true;
}

bool sagada_req_qcache_overflow(uint64_t req_h) {
    return req_h ? ((sg_request_t *)(uintptr_t)req_h)->query_overflow : false;
}

int64_t sagada_req_qcache_count(uint64_t req_h) {
    return req_h ? ((sg_request_t *)(uintptr_t)req_h)->query_cache.len : 0;
}

int64_t sagada_req_qcache_count_for(uint64_t req_h, sagada_bytes_t key) {
    if (!req_h) return 0;
    sg_request_t *r = (sg_request_t *)(uintptr_t)req_h;
    const uint8_t *base = r->query_cache.arena.data ? r->query_cache.arena.data : (const uint8_t *)"";
    int64_t c = 0;
    for (int64_t i = 0; i < r->query_cache.len; i++) {
        const sg_kv_span_t *sp = &r->query_cache.items[i];
        if (sg_eq(base + sp->k_off, (int64_t)sp->k_len, key.data, key.len)) {
            c++;
        }
    }
    return c;
}

bool sagada_req_qcache_get_at(uint64_t req_h, sagada_bytes_t key, int64_t idx, gs_rref out) {
    if (!req_h || idx < 0) return false;
    sg_request_t *r = (sg_request_t *)(uintptr_t)req_h;
    const uint8_t *base = r->query_cache.arena.data ? r->query_cache.arena.data : (const uint8_t *)"";
    int64_t seen = 0;
    for (int64_t i = 0; i < r->query_cache.len; i++) {
        const sg_kv_span_t *sp = &r->query_cache.items[i];
        if (sg_eq(base + sp->k_off, (int64_t)sp->k_len, key.data, key.len)) {
            if (seen == idx) {
                if (sp->v_len > 0) sg_rref_append(out, base + sp->v_off, (int64_t)sp->v_len);
                return true;
            }
            seen++;
        }
    }
    return false;
}

bool sagada_req_fcache_ready(uint64_t req_h) {
    return req_h ? ((sg_request_t *)(uintptr_t)req_h)->form_parsed : true;
}

void sagada_req_fcache_mark_ready(uint64_t req_h) {
    if (req_h) ((sg_request_t *)(uintptr_t)req_h)->form_parsed = true;
}

bool sagada_req_fcache_push(uint64_t req_h, sagada_bytes_t key, sagada_bytes_t val) {
    if (!req_h) return false;
    sg_request_t *r = (sg_request_t *)(uintptr_t)req_h;
    if (r->form_overflow) return false;
    if (!sg_kv_cache_push(&r->form_cache,
                          key.data ? key.data : (const uint8_t *)"", key.len,
                          val.data ? val.data : (const uint8_t *)"", val.len)) {
        r->form_overflow = true;
        sg_kv_cache_clear(&r->form_cache);
        return false;
    }
    return true;
}

bool sagada_req_fcache_overflow(uint64_t req_h) {
    return req_h ? ((sg_request_t *)(uintptr_t)req_h)->form_overflow : false;
}

bool sagada_req_fcache_get(uint64_t req_h, sagada_bytes_t key, gs_rref out) {
    if (!req_h) return false;
    sg_request_t *r = (sg_request_t *)(uintptr_t)req_h;
    const uint8_t *base = r->form_cache.arena.data ? r->form_cache.arena.data : (const uint8_t *)"";
    for (int64_t i = 0; i < r->form_cache.len; i++) {
        const sg_kv_span_t *sp = &r->form_cache.items[i];
        if (sg_eq(base + sp->k_off, (int64_t)sp->k_len, key.data, key.len)) {
            if (sp->v_len > 0) sg_rref_append(out, base + sp->v_off, (int64_t)sp->v_len);
            return true;
        }
    }
    return false;
}

int64_t sagada_req_fcache_count_for(uint64_t req_h, sagada_bytes_t key) {
    if (!req_h) return 0;
    sg_request_t *r = (sg_request_t *)(uintptr_t)req_h;
    const uint8_t *base = r->form_cache.arena.data ? r->form_cache.arena.data : (const uint8_t *)"";
    int64_t c = 0;
    for (int64_t i = 0; i < r->form_cache.len; i++) {
        const sg_kv_span_t *sp = &r->form_cache.items[i];
        if (sg_eq(base + sp->k_off, (int64_t)sp->k_len, key.data, key.len)) {
            c++;
        }
    }
    return c;
}

bool sagada_req_fcache_get_at(uint64_t req_h, sagada_bytes_t key, int64_t idx, gs_rref out) {
    if (!req_h || idx < 0) return false;
    sg_request_t *r = (sg_request_t *)(uintptr_t)req_h;
    const uint8_t *base = r->form_cache.arena.data ? r->form_cache.arena.data : (const uint8_t *)"";
    int64_t seen = 0;
    for (int64_t i = 0; i < r->form_cache.len; i++) {
        const sg_kv_span_t *sp = &r->form_cache.items[i];
        if (sg_eq(base + sp->k_off, (int64_t)sp->k_len, key.data, key.len)) {
            if (seen == idx) {
                if (sp->v_len > 0) sg_rref_append(out, base + sp->v_off, (int64_t)sp->v_len);
                return true;
            }
            seen++;
        }
    }
    return false;
}

bool sagada_req_mcache_ready(uint64_t req_h) {
    return req_h ? ((sg_request_t *)(uintptr_t)req_h)->mp_parsed : true;
}

void sagada_req_mcache_mark_ready(uint64_t req_h) {
    if (req_h) ((sg_request_t *)(uintptr_t)req_h)->mp_parsed = true;
}

bool sagada_req_mcache_push(uint64_t req_h, sagada_bytes_t name, sagada_bytes_t filename,
                            sagada_bytes_t ct, int64_t data_off, int64_t data_len) {
    if (!req_h) return false;
    sg_request_t *r = (sg_request_t *)(uintptr_t)req_h;
    if (r->mp_overflow) return false;
    int64_t nlen = (name.data && name.len > 0) ? name.len : 0;
    int64_t flen = (filename.data && filename.len > 0) ? filename.len : 0;
    int64_t clen = (ct.data && ct.len > 0) ? ct.len : 0;
    if (r->mp_cache.len >= SAGADA_MAX_CACHE_ENTRIES ||
        nlen > (int64_t)UINT32_MAX || flen > (int64_t)UINT32_MAX || clen > (int64_t)UINT32_MAX ||
        r->mp_cache.arena.len > (int64_t)UINT32_MAX - nlen - flen - clen) {
        r->mp_overflow = true;
        sg_mp_cache_clear(&r->mp_cache);
        return false;
    }
    if (r->mp_cache.len == r->mp_cache.cap) {
        int64_t ncap = r->mp_cache.cap > 0 ? r->mp_cache.cap * 2 : 8;
        if (ncap > SAGADA_MAX_CACHE_ENTRIES) ncap = SAGADA_MAX_CACHE_ENTRIES;
        sg_mp_span_t *np = (sg_mp_span_t *)realloc(r->mp_cache.items, (size_t)ncap * sizeof(sg_mp_span_t));
        if (!np) {
            r->mp_overflow = true;
            sg_mp_cache_clear(&r->mp_cache);
            return false;
        }
        r->mp_cache.items = np;
        r->mp_cache.cap   = ncap;
    }
    if (data_off < 0 || data_len < 0 || data_off > r->body.len || data_len > r->body.len - data_off) {
        data_off = 0;
        data_len = 0;
    }
    int64_t saved_len = r->mp_cache.arena.len;
    uint32_t name_off = (uint32_t)r->mp_cache.arena.len;
    if (nlen > 0 && !sg_buf_append(&r->mp_cache.arena, name.data, nlen)) {
        r->mp_overflow = true;
        sg_mp_cache_clear(&r->mp_cache);
        return false;
    }
    uint32_t fname_off = (uint32_t)r->mp_cache.arena.len;
    if (flen > 0 && !sg_buf_append(&r->mp_cache.arena, filename.data, flen)) {
        r->mp_cache.arena.len = saved_len;
        if (r->mp_cache.arena.data) r->mp_cache.arena.data[saved_len] = 0;
        r->mp_overflow = true;
        sg_mp_cache_clear(&r->mp_cache);
        return false;
    }
    uint32_t ct_off = (uint32_t)r->mp_cache.arena.len;
    if (clen > 0 && !sg_buf_append(&r->mp_cache.arena, ct.data, clen)) {
        r->mp_cache.arena.len = saved_len;
        if (r->mp_cache.arena.data) r->mp_cache.arena.data[saved_len] = 0;
        r->mp_overflow = true;
        sg_mp_cache_clear(&r->mp_cache);
        return false;
    }
    sg_mp_span_t *p = &r->mp_cache.items[r->mp_cache.len++];
    p->name_off  = name_off;
    p->name_len  = (uint32_t)nlen;
    p->fname_off = fname_off;
    p->fname_len = (uint32_t)flen;
    p->ct_off    = ct_off;
    p->ct_len    = (uint32_t)clen;
    p->data_off  = data_off;
    p->data_len  = data_len;
    return true;
}

bool sagada_req_mcache_overflow(uint64_t req_h) {
    return req_h ? ((sg_request_t *)(uintptr_t)req_h)->mp_overflow : false;
}

bool sagada_req_any_cache_overflow(uint64_t req_h) {
    if (!req_h) return false;
    sg_request_t *r = (sg_request_t *)(uintptr_t)req_h;
    return r->query_overflow || r->form_overflow || r->mp_overflow;
}

static bool sg_kv_exceeds_cap(const uint8_t *data, int64_t len) {
    /* Shortest possible >65,536 non-empty '&'-separated entries is "a&a&...&a" (2*cap + 1 bytes). */
    if (!data || len < (SAGADA_MAX_CACHE_ENTRIES * 2 + 1)) return false;
    int64_t count = 0;
    int64_t i = 0;
    while (i < len) {
        int64_t amp = i;
        while (amp < len && data[amp] != '&') amp++;
        if (amp > i) {
            count++;
            if (count > SAGADA_MAX_CACHE_ENTRIES) return true;
        }
        i = amp + 1;
    }
    return false;
}

/* RFC 2046 §5.1.1 maximum multipart boundary length */
#define SAGADA_MAX_MP_BOUNDARY 70

static bool sg_req_first_ct(const sg_request_t *r, const uint8_t **ct_out, int64_t *len_out) {
    for (int64_t i = 0; i < r->headers.len; i++) {
        if (sg_ieq(r->headers.items[i].key.data, r->headers.items[i].key.len,
                   (const uint8_t *)"content-type", 12)) {
            *ct_out  = r->headers.items[i].val.data;
            *len_out = r->headers.items[i].val.len;
            return (*ct_out != NULL && *len_out > 0);
        }
    }
    return false;
}

static bool sg_req_is_form_ct_internal(const sg_request_t *r) {
    const uint8_t *ct = NULL;
    int64_t ct_len = 0;
    if (!sg_req_first_ct(r, &ct, &ct_len)) return false;
    int64_t ms = 0;
    while (ms < ct_len && (ct[ms] == ' ' || ct[ms] == '\t')) ms++;
    int64_t me = ms;
    while (me < ct_len && ct[me] != ';') me++;
    while (me > ms && (ct[me - 1] == ' ' || ct[me - 1] == '\t')) me--;
    return sg_ieq(ct + ms, me - ms, (const uint8_t *)"application/x-www-form-urlencoded", 33);
}

bool sagada_req_is_form_ct(uint64_t req_h) {
    if (!req_h) return false;
    return sg_req_is_form_ct_internal((const sg_request_t *)(uintptr_t)req_h);
}

/* Single canonical RFC 9110 / RFC 2046 multipart boundary parser shared by both
 * the pre-handler cap check and Goose's multipart cache parser. */
static bool sg_req_multipart_boundary_internal(const sg_request_t *r,
                                               const uint8_t **bnd_out,
                                               int64_t *blen_out) {
    const uint8_t *ct = NULL;
    int64_t ct_len = 0;
    if (!sg_req_first_ct(r, &ct, &ct_len)) return false;

    int64_t ms = 0;
    while (ms < ct_len && (ct[ms] == ' ' || ct[ms] == '\t')) ms++;
    int64_t semi = ms;
    while (semi < ct_len && ct[semi] != ';') semi++;
    int64_t me = semi;
    while (me > ms && (ct[me - 1] == ' ' || ct[me - 1] == '\t')) me--;
    /* Require multipart/<subtype> media type */
    if ((me - ms) <= 10 || !sg_ieq(ct + ms, 10, (const uint8_t *)"multipart/", 10)) {
        return false;
    }

    int64_t i = semi;
    while (i < ct_len) {
        if (ct[i] != ';') break;
        i++;
        while (i < ct_len && (ct[i] == ' ' || ct[i] == '\t')) i++;
        if (i >= ct_len) break;
        if (ct[i] == ';') continue;

        int64_t ks = i;
        while (i < ct_len && ct[i] != '=' && ct[i] != ';') i++;
        int64_t ke = i;
        while (ke > ks && (ct[ke - 1] == ' ' || ct[ke - 1] == '\t')) ke--;
        if (i >= ct_len || ct[i] != '=') {
            continue;
        }
        i++; /* consume '=' */
        while (i < ct_len && (ct[i] == ' ' || ct[i] == '\t')) i++;

        const uint8_t *vs = NULL;
        int64_t vlen = 0;
        bool valid_val = false;
        if (i < ct_len && ct[i] == '"') {
            i++;
            int64_t start = i;
            while (i < ct_len && ct[i] != '"') i++;
            if (i < ct_len && ct[i] == '"') {
                vs = ct + start;
                vlen = i - start;
                i++; /* consume closing quote */
                while (i < ct_len && (ct[i] == ' ' || ct[i] == '\t')) i++;
                valid_val = (i >= ct_len || ct[i] == ';');
            }
        } else {
            int64_t start = i;
            while (i < ct_len && ct[i] != ';' && ct[i] != ' ' && ct[i] != '\t' &&
                   ct[i] != '\r' && ct[i] != '\n') {
                i++;
            }
            vs = ct + start;
            vlen = i - start;
            while (i < ct_len && (ct[i] == ' ' || ct[i] == '\t')) i++;
            valid_val = (i >= ct_len || ct[i] == ';');
        }

        if (sg_ieq(ct + ks, ke - ks, (const uint8_t *)"boundary", 8)) {
            if (!valid_val || vlen <= 0 || vlen > SAGADA_MAX_MP_BOUNDARY) {
                return false;
            }
            *bnd_out  = vs;
            *blen_out = vlen;
            return true;
        }
        while (i < ct_len && ct[i] != ';') i++;
    }
    return false;
}

bool sagada_req_multipart_boundary(uint64_t req_h, gs_rref out) {
    if (!req_h) return false;
    const uint8_t *bnd = NULL;
    int64_t blen = 0;
    if (!sg_req_multipart_boundary_internal((const sg_request_t *)(uintptr_t)req_h, &bnd, &blen)) {
        return false;
    }
    sg_rref_append(out, bnd, blen);
    return true;
}

/* Linear-time O(N) KMP search (delim length <= SAGADA_MAX_MP_BOUNDARY + 2 = 72). */
static void sg_kmp_build(const uint8_t *pat, int64_t plen, uint8_t *lps) {
    lps[0] = 0;
    int64_t len = 0;
    int64_t i = 1;
    while (i < plen) {
        if (pat[i] == pat[len]) {
            len++;
            lps[i] = (uint8_t)len;
            i++;
        } else if (len > 0) {
            len = lps[len - 1];
        } else {
            lps[i] = 0;
            i++;
        }
    }
}

static int64_t sg_kmp_find(const uint8_t *hay, int64_t hlen, int64_t start,
                           const uint8_t *pat, int64_t plen, const uint8_t *lps) {
    if (plen <= 0 || start < 0 || start > hlen - plen) return -1;
    int64_t i = start;
    int64_t j = 0;
    while (i < hlen) {
        if (hay[i] == pat[j]) {
            i++;
            j++;
            if (j == plen) return i - plen;
        } else if (j > 0) {
            j = lps[j - 1];
        } else {
            i++;
        }
    }
    return -1;
}

static bool sg_mp_exceeds_cap(const uint8_t *body, int64_t blen,
                              const uint8_t *bnd, int64_t bnd_len) {
    if (!body || !bnd || bnd_len <= 0 || bnd_len > SAGADA_MAX_MP_BOUNDARY) return false;
    int64_t dlen = bnd_len + 2;
    /* Shortest possible valid part is "--<bnd>\n\n\n\n" -> dlen + 4 bytes before next delim. */
    if (blen < (SAGADA_MAX_CACHE_ENTRIES + 1) * (dlen + 4)) return false;

    uint8_t delim[SAGADA_MAX_MP_BOUNDARY + 2];
    uint8_t lps[SAGADA_MAX_MP_BOUNDARY + 2];
    delim[0] = '-';
    delim[1] = '-';
    memcpy(delim + 2, bnd, (size_t)bnd_len);
    sg_kmp_build(delim, dlen, lps);

    int64_t count = 0;
    int64_t pos = sg_kmp_find(body, blen, 0, delim, dlen, lps);
    while (pos >= 0) {
        pos += dlen;
        if (pos + 2 <= blen && body[pos] == '-' && body[pos + 1] == '-') break;
        if (pos + 2 <= blen && body[pos] == '\r' && body[pos + 1] == '\n') pos += 2;
        else if (pos < blen && body[pos] == '\n') pos += 1;
        else break;

        int64_t next = sg_kmp_find(body, blen, pos, delim, dlen, lps);
        if (next < 0) break;

        int64_t part_end = next;
        if (part_end >= pos + 2 && body[part_end - 2] == '\r' && body[part_end - 1] == '\n') {
            part_end -= 2;
        } else if (part_end >= pos + 1 && body[part_end - 1] == '\n') {
            part_end -= 1;
        }

        bool has_hsep = false;
        for (int64_t k = pos; k < part_end; k++) {
            if (k + 3 < part_end && body[k] == '\r' && body[k + 1] == '\n' &&
                body[k + 2] == '\r' && body[k + 3] == '\n') {
                has_hsep = true;
                break;
            }
            if (k + 1 < part_end && body[k] == '\n' && body[k + 1] == '\n') {
                has_hsep = true;
                break;
            }
        }
        if (has_hsep) {
            count++;
            if (count > SAGADA_MAX_CACHE_ENTRIES) {
                return true;
            }
        }
        pos = next;
    }
    return false;
}

/* Pre-handler parameter cap check: returns true if within limits, false if any
 * query / form / multipart parameter count exceeds SAGADA_MAX_CACHE_ENTRIES. */
bool sagada_req_check_param_limits(uint64_t req_h) {
    if (!req_h) return true;
    sg_request_t *r = (sg_request_t *)(uintptr_t)req_h;
    if (r->query_overflow || r->form_overflow || r->mp_overflow) return false;
    if (r->param_limits_checked) return true;

    if (!r->query_parsed && r->raw_query.len >= (SAGADA_MAX_CACHE_ENTRIES * 2 + 1)) {
        if (sg_kv_exceeds_cap(r->raw_query.data, r->raw_query.len)) {
            r->query_overflow = true;
            r->query_parsed   = true;
            sg_kv_cache_clear(&r->query_cache);
            return false;
        }
    }

    if (r->body.len >= (SAGADA_MAX_CACHE_ENTRIES * 2 + 1)) {
        if (!r->form_parsed && sg_req_is_form_ct_internal(r)) {
            if (sg_kv_exceeds_cap(r->body.data, r->body.len)) {
                r->form_overflow = true;
                r->form_parsed   = true;
                sg_kv_cache_clear(&r->form_cache);
                return false;
            }
        }
        if (!r->mp_parsed) {
            const uint8_t *bnd = NULL;
            int64_t bnd_len = 0;
            if (sg_req_multipart_boundary_internal(r, &bnd, &bnd_len)) {
                if (sg_mp_exceeds_cap(r->body.data, r->body.len, bnd, bnd_len)) {
                    r->mp_overflow = true;
                    r->mp_parsed   = true;
                    sg_mp_cache_clear(&r->mp_cache);
                    return false;
                }
            }
        }
    }
    r->param_limits_checked = true;
    return true;
}

int64_t sagada_req_mcache_count(uint64_t req_h) {
    return req_h ? ((sg_request_t *)(uintptr_t)req_h)->mp_cache.len : 0;
}

bool sagada_req_mcache_name(uint64_t req_h, int64_t idx, gs_rref out) {
    if (!req_h) return false;
    sg_request_t *r = (sg_request_t *)(uintptr_t)req_h;
    if (idx < 0 || idx >= r->mp_cache.len) return false;
    const sg_mp_span_t *p = &r->mp_cache.items[idx];
    if (p->name_len > 0 && r->mp_cache.arena.data) {
        sg_rref_append(out, r->mp_cache.arena.data + p->name_off, (int64_t)p->name_len);
    }
    return true;
}

bool sagada_req_mcache_filename(uint64_t req_h, int64_t idx, gs_rref out) {
    if (!req_h) return false;
    sg_request_t *r = (sg_request_t *)(uintptr_t)req_h;
    if (idx < 0 || idx >= r->mp_cache.len) return false;
    const sg_mp_span_t *p = &r->mp_cache.items[idx];
    if (p->fname_len > 0 && r->mp_cache.arena.data) {
        sg_rref_append(out, r->mp_cache.arena.data + p->fname_off, (int64_t)p->fname_len);
    }
    return true;
}

bool sagada_req_mcache_ct(uint64_t req_h, int64_t idx, gs_rref out) {
    if (!req_h) return false;
    sg_request_t *r = (sg_request_t *)(uintptr_t)req_h;
    if (idx < 0 || idx >= r->mp_cache.len) return false;
    const sg_mp_span_t *p = &r->mp_cache.items[idx];
    if (p->ct_len > 0 && r->mp_cache.arena.data) {
        sg_rref_append(out, r->mp_cache.arena.data + p->ct_off, (int64_t)p->ct_len);
    }
    return true;
}

bool sagada_req_mcache_data(uint64_t req_h, int64_t idx, gs_rref out) {
    if (!req_h) return false;
    sg_request_t *r = (sg_request_t *)(uintptr_t)req_h;
    if (idx < 0 || idx >= r->mp_cache.len) return false;
    const sg_mp_span_t *p = &r->mp_cache.items[idx];
    if (p->data_len > 0 && r->body.data && p->data_off <= r->body.len &&
        p->data_len <= r->body.len - p->data_off) {
        sg_rref_append(out, r->body.data + p->data_off, p->data_len);
    }
    return true;
}

/* ==========================================================================
 * Request Getters & Internal Bridges (for sagada_router.c)
 * ========================================================================== */

int64_t sagada_req_method(uint64_t req_h) {
    return req_h ? ((sg_request_t *)(uintptr_t)req_h)->method : 0;
}
int64_t sagada_req_http_minor(uint64_t req_h) {
    return req_h ? ((sg_request_t *)(uintptr_t)req_h)->http_minor : 1;
}
int64_t sagada_req_proto(uint64_t req_h) {
    return req_h ? ((sg_request_t *)(uintptr_t)req_h)->proto_ver : 1;
}
void sagada_req_set_proto(uint64_t req_h, int64_t proto_ver) {
    if (req_h) ((sg_request_t *)(uintptr_t)req_h)->proto_ver = proto_ver;
}
bool sagada_req_keep_alive(uint64_t req_h) {
    return req_h ? ((sg_request_t *)(uintptr_t)req_h)->keep_alive : false;
}
bool sagada_req_is_chunked(uint64_t req_h) {
    return req_h ? ((sg_request_t *)(uintptr_t)req_h)->is_chunked : false;
}
bool sagada_req_expect_continue(uint64_t req_h) {
    return req_h ? ((sg_request_t *)(uintptr_t)req_h)->expect_continue : false;
}
int64_t sagada_req_content_length(uint64_t req_h) {
    return req_h ? ((sg_request_t *)(uintptr_t)req_h)->content_length : 0;
}
void sagada_req_uri(uint64_t req_h, gs_rref out) {
    if (!req_h) return;
    sg_request_t *r = (sg_request_t *)(uintptr_t)req_h;
    sg_rref_append(out, r->uri.data, r->uri.len);
}
void sagada_req_path(uint64_t req_h, gs_rref out) {
    if (!req_h) return;
    sg_request_t *r = (sg_request_t *)(uintptr_t)req_h;
    sg_rref_append(out, r->path.data, r->path.len);
}
void sagada_req_raw_query(uint64_t req_h, gs_rref out) {
    if (!req_h) return;
    sg_request_t *r = (sg_request_t *)(uintptr_t)req_h;
    sg_rref_append(out, r->raw_query.data, r->raw_query.len);
}
void sagada_req_matched_path(uint64_t req_h, gs_rref out) {
    if (!req_h) return;
    sg_request_t *r = (sg_request_t *)(uintptr_t)req_h;
    sg_rref_append(out, r->matched_path.data, r->matched_path.len);
}
void sagada_req_set_matched_path(uint64_t req_h, sagada_bytes_t tmpl) {
    if (!req_h) return;
    sg_request_t *r = (sg_request_t *)(uintptr_t)req_h;
    sg_buf_set(&r->matched_path, tmpl.data, tmpl.len);
}
void sagada_req_set_path(uint64_t req_h, sagada_bytes_t new_path) {
    if (!req_h) return;
    sg_request_t *r = (sg_request_t *)(uintptr_t)req_h;
    sg_buf_set(&r->path, new_path.data, new_path.len);
}
int64_t sagada_req_peer_port(uint64_t req_h) {
    return req_h ? ((sg_request_t *)(uintptr_t)req_h)->peer_port : 0;
}
void sagada_req_set_peer_port(uint64_t req_h, int64_t port) {
    if (req_h) ((sg_request_t *)(uintptr_t)req_h)->peer_port = port;
}
int64_t sagada_req_start_ns(uint64_t req_h) {
    return req_h ? ((sg_request_t *)(uintptr_t)req_h)->start_ns : 0;
}
void sagada_req_set_start_ns(uint64_t req_h, int64_t ns) {
    if (req_h) ((sg_request_t *)(uintptr_t)req_h)->start_ns = ns;
}

void sg_req_get_path_raw(uint64_t req_h, const uint8_t **data_out, int64_t *len_out) {
    sg_request_t *r = (sg_request_t *)(uintptr_t)req_h;
    *data_out = r->path.data ? r->path.data : (const uint8_t *)"";
    *len_out  = r->path.len;
}

void sg_req_set_path_internal(uint64_t req_h, const uint8_t *data, int64_t len) {
    if (!req_h) return;
    sg_request_t *r = (sg_request_t *)(uintptr_t)req_h;
    sg_buf_set(&r->path, data, len);
}

void sg_req_clear_params_internal(uint64_t req_h) {
    if (!req_h) return;
    sg_request_t *r = (sg_request_t *)(uintptr_t)req_h;
    sg_kv_list_clear(&r->params);
}

void sg_req_add_param_internal(uint64_t req_h,
                               const uint8_t *k, int64_t klen,
                               const uint8_t *v, int64_t vlen) {
    if (!req_h) return;
    sg_request_t *r = (sg_request_t *)(uintptr_t)req_h;
    sg_buf_t dec;
    sg_buf_init(&dec);
    sg_url_decode_buf(v, vlen, false, &dec);
    sg_kv_list_push(&r->params, k, klen, dec.data ? dec.data : (const uint8_t *)"", dec.len);
    sg_buf_free(&dec);
}

void sg_req_set_matched_path_internal(uint64_t req_h, const uint8_t *data, int64_t len) {
    if (!req_h) return;
    sg_request_t *r = (sg_request_t *)(uintptr_t)req_h;
    sg_buf_set(&r->matched_path, data, len);
}

/* ==========================================================================
 * Headers, Body, Path Params & Extensions
 * ========================================================================== */

int64_t sagada_req_header_count(uint64_t req_h) {
    return req_h ? ((sg_request_t *)(uintptr_t)req_h)->headers.len : 0;
}

bool sagada_req_header_get(uint64_t req_h, sagada_bytes_t key, gs_rref out) {
    if (!req_h) return false;
    sg_request_t *r = (sg_request_t *)(uintptr_t)req_h;
    for (int64_t i = 0; i < r->headers.len; i++) {
        if (sg_ieq(r->headers.items[i].key.data, r->headers.items[i].key.len, key.data, key.len)) {
            sg_rref_append(out, r->headers.items[i].val.data, r->headers.items[i].val.len);
            return true;
        }
    }
    return false;
}

int64_t sagada_req_header_count_for(uint64_t req_h, sagada_bytes_t key) {
    if (!req_h) return 0;
    sg_request_t *r = (sg_request_t *)(uintptr_t)req_h;
    int64_t c = 0;
    for (int64_t i = 0; i < r->headers.len; i++) {
        if (sg_ieq(r->headers.items[i].key.data, r->headers.items[i].key.len, key.data, key.len)) c++;
    }
    return c;
}

bool sagada_req_header_get_at(uint64_t req_h, sagada_bytes_t key, int64_t idx, gs_rref out) {
    if (!req_h || idx < 0) return false;
    sg_request_t *r = (sg_request_t *)(uintptr_t)req_h;
    int64_t seen = 0;
    for (int64_t i = 0; i < r->headers.len; i++) {
        if (sg_ieq(r->headers.items[i].key.data, r->headers.items[i].key.len, key.data, key.len)) {
            if (seen == idx) {
                sg_rref_append(out, r->headers.items[i].val.data, r->headers.items[i].val.len);
                return true;
            }
            seen++;
        }
    }
    return false;
}

bool sagada_req_header_key_at(uint64_t req_h, int64_t idx, gs_rref out) {
    if (!req_h) return false;
    sg_request_t *r = (sg_request_t *)(uintptr_t)req_h;
    if (idx < 0 || idx >= r->headers.len) return false;
    sg_rref_append(out, r->headers.items[idx].key.data, r->headers.items[idx].key.len);
    return true;
}

bool sagada_req_header_val_at(uint64_t req_h, int64_t idx, gs_rref out) {
    if (!req_h) return false;
    sg_request_t *r = (sg_request_t *)(uintptr_t)req_h;
    if (idx < 0 || idx >= r->headers.len) return false;
    sg_rref_append(out, r->headers.items[idx].val.data, r->headers.items[idx].val.len);
    return true;
}

int64_t sagada_req_body_len(uint64_t req_h) {
    return req_h ? ((sg_request_t *)(uintptr_t)req_h)->body.len : 0;
}

void sagada_req_body(uint64_t req_h, gs_rref out) {
    if (!req_h) return;
    sg_request_t *r = (sg_request_t *)(uintptr_t)req_h;
    sg_rref_append(out, r->body.data, r->body.len);
}

void sagada_req_clear_params(uint64_t req_h) {
    sg_req_clear_params_internal(req_h);
}

void sagada_req_add_param(uint64_t req_h, sagada_bytes_t key, sagada_bytes_t val) {
    sg_req_add_param_internal(req_h, key.data, key.len, val.data, val.len);
}

int64_t sagada_req_param_count(uint64_t req_h) {
    return req_h ? ((sg_request_t *)(uintptr_t)req_h)->params.len : 0;
}

bool sagada_req_param_get(uint64_t req_h, sagada_bytes_t key, gs_rref out) {
    if (!req_h) return false;
    sg_request_t *r = (sg_request_t *)(uintptr_t)req_h;
    for (int64_t i = 0; i < r->params.len; i++) {
        if (sg_eq(r->params.items[i].key.data, r->params.items[i].key.len, key.data, key.len)) {
            sg_rref_append(out, r->params.items[i].val.data, r->params.items[i].val.len);
            return true;
        }
    }
    return false;
}

void sagada_req_ext_set(uint64_t req_h, sagada_bytes_t key, sagada_bytes_t val) {
    if (!req_h) return;
    sg_request_t *r = (sg_request_t *)(uintptr_t)req_h;
    const uint8_t *vptr = val.data ? val.data : (const uint8_t *)"";
    for (int64_t i = 0; i < r->ext_str.len; i++) {
        if (sg_eq(r->ext_str.items[i].key.data, r->ext_str.items[i].key.len, key.data, key.len)) {
            sg_buf_set(&r->ext_str.items[i].val, vptr, val.len);
            return;
        }
    }
    sg_kv_list_push(&r->ext_str, key.data, key.len, vptr, val.len);
}

bool sagada_req_ext_get(uint64_t req_h, sagada_bytes_t key, gs_rref out) {
    if (!req_h) return false;
    sg_request_t *r = (sg_request_t *)(uintptr_t)req_h;
    for (int64_t i = 0; i < r->ext_str.len; i++) {
        if (sg_eq(r->ext_str.items[i].key.data, r->ext_str.items[i].key.len, key.data, key.len)) {
            sg_rref_append(out, r->ext_str.items[i].val.data, r->ext_str.items[i].val.len);
            return true;
        }
    }
    return false;
}

void sagada_req_ext_set_i64(uint64_t req_h, sagada_bytes_t key, int64_t val) {
    if (!req_h) return;
    sg_request_t *r = (sg_request_t *)(uintptr_t)req_h;
    for (int64_t i = 0; i < r->ext_i64.len; i++) {
        if (sg_eq(r->ext_i64.items[i].key.data, r->ext_i64.items[i].key.len, key.data, key.len)) {
            r->ext_i64.items[i].val = val;
            return;
        }
    }
    if (r->ext_i64.len == r->ext_i64.cap) {
        int64_t ncap = r->ext_i64.cap > 0 ? r->ext_i64.cap * 2 : 4;
        sg_kv_i64_t *np = (sg_kv_i64_t *)realloc(r->ext_i64.items, (size_t)ncap * sizeof(sg_kv_i64_t));
        if (!np) return;
        r->ext_i64.items = np;
        r->ext_i64.cap   = ncap;
    }
    sg_kv_i64_t *it = &r->ext_i64.items[r->ext_i64.len++];
    sg_buf_init(&it->key);
    sg_buf_set(&it->key, key.data, key.len);
    it->val = val;
}

bool sagada_req_ext_get_i64(uint64_t req_h, sagada_bytes_t key, int64_t *val_out) {
    if (!req_h || !val_out) return false;
    sg_request_t *r = (sg_request_t *)(uintptr_t)req_h;
    for (int64_t i = 0; i < r->ext_i64.len; i++) {
        if (sg_eq(r->ext_i64.items[i].key.data, r->ext_i64.items[i].key.len, key.data, key.len)) {
            *val_out = r->ext_i64.items[i].val;
            return true;
        }
    }
    return false;
}

void sagada_req_set_mw_cfg(uint64_t req_h, sagada_bytes_t cfg) {
    if (!req_h) return;
    sg_request_t *r = (sg_request_t *)(uintptr_t)req_h;
    if (cfg.data && cfg.len > 0) {
        r->mw_cfg_ptr = cfg.data;
        r->mw_cfg_len = cfg.len;
    } else {
        r->mw_cfg_ptr = NULL;
        r->mw_cfg_len = 0;
    }
}

void sagada_req_mw_cfg(uint64_t req_h, gs_rref out) {
    if (!req_h) return;
    sg_request_t *r = (sg_request_t *)(uintptr_t)req_h;
    if (r->mw_cfg_ptr && r->mw_cfg_len > 0) {
        sg_rref_append(out, r->mw_cfg_ptr, r->mw_cfg_len);
    }
}

/* ==========================================================================
 * Response Storage & Internal Bridges (for sagada_h2.c & sagada_h3.c)
 * ========================================================================== */

typedef struct {
    int64_t      status;
    sg_kv_list_t headers;
    sg_buf_t     body;
    bool         upgraded;
    bool         head_only;
    bool         close_conn;
} sg_response_t;

uint64_t sagada_resp_create(int64_t status) {
    sg_response_t *res = (sg_response_t *)calloc(1, sizeof(sg_response_t));
    if (!res) return 0;
    res->status = status > 0 ? status : 200;
    return (uint64_t)(uintptr_t)res;
}

void sagada_resp_destroy(uint64_t resp_h) {
    if (!resp_h) return;
    sg_response_t *res = (sg_response_t *)(uintptr_t)resp_h;
    sg_kv_list_free(&res->headers);
    sg_buf_free(&res->body);
    free(res);
}

void sagada_resp_set_status(uint64_t resp_h, int64_t status) {
    if (resp_h) ((sg_response_t *)(uintptr_t)resp_h)->status = status;
}

int64_t sagada_resp_status(uint64_t resp_h) {
    return resp_h ? ((sg_response_t *)(uintptr_t)resp_h)->status : 0;
}

void sagada_resp_set_header(uint64_t resp_h, sagada_bytes_t key, sagada_bytes_t val) {
    if (!resp_h || !key.data || key.len <= 0) return;
    sg_response_t *res = (sg_response_t *)(uintptr_t)resp_h;
    const uint8_t *vptr = val.data ? val.data : (const uint8_t *)"";
    for (int64_t i = 0; i < res->headers.len; i++) {
        if (sg_ieq(res->headers.items[i].key.data, res->headers.items[i].key.len, key.data, key.len)) {
            sg_buf_set(&res->headers.items[i].val, vptr, val.len);
            return;
        }
    }
    sg_kv_list_push(&res->headers, key.data, key.len, vptr, val.len);
}

void sagada_resp_append_header(uint64_t resp_h, sagada_bytes_t key, sagada_bytes_t val) {
    if (!resp_h || !key.data || key.len <= 0) return;
    sg_response_t *res = (sg_response_t *)(uintptr_t)resp_h;
    sg_kv_list_push(&res->headers, key.data, key.len,
                    val.data ? val.data : (const uint8_t *)"", val.len);
}

bool sagada_resp_has_header(uint64_t resp_h, sagada_bytes_t key) {
    if (!resp_h) return false;
    sg_response_t *res = (sg_response_t *)(uintptr_t)resp_h;
    for (int64_t i = 0; i < res->headers.len; i++) {
        if (sg_ieq(res->headers.items[i].key.data, res->headers.items[i].key.len, key.data, key.len)) return true;
    }
    return false;
}

bool sg_resp_get_header_at_raw(uint64_t resp_h, int64_t idx,
                               const uint8_t **k_out, int64_t *klen_out,
                               const uint8_t **v_out, int64_t *vlen_out) {
    if (!resp_h) return false;
    sg_response_t *res = (sg_response_t *)(uintptr_t)resp_h;
    if (idx < 0 || idx >= res->headers.len) return false;
    if (k_out)    *k_out    = res->headers.items[idx].key.data ? res->headers.items[idx].key.data : (const uint8_t *)"";
    if (klen_out) *klen_out = res->headers.items[idx].key.len;
    if (v_out)    *v_out    = res->headers.items[idx].val.data ? res->headers.items[idx].val.data : (const uint8_t *)"";
    if (vlen_out) *vlen_out = res->headers.items[idx].val.len;
    return true;
}

void sg_resp_get_body_raw(uint64_t resp_h, const uint8_t **data_out, int64_t *len_out) {
    if (!resp_h) { *data_out = (const uint8_t *)""; *len_out = 0; return; }
    sg_response_t *res = (sg_response_t *)(uintptr_t)resp_h;
    *data_out = res->body.data ? res->body.data : (const uint8_t *)"";
    *len_out  = res->body.len;
}

bool sagada_resp_header_get(uint64_t resp_h, sagada_bytes_t key, gs_rref out) {
    if (!resp_h) return false;
    sg_response_t *res = (sg_response_t *)(uintptr_t)resp_h;
    for (int64_t i = 0; i < res->headers.len; i++) {
        if (sg_ieq(res->headers.items[i].key.data, res->headers.items[i].key.len, key.data, key.len)) {
            sg_rref_append(out, res->headers.items[i].val.data, res->headers.items[i].val.len);
            return true;
        }
    }
    return false;
}

int64_t sagada_resp_header_count(uint64_t resp_h) {
    return resp_h ? ((sg_response_t *)(uintptr_t)resp_h)->headers.len : 0;
}

bool sagada_resp_header_key_at(uint64_t resp_h, int64_t idx, gs_rref out) {
    if (!resp_h) return false;
    sg_response_t *res = (sg_response_t *)(uintptr_t)resp_h;
    if (idx < 0 || idx >= res->headers.len) return false;
    sg_rref_append(out, res->headers.items[idx].key.data, res->headers.items[idx].key.len);
    return true;
}

bool sagada_resp_header_val_at(uint64_t resp_h, int64_t idx, gs_rref out) {
    if (!resp_h) return false;
    sg_response_t *res = (sg_response_t *)(uintptr_t)resp_h;
    if (idx < 0 || idx >= res->headers.len) return false;
    sg_rref_append(out, res->headers.items[idx].val.data, res->headers.items[idx].val.len);
    return true;
}

void sagada_resp_set_body(uint64_t resp_h, sagada_bytes_t data) {
    if (!resp_h) return;
    sg_response_t *res = (sg_response_t *)(uintptr_t)resp_h;
    sg_buf_set(&res->body, data.data ? data.data : (const uint8_t *)"", data.len);
}

void sagada_resp_append_body(uint64_t resp_h, sagada_bytes_t data) {
    if (!resp_h || !data.data || data.len <= 0) return;
    sg_response_t *res = (sg_response_t *)(uintptr_t)resp_h;
    sg_buf_append(&res->body, data.data, data.len);
}

int64_t sagada_resp_body_len(uint64_t resp_h) {
    return resp_h ? ((sg_response_t *)(uintptr_t)resp_h)->body.len : 0;
}

void sagada_resp_body(uint64_t resp_h, gs_rref out) {
    if (!resp_h) return;
    sg_response_t *res = (sg_response_t *)(uintptr_t)resp_h;
    sg_rref_append(out, res->body.data, res->body.len);
}

void sagada_resp_set_upgraded(uint64_t resp_h, bool upgraded) {
    if (resp_h) ((sg_response_t *)(uintptr_t)resp_h)->upgraded = upgraded;
}

bool sagada_resp_is_upgraded(uint64_t resp_h) {
    return resp_h ? ((sg_response_t *)(uintptr_t)resp_h)->upgraded : false;
}

void sagada_resp_set_head_only(uint64_t resp_h, bool head_only) {
    if (resp_h) ((sg_response_t *)(uintptr_t)resp_h)->head_only = head_only;
}

bool sagada_resp_is_head_only(uint64_t resp_h) {
    return resp_h ? ((sg_response_t *)(uintptr_t)resp_h)->head_only : false;
}

void sagada_resp_set_close(uint64_t resp_h, bool close_conn) {
    if (resp_h) ((sg_response_t *)(uintptr_t)resp_h)->close_conn = close_conn;
}

bool sagada_resp_should_close(uint64_t resp_h) {
    return resp_h ? ((sg_response_t *)(uintptr_t)resp_h)->close_conn : true;
}
