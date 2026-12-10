/* sagada_router.c — Matchit-inspired compressed radix-tree HTTP Router
 * and composable Tower/Axum-style middleware layer stack.
 */

#include "sagada_internal.h"

/* ==========================================================================
 * Layer Definitions
 * ========================================================================== */

typedef struct {
    int64_t  kind;
    int64_t  i64_param;   /* mw_id, max_bytes, timeout_ms, max_age */
    uint64_t u64_param;   /* sem_handle, limiter_handle */
    bool     bool_param;  /* trace enabled, allow_credentials, only_if_missing */
    sg_buf_t s1;          /* header_name / allow_origin / key */
    sg_buf_t s2;          /* allow_methods / val */
    sg_buf_t s3;          /* allow_headers */
    sg_buf_t s4;          /* expose_headers */
} sg_layer_t;

typedef struct {
    sg_layer_t *items;
    int64_t     len;
    int64_t     cap;
} sg_layer_list_t;

static void sg_layer_init(sg_layer_t *l, int64_t kind) {
    memset(l, 0, sizeof(*l));
    l->kind = kind;
}

static void sg_layer_free(sg_layer_t *l) {
    sg_buf_free(&l->s1);
    sg_buf_free(&l->s2);
    sg_buf_free(&l->s3);
    sg_buf_free(&l->s4);
}

static bool sg_layer_clone(const sg_layer_t *src, sg_layer_t *dst) {
    sg_layer_init(dst, src->kind);
    dst->i64_param  = src->i64_param;
    dst->u64_param  = src->u64_param;
    dst->bool_param = src->bool_param;
    sg_buf_append(&dst->s1, src->s1.data, src->s1.len);
    sg_buf_append(&dst->s2, src->s2.data, src->s2.len);
    sg_buf_append(&dst->s3, src->s3.data, src->s3.len);
    sg_buf_append(&dst->s4, src->s4.data, src->s4.len);
    return true;
}

static void sg_layer_list_free(sg_layer_list_t *list) {
    for (int64_t i = 0; i < list->len; i++) {
        sg_layer_free(&list->items[i]);
    }
    free(list->items);
    list->items = NULL;
    list->len   = 0;
    list->cap   = 0;
}

static sg_layer_t *sg_layer_list_push(sg_layer_list_t *list, int64_t kind) {
    if (list->len == list->cap) {
        int64_t ncap = list->cap > 0 ? list->cap * 2 : 4;
        sg_layer_t *np = (sg_layer_t *)realloc(list->items, (size_t)ncap * sizeof(sg_layer_t));
        if (!np) return NULL;
        list->items = np;
        list->cap   = ncap;
    }
    sg_layer_t *l = &list->items[list->len++];
    sg_layer_init(l, kind);
    return l;
}

/* ==========================================================================
 * Route Entry & Segment Radix Trie
 * ========================================================================== */

#define SG_METHOD_SLOTS 10

typedef struct {
    int64_t         route_id; /* 1-based */
    int64_t         method;
    int64_t         handler_id;
    sg_buf_t        pattern;
    sg_layer_list_t layers;   /* route-specific layers (added inner-to-outer) */
} sg_route_entry_t;

enum {
    SG_NODE_STATIC   = 0,
    SG_NODE_PARAM    = 1,
    SG_NODE_WILDCARD = 2
};

typedef struct sg_trie_node {
    int                   kind;
    sg_buf_t              seg; /* static literal OR param/wildcard name */
    int64_t               method_route_id[SG_METHOD_SLOTS]; /* 0 = unset, >=1 = route_id */

    struct sg_trie_node **statics;
    int64_t               static_len;
    int64_t               static_cap;
    struct sg_trie_node  *param_child;
    struct sg_trie_node  *wild_child;
} sg_trie_node_t;

typedef struct {
    sg_rwlock_t       lock;
    sg_trie_node_t   *root;
    sg_route_entry_t *routes;
    int64_t           route_len;
    int64_t           route_cap;
    sg_layer_list_t   global_layers;
    int64_t           fallback_handler;
    int64_t           method_na_handler;
    uint64_t          state_handle;
    bool              normalize_path;
} sg_router_t;

static sg_trie_node_t *sg_node_new(int kind, const uint8_t *seg, int64_t seg_len) {
    sg_trie_node_t *n = (sg_trie_node_t *)calloc(1, sizeof(sg_trie_node_t));
    if (!n) return NULL;
    n->kind = kind;
    if (seg && seg_len > 0) sg_buf_set(&n->seg, seg, seg_len);
    return n;
}

static void sg_node_free(sg_trie_node_t *n) {
    if (!n) return;
    sg_buf_free(&n->seg);
    for (int64_t i = 0; i < n->static_len; i++) {
        sg_node_free(n->statics[i]);
    }
    free(n->statics);
    sg_node_free(n->param_child);
    sg_node_free(n->wild_child);
    free(n);
}

/* Split path into segments (ignoring leading and trailing empty segments). */
typedef struct {
    const uint8_t *ptr;
    int64_t        len;
} sg_seg_t;

static int64_t sg_split_segments(const uint8_t *path, int64_t len, sg_seg_t *out, int64_t max_segs) {
    int64_t count = 0;
    int64_t i = 0;
    while (i < len) {
        while (i < len && path[i] == '/') i++;
        if (i >= len) break;
        int64_t start = i;
        while (i < len && path[i] != '/') i++;
        if (count < max_segs) {
            out[count].ptr = path + start;
            out[count].len = i - start;
            count++;
        }
    }
    return count;
}

static void sg_classify_pattern_seg(sg_seg_t s, int *kind_out,
                                    const uint8_t **name_out, int64_t *nlen_out) {
    /* Axum 0.7 style: :id, *rest */
    if (s.len >= 2 && s.ptr[0] == ':') {
        *kind_out = SG_NODE_PARAM;
        *name_out = s.ptr + 1;
        *nlen_out = s.len - 1;
        return;
    }
    if (s.len >= 2 && s.ptr[0] == '*') {
        *kind_out = SG_NODE_WILDCARD;
        *name_out = s.ptr + 1;
        *nlen_out = s.len - 1;
        return;
    }
    /* Axum 0.8 style: {id}, {*rest} */
    if (s.len >= 3 && s.ptr[0] == '{' && s.ptr[s.len - 1] == '}') {
        if (s.len >= 4 && s.ptr[1] == '*') {
            *kind_out = SG_NODE_WILDCARD;
            *name_out = s.ptr + 2;
            *nlen_out = s.len - 3;
            return;
        }
        *kind_out = SG_NODE_PARAM;
        *name_out = s.ptr + 1;
        *nlen_out = s.len - 2;
        return;
    }
    *kind_out = SG_NODE_STATIC;
    *name_out = s.ptr;
    *nlen_out = s.len;
}

static int64_t sg_router_add_unlocked(sg_router_t *rt, int64_t method,
                                      const uint8_t *pat, int64_t pat_len,
                                      int64_t handler_id) {
    if (method < 0 || method >= SG_METHOD_SLOTS) return -1;
    if (!pat || pat_len <= 0) {
        pat = (const uint8_t *)"/";
        pat_len = 1;
    }

    if (rt->route_len == rt->route_cap) {
        int64_t ncap = rt->route_cap > 0 ? rt->route_cap * 2 : 16;
        sg_route_entry_t *nr = (sg_route_entry_t *)realloc(
            rt->routes, (size_t)ncap * sizeof(sg_route_entry_t));
        if (!nr) return -1;
        rt->routes    = nr;
        rt->route_cap = ncap;
    }

    int64_t route_id = rt->route_len + 1;
    sg_route_entry_t *ent = &rt->routes[rt->route_len++];
    memset(ent, 0, sizeof(*ent));
    ent->route_id   = route_id;
    ent->method     = method;
    ent->handler_id = handler_id;
    sg_buf_set(&ent->pattern, pat, pat_len);

    sg_seg_t segs[128];
    int64_t nsegs = sg_split_segments(pat, pat_len, segs, 128);
    sg_trie_node_t *cur = rt->root;

    for (int64_t i = 0; i < nsegs; i++) {
        int skind = SG_NODE_STATIC;
        const uint8_t *sname = NULL;
        int64_t snlen = 0;
        sg_classify_pattern_seg(segs[i], &skind, &sname, &snlen);

        if (skind == SG_NODE_STATIC) {
            sg_trie_node_t *found = NULL;
            for (int64_t j = 0; j < cur->static_len; j++) {
                if (sg_eq(cur->statics[j]->seg.data, cur->statics[j]->seg.len, sname, snlen)) {
                    found = cur->statics[j];
                    break;
                }
            }
            if (!found) {
                if (cur->static_len == cur->static_cap) {
                    int64_t ncap = cur->static_cap > 0 ? cur->static_cap * 2 : 4;
                    sg_trie_node_t **np = (sg_trie_node_t **)realloc(
                        cur->statics, (size_t)ncap * sizeof(sg_trie_node_t *));
                    if (!np) return -1;
                    cur->statics    = np;
                    cur->static_cap = ncap;
                }
                found = sg_node_new(SG_NODE_STATIC, sname, snlen);
                if (!found) return -1;
                cur->statics[cur->static_len++] = found;
            }
            cur = found;
        } else if (skind == SG_NODE_PARAM) {
            if (!cur->param_child) {
                cur->param_child = sg_node_new(SG_NODE_PARAM, sname, snlen);
                if (!cur->param_child) return -1;
            }
            cur = cur->param_child;
        } else {
            if (!cur->wild_child) {
                cur->wild_child = sg_node_new(SG_NODE_WILDCARD, sname, snlen);
                if (!cur->wild_child) return -1;
            }
            cur = cur->wild_child;
            break; /* wildcard consumes remainder */
        }
    }

    cur->method_route_id[method] = route_id;
    return route_id;
}

uint64_t sagada_router_create(void) {
    sg_router_t *rt = (sg_router_t *)calloc(1, sizeof(sg_router_t));
    if (!rt) return 0;
    sg_rwlock_init(&rt->lock);
    rt->root = sg_node_new(SG_NODE_STATIC, (const uint8_t *)"", 0);
    if (!rt->root) {
        sg_rwlock_destroy(&rt->lock);
        free(rt);
        return 0;
    }
    return (uint64_t)(uintptr_t)rt;
}

void sagada_router_destroy(uint64_t router_h) {
    if (!router_h) return;
    sg_router_t *rt = (sg_router_t *)(uintptr_t)router_h;
    sg_node_free(rt->root);
    for (int64_t i = 0; i < rt->route_len; i++) {
        sg_buf_free(&rt->routes[i].pattern);
        sg_layer_list_free(&rt->routes[i].layers);
    }
    free(rt->routes);
    sg_layer_list_free(&rt->global_layers);
    sg_rwlock_destroy(&rt->lock);
    free(rt);
}

int64_t sagada_router_add(uint64_t router_h, int64_t method,
                          sagada_bytes_t pattern, int64_t handler_id) {
    if (!router_h) return -1;
    sg_router_t *rt = (sg_router_t *)(uintptr_t)router_h;
    sg_rwlock_wrlock(&rt->lock);
    int64_t id = sg_router_add_unlocked(rt, method, pattern.data, pattern.len, handler_id);
    sg_rwlock_wrunlock(&rt->lock);
    return id;
}

void sagada_router_set_fallback(uint64_t router_h, int64_t handler_id) {
    if (!router_h) return;
    sg_router_t *rt = (sg_router_t *)(uintptr_t)router_h;
    sg_rwlock_wrlock(&rt->lock);
    rt->fallback_handler = handler_id;
    sg_rwlock_wrunlock(&rt->lock);
}

void sagada_router_set_method_not_allowed(uint64_t router_h, int64_t handler_id) {
    if (!router_h) return;
    sg_router_t *rt = (sg_router_t *)(uintptr_t)router_h;
    sg_rwlock_wrlock(&rt->lock);
    rt->method_na_handler = handler_id;
    sg_rwlock_wrunlock(&rt->lock);
}

static void sg_join_patterns(const uint8_t *prefix, int64_t plen,
                             const uint8_t *sub, int64_t slen, sg_buf_t *out) {
    sg_buf_clear(out);
    while (plen > 1 && prefix[plen - 1] == '/') plen--;
    bool sub_is_root = (slen == 0 || (slen == 1 && sub[0] == '/'));
    if (plen == 0 || (plen == 1 && prefix[0] == '/')) {
        if (sub_is_root) {
            sg_buf_append_u8(out, '/');
        } else {
            if (sub[0] != '/') sg_buf_append_u8(out, '/');
            sg_buf_append(out, sub, slen);
        }
        return;
    }
    if (prefix[0] != '/') sg_buf_append_u8(out, '/');
    sg_buf_append(out, prefix, plen);
    if (!sub_is_root) {
        if (sub[0] != '/') sg_buf_append_u8(out, '/');
        sg_buf_append(out, sub, slen);
    }
}

bool sagada_router_nest(uint64_t router_h, sagada_bytes_t prefix, uint64_t sub_router_h) {
    if (!router_h || !sub_router_h || router_h == sub_router_h) return false;
    sg_router_t *parent = (sg_router_t *)(uintptr_t)router_h;
    sg_router_t *sub    = (sg_router_t *)(uintptr_t)sub_router_h;

    sg_rwlock_wrlock(&parent->lock);
    sg_rwlock_rdlock(&sub->lock);

    sg_buf_t joined;
    sg_buf_init(&joined);
    for (int64_t i = 0; i < sub->route_len; i++) {
        const sg_route_entry_t *se = &sub->routes[i];
        sg_join_patterns(prefix.data, prefix.len, se->pattern.data, se->pattern.len, &joined);
        int64_t new_id = sg_router_add_unlocked(parent, se->method, joined.data, joined.len, se->handler_id);
        if (new_id > 0) {
            sg_route_entry_t *ne = &parent->routes[new_id - 1];
            /* Inner route layers first, then sub-router global layers wrapping them. */
            for (int64_t k = 0; k < se->layers.len; k++) {
                sg_layer_t *dst = sg_layer_list_push(&ne->layers, se->layers.items[k].kind);
                if (dst) sg_layer_clone(&se->layers.items[k], dst);
            }
            for (int64_t k = 0; k < sub->global_layers.len; k++) {
                sg_layer_t *dst = sg_layer_list_push(&ne->layers, sub->global_layers.items[k].kind);
                if (dst) sg_layer_clone(&sub->global_layers.items[k], dst);
            }
        }
    }
    sg_buf_free(&joined);

    sg_rwlock_rdunlock(&sub->lock);
    sg_rwlock_wrunlock(&parent->lock);
    return true;
}

bool sagada_router_merge(uint64_t router_h, uint64_t other_router_h) {
    sagada_bytes_t root_prefix = { (const uint8_t *)"/", 1 };
    return sagada_router_nest(router_h, root_prefix, other_router_h);
}

void sagada_router_set_state(uint64_t router_h, uint64_t state_h) {
    if (!router_h) return;
    sg_router_t *rt = (sg_router_t *)(uintptr_t)router_h;
    sg_rwlock_wrlock(&rt->lock);
    rt->state_handle = state_h;
    sg_rwlock_wrunlock(&rt->lock);
}

uint64_t sagada_router_state(uint64_t router_h) {
    if (!router_h) return 0;
    sg_router_t *rt = (sg_router_t *)(uintptr_t)router_h;
    sg_rwlock_rdlock(&rt->lock);
    uint64_t h = rt->state_handle;
    sg_rwlock_rdunlock(&rt->lock);
    return h;
}

/* ==========================================================================
 * Layer Registration
 * ========================================================================== */

static sg_layer_list_t *sg_target_layers(sg_router_t *rt, int64_t route_id) {
    if (route_id > 0 && route_id <= rt->route_len) {
        return &rt->routes[route_id - 1].layers;
    }
    return &rt->global_layers;
}

void sagada_router_add_custom_layer(uint64_t router_h, int64_t route_id, int64_t mw_id) {
    if (!router_h) return;
    sg_router_t *rt = (sg_router_t *)(uintptr_t)router_h;
    sg_rwlock_wrlock(&rt->lock);
    sg_layer_t *l = sg_layer_list_push(sg_target_layers(rt, route_id), SAGADA_LAYER_CUSTOM);
    if (l) l->i64_param = mw_id;
    sg_rwlock_wrunlock(&rt->lock);
}

void sagada_router_add_request_id_layer(uint64_t router_h, int64_t route_id,
                                        sagada_bytes_t header_name) {
    if (!router_h) return;
    sg_router_t *rt = (sg_router_t *)(uintptr_t)router_h;
    sg_rwlock_wrlock(&rt->lock);
    sg_layer_t *l = sg_layer_list_push(sg_target_layers(rt, route_id), SAGADA_LAYER_REQUEST_ID);
    if (l) {
        if (header_name.len > 0 && header_name.data) {
            sg_buf_set(&l->s1, header_name.data, header_name.len);
        } else {
            sg_buf_append_cstr(&l->s1, "X-Request-Id");
        }
    }
    sg_rwlock_wrunlock(&rt->lock);
}

void sagada_router_add_trace_layer(uint64_t router_h, int64_t route_id, bool enabled) {
    if (!router_h) return;
    sg_router_t *rt = (sg_router_t *)(uintptr_t)router_h;
    sg_rwlock_wrlock(&rt->lock);
    sg_layer_t *l = sg_layer_list_push(sg_target_layers(rt, route_id), SAGADA_LAYER_TRACE);
    if (l) l->bool_param = enabled;
    sg_rwlock_wrunlock(&rt->lock);
}

void sagada_router_add_cors_layer(uint64_t router_h, int64_t route_id,
                                  sagada_bytes_t allow_origin,
                                  sagada_bytes_t allow_methods,
                                  sagada_bytes_t allow_headers,
                                  sagada_bytes_t expose_headers,
                                  bool allow_credentials,
                                  int64_t max_age_secs) {
    if (!router_h) return;
    sg_router_t *rt = (sg_router_t *)(uintptr_t)router_h;
    sg_rwlock_wrlock(&rt->lock);
    sg_layer_t *l = sg_layer_list_push(sg_target_layers(rt, route_id), SAGADA_LAYER_CORS);
    if (l) {
        sg_buf_set(&l->s1, allow_origin.data ? allow_origin.data : (const uint8_t *)"*",
                   allow_origin.len > 0 ? allow_origin.len : 1);
        sg_buf_set(&l->s2, allow_methods.data ? allow_methods.data : (const uint8_t *)"GET, POST, PUT, PATCH, DELETE, OPTIONS",
                   allow_methods.len > 0 ? allow_methods.len : 38);
        sg_buf_set(&l->s3, allow_headers.data ? allow_headers.data : (const uint8_t *)"Content-Type, Authorization",
                   allow_headers.len > 0 ? allow_headers.len : 27);
        if (expose_headers.len > 0 && expose_headers.data) {
            sg_buf_set(&l->s4, expose_headers.data, expose_headers.len);
        }
        l->bool_param = allow_credentials;
        l->i64_param  = max_age_secs;
    }
    sg_rwlock_wrunlock(&rt->lock);
}

void sagada_router_add_body_limit_layer(uint64_t router_h, int64_t route_id, int64_t max_bytes) {
    if (!router_h) return;
    sg_router_t *rt = (sg_router_t *)(uintptr_t)router_h;
    sg_rwlock_wrlock(&rt->lock);
    sg_layer_t *l = sg_layer_list_push(sg_target_layers(rt, route_id), SAGADA_LAYER_BODY_LIMIT);
    if (l) l->i64_param = max_bytes;
    sg_rwlock_wrunlock(&rt->lock);
}

void sagada_router_add_timeout_layer(uint64_t router_h, int64_t route_id, int64_t timeout_ms) {
    if (!router_h) return;
    sg_router_t *rt = (sg_router_t *)(uintptr_t)router_h;
    sg_rwlock_wrlock(&rt->lock);
    sg_layer_t *l = sg_layer_list_push(sg_target_layers(rt, route_id), SAGADA_LAYER_TIMEOUT);
    if (l) l->i64_param = timeout_ms;
    sg_rwlock_wrunlock(&rt->lock);
}

void sagada_router_add_concurrency_layer(uint64_t router_h, int64_t route_id, uint64_t sem_handle) {
    if (!router_h) return;
    sg_router_t *rt = (sg_router_t *)(uintptr_t)router_h;
    sg_rwlock_wrlock(&rt->lock);
    sg_layer_t *l = sg_layer_list_push(sg_target_layers(rt, route_id), SAGADA_LAYER_CONCURRENCY);
    if (l) l->u64_param = sem_handle;
    sg_rwlock_wrunlock(&rt->lock);
}

void sagada_router_add_rate_limit_layer(uint64_t router_h, int64_t route_id, uint64_t limiter_handle) {
    if (!router_h) return;
    sg_router_t *rt = (sg_router_t *)(uintptr_t)router_h;
    sg_rwlock_wrlock(&rt->lock);
    sg_layer_t *l = sg_layer_list_push(sg_target_layers(rt, route_id), SAGADA_LAYER_RATE_LIMIT);
    if (l) l->u64_param = limiter_handle;
    sg_rwlock_wrunlock(&rt->lock);
}

void sagada_router_add_set_header_layer(uint64_t router_h, int64_t route_id,
                                        sagada_bytes_t key, sagada_bytes_t val,
                                        bool only_if_missing) {
    if (!router_h) return;
    sg_router_t *rt = (sg_router_t *)(uintptr_t)router_h;
    sg_rwlock_wrlock(&rt->lock);
    sg_layer_t *l = sg_layer_list_push(sg_target_layers(rt, route_id), SAGADA_LAYER_SET_HEADER);
    if (l) {
        sg_buf_set(&l->s1, key.data ? key.data : (const uint8_t *)"", key.len);
        sg_buf_set(&l->s2, val.data ? val.data : (const uint8_t *)"", val.len);
        l->bool_param = only_if_missing;
    }
    sg_rwlock_wrunlock(&rt->lock);
}

void sagada_router_add_compression_layer(uint64_t router_h, int64_t route_id, int64_t min_bytes) {
    if (!router_h) return;
    sg_router_t *rt = (sg_router_t *)(uintptr_t)router_h;
    sg_rwlock_wrlock(&rt->lock);
    sg_layer_t *l = sg_layer_list_push(sg_target_layers(rt, route_id), SAGADA_LAYER_COMPRESSION);
    if (l) l->i64_param = min_bytes >= 0 ? min_bytes : 256;
    sg_rwlock_wrunlock(&rt->lock);
}

void sagada_router_add_normalize_path_layer(uint64_t router_h, int64_t route_id) {
    if (!router_h) return;
    sg_router_t *rt = (sg_router_t *)(uintptr_t)router_h;
    sg_rwlock_wrlock(&rt->lock);
    rt->normalize_path = true;
    sg_layer_list_push(sg_target_layers(rt, route_id), SAGADA_LAYER_NORMALIZE_PATH);
    sg_rwlock_wrunlock(&rt->lock);
}

void sagada_router_add_trace_context_layer(uint64_t router_h, int64_t route_id) {
    if (!router_h) return;
    sg_router_t *rt = (sg_router_t *)(uintptr_t)router_h;
    sg_rwlock_wrlock(&rt->lock);
    sg_layer_list_push(sg_target_layers(rt, route_id), SAGADA_LAYER_TRACE_CONTEXT);
    sg_rwlock_wrunlock(&rt->lock);
}

void sagada_router_add_trace_json_layer(uint64_t router_h, int64_t route_id,
                                        uint64_t sink_handle, bool emit_stderr) {
    if (!router_h) return;
    sg_router_t *rt = (sg_router_t *)(uintptr_t)router_h;
    sg_rwlock_wrlock(&rt->lock);
    sg_layer_t *l = sg_layer_list_push(sg_target_layers(rt, route_id), SAGADA_LAYER_TRACE_JSON);
    if (l) {
        l->u64_param  = sink_handle;
        l->bool_param = emit_stderr;
    }
    sg_rwlock_wrunlock(&rt->lock);
}

/* ==========================================================================
 * Effective Layer Resolution (idx 0 = outermost .. count-1 = innermost)
 * ========================================================================== */

static int64_t sg_resolve_layer_count_unlocked(const sg_router_t *rt, int64_t route_id) {
    int64_t total = rt->global_layers.len;
    if (route_id > 0 && route_id <= rt->route_len) {
        total += rt->routes[route_id - 1].layers.len;
    }
    return total;
}

static const sg_layer_t *sg_resolve_layer_unlocked(const sg_router_t *rt, int64_t route_id, int64_t idx) {
    if (idx < 0) return NULL;
    /* Global layers in reverse registration order (last added = outermost). */
    if (idx < rt->global_layers.len) {
        return &rt->global_layers.items[rt->global_layers.len - 1 - idx];
    }
    int64_t ridx = idx - rt->global_layers.len;
    if (route_id > 0 && route_id <= rt->route_len) {
        const sg_layer_list_t *rl = &rt->routes[route_id - 1].layers;
        if (ridx >= 0 && ridx < rl->len) {
            return &rl->items[rl->len - 1 - ridx];
        }
    }
    return NULL;
}

int64_t sagada_router_max_body_bytes(uint64_t router_h, int64_t route_id, int64_t default_limit) {
    if (!router_h) return default_limit;
    sg_router_t *rt = (sg_router_t *)(uintptr_t)router_h;
    sg_rwlock_rdlock(&rt->lock);
    int64_t limit = default_limit;
    int64_t n = sg_resolve_layer_count_unlocked(rt, route_id);
    for (int64_t i = 0; i < n; i++) {
        const sg_layer_t *l = sg_resolve_layer_unlocked(rt, route_id, i);
        if (l && l->kind == SAGADA_LAYER_BODY_LIMIT && l->i64_param > 0) {
            limit = l->i64_param;
        }
    }
    sg_rwlock_rdunlock(&rt->lock);
    return limit;
}

int64_t sagada_router_timeout_ms(uint64_t router_h, int64_t route_id, int64_t default_timeout_ms) {
    if (!router_h) return default_timeout_ms;
    sg_router_t *rt = (sg_router_t *)(uintptr_t)router_h;
    sg_rwlock_rdlock(&rt->lock);
    int64_t t = default_timeout_ms;
    int64_t n = sg_resolve_layer_count_unlocked(rt, route_id);
    for (int64_t i = 0; i < n; i++) {
        const sg_layer_t *l = sg_resolve_layer_unlocked(rt, route_id, i);
        if (l && l->kind == SAGADA_LAYER_TIMEOUT && l->i64_param > 0) {
            t = l->i64_param;
        }
    }
    sg_rwlock_rdunlock(&rt->lock);
    return t;
}

uint64_t sagada_router_concurrency_sem(uint64_t router_h, int64_t route_id) {
    if (!router_h) return 0;
    sg_router_t *rt = (sg_router_t *)(uintptr_t)router_h;
    sg_rwlock_rdlock(&rt->lock);
    uint64_t sem = 0;
    int64_t n = sg_resolve_layer_count_unlocked(rt, route_id);
    for (int64_t i = 0; i < n; i++) {
        const sg_layer_t *l = sg_resolve_layer_unlocked(rt, route_id, i);
        if (l && l->kind == SAGADA_LAYER_CONCURRENCY && l->u64_param != 0) {
            sem = l->u64_param;
        }
    }
    sg_rwlock_rdunlock(&rt->lock);
    return sem;
}

bool sagada_router_has_normalize_path(uint64_t router_h) {
    if (!router_h) return false;
    sg_router_t *rt = (sg_router_t *)(uintptr_t)router_h;
    sg_rwlock_rdlock(&rt->lock);
    bool v = rt->normalize_path;
    sg_rwlock_rdunlock(&rt->lock);
    return v;
}

int64_t sagada_router_route_count(uint64_t router_h) {
    if (!router_h) return 0;
    sg_router_t *rt = (sg_router_t *)(uintptr_t)router_h;
    sg_rwlock_rdlock(&rt->lock);
    int64_t c = rt->route_len;
    sg_rwlock_rdunlock(&rt->lock);
    return c;
}

int64_t sagada_router_layer_count(uint64_t router_h, int64_t route_id) {
    if (!router_h) return 0;
    sg_router_t *rt = (sg_router_t *)(uintptr_t)router_h;
    sg_rwlock_rdlock(&rt->lock);
    int64_t c = sg_resolve_layer_count_unlocked(rt, route_id);
    sg_rwlock_rdunlock(&rt->lock);
    return c;
}

int64_t sagada_router_layer_kind(uint64_t router_h, int64_t route_id, int64_t idx) {
    if (!router_h) return 0;
    sg_router_t *rt = (sg_router_t *)(uintptr_t)router_h;
    sg_rwlock_rdlock(&rt->lock);
    const sg_layer_t *l = sg_resolve_layer_unlocked(rt, route_id, idx);
    int64_t k = l ? l->kind : 0;
    sg_rwlock_rdunlock(&rt->lock);
    return k;
}

int64_t sagada_router_layer_param_i64(uint64_t router_h, int64_t route_id, int64_t idx) {
    if (!router_h) return 0;
    sg_router_t *rt = (sg_router_t *)(uintptr_t)router_h;
    sg_rwlock_rdlock(&rt->lock);
    const sg_layer_t *l = sg_resolve_layer_unlocked(rt, route_id, idx);
    int64_t v = l ? l->i64_param : 0;
    sg_rwlock_rdunlock(&rt->lock);
    return v;
}

uint64_t sagada_router_layer_param_u64(uint64_t router_h, int64_t route_id, int64_t idx) {
    if (!router_h) return 0;
    sg_router_t *rt = (sg_router_t *)(uintptr_t)router_h;
    sg_rwlock_rdlock(&rt->lock);
    const sg_layer_t *l = sg_resolve_layer_unlocked(rt, route_id, idx);
    uint64_t v = l ? l->u64_param : 0;
    sg_rwlock_rdunlock(&rt->lock);
    return v;
}

/* ==========================================================================
 * Radix-Tree Matching (with Backtracking & Priority: Static > Param > Wild)
 * ========================================================================== */

typedef struct {
    const uint8_t *k;
    int64_t        klen;
    const uint8_t *v;
    int64_t        vlen;
} sg_cap_t;

typedef struct {
    sg_cap_t caps[64];
    int64_t  ncaps;
} sg_cap_list_t;

static bool sg_node_has_any_method(const sg_trie_node_t *n) {
    for (int i = 0; i < SG_METHOD_SLOTS; i++) {
        if (n->method_route_id[i] > 0) return true;
    }
    return false;
}

static const sg_trie_node_t *sg_trie_match_rec(const sg_trie_node_t *node,
                                               const sg_seg_t *segs, int64_t nsegs,
                                               int64_t idx,
                                               const uint8_t *full_path, int64_t full_len,
                                               sg_cap_list_t *caps) {
    if (idx == nsegs) {
        if (sg_node_has_any_method(node)) return node;
        /* Also allow a wildcard child to match an empty suffix (e.g. /files/{*p} matching /files/). */
        if (node->wild_child && sg_node_has_any_method(node->wild_child)) {
            if (caps->ncaps < 64) {
                caps->caps[caps->ncaps].k    = node->wild_child->seg.data;
                caps->caps[caps->ncaps].klen = node->wild_child->seg.len;
                caps->caps[caps->ncaps].v    = (const uint8_t *)"";
                caps->caps[caps->ncaps].vlen = 0;
                caps->ncaps++;
            }
            return node->wild_child;
        }
        return NULL;
    }

    /* 1. Static children (highest priority) */
    for (int64_t i = 0; i < node->static_len; i++) {
        const sg_trie_node_t *ch = node->statics[i];
        if (sg_eq(ch->seg.data, ch->seg.len, segs[idx].ptr, segs[idx].len)) {
            int64_t saved = caps->ncaps;
            const sg_trie_node_t *hit = sg_trie_match_rec(ch, segs, nsegs, idx + 1,
                                                          full_path, full_len, caps);
            if (hit) return hit;
            caps->ncaps = saved;
        }
    }

    /* 2. Parameter child (:id / {id}) */
    if (node->param_child) {
        int64_t saved = caps->ncaps;
        if (caps->ncaps < 64) {
            caps->caps[caps->ncaps].k    = node->param_child->seg.data;
            caps->caps[caps->ncaps].klen = node->param_child->seg.len;
            caps->caps[caps->ncaps].v    = segs[idx].ptr;
            caps->caps[caps->ncaps].vlen = segs[idx].len;
            caps->ncaps++;
        }
        const sg_trie_node_t *hit = sg_trie_match_rec(node->param_child, segs, nsegs, idx + 1,
                                                      full_path, full_len, caps);
        if (hit) return hit;
        caps->ncaps = saved;
    }

    /* 3. Wildcard child (*rest / {*rest}) */
    if (node->wild_child && sg_node_has_any_method(node->wild_child)) {
        const uint8_t *rest_start = segs[idx].ptr;
        int64_t rest_len = (full_path + full_len) - rest_start;
        if (caps->ncaps < 64) {
            caps->caps[caps->ncaps].k    = node->wild_child->seg.data;
            caps->caps[caps->ncaps].klen = node->wild_child->seg.len;
            caps->caps[caps->ncaps].v    = rest_start;
            caps->caps[caps->ncaps].vlen = rest_len;
            caps->ncaps++;
        }
        return node->wild_child;
    }

    return NULL;
}

int64_t sagada_router_match(uint64_t router_h, uint64_t req_h,
                            int64_t *handler_id_out, int64_t *route_id_out,
                            int64_t *allow_mask_out, bool *head_fallback_out) {
    if (handler_id_out)    *handler_id_out    = 0;
    if (route_id_out)      *route_id_out      = 0;
    if (allow_mask_out)    *allow_mask_out    = 0;
    if (head_fallback_out) *head_fallback_out = false;
    if (!router_h || !req_h) return SAGADA_MATCH_NOT_FOUND;

    sg_router_t *rt = (sg_router_t *)(uintptr_t)router_h;
    sg_rwlock_rdlock(&rt->lock);

    const uint8_t *path = NULL;
    int64_t path_len = 0;
    sg_req_get_path_raw(req_h, &path, &path_len);

    /* Normalize trailing slash if NormalizePath layer is enabled. */
    if (rt->normalize_path && path_len > 1 && path[path_len - 1] == '/') {
        int64_t trimmed = path_len;
        while (trimmed > 1 && path[trimmed - 1] == '/') trimmed--;
        sg_req_set_path_internal(req_h, path, trimmed);
        sg_req_get_path_raw(req_h, &path, &path_len);
    }

    sg_seg_t segs[128];
    int64_t nsegs = sg_split_segments(path, path_len, segs, 128);
    sg_cap_list_t caps;
    caps.ncaps = 0;

    const sg_trie_node_t *hit = sg_trie_match_rec(rt->root, segs, nsegs, 0, path, path_len, &caps);
    sg_req_clear_params_internal(req_h);

    if (!hit) {
        if (rt->fallback_handler != 0) {
            if (handler_id_out) *handler_id_out = rt->fallback_handler;
            sg_rwlock_rdunlock(&rt->lock);
            return SAGADA_MATCH_OK;
        }
        sg_rwlock_rdunlock(&rt->lock);
        return SAGADA_MATCH_NOT_FOUND;
    }

    int64_t method = sagada_req_method(req_h);
    int64_t rid = 0;
    bool head_fb = false;

    if (method >= 0 && method < SG_METHOD_SLOTS && hit->method_route_id[method] > 0) {
        rid = hit->method_route_id[method];
    } else if (method == SAGADA_METHOD_HEAD && hit->method_route_id[SAGADA_METHOD_GET] > 0) {
        rid = hit->method_route_id[SAGADA_METHOD_GET];
        head_fb = true;
    } else if (hit->method_route_id[SAGADA_METHOD_ANY] > 0) {
        rid = hit->method_route_id[SAGADA_METHOD_ANY];
    }

    if (rid > 0) {
        for (int64_t i = 0; i < caps.ncaps; i++) {
            sg_req_add_param_internal(req_h, caps.caps[i].k, caps.caps[i].klen,
                                      caps.caps[i].v, caps.caps[i].vlen);
        }
        const sg_route_entry_t *ent = &rt->routes[rid - 1];
        sg_req_set_matched_path_internal(req_h, ent->pattern.data, ent->pattern.len);
        if (handler_id_out)    *handler_id_out    = ent->handler_id;
        if (route_id_out)      *route_id_out      = rid;
        if (head_fallback_out) *head_fallback_out = head_fb;
        sg_rwlock_rdunlock(&rt->lock);
        return SAGADA_MATCH_OK;
    }

    /* Path matched, but method did not -> 405 Method Not Allowed (or custom fallback). */
    int64_t mask = 0;
    for (int m = 1; m < SG_METHOD_SLOTS; m++) {
        if (hit->method_route_id[m] > 0) mask |= (1LL << m);
    }
    if (mask & (1LL << SAGADA_METHOD_GET)) {
        mask |= (1LL << SAGADA_METHOD_HEAD);
    }
    if (allow_mask_out) *allow_mask_out = mask;
    if (rt->method_na_handler != 0) {
        if (handler_id_out) *handler_id_out = rt->method_na_handler;
        sg_rwlock_rdunlock(&rt->lock);
        return SAGADA_MATCH_OK;
    }
    sg_rwlock_rdunlock(&rt->lock);
    return SAGADA_MATCH_METHOD_NA;
}

void sagada_format_allow_header(int64_t allow_mask, gs_rref out) {
    static const int order[] = {
        SAGADA_METHOD_GET, SAGADA_METHOD_HEAD, SAGADA_METHOD_POST,
        SAGADA_METHOD_PUT, SAGADA_METHOD_PATCH, SAGADA_METHOD_DELETE,
        SAGADA_METHOD_OPTIONS, SAGADA_METHOD_TRACE, SAGADA_METHOD_CONNECT
    };
    sg_buf_t b;
    sg_buf_init(&b);
    for (size_t i = 0; i < sizeof(order) / sizeof(order[0]); i++) {
        if (allow_mask & (1LL << order[i])) {
            if (b.len > 0) sg_buf_append_cstr(&b, ", ");
            sg_buf_append_cstr(&b, sg_method_name_cstr(order[i]));
        }
    }
    sg_rref_append(out, b.data, b.len);
    sg_buf_free(&b);
}

/* ==========================================================================
 * Built-in Layer Execution (BEFORE & AFTER Phases)
 * ========================================================================== */

static bool sg_cors_origin_allowed(const sg_layer_t *l, const uint8_t *origin, int64_t olen,
                                   sg_buf_t *out_origin) {
    sg_buf_clear(out_origin);
    if (l->s1.len == 1 && l->s1.data[0] == '*') {
        if (l->bool_param && origin && olen > 0) {
            sg_buf_set(out_origin, origin, olen);
        } else {
            sg_buf_append_u8(out_origin, '*');
        }
        return true;
    }
    if (!origin || olen <= 0) return false;
    if (sg_eq(l->s1.data, l->s1.len, origin, olen)) {
        sg_buf_set(out_origin, origin, olen);
        return true;
    }
    return false;
}

uint64_t sagada_router_run_layer_before(uint64_t router_h, int64_t route_id, int64_t idx,
                                        uint64_t req_h, uint64_t metrics_h) {
    if (!router_h || !req_h) return 0;
    sg_router_t *rt = (sg_router_t *)(uintptr_t)router_h;
    sg_rwlock_rdlock(&rt->lock);
    const sg_layer_t *l = sg_resolve_layer_unlocked(rt, route_id, idx);
    if (!l) {
        sg_rwlock_rdunlock(&rt->lock);
        return 0;
    }

    uint64_t short_resp = 0;
    switch (l->kind) {
        case SAGADA_LAYER_REQUEST_ID: {
            const uint8_t *hdr_name = l->s1.data ? l->s1.data : (const uint8_t *)"X-Request-Id";
            const uint8_t *val = NULL;
            int64_t vlen = 0;
            sg_buf_t idbuf;
            sg_buf_init(&idbuf);
            if (sg_req_get_header_raw(req_h, (const char *)hdr_name, &val, &vlen) && vlen > 0) {
                sg_buf_set(&idbuf, val, vlen);
            } else {
                sg_next_request_id_buf(&idbuf);
            }
            sg_req_ext_set_internal(req_h, (const uint8_t *)"sagada.request_id", 17,
                                    idbuf.data, idbuf.len);
            sg_buf_free(&idbuf);
            break;
        }
        case SAGADA_LAYER_CORS: {
            /* Preflight OPTIONS request with Origin & Access-Control-Request-Method */
            if (sagada_req_method(req_h) == SAGADA_METHOD_OPTIONS) {
                const uint8_t *origin = NULL, *acrm = NULL;
                int64_t olen = 0, mlen = 0;
                bool has_origin = sg_req_get_header_raw(req_h, "origin", &origin, &olen);
                bool has_acrm   = sg_req_get_header_raw(req_h, "access-control-request-method", &acrm, &mlen);
                if (has_origin && has_acrm) {
                    sg_buf_t allow_o;
                    sg_buf_init(&allow_o);
                    if (sg_cors_origin_allowed(l, origin, olen, &allow_o)) {
                        short_resp = sagada_resp_create(204);
                        sg_resp_set_header_cstr(short_resp, "Access-Control-Allow-Origin",
                                                allow_o.data, allow_o.len);
                        sg_resp_set_header_cstr(short_resp, "Access-Control-Allow-Methods",
                                                l->s2.data, l->s2.len);
                        sg_resp_set_header_cstr(short_resp, "Access-Control-Allow-Headers",
                                                l->s3.data, l->s3.len);
                        if (l->bool_param) {
                            sg_resp_set_header_cstr(short_resp, "Access-Control-Allow-Credentials",
                                                    (const uint8_t *)"true", 4);
                        }
                        if (l->i64_param > 0) {
                            char age[32];
                            int an = snprintf(age, sizeof(age), "%lld", (long long)l->i64_param);
                            if (an > 0) {
                                sg_resp_set_header_cstr(short_resp, "Access-Control-Max-Age",
                                                        (const uint8_t *)age, (int64_t)an);
                            }
                        }
                        sg_resp_set_header_cstr(short_resp, "Vary", (const uint8_t *)"Origin", 6);
                    }
                    sg_buf_free(&allow_o);
                }
            }
            break;
        }
        case SAGADA_LAYER_BODY_LIMIT: {
            if (l->i64_param > 0 && sagada_req_body_len(req_h) > l->i64_param) {
                if (metrics_h) sagada_metrics_on_body_limit(metrics_h);
                short_resp = sagada_resp_create(413);
                sg_resp_set_header_cstr(short_resp, "Content-Type",
                                        (const uint8_t *)"text/plain; charset=utf-8", 25);
                sagada_bytes_t msg = { (const uint8_t *)"Payload Too Large", 17 };
                sagada_resp_set_body(short_resp, msg);
            }
            break;
        }
        case SAGADA_LAYER_RATE_LIMIT: {
            if (l->u64_param != 0 && !sagada_limiter_try_acquire(l->u64_param, 1)) {
                if (metrics_h) sagada_metrics_on_rate_limited(metrics_h);
                short_resp = sagada_resp_create(429);
                sg_resp_set_header_cstr(short_resp, "Content-Type",
                                        (const uint8_t *)"text/plain; charset=utf-8", 25);
                int64_t retry = sagada_limiter_retry_after_secs(l->u64_param);
                char rbuf[32];
                int rn = snprintf(rbuf, sizeof(rbuf), "%lld", (long long)(retry > 0 ? retry : 1));
                if (rn > 0) {
                    sg_resp_set_header_cstr(short_resp, "Retry-After",
                                            (const uint8_t *)rbuf, (int64_t)rn);
                }
                sagada_bytes_t msg = { (const uint8_t *)"Too Many Requests", 17 };
                sagada_resp_set_body(short_resp, msg);
            }
            break;
        }
        case SAGADA_LAYER_TRACE_CONTEXT:
        case SAGADA_LAYER_TRACE_JSON: {
            sg_w3c_apply_before(req_h);
            break;
        }
        default:
            break;
    }

    sg_rwlock_rdunlock(&rt->lock);
    return short_resp;
}


static int sg_select_encoding(const uint8_t *ae, int64_t len) {
    /* Returns 1 for gzip, 2 for deflate, 0 for none. Respects ;q=0 rejection. */
    if (!ae || len <= 0) return 0;
    bool has_gzip = false;
    bool has_deflate = false;
    int64_t i = 0;
    while (i < len) {
        while (i < len && (ae[i] == ' ' || ae[i] == '	' || ae[i] == ',')) i++;
        int64_t start = i;
        while (i < len && ae[i] != ',') i++;
        int64_t end = i;
        while (end > start && (ae[end - 1] == ' ' || ae[end - 1] == '	')) end--;
        if (end <= start) continue;

        /* Split optional ;q=... parameter */
        int64_t tok_end = start;
        while (tok_end < end && ae[tok_end] != ';') tok_end++;
        int64_t tok_trim = tok_end;
        while (tok_trim > start && (ae[tok_trim - 1] == ' ' || ae[tok_trim - 1] == '	')) tok_trim--;

        bool q_zero = false;
        if (tok_end < end) {
            for (int64_t p = tok_end + 1; p + 2 < end; p++) {
                if ((ae[p] == 'q' || ae[p] == 'Q') && ae[p + 1] == '=') {
                    int64_t qv = p + 2;
                    if (qv < end && ae[qv] == '0') {
                        q_zero = true;
                        for (int64_t qk = qv + 1; qk < end && ae[qk] != ';'; qk++) {
                            if (ae[qk] >= '1' && ae[qk] <= '9') { q_zero = false; break; }
                        }
                    }
                    break;
                }
            }
        }
        if (q_zero) continue;

        int64_t tlen = tok_trim - start;
        if (sg_ieq(ae + start, tlen, (const uint8_t *)"gzip", 4) ||
            sg_ieq(ae + start, tlen, (const uint8_t *)"x-gzip", 6)) {
            has_gzip = true;
        } else if (sg_ieq(ae + start, tlen, (const uint8_t *)"deflate", 7)) {
            has_deflate = true;
        }
    }
    if (has_gzip) return 1;
    if (has_deflate) return 2;
    return 0;
}

static bool sg_contains_token_icase(const uint8_t *s, int64_t slen, const char *needle) {
    int64_t nlen = (int64_t)strlen(needle);
    if (!s || slen < nlen) return false;
    for (int64_t i = 0; i + nlen <= slen; i++) {
        if (sg_ieq(s + i, nlen, (const uint8_t *)needle, nlen)) return true;
    }
    return false;
}

void sagada_router_run_layer_after(uint64_t router_h, int64_t route_id, int64_t idx,
                                   uint64_t req_h, uint64_t resp_h, int64_t elapsed_us) {
    if (!router_h || !req_h || !resp_h) return;
    sg_router_t *rt = (sg_router_t *)(uintptr_t)router_h;
    sg_rwlock_rdlock(&rt->lock);
    const sg_layer_t *l = sg_resolve_layer_unlocked(rt, route_id, idx);
    if (!l) {
        sg_rwlock_rdunlock(&rt->lock);
        return;
    }

    switch (l->kind) {
        case SAGADA_LAYER_REQUEST_ID: {
            const uint8_t *val = NULL;
            int64_t vlen = 0;
            if (sg_req_ext_get_internal(req_h, "sagada.request_id", &val, &vlen) && vlen > 0) {
                const char *hdr = l->s1.data ? (const char *)l->s1.data : "X-Request-Id";
                sg_resp_set_header_cstr(resp_h, hdr, val, vlen);
            }
            break;
        }
        case SAGADA_LAYER_CORS: {
            const uint8_t *origin = NULL;
            int64_t olen = 0;
            bool has_origin = sg_req_get_header_raw(req_h, "origin", &origin, &olen);
            sg_buf_t allow_o;
            sg_buf_init(&allow_o);
            if ((has_origin || (l->s1.len == 1 && l->s1.data[0] == '*')) &&
                sg_cors_origin_allowed(l, origin, olen, &allow_o)) {
                if (!sg_resp_has_header_cstr(resp_h, "Access-Control-Allow-Origin")) {
                    sg_resp_set_header_cstr(resp_h, "Access-Control-Allow-Origin",
                                            allow_o.data, allow_o.len);
                }
                if (l->s4.len > 0 && !sg_resp_has_header_cstr(resp_h, "Access-Control-Expose-Headers")) {
                    sg_resp_set_header_cstr(resp_h, "Access-Control-Expose-Headers",
                                            l->s4.data, l->s4.len);
                }
                if (l->bool_param && !sg_resp_has_header_cstr(resp_h, "Access-Control-Allow-Credentials")) {
                    sg_resp_set_header_cstr(resp_h, "Access-Control-Allow-Credentials",
                                            (const uint8_t *)"true", 4);
                }
                if (has_origin && !sg_resp_has_header_cstr(resp_h, "Vary")) {
                    sg_resp_set_header_cstr(resp_h, "Vary", (const uint8_t *)"Origin", 6);
                }
            }
            sg_buf_free(&allow_o);
            break;
        }
        case SAGADA_LAYER_SET_HEADER: {
            if (l->s1.len > 0) {
                const char *key = (const char *)l->s1.data;
                if (!l->bool_param || !sg_resp_has_header_cstr(resp_h, key)) {
                    sg_resp_set_header_cstr(resp_h, key, l->s2.data, l->s2.len);
                }
            }
            break;
        }
        case SAGADA_LAYER_COMPRESSION: {
            int64_t status = sagada_resp_status(resp_h);
            if (sagada_resp_is_upgraded(resp_h) || status < 200 || status == 204 || status == 304) {
                break;
            }
            if (sg_resp_has_header_cstr(resp_h, "Content-Encoding")) {
                break;
            }
            const uint8_t *body = NULL;
            int64_t blen = 0;
            sg_resp_get_body_raw(resp_h, &body, &blen);
            if (blen <= 0 || blen < l->i64_param) {
                break;
            }
            const uint8_t *ae = NULL;
            int64_t aelen = 0;
            if (!sg_req_get_header_raw(req_h, "accept-encoding", &ae, &aelen)) {
                break;
            }
            int enc = sg_select_encoding(ae, aelen);
            if (enc == 0) break;

            sg_buf_t comp;
            sg_buf_init(&comp);
            if (enc == 1) {
                sg_gzip_compress_buf(body, blen, &comp);
            } else {
                sg_deflate_compress_buf(body, blen, &comp);
            }
            if (comp.len > 0) {
                sg_resp_set_body_internal(resp_h, comp.data, comp.len);
                if (enc == 1) {
                    sg_resp_set_header_cstr(resp_h, "Content-Encoding", (const uint8_t *)"gzip", 4);
                } else {
                    sg_resp_set_header_cstr(resp_h, "Content-Encoding", (const uint8_t *)"deflate", 7);
                }
                const uint8_t *vary = NULL;
                int64_t vlen = 0;
                if (sg_resp_get_header_raw(resp_h, "Vary", &vary, &vlen) && vlen > 0) {
                    if (!sg_contains_token_icase(vary, vlen, "accept-encoding")) {
                        sg_buf_t nv;
                        sg_buf_init(&nv);
                        sg_buf_append(&nv, vary, vlen);
                        sg_buf_append_cstr(&nv, ", Accept-Encoding");
                        sg_resp_set_header_cstr(resp_h, "Vary", nv.data, nv.len);
                        sg_buf_free(&nv);
                    }
                } else {
                    sg_resp_set_header_cstr(resp_h, "Vary", (const uint8_t *)"Accept-Encoding", 15);
                }
            }
            sg_buf_free(&comp);
            break;
        }
        case SAGADA_LAYER_TRACE: {
            if (l->bool_param) {
                const uint8_t *path = NULL;
                int64_t plen = 0;
                sg_req_get_path_raw(req_h, &path, &plen);
                fprintf(stderr, "[sagada] %s %.*s -> %lld (%lld us)\n",
                        sg_method_name_cstr(sagada_req_method(req_h)),
                        (int)plen, (const char *)path,
                        (long long)sagada_resp_status(resp_h),
                        (long long)elapsed_us);
            }
            break;
        }
        case SAGADA_LAYER_TRACE_CONTEXT: {
            sg_w3c_apply_after(req_h, resp_h);
            break;
        }
        case SAGADA_LAYER_TRACE_JSON: {
            sg_w3c_apply_after(req_h, resp_h);
            sg_trace_emit_json(req_h, resp_h, elapsed_us, l->u64_param, l->bool_param);
            break;
        }
        default:
            break;
    }

    sg_rwlock_rdunlock(&rt->lock);
}
