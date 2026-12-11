/* sagada_state.c — Thread-safe StateStore (rwlock KV, atomic counters, handle table),
 * token-bucket RateLimiter, lock-free ServerMetrics, and monotonic clock.
 */

#include "sagada_internal.h"

/* ==========================================================================
 * Monotonic Clock & Request ID Generator
 * ========================================================================== */

int64_t sagada_monotonic_ns(void) {
#ifdef _WIN32
    static LARGE_INTEGER freq = {0};
    if (freq.QuadPart == 0) QueryPerformanceFrequency(&freq);
    LARGE_INTEGER now;
    QueryPerformanceCounter(&now);
    return (int64_t)((now.QuadPart * 1000000000LL) / freq.QuadPart);
#else
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (int64_t)ts.tv_sec * 1000000000LL + (int64_t)ts.tv_nsec;
#endif
}

static _Atomic uint64_t g_req_id_seq = 0;

void sagada_next_request_id(gs_rref out) {
    uint64_t seq = atomic_fetch_add_explicit(&g_req_id_seq, 1, memory_order_relaxed) + 1;
    char buf[48];
    int n = snprintf(buf, sizeof(buf), "req-%016llx", (unsigned long long)seq);
    if (n > 0) sg_rref_append(out, buf, (int64_t)n);
}

/* ==========================================================================
 * Thread-Safe StateStore (shared across baguio worker threads)
 * ========================================================================== */

typedef struct {
    sg_buf_t key;
    int64_t  val;
} sg_state_i64_t;

typedef struct {
    sg_buf_t key;
    uint64_t handle;
} sg_state_u64_t;

typedef struct {
    sg_rwlock_t     lock;
    sg_kv_list_t    strs;
    sg_state_i64_t *i64s;
    int64_t         i64_len;
    int64_t         i64_cap;
    sg_state_u64_t *u64s;
    int64_t         u64_len;
    int64_t         u64_cap;
} sg_state_t;

uint64_t sagada_state_create(void) {
    sg_state_t *s = (sg_state_t *)calloc(1, sizeof(sg_state_t));
    if (!s) return 0;
    sg_rwlock_init(&s->lock);
    return (uint64_t)(uintptr_t)s;
}

void sagada_state_destroy(uint64_t state_h) {
    if (!state_h) return;
    sg_state_t *s = (sg_state_t *)(uintptr_t)state_h;
    sg_kv_list_free(&s->strs);
    for (int64_t i = 0; i < s->i64_len; i++) sg_buf_free(&s->i64s[i].key);
    free(s->i64s);
    for (int64_t i = 0; i < s->u64_len; i++) sg_buf_free(&s->u64s[i].key);
    free(s->u64s);
    sg_rwlock_destroy(&s->lock);
    free(s);
}

void sagada_state_set_str(uint64_t state_h, sagada_bytes_t key, sagada_bytes_t val) {
    if (!state_h) return;
    sg_state_t *s = (sg_state_t *)(uintptr_t)state_h;
    sg_rwlock_wrlock(&s->lock);
    for (int64_t i = 0; i < s->strs.len; i++) {
        if (sg_eq(s->strs.items[i].key.data, s->strs.items[i].key.len, key.data, key.len)) {
            sg_buf_set(&s->strs.items[i].val, val.data ? val.data : (const uint8_t *)"", val.len);
            sg_rwlock_wrunlock(&s->lock);
            return;
        }
    }
    sg_kv_list_push(&s->strs, key.data, key.len, val.data ? val.data : (const uint8_t *)"", val.len);
    sg_rwlock_wrunlock(&s->lock);
}

bool sagada_state_get_str(uint64_t state_h, sagada_bytes_t key, gs_rref out) {
    if (!state_h) return false;
    sg_state_t *s = (sg_state_t *)(uintptr_t)state_h;
    sg_rwlock_rdlock(&s->lock);
    for (int64_t i = 0; i < s->strs.len; i++) {
        if (sg_eq(s->strs.items[i].key.data, s->strs.items[i].key.len, key.data, key.len)) {
            sg_rref_append(out, s->strs.items[i].val.data, s->strs.items[i].val.len);
            sg_rwlock_rdunlock(&s->lock);
            return true;
        }
    }
    sg_rwlock_rdunlock(&s->lock);
    return false;
}

bool sagada_state_remove_str(uint64_t state_h, sagada_bytes_t key) {
    if (!state_h) return false;
    sg_state_t *s = (sg_state_t *)(uintptr_t)state_h;
    sg_rwlock_wrlock(&s->lock);
    for (int64_t i = 0; i < s->strs.len; i++) {
        if (sg_eq(s->strs.items[i].key.data, s->strs.items[i].key.len, key.data, key.len)) {
            sg_buf_free(&s->strs.items[i].key);
            sg_buf_free(&s->strs.items[i].val);
            if (i + 1 < s->strs.len) {
                s->strs.items[i] = s->strs.items[s->strs.len - 1];
            }
            s->strs.len--;
            sg_rwlock_wrunlock(&s->lock);
            return true;
        }
    }
    sg_rwlock_wrunlock(&s->lock);
    return false;
}

bool sagada_state_contains_str(uint64_t state_h, sagada_bytes_t key) {
    if (!state_h) return false;
    sg_state_t *s = (sg_state_t *)(uintptr_t)state_h;
    sg_rwlock_rdlock(&s->lock);
    bool found = false;
    for (int64_t i = 0; i < s->strs.len; i++) {
        if (sg_eq(s->strs.items[i].key.data, s->strs.items[i].key.len, key.data, key.len)) {
            found = true;
            break;
        }
    }
    sg_rwlock_rdunlock(&s->lock);
    return found;
}

int64_t sagada_state_str_count(uint64_t state_h) {
    if (!state_h) return 0;
    sg_state_t *s = (sg_state_t *)(uintptr_t)state_h;
    sg_rwlock_rdlock(&s->lock);
    int64_t c = s->strs.len;
    sg_rwlock_rdunlock(&s->lock);
    return c;
}

void sagada_state_str_keys(uint64_t state_h, gs_rref out) {
    if (!state_h) return;
    sg_state_t *s = (sg_state_t *)(uintptr_t)state_h;
    sg_buf_t tmp;
    sg_buf_init(&tmp);
    sg_rwlock_rdlock(&s->lock);
    for (int64_t i = 0; i < s->strs.len; i++) {
        if (i > 0) sg_buf_append_u8(&tmp, '\n');
        sg_buf_append(&tmp, s->strs.items[i].key.data, s->strs.items[i].key.len);
    }
    sg_rwlock_rdunlock(&s->lock);
    sg_rref_append(out, tmp.data, tmp.len);
    sg_buf_free(&tmp);
}

void sagada_state_set_i64(uint64_t state_h, sagada_bytes_t key, int64_t val) {
    if (!state_h) return;
    sg_state_t *s = (sg_state_t *)(uintptr_t)state_h;
    sg_rwlock_wrlock(&s->lock);
    for (int64_t i = 0; i < s->i64_len; i++) {
        if (sg_eq(s->i64s[i].key.data, s->i64s[i].key.len, key.data, key.len)) {
            s->i64s[i].val = val;
            sg_rwlock_wrunlock(&s->lock);
            return;
        }
    }
    if (s->i64_len == s->i64_cap) {
        int64_t ncap = s->i64_cap > 0 ? s->i64_cap * 2 : 8;
        sg_state_i64_t *np = (sg_state_i64_t *)realloc(s->i64s, (size_t)ncap * sizeof(sg_state_i64_t));
        if (np) { s->i64s = np; s->i64_cap = ncap; }
    }
    if (s->i64_len < s->i64_cap) {
        sg_state_i64_t *it = &s->i64s[s->i64_len++];
        sg_buf_init(&it->key);
        sg_buf_set(&it->key, key.data, key.len);
        it->val = val;
    }
    sg_rwlock_wrunlock(&s->lock);
}

bool sagada_state_get_i64(uint64_t state_h, sagada_bytes_t key, int64_t *val_out) {
    if (!state_h || !val_out) return false;
    sg_state_t *s = (sg_state_t *)(uintptr_t)state_h;
    sg_rwlock_rdlock(&s->lock);
    for (int64_t i = 0; i < s->i64_len; i++) {
        if (sg_eq(s->i64s[i].key.data, s->i64s[i].key.len, key.data, key.len)) {
            *val_out = s->i64s[i].val;
            sg_rwlock_rdunlock(&s->lock);
            return true;
        }
    }
    sg_rwlock_rdunlock(&s->lock);
    return false;
}

int64_t sagada_state_incr(uint64_t state_h, sagada_bytes_t key, int64_t delta) {
    if (!state_h) return 0;
    sg_state_t *s = (sg_state_t *)(uintptr_t)state_h;
    sg_rwlock_wrlock(&s->lock);
    for (int64_t i = 0; i < s->i64_len; i++) {
        if (sg_eq(s->i64s[i].key.data, s->i64s[i].key.len, key.data, key.len)) {
            s->i64s[i].val += delta;
            int64_t res = s->i64s[i].val;
            sg_rwlock_wrunlock(&s->lock);
            return res;
        }
    }
    if (s->i64_len == s->i64_cap) {
        int64_t ncap = s->i64_cap > 0 ? s->i64_cap * 2 : 8;
        sg_state_i64_t *np = (sg_state_i64_t *)realloc(s->i64s, (size_t)ncap * sizeof(sg_state_i64_t));
        if (np) { s->i64s = np; s->i64_cap = ncap; }
    }
    if (s->i64_len < s->i64_cap) {
        sg_state_i64_t *it = &s->i64s[s->i64_len++];
        sg_buf_init(&it->key);
        sg_buf_set(&it->key, key.data, key.len);
        it->val = delta;
    }
    sg_rwlock_wrunlock(&s->lock);
    return delta;
}

void sagada_state_set_handle(uint64_t state_h, sagada_bytes_t key, uint64_t handle) {
    if (!state_h) return;
    sg_state_t *s = (sg_state_t *)(uintptr_t)state_h;
    sg_rwlock_wrlock(&s->lock);
    for (int64_t i = 0; i < s->u64_len; i++) {
        if (sg_eq(s->u64s[i].key.data, s->u64s[i].key.len, key.data, key.len)) {
            s->u64s[i].handle = handle;
            sg_rwlock_wrunlock(&s->lock);
            return;
        }
    }
    if (s->u64_len == s->u64_cap) {
        int64_t ncap = s->u64_cap > 0 ? s->u64_cap * 2 : 8;
        sg_state_u64_t *np = (sg_state_u64_t *)realloc(s->u64s, (size_t)ncap * sizeof(sg_state_u64_t));
        if (np) { s->u64s = np; s->u64_cap = ncap; }
    }
    if (s->u64_len < s->u64_cap) {
        sg_state_u64_t *it = &s->u64s[s->u64_len++];
        sg_buf_init(&it->key);
        sg_buf_set(&it->key, key.data, key.len);
        it->handle = handle;
    }
    sg_rwlock_wrunlock(&s->lock);
}

bool sagada_state_get_handle(uint64_t state_h, sagada_bytes_t key, uint64_t *handle_out) {
    if (!state_h || !handle_out) return false;
    sg_state_t *s = (sg_state_t *)(uintptr_t)state_h;
    sg_rwlock_rdlock(&s->lock);
    for (int64_t i = 0; i < s->u64_len; i++) {
        if (sg_eq(s->u64s[i].key.data, s->u64s[i].key.len, key.data, key.len)) {
            *handle_out = s->u64s[i].handle;
            sg_rwlock_rdunlock(&s->lock);
            return true;
        }
    }
    sg_rwlock_rdunlock(&s->lock);
    return false;
}

/* ==========================================================================
 * Token-Bucket RateLimiter
 * ========================================================================== */

typedef struct {
    sg_mutex_t lock;
    double     capacity;
    double     tokens;
    double     refill_per_sec;
    int64_t    last_ns;
} sg_limiter_t;

uint64_t sagada_limiter_create(int64_t capacity, int64_t refill_per_sec) {
    sg_limiter_t *l = (sg_limiter_t *)calloc(1, sizeof(sg_limiter_t));
    if (!l) return 0;
    sg_mutex_init(&l->lock);
    l->capacity       = capacity > 0 ? (double)capacity : 1.0;
    l->tokens         = l->capacity;
    l->refill_per_sec = refill_per_sec >= 0 ? (double)refill_per_sec : 0.0;
    l->last_ns        = sagada_monotonic_ns();
    return (uint64_t)(uintptr_t)l;
}

void sagada_limiter_destroy(uint64_t lim_h) {
    if (!lim_h) return;
    sg_limiter_t *l = (sg_limiter_t *)(uintptr_t)lim_h;
    sg_mutex_destroy(&l->lock);
    free(l);
}

bool sagada_limiter_try_acquire(uint64_t lim_h, int64_t tokens) {
    if (!lim_h) return true;
    sg_limiter_t *l = (sg_limiter_t *)(uintptr_t)lim_h;
    double need = tokens > 0 ? (double)tokens : 1.0;
    sg_mutex_lock(&l->lock);
    int64_t now = sagada_monotonic_ns();
    if (now > l->last_ns && l->refill_per_sec > 0.0) {
        double dt = (double)(now - l->last_ns) / 1000000000.0;
        l->tokens += dt * l->refill_per_sec;
        if (l->tokens > l->capacity) l->tokens = l->capacity;
        l->last_ns = now;
    }
    bool ok = false;
    if (l->tokens >= need) {
        l->tokens -= need;
        ok = true;
    }
    sg_mutex_unlock(&l->lock);
    return ok;
}

int64_t sagada_limiter_retry_after_secs(uint64_t lim_h) {
    if (!lim_h) return 1;
    sg_limiter_t *l = (sg_limiter_t *)(uintptr_t)lim_h;
    sg_mutex_lock(&l->lock);
    double r = l->refill_per_sec;
    sg_mutex_unlock(&l->lock);
    if (r <= 0.0) return 60;
    int64_t secs = (int64_t)(1.0 / r);
    return secs > 0 ? secs : 1;
}

/* ==========================================================================
 * Lock-Free ServerMetrics
 * ========================================================================== */

#define SG_LAT_BUCKETS 11

static const int64_t sg_lat_bounds_us[SG_LAT_BUCKETS] = {
    100, 500, 1000, 2500, 5000, 10000, 25000, 50000, 100000, 250000, 1000000
};

typedef struct {
    _Atomic int64_t total_requests;
    _Atomic int64_t active_conns;
    _Atomic int64_t total_conns;
    _Atomic int64_t status_2xx;
    _Atomic int64_t status_3xx;
    _Atomic int64_t status_4xx;
    _Atomic int64_t status_5xx;
    _Atomic int64_t bytes_in;
    _Atomic int64_t bytes_out;
    _Atomic int64_t ws_upgrades;
    _Atomic int64_t sse_streams;
    _Atomic int64_t timeouts;
    _Atomic int64_t rate_limited;
    _Atomic int64_t body_limit;
    _Atomic int64_t http1_requests;
    _Atomic int64_t http2_requests;
    _Atomic int64_t http3_requests;
    _Atomic int64_t wt_sessions;
    _Atomic int64_t wt_datagrams_in;
    _Atomic int64_t wt_datagrams_out;
    _Atomic int64_t rufh_created;
    _Atomic int64_t rufh_completed;
    _Atomic int64_t rufh_resumed;
    _Atomic int64_t latency_count;
    _Atomic int64_t latency_sum_us;
    _Atomic int64_t latency_buckets[SG_LAT_BUCKETS];
} sg_metrics_t;

uint64_t sagada_metrics_create(void) {
    sg_metrics_t *m = (sg_metrics_t *)calloc(1, sizeof(sg_metrics_t));
    return (uint64_t)(uintptr_t)m;
}

void sagada_metrics_destroy(uint64_t m_h) {
    if (m_h) free((void *)(uintptr_t)m_h);
}

void sagada_metrics_on_conn_open(uint64_t m_h) {
    if (!m_h) return;
    sg_metrics_t *m = (sg_metrics_t *)(uintptr_t)m_h;
    atomic_fetch_add_explicit(&m->active_conns, 1, memory_order_relaxed);
    atomic_fetch_add_explicit(&m->total_conns, 1, memory_order_relaxed);
}

void sagada_metrics_on_conn_close(uint64_t m_h) {
    if (!m_h) return;
    sg_metrics_t *m = (sg_metrics_t *)(uintptr_t)m_h;
    atomic_fetch_sub_explicit(&m->active_conns, 1, memory_order_relaxed);
}

void sagada_metrics_on_request(uint64_t m_h, int64_t status, int64_t bytes_in, int64_t bytes_out) {
    if (!m_h) return;
    sg_metrics_t *m = (sg_metrics_t *)(uintptr_t)m_h;
    atomic_fetch_add_explicit(&m->total_requests, 1, memory_order_relaxed);
    if (status >= 200 && status < 300)      atomic_fetch_add_explicit(&m->status_2xx, 1, memory_order_relaxed);
    else if (status >= 300 && status < 400) atomic_fetch_add_explicit(&m->status_3xx, 1, memory_order_relaxed);
    else if (status >= 400 && status < 500) atomic_fetch_add_explicit(&m->status_4xx, 1, memory_order_relaxed);
    else if (status >= 500)                 atomic_fetch_add_explicit(&m->status_5xx, 1, memory_order_relaxed);
    if (bytes_in > 0)  atomic_fetch_add_explicit(&m->bytes_in, bytes_in, memory_order_relaxed);
    if (bytes_out > 0) atomic_fetch_add_explicit(&m->bytes_out, bytes_out, memory_order_relaxed);
}

void sagada_metrics_on_ws_upgrade(uint64_t m_h) {
    if (m_h) atomic_fetch_add_explicit(&((sg_metrics_t *)(uintptr_t)m_h)->ws_upgrades, 1, memory_order_relaxed);
}
void sagada_metrics_on_sse_start(uint64_t m_h) {
    if (m_h) atomic_fetch_add_explicit(&((sg_metrics_t *)(uintptr_t)m_h)->sse_streams, 1, memory_order_relaxed);
}
void sagada_metrics_on_timeout(uint64_t m_h) {
    if (m_h) atomic_fetch_add_explicit(&((sg_metrics_t *)(uintptr_t)m_h)->timeouts, 1, memory_order_relaxed);
}
void sagada_metrics_on_rate_limited(uint64_t m_h) {
    if (m_h) atomic_fetch_add_explicit(&((sg_metrics_t *)(uintptr_t)m_h)->rate_limited, 1, memory_order_relaxed);
}
void sagada_metrics_on_body_limit(uint64_t m_h) {
    if (m_h) atomic_fetch_add_explicit(&((sg_metrics_t *)(uintptr_t)m_h)->body_limit, 1, memory_order_relaxed);
}

int64_t sagada_metrics_total_requests(uint64_t m_h) {
    return m_h ? atomic_load_explicit(&((sg_metrics_t *)(uintptr_t)m_h)->total_requests, memory_order_relaxed) : 0;
}
int64_t sagada_metrics_active_conns(uint64_t m_h) {
    return m_h ? atomic_load_explicit(&((sg_metrics_t *)(uintptr_t)m_h)->active_conns, memory_order_relaxed) : 0;
}
int64_t sagada_metrics_total_conns(uint64_t m_h) {
    return m_h ? atomic_load_explicit(&((sg_metrics_t *)(uintptr_t)m_h)->total_conns, memory_order_relaxed) : 0;
}
int64_t sagada_metrics_status_2xx(uint64_t m_h) {
    return m_h ? atomic_load_explicit(&((sg_metrics_t *)(uintptr_t)m_h)->status_2xx, memory_order_relaxed) : 0;
}
int64_t sagada_metrics_status_3xx(uint64_t m_h) {
    return m_h ? atomic_load_explicit(&((sg_metrics_t *)(uintptr_t)m_h)->status_3xx, memory_order_relaxed) : 0;
}
int64_t sagada_metrics_status_4xx(uint64_t m_h) {
    return m_h ? atomic_load_explicit(&((sg_metrics_t *)(uintptr_t)m_h)->status_4xx, memory_order_relaxed) : 0;
}
int64_t sagada_metrics_status_5xx(uint64_t m_h) {
    return m_h ? atomic_load_explicit(&((sg_metrics_t *)(uintptr_t)m_h)->status_5xx, memory_order_relaxed) : 0;
}
int64_t sagada_metrics_bytes_in(uint64_t m_h) {
    return m_h ? atomic_load_explicit(&((sg_metrics_t *)(uintptr_t)m_h)->bytes_in, memory_order_relaxed) : 0;
}
int64_t sagada_metrics_bytes_out(uint64_t m_h) {
    return m_h ? atomic_load_explicit(&((sg_metrics_t *)(uintptr_t)m_h)->bytes_out, memory_order_relaxed) : 0;
}
int64_t sagada_metrics_ws_upgrades(uint64_t m_h) {
    return m_h ? atomic_load_explicit(&((sg_metrics_t *)(uintptr_t)m_h)->ws_upgrades, memory_order_relaxed) : 0;
}
int64_t sagada_metrics_sse_streams(uint64_t m_h) {
    return m_h ? atomic_load_explicit(&((sg_metrics_t *)(uintptr_t)m_h)->sse_streams, memory_order_relaxed) : 0;
}
int64_t sagada_metrics_timeouts(uint64_t m_h) {
    return m_h ? atomic_load_explicit(&((sg_metrics_t *)(uintptr_t)m_h)->timeouts, memory_order_relaxed) : 0;
}
int64_t sagada_metrics_rate_limited(uint64_t m_h) {
    return m_h ? atomic_load_explicit(&((sg_metrics_t *)(uintptr_t)m_h)->rate_limited, memory_order_relaxed) : 0;
}

void sagada_metrics_observe_duration_us(uint64_t m_h, int64_t duration_us) {
    if (!m_h) return;
    sg_metrics_t *m = (sg_metrics_t *)(uintptr_t)m_h;
    if (duration_us < 0) duration_us = 0;
    atomic_fetch_add_explicit(&m->latency_count, 1, memory_order_relaxed);
    atomic_fetch_add_explicit(&m->latency_sum_us, duration_us, memory_order_relaxed);
    for (int i = 0; i < SG_LAT_BUCKETS; i++) {
        if (duration_us <= sg_lat_bounds_us[i]) {
            atomic_fetch_add_explicit(&m->latency_buckets[i], 1, memory_order_relaxed);
        }
    }
}

void sagada_metrics_on_request_proto(uint64_t m_h, int64_t proto_ver, int64_t status,
                                     int64_t bytes_in, int64_t bytes_out, int64_t duration_us) {
    if (!m_h) return;
    sagada_metrics_on_request(m_h, status, bytes_in, bytes_out);
    sg_metrics_t *m = (sg_metrics_t *)(uintptr_t)m_h;
    if (proto_ver == 3)      atomic_fetch_add_explicit(&m->http3_requests, 1, memory_order_relaxed);
    else if (proto_ver == 2) atomic_fetch_add_explicit(&m->http2_requests, 1, memory_order_relaxed);
    else                     atomic_fetch_add_explicit(&m->http1_requests, 1, memory_order_relaxed);
    if (duration_us >= 0) {
        sagada_metrics_observe_duration_us(m_h, duration_us);
    }
}

void sagada_metrics_on_wt_session(uint64_t m_h) {
    if (m_h) atomic_fetch_add_explicit(&((sg_metrics_t *)(uintptr_t)m_h)->wt_sessions, 1, memory_order_relaxed);
}

void sagada_metrics_on_wt_datagram(uint64_t m_h, bool is_tx) {
    if (!m_h) return;
    sg_metrics_t *m = (sg_metrics_t *)(uintptr_t)m_h;
    if (is_tx) atomic_fetch_add_explicit(&m->wt_datagrams_out, 1, memory_order_relaxed);
    else       atomic_fetch_add_explicit(&m->wt_datagrams_in, 1, memory_order_relaxed);
}

void sagada_metrics_on_rufh_event(uint64_t m_h, int64_t kind) {
    if (!m_h) return;
    sg_metrics_t *m = (sg_metrics_t *)(uintptr_t)m_h;
    if (kind == 1)      atomic_fetch_add_explicit(&m->rufh_created, 1, memory_order_relaxed);
    else if (kind == 2) atomic_fetch_add_explicit(&m->rufh_completed, 1, memory_order_relaxed);
    else if (kind == 3) atomic_fetch_add_explicit(&m->rufh_resumed, 1, memory_order_relaxed);
}

int64_t sagada_metrics_body_limit(uint64_t m_h) {
    return m_h ? atomic_load_explicit(&((sg_metrics_t *)(uintptr_t)m_h)->body_limit, memory_order_relaxed) : 0;
}
int64_t sagada_metrics_http1_requests(uint64_t m_h) {
    return m_h ? atomic_load_explicit(&((sg_metrics_t *)(uintptr_t)m_h)->http1_requests, memory_order_relaxed) : 0;
}
int64_t sagada_metrics_http2_requests(uint64_t m_h) {
    return m_h ? atomic_load_explicit(&((sg_metrics_t *)(uintptr_t)m_h)->http2_requests, memory_order_relaxed) : 0;
}
int64_t sagada_metrics_http3_requests(uint64_t m_h) {
    return m_h ? atomic_load_explicit(&((sg_metrics_t *)(uintptr_t)m_h)->http3_requests, memory_order_relaxed) : 0;
}
int64_t sagada_metrics_wt_sessions(uint64_t m_h) {
    return m_h ? atomic_load_explicit(&((sg_metrics_t *)(uintptr_t)m_h)->wt_sessions, memory_order_relaxed) : 0;
}
int64_t sagada_metrics_wt_datagrams_in(uint64_t m_h) {
    return m_h ? atomic_load_explicit(&((sg_metrics_t *)(uintptr_t)m_h)->wt_datagrams_in, memory_order_relaxed) : 0;
}
int64_t sagada_metrics_wt_datagrams_out(uint64_t m_h) {
    return m_h ? atomic_load_explicit(&((sg_metrics_t *)(uintptr_t)m_h)->wt_datagrams_out, memory_order_relaxed) : 0;
}
int64_t sagada_metrics_rufh_created(uint64_t m_h) {
    return m_h ? atomic_load_explicit(&((sg_metrics_t *)(uintptr_t)m_h)->rufh_created, memory_order_relaxed) : 0;
}
int64_t sagada_metrics_rufh_completed(uint64_t m_h) {
    return m_h ? atomic_load_explicit(&((sg_metrics_t *)(uintptr_t)m_h)->rufh_completed, memory_order_relaxed) : 0;
}
int64_t sagada_metrics_rufh_resumed(uint64_t m_h) {
    return m_h ? atomic_load_explicit(&((sg_metrics_t *)(uintptr_t)m_h)->rufh_resumed, memory_order_relaxed) : 0;
}
int64_t sagada_metrics_latency_count(uint64_t m_h) {
    return m_h ? atomic_load_explicit(&((sg_metrics_t *)(uintptr_t)m_h)->latency_count, memory_order_relaxed) : 0;
}
int64_t sagada_metrics_latency_sum_us(uint64_t m_h) {
    return m_h ? atomic_load_explicit(&((sg_metrics_t *)(uintptr_t)m_h)->latency_sum_us, memory_order_relaxed) : 0;
}
int64_t sagada_metrics_latency_bucket(uint64_t m_h, int64_t idx) {
    if (!m_h || idx < 0 || idx >= SG_LAT_BUCKETS) return 0;
    return atomic_load_explicit(&((sg_metrics_t *)(uintptr_t)m_h)->latency_buckets[idx], memory_order_relaxed);
}

/* ==========================================================================
 * Generic Cross-Yield Byte-Buffer & Scalar Bag (for Goose state machines)
 * ========================================================================== */

typedef struct {
    sg_buf_t *bufs;
    int64_t  *offs;
    int64_t   num_bufs;
    int64_t  *ints;
    int64_t   num_ints;
} sg_bufbag_t;

static void sg_bufbag_compact(sg_bufbag_t *bag, int64_t idx) {
    int64_t off = bag->offs[idx];
    if (off <= 0) return;
    sg_buf_t *b = &bag->bufs[idx];
    if (off >= b->len) {
        sg_buf_clear(b);
    } else {
        int64_t rem = b->len - off;
        memmove(b->data, b->data + off, (size_t)rem);
        b->len = rem;
        b->data[rem] = 0;
    }
    bag->offs[idx] = 0;
}

uint64_t sagada_bufbag_create(int64_t num_bufs, int64_t num_ints) {
    if (num_bufs < 0 || num_bufs > 64 || num_ints < 0 || num_ints > 64) return 0;
    sg_bufbag_t *bag = (sg_bufbag_t *)calloc(1, sizeof(sg_bufbag_t));
    if (!bag) return 0;
    if (num_bufs > 0) {
        bag->bufs = (sg_buf_t *)calloc((size_t)num_bufs, sizeof(sg_buf_t));
        bag->offs = (int64_t *)calloc((size_t)num_bufs, sizeof(int64_t));
        if (!bag->bufs || !bag->offs) {
            free(bag->bufs);
            free(bag->offs);
            free(bag);
            return 0;
        }
        bag->num_bufs = num_bufs;
    }
    if (num_ints > 0) {
        bag->ints = (int64_t *)calloc((size_t)num_ints, sizeof(int64_t));
        if (!bag->ints) {
            free(bag->bufs);
            free(bag->offs);
            free(bag);
            return 0;
        }
        bag->num_ints = num_ints;
    }
    return (uint64_t)(uintptr_t)bag;
}

void sagada_bufbag_destroy(uint64_t bag_h) {
    if (!bag_h) return;
    sg_bufbag_t *bag = (sg_bufbag_t *)(uintptr_t)bag_h;
    for (int64_t i = 0; i < bag->num_bufs; i++) sg_buf_free(&bag->bufs[i]);
    free(bag->bufs);
    free(bag->offs);
    free(bag->ints);
    free(bag);
}

void sagada_bufbag_clear(uint64_t bag_h, int64_t idx) {
    if (!bag_h) return;
    sg_bufbag_t *bag = (sg_bufbag_t *)(uintptr_t)bag_h;
    if (idx < 0 || idx >= bag->num_bufs) return;
    sg_buf_clear(&bag->bufs[idx]);
    bag->offs[idx] = 0;
}

int64_t sagada_bufbag_len(uint64_t bag_h, int64_t idx) {
    if (!bag_h) return 0;
    sg_bufbag_t *bag = (sg_bufbag_t *)(uintptr_t)bag_h;
    if (idx < 0 || idx >= bag->num_bufs) return 0;
    int64_t avail = bag->bufs[idx].len - bag->offs[idx];
    return avail > 0 ? avail : 0;
}

bool sagada_bufbag_append(uint64_t bag_h, int64_t idx, sagada_bytes_t data) {
    if (!bag_h) return false;
    sg_bufbag_t *bag = (sg_bufbag_t *)(uintptr_t)bag_h;
    if (idx < 0 || idx >= bag->num_bufs) return false;
    if (data.len <= 0) return true;
    if (!data.data) return false;
    sg_buf_t *b = &bag->bufs[idx];
    if (bag->offs[idx] > 0 && (bag->offs[idx] >= b->len || b->cap <= b->len || data.len > b->cap - b->len - 1)) {
        sg_bufbag_compact(bag, idx);
    }
    return sg_buf_append(b, data.data, data.len);
}

bool sagada_bufbag_set(uint64_t bag_h, int64_t idx, sagada_bytes_t data) {
    if (!bag_h) return false;
    sg_bufbag_t *bag = (sg_bufbag_t *)(uintptr_t)bag_h;
    if (idx < 0 || idx >= bag->num_bufs) return false;
    bag->offs[idx] = 0;
    return sg_buf_set(&bag->bufs[idx], data.data, data.len);
}

void sagada_bufbag_consume(uint64_t bag_h, int64_t idx, int64_t n) {
    if (!bag_h || n <= 0) return;
    sg_bufbag_t *bag = (sg_bufbag_t *)(uintptr_t)bag_h;
    if (idx < 0 || idx >= bag->num_bufs) return;
    sg_buf_t *b = &bag->bufs[idx];
    int64_t avail = b->len - bag->offs[idx];
    if (n >= avail) {
        sg_buf_clear(b);
        bag->offs[idx] = 0;
    } else {
        bag->offs[idx] += n;
        if (bag->offs[idx] >= 65536 && bag->offs[idx] * 2 >= b->cap) {
            sg_bufbag_compact(bag, idx);
        }
    }
}

void sagada_bufbag_read(uint64_t bag_h, int64_t idx, gs_rref out) {
    if (!bag_h) return;
    sg_bufbag_t *bag = (sg_bufbag_t *)(uintptr_t)bag_h;
    if (idx < 0 || idx >= bag->num_bufs) return;
    sg_buf_t *b = &bag->bufs[idx];
    int64_t off = bag->offs[idx];
    if (off < b->len) {
        sg_rref_append(out, b->data + off, b->len - off);
    }
}

int64_t sagada_bufbag_peek_byte(uint64_t bag_h, int64_t idx, int64_t rel_off) {
    if (!bag_h || rel_off < 0) return -1;
    sg_bufbag_t *bag = (sg_bufbag_t *)(uintptr_t)bag_h;
    if (idx < 0 || idx >= bag->num_bufs) return -1;
    sg_buf_t *b = &bag->bufs[idx];
    int64_t avail = b->len - bag->offs[idx];
    if (rel_off >= avail) return -1;
    return (int64_t)b->data[bag->offs[idx] + rel_off];
}

bool sagada_bufbag_read_range(uint64_t bag_h, int64_t idx, int64_t rel_off, int64_t len, gs_rref out) {
    if (!bag_h || rel_off < 0 || len < 0) return false;
    sg_bufbag_t *bag = (sg_bufbag_t *)(uintptr_t)bag_h;
    if (idx < 0 || idx >= bag->num_bufs) return false;
    sg_buf_t *b = &bag->bufs[idx];
    int64_t avail = b->len - bag->offs[idx];
    if (rel_off > avail || len > avail - rel_off) return false;
    if (len > 0) {
        sg_rref_append(out, b->data + bag->offs[idx] + rel_off, len);
    }
    return true;
}

int64_t sagada_bufbag_get_i64(uint64_t bag_h, int64_t idx) {
    if (!bag_h) return 0;
    sg_bufbag_t *bag = (sg_bufbag_t *)(uintptr_t)bag_h;
    if (idx < 0 || idx >= bag->num_ints) return 0;
    return bag->ints[idx];
}

void sagada_bufbag_set_i64(uint64_t bag_h, int64_t idx, int64_t val) {
    if (!bag_h) return;
    sg_bufbag_t *bag = (sg_bufbag_t *)(uintptr_t)bag_h;
    if (idx < 0 || idx >= bag->num_ints) return;
    bag->ints[idx] = val;
}
