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

void sg_next_request_id_buf(sg_buf_t *out) {
    uint64_t seq = atomic_fetch_add_explicit(&g_req_id_seq, 1, memory_order_relaxed) + 1;
    char buf[48];
    int n = snprintf(buf, sizeof(buf), "req-%016llx", (unsigned long long)seq);
    if (n > 0) sg_buf_set(out, buf, (int64_t)n);
}

void sagada_next_request_id(gs_rref out) {
    sg_buf_t b;
    sg_buf_init(&b);
    sg_next_request_id_buf(&b);
    sg_rref_append(out, b.data, b.len);
    sg_buf_free(&b);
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

static const char *sg_lat_labels_sec[SG_LAT_BUCKETS] = {
    "0.0001", "0.0005", "0.001", "0.0025", "0.005",
    "0.01", "0.025", "0.05", "0.1", "0.25", "1"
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

static void sg_prom_append_line(sg_buf_t *b, const char *metric, const char *labels, int64_t val) {
    char tmp[128];
    sg_buf_append_cstr(b, metric);
    if (labels && labels[0]) {
        sg_buf_append_u8(b, '{');
        sg_buf_append_cstr(b, labels);
        sg_buf_append_u8(b, '}');
    }
    int n = snprintf(tmp, sizeof(tmp), " %lld\n", (long long)val);
    if (n > 0) sg_buf_append(b, tmp, (int64_t)n);
}

void sagada_metrics_render_prometheus(uint64_t m_h, gs_rref out) {
    sg_buf_t b;
    sg_buf_init(&b);

    int64_t tot_req  = sagada_metrics_total_requests(m_h);
    int64_t act_conn = sagada_metrics_active_conns(m_h);
    int64_t tot_conn = sagada_metrics_total_conns(m_h);
    int64_t s2xx     = sagada_metrics_status_2xx(m_h);
    int64_t s3xx     = sagada_metrics_status_3xx(m_h);
    int64_t s4xx     = sagada_metrics_status_4xx(m_h);
    int64_t s5xx     = sagada_metrics_status_5xx(m_h);
    int64_t bin      = sagada_metrics_bytes_in(m_h);
    int64_t bout     = sagada_metrics_bytes_out(m_h);
    int64_t ws       = sagada_metrics_ws_upgrades(m_h);
    int64_t sse      = sagada_metrics_sse_streams(m_h);
    int64_t tmo      = sagada_metrics_timeouts(m_h);
    int64_t rl       = sagada_metrics_rate_limited(m_h);
    int64_t bl       = sagada_metrics_body_limit(m_h);
    int64_t h1       = sagada_metrics_http1_requests(m_h);
    int64_t h2       = sagada_metrics_http2_requests(m_h);
    int64_t h3       = sagada_metrics_http3_requests(m_h);
    int64_t wts      = sagada_metrics_wt_sessions(m_h);
    int64_t wtd_in   = sagada_metrics_wt_datagrams_in(m_h);
    int64_t wtd_out  = sagada_metrics_wt_datagrams_out(m_h);
    int64_t r_cr     = sagada_metrics_rufh_created(m_h);
    int64_t r_co     = sagada_metrics_rufh_completed(m_h);
    int64_t r_re     = sagada_metrics_rufh_resumed(m_h);
    int64_t l_cnt    = sagada_metrics_latency_count(m_h);
    int64_t l_sum_us = sagada_metrics_latency_sum_us(m_h);

    sg_buf_append_cstr(&b, "# HELP sagada_http_requests_total Total HTTP requests processed.\n");
    sg_buf_append_cstr(&b, "# TYPE sagada_http_requests_total counter\n");
    sg_prom_append_line(&b, "sagada_http_requests_total", NULL, tot_req);

    sg_buf_append_cstr(&b, "# HELP sagada_http_requests_by_protocol_total HTTP requests partitioned by protocol version.\n");
    sg_buf_append_cstr(&b, "# TYPE sagada_http_requests_by_protocol_total counter\n");
    sg_prom_append_line(&b, "sagada_http_requests_by_protocol_total", "protocol=\"http/1.1\"", h1);
    sg_prom_append_line(&b, "sagada_http_requests_by_protocol_total", "protocol=\"http/2\"", h2);
    sg_prom_append_line(&b, "sagada_http_requests_by_protocol_total", "protocol=\"http/3\"", h3);

    sg_buf_append_cstr(&b, "# HELP sagada_http_responses_total HTTP responses by status class.\n");
    sg_buf_append_cstr(&b, "# TYPE sagada_http_responses_total counter\n");
    sg_prom_append_line(&b, "sagada_http_responses_total", "class=\"2xx\"", s2xx);
    sg_prom_append_line(&b, "sagada_http_responses_total", "class=\"3xx\"", s3xx);
    sg_prom_append_line(&b, "sagada_http_responses_total", "class=\"4xx\"", s4xx);
    sg_prom_append_line(&b, "sagada_http_responses_total", "class=\"5xx\"", s5xx);

    sg_buf_append_cstr(&b, "# HELP sagada_connections_active Current active connections.\n");
    sg_buf_append_cstr(&b, "# TYPE sagada_connections_active gauge\n");
    sg_prom_append_line(&b, "sagada_connections_active", NULL, act_conn);

    sg_buf_append_cstr(&b, "# HELP sagada_connections_total Total accepted connections.\n");
    sg_buf_append_cstr(&b, "# TYPE sagada_connections_total counter\n");
    sg_prom_append_line(&b, "sagada_connections_total", NULL, tot_conn);

    sg_buf_append_cstr(&b, "# HELP sagada_bytes_total Total HTTP payload bytes transferred.\n");
    sg_buf_append_cstr(&b, "# TYPE sagada_bytes_total counter\n");
    sg_prom_append_line(&b, "sagada_bytes_total", "direction=\"in\"", bin);
    sg_prom_append_line(&b, "sagada_bytes_total", "direction=\"out\"", bout);

    sg_buf_append_cstr(&b, "# HELP sagada_websocket_upgrades_total Total WebSocket upgrades.\n");
    sg_buf_append_cstr(&b, "# TYPE sagada_websocket_upgrades_total counter\n");
    sg_prom_append_line(&b, "sagada_websocket_upgrades_total", NULL, ws);

    sg_buf_append_cstr(&b, "# HELP sagada_sse_streams_total Total SSE streams started.\n");
    sg_buf_append_cstr(&b, "# TYPE sagada_sse_streams_total counter\n");
    sg_prom_append_line(&b, "sagada_sse_streams_total", NULL, sse);

    sg_buf_append_cstr(&b, "# HELP sagada_webtransport_sessions_total Total accepted WebTransport sessions.\n");
    sg_buf_append_cstr(&b, "# TYPE sagada_webtransport_sessions_total counter\n");
    sg_prom_append_line(&b, "sagada_webtransport_sessions_total", NULL, wts);

    sg_buf_append_cstr(&b, "# HELP sagada_webtransport_datagrams_total Total WebTransport RFC 9297 datagrams.\n");
    sg_buf_append_cstr(&b, "# TYPE sagada_webtransport_datagrams_total counter\n");
    sg_prom_append_line(&b, "sagada_webtransport_datagrams_total", "direction=\"in\"", wtd_in);
    sg_prom_append_line(&b, "sagada_webtransport_datagrams_total", "direction=\"out\"", wtd_out);

    sg_buf_append_cstr(&b, "# HELP sagada_rufh_uploads_total Total RUFH resumable upload lifecycle events.\n");
    sg_buf_append_cstr(&b, "# TYPE sagada_rufh_uploads_total counter\n");
    sg_prom_append_line(&b, "sagada_rufh_uploads_total", "event=\"created\"", r_cr);
    sg_prom_append_line(&b, "sagada_rufh_uploads_total", "event=\"completed\"", r_co);
    sg_prom_append_line(&b, "sagada_rufh_uploads_total", "event=\"resumed\"", r_re);

    sg_buf_append_cstr(&b, "# HELP sagada_rejections_total Total middleware/limit rejections.\n");
    sg_buf_append_cstr(&b, "# TYPE sagada_rejections_total counter\n");
    sg_prom_append_line(&b, "sagada_rejections_total", "reason=\"timeout\"", tmo);
    sg_prom_append_line(&b, "sagada_rejections_total", "reason=\"rate_limit\"", rl);
    sg_prom_append_line(&b, "sagada_rejections_total", "reason=\"body_limit\"", bl);

    sg_buf_append_cstr(&b, "# HELP sagada_http_request_duration_seconds HTTP request duration histogram.\n");
    sg_buf_append_cstr(&b, "# TYPE sagada_http_request_duration_seconds histogram\n");
    for (int i = 0; i < SG_LAT_BUCKETS; i++) {
        char lbl[48];
        snprintf(lbl, sizeof(lbl), "le=\"%s\"", sg_lat_labels_sec[i]);
        sg_prom_append_line(&b, "sagada_http_request_duration_seconds_bucket",
                            lbl, sagada_metrics_latency_bucket(m_h, i));
    }
    sg_prom_append_line(&b, "sagada_http_request_duration_seconds_bucket", "le=\"+Inf\"", l_cnt);
    {
        char sum_line[96];
        double sum_s = (double)l_sum_us / 1000000.0;
        int n = snprintf(sum_line, sizeof(sum_line),
                         "sagada_http_request_duration_seconds_sum %.6f\n", sum_s);
        if (n > 0) sg_buf_append(&b, sum_line, (int64_t)n);
    }
    sg_prom_append_line(&b, "sagada_http_request_duration_seconds_count", NULL, l_cnt);

    sg_rref_append(out, b.data, b.len);
    sg_buf_free(&b);
}
