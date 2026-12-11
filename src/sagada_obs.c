/* sagada_obs.c — Minimal C11 OS/Mutex Primitives for Production Observability:
 *   - Cross-platform wall-clock Unix epoch milliseconds (`sagada_unix_time_ms`)
 *   - Thread-safe ring-buffer `AccessLogSink` for structured log capture
 *   - Atomic stderr line output (`sagada_stderr_writeln`)
 *
 * W3C Trace Context Level 1, RFC 8259 JSON access log formatting, and
 * Prometheus 0.0.4 exposition live in pure Goose in observability.goose.
 */

#include "sagada_internal.h"

/* ==========================================================================
 * Wall-Clock Unix Timestamp (milliseconds) & Stderr Line Output
 * ========================================================================== */

int64_t sagada_unix_time_ms(void) {
#ifdef _WIN32
    FILETIME ft;
    ULARGE_INTEGER uli;
    GetSystemTimeAsFileTime(&ft);
    uli.LowPart  = ft.dwLowDateTime;
    uli.HighPart = ft.dwHighDateTime;
    /* FILETIME is 100ns ticks since 1601-01-01; Unix epoch offset is 11644473600s */
    uint64_t unix_100ns = uli.QuadPart - 116444736000000000ULL;
    return (int64_t)(unix_100ns / 10000ULL);
#else
    struct timespec ts;
    clock_gettime(CLOCK_REALTIME, &ts);
    return (int64_t)ts.tv_sec * 1000LL + (int64_t)(ts.tv_nsec / 1000000LL);
#endif
}

void sagada_stderr_writeln(sagada_bytes_t line) {
    if (line.data && line.len > 0) {
        fprintf(stderr, "%.*s\n", (int)line.len, (const char *)line.data);
    }
}

/* ==========================================================================
 * Thread-Safe Ring-Buffer Access Log Sink
 * ========================================================================== */

typedef struct {
    sg_mutex_t lock;
    sg_buf_t  *entries;
    int64_t    cap;
    int64_t    head;  /* index of oldest entry */
    int64_t    count; /* number of valid entries (<= cap) */
} sg_log_sink_t;

uint64_t sagada_log_sink_create(int64_t max_entries) {
    if (max_entries <= 0) max_entries = 1024;
    if (max_entries > 65536) max_entries = 65536;
    sg_log_sink_t *s = (sg_log_sink_t *)calloc(1, sizeof(sg_log_sink_t));
    if (!s) return 0;
    s->entries = (sg_buf_t *)calloc((size_t)max_entries, sizeof(sg_buf_t));
    if (!s->entries) { free(s); return 0; }
    sg_mutex_init(&s->lock);
    s->cap = max_entries;
    return (uint64_t)(uintptr_t)s;
}

void sagada_log_sink_destroy(uint64_t sink_h) {
    if (!sink_h) return;
    sg_log_sink_t *s = (sg_log_sink_t *)(uintptr_t)sink_h;
    for (int64_t i = 0; i < s->cap; i++) {
        sg_buf_free(&s->entries[i]);
    }
    free(s->entries);
    sg_mutex_destroy(&s->lock);
    free(s);
}

void sagada_log_sink_push(uint64_t sink_h, sagada_bytes_t data) {
    if (!sink_h || !data.data || data.len <= 0) return;
    sg_log_sink_t *s = (sg_log_sink_t *)(uintptr_t)sink_h;
    sg_mutex_lock(&s->lock);
    int64_t slot;
    if (s->count < s->cap) {
        slot = (s->head + s->count) % s->cap;
        s->count++;
    } else {
        slot = s->head;
        s->head = (s->head + 1) % s->cap;
    }
    sg_buf_set(&s->entries[slot], data.data, data.len);
    sg_mutex_unlock(&s->lock);
}

int64_t sagada_log_sink_count(uint64_t sink_h) {
    if (!sink_h) return 0;
    sg_log_sink_t *s = (sg_log_sink_t *)(uintptr_t)sink_h;
    sg_mutex_lock(&s->lock);
    int64_t c = s->count;
    sg_mutex_unlock(&s->lock);
    return c;
}

bool sagada_log_sink_get(uint64_t sink_h, int64_t idx, gs_rref out) {
    if (!sink_h || idx < 0) return false;
    sg_log_sink_t *s = (sg_log_sink_t *)(uintptr_t)sink_h;
    sg_buf_t tmp;
    sg_buf_init(&tmp);
    bool ok = false;
    sg_mutex_lock(&s->lock);
    if (idx < s->count) {
        int64_t slot = (s->head + idx) % s->cap;
        sg_buf_set(&tmp, s->entries[slot].data, s->entries[slot].len);
        ok = true;
    }
    sg_mutex_unlock(&s->lock);
    if (ok) sg_rref_append(out, tmp.data, tmp.len);
    sg_buf_free(&tmp);
    return ok;
}

void sagada_log_sink_clear(uint64_t sink_h) {
    if (!sink_h) return;
    sg_log_sink_t *s = (sg_log_sink_t *)(uintptr_t)sink_h;
    sg_mutex_lock(&s->lock);
    for (int64_t i = 0; i < s->cap; i++) {
        sg_buf_clear(&s->entries[i]);
    }
    s->head = 0;
    s->count = 0;
    sg_mutex_unlock(&s->lock);
}
