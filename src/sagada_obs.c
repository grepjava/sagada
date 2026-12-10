/* sagada_obs.c — Production Observability Engine:
 *   - W3C Trace Context Level 1 (`traceparent` / `tracestate`) parser,
 *     generator, and middleware propagation.
 *   - Thread-safe ring-buffer AccessLogSink for structured log capture/export.
 *   - RFC 8259 JSON-escaped structured access log formatter.
 *   - Cross-platform wall-clock Unix epoch milliseconds (`sagada_unix_time_ms`).
 */

#include "sagada_internal.h"

/* ==========================================================================
 * Wall-Clock Unix Timestamp (milliseconds)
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

/* ==========================================================================
 * W3C Trace Context Level 1 (traceparent & tracestate)
 * ========================================================================== */

static bool sg_is_lower_hex(uint8_t c) {
    return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f');
}

static bool sg_is_lower_hex_span(const uint8_t *s, int64_t n, bool *all_zero_out) {
    bool all_zero = true;
    for (int64_t i = 0; i < n; i++) {
        if (!sg_is_lower_hex(s[i])) return false;
        if (s[i] != '0') all_zero = false;
    }
    if (all_zero_out) *all_zero_out = all_zero;
    return true;
}

static void sg_gen_nonzero_hex(char *out, size_t nbytes) {
    static const char hex[] = "0123456789abcdef";
    uint8_t raw[16];
    if (nbytes > sizeof(raw)) nbytes = sizeof(raw);
    sg_random_bytes(raw, nbytes);
    bool all_zero = true;
    for (size_t i = 0; i < nbytes; i++) {
        if (raw[i] != 0) { all_zero = false; break; }
    }
    if (all_zero) raw[nbytes - 1] = 1;
    for (size_t i = 0; i < nbytes; i++) {
        out[i * 2]     = hex[(raw[i] >> 4) & 0x0f];
        out[i * 2 + 1] = hex[raw[i] & 0x0f];
    }
    out[nbytes * 2] = '\0';
}

bool sg_w3c_parse_traceparent_raw(const uint8_t *hdr, int64_t len,
                                  char trace_id_out[33],
                                  char parent_id_out[17],
                                  char flags_out[3]) {
    if (!hdr || len <= 0) return false;
    /* Trim optional leading/trailing HTTP OWS (SP / HTAB) */
    int64_t s = 0, e = len;
    while (s < e && (hdr[s] == ' ' || hdr[s] == '\t')) s++;
    while (e > s && (hdr[e - 1] == ' ' || hdr[e - 1] == '\t')) e--;
    const uint8_t *p = hdr + s;
    int64_t n = e - s;
    if (n < 55) return false;

    /* Version: 2 lowercase hex digits, cannot be "ff" */
    if (!sg_is_lower_hex(p[0]) || !sg_is_lower_hex(p[1])) return false;
    if (p[0] == 'f' && p[1] == 'f') return false;
    bool v00 = (p[0] == '0' && p[1] == '0');
    if (v00) {
        if (n != 55) return false;
    } else {
        /* Future versions (01..fe) allow trailing "-..." fields */
        if (n > 55 && p[55] != '-') return false;
    }

    if (p[2] != '-' || p[35] != '-' || p[52] != '-') return false;

    bool tid_zero = true, pid_zero = true;
    if (!sg_is_lower_hex_span(p + 3, 32, &tid_zero) || tid_zero) return false;
    if (!sg_is_lower_hex_span(p + 36, 16, &pid_zero) || pid_zero) return false;
    if (!sg_is_lower_hex(p[53]) || !sg_is_lower_hex(p[54])) return false;

    if (trace_id_out) {
        memcpy(trace_id_out, p + 3, 32);
        trace_id_out[32] = '\0';
    }
    if (parent_id_out) {
        memcpy(parent_id_out, p + 36, 16);
        parent_id_out[16] = '\0';
    }
    if (flags_out) {
        flags_out[0] = (char)p[53];
        flags_out[1] = (char)p[54];
        flags_out[2] = '\0';
    }
    return true;
}

bool sagada_w3c_parse_traceparent(sagada_bytes_t hdr,
                                  gs_rref trace_id_out,
                                  gs_rref parent_id_out,
                                  gs_rref flags_out) {
    char tid[33], pid[17], flg[3];
    if (!sg_w3c_parse_traceparent_raw(hdr.data, hdr.len, tid, pid, flg)) {
        return false;
    }
    sg_rref_append(trace_id_out, tid, 32);
    sg_rref_append(parent_id_out, pid, 16);
    sg_rref_append(flags_out, flg, 2);
    return true;
}

void sagada_w3c_generate_traceparent(gs_rref out) {
    char tid[33], sid[17], full[64];
    sg_gen_nonzero_hex(tid, 16);
    sg_gen_nonzero_hex(sid, 8);
    int n = snprintf(full, sizeof(full), "00-%s-%s-01", tid, sid);
    if (n > 0) sg_rref_append(out, full, (int64_t)n);
}

bool sagada_w3c_format_traceparent(sagada_bytes_t trace_id,
                                   sagada_bytes_t span_id,
                                   sagada_bytes_t flags,
                                   gs_rref out) {
    bool z1 = true, z2 = true;
    if (!trace_id.data || trace_id.len != 32 || !sg_is_lower_hex_span(trace_id.data, 32, &z1) || z1) {
        return false;
    }
    if (!span_id.data || span_id.len != 16 || !sg_is_lower_hex_span(span_id.data, 16, &z2) || z2) {
        return false;
    }
    if (!flags.data || flags.len != 2 || !sg_is_lower_hex(flags.data[0]) || !sg_is_lower_hex(flags.data[1])) {
        return false;
    }
    char full[64];
    int n = snprintf(full, sizeof(full), "00-%.*s-%.*s-%.*s",
                     32, (const char *)trace_id.data,
                     16, (const char *)span_id.data,
                     2,  (const char *)flags.data);
    if (n != 55) return false;
    sg_rref_append(out, full, 55);
    return true;
}

void sagada_w3c_tracestate_upsert(sagada_bytes_t existing,
                                  sagada_bytes_t vendor_key,
                                  sagada_bytes_t vendor_val,
                                  gs_rref out) {
    if (!vendor_key.data || vendor_key.len <= 0 || !vendor_val.data || vendor_val.len <= 0) {
        if (existing.data && existing.len > 0) {
            sg_rref_append(out, existing.data, existing.len);
        }
        return;
    }
    sg_buf_t b;
    sg_buf_init(&b);
    sg_buf_append(&b, vendor_key.data, vendor_key.len);
    sg_buf_append_u8(&b, '=');
    sg_buf_append(&b, vendor_val.data, vendor_val.len);

    /* Append remaining non-matching entries from existing list (up to 32 total entries per W3C) */
    if (existing.data && existing.len > 0) {
        int entries = 1;
        int64_t i = 0;
        while (i < existing.len && entries < 32) {
            while (i < existing.len && (existing.data[i] == ',' || existing.data[i] == ' ' || existing.data[i] == '\t')) {
                i++;
            }
            int64_t start = i;
            while (i < existing.len && existing.data[i] != ',') i++;
            int64_t end = i;
            while (end > start && (existing.data[end - 1] == ' ' || existing.data[end - 1] == '\t')) end--;
            if (end <= start) continue;

            int64_t eq = start;
            while (eq < end && existing.data[eq] != '=') eq++;
            if (eq == end) continue;
            int64_t klen = eq - start;
            if (sg_eq(existing.data + start, klen, vendor_key.data, vendor_key.len)) {
                continue; /* Replaced by new entry at the front */
            }
            sg_buf_append_u8(&b, ',');
            sg_buf_append(&b, existing.data + start, end - start);
            entries++;
        }
    }
    sg_rref_append(out, b.data, b.len);
    sg_buf_free(&b);
}

void sg_w3c_apply_before(uint64_t req_h) {
    if (!req_h) return;
    /* Avoid re-generating span_id if both TraceContextLayer and TraceJsonLayer are attached */
    const uint8_t *already = NULL;
    int64_t already_len = 0;
    if (sg_req_ext_get_internal(req_h, "sagada.traceparent", &already, &already_len) && already_len == 55) {
        return;
    }

    char trace_id[33];
    char parent_id[17];
    char span_id[17];
    char flags[3];
    bool has_parent = false;

    const uint8_t *hdr = NULL;
    int64_t hlen = 0;
    if (sg_req_get_header_raw(req_h, "traceparent", &hdr, &hlen) &&
        sg_w3c_parse_traceparent_raw(hdr, hlen, trace_id, parent_id, flags)) {
        has_parent = true;
    } else {
        sg_gen_nonzero_hex(trace_id, 16);
        parent_id[0] = '\0';
        flags[0] = '0';
        flags[1] = '1';
        flags[2] = '\0';
    }
    sg_gen_nonzero_hex(span_id, 8);

    char tp[64];
    int tpn = snprintf(tp, sizeof(tp), "00-%s-%s-%s", trace_id, span_id, flags);
    if (tpn == 55) {
        sg_req_ext_set_internal(req_h, (const uint8_t *)"sagada.traceparent", 18, (const uint8_t *)tp, 55);
    }
    sg_req_ext_set_internal(req_h, (const uint8_t *)"sagada.trace_id", 15, (const uint8_t *)trace_id, 32);
    sg_req_ext_set_internal(req_h, (const uint8_t *)"sagada.span_id", 14, (const uint8_t *)span_id, 16);
    sg_req_ext_set_internal(req_h, (const uint8_t *)"sagada.trace_flags", 18, (const uint8_t *)flags, 2);
    if (has_parent) {
        sg_req_ext_set_internal(req_h, (const uint8_t *)"sagada.parent_span_id", 21, (const uint8_t *)parent_id, 16);
    }

    const uint8_t *ts = NULL;
    int64_t tslen = 0;
    if (sg_req_get_header_raw(req_h, "tracestate", &ts, &tslen) && tslen > 0) {
        int64_t s = 0, e = tslen;
        while (s < e && (ts[s] == ' ' || ts[s] == '\t')) s++;
        while (e > s && (ts[e - 1] == ' ' || ts[e - 1] == '\t')) e--;
        if (e > s) {
            sg_req_ext_set_internal(req_h, (const uint8_t *)"sagada.tracestate", 17, ts + s, e - s);
        }
    }
}

void sg_w3c_apply_after(uint64_t req_h, uint64_t resp_h) {
    if (!req_h || !resp_h) return;
    const uint8_t *val = NULL;
    int64_t vlen = 0;
    if (!sg_resp_has_header_cstr(resp_h, "traceparent") &&
        sg_req_ext_get_internal(req_h, "sagada.traceparent", &val, &vlen) && vlen > 0) {
        sg_resp_set_header_cstr(resp_h, "traceparent", val, vlen);
    }
    if (!sg_resp_has_header_cstr(resp_h, "tracestate") &&
        sg_req_ext_get_internal(req_h, "sagada.tracestate", &val, &vlen) && vlen > 0) {
        sg_resp_set_header_cstr(resp_h, "tracestate", val, vlen);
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

void sg_log_sink_push_internal(uint64_t sink_h, const uint8_t *data, int64_t len) {
    if (!sink_h || !data || len <= 0) return;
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
    sg_buf_set(&s->entries[slot], data, len);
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

/* ==========================================================================
 * Structured JSON Access Log Formatter (RFC 8259)
 * ========================================================================== */

static void sg_json_append_escaped(sg_buf_t *b, const uint8_t *s, int64_t len) {
    sg_buf_append_u8(b, '"');
    if (s && len > 0) {
        for (int64_t i = 0; i < len; i++) {
            uint8_t c = s[i];
            if (c == '"')       sg_buf_append_cstr(b, "\\\"");
            else if (c == '\\') sg_buf_append_cstr(b, "\\\\");
            else if (c == '\b') sg_buf_append_cstr(b, "\\b");
            else if (c == '\f') sg_buf_append_cstr(b, "\\f");
            else if (c == '\n') sg_buf_append_cstr(b, "\\n");
            else if (c == '\r') sg_buf_append_cstr(b, "\\r");
            else if (c == '\t') sg_buf_append_cstr(b, "\\t");
            else if (c < 0x20) {
                char esc[8];
                int n = snprintf(esc, sizeof(esc), "\\u%04x", (unsigned)c);
                if (n > 0) sg_buf_append(b, esc, (int64_t)n);
            } else {
                sg_buf_append_u8(b, c);
            }
        }
    }
    sg_buf_append_u8(b, '"');
}

static void sg_json_append_kv_str(sg_buf_t *b, const char *key,
                                  const uint8_t *val, int64_t vlen, bool first) {
    if (!first) sg_buf_append_u8(b, ',');
    sg_buf_append_u8(b, '"');
    sg_buf_append_cstr(b, key);
    sg_buf_append_cstr(b, "\":");
    sg_json_append_escaped(b, val, vlen);
}

static void sg_json_append_kv_cstr(sg_buf_t *b, const char *key, const char *val, bool first) {
    const char *v = val ? val : "";
    sg_json_append_kv_str(b, key, (const uint8_t *)v, (int64_t)strlen(v), first);
}

static void sg_json_append_kv_i64(sg_buf_t *b, const char *key, int64_t val, bool first) {
    char num[32];
    int n = snprintf(num, sizeof(num), "%lld", (long long)val);
    if (!first) sg_buf_append_u8(b, ',');
    sg_buf_append_u8(b, '"');
    sg_buf_append_cstr(b, key);
    sg_buf_append_cstr(b, "\":");
    if (n > 0) sg_buf_append(b, num, (int64_t)n);
}

void sg_trace_emit_json(uint64_t req_h, uint64_t resp_h, int64_t elapsed_us,
                        uint64_t sink_h, bool emit_stderr) {
    if (!req_h || !resp_h) return;

    int64_t ts_ms  = sagada_unix_time_ms();
    int64_t status = sagada_resp_status(resp_h);
    const char *level = (status >= 500) ? "error" : (status >= 400 ? "warn" : "info");

    int64_t proto_ver = sagada_req_proto(req_h);
    const char *proto = (proto_ver == 3) ? "HTTP/3" : (proto_ver == 2 ? "HTTP/2" : "HTTP/1.1");

    const char *method = sg_method_name_cstr(sagada_req_method(req_h));
    const uint8_t *path = NULL, *mpath = NULL;
    int64_t plen = 0, mplen = 0;
    sg_req_get_path_raw(req_h, &path, &plen);
    sg_req_get_matched_path_raw(req_h, &mpath, &mplen);

    int64_t req_bytes  = sagada_req_body_len(req_h);
    int64_t resp_bytes = sagada_resp_body_len(resp_h);

    const uint8_t *req_id = NULL, *tid = NULL, *sid = NULL, *psid = NULL, *tp = NULL, *ts = NULL;
    int64_t req_id_len = 0, tid_len = 0, sid_len = 0, psid_len = 0, tp_len = 0, ts_len = 0;
    sg_req_ext_get_internal(req_h, "sagada.request_id",     &req_id, &req_id_len);
    sg_req_ext_get_internal(req_h, "sagada.trace_id",       &tid,    &tid_len);
    sg_req_ext_get_internal(req_h, "sagada.span_id",        &sid,    &sid_len);
    sg_req_ext_get_internal(req_h, "sagada.parent_span_id", &psid,   &psid_len);
    sg_req_ext_get_internal(req_h, "sagada.traceparent",    &tp,     &tp_len);
    sg_req_ext_get_internal(req_h, "sagada.tracestate",     &ts,     &ts_len);

    sg_buf_t b;
    sg_buf_init(&b);
    sg_buf_append_u8(&b, '{');
    sg_json_append_kv_i64(&b,  "ts_unix_ms",     ts_ms,      true);
    sg_json_append_kv_cstr(&b, "level",          level,      false);
    sg_json_append_kv_cstr(&b, "proto",          proto,      false);
    sg_json_append_kv_cstr(&b, "method",         method,     false);
    sg_json_append_kv_str(&b,  "path",           path,  plen, false);
    sg_json_append_kv_str(&b,  "matched_path",   mpath, mplen, false);
    sg_json_append_kv_i64(&b,  "status",         status,     false);
    sg_json_append_kv_i64(&b,  "latency_us",     elapsed_us >= 0 ? elapsed_us : 0, false);
    sg_json_append_kv_i64(&b,  "req_bytes",      req_bytes,  false);
    sg_json_append_kv_i64(&b,  "resp_bytes",     resp_bytes, false);
    if (req_id_len > 0) sg_json_append_kv_str(&b, "request_id",     req_id, req_id_len, false);
    if (tid_len > 0)    sg_json_append_kv_str(&b, "trace_id",       tid,    tid_len,    false);
    if (sid_len > 0)    sg_json_append_kv_str(&b, "span_id",        sid,    sid_len,    false);
    if (psid_len > 0)   sg_json_append_kv_str(&b, "parent_span_id", psid,   psid_len,   false);
    if (tp_len > 0)     sg_json_append_kv_str(&b, "traceparent",    tp,     tp_len,     false);
    if (ts_len > 0)     sg_json_append_kv_str(&b, "tracestate",     ts,     ts_len,     false);
    sg_buf_append_u8(&b, '}');

    if (sink_h) {
        sg_log_sink_push_internal(sink_h, b.data, b.len);
    }
    if (emit_stderr) {
        fprintf(stderr, "%.*s\n", (int)b.len, (const char *)b.data);
    }
    sg_buf_free(&b);
}
