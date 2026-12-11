/* sagada_rufh.c — Thread-safe Resumable Uploads for HTTP (RUFH) session store
 * implementing draft-ietf-httpbis-resumable-upload:
 *   - Cryptographically random unguessable upload tokens
 *   - Memory-backed or disk-backed (.part -> atomic rename .done) storage
 *   - Strict Upload-Offset validation (409 Conflict + current offset recovery)
 *   - Upload-Complete (?0 / ?1) Structured Field Boolean parsing
 *   - Upload-Length / max-size enforcement (413 Payload Too Large, 400 Bad Request)
 *   - Upload-Limit header formatting and monotonic TTL expiration + sweeping
 */

#include "sagada_internal.h"

#include <errno.h>

#ifdef _WIN32
#include <direct.h>
#define sg_mkdir(p) _mkdir(p)
#define sg_unlink(p) _unlink(p)
#else
#include <sys/stat.h>
#include <sys/types.h>
#include <unistd.h>
#define sg_mkdir(p) mkdir((p), 0755)
#define sg_unlink(p) unlink(p)
#endif

typedef struct {
    char      id[33];
    sg_buf_t  content_type;
    sg_buf_t  data;          /* used when store->base_dir.len == 0 */
    sg_buf_t  part_path;     /* <base_dir>/<id>.part */
    sg_buf_t  done_path;     /* <base_dir>/<id>.done */
    int64_t   offset;
    int64_t   declared_len;  /* -1 if unspecified */
    int64_t   created_ns;
    int64_t   updated_ns;
    bool      complete;
    bool      in_use;
} sg_rufh_session_t;

typedef struct {
    sg_mutex_t         lock;
    sg_buf_t           base_dir;
    int64_t            max_size;  /* <= 0 means unlimited */
    int64_t            ttl_ns;    /* <= 0 means no expiry */
    sg_rufh_session_t *items;
    int64_t            len;
    int64_t            cap;
} sg_rufh_store_t;

static bool sg_rufh_gen_id(char out[33]) {
    static const char hex[] = "0123456789abcdef";
    uint8_t raw[16];
    if (!sg_random_bytes(raw, sizeof(raw))) return false;
    for (int i = 0; i < 16; i++) {
        out[i * 2]     = hex[(raw[i] >> 4) & 0x0f];
        out[i * 2 + 1] = hex[raw[i] & 0x0f];
    }
    out[32] = '\0';
    return true;
}

static bool sg_rufh_is_expired(const sg_rufh_store_t *st, const sg_rufh_session_t *s, int64_t now_ns) {
    if (st->ttl_ns <= 0) return false;
    if (s->complete) return false;
    return (now_ns - s->updated_ns) >= st->ttl_ns;
}

static void sg_rufh_session_free(sg_rufh_session_t *s, bool remove_files) {
    if (remove_files) {
        if (s->part_path.len > 0) (void)sg_unlink((const char *)s->part_path.data);
        if (s->done_path.len > 0) (void)sg_unlink((const char *)s->done_path.data);
    }
    sg_buf_free(&s->content_type);
    sg_buf_free(&s->data);
    sg_buf_free(&s->part_path);
    sg_buf_free(&s->done_path);
}

static void sg_rufh_remove_at_unlocked(sg_rufh_store_t *st, int64_t idx, bool remove_files) {
    if (idx < 0 || idx >= st->len) return;
    sg_rufh_session_free(&st->items[idx], remove_files);
    if (idx < st->len - 1) {
        st->items[idx] = st->items[st->len - 1];
    }
    st->len--;
}

static int64_t sg_rufh_find_unlocked(const sg_rufh_store_t *st, const uint8_t *id, int64_t id_len) {
    if (!id || id_len != 32) return -1;
    for (int64_t i = 0; i < st->len; i++) {
        if (memcmp(st->items[i].id, id, 32) == 0) {
            return i;
        }
    }
    return -1;
}

static bool sg_rufh_write_file(const char *path, const char *mode, const uint8_t *data, int64_t len) {
    FILE *fp = fopen(path, mode);
    if (!fp) return false;
    bool ok = true;
    if (data && len > 0) {
        if (fwrite(data, 1, (size_t)len, fp) != (size_t)len) {
            ok = false;
        }
    }
    if (fflush(fp) != 0) ok = false;
    if (fclose(fp) != 0) ok = false;
    return ok;
}

static void sg_rufh_make_paths(const sg_rufh_store_t *st, const char id[33],
                               sg_buf_t *part_out, sg_buf_t *done_out) {
    sg_buf_clear(part_out);
    sg_buf_clear(done_out);
    if (st->base_dir.len <= 0) return;
    sg_buf_append(part_out, st->base_dir.data, st->base_dir.len);
    if (st->base_dir.data[st->base_dir.len - 1] != '/') {
        sg_buf_append_u8(part_out, '/');
    }
    sg_buf_append(part_out, id, 32);
    sg_buf_append(done_out, part_out->data, part_out->len);
    sg_buf_append_cstr(part_out, ".part");
    sg_buf_append_cstr(done_out, ".done");
}

uint64_t sagada_rufh_store_create(sagada_bytes_t base_dir, int64_t max_size, int64_t ttl_secs) {
    sg_rufh_store_t *st = (sg_rufh_store_t *)calloc(1, sizeof(sg_rufh_store_t));
    if (!st) return 0;
    sg_mutex_init(&st->lock);
    sg_buf_init(&st->base_dir);
    if (base_dir.data && base_dir.len > 0) {
        sg_buf_set(&st->base_dir, base_dir.data, base_dir.len);
        (void)sg_mkdir((const char *)st->base_dir.data);
    }
    st->max_size = max_size;
    st->ttl_ns   = ttl_secs > 0 ? ttl_secs * 1000000000LL : 0;
    return (uint64_t)(uintptr_t)st;
}

void sagada_rufh_store_set_ttl_ms(uint64_t store_h, int64_t ttl_ms) {
    if (!store_h) return;
    sg_rufh_store_t *st = (sg_rufh_store_t *)(uintptr_t)store_h;
    sg_mutex_lock(&st->lock);
    st->ttl_ns = ttl_ms > 0 ? ttl_ms * 1000000LL : 0;
    sg_mutex_unlock(&st->lock);
}

void sagada_rufh_store_destroy(uint64_t store_h) {
    if (!store_h) return;
    sg_rufh_store_t *st = (sg_rufh_store_t *)(uintptr_t)store_h;
    sg_mutex_lock(&st->lock);
    for (int64_t i = 0; i < st->len; i++) {
        sg_rufh_session_free(&st->items[i], false);
    }
    free(st->items);
    st->items = NULL;
    st->len = 0;
    st->cap = 0;
    sg_buf_free(&st->base_dir);
    sg_mutex_unlock(&st->lock);
    sg_mutex_destroy(&st->lock);
    free(st);
}

int64_t sagada_rufh_create(uint64_t store_h, int64_t declared_len,
                           sagada_bytes_t content_type, sagada_bytes_t initial_body,
                           bool complete, gs_rref id_out, int64_t *offset_out) {
    if (offset_out) *offset_out = 0;
    if (!store_h) return 500;

    int64_t body_len = (initial_body.data && initial_body.len > 0) ? initial_body.len : 0;
    sg_rufh_store_t *st = (sg_rufh_store_t *)(uintptr_t)store_h;
    sg_mutex_lock(&st->lock);

    if (st->max_size > 0) {
        if ((declared_len >= 0 && declared_len > st->max_size) || body_len > st->max_size) {
            sg_mutex_unlock(&st->lock);
            return 413;
        }
    }
    if (declared_len >= 0) {
        if (body_len > declared_len) {
            sg_mutex_unlock(&st->lock);
            return 400;
        }
        if (complete && body_len != declared_len) {
            sg_mutex_unlock(&st->lock);
            return 400;
        }
    }

    if (st->len == st->cap) {
        int64_t new_cap = st->cap > 0 ? st->cap * 2 : 16;
        sg_rufh_session_t *p = (sg_rufh_session_t *)realloc(
            st->items, (size_t)new_cap * sizeof(sg_rufh_session_t));
        if (!p) {
            sg_mutex_unlock(&st->lock);
            return 500;
        }
        st->items = p;
        st->cap   = new_cap;
    }

    sg_rufh_session_t *s = &st->items[st->len];
    memset(s, 0, sizeof(*s));
    if (!sg_rufh_gen_id(s->id)) {
        sg_mutex_unlock(&st->lock);
        return 500;
    }
    sg_buf_init(&s->content_type);
    sg_buf_init(&s->data);
    sg_buf_init(&s->part_path);
    sg_buf_init(&s->done_path);

    if (content_type.data && content_type.len > 0) {
        sg_buf_set(&s->content_type, content_type.data, content_type.len);
    }

    int64_t now = sagada_monotonic_ns();
    s->declared_len = declared_len;
    s->created_ns   = now;
    s->updated_ns   = now;
    s->offset       = body_len;
    s->complete     = complete;

    if (st->base_dir.len > 0) {
        sg_rufh_make_paths(st, s->id, &s->part_path, &s->done_path);
        if (!sg_rufh_write_file((const char *)s->part_path.data, "wb",
                                initial_body.data, body_len)) {
            sg_rufh_session_free(s, true);
            sg_mutex_unlock(&st->lock);
            return 500;
        }
        if (complete) {
            if (rename((const char *)s->part_path.data, (const char *)s->done_path.data) != 0) {
                sg_rufh_session_free(s, true);
                sg_mutex_unlock(&st->lock);
                return 500;
            }
        }
    } else if (body_len > 0) {
        if (!sg_buf_append(&s->data, initial_body.data, body_len)) {
            sg_rufh_session_free(s, false);
            sg_mutex_unlock(&st->lock);
            return 500;
        }
    }

    char id_copy[33];
    memcpy(id_copy, s->id, 33);
    st->len++;
    sg_mutex_unlock(&st->lock);

    sg_rref_append(id_out, id_copy, 32);
    if (offset_out) *offset_out = body_len;
    return 201;
}

bool sagada_rufh_info(uint64_t store_h, sagada_bytes_t upload_id,
                      int64_t *offset_out, int64_t *declared_len_out,
                      bool *complete_out, gs_rref path_out) {
    if (offset_out)       *offset_out       = 0;
    if (declared_len_out) *declared_len_out = -1;
    if (complete_out)     *complete_out     = false;
    if (!store_h) return false;

    sg_rufh_store_t *st = (sg_rufh_store_t *)(uintptr_t)store_h;
    sg_mutex_lock(&st->lock);
    int64_t idx = sg_rufh_find_unlocked(st, upload_id.data, upload_id.len);
    if (idx < 0) {
        sg_mutex_unlock(&st->lock);
        return false;
    }
    int64_t now = sagada_monotonic_ns();
    if (sg_rufh_is_expired(st, &st->items[idx], now)) {
        sg_rufh_remove_at_unlocked(st, idx, true);
        sg_mutex_unlock(&st->lock);
        return false;
    }
    sg_rufh_session_t *s = &st->items[idx];
    if (offset_out)       *offset_out       = s->offset;
    if (declared_len_out) *declared_len_out = s->declared_len;
    if (complete_out)     *complete_out     = s->complete;

    sg_buf_t pcopy;
    sg_buf_init(&pcopy);
    if (s->complete && s->done_path.len > 0) {
        sg_buf_set(&pcopy, s->done_path.data, s->done_path.len);
    } else if (s->part_path.len > 0) {
        sg_buf_set(&pcopy, s->part_path.data, s->part_path.len);
    }
    sg_mutex_unlock(&st->lock);

    if (pcopy.len > 0) sg_rref_append(path_out, pcopy.data, pcopy.len);
    sg_buf_free(&pcopy);
    return true;
}

int64_t sagada_rufh_append(uint64_t store_h, sagada_bytes_t upload_id,
                           int64_t req_offset, sagada_bytes_t chunk,
                           bool complete, int64_t *new_offset_out) {
    if (new_offset_out) *new_offset_out = 0;
    if (!store_h) return 500;
    if (req_offset < 0) return 400;

    int64_t clen = (chunk.data && chunk.len > 0) ? chunk.len : 0;
    sg_rufh_store_t *st = (sg_rufh_store_t *)(uintptr_t)store_h;
    sg_mutex_lock(&st->lock);

    int64_t idx = sg_rufh_find_unlocked(st, upload_id.data, upload_id.len);
    if (idx < 0) {
        sg_mutex_unlock(&st->lock);
        return 404;
    }
    int64_t now = sagada_monotonic_ns();
    if (sg_rufh_is_expired(st, &st->items[idx], now)) {
        sg_rufh_remove_at_unlocked(st, idx, true);
        sg_mutex_unlock(&st->lock);
        return 404;
    }

    sg_rufh_session_t *s = &st->items[idx];
    if (new_offset_out) *new_offset_out = s->offset;

    if (s->complete || s->in_use) {
        sg_mutex_unlock(&st->lock);
        return 409;
    }
    if (req_offset != s->offset) {
        sg_mutex_unlock(&st->lock);
        return 409;
    }

    int64_t next_off = s->offset + clen;
    if (st->max_size > 0 && next_off > st->max_size) {
        sg_mutex_unlock(&st->lock);
        return 413;
    }
    if (s->declared_len >= 0) {
        if (next_off > s->declared_len) {
            sg_mutex_unlock(&st->lock);
            return 400;
        }
        if (complete && next_off != s->declared_len) {
            sg_mutex_unlock(&st->lock);
            return 400;
        }
    }

    s->in_use = true;
    if (st->base_dir.len > 0) {
        if (clen > 0) {
            if (!sg_rufh_write_file((const char *)s->part_path.data, "ab", chunk.data, clen)) {
                s->in_use = false;
                sg_mutex_unlock(&st->lock);
                return 500;
            }
        }
        if (complete) {
            if (rename((const char *)s->part_path.data, (const char *)s->done_path.data) != 0) {
                s->in_use = false;
                sg_mutex_unlock(&st->lock);
                return 500;
            }
        }
    } else if (clen > 0) {
        if (!sg_buf_append(&s->data, chunk.data, clen)) {
            s->in_use = false;
            sg_mutex_unlock(&st->lock);
            return 500;
        }
    }

    s->offset     = next_off;
    s->updated_ns = now;
    s->complete   = complete;
    s->in_use     = false;
    if (new_offset_out) *new_offset_out = s->offset;
    sg_mutex_unlock(&st->lock);
    return complete ? 200 : 204;
}

bool sagada_rufh_cancel(uint64_t store_h, sagada_bytes_t upload_id) {
    if (!store_h) return false;
    sg_rufh_store_t *st = (sg_rufh_store_t *)(uintptr_t)store_h;
    sg_mutex_lock(&st->lock);
    int64_t idx = sg_rufh_find_unlocked(st, upload_id.data, upload_id.len);
    if (idx < 0) {
        sg_mutex_unlock(&st->lock);
        return false;
    }
    sg_rufh_remove_at_unlocked(st, idx, true);
    sg_mutex_unlock(&st->lock);
    return true;
}

bool sagada_rufh_read_data(uint64_t store_h, sagada_bytes_t upload_id, gs_rref out) {
    if (!store_h) return false;
    sg_rufh_store_t *st = (sg_rufh_store_t *)(uintptr_t)store_h;
    sg_mutex_lock(&st->lock);
    int64_t idx = sg_rufh_find_unlocked(st, upload_id.data, upload_id.len);
    if (idx < 0) {
        sg_mutex_unlock(&st->lock);
        return false;
    }
    sg_rufh_session_t *s = &st->items[idx];
    sg_buf_t copy;
    sg_buf_init(&copy);
    bool ok = true;

    if (st->base_dir.len > 0) {
        const char *p = s->complete ? (const char *)s->done_path.data
                                    : (const char *)s->part_path.data;
        FILE *fp = fopen(p, "rb");
        if (!fp) {
            ok = false;
        } else {
            uint8_t tmp[4096];
            for (;;) {
                size_t n = fread(tmp, 1, sizeof(tmp), fp);
                if (n > 0) sg_buf_append(&copy, tmp, (int64_t)n);
                if (n < sizeof(tmp)) break;
            }
            fclose(fp);
        }
    } else if (s->data.len > 0) {
        sg_buf_append(&copy, s->data.data, s->data.len);
    }
    sg_mutex_unlock(&st->lock);

    if (ok && copy.len > 0) sg_rref_append(out, copy.data, copy.len);
    sg_buf_free(&copy);
    return ok;
}

int64_t sagada_rufh_sweep_expired(uint64_t store_h) {
    if (!store_h) return 0;
    sg_rufh_store_t *st = (sg_rufh_store_t *)(uintptr_t)store_h;
    sg_mutex_lock(&st->lock);
    int64_t now = sagada_monotonic_ns();
    int64_t removed = 0;
    int64_t i = 0;
    while (i < st->len) {
        if (sg_rufh_is_expired(st, &st->items[i], now)) {
            sg_rufh_remove_at_unlocked(st, i, true);
            removed++;
        } else {
            i++;
        }
    }
    sg_mutex_unlock(&st->lock);
    return removed;
}

int64_t sagada_rufh_count(uint64_t store_h) {
    if (!store_h) return 0;
    sg_rufh_store_t *st = (sg_rufh_store_t *)(uintptr_t)store_h;
    sg_mutex_lock(&st->lock);
    int64_t c = st->len;
    sg_mutex_unlock(&st->lock);
    return c;
}

/* Parse RFC 8941 Structured Field Boolean for Upload-Complete: "?1" -> 1, "?0" -> 0, else -1 */
int64_t sagada_rufh_parse_complete(sagada_bytes_t hdr_val) {
    if (!hdr_val.data || hdr_val.len <= 0) return -1;
    int64_t s = 0, e = hdr_val.len;
    while (s < e && (hdr_val.data[s] == ' ' || hdr_val.data[s] == '\t')) s++;
    while (e > s && (hdr_val.data[e - 1] == ' ' || hdr_val.data[e - 1] == '\t')) e--;
    int64_t len = e - s;
    if (len < 2 || hdr_val.data[s] != '?') return -1;
    uint8_t v = hdr_val.data[s + 1];
    if (v != '0' && v != '1') return -1;
    if (len > 2 && hdr_val.data[s + 2] != ';') return -1;
    return (v == '1') ? 1 : 0;
}

void sagada_rufh_format_limit(uint64_t store_h, gs_rref out) {
    if (!store_h) return;
    sg_rufh_store_t *st = (sg_rufh_store_t *)(uintptr_t)store_h;
    sg_mutex_lock(&st->lock);
    int64_t max_sz  = st->max_size;
    int64_t ttl_sec = st->ttl_ns > 0 ? (st->ttl_ns / 1000000000LL) : 0;
    sg_mutex_unlock(&st->lock);

    char buf[128];
    int n = 0;
    if (max_sz > 0 && ttl_sec > 0) {
        n = snprintf(buf, sizeof(buf), "max-size=%lld, expires=%lld",
                     (long long)max_sz, (long long)ttl_sec);
    } else if (max_sz > 0) {
        n = snprintf(buf, sizeof(buf), "max-size=%lld", (long long)max_sz);
    } else if (ttl_sec > 0) {
        n = snprintf(buf, sizeof(buf), "expires=%lld", (long long)ttl_sec);
    }
    if (n > 0) sg_rref_append(out, buf, (int64_t)n);
}
