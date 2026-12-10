/* sagada_http.c — HTTP/1.1 request parser, chunked decoder, extractors
 * (query, form, cookie, multipart, extensions), and response serializer.
 */

#include "sagada_internal.h"
#include <errno.h>
#include <limits.h>
#include <math.h>

/* ==========================================================================
 * Method & Status Tables
 * ========================================================================== */

const char *sg_method_name_cstr(int64_t method) {
    switch (method) {
        case SAGADA_METHOD_GET:     return "GET";
        case SAGADA_METHOD_POST:    return "POST";
        case SAGADA_METHOD_PUT:     return "PUT";
        case SAGADA_METHOD_PATCH:   return "PATCH";
        case SAGADA_METHOD_DELETE:  return "DELETE";
        case SAGADA_METHOD_HEAD:    return "HEAD";
        case SAGADA_METHOD_OPTIONS: return "OPTIONS";
        case SAGADA_METHOD_TRACE:   return "TRACE";
        case SAGADA_METHOD_CONNECT: return "CONNECT";
        default:                    return "ANY";
    }
}

static const char *sg_status_reason_cstr(int64_t status) {
    switch (status) {
        case 100: return "Continue";
        case 101: return "Switching Protocols";
        case 104: return "Upload Resumption Supported";
        case 200: return "OK";
        case 201: return "Created";
        case 202: return "Accepted";
        case 204: return "No Content";
        case 206: return "Partial Content";
        case 301: return "Moved Permanently";
        case 302: return "Found";
        case 303: return "See Other";
        case 304: return "Not Modified";
        case 307: return "Temporary Redirect";
        case 308: return "Permanent Redirect";
        case 400: return "Bad Request";
        case 401: return "Unauthorized";
        case 403: return "Forbidden";
        case 404: return "Not Found";
        case 405: return "Method Not Allowed";
        case 406: return "Not Acceptable";
        case 408: return "Request Timeout";
        case 409: return "Conflict";
        case 410: return "Gone";
        case 411: return "Length Required";
        case 412: return "Precondition Failed";
        case 413: return "Payload Too Large";
        case 414: return "URI Too Long";
        case 415: return "Unsupported Media Type";
        case 416: return "Range Not Satisfiable";
        case 417: return "Expectation Failed";
        case 418: return "I'm a teapot";
        case 422: return "Unprocessable Entity";
        case 426: return "Upgrade Required";
        case 429: return "Too Many Requests";
        case 431: return "Request Header Fields Too Large";
        case 500: return "Internal Server Error";
        case 501: return "Not Implemented";
        case 502: return "Bad Gateway";
        case 503: return "Service Unavailable";
        case 504: return "Gateway Timeout";
        default:  return "OK";
    }
}

int64_t sagada_method_parse(sagada_bytes_t s) {
    if (sg_eq(s.data, s.len, (const uint8_t *)"GET", 3))     return SAGADA_METHOD_GET;
    if (sg_eq(s.data, s.len, (const uint8_t *)"POST", 4))    return SAGADA_METHOD_POST;
    if (sg_eq(s.data, s.len, (const uint8_t *)"PUT", 3))     return SAGADA_METHOD_PUT;
    if (sg_eq(s.data, s.len, (const uint8_t *)"PATCH", 5))   return SAGADA_METHOD_PATCH;
    if (sg_eq(s.data, s.len, (const uint8_t *)"DELETE", 6))  return SAGADA_METHOD_DELETE;
    if (sg_eq(s.data, s.len, (const uint8_t *)"HEAD", 4))    return SAGADA_METHOD_HEAD;
    if (sg_eq(s.data, s.len, (const uint8_t *)"OPTIONS", 7)) return SAGADA_METHOD_OPTIONS;
    if (sg_eq(s.data, s.len, (const uint8_t *)"TRACE", 5))   return SAGADA_METHOD_TRACE;
    if (sg_eq(s.data, s.len, (const uint8_t *)"CONNECT", 7)) return SAGADA_METHOD_CONNECT;
    return -1;
}

void sagada_method_to_str(int64_t method, gs_rref out) {
    const char *s = sg_method_name_cstr(method);
    sg_rref_append(out, s, (int64_t)strlen(s));
}

void sagada_status_reason(int64_t status, gs_rref out) {
    const char *s = sg_status_reason_cstr(status);
    sg_rref_append(out, s, (int64_t)strlen(s));
}

bool sagada_ascii_ieq(sagada_bytes_t a, sagada_bytes_t b) {
    return sg_ieq(a.data, a.len, b.data, b.len);
}

bool sagada_ascii_istarts_with(sagada_bytes_t s, sagada_bytes_t prefix) {
    if (prefix.len > s.len) return false;
    return sg_ieq(s.data, prefix.len, prefix.data, prefix.len);
}

/* ==========================================================================
 * URL & Number & Base64 Helpers
 * ========================================================================== */

void sagada_url_decode(sagada_bytes_t in, bool plus_as_space, gs_rref out) {
    sg_buf_t tmp;
    sg_buf_init(&tmp);
    sg_url_decode_buf(in.data, in.len, plus_as_space, &tmp);
    sg_rref_append(out, tmp.data, tmp.len);
    sg_buf_free(&tmp);
}

void sagada_url_encode(sagada_bytes_t in, gs_rref out) {
    static const char hex[] = "0123456789ABCDEF";
    sg_buf_t tmp;
    sg_buf_init(&tmp);
    sg_buf_reserve(&tmp, in.len * 3);
    for (int64_t i = 0; i < in.len; i++) {
        uint8_t c = in.data[i];
        if ((c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') ||
            (c >= '0' && c <= '9') || c == '-' || c == '_' || c == '.' || c == '~') {
            sg_buf_append_u8(&tmp, c);
        } else {
            uint8_t enc[3] = { '%', (uint8_t)hex[c >> 4], (uint8_t)hex[c & 0xF] };
            sg_buf_append(&tmp, enc, 3);
        }
    }
    sg_rref_append(out, tmp.data, tmp.len);
    sg_buf_free(&tmp);
}

bool sagada_parse_i64(sagada_bytes_t s, int64_t *out_val) {
    if (!out_val || s.len <= 0 || !s.data) return false;
    int64_t i = 0;
    bool neg = false;
    if (s.data[i] == '-') {
        neg = true;
        i++;
    } else if (s.data[i] == '+') {
        i++;
    }
    if (i >= s.len) return false;
    uint64_t acc = 0;
    uint64_t limit = neg ? ((uint64_t)INT64_MAX + 1ULL) : (uint64_t)INT64_MAX;
    for (; i < s.len; i++) {
        uint8_t c = s.data[i];
        if (c < '0' || c > '9') return false;
        uint64_t d = (uint64_t)(c - '0');
        if (acc > (limit - d) / 10ULL) return false;
        acc = acc * 10ULL + d;
    }
    if (neg) {
        if (acc == (uint64_t)INT64_MAX + 1ULL) *out_val = INT64_MIN;
        else *out_val = -(int64_t)acc;
    } else {
        *out_val = (int64_t)acc;
    }
    return true;
}

bool sagada_parse_f64(sagada_bytes_t s, double *out_val) {
    if (!out_val || s.len <= 0 || s.len > 128 || !s.data) return false;
    char buf[130];
    memcpy(buf, s.data, (size_t)s.len);
    buf[s.len] = '\0';
    if (buf[0] == ' ' || buf[0] == '\t') return false;
    char *end = NULL;
    errno = 0;
    double v = strtod(buf, &end);
    if (errno != 0 || end != buf + s.len || isnan(v) || isinf(v)) return false;
    *out_val = v;
    return true;
}

void sagada_base64_encode(sagada_bytes_t in, gs_rref out) {
    static const char tbl[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    sg_buf_t tmp;
    sg_buf_init(&tmp);
    sg_buf_reserve(&tmp, ((in.len + 2) / 3) * 4);
    for (int64_t p = 0; p < in.len; p += 3) {
        int64_t rem = in.len - p;
        uint32_t v = ((uint32_t)in.data[p]) << 16;
        if (rem >= 2) v |= ((uint32_t)in.data[p + 1]) << 8;
        if (rem >= 3) v |= ((uint32_t)in.data[p + 2]);
        uint8_t enc[4];
        enc[0] = (uint8_t)tbl[(v >> 18) & 0x3F];
        enc[1] = (uint8_t)tbl[(v >> 12) & 0x3F];
        enc[2] = (rem >= 2) ? (uint8_t)tbl[(v >> 6) & 0x3F] : '=';
        enc[3] = (rem >= 3) ? (uint8_t)tbl[v & 0x3F] : '=';
        sg_buf_append(&tmp, enc, 4);
    }
    sg_rref_append(out, tmp.data, tmp.len);
    sg_buf_free(&tmp);
}

static int sg_b64_val(uint8_t c) {
    if (c >= 'A' && c <= 'Z') return (int)(c - 'A');
    if (c >= 'a' && c <= 'z') return (int)(c - 'a' + 26);
    if (c >= '0' && c <= '9') return (int)(c - '0' + 52);
    if (c == '+') return 62;
    if (c == '/') return 63;
    return -1;
}

bool sagada_base64_decode(sagada_bytes_t in, gs_rref out) {
    if (in.len == 0) return true;
    sg_buf_t tmp;
    sg_buf_init(&tmp);
    uint32_t buf = 0;
    int bits = 0;
    for (int64_t i = 0; i < in.len; i++) {
        uint8_t c = in.data[i];
        if (c == ' ' || c == '\t' || c == '\r' || c == '\n') continue;
        if (c == '=') break;
        int v = sg_b64_val(c);
        if (v < 0) {
            sg_buf_free(&tmp);
            return false;
        }
        buf = (buf << 6) | (uint32_t)v;
        bits += 6;
        if (bits >= 8) {
            bits -= 8;
            sg_buf_append_u8(&tmp, (uint8_t)((buf >> bits) & 0xFF));
        }
    }
    sg_rref_append(out, tmp.data, tmp.len);
    sg_buf_free(&tmp);
    return true;
}

/* ==========================================================================
 * Request Structure & Lifecycle
 * ========================================================================== */

typedef struct {
    sg_buf_t name;
    sg_buf_t filename;
    sg_buf_t content_type;
    sg_buf_t data;
} sg_mp_part_t;

typedef struct {
    sg_mp_part_t *items;
    int64_t       len;
    int64_t       cap;
} sg_mp_list_t;

typedef struct {
    sg_buf_t key;
    int64_t  val;
} sg_kv_i64_t;

typedef struct {
    sg_kv_i64_t *items;
    int64_t      len;
    int64_t      cap;
} sg_kv_i64_list_t;

/* Chunked decoder state machine */
enum {
    SG_CHK_SIZE = 0,
    SG_CHK_DATA = 1,
    SG_CHK_DATA_CR = 2,
    SG_CHK_DATA_LF = 3,
    SG_CHK_TRAILERS = 4,
    SG_CHK_DONE = 5
};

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

    bool             query_parsed;
    sg_kv_list_t     query;

    bool             cookies_parsed;
    sg_kv_list_t     cookies;

    bool             form_parsed;
    sg_kv_list_t     form;

    bool             mp_parsed;
    sg_mp_list_t     mp;

    sg_kv_list_t     ext_str;
    sg_kv_i64_list_t ext_i64;

    /* Incremental head accumulator & chunked state */
    sg_buf_t         head_acc;
    int              chk_state;
    int64_t          chk_rem;
    sg_buf_t         chk_line;
} sg_request_t;

static void sg_mp_list_clear(sg_mp_list_t *l) {
    for (int64_t i = 0; i < l->len; i++) {
        sg_buf_free(&l->items[i].name);
        sg_buf_free(&l->items[i].filename);
        sg_buf_free(&l->items[i].content_type);
        sg_buf_free(&l->items[i].data);
    }
    l->len = 0;
}

static void sg_mp_list_free(sg_mp_list_t *l) {
    sg_mp_list_clear(l);
    free(l->items);
    l->items = NULL;
    l->cap   = 0;
}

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
    r->query_parsed   = false;
    sg_kv_list_clear(&r->query);
    r->cookies_parsed = false;
    sg_kv_list_clear(&r->cookies);
    r->form_parsed    = false;
    sg_kv_list_clear(&r->form);
    r->mp_parsed      = false;
    sg_mp_list_clear(&r->mp);
    sg_kv_list_clear(&r->ext_str);
    sg_kv_i64_list_clear(&r->ext_i64);
    sg_buf_clear(&r->head_acc);
    r->chk_state = SG_CHK_SIZE;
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
    sg_kv_list_free(&r->query);
    sg_kv_list_free(&r->cookies);
    sg_kv_list_free(&r->form);
    sg_mp_list_free(&r->mp);
    sg_kv_list_free(&r->ext_str);
    sg_kv_i64_list_free(&r->ext_i64);
    sg_buf_free(&r->head_acc);
    sg_buf_free(&r->chk_line);
    free(r);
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
}

static bool sg_contains_token_ci(const uint8_t *val, int64_t vlen, const char *tok) {
    int64_t tlen = (int64_t)strlen(tok);
    int64_t i = 0;
    while (i < vlen) {
        while (i < vlen && (val[i] == ' ' || val[i] == '\t' || val[i] == ',')) i++;
        int64_t start = i;
        while (i < vlen && val[i] != ',') i++;
        int64_t end = i;
        while (end > start && (val[end - 1] == ' ' || val[end - 1] == '\t')) end--;
        if (sg_ieq(val + start, end - start, (const uint8_t *)tok, tlen)) return true;
    }
    return false;
}

int64_t sagada_req_parse_head(uint64_t req_h, sagada_bytes_t data,
                              int64_t max_headers, int64_t max_header_bytes,
                              int64_t max_uri_bytes) {
    if (!req_h) return -400;
    sg_request_t *r = (sg_request_t *)(uintptr_t)req_h;
    if (max_headers <= 0)      max_headers = 100;
    if (max_header_bytes <= 0) max_header_bytes = 65536;
    if (max_uri_bytes <= 0)    max_uri_bytes = 8192;

    /* Find end of header block ("\r\n\r\n" or "\n\n"). */
    int64_t head_end = -1;
    int64_t sep_len  = 0;
    for (int64_t i = 0; i < data.len; i++) {
        if (i + 3 < data.len &&
            data.data[i] == '\r' && data.data[i + 1] == '\n' &&
            data.data[i + 2] == '\r' && data.data[i + 3] == '\n') {
            head_end = i;
            sep_len  = 4;
            break;
        }
        if (i + 1 < data.len && data.data[i] == '\n' && data.data[i + 1] == '\n') {
            head_end = i;
            sep_len  = 2;
            break;
        }
    }
    if (head_end < 0) {
        if (data.len > max_header_bytes) return -431;
        return 0; /* incomplete */
    }
    int64_t total_head = head_end + sep_len;
    if (total_head > max_header_bytes) return -431;

    sagada_req_reset(req_h);

    /* Parse request line: METHOD SP TARGET SP HTTP/1.x */
    const uint8_t *p = data.data;
    int64_t line_end = 0;
    while (line_end < head_end && p[line_end] != '\n') line_end++;
    int64_t rline_len = line_end;
    if (rline_len > 0 && p[rline_len - 1] == '\r') rline_len--;
    if (rline_len <= 0) return -400;

    int64_t sp1 = -1;
    for (int64_t i = 0; i < rline_len; i++) {
        if (p[i] == ' ') { sp1 = i; break; }
    }
    if (sp1 <= 0) return -400;
    int64_t sp2 = -1;
    for (int64_t i = sp1 + 1; i < rline_len; i++) {
        if (p[i] == ' ') { sp2 = i; break; }
    }
    if (sp2 <= sp1 + 1) return -400;

    sagada_bytes_t m_slice = { p, sp1 };
    int64_t method = sagada_method_parse(m_slice);
    if (method < 0) return -400;
    r->method = method;

    int64_t target_len = sp2 - (sp1 + 1);
    if (target_len > max_uri_bytes) return -414;
    sg_req_split_target(r, p + sp1 + 1, target_len);

    const uint8_t *ver = p + sp2 + 1;
    int64_t vlen = rline_len - (sp2 + 1);
    if (vlen == 8 && memcmp(ver, "HTTP/1.1", 8) == 0) {
        r->http_minor = 1;
        r->keep_alive = true;
    } else if (vlen == 8 && memcmp(ver, "HTTP/1.0", 8) == 0) {
        r->http_minor = 0;
        r->keep_alive = false;
    } else {
        return -400;
    }

    /* Parse headers */
    int64_t pos = line_end + 1;
    bool has_cl = false;
    int64_t cl_val = 0;
    int64_t hdr_count = 0;

    while (pos < head_end) {
        int64_t nl = pos;
        while (nl < head_end && p[nl] != '\n') nl++;
        int64_t lend = nl;
        if (lend > pos && p[lend - 1] == '\r') lend--;
        if (lend == pos) {
            pos = nl + 1;
            continue;
        }
        hdr_count++;
        if (hdr_count > max_headers) return -431;

        int64_t colon = -1;
        for (int64_t i = pos; i < lend; i++) {
            if (p[i] == ':') { colon = i; break; }
        }
        if (colon <= pos) return -400;

        const uint8_t *k = p + pos;
        int64_t klen = colon - pos;
        /* Reject whitespace inside header name */
        for (int64_t i = 0; i < klen; i++) {
            if (k[i] == ' ' || k[i] == '\t') return -400;
        }

        int64_t vstart = colon + 1;
        while (vstart < lend && (p[vstart] == ' ' || p[vstart] == '\t')) vstart++;
        int64_t vend = lend;
        while (vend > vstart && (p[vend - 1] == ' ' || p[vend - 1] == '\t')) vend--;
        const uint8_t *v = p + vstart;
        int64_t vlen_h = vend - vstart;

        sg_kv_list_push(&r->headers, k, klen, v, vlen_h);

        if (sg_ieq(k, klen, (const uint8_t *)"content-length", 14)) {
            int64_t parsed = 0;
            sagada_bytes_t vs = { v, vlen_h };
            if (!sagada_parse_i64(vs, &parsed) || parsed < 0) return -400;
            if (has_cl && parsed != cl_val) return -400;
            has_cl = true;
            cl_val = parsed;
        } else if (sg_ieq(k, klen, (const uint8_t *)"transfer-encoding", 17)) {
            if (sg_contains_token_ci(v, vlen_h, "chunked")) {
                r->is_chunked = true;
            }
        } else if (sg_ieq(k, klen, (const uint8_t *)"connection", 10)) {
            if (sg_contains_token_ci(v, vlen_h, "close")) {
                r->keep_alive = false;
            } else if (sg_contains_token_ci(v, vlen_h, "keep-alive")) {
                r->keep_alive = true;
            }
        } else if (sg_ieq(k, klen, (const uint8_t *)"expect", 6)) {
            if (sg_ieq(v, vlen_h, (const uint8_t *)"100-continue", 12)) {
                r->expect_continue = true;
            }
        }
        pos = nl + 1;
    }

    if (r->is_chunked) {
        r->content_length = -1;
    } else if (has_cl) {
        r->content_length = cl_val;
    } else {
        r->content_length = 0;
    }
    return total_head;
}

int64_t sagada_req_feed_head_line(uint64_t req_h, sagada_bytes_t line,
                                  int64_t max_headers, int64_t max_header_bytes,
                                  int64_t max_uri_bytes) {
    if (!req_h) return -400;
    sg_request_t *r = (sg_request_t *)(uintptr_t)req_h;
    if (max_header_bytes <= 0) max_header_bytes = 65536;
    if (r->head_acc.len + line.len > max_header_bytes) {
        sg_buf_clear(&r->head_acc);
        return -431;
    }
    if (!sg_buf_append(&r->head_acc, line.data, line.len)) return -500;

    bool is_blank = (line.len == 1 && line.data[0] == '\n') ||
                    (line.len == 2 && line.data[0] == '\r' && line.data[1] == '\n');
    if (!is_blank) return 0;

    /* Copy head_acc locally because sagada_req_parse_head calls sagada_req_reset. */
    sg_buf_t copy;
    sg_buf_init(&copy);
    sg_buf_append(&copy, r->head_acc.data, r->head_acc.len);
    sagada_bytes_t b = { copy.data, copy.len };
    int64_t rc = sagada_req_parse_head(req_h, b, max_headers, max_header_bytes, max_uri_bytes);
    sg_buf_free(&copy);
    if (rc < 0) return rc;
    return rc > 0 ? 1 : -400;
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
    sg_kv_list_push(&r->headers, key.data, key.len, val.data ? val.data : (const uint8_t *)"", val.len);
    r->cookies_parsed = false;
    r->mp_parsed      = false;
}

int64_t sagada_req_append_body(uint64_t req_h, sagada_bytes_t data, int64_t max_body_bytes) {
    if (!req_h) return -400;
    sg_request_t *r = (sg_request_t *)(uintptr_t)req_h;
    if (max_body_bytes > 0 && r->body.len + data.len > max_body_bytes) {
        return -413;
    }
    if (data.len > 0 && data.data) {
        if (!sg_buf_append(&r->body, data.data, data.len)) return -500;
    }
    return r->body.len;
}

int64_t sagada_req_feed_chunked(uint64_t req_h, sagada_bytes_t data,
                                int64_t max_body_bytes, int64_t *consumed_out) {
    if (!req_h) return -400;
    sg_request_t *r = (sg_request_t *)(uintptr_t)req_h;
    int64_t i = 0;
    while (i < data.len && r->chk_state != SG_CHK_DONE) {
        uint8_t c = data.data[i];
        switch (r->chk_state) {
            case SG_CHK_SIZE: {
                i++;
                if (c == '\n') {
                    int64_t llen = r->chk_line.len;
                    if (llen > 0 && r->chk_line.data[llen - 1] == '\r') llen--;
                    /* Parse hex digits up to ';' or end */
                    int64_t sz = 0;
                    int64_t digits = 0;
                    for (int64_t k = 0; k < llen; k++) {
                        uint8_t ch = r->chk_line.data[k];
                        if (ch == ';' || ch == ' ' || ch == '\t') break;
                        int hv = sg_hex_val(ch);
                        if (hv < 0) {
                            if (consumed_out) *consumed_out = i;
                            return -400;
                        }
                        if (sz > (INT64_MAX - hv) / 16) {
                            if (consumed_out) *consumed_out = i;
                            return -413;
                        }
                        sz = sz * 16 + hv;
                        digits++;
                    }
                    sg_buf_clear(&r->chk_line);
                    if (digits == 0) {
                        if (consumed_out) *consumed_out = i;
                        return -400;
                    }
                    if (sz == 0) {
                        r->chk_state = SG_CHK_TRAILERS;
                    } else {
                        if (max_body_bytes > 0 && r->body.len + sz > max_body_bytes) {
                            if (consumed_out) *consumed_out = i;
                            return -413;
                        }
                        r->chk_rem   = sz;
                        r->chk_state = SG_CHK_DATA;
                    }
                } else {
                    if (r->chk_line.len > 1024) {
                        if (consumed_out) *consumed_out = i;
                        return -400;
                    }
                    sg_buf_append_u8(&r->chk_line, c);
                }
                break;
            }
            case SG_CHK_DATA: {
                int64_t avail = data.len - i;
                int64_t take  = avail < r->chk_rem ? avail : r->chk_rem;
                if (max_body_bytes > 0 && r->body.len + take > max_body_bytes) {
                    if (consumed_out) *consumed_out = i;
                    return -413;
                }
                if (!sg_buf_append(&r->body, data.data + i, take)) {
                    if (consumed_out) *consumed_out = i;
                    return -500;
                }
                i += take;
                r->chk_rem -= take;
                if (r->chk_rem == 0) {
                    r->chk_state = SG_CHK_DATA_CR;
                }
                break;
            }
            case SG_CHK_DATA_CR:
                i++;
                if (c == '\r') {
                    r->chk_state = SG_CHK_DATA_LF;
                } else if (c == '\n') {
                    r->chk_state = SG_CHK_SIZE;
                } else {
                    if (consumed_out) *consumed_out = i;
                    return -400;
                }
                break;
            case SG_CHK_DATA_LF:
                i++;
                if (c != '\n') {
                    if (consumed_out) *consumed_out = i;
                    return -400;
                }
                r->chk_state = SG_CHK_SIZE;
                break;
            case SG_CHK_TRAILERS:
                i++;
                if (c == '\n') {
                    int64_t llen = r->chk_line.len;
                    if (llen > 0 && r->chk_line.data[llen - 1] == '\r') llen--;
                    sg_buf_clear(&r->chk_line);
                    if (llen == 0) {
                        r->chk_state = SG_CHK_DONE;
                    }
                } else {
                    if (r->chk_line.len > 4096) {
                        if (consumed_out) *consumed_out = i;
                        return -431;
                    }
                    sg_buf_append_u8(&r->chk_line, c);
                }
                break;
            default:
                break;
        }
    }
    if (consumed_out) *consumed_out = i;
    return (r->chk_state == SG_CHK_DONE) ? 1 : 0;
}

/* ==========================================================================
 * Request Getters & Internal Bridges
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

void sg_req_get_matched_path_raw(uint64_t req_h, const uint8_t **data_out, int64_t *len_out) {
    sg_request_t *r = (sg_request_t *)(uintptr_t)req_h;
    *data_out = r->matched_path.data ? r->matched_path.data : (const uint8_t *)"";
    *len_out  = r->matched_path.len;
}

bool sg_req_get_header_raw(uint64_t req_h, const char *key,
                           const uint8_t **val_out, int64_t *len_out) {
    if (!req_h || !key) return false;
    sg_request_t *r = (sg_request_t *)(uintptr_t)req_h;
    int64_t klen = (int64_t)strlen(key);
    for (int64_t i = 0; i < r->headers.len; i++) {
        if (sg_ieq(r->headers.items[i].key.data, r->headers.items[i].key.len,
                   (const uint8_t *)key, klen)) {
            *val_out = r->headers.items[i].val.data ? r->headers.items[i].val.data : (const uint8_t *)"";
            *len_out = r->headers.items[i].val.len;
            return true;
        }
    }
    return false;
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
 * Headers, Body, Path Params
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

/* ==========================================================================
 * Query & Form (application/x-www-form-urlencoded) Lazy Parsers
 * ========================================================================== */

static void sg_parse_urlencoded(const uint8_t *src, int64_t len, sg_kv_list_t *dst) {
    sg_kv_list_clear(dst);
    if (!src || len <= 0) return;
    int64_t i = 0;
    while (i < len) {
        int64_t amp = i;
        while (amp < len && src[amp] != '&') amp++;
        if (amp > i) {
            int64_t eq = -1;
            for (int64_t k = i; k < amp; k++) {
                if (src[k] == '=') { eq = k; break; }
            }
            sg_buf_t dk, dv;
            sg_buf_init(&dk);
            sg_buf_init(&dv);
            if (eq >= 0) {
                sg_url_decode_buf(src + i, eq - i, true, &dk);
                sg_url_decode_buf(src + eq + 1, amp - (eq + 1), true, &dv);
            } else {
                sg_url_decode_buf(src + i, amp - i, true, &dk);
            }
            sg_kv_list_push(dst,
                            dk.data ? dk.data : (const uint8_t *)"", dk.len,
                            dv.data ? dv.data : (const uint8_t *)"", dv.len);
            sg_buf_free(&dk);
            sg_buf_free(&dv);
        }
        i = amp + 1;
    }
}

static void sg_ensure_query(sg_request_t *r) {
    if (r->query_parsed) return;
    r->query_parsed = true;
    sg_parse_urlencoded(r->raw_query.data, r->raw_query.len, &r->query);
}

int64_t sagada_req_query_count(uint64_t req_h) {
    if (!req_h) return 0;
    sg_request_t *r = (sg_request_t *)(uintptr_t)req_h;
    sg_ensure_query(r);
    return r->query.len;
}

bool sagada_req_query_get(uint64_t req_h, sagada_bytes_t key, gs_rref out) {
    if (!req_h) return false;
    sg_request_t *r = (sg_request_t *)(uintptr_t)req_h;
    sg_ensure_query(r);
    for (int64_t i = 0; i < r->query.len; i++) {
        if (sg_eq(r->query.items[i].key.data, r->query.items[i].key.len, key.data, key.len)) {
            sg_rref_append(out, r->query.items[i].val.data, r->query.items[i].val.len);
            return true;
        }
    }
    return false;
}

int64_t sagada_req_query_count_for(uint64_t req_h, sagada_bytes_t key) {
    if (!req_h) return 0;
    sg_request_t *r = (sg_request_t *)(uintptr_t)req_h;
    sg_ensure_query(r);
    int64_t c = 0;
    for (int64_t i = 0; i < r->query.len; i++) {
        if (sg_eq(r->query.items[i].key.data, r->query.items[i].key.len, key.data, key.len)) c++;
    }
    return c;
}

bool sagada_req_query_get_at(uint64_t req_h, sagada_bytes_t key, int64_t idx, gs_rref out) {
    if (!req_h || idx < 0) return false;
    sg_request_t *r = (sg_request_t *)(uintptr_t)req_h;
    sg_ensure_query(r);
    int64_t seen = 0;
    for (int64_t i = 0; i < r->query.len; i++) {
        if (sg_eq(r->query.items[i].key.data, r->query.items[i].key.len, key.data, key.len)) {
            if (seen == idx) {
                sg_rref_append(out, r->query.items[i].val.data, r->query.items[i].val.len);
                return true;
            }
            seen++;
        }
    }
    return false;
}

bool sagada_req_form_get(uint64_t req_h, sagada_bytes_t key, gs_rref out) {
    if (!req_h) return false;
    sg_request_t *r = (sg_request_t *)(uintptr_t)req_h;
    if (!r->form_parsed) {
        r->form_parsed = true;
        sg_parse_urlencoded(r->body.data, r->body.len, &r->form);
    }
    for (int64_t i = 0; i < r->form.len; i++) {
        if (sg_eq(r->form.items[i].key.data, r->form.items[i].key.len, key.data, key.len)) {
            sg_rref_append(out, r->form.items[i].val.data, r->form.items[i].val.len);
            return true;
        }
    }
    return false;
}

/* ==========================================================================
 * Cookie Lazy Parser
 * ========================================================================== */

static void sg_ensure_cookies(sg_request_t *r) {
    if (r->cookies_parsed) return;
    r->cookies_parsed = true;
    sg_kv_list_clear(&r->cookies);
    for (int64_t h = 0; h < r->headers.len; h++) {
        if (!sg_ieq(r->headers.items[h].key.data, r->headers.items[h].key.len,
                    (const uint8_t *)"cookie", 6)) continue;
        const uint8_t *s = r->headers.items[h].val.data;
        int64_t len = r->headers.items[h].val.len;
        int64_t i = 0;
        while (i < len) {
            while (i < len && (s[i] == ' ' || s[i] == '\t' || s[i] == ';')) i++;
            int64_t semi = i;
            while (semi < len && s[semi] != ';') semi++;
            int64_t eq = -1;
            for (int64_t k = i; k < semi; k++) {
                if (s[k] == '=') { eq = k; break; }
            }
            if (eq > i) {
                int64_t kend = eq;
                while (kend > i && (s[kend - 1] == ' ' || s[kend - 1] == '\t')) kend--;
                int64_t vstart = eq + 1;
                while (vstart < semi && (s[vstart] == ' ' || s[vstart] == '\t')) vstart++;
                int64_t vend = semi;
                while (vend > vstart && (s[vend - 1] == ' ' || s[vend - 1] == '\t')) vend--;
                if (vend - vstart >= 2 && s[vstart] == '"' && s[vend - 1] == '"') {
                    vstart++;
                    vend--;
                }
                sg_kv_list_push(&r->cookies, s + i, kend - i, s + vstart, vend - vstart);
            }
            i = semi + 1;
        }
    }
}

bool sagada_req_cookie_get(uint64_t req_h, sagada_bytes_t name, gs_rref out) {
    if (!req_h) return false;
    sg_request_t *r = (sg_request_t *)(uintptr_t)req_h;
    sg_ensure_cookies(r);
    for (int64_t i = 0; i < r->cookies.len; i++) {
        if (sg_eq(r->cookies.items[i].key.data, r->cookies.items[i].key.len, name.data, name.len)) {
            sg_rref_append(out, r->cookies.items[i].val.data, r->cookies.items[i].val.len);
            return true;
        }
    }
    return false;
}

/* ==========================================================================
 * Multipart (multipart/form-data) Lazy Parser
 * ========================================================================== */

static int64_t sg_find_bytes(const uint8_t *hay, int64_t hlen, int64_t start,
                             const uint8_t *needle, int64_t nlen) {
    if (nlen <= 0 || start < 0 || start + nlen > hlen) return -1;
    for (int64_t i = start; i <= hlen - nlen; i++) {
        if (hay[i] == needle[0] && memcmp(hay + i, needle, (size_t)nlen) == 0) return i;
    }
    return -1;
}

static bool sg_extract_quoted_param(const uint8_t *s, int64_t len, const char *param, sg_buf_t *out) {
    int64_t plen = (int64_t)strlen(param);
    for (int64_t i = 0; i < len; i++) {
        if (i + plen + 1 <= len && sg_ieq(s + i, plen, (const uint8_t *)param, plen) && s[i + plen] == '=') {
            if (i > 0 && s[i - 1] != ';' && s[i - 1] != ' ' && s[i - 1] != '\t') continue;
            int64_t v = i + plen + 1;
            if (v < len && s[v] == '"') {
                v++;
                int64_t end = v;
                while (end < len && s[end] != '"') end++;
                sg_buf_set(out, s + v, end - v);
                return true;
            } else {
                int64_t end = v;
                while (end < len && s[end] != ';' && s[end] != ' ' && s[end] != '\t' &&
                       s[end] != '\r' && s[end] != '\n') end++;
                sg_buf_set(out, s + v, end - v);
                return true;
            }
        }
    }
    return false;
}

static void sg_ensure_multipart(sg_request_t *r) {
    if (r->mp_parsed) return;
    r->mp_parsed = true;
    sg_mp_list_clear(&r->mp);

    const uint8_t *ct = NULL;
    int64_t ct_len = 0;
    if (!sg_req_get_header_raw((uint64_t)(uintptr_t)r, "content-type", &ct, &ct_len)) return;

    sg_buf_t bnd_val;
    sg_buf_init(&bnd_val);
    if (!sg_extract_quoted_param(ct, ct_len, "boundary", &bnd_val) || bnd_val.len == 0) {
        sg_buf_free(&bnd_val);
        return;
    }

    sg_buf_t delim;
    sg_buf_init(&delim);
    sg_buf_append_cstr(&delim, "--");
    sg_buf_append(&delim, bnd_val.data, bnd_val.len);
    sg_buf_free(&bnd_val);

    const uint8_t *body = r->body.data;
    int64_t blen = r->body.len;
    int64_t pos = sg_find_bytes(body, blen, 0, delim.data, delim.len);
    while (pos >= 0) {
        pos += delim.len;
        if (pos + 2 <= blen && body[pos] == '-' && body[pos + 1] == '-') break; /* closing boundary */
        if (pos + 2 <= blen && body[pos] == '\r' && body[pos + 1] == '\n') pos += 2;
        else if (pos < blen && body[pos] == '\n') pos += 1;
        else break;

        int64_t next = sg_find_bytes(body, blen, pos, delim.data, delim.len);
        if (next < 0) break;

        int64_t part_end = next;
        if (part_end >= pos + 2 && body[part_end - 2] == '\r' && body[part_end - 1] == '\n') part_end -= 2;
        else if (part_end >= pos + 1 && body[part_end - 1] == '\n') part_end -= 1;

        /* Split part headers & part body */
        int64_t hsep = -1, hsep_len = 0;
        for (int64_t k = pos; k < part_end; k++) {
            if (k + 3 < part_end && body[k] == '\r' && body[k + 1] == '\n' &&
                body[k + 2] == '\r' && body[k + 3] == '\n') {
                hsep = k; hsep_len = 4; break;
            }
            if (k + 1 < part_end && body[k] == '\n' && body[k + 1] == '\n') {
                hsep = k; hsep_len = 2; break;
            }
        }
        if (hsep >= 0) {
            if (r->mp.len == r->mp.cap) {
                int64_t ncap = r->mp.cap > 0 ? r->mp.cap * 2 : 4;
                sg_mp_part_t *np = (sg_mp_part_t *)realloc(r->mp.items, (size_t)ncap * sizeof(sg_mp_part_t));
                if (!np) break;
                r->mp.items = np;
                r->mp.cap   = ncap;
            }
            sg_mp_part_t *pt = &r->mp.items[r->mp.len];
            sg_buf_init(&pt->name);
            sg_buf_init(&pt->filename);
            sg_buf_init(&pt->content_type);
            sg_buf_init(&pt->data);

            int64_t hp = pos;
            while (hp < hsep) {
                int64_t nl = hp;
                while (nl < hsep && body[nl] != '\n') nl++;
                int64_t le = nl;
                if (le > hp && body[le - 1] == '\r') le--;
                int64_t col = -1;
                for (int64_t c = hp; c < le; c++) { if (body[c] == ':') { col = c; break; } }
                if (col > hp) {
                    const uint8_t *hk = body + hp;
                    int64_t hklen = col - hp;
                    int64_t vs = col + 1;
                    while (vs < le && (body[vs] == ' ' || body[vs] == '\t')) vs++;
                    const uint8_t *hv = body + vs;
                    int64_t hvlen = le - vs;
                    if (sg_ieq(hk, hklen, (const uint8_t *)"content-disposition", 19)) {
                        sg_extract_quoted_param(hv, hvlen, "name", &pt->name);
                        sg_extract_quoted_param(hv, hvlen, "filename", &pt->filename);
                    } else if (sg_ieq(hk, hklen, (const uint8_t *)"content-type", 12)) {
                        sg_buf_set(&pt->content_type, hv, hvlen);
                    }
                }
                hp = nl + 1;
            }
            int64_t dstart = hsep + hsep_len;
            if (part_end > dstart) {
                sg_buf_set(&pt->data, body + dstart, part_end - dstart);
            }
            r->mp.len++;
        }
        pos = next;
    }
    sg_buf_free(&delim);
}

int64_t sagada_req_multipart_count(uint64_t req_h) {
    if (!req_h) return 0;
    sg_request_t *r = (sg_request_t *)(uintptr_t)req_h;
    sg_ensure_multipart(r);
    return r->mp.len;
}

bool sagada_req_multipart_name(uint64_t req_h, int64_t idx, gs_rref out) {
    if (!req_h) return false;
    sg_request_t *r = (sg_request_t *)(uintptr_t)req_h;
    sg_ensure_multipart(r);
    if (idx < 0 || idx >= r->mp.len) return false;
    sg_rref_append(out, r->mp.items[idx].name.data, r->mp.items[idx].name.len);
    return true;
}

bool sagada_req_multipart_filename(uint64_t req_h, int64_t idx, gs_rref out) {
    if (!req_h) return false;
    sg_request_t *r = (sg_request_t *)(uintptr_t)req_h;
    sg_ensure_multipart(r);
    if (idx < 0 || idx >= r->mp.len) return false;
    sg_rref_append(out, r->mp.items[idx].filename.data, r->mp.items[idx].filename.len);
    return r->mp.items[idx].filename.len > 0;
}

bool sagada_req_multipart_content_type(uint64_t req_h, int64_t idx, gs_rref out) {
    if (!req_h) return false;
    sg_request_t *r = (sg_request_t *)(uintptr_t)req_h;
    sg_ensure_multipart(r);
    if (idx < 0 || idx >= r->mp.len) return false;
    sg_rref_append(out, r->mp.items[idx].content_type.data, r->mp.items[idx].content_type.len);
    return r->mp.items[idx].content_type.len > 0;
}

bool sagada_req_multipart_data(uint64_t req_h, int64_t idx, gs_rref out) {
    if (!req_h) return false;
    sg_request_t *r = (sg_request_t *)(uintptr_t)req_h;
    sg_ensure_multipart(r);
    if (idx < 0 || idx >= r->mp.len) return false;
    sg_rref_append(out, r->mp.items[idx].data.data, r->mp.items[idx].data.len);
    return true;
}

/* ==========================================================================
 * Request Extensions
 * ========================================================================== */

void sg_req_ext_set_internal(uint64_t req_h,
                             const uint8_t *k, int64_t klen,
                             const uint8_t *v, int64_t vlen) {
    if (!req_h) return;
    sg_request_t *r = (sg_request_t *)(uintptr_t)req_h;
    for (int64_t i = 0; i < r->ext_str.len; i++) {
        if (sg_eq(r->ext_str.items[i].key.data, r->ext_str.items[i].key.len, k, klen)) {
            sg_buf_set(&r->ext_str.items[i].val, v, vlen);
            return;
        }
    }
    sg_kv_list_push(&r->ext_str, k, klen, v, vlen);
}

bool sg_req_ext_get_internal(uint64_t req_h, const char *key,
                             const uint8_t **val_out, int64_t *len_out) {
    if (!req_h || !key) return false;
    sg_request_t *r = (sg_request_t *)(uintptr_t)req_h;
    int64_t klen = (int64_t)strlen(key);
    for (int64_t i = 0; i < r->ext_str.len; i++) {
        if (sg_eq(r->ext_str.items[i].key.data, r->ext_str.items[i].key.len, (const uint8_t *)key, klen)) {
            *val_out = r->ext_str.items[i].val.data ? r->ext_str.items[i].val.data : (const uint8_t *)"";
            *len_out = r->ext_str.items[i].val.len;
            return true;
        }
    }
    return false;
}

void sagada_req_ext_set(uint64_t req_h, sagada_bytes_t key, sagada_bytes_t val) {
    sg_req_ext_set_internal(req_h, key.data, key.len, val.data ? val.data : (const uint8_t *)"", val.len);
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

/* ==========================================================================
 * Response Structure & Wire Serializer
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
    for (int64_t i = 0; i < res->headers.len; i++) {
        if (sg_ieq(res->headers.items[i].key.data, res->headers.items[i].key.len, key.data, key.len)) {
            sg_buf_set(&res->headers.items[i].val, val.data ? val.data : (const uint8_t *)"", val.len);
            return;
        }
    }
    sg_kv_list_push(&res->headers, key.data, key.len, val.data ? val.data : (const uint8_t *)"", val.len);
}

void sagada_resp_append_header(uint64_t resp_h, sagada_bytes_t key, sagada_bytes_t val) {
    if (!resp_h || !key.data || key.len <= 0) return;
    sg_response_t *res = (sg_response_t *)(uintptr_t)resp_h;
    sg_kv_list_push(&res->headers, key.data, key.len, val.data ? val.data : (const uint8_t *)"", val.len);
}

bool sagada_resp_has_header(uint64_t resp_h, sagada_bytes_t key) {
    if (!resp_h) return false;
    sg_response_t *res = (sg_response_t *)(uintptr_t)resp_h;
    for (int64_t i = 0; i < res->headers.len; i++) {
        if (sg_ieq(res->headers.items[i].key.data, res->headers.items[i].key.len, key.data, key.len)) return true;
    }
    return false;
}

void sg_resp_set_header_cstr(uint64_t resp_h, const char *key, const uint8_t *val, int64_t vlen) {
    sagada_bytes_t kb = { (const uint8_t *)key, (int64_t)strlen(key) };
    sagada_bytes_t vb = { val, vlen };
    sagada_resp_set_header(resp_h, kb, vb);
}

bool sg_resp_has_header_cstr(uint64_t resp_h, const char *key) {
    sagada_bytes_t kb = { (const uint8_t *)key, (int64_t)strlen(key) };
    return sagada_resp_has_header(resp_h, kb);
}


bool sg_resp_get_header_raw(uint64_t resp_h, const char *key,
                            const uint8_t **val_out, int64_t *len_out) {
    if (!resp_h || !key) return false;
    sg_response_t *res = (sg_response_t *)(uintptr_t)resp_h;
    int64_t klen = (int64_t)strlen(key);
    for (int64_t i = 0; i < res->headers.len; i++) {
        if (sg_ieq(res->headers.items[i].key.data, res->headers.items[i].key.len,
                   (const uint8_t *)key, klen)) {
            *val_out = res->headers.items[i].val.data ? res->headers.items[i].val.data : (const uint8_t *)"";
            *len_out = res->headers.items[i].val.len;
            return true;
        }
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

void sg_resp_set_body_internal(uint64_t resp_h, const uint8_t *data, int64_t len) {
    if (!resp_h) return;
    sg_response_t *res = (sg_response_t *)(uintptr_t)resp_h;
    sg_buf_set(&res->body, data ? data : (const uint8_t *)"", len);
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

void sagada_resp_set_close(uint64_t resp_h, bool close_conn) {
    if (resp_h) ((sg_response_t *)(uintptr_t)resp_h)->close_conn = close_conn;
}

bool sagada_resp_should_close(uint64_t resp_h) {
    return resp_h ? ((sg_response_t *)(uintptr_t)resp_h)->close_conn : true;
}

void sagada_resp_serialize(uint64_t resp_h, bool keep_alive, gs_rref out) {
    if (!resp_h) return;
    sg_response_t *res = (sg_response_t *)(uintptr_t)resp_h;
    sg_buf_t wire;
    sg_buf_init(&wire);
    sg_buf_reserve(&wire, 256 + res->body.len);

    char sline[128];
    int sn = snprintf(sline, sizeof(sline), "HTTP/1.1 %lld %s\r\n",
                      (long long)res->status, sg_status_reason_cstr(res->status));
    if (sn > 0) sg_buf_append(&wire, sline, (int64_t)sn);

    bool has_cl   = false;
    bool has_conn = false;
    bool has_te   = false;

    for (int64_t i = 0; i < res->headers.len; i++) {
        sg_kv_t *kv = &res->headers.items[i];
        if (sg_ieq(kv->key.data, kv->key.len, (const uint8_t *)"content-length", 14)) has_cl = true;
        if (sg_ieq(kv->key.data, kv->key.len, (const uint8_t *)"connection", 10)) has_conn = true;
        if (sg_ieq(kv->key.data, kv->key.len, (const uint8_t *)"transfer-encoding", 17)) has_te = true;
        sg_buf_append(&wire, kv->key.data, kv->key.len);
        sg_buf_append(&wire, ": ", 2);
        sg_buf_append(&wire, kv->val.data, kv->val.len);
        sg_buf_append(&wire, "\r\n", 2);
    }

    bool no_body_status = (res->status >= 100 && res->status < 200) ||
                          res->status == 204 || res->status == 304;
    if (!has_cl && !has_te && !no_body_status) {
        char cl[64];
        int cn = snprintf(cl, sizeof(cl), "Content-Length: %lld\r\n", (long long)res->body.len);
        if (cn > 0) sg_buf_append(&wire, cl, (int64_t)cn);
    }
    if (!has_conn) {
        if (keep_alive && !res->close_conn) {
            sg_buf_append_cstr(&wire, "Connection: keep-alive\r\n");
        } else {
            sg_buf_append_cstr(&wire, "Connection: close\r\n");
        }
    }
    sg_buf_append(&wire, "\r\n", 2);

    if (!no_body_status && !res->head_only && res->body.len > 0) {
        sg_buf_append(&wire, res->body.data, res->body.len);
    }

    sg_rref_append(out, wire.data, wire.len);
    sg_buf_free(&wire);
}
