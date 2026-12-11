// sagada/http.goose — Core HTTP types, constants, Request/Response/Context handles,
// pure-Goose HTTP/1.1 request/chunked parser, parse-once cached query/form/multipart
// extractors, URL/Base64/ASCII codecs, and HTTP/1.1 response wire serializer.
namespace sagada;

import std;
import base64;
import baguio from "../baguio";

// ============================================================================
// HTTP Methods
// ============================================================================

const METHOD_ANY: i64     = 0;
const METHOD_GET: i64     = 1;
const METHOD_POST: i64    = 2;
const METHOD_PUT: i64     = 3;
const METHOD_PATCH: i64   = 4;
const METHOD_DELETE: i64  = 5;
const METHOD_HEAD: i64    = 6;
const METHOD_OPTIONS: i64 = 7;
const METHOD_TRACE: i64   = 8;
const METHOD_CONNECT: i64 = 9;

// ============================================================================
// HTTP Status Codes
// ============================================================================

const STATUS_CONTINUE: i64              = 100;
const STATUS_SWITCHING_PROTOCOLS: i64   = 101;
const STATUS_UPLOAD_RESUMPTION_SUPPORTED: i64 = 104;
const STATUS_OK: i64                    = 200;
const STATUS_CREATED: i64               = 201;
const STATUS_ACCEPTED: i64              = 202;
const STATUS_NO_CONTENT: i64            = 204;
const STATUS_PARTIAL_CONTENT: i64       = 206;
const STATUS_MOVED_PERMANENTLY: i64     = 301;
const STATUS_FOUND: i64                 = 302;
const STATUS_SEE_OTHER: i64             = 303;
const STATUS_NOT_MODIFIED: i64          = 304;
const STATUS_TEMPORARY_REDIRECT: i64    = 307;
const STATUS_PERMANENT_REDIRECT: i64    = 308;
const STATUS_BAD_REQUEST: i64           = 400;
const STATUS_UNAUTHORIZED: i64          = 401;
const STATUS_FORBIDDEN: i64             = 403;
const STATUS_NOT_FOUND: i64             = 404;
const STATUS_METHOD_NOT_ALLOWED: i64    = 405;
const STATUS_REQUEST_TIMEOUT: i64       = 408;
const STATUS_CONFLICT: i64              = 409;
const STATUS_GONE: i64                  = 410;
const STATUS_LENGTH_REQUIRED: i64       = 411;
const STATUS_PRECONDITION_FAILED: i64   = 412;
const STATUS_PAYLOAD_TOO_LARGE: i64     = 413;
const STATUS_URI_TOO_LONG: i64          = 414;
const STATUS_UNSUPPORTED_MEDIA_TYPE: i64 = 415;
const STATUS_RANGE_NOT_SATISFIABLE: i64 = 416;
const STATUS_UNPROCESSABLE_ENTITY: i64  = 422;
const STATUS_UPGRADE_REQUIRED: i64      = 426;
const STATUS_TOO_MANY_REQUESTS: i64     = 429;
const STATUS_HEADERS_TOO_LARGE: i64     = 431;
const STATUS_INTERNAL_SERVER_ERROR: i64 = 500;
const STATUS_NOT_IMPLEMENTED: i64       = 501;
const STATUS_BAD_GATEWAY: i64           = 502;
const STATUS_SERVICE_UNAVAILABLE: i64   = 503;
const STATUS_GATEWAY_TIMEOUT: i64       = 504;

// Middleware execution phases
const MW_BEFORE: i64 = 0;
const MW_AFTER: i64  = 1;

// ============================================================================
// Flat Copyable Handles (safe across baguio worker threads & coro fn yields)
// ============================================================================

struct Request {
    handle: u64 = 0,
}

struct Response {
    handle: u64 = 0,
}

struct StateStore {
    handle: u64 = 0,
}

struct Router {
    handle: u64 = 0,
}

struct RateLimiter {
    handle: u64 = 0,
}

struct ServerMetrics {
    handle: u64 = 0,
}

// Per-request Context passed to every sync/async handler and middleware.
// Completely flat so it can live across `yield` inside any Goose `coro fn`.
struct Context {
    req: Request,
    router: Router,
    state: StateStore,
    metrics: ServerMetrics,
    handler_id: i64 = 0,
    route_id: i64 = 0,
    // Underlying baguio connection handles (populated for live TCP/Unix requests;
    // zero handles for in-memory TestClient calls).
    crt: baguio::CoroRuntime,
    stream: baguio::IoReg,
    reader: baguio::BufReader,
    writer: baguio::BufWriter,
    cancel: baguio::CancellationToken,
    // HTTP/2 stream metadata (populated on h2 / h2c connections for 1xx interim frames like RUFH 104).
    h2_conn: u64 = 0,
    h2_stream_id: i64 = 0,
    // HTTP/3 stream metadata (populated on QUIC/h3 connections for 1xx interim frames like RUFH 104).
    h3_conn: u64 = 0,
    h3_stream_id: i64 = -1,
}

// ============================================================================
// Thin C11 Storage Handle FFI Declarations (src/sagada_http.c)
// ============================================================================

extern fn sagada_req_create() -> u64;
extern fn sagada_req_destroy(req_h: u64);
extern fn sagada_req_reset(req_h: u64);
extern fn sagada_req_set_head_meta(req_h: u64, method: i64, http_minor: i64,
                                   keep_alive: bool, is_chunked: bool, expect_continue: bool,
                                   content_length: i64, target: const u8[:]);
extern fn sagada_req_init_direct(req_h: u64, method: i64,
                                 target: const u8[:], body: const u8[:]);
extern fn sagada_req_add_header(req_h: u64, key: const u8[:], val: const u8[:]);
extern fn sagada_req_append_body(req_h: u64, data: const u8[:], max_body_bytes: i64) -> i64;

extern fn sagada_req_head_acc_append(req_h: u64, data: const u8[:], max_header_bytes: i64) -> i64;
extern fn sagada_req_head_acc_read(req_h: u64, out: u8[>..]&);
extern fn sagada_req_head_acc_clear(req_h: u64);
extern fn sagada_req_chk_get(req_h: u64, state_out: i64&, rem_out: i64&, line_out: u8[>..]&);
extern fn sagada_req_chk_set(req_h: u64, state: i64, rem: i64, line: const u8[:]);

extern fn sagada_req_qcache_ready(req_h: u64) -> bool;
extern fn sagada_req_qcache_mark_ready(req_h: u64);
extern fn sagada_req_qcache_push(req_h: u64, key: const u8[:], val: const u8[:]) -> bool;
extern fn sagada_req_qcache_overflow(req_h: u64) -> bool;
extern fn sagada_req_qcache_count(req_h: u64) -> i64;
extern fn sagada_req_qcache_count_for(req_h: u64, key: const u8[:]) -> i64;
extern fn sagada_req_qcache_get_at(req_h: u64, key: const u8[:], idx: i64, out: u8[>..]&) -> bool;

extern fn sagada_req_fcache_ready(req_h: u64) -> bool;
extern fn sagada_req_fcache_mark_ready(req_h: u64);
extern fn sagada_req_fcache_push(req_h: u64, key: const u8[:], val: const u8[:]) -> bool;
extern fn sagada_req_fcache_overflow(req_h: u64) -> bool;
extern fn sagada_req_fcache_get(req_h: u64, key: const u8[:], out: u8[>..]&) -> bool;
extern fn sagada_req_fcache_count_for(req_h: u64, key: const u8[:]) -> i64;
extern fn sagada_req_fcache_get_at(req_h: u64, key: const u8[:], idx: i64, out: u8[>..]&) -> bool;

extern fn sagada_req_mcache_ready(req_h: u64) -> bool;
extern fn sagada_req_mcache_mark_ready(req_h: u64);
extern fn sagada_req_mcache_push(req_h: u64, name: const u8[:], filename: const u8[:],
                                 ct: const u8[:], data_off: i64, data_len: i64) -> bool;
extern fn sagada_req_mcache_overflow(req_h: u64) -> bool;
extern fn sagada_req_any_cache_overflow(req_h: u64) -> bool;
extern fn sagada_req_check_param_limits(req_h: u64) -> bool;
extern fn sagada_req_is_form_ct(req_h: u64) -> bool;
extern fn sagada_req_multipart_boundary(req_h: u64, out: u8[>..]&) -> bool;
extern fn sagada_req_mcache_count(req_h: u64) -> i64;
extern fn sagada_req_mcache_name(req_h: u64, idx: i64, out: u8[>..]&) -> bool;
extern fn sagada_req_mcache_filename(req_h: u64, idx: i64, out: u8[>..]&) -> bool;
extern fn sagada_req_mcache_ct(req_h: u64, idx: i64, out: u8[>..]&) -> bool;
extern fn sagada_req_mcache_data(req_h: u64, idx: i64, out: u8[>..]&) -> bool;

extern fn sagada_req_method(req_h: u64) -> i64;
extern fn sagada_req_http_minor(req_h: u64) -> i64;
extern fn sagada_req_proto(req_h: u64) -> i64;
extern fn sagada_req_set_proto(req_h: u64, proto_ver: i64);
extern fn sagada_req_keep_alive(req_h: u64) -> bool;
extern fn sagada_req_is_chunked(req_h: u64) -> bool;
extern fn sagada_req_expect_continue(req_h: u64) -> bool;
extern fn sagada_req_content_length(req_h: u64) -> i64;
extern fn sagada_req_uri(req_h: u64, out: u8[>..]&);
extern fn sagada_req_path(req_h: u64, out: u8[>..]&);
extern fn sagada_req_raw_query(req_h: u64, out: u8[>..]&);
extern fn sagada_req_matched_path(req_h: u64, out: u8[>..]&);
extern fn sagada_req_set_matched_path(req_h: u64, tmpl: const u8[:]);
extern fn sagada_req_set_path(req_h: u64, new_path: const u8[:]);
extern fn sagada_req_peer_port(req_h: u64) -> i64;
extern fn sagada_req_set_peer_port(req_h: u64, port: i64);
extern fn sagada_req_start_ns(req_h: u64) -> i64;
extern fn sagada_req_set_start_ns(req_h: u64, ns: i64);

extern fn sagada_req_header_count(req_h: u64) -> i64;
extern fn sagada_req_header_get(req_h: u64, key: const u8[:], out: u8[>..]&) -> bool;
extern fn sagada_req_header_count_for(req_h: u64, key: const u8[:]) -> i64;
extern fn sagada_req_header_get_at(req_h: u64, key: const u8[:], idx: i64, out: u8[>..]&) -> bool;
extern fn sagada_req_header_key_at(req_h: u64, idx: i64, out: u8[>..]&) -> bool;
extern fn sagada_req_header_val_at(req_h: u64, idx: i64, out: u8[>..]&) -> bool;

extern fn sagada_req_body_len(req_h: u64) -> i64;
extern fn sagada_req_body(req_h: u64, out: u8[>..]&);

extern fn sagada_req_clear_params(req_h: u64);
extern fn sagada_req_add_param(req_h: u64, key: const u8[:], val: const u8[:]);
extern fn sagada_req_param_count(req_h: u64) -> i64;
extern fn sagada_req_param_get(req_h: u64, key: const u8[:], out: u8[>..]&) -> bool;

extern fn sagada_req_ext_set(req_h: u64, key: const u8[:], val: const u8[:]);
extern fn sagada_req_ext_get(req_h: u64, key: const u8[:], out: u8[>..]&) -> bool;
extern fn sagada_req_ext_set_i64(req_h: u64, key: const u8[:], val: i64);
extern fn sagada_req_ext_get_i64(req_h: u64, key: const u8[:], val_out: i64&) -> bool;
extern fn sagada_req_set_mw_cfg(req_h: u64, cfg: const u8[:]);
extern fn sagada_req_mw_cfg(req_h: u64, out: u8[>..]&);

extern fn sagada_resp_create(status: i64) -> u64;
extern fn sagada_resp_destroy(resp_h: u64);
extern fn sagada_resp_set_status(resp_h: u64, status: i64);
extern fn sagada_resp_status(resp_h: u64) -> i64;
extern fn sagada_resp_set_header(resp_h: u64, key: const u8[:], val: const u8[:]);
extern fn sagada_resp_append_header(resp_h: u64, key: const u8[:], val: const u8[:]);
extern fn sagada_resp_has_header(resp_h: u64, key: const u8[:]) -> bool;
extern fn sagada_resp_header_get(resp_h: u64, key: const u8[:], out: u8[>..]&) -> bool;
extern fn sagada_resp_header_count(resp_h: u64) -> i64;
extern fn sagada_resp_header_key_at(resp_h: u64, idx: i64, out: u8[>..]&) -> bool;
extern fn sagada_resp_header_val_at(resp_h: u64, idx: i64, out: u8[>..]&) -> bool;
extern fn sagada_resp_set_body(resp_h: u64, data: const u8[:]);
extern fn sagada_resp_append_body(resp_h: u64, data: const u8[:]);
extern fn sagada_resp_body_len(resp_h: u64) -> i64;
extern fn sagada_resp_body(resp_h: u64, out: u8[>..]&);
extern fn sagada_resp_set_upgraded(resp_h: u64, upgraded: bool);
extern fn sagada_resp_is_upgraded(resp_h: u64) -> bool;
extern fn sagada_resp_set_head_only(resp_h: u64, head_only: bool);
extern fn sagada_resp_is_head_only(resp_h: u64) -> bool;
extern fn sagada_resp_set_close(resp_h: u64, close_conn: bool);
extern fn sagada_resp_should_close(resp_h: u64) -> bool;

// ============================================================================
// Pure-Goose ASCII, Method, Status, URL, Number & Base64 Codecs
// ============================================================================

fn http_tolower(c: u8) -> u8 {
    if c >= 'A' && c <= 'Z' { return c + 32; }
    return c;
}

fn http_hex_val(c: u8) -> i64 {
    if c >= '0' && c <= '9' { return c - '0'; }
    if c >= 'a' && c <= 'f' { return (c - 'a') + 10; }
    if c >= 'A' && c <= 'F' { return (c - 'A') + 10; }
    return -1;
}

fn http_append_i64(out: u8[>..]&, val: i64) {
    if val == 0 {
        out.push('0');
        return;
    }
    var u: u64 = 0;
    if val < 0 {
        out.push('-');
        u = 0 - (val as u64);
    } else {
        u = val as u64;
    }
    var tmp: u8[24] = [0; 24];
    var n: i64 = 0;
    while u > 0 {
        tmp[n] = ('0' + (u % 10)) as u8;
        u = u / 10;
        n += 1;
    }
    while n > 0 {
        n -= 1;
        out.push(tmp[n]);
    }
}

fn sagada_ascii_ieq(a: const u8[:], b: const u8[:]) -> bool {
    if a.len != b.len { return false; }
    var i: i64 = 0;
    while i < a.len {
        if http_tolower(a[i]) != http_tolower(b[i]) { return false; }
        i += 1;
    }
    return true;
}

fn sagada_ascii_istarts_with(s: const u8[:], prefix: const u8[:]) -> bool {
    if prefix.len > s.len { return false; }
    return sagada_ascii_ieq(s[0..prefix.len], prefix);
}

fn http_contains_token_ci(val: const u8[:], tok: const u8[:]) -> bool {
    var i: i64 = 0;
    while i < val.len {
        while i < val.len && (val[i] == ' ' || val[i] == '\t' || val[i] == ',') {
            i += 1;
        }
        let start = i;
        while i < val.len && val[i] != ',' {
            i += 1;
        }
        var end = i;
        while end > start && (val[end - 1] == ' ' || val[end - 1] == '\t') {
            end -= 1;
        }
        if sagada_ascii_ieq(val[start..end], tok) { return true; }
    }
    return false;
}

// Strict RFC 9110 §8.6 Content-Length parser: 1*DIGIT only (rejects '+5', '-1', spaces, overflow).
fn http_parse_strict_cl(s: const u8[:], out_val: i64&) -> bool {
    if s.len == 0 { return false; }
    let max_i64: i64 = 9223372036854775807;
    var acc: i64 = 0;
    var i: i64 = 0;
    while i < s.len {
        let c = s[i];
        if c < '0' || c > '9' { return false; }
        let d = (c - '0') as i64;
        if acc > (max_i64 - d) / 10 { return false; }
        acc = acc * 10 + d;
        i += 1;
    }
    out_val = acc;
    return true;
}

// Strict RFC 9112 §6.3 Transfer-Encoding validator: only a single `chunked` token is supported.
// Rejects `gzip`, `chunked, gzip`, `chunked, chunked`, empty, or any extra/unknown codings.
fn http_validate_te_chunked_only(val: const u8[:]) -> bool {
    var tokens: i64 = 0;
    var i: i64 = 0;
    while i < val.len {
        while i < val.len && (val[i] == ' ' || val[i] == '\t') { i += 1; }
        let start = i;
        while i < val.len && val[i] != ',' { i += 1; }
        var end = i;
        while end > start && (val[end - 1] == ' ' || val[end - 1] == '\t') { end -= 1; }
        if end <= start { return false; }
        if !sagada_ascii_ieq(val[start..end], "chunked") { return false; }
        tokens += 1;
        if tokens > 1 { return false; }
        if i < val.len && val[i] == ',' {
            i += 1;
            if i == val.len { return false; } // trailing comma
        }
    }
    return tokens == 1;
}

fn sagada_method_parse(s: const u8[:]) -> i64 {
    if s == "GET"     { return METHOD_GET; }
    if s == "POST"    { return METHOD_POST; }
    if s == "PUT"     { return METHOD_PUT; }
    if s == "PATCH"   { return METHOD_PATCH; }
    if s == "DELETE"  { return METHOD_DELETE; }
    if s == "HEAD"    { return METHOD_HEAD; }
    if s == "OPTIONS" { return METHOD_OPTIONS; }
    if s == "TRACE"   { return METHOD_TRACE; }
    if s == "CONNECT" { return METHOD_CONNECT; }
    return -1;
}

fn method_from_name(s: const u8[:]) -> i64 {
    if sagada_ascii_ieq(s, "GET")     { return METHOD_GET; }
    if sagada_ascii_ieq(s, "POST")    { return METHOD_POST; }
    if sagada_ascii_ieq(s, "PUT")     { return METHOD_PUT; }
    if sagada_ascii_ieq(s, "PATCH")   { return METHOD_PATCH; }
    if sagada_ascii_ieq(s, "DELETE")  { return METHOD_DELETE; }
    if sagada_ascii_ieq(s, "HEAD")    { return METHOD_HEAD; }
    if sagada_ascii_ieq(s, "OPTIONS") { return METHOD_OPTIONS; }
    if sagada_ascii_ieq(s, "TRACE")   { return METHOD_TRACE; }
    if sagada_ascii_ieq(s, "CONNECT") { return METHOD_CONNECT; }
    if sagada_ascii_ieq(s, "ANY") || s == "*" { return METHOD_ANY; }
    return -1;
}

fn sagada_method_to_str(method: i64, out: u8[>..]&) {
    if method == METHOD_GET     { out.append("GET"); return; }
    if method == METHOD_POST    { out.append("POST"); return; }
    if method == METHOD_PUT     { out.append("PUT"); return; }
    if method == METHOD_PATCH   { out.append("PATCH"); return; }
    if method == METHOD_DELETE  { out.append("DELETE"); return; }
    if method == METHOD_HEAD    { out.append("HEAD"); return; }
    if method == METHOD_OPTIONS { out.append("OPTIONS"); return; }
    if method == METHOD_TRACE   { out.append("TRACE"); return; }
    if method == METHOD_CONNECT { out.append("CONNECT"); return; }
    out.append("ANY");
}

fn sagada_status_reason(status: i64, out: u8[>..]&) {
    if status == 100 { out.append("Continue"); return; }
    if status == 101 { out.append("Switching Protocols"); return; }
    if status == 104 { out.append("Upload Resumption Supported"); return; }
    if status == 200 { out.append("OK"); return; }
    if status == 201 { out.append("Created"); return; }
    if status == 202 { out.append("Accepted"); return; }
    if status == 204 { out.append("No Content"); return; }
    if status == 206 { out.append("Partial Content"); return; }
    if status == 301 { out.append("Moved Permanently"); return; }
    if status == 302 { out.append("Found"); return; }
    if status == 303 { out.append("See Other"); return; }
    if status == 304 { out.append("Not Modified"); return; }
    if status == 307 { out.append("Temporary Redirect"); return; }
    if status == 308 { out.append("Permanent Redirect"); return; }
    if status == 400 { out.append("Bad Request"); return; }
    if status == 401 { out.append("Unauthorized"); return; }
    if status == 403 { out.append("Forbidden"); return; }
    if status == 404 { out.append("Not Found"); return; }
    if status == 405 { out.append("Method Not Allowed"); return; }
    if status == 406 { out.append("Not Acceptable"); return; }
    if status == 408 { out.append("Request Timeout"); return; }
    if status == 409 { out.append("Conflict"); return; }
    if status == 410 { out.append("Gone"); return; }
    if status == 411 { out.append("Length Required"); return; }
    if status == 412 { out.append("Precondition Failed"); return; }
    if status == 413 { out.append("Payload Too Large"); return; }
    if status == 414 { out.append("URI Too Long"); return; }
    if status == 415 { out.append("Unsupported Media Type"); return; }
    if status == 416 { out.append("Range Not Satisfiable"); return; }
    if status == 417 { out.append("Expectation Failed"); return; }
    if status == 418 { out.append("I'm a teapot"); return; }
    if status == 422 { out.append("Unprocessable Entity"); return; }
    if status == 426 { out.append("Upgrade Required"); return; }
    if status == 429 { out.append("Too Many Requests"); return; }
    if status == 431 { out.append("Request Header Fields Too Large"); return; }
    if status == 500 { out.append("Internal Server Error"); return; }
    if status == 501 { out.append("Not Implemented"); return; }
    if status == 502 { out.append("Bad Gateway"); return; }
    if status == 503 { out.append("Service Unavailable"); return; }
    if status == 504 { out.append("Gateway Timeout"); return; }
    out.append("OK");
}

fn sagada_url_decode(inp: const u8[:], plus_as_space: bool, out: u8[>..]&) {
    var i: i64 = 0;
    while i < inp.len {
        let c = inp[i];
        if c == '%' && i + 2 < inp.len {
            let hi = http_hex_val(inp[i + 1]);
            let lo = http_hex_val(inp[i + 2]);
            if hi >= 0 && lo >= 0 {
                out.push(((hi << 4) | lo) as u8);
                i += 3;
                continue;
            }
        } else if plus_as_space && c == '+' {
            out.push(' ');
            i += 1;
            continue;
        }
        out.push(c);
        i += 1;
    }
}

fn sagada_url_encode(inp: const u8[:], out: u8[>..]&) {
    let hex = "0123456789ABCDEF";
    var i: i64 = 0;
    while i < inp.len {
        let c = inp[i];
        if (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') ||
           (c >= '0' && c <= '9') || c == '-' || c == '_' || c == '.' || c == '~' {
            out.push(c);
        } else {
            out.push('%');
            out.push(hex[(c >> 4) & 0x0F]);
            out.push(hex[c & 0x0F]);
        }
        i += 1;
    }
}

fn sagada_parse_i64(s: const u8[:], out_val: i64&) -> bool {
    let v, ok = parse_int(s, 10);
    if !ok { return false; }
    out_val = v;
    return true;
}

fn sagada_parse_f64(s: const u8[:], out_val: f64&) -> bool {
    if s.len <= 0 || s.len > 128 { return false; }
    if s[0] == ' ' || s[0] == '\t' { return false; }
    let v, ok = parse_flt(s);
    if !ok { return false; }
    // Reject NaN and +/-Infinity
    if !(v == v) || v == (1.0 / 0.0) || v == (-1.0 / 0.0) { return false; }
    out_val = v;
    return true;
}

fn sagada_base64_encode(inp: const u8[:], out: u8[>..]&) {
    base64::encode(out, inp);
}

fn http_b64_val(c: u8) -> i64 {
    if c >= 'A' && c <= 'Z' { return c - 'A'; }
    if c >= 'a' && c <= 'z' { return (c - 'a') + 26; }
    if c >= '0' && c <= '9' { return (c - '0') + 52; }
    if c == '+' { return 62; }
    if c == '/' { return 63; }
    return -1;
}

fn sagada_base64_decode(inp: const u8[:], out: u8[>..]&) -> bool {
    if inp.len == 0 { return true; }
    var tmp: u8[>..] = [];
    var acc: u32 = 0;
    var bits: i64 = 0;
    var i: i64 = 0;
    while i < inp.len {
        let c = inp[i];
        i += 1;
        if c == ' ' || c == '\t' || c == '\r' || c == '\n' { continue; }
        if c == '=' { break; }
        let v = http_b64_val(c);
        if v < 0 { return false; }
        acc = (acc << 6) | (v as u32);
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            tmp.push(((acc >> (bits as u32)) & 0xFF) as u8);
        }
    }
    out.append(tmp[..]);
    return true;
}

// ============================================================================
// Pure-Goose HTTP/1.1 Request-Line, Header & Chunked-Encoding Parsers
// ============================================================================

fn sagada_req_parse_head(req_h: u64, data: const u8[:],
                         max_headers_in: i64, max_header_bytes_in: i64,
                         max_uri_bytes_in: i64) -> i64 {
    if req_h == 0 { return -400; }
    let max_headers      = if max_headers_in > 0 { max_headers_in } else { 100 };
    let max_header_bytes = if max_header_bytes_in > 0 { max_header_bytes_in } else { 65536 };
    let max_uri_bytes    = if max_uri_bytes_in > 0 { max_uri_bytes_in } else { 8192 };

    // Locate strict CRLF header block terminator ("\r\n\r\n") and reject bare LF / stray CR
    // per RFC 9112 §2.2 (prevents HTTP/1.1 request smuggling).
    var head_end: i64 = -1;
    var i: i64 = 0;
    while i < data.len {
        let c = data[i];
        if c == '\n' {
            if i == 0 || data[i - 1] != '\r' { return -400; }
        } else if c == '\r' {
            if i + 1 < data.len && data[i + 1] != '\n' { return -400; }
            if i + 3 < data.len &&
               data[i + 1] == '\n' && data[i + 2] == '\r' && data[i + 3] == '\n' {
                head_end = i;
                break;
            }
        }
        i += 1;
    }
    if head_end < 0 {
        if data.len > max_header_bytes { return -431; }
        return 0;
    }
    let total_head = head_end + 4;
    if total_head > max_header_bytes { return -431; }

    sagada_req_reset(req_h);

    // Parse request line: METHOD SP TARGET SP HTTP/1.x (strict CRLF delimited)
    var line_end: i64 = 0;
    while line_end < head_end && data[line_end] != '\n' { line_end += 1; }
    var rline_len = line_end;
    if line_end < head_end {
        if rline_len == 0 || data[rline_len - 1] != '\r' { return -400; }
        rline_len -= 1;
    }
    if rline_len <= 0 { return -400; }

    var sp1: i64 = -1;
    i = 0;
    while i < rline_len {
        if data[i] == ' ' { sp1 = i; break; }
        i += 1;
    }
    if sp1 <= 0 { return -400; }
    var sp2: i64 = -1;
    i = sp1 + 1;
    while i < rline_len {
        if data[i] == ' ' { sp2 = i; break; }
        i += 1;
    }
    if sp2 <= sp1 + 1 { return -400; }

    let method = sagada_method_parse(data[0..sp1]);
    if method < 0 { return -400; }

    let target = data[sp1 + 1..sp2];
    if target.len > max_uri_bytes { return -414; }

    let ver = data[sp2 + 1..rline_len];
    var http_minor: i64 = 1;
    var keep_alive = true;
    if ver == "HTTP/1.1" {
        http_minor = 1;
        keep_alive = true;
    } else if ver == "HTTP/1.0" {
        http_minor = 0;
        keep_alive = false;
    } else {
        return -400;
    }

    // Parse headers
    var pos = line_end + 1;
    var has_cl = false;
    var cl_val: i64 = 0;
    var has_te = false;
    var is_chunked = false;
    var expect_continue = false;
    var hdr_count: i64 = 0;

    while pos < head_end {
        var nl = pos;
        while nl < head_end && data[nl] != '\n' { nl += 1; }
        var lend = nl;
        if nl < head_end {
            if lend <= pos || data[lend - 1] != '\r' { return -400; }
            lend -= 1;
        }
        if lend == pos {
            pos = nl + 1;
            continue;
        }
        hdr_count += 1;
        if hdr_count > max_headers { return -431; }

        var colon: i64 = -1;
        i = pos;
        while i < lend {
            if data[i] == ':' { colon = i; break; }
            i += 1;
        }
        if colon <= pos { return -400; }

        let k = data[pos..colon];
        i = 0;
        while i < k.len {
            if k[i] == ' ' || k[i] == '\t' { return -400; }
            i += 1;
        }

        var vstart = colon + 1;
        while vstart < lend && (data[vstart] == ' ' || data[vstart] == '\t') { vstart += 1; }
        var vend = lend;
        while vend > vstart && (data[vend - 1] == ' ' || data[vend - 1] == '\t') { vend -= 1; }
        let v = data[vstart..vend];

        sagada_req_add_header(req_h, k, v);

        if sagada_ascii_ieq(k, "content-length") {
            var parsed: i64 = 0;
            if !http_parse_strict_cl(v, parsed) { return -400; }
            if has_cl && parsed != cl_val { return -400; }
            has_cl = true;
            cl_val = parsed;
        } else if sagada_ascii_ieq(k, "transfer-encoding") {
            if has_te || !http_validate_te_chunked_only(v) { return -400; }
            has_te = true;
            is_chunked = true;
        } else if sagada_ascii_ieq(k, "connection") {
            if http_contains_token_ci(v, "close") {
                keep_alive = false;
            } else if http_contains_token_ci(v, "keep-alive") {
                keep_alive = true;
            }
        } else if sagada_ascii_ieq(k, "expect") {
            if sagada_ascii_ieq(v, "100-continue") {
                expect_continue = true;
            }
        }
        pos = nl + 1;
    }

    // RFC 9112 §6.3: reject messages containing both Content-Length and Transfer-Encoding.
    if has_cl && has_te { return -400; }

    // RFC 9112 §6.3: HTTP/1.0 does not define chunked framing; do not keep connection alive.
    if http_minor == 0 && is_chunked {
        keep_alive = false;
    }

    let content_length = if is_chunked { -1 } else if has_cl { cl_val } else { 0 };
    sagada_req_set_head_meta(req_h, method, http_minor, keep_alive, is_chunked,
                             expect_continue, content_length, target);
    return total_head;
}

fn sagada_req_feed_head_line(req_h: u64, line: const u8[:],
                             max_headers: i64, max_header_bytes_in: i64,
                             max_uri_bytes: i64) -> i64 {
    if req_h == 0 { return -400; }
    // Strict CRLF line ending check (reject bare-LF request lines/headers).
    if line.len < 2 || line[line.len - 2] != '\r' || line[line.len - 1] != '\n' {
        sagada_req_head_acc_clear(req_h);
        return -400;
    }
    let max_header_bytes = if max_header_bytes_in > 0 { max_header_bytes_in } else { 65536 };
    let acc_rc = sagada_req_head_acc_append(req_h, line, max_header_bytes);
    if acc_rc < 0 { return acc_rc; }

    let is_blank = line.len == 2 && line[0] == '\r' && line[1] == '\n';
    if !is_blank { return 0; }

    var copy: u8[>..] = [];
    sagada_req_head_acc_read(req_h, copy);
    let rc = sagada_req_parse_head(req_h, copy[..], max_headers, max_header_bytes, max_uri_bytes);
    if rc < 0 { return rc; }
    return if rc > 0 { 1 } else { -400 };
}

const HTTP_CHK_SIZE: i64     = 0;
const HTTP_CHK_DATA: i64     = 1;
const HTTP_CHK_DATA_CR: i64  = 2;
const HTTP_CHK_DATA_LF: i64  = 3;
const HTTP_CHK_TRAILERS: i64 = 4;
const HTTP_CHK_DONE: i64     = 5;
const HTTP_MAX_TRAILERS: i64 = 100;

fn http_is_tchar(c: u8) -> bool {
    if (c >= '0' && c <= '9') || (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') {
        return true;
    }
    return c == '!' || c == '#' || c == '$' || c == '%' || c == '&' || c == '\'' ||
           c == '*' || c == '+' || c == '-' || c == '.' || c == '^' || c == '_' ||
           c == '`' || c == '|' || c == '~';
}

// RFC 9112 §7.1.1: chunk-ext = *( BWS ";" BWS chunk-ext-name [ BWS "=" BWS chunk-ext-val ] )
fn http_validate_chunk_ext(s: const u8[:]) -> bool {
    var p: i64 = 0;
    while p < s.len && (s[p] == ' ' || s[p] == '\t') { p += 1; }
    while p < s.len {
        if s[p] != ';' { return false; }
        p += 1;
        while p < s.len && (s[p] == ' ' || s[p] == '\t') { p += 1; }
        let name_start = p;
        while p < s.len && http_is_tchar(s[p]) { p += 1; }
        if p == name_start { return false; }
        while p < s.len && (s[p] == ' ' || s[p] == '\t') { p += 1; }
        if p < s.len && s[p] == '=' {
            p += 1;
            while p < s.len && (s[p] == ' ' || s[p] == '\t') { p += 1; }
            if p >= s.len { return false; }
            if s[p] == '"' {
                p += 1;
                var closed = false;
                while p < s.len {
                    let ch = s[p];
                    if ch == '\\' {
                        p += 1;
                        if p >= s.len { return false; }
                        let esc = s[p];
                        if esc != '\t' && (esc < 0x20 || esc == 0x7F) { return false; }
                        p += 1;
                    } else if ch == '"' {
                        p += 1;
                        closed = true;
                        break;
                    } else {
                        if ch != '\t' && (ch < 0x20 || ch == 0x7F) { return false; }
                        p += 1;
                    }
                }
                if !closed { return false; }
            } else {
                let val_start = p;
                while p < s.len && http_is_tchar(s[p]) { p += 1; }
                if p == val_start { return false; }
            }
            while p < s.len && (s[p] == ' ' || s[p] == '\t') { p += 1; }
        }
    }
    return true;
}

// Validate RFC 9110 trailer field-line (`field-name ":" OWS field-value OWS`).
fn http_validate_trailer_line(s: const u8[:]) -> bool {
    var colon: i64 = -1;
    var i: i64 = 0;
    while i < s.len {
        let ch = s[i];
        if ch == '\r' { return false; }
        if colon < 0 {
            if ch == ':' {
                colon = i;
            } else if !http_is_tchar(ch) {
                return false;
            }
        } else {
            if ch != '\t' && (ch < 0x20 || ch == 0x7F) {
                return false;
            }
        }
        i += 1;
    }
    return colon > 0;
}

fn sagada_req_feed_chunked(req_h: u64, data: const u8[:],
                           max_body_bytes: i64, consumed_out: i64&) -> i64 {
    if req_h == 0 { return -400; }
    var state: i64 = 0;
    var rem: i64 = 0;
    var line: u8[>..] = [];
    sagada_req_chk_get(req_h, state, rem, line);

    let max_i64: i64 = 9223372036854775807;
    var i: i64 = 0;
    while i < data.len && state != HTTP_CHK_DONE {
        let c = data[i];
        if state == HTTP_CHK_SIZE {
            i += 1;
            if c == '\n' {
                if line.len == 0 || line[line.len - 1] != '\r' {
                    sagada_req_chk_set(req_h, state, rem, line[..]);
                    consumed_out = i;
                    return -400;
                }
                let llen = line.len - 1;
                var cr_chk: i64 = 0;
                while cr_chk < llen {
                    if line[cr_chk] == '\r' {
                        sagada_req_chk_set(req_h, state, rem, line[..]);
                        consumed_out = i;
                        return -400;
                    }
                    cr_chk += 1;
                }
                var sz: i64 = 0;
                var digits: i64 = 0;
                var k: i64 = 0;
                while k < llen {
                    let ch = line[k];
                    if ch == ';' || ch == ' ' || ch == '\t' { break; }
                    let hv = http_hex_val(ch);
                    if hv < 0 {
                        sagada_req_chk_set(req_h, state, rem, line[..]);
                        consumed_out = i;
                        return -400;
                    }
                    if sz > (max_i64 - hv) / 16 {
                        sagada_req_chk_set(req_h, state, rem, line[..]);
                        consumed_out = i;
                        return -413;
                    }
                    sz = sz * 16 + hv;
                    digits += 1;
                    k += 1;
                }
                let ext_ok = http_validate_chunk_ext(line[k..llen]);
                line.resize(0);
                if digits == 0 || !ext_ok {
                    sagada_req_chk_set(req_h, state, rem, line[..]);
                    consumed_out = i;
                    return -400;
                }
                if sz == 0 {
                    rem = 0;
                    state = HTTP_CHK_TRAILERS;
                } else {
                    let cur_body = sagada_req_body_len(req_h);
                    if max_body_bytes > 0 &&
                       (cur_body > max_body_bytes || sz > max_body_bytes - cur_body) {
                        sagada_req_chk_set(req_h, state, rem, line[..]);
                        consumed_out = i;
                        return -413;
                    }
                    rem = sz;
                    state = HTTP_CHK_DATA;
                }
            } else {
                if line.len > 1024 {
                    sagada_req_chk_set(req_h, state, rem, line[..]);
                    consumed_out = i;
                    return -400;
                }
                line.push(c);
            }
        } else if state == HTTP_CHK_DATA {
            let avail = data.len - i;
            let take = if avail < rem { avail } else { rem };
            let rc = sagada_req_append_body(req_h, data[i..i + take], max_body_bytes);
            if rc < 0 {
                sagada_req_chk_set(req_h, state, rem, line[..]);
                consumed_out = i;
                return rc;
            }
            i += take;
            rem -= take;
            if rem == 0 {
                state = HTTP_CHK_DATA_CR;
            }
        } else if state == HTTP_CHK_DATA_CR {
            i += 1;
            if c == '\r' {
                state = HTTP_CHK_DATA_LF;
            } else {
                sagada_req_chk_set(req_h, state, rem, line[..]);
                consumed_out = i;
                return -400;
            }
        } else if state == HTTP_CHK_DATA_LF {
            i += 1;
            if c != '\n' {
                sagada_req_chk_set(req_h, state, rem, line[..]);
                consumed_out = i;
                return -400;
            }
            state = HTTP_CHK_SIZE;
        } else if state == HTTP_CHK_TRAILERS {
            i += 1;
            if c == '\n' {
                if line.len == 0 || line[line.len - 1] != '\r' {
                    sagada_req_chk_set(req_h, state, rem, line[..]);
                    consumed_out = i;
                    return -400;
                }
                let llen = line.len - 1;
                if llen == 0 {
                    line.resize(0);
                    state = HTTP_CHK_DONE;
                } else {
                    let tr_ok = http_validate_trailer_line(line[..llen]);
                    line.resize(0);
                    if !tr_ok {
                        sagada_req_chk_set(req_h, state, rem, line[..]);
                        consumed_out = i;
                        return -400;
                    }
                    rem += 1;
                    if rem > HTTP_MAX_TRAILERS {
                        sagada_req_chk_set(req_h, state, rem, line[..]);
                        consumed_out = i;
                        return -431;
                    }
                }
            } else {
                if line.len > 4096 {
                    sagada_req_chk_set(req_h, state, rem, line[..]);
                    consumed_out = i;
                    return -431;
                }
                line.push(c);
            }
        } else {
            break;
        }
    }
    sagada_req_chk_set(req_h, state, rem, line[..]);
    consumed_out = i;
    return if state == HTTP_CHK_DONE { 1 } else { 0 };
}

// ============================================================================
// Pure-Goose Parse-Once Cached Query, Form, Cookie & Multipart Parsers
// ============================================================================

fn http_ensure_query_cache(req_h: u64) {
    if req_h == 0 || sagada_req_qcache_ready(req_h) { return; }
    var rq: u8[>..] = [];
    sagada_req_raw_query(req_h, rq);
    let src = rq[..];
    var dk: u8[>..] = [];
    var dv: u8[>..] = [];
    var i: i64 = 0;
    while i < src.len {
        var amp = i;
        while amp < src.len && src[amp] != '&' { amp += 1; }
        if amp > i {
            var eq: i64 = -1;
            var k = i;
            while k < amp {
                if src[k] == '=' { eq = k; break; }
                k += 1;
            }
            dk.resize(0);
            dv.resize(0);
            if eq >= 0 {
                sagada_url_decode(src[i..eq], true, dk);
                sagada_url_decode(src[eq + 1..amp], true, dv);
            } else {
                sagada_url_decode(src[i..amp], true, dk);
            }
            if !sagada_req_qcache_push(req_h, dk[..], dv[..]) { break; }
        }
        i = amp + 1;
    }
    sagada_req_qcache_mark_ready(req_h);
}

fn http_ensure_form_cache(req_h: u64) {
    if req_h == 0 || sagada_req_fcache_ready(req_h) { return; }
    if !sagada_req_is_form_ct(req_h) {
        sagada_req_fcache_mark_ready(req_h);
        return;
    }
    var body: u8[>..] = [];
    sagada_req_body(req_h, body);
    let src = body[..];
    var dk: u8[>..] = [];
    var dv: u8[>..] = [];
    var i: i64 = 0;
    while i < src.len {
        var amp = i;
        while amp < src.len && src[amp] != '&' { amp += 1; }
        if amp > i {
            var eq: i64 = -1;
            var k = i;
            while k < amp {
                if src[k] == '=' { eq = k; break; }
                k += 1;
            }
            dk.resize(0);
            dv.resize(0);
            if eq >= 0 {
                sagada_url_decode(src[i..eq], true, dk);
                sagada_url_decode(src[eq + 1..amp], true, dv);
            } else {
                sagada_url_decode(src[i..amp], true, dk);
            }
            if !sagada_req_fcache_push(req_h, dk[..], dv[..]) { break; }
        }
        i = amp + 1;
    }
    sagada_req_fcache_mark_ready(req_h);
}

fn sagada_req_query_count(req_h: u64) -> i64 {
    if req_h == 0 { return 0; }
    http_ensure_query_cache(req_h);
    return sagada_req_qcache_count(req_h);
}

fn sagada_req_query_get(req_h: u64, key: const u8[:], out: u8[>..]&) -> bool {
    if req_h == 0 { return false; }
    http_ensure_query_cache(req_h);
    return sagada_req_qcache_get_at(req_h, key, 0, out);
}

fn sagada_req_query_count_for(req_h: u64, key: const u8[:]) -> i64 {
    if req_h == 0 { return 0; }
    http_ensure_query_cache(req_h);
    return sagada_req_qcache_count_for(req_h, key);
}

fn sagada_req_query_get_at(req_h: u64, key: const u8[:], idx: i64, out: u8[>..]&) -> bool {
    if req_h == 0 { return false; }
    http_ensure_query_cache(req_h);
    return sagada_req_qcache_get_at(req_h, key, idx, out);
}

fn sagada_req_form_get(req_h: u64, key: const u8[:], out: u8[>..]&) -> bool {
    if req_h == 0 { return false; }
    http_ensure_form_cache(req_h);
    return sagada_req_fcache_get(req_h, key, out);
}

fn sagada_req_form_count_for(req_h: u64, key: const u8[:]) -> i64 {
    if req_h == 0 { return 0; }
    http_ensure_form_cache(req_h);
    return sagada_req_fcache_count_for(req_h, key);
}

fn sagada_req_form_get_at(req_h: u64, key: const u8[:], idx: i64, out: u8[>..]&) -> bool {
    if req_h == 0 { return false; }
    http_ensure_form_cache(req_h);
    return sagada_req_fcache_get_at(req_h, key, idx, out);
}

fn sagada_req_cookie_get(req_h: u64, name: const u8[:], out: u8[>..]&) -> bool {
    if req_h == 0 { return false; }
    let hcount = sagada_req_header_count_for(req_h, "cookie");
    var val: u8[>..] = [];
    var h: i64 = 0;
    while h < hcount {
        val.resize(0);
        if sagada_req_header_get_at(req_h, "cookie", h, val) {
            let s = val[..];
            var i: i64 = 0;
            while i < s.len {
                while i < s.len && (s[i] == ' ' || s[i] == '\t' || s[i] == ';') { i += 1; }
                var semi = i;
                while semi < s.len && s[semi] != ';' { semi += 1; }
                var eq: i64 = -1;
                var k = i;
                while k < semi {
                    if s[k] == '=' { eq = k; break; }
                    k += 1;
                }
                if eq > i {
                    var kend = eq;
                    while kend > i && (s[kend - 1] == ' ' || s[kend - 1] == '\t') { kend -= 1; }
                    if s[i..kend] == name {
                        var vstart = eq + 1;
                        while vstart < semi && (s[vstart] == ' ' || s[vstart] == '\t') { vstart += 1; }
                        var vend = semi;
                        while vend > vstart && (s[vend - 1] == ' ' || s[vend - 1] == '\t') { vend -= 1; }
                        if vend - vstart >= 2 && s[vstart] == '"' && s[vend - 1] == '"' {
                            vstart += 1;
                            vend -= 1;
                        }
                        out.append(s[vstart..vend]);
                        return true;
                    }
                }
                i = semi + 1;
            }
        }
        h += 1;
    }
    return false;
}

// Multipart (multipart/*) single-pass cached parser with linear-time O(N) KMP search
fn http_kmp_build(pat: const u8[:], lps: i64[:]) {
    lps[0] = 0;
    var len: i64 = 0;
    var i: i64 = 1;
    while i < pat.len {
        if pat[i] == pat[len] {
            len += 1;
            lps[i] = len;
            i += 1;
        } else if len > 0 {
            len = lps[len - 1];
        } else {
            lps[i] = 0;
            i += 1;
        }
    }
}

fn http_kmp_find(hay: const u8[:], start: i64, pat: const u8[:], lps: const i64[:]) -> i64 {
    if pat.len <= 0 || start < 0 || start > hay.len - pat.len { return -1; }
    var i = start;
    var j: i64 = 0;
    while i < hay.len {
        if hay[i] == pat[j] {
            i += 1;
            j += 1;
            if j == pat.len { return i - pat.len; }
        } else if j > 0 {
            j = lps[j - 1];
        } else {
            i += 1;
        }
    }
    return -1;
}

fn http_extract_quoted_param(s: const u8[:], param: const u8[:], out: u8[>..]&) -> bool {
    var i: i64 = 0;
    while i < s.len {
        if i + param.len + 1 <= s.len &&
           sagada_ascii_ieq(s[i..i + param.len], param) && s[i + param.len] == '=' {
            if i > 0 && s[i - 1] != ';' && s[i - 1] != ' ' && s[i - 1] != '\t' {
                i += 1;
                continue;
            }
            var v = i + param.len + 1;
            if v < s.len && s[v] == '"' {
                v += 1;
                var end = v;
                while end < s.len && s[end] != '"' { end += 1; }
                out.append(s[v..end]);
                return true;
            } else {
                var end = v;
                while end < s.len && s[end] != ';' && s[end] != ' ' && s[end] != '\t' &&
                      s[end] != '\r' && s[end] != '\n' {
                    end += 1;
                }
                out.append(s[v..end]);
                return true;
            }
        }
        i += 1;
    }
    return false;
}

fn http_ensure_multipart_cache(req_h: u64) {
    if req_h == 0 || sagada_req_mcache_ready(req_h) { return; }
    var bnd: u8[>..] = [];
    if !sagada_req_multipart_boundary(req_h, bnd) || bnd.len == 0 || bnd.len > 70 {
        sagada_req_mcache_mark_ready(req_h);
        return;
    }

    var delim: u8[>..] = [];
    delim.append("--");
    delim.append(bnd[..]);
    var lps: i64[72] = [0; 72];
    http_kmp_build(delim[..], lps[..delim.len]);

    var body_buf: u8[>..] = [];
    sagada_req_body(req_h, body_buf);
    let body = body_buf[..];

    var pname: u8[>..] = [];
    var pfile: u8[>..] = [];
    var pct: u8[>..] = [];

    var pos = http_kmp_find(body, 0, delim[..], lps[..delim.len]);
    while pos >= 0 {
        pos += delim.len;
        if pos + 2 <= body.len && body[pos] == '-' && body[pos + 1] == '-' { break; }
        if pos + 2 <= body.len && body[pos] == '\r' && body[pos + 1] == '\n' { pos += 2; }
        else if pos < body.len && body[pos] == '\n' { pos += 1; }
        else { break; }

        let next = http_kmp_find(body, pos, delim[..], lps[..delim.len]);
        if next < 0 { break; }

        var part_end = next;
        if part_end >= pos + 2 && body[part_end - 2] == '\r' && body[part_end - 1] == '\n' {
            part_end -= 2;
        } else if part_end >= pos + 1 && body[part_end - 1] == '\n' {
            part_end -= 1;
        }

        var hsep: i64 = -1;
        var hsep_len: i64 = 0;
        var k = pos;
        while k < part_end {
            if k + 3 < part_end && body[k] == '\r' && body[k + 1] == '\n' &&
               body[k + 2] == '\r' && body[k + 3] == '\n' {
                hsep = k; hsep_len = 4; break;
            }
            if k + 1 < part_end && body[k] == '\n' && body[k + 1] == '\n' {
                hsep = k; hsep_len = 2; break;
            }
            k += 1;
        }
        if hsep >= 0 {
            pname.resize(0);
            pfile.resize(0);
            pct.resize(0);
            var hp = pos;
            while hp < hsep {
                var nl = hp;
                while nl < hsep && body[nl] != '\n' { nl += 1; }
                var le = nl;
                if le > hp && body[le - 1] == '\r' { le -= 1; }
                var col: i64 = -1;
                var c = hp;
                while c < le {
                    if body[c] == ':' { col = c; break; }
                    c += 1;
                }
                if col > hp {
                    let hk = body[hp..col];
                    var vs = col + 1;
                    while vs < le && (body[vs] == ' ' || body[vs] == '\t') { vs += 1; }
                    let hv = body[vs..le];
                    if sagada_ascii_ieq(hk, "content-disposition") {
                        pname.resize(0);
                        let _ = http_extract_quoted_param(hv, "name", pname);
                        pfile.resize(0);
                        let _ = http_extract_quoted_param(hv, "filename", pfile);
                    } else if sagada_ascii_ieq(hk, "content-type") {
                        pct.resize(0);
                        pct.append(hv);
                    }
                }
                hp = nl + 1;
            }
            let dstart = hsep + hsep_len;
            let dlen = if part_end > dstart { part_end - dstart } else { 0 };
            if !sagada_req_mcache_push(req_h, pname[..], pfile[..], pct[..], dstart, dlen) { break; }
        }
        pos = next;
    }
    sagada_req_mcache_mark_ready(req_h);
}

fn sagada_req_multipart_count(req_h: u64) -> i64 {
    if req_h == 0 { return 0; }
    http_ensure_multipart_cache(req_h);
    return sagada_req_mcache_count(req_h);
}

// Merge a token into response `Vary` headers, inspecting ALL existing `Vary` lines.
fn http_resp_append_vary(resp_h: u64, token: const u8[:]) {
    if resp_h == 0 || token.len == 0 { return; }
    let hc = sagada_resp_header_count(resp_h);
    var hk: u8[>..] = [];
    var hv: u8[>..] = [];
    var first_val: u8[>..] = [];
    var has_vary = false;
    var i: i64 = 0;
    while i < hc {
        hk.resize(0);
        if sagada_resp_header_key_at(resp_h, i, hk) && sagada_ascii_ieq(hk[..], "vary") {
            hv.resize(0);
            let _ = sagada_resp_header_val_at(resp_h, i, hv);
            if http_contains_token_ci(hv[..], "*") || http_contains_token_ci(hv[..], token) {
                return;
            }
            if !has_vary {
                has_vary = true;
                first_val.append(hv[..]);
            }
        }
        i += 1;
    }
    if has_vary && first_val.len > 0 {
        first_val.append(", ");
        first_val.append(token);
        sagada_resp_set_header(resp_h, "Vary", first_val[..]);
    } else {
        sagada_resp_set_header(resp_h, "Vary", token);
    }
}

fn sagada_req_multipart_name(req_h: u64, idx: i64, out: u8[>..]&) -> bool {
    if req_h == 0 || idx < 0 { return false; }
    http_ensure_multipart_cache(req_h);
    return sagada_req_mcache_name(req_h, idx, out);
}

fn sagada_req_multipart_filename(req_h: u64, idx: i64, out: u8[>..]&) -> bool {
    if req_h == 0 || idx < 0 { return false; }
    http_ensure_multipart_cache(req_h);
    let before = out.len;
    if !sagada_req_mcache_filename(req_h, idx, out) { return false; }
    return out.len > before;
}

fn sagada_req_multipart_content_type(req_h: u64, idx: i64, out: u8[>..]&) -> bool {
    if req_h == 0 || idx < 0 { return false; }
    http_ensure_multipart_cache(req_h);
    let before = out.len;
    if !sagada_req_mcache_ct(req_h, idx, out) { return false; }
    return out.len > before;
}

fn sagada_req_multipart_data(req_h: u64, idx: i64, out: u8[>..]&) -> bool {
    if req_h == 0 || idx < 0 { return false; }
    http_ensure_multipart_cache(req_h);
    return sagada_req_mcache_data(req_h, idx, out);
}

// ============================================================================
// Pure-Goose HTTP/1.1 Response Wire Serializer
// ============================================================================

fn sagada_resp_serialize(resp_h: u64, keep_alive: bool, out: u8[>..]&) {
    if resp_h == 0 { return; }
    let status = sagada_resp_status(resp_h);
    out.append("HTTP/1.1 ");
    http_append_i64(out, status);
    out.push(' ');
    sagada_status_reason(status, out);
    out.append("\r\n");

    var has_cl = false;
    var has_conn = false;
    var has_te = false;
    let hc = sagada_resp_header_count(resp_h);
    var hk: u8[>..] = [];
    var hv: u8[>..] = [];
    var i: i64 = 0;
    while i < hc {
        hk.resize(0);
        hv.resize(0);
        let _ = sagada_resp_header_key_at(resp_h, i, hk);
        let _ = sagada_resp_header_val_at(resp_h, i, hv);
        if sagada_ascii_ieq(hk[..], "content-length") { has_cl = true; }
        else if sagada_ascii_ieq(hk[..], "connection") { has_conn = true; }
        else if sagada_ascii_ieq(hk[..], "transfer-encoding") { has_te = true; }
        out.append(hk[..]);
        out.append(": ");
        out.append(hv[..]);
        out.append("\r\n");
        i += 1;
    }

    let no_body_status = (status >= 100 && status < 200) || status == 204 || status == 304;
    let blen = sagada_resp_body_len(resp_h);
    if !has_cl && !has_te && !no_body_status {
        out.append("Content-Length: ");
        http_append_i64(out, blen);
        out.append("\r\n");
    }
    if !has_conn {
        if keep_alive && !sagada_resp_should_close(resp_h) {
            out.append("Connection: keep-alive\r\n");
        } else {
            out.append("Connection: close\r\n");
        }
    }
    out.append("\r\n");

    if !no_body_status && !sagada_resp_is_head_only(resp_h) && blen > 0 {
        sagada_resp_body(resp_h, out);
    }
}

// ============================================================================
// Public HTTP Utility Wrappers
// ============================================================================

fn request_new() -> Request {
    return Request { handle: sagada_req_create() };
}

fn request_destroy(req: Request) {
    if req.handle != 0 { sagada_req_destroy(req.handle); }
}

fn response_destroy(res: Response) {
    if res.handle != 0 { sagada_resp_destroy(res.handle); }
}

fn method_name(m: i64) -> u8[>..] {
    var out: u8[>..] = [];
    sagada_method_to_str(m, out);
    return out;
}

fn parse_method(s: const u8[:]) -> i64 {
    return sagada_method_parse(s);
}

fn status_reason(code: i64) -> u8[>..] {
    var out: u8[>..] = [];
    sagada_status_reason(code, out);
    return out;
}

fn url_decode(s: const u8[:]) -> u8[>..] {
    var out: u8[>..] = [];
    sagada_url_decode(s, false, out);
    return out;
}

fn url_decode_query(s: const u8[:]) -> u8[>..] {
    var out: u8[>..] = [];
    sagada_url_decode(s, true, out);
    return out;
}

fn url_encode(s: const u8[:]) -> u8[>..] {
    var out: u8[>..] = [];
    sagada_url_encode(s, out);
    return out;
}

fn base64_encode(s: const u8[:]) -> u8[>..] {
    var out: u8[>..] = [];
    sagada_base64_encode(s, out);
    return out;
}

fn base64_decode(s: const u8[:]) -> u8[>..], bool {
    var out: u8[>..] = [];
    let ok = sagada_base64_decode(s, out);
    return out, ok;
}

fn parse_i64(s: const u8[:]) -> i64, bool {
    var v: i64 = 0;
    let ok = sagada_parse_i64(s, v);
    return v, ok;
}

fn parse_f64(s: const u8[:]) -> f64, bool {
    var v: f64 = 0.0;
    let ok = sagada_parse_f64(s, v);
    return v, ok;
}

fn parse_bool(s: const u8[:]) -> bool, bool {
    if sagada_ascii_ieq(s, "true") || s == "1" || sagada_ascii_ieq(s, "yes") {
        return true, true;
    }
    if sagada_ascii_ieq(s, "false") || s == "0" || sagada_ascii_ieq(s, "no") {
        return false, true;
    }
    return false, false;
}
