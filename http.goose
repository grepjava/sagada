// sagada/http.goose — Core HTTP types, constants, Request/Response/Context handles,
// and native C11 FFI bindings for HTTP/1.1 parsing, URL/Base64, and serialization.
namespace sagada;

import std;
import baguio;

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
// Native FFI Declarations (src/sagada_http.c)
// ============================================================================

extern fn sagada_req_create() -> u64;
extern fn sagada_req_destroy(req_h: u64);
extern fn sagada_req_reset(req_h: u64);
extern fn sagada_req_parse_head(req_h: u64, data: const u8[:],
                                max_headers: i64, max_header_bytes: i64,
                                max_uri_bytes: i64) -> i64;
extern fn sagada_req_feed_head_line(req_h: u64, line: const u8[:],
                                    max_headers: i64, max_header_bytes: i64,
                                    max_uri_bytes: i64) -> i64;
extern fn sagada_req_init_direct(req_h: u64, method: i64,
                                 target: const u8[:], body: const u8[:]);
extern fn sagada_req_add_header(req_h: u64, key: const u8[:], val: const u8[:]);
extern fn sagada_req_append_body(req_h: u64, data: const u8[:], max_body_bytes: i64) -> i64;
extern fn sagada_req_feed_chunked(req_h: u64, data: const u8[:],
                                  max_body_bytes: i64, consumed_out: i64&) -> i64;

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

extern fn sagada_req_query_count(req_h: u64) -> i64;
extern fn sagada_req_query_get(req_h: u64, key: const u8[:], out: u8[>..]&) -> bool;
extern fn sagada_req_query_count_for(req_h: u64, key: const u8[:]) -> i64;
extern fn sagada_req_query_get_at(req_h: u64, key: const u8[:], idx: i64, out: u8[>..]&) -> bool;

extern fn sagada_req_cookie_get(req_h: u64, name: const u8[:], out: u8[>..]&) -> bool;
extern fn sagada_req_form_get(req_h: u64, key: const u8[:], out: u8[>..]&) -> bool;

extern fn sagada_req_multipart_count(req_h: u64) -> i64;
extern fn sagada_req_multipart_name(req_h: u64, idx: i64, out: u8[>..]&) -> bool;
extern fn sagada_req_multipart_filename(req_h: u64, idx: i64, out: u8[>..]&) -> bool;
extern fn sagada_req_multipart_content_type(req_h: u64, idx: i64, out: u8[>..]&) -> bool;
extern fn sagada_req_multipart_data(req_h: u64, idx: i64, out: u8[>..]&) -> bool;

extern fn sagada_req_ext_set(req_h: u64, key: const u8[:], val: const u8[:]);
extern fn sagada_req_ext_get(req_h: u64, key: const u8[:], out: u8[>..]&) -> bool;
extern fn sagada_req_ext_set_i64(req_h: u64, key: const u8[:], val: i64);
extern fn sagada_req_ext_get_i64(req_h: u64, key: const u8[:], val_out: i64&) -> bool;

extern fn sagada_url_decode(inp: const u8[:], plus_as_space: bool, out: u8[>..]&);
extern fn sagada_url_encode(inp: const u8[:], out: u8[>..]&);
extern fn sagada_parse_i64(s: const u8[:], out_val: i64&) -> bool;
extern fn sagada_parse_f64(s: const u8[:], out_val: f64&) -> bool;
extern fn sagada_status_reason(status: i64, out: u8[>..]&);
extern fn sagada_method_parse(s: const u8[:]) -> i64;
extern fn sagada_method_to_str(method: i64, out: u8[>..]&);
extern fn sagada_ascii_ieq(a: const u8[:], b: const u8[:]) -> bool;
extern fn sagada_ascii_istarts_with(s: const u8[:], prefix: const u8[:]) -> bool;
extern fn sagada_base64_encode(inp: const u8[:], out: u8[>..]&);
extern fn sagada_base64_decode(inp: const u8[:], out: u8[>..]&) -> bool;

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
extern fn sagada_resp_set_close(resp_h: u64, close_conn: bool);
extern fn sagada_resp_should_close(resp_h: u64) -> bool;
extern fn sagada_resp_serialize(resp_h: u64, keep_alive: bool, out: u8[>..]&);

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
