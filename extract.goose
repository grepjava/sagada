// sagada/extract.goose — Axum-style Request Extractors (Path, Query, Header,
// Auth, Cookie, Body, Json, Form, Multipart, Extension, State, MatchedPath).
namespace sagada;

import baguio from "../baguio";

import std;
import json;
import .http;
import .state;
import .json_codec;
import .response;

// Default maximum JSON request body size enforced by `extract_json*` (2 MiB, matching Axum).
const JSON_DEFAULT_BODY_LIMIT: i64 = 2 * 1024 * 1024;

// ============================================================================
// Request Metadata Extractors
// ============================================================================

fn handler_id(ctx: Context) -> i64 { return ctx.handler_id; }
fn route_id(ctx: Context) -> i64   { return ctx.route_id; }
fn state(ctx: Context) -> StateStore { return ctx.state; }
fn metrics(ctx: Context) -> ServerMetrics { return ctx.metrics; }

fn method(ctx: Context) -> i64 {
    return sagada_req_method(ctx.req.handle);
}

fn uri(ctx: Context) -> u8[>..] {
    var out: u8[>..] = [];
    sagada_req_uri(ctx.req.handle, out);
    return out;
}

fn path(ctx: Context) -> u8[>..] {
    var out: u8[>..] = [];
    sagada_req_path(ctx.req.handle, out);
    return out;
}

fn raw_query(ctx: Context) -> u8[>..] {
    var out: u8[>..] = [];
    sagada_req_raw_query(ctx.req.handle, out);
    return out;
}

fn matched_path(ctx: Context) -> u8[>..] {
    var out: u8[>..] = [];
    sagada_req_matched_path(ctx.req.handle, out);
    return out;
}

fn peer_port(ctx: Context) -> i64 {
    return sagada_req_peer_port(ctx.req.handle);
}

// ============================================================================
// Path Parameter Extractors (`axum::extract::Path`)
// ============================================================================

fn path_param(ctx: Context, name: const u8[:]) -> u8[>..], bool {
    var out: u8[>..] = [];
    let ok = sagada_req_param_get(ctx.req.handle, name, out);
    return out, ok;
}

fn path_param_i64(ctx: Context, name: const u8[:]) -> i64, bool {
    let raw, ok = path_param(ctx, name);
    if !ok { return 0, false; }
    return parse_i64(raw[..]);
}

fn path_param_f64(ctx: Context, name: const u8[:]) -> f64, bool {
    let raw, ok = path_param(ctx, name);
    if !ok { return 0.0, false; }
    return parse_f64(raw[..]);
}

fn path_param_bool(ctx: Context, name: const u8[:]) -> bool, bool {
    let raw, ok = path_param(ctx, name);
    if !ok { return false, false; }
    return parse_bool(raw[..]);
}

// ============================================================================
// Query Parameter Extractors (`axum::extract::Query`)
// ============================================================================

fn query_count(ctx: Context) -> i64 {
    return sagada_req_query_count(ctx.req.handle);
}

fn query_param(ctx: Context, key: const u8[:]) -> u8[>..], bool {
    var out: u8[>..] = [];
    let ok = sagada_req_query_get(ctx.req.handle, key, out);
    return out, ok;
}

fn query_param_or(ctx: Context, key: const u8[:], fallback: const u8[:]) -> u8[>..] {
    var out: u8[>..] = [];
    if !sagada_req_query_get(ctx.req.handle, key, out) {
        out.append(fallback);
    }
    return out;
}

fn query_param_i64(ctx: Context, key: const u8[:]) -> i64, bool {
    let raw, ok = query_param(ctx, key);
    if !ok { return 0, false; }
    return parse_i64(raw[..]);
}

fn query_param_i64_or(ctx: Context, key: const u8[:], fallback: i64) -> i64 {
    let v, ok = query_param_i64(ctx, key);
    if ok { return v; }
    return fallback;
}

fn query_param_bool(ctx: Context, key: const u8[:]) -> bool, bool {
    let raw, ok = query_param(ctx, key);
    if !ok { return false, false; }
    return parse_bool(raw[..]);
}

fn query_param_count(ctx: Context, key: const u8[:]) -> i64 {
    return sagada_req_query_count_for(ctx.req.handle, key);
}

fn query_param_at(ctx: Context, key: const u8[:], idx: i64) -> u8[>..], bool {
    var out: u8[>..] = [];
    let ok = sagada_req_query_get_at(ctx.req.handle, key, idx, out);
    return out, ok;
}

fn query_overflow(ctx: Context) -> bool {
    http_ensure_query_cache(ctx.req.handle);
    return sagada_req_qcache_overflow(ctx.req.handle);
}

fn extract_query_check(ctx: Context) -> i64 {
    if query_overflow(ctx) { return STATUS_PAYLOAD_TOO_LARGE; }
    return STATUS_OK;
}

// Returns `(count, ok)` where `ok == false` signals query parameter cap overflow.
fn query_count_checked(ctx: Context) -> i64, bool {
    let n = sagada_req_query_count(ctx.req.handle);
    if sagada_req_qcache_overflow(ctx.req.handle) { return 0, false; }
    return n, true;
}

// Returns `(count, ok)` where `ok == false` signals query parameter cap overflow.
fn query_param_count_checked(ctx: Context, key: const u8[:]) -> i64, bool {
    let n = sagada_req_query_count_for(ctx.req.handle, key);
    if sagada_req_qcache_overflow(ctx.req.handle) { return 0, false; }
    return n, true;
}

// ============================================================================
// Header, Auth & Cookie Extractors
// ============================================================================

fn header(ctx: Context, key: const u8[:]) -> u8[>..], bool {
    var out: u8[>..] = [];
    let ok = sagada_req_header_get(ctx.req.handle, key, out);
    return out, ok;
}

fn header_count(ctx: Context) -> i64 {
    return sagada_req_header_count(ctx.req.handle);
}

fn header_key_at(ctx: Context, idx: i64) -> u8[>..], bool {
    var out: u8[>..] = [];
    let ok = sagada_req_header_key_at(ctx.req.handle, idx, out);
    return out, ok;
}

fn header_val_at(ctx: Context, idx: i64) -> u8[>..], bool {
    var out: u8[>..] = [];
    let ok = sagada_req_header_val_at(ctx.req.handle, idx, out);
    return out, ok;
}

fn content_type(ctx: Context) -> u8[>..], bool {
    return header(ctx, "Content-Type");
}

fn bearer_token(ctx: Context) -> u8[>..], bool {
    var tok: u8[>..] = [];
    let val, ok = header(ctx, "Authorization");
    if !ok || val.len < 7 || !sagada_ascii_istarts_with(val[..], "Bearer ") {
        return tok, false;
    }
    tok.append(val[7..]);
    return tok, true;
}

fn basic_auth(ctx: Context, user_out: u8[>..]&, pass_out: u8[>..]&) -> bool {
    let val, ok = header(ctx, "Authorization");
    if !ok || val.len < 6 || !sagada_ascii_istarts_with(val[..], "Basic ") {
        return false;
    }
    let decoded, dok = base64_decode(val[6..]);
    if !dok { return false; }
    var colon: i64 = -1;
    for i in decoded.len {
        if decoded[i] == ':' {
            colon = i;
            break;
        }
    }
    if colon < 0 { return false; }
    user_out.append(decoded[0..colon]);
    pass_out.append(decoded[colon + 1..]);
    return true;
}

fn cookie(ctx: Context, name: const u8[:]) -> u8[>..], bool {
    var out: u8[>..] = [];
    let ok = sagada_req_cookie_get(ctx.req.handle, name, out);
    return out, ok;
}

// ============================================================================
// Body, JSON, Form & Multipart Extractors
// ============================================================================

fn body_len(ctx: Context) -> i64 {
    return sagada_req_body_len(ctx.req.handle);
}

fn body_bytes(ctx: Context) -> u8[>..] {
    var out: u8[>..] = [];
    sagada_req_body(ctx.req.handle, out);
    return out;
}

fn body_text(ctx: Context) -> u8[>..] {
    return body_bytes(ctx);
}

fn json_is_tchar(c: u8) -> bool {
    if (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') {
        return true;
    }
    return c == '!' || c == '#' || c == '$' || c == '%' || c == '&' || c == '\''
        || c == '*' || c == '+' || c == '-' || c == '.' || c == '^' || c == '_'
        || c == '`' || c == '|' || c == '~';
}

// Strict RFC 9110 / Axum JSON media-type check: strips `;...` parameters first,
// then accepts only `application/json` or `application/<subtype>+json` with
// valid RFC 9110 token characters and a non-empty subtype prefix before `+json`.
fn json_has_content_type(ctx: Context) -> bool {
    let ct, has_ct = content_type(ctx);
    if !has_ct { return false; }
    var end = ct.len;
    for i in ct.len {
        if ct[i] == ';' {
            end = i;
            break;
        }
    }
    var start: i64 = 0;
    while start < end && (ct[start] == ' ' || ct[start] == '\t') { start++; }
    while end > start && (ct[end - 1] == ' ' || ct[end - 1] == '\t') { end--; }
    if end <= start { return false; }
    let media = ct[start..end];
    if sagada_ascii_ieq(media, "application/json") { return true; }
    var slash: i64 = -1;
    for i in media.len {
        if media[i] == '/' {
            if slash >= 0 { return false; }
            slash = i;
        }
    }
    if slash <= 0 || slash + 1 >= media.len { return false; }
    if !sagada_ascii_ieq(media[0..slash], "application") { return false; }
    let subtype = media[slash + 1..];
    // Must be `<non-empty>+json` with valid token characters throughout.
    if subtype.len <= 5 { return false; }
    for i in subtype.len {
        if !json_is_tchar(subtype[i]) { return false; }
    }
    return sagada_ascii_ieq(subtype[subtype.len - 5..], "+json");
}

// Extract and validate a JSON request body (exact Axum Json<T> rejection codes):
//   - Missing or non-JSON Content-Type   -> STATUS_UNSUPPORTED_MEDIA_TYPE (415)
//   - Body exceeds `max_body_bytes` (>0) -> STATUS_PAYLOAD_TOO_LARGE (413)
//   - Empty or syntactically invalid     -> STATUS_BAD_REQUEST (400)
//   - Valid JSON                         -> STATUS_OK (200) + raw JSON body bytes
fn extract_json_body(ctx: Context, max_body_bytes: i64) -> u8[>..], i64 {
    var out: u8[>..] = [];
    if !json_has_content_type(ctx) {
        return out, STATUS_UNSUPPORTED_MEDIA_TYPE;
    }
    if max_body_bytes > 0 && sagada_req_body_len(ctx.req.handle) > max_body_bytes {
        return out, STATUS_PAYLOAD_TOO_LARGE;
    }
    sagada_req_body(ctx.req.handle, out);
    if out.len == 0 {
        return out, STATUS_BAD_REQUEST;
    }
    var r = json::reader(out[..]);
    json::skip(r);
    if !json::finish(r) {
        out.clear();
        return out, STATUS_BAD_REQUEST;
    }
    return out, STATUS_OK;
}

fn extract_json_body(ctx: Context) -> u8[>..], i64 {
    return extract_json_body(ctx, JSON_DEFAULT_BODY_LIMIT);
}

// Typed JSON extractor (Axum `Json<T>` equivalent):
//   - Missing or non-JSON Content-Type   -> STATUS_UNSUPPORTED_MEDIA_TYPE (415)
//   - Body exceeds `max_body_bytes` (>0) -> STATUS_PAYLOAD_TOO_LARGE (413)
//   - Empty or syntactically invalid JSON -> STATUS_BAD_REQUEST (400)
//   - Schema/type/range/missing field     -> STATUS_UNPROCESSABLE_ENTITY (422)
//     with dotted path error written into `err_out` (e.g. `user.address.zip: missing required field`)
//   - Success                             -> STATUS_OK (200)
fn extract_json<T>(ctx: Context, max_body_bytes: i64, out: T&, err_out: u8[>..]&) -> i64 {
    err_out.clear();
    if !json_has_content_type(ctx) {
        err_out.append("Expected request with `Content-Type: application/json`");
        return STATUS_UNSUPPORTED_MEDIA_TYPE;
    }
    if max_body_bytes > 0 && sagada_req_body_len(ctx.req.handle) > max_body_bytes {
        err_out.append("Request body exceeds maximum allowed size");
        return STATUS_PAYLOAD_TOO_LARGE;
    }
    var body: u8[>..] = [];
    sagada_req_body(ctx.req.handle, body);
    if body.len == 0 {
        err_out.append("Failed to parse the request body as JSON: empty body");
        return STATUS_BAD_REQUEST;
    }
    var chk = json::reader(body[..]);
    json::skip(chk);
    if !json::finish(chk) {
        err_out.append(json::message(chk)[..]);
        return STATUS_BAD_REQUEST;
    }
    return json_from_bytes_status(body[..], json_default_alloc_limit(body.len), out, err_out);
}

fn extract_json<T>(ctx: Context, out: T&, err_out: u8[>..]&) -> i64 {
    return extract_json(ctx, JSON_DEFAULT_BODY_LIMIT, out, err_out);
}

// Typed JSON extractor for top-level externally tagged enums.
fn extract_json_enum<E>(ctx: Context, max_body_bytes: i64, out: E&, err_out: u8[>..]&) -> i64 {
    err_out.clear();
    if !json_has_content_type(ctx) {
        err_out.append("Expected request with `Content-Type: application/json`");
        return STATUS_UNSUPPORTED_MEDIA_TYPE;
    }
    if max_body_bytes > 0 && sagada_req_body_len(ctx.req.handle) > max_body_bytes {
        err_out.append("Request body exceeds maximum allowed size");
        return STATUS_PAYLOAD_TOO_LARGE;
    }
    var body: u8[>..] = [];
    sagada_req_body(ctx.req.handle, body);
    if body.len == 0 {
        err_out.append("Failed to parse the request body as JSON: empty body");
        return STATUS_BAD_REQUEST;
    }
    var chk = json::reader(body[..]);
    json::skip(chk);
    if !json::finish(chk) {
        err_out.append(json::message(chk)[..]);
        return STATUS_BAD_REQUEST;
    }
    return json_enum_from_bytes_status(body[..], json_default_alloc_limit(body.len), out, err_out);
}

fn extract_json_enum<E>(ctx: Context, out: E&, err_out: u8[>..]&) -> i64 {
    return extract_json_enum(ctx, JSON_DEFAULT_BODY_LIMIT, out, err_out);
}

// Convert a failed JSON extraction status code into a structured Axum-like rejection Response.
fn json_rejection(code: i64) -> Response {
    if code == STATUS_UNSUPPORTED_MEDIA_TYPE {
        return error_json(STATUS_UNSUPPORTED_MEDIA_TYPE,
                          "Expected request with `Content-Type: application/json`");
    }
    if code == STATUS_PAYLOAD_TOO_LARGE {
        return error_json(STATUS_PAYLOAD_TOO_LARGE,
                          "Request body exceeds maximum allowed size");
    }
    if code == STATUS_UNPROCESSABLE_ENTITY {
        return error_json(STATUS_UNPROCESSABLE_ENTITY,
                          "Failed to deserialize the JSON body into the target type");
    }
    if code == STATUS_INTERNAL_SERVER_ERROR {
        return error_json(STATUS_INTERNAL_SERVER_ERROR,
                          "Internal server error while decoding JSON");
    }
    return error_json(STATUS_BAD_REQUEST, "Failed to parse the request body as JSON");
}

fn json_rejection(code: i64, detail: const u8[:]) -> Response {
    if detail.len == 0 {
        return json_rejection(code);
    }
    return error_json(code, detail);
}

// Extract a form field from an `application/x-www-form-urlencoded` request body.
// Requests without that media type return ("", false) without parsing the body.
fn form_param(ctx: Context, key: const u8[:]) -> u8[>..], bool {
    var out: u8[>..] = [];
    let ok = sagada_req_form_get(ctx.req.handle, key, out);
    return out, ok;
}

fn form_param_i64(ctx: Context, key: const u8[:]) -> i64, bool {
    let raw, ok = form_param(ctx, key);
    if !ok { return 0, false; }
    return parse_i64(raw[..]);
}

fn form_param_count(ctx: Context, key: const u8[:]) -> i64 {
    return sagada_req_form_count_for(ctx.req.handle, key);
}

fn form_param_at(ctx: Context, key: const u8[:], idx: i64) -> u8[>..], bool {
    var out: u8[>..] = [];
    let ok = sagada_req_form_get_at(ctx.req.handle, key, idx, out);
    return out, ok;
}

fn multipart_count(ctx: Context) -> i64 {
    return sagada_req_multipart_count(ctx.req.handle);
}

fn multipart_name(ctx: Context, idx: i64) -> u8[>..], bool {
    var out: u8[>..] = [];
    let ok = sagada_req_multipart_name(ctx.req.handle, idx, out);
    return out, ok;
}

fn multipart_filename(ctx: Context, idx: i64) -> u8[>..], bool {
    var out: u8[>..] = [];
    let ok = sagada_req_multipart_filename(ctx.req.handle, idx, out);
    return out, ok;
}

fn multipart_content_type(ctx: Context, idx: i64) -> u8[>..], bool {
    var out: u8[>..] = [];
    let ok = sagada_req_multipart_content_type(ctx.req.handle, idx, out);
    return out, ok;
}

fn multipart_data(ctx: Context, idx: i64) -> u8[>..], bool {
    var out: u8[>..] = [];
    let ok = sagada_req_multipart_data(ctx.req.handle, idx, out);
    return out, ok;
}

fn form_overflow(ctx: Context) -> bool {
    http_ensure_form_cache(ctx.req.handle);
    return sagada_req_fcache_overflow(ctx.req.handle);
}

fn extract_form_check(ctx: Context) -> i64 {
    if form_overflow(ctx) { return STATUS_PAYLOAD_TOO_LARGE; }
    return STATUS_OK;
}

fn multipart_overflow(ctx: Context) -> bool {
    http_ensure_multipart_cache(ctx.req.handle);
    return sagada_req_mcache_overflow(ctx.req.handle);
}

fn extract_multipart_check(ctx: Context) -> i64 {
    if multipart_overflow(ctx) { return STATUS_PAYLOAD_TOO_LARGE; }
    return STATUS_OK;
}

// Returns `(count, ok)` where `ok == false` signals multipart part cap overflow.
fn multipart_count_checked(ctx: Context) -> i64, bool {
    let n = sagada_req_multipart_count(ctx.req.handle);
    if sagada_req_mcache_overflow(ctx.req.handle) { return 0, false; }
    return n, true;
}

// ============================================================================
// Request Extensions (`axum::extract::Extension`) & Request ID
// ============================================================================

fn ext_set(ctx: Context, key: const u8[:], val: const u8[:]) {
    sagada_req_ext_set(ctx.req.handle, key, val);
}

fn ext_get(ctx: Context, key: const u8[:]) -> u8[>..], bool {
    var out: u8[>..] = [];
    let ok = sagada_req_ext_get(ctx.req.handle, key, out);
    return out, ok;
}

fn ext_set_i64(ctx: Context, key: const u8[:], val: i64) {
    sagada_req_ext_set_i64(ctx.req.handle, key, val);
}

fn ext_get_i64(ctx: Context, key: const u8[:]) -> i64, bool {
    var v: i64 = 0;
    let ok = sagada_req_ext_get_i64(ctx.req.handle, key, v);
    return v, ok;
}

fn request_id(ctx: Context) -> u8[>..], bool {
    return ext_get(ctx, "sagada.request_id");
}

// `u8[>..]` convenience overloads for extractors & extensions
fn path_param(ctx: Context, name: const u8[>..]) -> u8[>..], bool       { return path_param(ctx, name[..]); }
fn path_param_i64(ctx: Context, name: const u8[>..]) -> i64, bool       { return path_param_i64(ctx, name[..]); }
fn path_param_f64(ctx: Context, name: const u8[>..]) -> f64, bool       { return path_param_f64(ctx, name[..]); }
fn path_param_bool(ctx: Context, name: const u8[>..]) -> bool, bool     { return path_param_bool(ctx, name[..]); }
fn query_param(ctx: Context, key: const u8[>..]) -> u8[>..], bool       { return query_param(ctx, key[..]); }
fn query_param_i64(ctx: Context, key: const u8[>..]) -> i64, bool       { return query_param_i64(ctx, key[..]); }
fn query_param_bool(ctx: Context, key: const u8[>..]) -> bool, bool     { return query_param_bool(ctx, key[..]); }
fn query_param_count(ctx: Context, key: const u8[>..]) -> i64           { return query_param_count(ctx, key[..]); }
fn query_param_at(ctx: Context, key: const u8[>..], idx: i64) -> u8[>..], bool { return query_param_at(ctx, key[..], idx); }
fn form_param(ctx: Context, key: const u8[>..]) -> u8[>..], bool        { return form_param(ctx, key[..]); }
fn form_param_i64(ctx: Context, key: const u8[>..]) -> i64, bool        { return form_param_i64(ctx, key[..]); }
fn form_param_count(ctx: Context, key: const u8[>..]) -> i64            { return form_param_count(ctx, key[..]); }
fn form_param_at(ctx: Context, key: const u8[>..], idx: i64) -> u8[>..], bool { return form_param_at(ctx, key[..], idx); }
fn header(ctx: Context, key: const u8[>..]) -> u8[>..], bool            { return header(ctx, key[..]); }
fn cookie(ctx: Context, name: const u8[>..]) -> u8[>..], bool           { return cookie(ctx, name[..]); }
fn ext_set(ctx: Context, key: const u8[>..], val: const u8[:])          { sagada_req_ext_set(ctx.req.handle, key[..], val); }
fn ext_set(ctx: Context, key: const u8[:], val: const u8[>..])          { sagada_req_ext_set(ctx.req.handle, key, val[..]); }
fn ext_set(ctx: Context, key: const u8[>..], val: const u8[>..])        { sagada_req_ext_set(ctx.req.handle, key[..], val[..]); }
fn ext_get(ctx: Context, key: const u8[>..]) -> u8[>..], bool           { return ext_get(ctx, key[..]); }
fn ext_set_i64(ctx: Context, key: const u8[>..], val: i64)              { sagada_req_ext_set_i64(ctx.req.handle, key[..], val); }
fn ext_get_i64(ctx: Context, key: const u8[>..]) -> i64, bool           { return ext_get_i64(ctx, key[..]); }
fn json_rejection(code: i64, detail: const u8[>..]) -> Response         { return json_rejection(code, detail[..]); }
