// sagada/extract.goose — Axum-style Request Extractors (Path, Query, Header,
// Auth, Cookie, Body, Json, Form, Multipart, Extension, State, MatchedPath).
namespace sagada;

import std;
import json;
import .http;
import .state;
import .response;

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

// Extract and validate a JSON request body (exact Axum Json<T> rejection codes):
//   - Missing or non-JSON Content-Type -> STATUS_UNSUPPORTED_MEDIA_TYPE (415)
//   - Empty or syntactically invalid JSON -> STATUS_BAD_REQUEST (400)
//   - Valid JSON -> STATUS_OK (200) + raw JSON body bytes ready for `json::parse` or `json::reader`
fn extract_json_body(ctx: Context) -> u8[>..], i64 {
    var out: u8[>..] = [];
    let ct, has_ct = content_type(ctx);
    if !has_ct || !sagada_ascii_istarts_with(ct[..], "application/json") {
        var is_plus_json = false;
        if has_ct && ct.len >= 5 {
            for i in 0..ct.len - 4 {
                if ct[i] == '+' && sagada_ascii_istarts_with(ct[i..], "+json") {
                    is_plus_json = true;
                    break;
                }
            }
        }
        if !is_plus_json {
            return out, STATUS_UNSUPPORTED_MEDIA_TYPE;
        }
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

// Convert a failed JSON extraction status code into a structured Axum-like rejection Response.
fn json_rejection(code: i64) -> Response {
    if code == STATUS_UNSUPPORTED_MEDIA_TYPE {
        return error_json(STATUS_UNSUPPORTED_MEDIA_TYPE,
                          "Expected request with `Content-Type: application/json`");
    }
    return error_json(STATUS_BAD_REQUEST, "Failed to parse the request body as JSON");
}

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
