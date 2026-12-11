// sagada/response.goose — Axum-style ergonomic Response builders (`IntoResponse` equivalents),
// JSON error responses, redirects, Set-Cookie formatting, and middleware sentinel helpers.
namespace sagada;

import baguio from "../baguio";

import std;
import json;
import .http;
import .json_codec;

// ============================================================================
// Core Response Constructors
// ============================================================================

fn response_new(code: i64) -> Response {
    return Response { handle: sagada_resp_create(code) };
}

// Sentinel returned by custom user middleware during MW_BEFORE to continue
// down the middleware/handler chain.
fn mw_continue() -> Response {
    return Response { handle: 0 };
}

// Sentinel returned by async handlers that upgraded/hijacked the connection
// (WebSocket or SSE), signaling the HTTP server not to write an extra response.
fn response_upgraded() -> Response {
    let r = Response { handle: sagada_resp_create(STATUS_SWITCHING_PROTOCOLS) };
    sagada_resp_set_upgraded(r.handle, true);
    sagada_resp_set_close(r.handle, true);
    return r;
}

fn status(code: i64) -> Response {
    return response_new(code);
}

fn no_content() -> Response {
    return response_new(STATUS_NO_CONTENT);
}

fn text(body: const u8[:]) -> Response {
    let r = response_new(STATUS_OK);
    sagada_resp_set_header(r.handle, "Content-Type", "text/plain; charset=utf-8");
    sagada_resp_set_body(r.handle, body);
    return r;
}

fn text(code: i64, body: const u8[:]) -> Response {
    let r = response_new(code);
    sagada_resp_set_header(r.handle, "Content-Type", "text/plain; charset=utf-8");
    sagada_resp_set_body(r.handle, body);
    return r;
}

fn html(body: const u8[:]) -> Response {
    let r = response_new(STATUS_OK);
    sagada_resp_set_header(r.handle, "Content-Type", "text/html; charset=utf-8");
    sagada_resp_set_body(r.handle, body);
    return r;
}

fn html(code: i64, body: const u8[:]) -> Response {
    let r = response_new(code);
    sagada_resp_set_header(r.handle, "Content-Type", "text/html; charset=utf-8");
    sagada_resp_set_body(r.handle, body);
    return r;
}

fn json_raw(body: const u8[:]) -> Response {
    let r = response_new(STATUS_OK);
    sagada_resp_set_header(r.handle, "Content-Type", "application/json");
    sagada_resp_set_body(r.handle, body);
    return r;
}

fn json_raw(code: i64, body: const u8[:]) -> Response {
    let r = response_new(code);
    sagada_resp_set_header(r.handle, "Content-Type", "application/json");
    sagada_resp_set_body(r.handle, body);
    return r;
}

// Serialize any typed value (`struct`, primitive, string, array, `Nullable<T>`,
// or custom `sagada::json_write` overload) as `application/json` Response.
fn json_response(val) -> Response {
    var body: u8[>..] = [];
    json_write(body, val);
    return json_raw(STATUS_OK, body[..]);
}

fn json_response(code: i64, val) -> Response {
    var body: u8[>..] = [];
    json_write(body, val);
    return json_raw(code, body[..]);
}

// Serialize a top-level externally tagged enum directly as `application/json`.
fn json_response_enum(val) -> Response {
    var body: u8[>..] = [];
    json_write_enum(body, val);
    return json_raw(STATUS_OK, body[..]);
}

fn json_response_enum(code: i64, val) -> Response {
    var body: u8[>..] = [];
    json_write_enum(body, val);
    return json_raw(code, body[..]);
}

fn bytes(body: const u8[:]) -> Response {
    let r = response_new(STATUS_OK);
    sagada_resp_set_header(r.handle, "Content-Type", "application/octet-stream");
    sagada_resp_set_body(r.handle, body);
    return r;
}

fn bytes(body: const u8[:], content_type: const u8[:]) -> Response {
    let r = response_new(STATUS_OK);
    sagada_resp_set_header(r.handle, "Content-Type", content_type);
    sagada_resp_set_body(r.handle, body);
    return r;
}

// ============================================================================
// Redirects (axum::response::Redirect)
// ============================================================================

fn redirect_to(location: const u8[:]) -> Response {
    let r = response_new(STATUS_SEE_OTHER);
    sagada_resp_set_header(r.handle, "Location", location);
    return r;
}

fn redirect_found(location: const u8[:]) -> Response {
    let r = response_new(STATUS_FOUND);
    sagada_resp_set_header(r.handle, "Location", location);
    return r;
}

fn redirect_temporary(location: const u8[:]) -> Response {
    let r = response_new(STATUS_TEMPORARY_REDIRECT);
    sagada_resp_set_header(r.handle, "Location", location);
    return r;
}

fn redirect_permanent(location: const u8[:]) -> Response {
    let r = response_new(STATUS_PERMANENT_REDIRECT);
    sagada_resp_set_header(r.handle, "Location", location);
    return r;
}

// ============================================================================
// Standard Error Responses
// ============================================================================

fn error_json(code: i64, message: const u8[:]) -> Response {
    var body: u8[>..] = [];
    body.append("{\"status\":");
    format(body, code);
    body.append(",\"error\":");
    json::format_string(body, message);
    body.append("}");
    return json_raw(code, body[..]);
}

fn bad_request(msg: const u8[:]) -> Response          { return text(STATUS_BAD_REQUEST, msg); }
fn unauthorized(msg: const u8[:]) -> Response         { return text(STATUS_UNAUTHORIZED, msg); }
fn forbidden(msg: const u8[:]) -> Response            { return text(STATUS_FORBIDDEN, msg); }
fn not_found(msg: const u8[:]) -> Response            { return text(STATUS_NOT_FOUND, msg); }
fn conflict(msg: const u8[:]) -> Response             { return text(STATUS_CONFLICT, msg); }
fn payload_too_large(msg: const u8[:]) -> Response    { return text(STATUS_PAYLOAD_TOO_LARGE, msg); }
fn unsupported_media_type(msg: const u8[:]) -> Response { return text(STATUS_UNSUPPORTED_MEDIA_TYPE, msg); }
fn unprocessable(msg: const u8[:]) -> Response        { return text(STATUS_UNPROCESSABLE_ENTITY, msg); }
fn too_many_requests(msg: const u8[:]) -> Response    { return text(STATUS_TOO_MANY_REQUESTS, msg); }
fn internal_error(msg: const u8[:]) -> Response       { return text(STATUS_INTERNAL_SERVER_ERROR, msg); }
fn gateway_timeout(msg: const u8[:]) -> Response      { return text(STATUS_GATEWAY_TIMEOUT, msg); }

// ============================================================================
// Fluent Response Modifiers & Inspection
// ============================================================================

fn with_status(r: Response, code: i64) -> Response {
    sagada_resp_set_status(r.handle, code);
    return r;
}

fn with_header(r: Response, key: const u8[:], val: const u8[:]) -> Response {
    sagada_resp_set_header(r.handle, key, val);
    return r;
}

fn append_header(r: Response, key: const u8[:], val: const u8[:]) -> Response {
    sagada_resp_append_header(r.handle, key, val);
    return r;
}

fn with_body(r: Response, data: const u8[:]) -> Response {
    sagada_resp_set_body(r.handle, data);
    return r;
}

fn with_close(r: Response) -> Response {
    sagada_resp_set_close(r.handle, true);
    return r;
}

fn set_cookie(r: Response, name: const u8[:], value: const u8[:],
              path: const u8[:], max_age: i64, http_only: bool, secure: bool,
              same_site: const u8[:]) -> Response {
    var hdr: u8[>..] = [];
    hdr.append(name);
    hdr.append("=");
    hdr.append(value);
    if path.len > 0 {
        hdr.append("; Path=");
        hdr.append(path);
    }
    if max_age >= 0 {
        hdr.append("; Max-Age=");
        format(hdr, max_age);
    }
    if http_only { hdr.append("; HttpOnly"); }
    if secure    { hdr.append("; Secure"); }
    if same_site.len > 0 {
        hdr.append("; SameSite=");
        hdr.append(same_site);
    }
    sagada_resp_append_header(r.handle, "Set-Cookie", hdr[..]);
    return r;
}

fn set_cookie(r: Response, name: const u8[:], value: const u8[:]) -> Response {
    return set_cookie(r, name, value, "/", -1, true, false, "Lax");
}

fn resp_status(r: Response) -> i64 {
    return sagada_resp_status(r.handle);
}

fn resp_header(r: Response, key: const u8[:]) -> u8[>..], bool {
    var out: u8[>..] = [];
    let ok = sagada_resp_header_get(r.handle, key, out);
    return out, ok;
}

fn resp_has_header(r: Response, key: const u8[:]) -> bool {
    return sagada_resp_has_header(r.handle, key);
}

fn resp_header_count(r: Response) -> i64 {
    return sagada_resp_header_count(r.handle);
}

fn resp_body(r: Response) -> u8[>..] {
    var out: u8[>..] = [];
    sagada_resp_body(r.handle, out);
    return out;
}

fn resp_body_len(r: Response) -> i64 {
    return sagada_resp_body_len(r.handle);
}

// ============================================================================
// Chainable UFCS Response Builders (`res.status(201).header("Location", url)`)
// ============================================================================

fn status(r: Response, code: i64) -> Response {
    sagada_resp_set_status(r.handle, code);
    return r;
}

fn header(r: Response, key: const u8[:], val: const u8[:]) -> Response {
    sagada_resp_set_header(r.handle, key, val);
    return r;
}

fn header(r: Response, key: const u8[:], val: const u8[>..]) -> Response {
    sagada_resp_set_header(r.handle, key, val[..]);
    return r;
}

fn header(r: Response, key: const u8[>..], val: const u8[:]) -> Response {
    sagada_resp_set_header(r.handle, key[..], val);
    return r;
}

fn header(r: Response, key: const u8[>..], val: const u8[>..]) -> Response {
    sagada_resp_set_header(r.handle, key[..], val[..]);
    return r;
}

fn add_header(r: Response, key: const u8[:], val: const u8[:]) -> Response {
    sagada_resp_append_header(r.handle, key, val);
    return r;
}

fn add_header(r: Response, key: const u8[:], val: const u8[>..]) -> Response {
    sagada_resp_append_header(r.handle, key, val[..]);
    return r;
}

fn body(r: Response, data: const u8[:]) -> Response {
    sagada_resp_set_body(r.handle, data);
    return r;
}

fn body(r: Response, data: const u8[>..]) -> Response {
    sagada_resp_set_body(r.handle, data[..]);
    return r;
}

fn close(r: Response) -> Response {
    sagada_resp_set_close(r.handle, true);
    return r;
}

fn cookie(r: Response, name: const u8[:], value: const u8[:]) -> Response {
    return set_cookie(r, name, value);
}

fn cookie(r: Response, name: const u8[:], value: const u8[>..]) -> Response {
    return set_cookie(r, name, value[..]);
}

fn cookie(r: Response, name: const u8[:], value: const u8[:],
          path: const u8[:], max_age: i64, http_only: bool, secure: bool,
          same_site: const u8[:]) -> Response {
    return set_cookie(r, name, value, path, max_age, http_only, secure, same_site);
}

// ============================================================================
// `u8[>..]` Convenience Overloads (no `[..]` required for dynamic strings)
// ============================================================================

fn text(body: const u8[>..]) -> Response                        { return text(body[..]); }
fn text(code: i64, body: const u8[>..]) -> Response             { return text(code, body[..]); }
fn html(body: const u8[>..]) -> Response                        { return html(body[..]); }
fn html(code: i64, body: const u8[>..]) -> Response             { return html(code, body[..]); }
fn json_raw(body: const u8[>..]) -> Response                    { return json_raw(body[..]); }
fn json_raw(code: i64, body: const u8[>..]) -> Response         { return json_raw(code, body[..]); }
fn bytes(body: const u8[>..]) -> Response                       { return bytes(body[..]); }
fn bytes(body: const u8[>..], content_type: const u8[:]) -> Response { return bytes(body[..], content_type); }
fn redirect_to(location: const u8[>..]) -> Response             { return redirect_to(location[..]); }
fn redirect_found(location: const u8[>..]) -> Response          { return redirect_found(location[..]); }
fn redirect_temporary(location: const u8[>..]) -> Response      { return redirect_temporary(location[..]); }
fn redirect_permanent(location: const u8[>..]) -> Response      { return redirect_permanent(location[..]); }
fn error_json(code: i64, message: const u8[>..]) -> Response    { return error_json(code, message[..]); }
fn bad_request(msg: const u8[>..]) -> Response                  { return bad_request(msg[..]); }
fn unauthorized(msg: const u8[>..]) -> Response                 { return unauthorized(msg[..]); }
fn forbidden(msg: const u8[>..]) -> Response                    { return forbidden(msg[..]); }
fn not_found(msg: const u8[>..]) -> Response                    { return not_found(msg[..]); }
fn conflict(msg: const u8[>..]) -> Response                     { return conflict(msg[..]); }
fn payload_too_large(msg: const u8[>..]) -> Response            { return payload_too_large(msg[..]); }
fn unsupported_media_type(msg: const u8[>..]) -> Response       { return unsupported_media_type(msg[..]); }
fn unprocessable(msg: const u8[>..]) -> Response                { return unprocessable(msg[..]); }
fn too_many_requests(msg: const u8[>..]) -> Response            { return too_many_requests(msg[..]); }
fn internal_error(msg: const u8[>..]) -> Response               { return internal_error(msg[..]); }
fn gateway_timeout(msg: const u8[>..]) -> Response              { return gateway_timeout(msg[..]); }
fn with_header(r: Response, key: const u8[:], val: const u8[>..]) -> Response   { return with_header(r, key, val[..]); }
fn append_header(r: Response, key: const u8[:], val: const u8[>..]) -> Response { return append_header(r, key, val[..]); }
fn with_body(r: Response, data: const u8[>..]) -> Response                      { return with_body(r, data[..]); }

// ============================================================================
// Extensible `IntoResponse` & `StatusBody<T>` (`(StatusCode, T)` equivalent)
// ============================================================================
// Handlers returning any type `T` are converted via `into_response(val)`:
//   - `Response`      -> returned as-is
//   - `const u8[:]`   -> 200 `text/plain; charset=utf-8`
//   - `u8[>..]` / `u8[>..<]` -> 200 `text/plain; charset=utf-8`
//   - `i64`           -> empty response with that HTTP status code
//   - `StatusBody<T>` -> converts `body` via `into_response`, then sets `status`
//   - any other `T`   -> 200 `application/json` via `json_response(v)`
// Users can extend conversion for their own types by declaring:
//   `fn sagada::into_response(v: MyType) -> sagada::Response { ... }`

struct StatusBody<T> {
    status: i64 = STATUS_OK,
    body: T,
}

fn reply<T>(code: i64, body: T) -> StatusBody<T> {
    return StatusBody<T> { status: code, body: body };
}

fn created<T>(body: T) -> StatusBody<T> {
    return StatusBody<T> { status: STATUS_CREATED, body: body };
}

fn into_response_ranked<T>(sb: StatusBody<T>, p: i32) -> Response {
    let _ = p;
    let r = into_response(sb.body);
    return with_status(r, sb.status);
}

fn into_response_ranked<T>(v: T, p: f64) -> Response {
    let _ = p;
    return json_response(v);
}

fn into_response(r: Response) -> Response {
    return r;
}

fn into_response(s: const u8[:]) -> Response {
    return text(s);
}

fn into_response(s: u8[>..]) -> Response {
    return text(s[..]);
}

fn into_response(s: u8[>..<]) -> Response {
    return text(s[..]);
}

fn into_response(code: i64) -> Response {
    return status(code);
}

fn into_response<T>(v: T) -> Response {
    let p: i32 = 0;
    return into_response_ranked(v, p);
}
