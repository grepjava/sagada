// sagada/ergonomics.goose — Axum-style high-level routing, typed extractors,
// short-circuiting rejections (`return ... from`), typed shared state/extensions,
// and enum-based middleware layers.
namespace sagada;

import std;
import baguio from "../baguio";

import .http;
import .state;
import .json_codec;
import .response;
import .extract;
import .router;
import .middleware;
import .server;
import .testing;

// ============================================================================
// Strict Scalar / String / Nullable / Array Parameter Parsers
// (Shared by typed Path params, Query structs, and Form structs)
// ============================================================================

fn ergo_set_field_err(err_out: u8[>..]&, prefix: const u8[:], field: const u8[:], msg: const u8[:]) {
    err_out.clear();
    if prefix.len > 0 {
        err_out.append(prefix);
        err_out.append(" '");
        err_out.append(field);
        err_out.append("': ");
    } else {
        err_out.append(field);
        err_out.append(": ");
    }
    err_out.append(msg);
}

fn ergo_parse_i64_strict(s: const u8[:], out: i64&) -> bool {
    if s.len == 0 { return false; }
    var i: i64 = 0;
    var neg = false;
    if s[0] == '-' {
        neg = true;
        i = 1;
        if i >= s.len { return false; }
    }
    let limit: u64 = if neg { 9223372036854775808 } else { 9223372036854775807 };
    var acc: u64 = 0;
    while i < s.len {
        let c = s[i];
        if c < '0' || c > '9' { return false; }
        let d: u64 = c - '0';
        if acc > (limit - d) / 10 { return false; }
        acc = acc * 10 + d;
        i += 1;
    }
    if neg {
        if acc == 9223372036854775808 {
            out = (-9223372036854775807) - 1;
        } else {
            out = 0 - (acc as i64);
        }
    } else {
        out = acc as i64;
    }
    return true;
}

fn ergo_parse_u64_strict(s: const u8[:], out: u64&) -> bool {
    if s.len == 0 { return false; }
    let max_u64: u64 = 18446744073709551615;
    var acc: u64 = 0;
    var i: i64 = 0;
    while i < s.len {
        let c = s[i];
        if c < '0' || c > '9' { return false; }
        let d: u64 = c - '0';
        if acc > (max_u64 - d) / 10 { return false; }
        acc = acc * 10 + d;
        i += 1;
    }
    out = acc;
    return true;
}

// Rank 0: Primitives & owned growable strings
fn param_parse_val(raw: const u8[:], out: bool&, prefix: const u8[:], field: const u8[:], err_out: u8[>..]&, p: i32) -> bool {
    let _ = p;
    let v, ok = parse_bool(raw);
    if !ok {
        ergo_set_field_err(err_out, prefix, field, "expected bool");
        return false;
    }
    out = v;
    return true;
}

fn param_parse_val(raw: const u8[:], out: i8&, prefix: const u8[:], field: const u8[:], err_out: u8[>..]&, p: i32) -> bool {
    let _ = p;
    var v: i64 = 0;
    if !ergo_parse_i64_strict(raw, v) || v < -128 || v > 127 {
        ergo_set_field_err(err_out, prefix, field, "expected i8");
        return false;
    }
    out = v as i8;
    return true;
}

fn param_parse_val(raw: const u8[:], out: i16&, prefix: const u8[:], field: const u8[:], err_out: u8[>..]&, p: i32) -> bool {
    let _ = p;
    var v: i64 = 0;
    if !ergo_parse_i64_strict(raw, v) || v < -32768 || v > 32767 {
        ergo_set_field_err(err_out, prefix, field, "expected i16");
        return false;
    }
    out = v as i16;
    return true;
}

fn param_parse_val(raw: const u8[:], out: i32&, prefix: const u8[:], field: const u8[:], err_out: u8[>..]&, p: i32) -> bool {
    let _ = p;
    var v: i64 = 0;
    if !ergo_parse_i64_strict(raw, v) || v < -2147483648 || v > 2147483647 {
        ergo_set_field_err(err_out, prefix, field, "expected i32");
        return false;
    }
    out = v as i32;
    return true;
}

fn param_parse_val(raw: const u8[:], out: i64&, prefix: const u8[:], field: const u8[:], err_out: u8[>..]&, p: i32) -> bool {
    let _ = p;
    var v: i64 = 0;
    if !ergo_parse_i64_strict(raw, v) {
        ergo_set_field_err(err_out, prefix, field, "expected i64");
        return false;
    }
    out = v;
    return true;
}

fn param_parse_val(raw: const u8[:], out: u8&, prefix: const u8[:], field: const u8[:], err_out: u8[>..]&, p: i32) -> bool {
    let _ = p;
    var v: u64 = 0;
    if !ergo_parse_u64_strict(raw, v) || v > 255 {
        ergo_set_field_err(err_out, prefix, field, "expected u8");
        return false;
    }
    out = v as u8;
    return true;
}

fn param_parse_val(raw: const u8[:], out: u16&, prefix: const u8[:], field: const u8[:], err_out: u8[>..]&, p: i32) -> bool {
    let _ = p;
    var v: u64 = 0;
    if !ergo_parse_u64_strict(raw, v) || v > 65535 {
        ergo_set_field_err(err_out, prefix, field, "expected u16");
        return false;
    }
    out = v as u16;
    return true;
}

fn param_parse_val(raw: const u8[:], out: u32&, prefix: const u8[:], field: const u8[:], err_out: u8[>..]&, p: i32) -> bool {
    let _ = p;
    var v: u64 = 0;
    if !ergo_parse_u64_strict(raw, v) || v > 4294967295 {
        ergo_set_field_err(err_out, prefix, field, "expected u32");
        return false;
    }
    out = v as u32;
    return true;
}

fn param_parse_val(raw: const u8[:], out: u64&, prefix: const u8[:], field: const u8[:], err_out: u8[>..]&, p: i32) -> bool {
    let _ = p;
    var v: u64 = 0;
    if !ergo_parse_u64_strict(raw, v) {
        ergo_set_field_err(err_out, prefix, field, "expected u64");
        return false;
    }
    out = v;
    return true;
}

fn param_parse_val(raw: const u8[:], out: f64&, prefix: const u8[:], field: const u8[:], err_out: u8[>..]&, p: i32) -> bool {
    let _ = p;
    var v: f64 = 0.0;
    if !sagada_parse_f64(raw, v) {
        ergo_set_field_err(err_out, prefix, field, "expected f64");
        return false;
    }
    out = v;
    return true;
}

fn param_parse_val(raw: const u8[:], out: f32&, prefix: const u8[:], field: const u8[:], err_out: u8[>..]&, p: i32) -> bool {
    let _ = p;
    var v: f64 = 0.0;
    let f32_max: f64 = 3.4028234663852886e38;
    if !sagada_parse_f64(raw, v) || v > f32_max || v < -f32_max {
        ergo_set_field_err(err_out, prefix, field, "expected f32");
        return false;
    }
    let fv = v as f32;
    if !(fv == fv) {
        ergo_set_field_err(err_out, prefix, field, "expected f32");
        return false;
    }
    out = fv;
    return true;
}

fn param_parse_val(raw: const u8[:], out: u8[>..]&, prefix: const u8[:], field: const u8[:], err_out: u8[>..]&, p: i32) -> bool {
    let _ = p;
    let _ = prefix;
    let _ = field;
    let _ = err_out;
    out.clear();
    out.append(raw);
    return true;
}

fn param_parse_val(raw: const u8[:], out: u8[>..<]&, prefix: const u8[:], field: const u8[:], err_out: u8[>..]&, p: i32) -> bool {
    let _ = p;
    let _ = prefix;
    let _ = field;
    let _ = err_out;
    out.clear();
    out.append(raw);
    return true;
}

// Rank 1: Nullable<U>
fn param_parse_val<U>(raw: const u8[:], out: Nullable<U>&, prefix: const u8[:], field: const u8[:], err_out: u8[>..]&, p: i32) -> bool {
    let _ = p;
    var inner = default<U>();
    if !param_parse_field(raw, inner, prefix, field, err_out) {
        return false;
    }
    out = Nullable<U>.Some { value: inner };
    return true;
}

// Rank 4: Bounded strings `u8[..N]` of any capacity N
fn param_parse_val<S>(raw: const u8[:], out: S&, prefix: const u8[:], field: const u8[:], err_out: u8[>..]&, p: f64) -> bool {
    let _ = p;
    out.clear();
    if raw.len > out.cap {
        ergo_set_field_err(err_out, prefix, field, "value exceeds field capacity");
        return false;
    }
    out.append(raw);
    return true;
}

fn param_parse_field<T>(raw: const u8[:], out: T&, prefix: const u8[:], field: const u8[:], err_out: u8[>..]&) -> bool {
    let p: i32 = 0;
    return param_parse_val(raw, out, prefix, field, err_out, p);
}

// Missing-field handling for Path params (only `Nullable<U>` succeeds without a default)
fn path_missing_val<U>(out: Nullable<U>&, field: const u8[:], err_out: u8[>..]&, p: i32) -> bool {
    let _ = p;
    let _ = field;
    let _ = err_out;
    out = Nullable<U>.Null;
    return true;
}

fn path_missing_val<T>(out: T&, field: const u8[:], err_out: u8[>..]&, p: f64) -> bool {
    let _ = p;
    let _ = out;
    ergo_set_field_err(err_out, "path parameter", field, "missing");
    return false;
}

// Populate every field of route variant struct `V` from matched `:param` / `*param` captures.
fn fill_path_params<V>(ctx: Context, out: V&, err_out: u8[>..]&) -> bool {
    err_out.clear();
    const for <F, A> in fields<V> {
        let raw, ok = path_param(ctx, F);
        if !ok {
            const if has_default<A> {
                // Keep field's written default value.
            } else {
                let p: i32 = 0;
                if !path_missing_val(out.A, F, err_out, p) {
                    return false;
                }
            }
        } else {
            if !param_parse_field(raw[..], out.A, "path parameter", F, err_out) {
                return false;
            }
        }
    }
    return true;
}

// ============================================================================
// Typed Query & Form Struct Extractors (`Query<T>` and `Form<T>`)
// ============================================================================

// Missing-field handling for Query / Form:
//   - `u8[>..]` and `u8[>..<]` are strings -> missing required field error (Rank 0)
//   - `Nullable<U>` -> `Null` (Rank 1)
//   - `U[>..]` and `U[>..<]` (non-`u8` repeated-key arrays) -> empty array `[]` (Rank 1)
//   - Everything else without default -> missing required field error (Rank 4)
fn kv_missing_val(out: u8[>..]&, field: const u8[:], err_out: u8[>..]&, p: i32) -> bool {
    let _ = p; let _ = out;
    ergo_set_field_err(err_out, "", field, "missing required field");
    return false;
}

fn kv_missing_val(out: u8[>..<]&, field: const u8[:], err_out: u8[>..]&, p: i32) -> bool {
    let _ = p; let _ = out;
    ergo_set_field_err(err_out, "", field, "missing required field");
    return false;
}

fn kv_missing_val<U>(out: Nullable<U>&, field: const u8[:], err_out: u8[>..]&, p: i32) -> bool {
    let _ = p; let _ = field; let _ = err_out;
    out = Nullable<U>.Null;
    return true;
}

fn kv_missing_val<U>(out: U[>..]&, field: const u8[:], err_out: u8[>..]&, p: i32) -> bool {
    let _ = p; let _ = field; let _ = err_out;
    out.clear();
    return true;
}

fn kv_missing_val<U>(out: U[>..<]&, field: const u8[:], err_out: u8[>..]&, p: i32) -> bool {
    let _ = p; let _ = field; let _ = err_out;
    out.clear();
    return true;
}

fn kv_missing_val<T>(out: T&, field: const u8[:], err_out: u8[>..]&, p: f64) -> bool {
    let _ = p; let _ = out;
    ergo_set_field_err(err_out, "", field, "missing required field");
    return false;
}

// Query field readers (Rank 0: strings; Rank 1: repeated-key arrays; Rank 4: scalars/Nullable/bounded)
fn query_read_val(ctx: Context, field: const u8[:], cnt: i64, out: u8[>..]&, err_out: u8[>..]&, p: i32) -> bool {
    let _ = p; let _ = cnt;
    let raw, ok = query_param_at(ctx, field, 0);
    if !ok { ergo_set_field_err(err_out, "", field, "missing required field"); return false; }
    return param_parse_field(raw[..], out, "", field, err_out);
}

fn query_read_val(ctx: Context, field: const u8[:], cnt: i64, out: u8[>..<]&, err_out: u8[>..]&, p: i32) -> bool {
    let _ = p; let _ = cnt;
    let raw, ok = query_param_at(ctx, field, 0);
    if !ok { ergo_set_field_err(err_out, "", field, "missing required field"); return false; }
    return param_parse_field(raw[..], out, "", field, err_out);
}

fn query_read_val<U>(ctx: Context, field: const u8[:], cnt: i64, out: U[>..]&, err_out: u8[>..]&, p: i32) -> bool {
    let _ = p;
    out.clear();
    for i in cnt {
        let raw, ok = query_param_at(ctx, field, i);
        if !ok { break; }
        out.push(default<U>());
        let idx = out.len - 1;
        if !param_parse_field(raw[..], out[idx], "", field, err_out) {
            return false;
        }
    }
    return true;
}

fn query_read_val<U>(ctx: Context, field: const u8[:], cnt: i64, out: U[>..<]&, err_out: u8[>..]&, p: i32) -> bool {
    let _ = p;
    out.clear();
    for i in cnt {
        let raw, ok = query_param_at(ctx, field, i);
        if !ok { break; }
        out.push(default<U>());
        let idx = out.len - 1;
        if !param_parse_field(raw[..], out[idx], "", field, err_out) {
            return false;
        }
    }
    return true;
}

fn query_read_val<U>(ctx: Context, field: const u8[:], cnt: i64, out: Nullable<U>&, err_out: u8[>..]&, p: i32) -> bool {
    let _ = p; let _ = cnt;
    let raw, ok = query_param_at(ctx, field, 0);
    if !ok { out = Nullable<U>.Null; return true; }
    return param_parse_field(raw[..], out, "", field, err_out);
}

fn query_read_val<T>(ctx: Context, field: const u8[:], cnt: i64, out: T&, err_out: u8[>..]&, p: f64) -> bool {
    let _ = p; let _ = cnt;
    let raw, ok = query_param_at(ctx, field, 0);
    if !ok { ergo_set_field_err(err_out, "", field, "missing required field"); return false; }
    return param_parse_field(raw[..], out, "", field, err_out);
}

// Form field readers (Rank 0: strings; Rank 1: repeated-key arrays; Rank 4: scalars/Nullable/bounded)
fn form_read_val(ctx: Context, field: const u8[:], cnt: i64, out: u8[>..]&, err_out: u8[>..]&, p: i32) -> bool {
    let _ = p; let _ = cnt;
    let raw, ok = form_param_at(ctx, field, 0);
    if !ok { ergo_set_field_err(err_out, "", field, "missing required field"); return false; }
    return param_parse_field(raw[..], out, "", field, err_out);
}

fn form_read_val(ctx: Context, field: const u8[:], cnt: i64, out: u8[>..<]&, err_out: u8[>..]&, p: i32) -> bool {
    let _ = p; let _ = cnt;
    let raw, ok = form_param_at(ctx, field, 0);
    if !ok { ergo_set_field_err(err_out, "", field, "missing required field"); return false; }
    return param_parse_field(raw[..], out, "", field, err_out);
}

fn form_read_val<U>(ctx: Context, field: const u8[:], cnt: i64, out: U[>..]&, err_out: u8[>..]&, p: i32) -> bool {
    let _ = p;
    out.clear();
    for i in cnt {
        let raw, ok = form_param_at(ctx, field, i);
        if !ok { break; }
        out.push(default<U>());
        let idx = out.len - 1;
        if !param_parse_field(raw[..], out[idx], "", field, err_out) {
            return false;
        }
    }
    return true;
}

fn form_read_val<U>(ctx: Context, field: const u8[:], cnt: i64, out: U[>..<]&, err_out: u8[>..]&, p: i32) -> bool {
    let _ = p;
    out.clear();
    for i in cnt {
        let raw, ok = form_param_at(ctx, field, i);
        if !ok { break; }
        out.push(default<U>());
        let idx = out.len - 1;
        if !param_parse_field(raw[..], out[idx], "", field, err_out) {
            return false;
        }
    }
    return true;
}

fn form_read_val<U>(ctx: Context, field: const u8[:], cnt: i64, out: Nullable<U>&, err_out: u8[>..]&, p: i32) -> bool {
    let _ = p; let _ = cnt;
    let raw, ok = form_param_at(ctx, field, 0);
    if !ok { out = Nullable<U>.Null; return true; }
    return param_parse_field(raw[..], out, "", field, err_out);
}

fn form_read_val<T>(ctx: Context, field: const u8[:], cnt: i64, out: T&, err_out: u8[>..]&, p: f64) -> bool {
    let _ = p; let _ = cnt;
    let raw, ok = form_param_at(ctx, field, 0);
    if !ok { ergo_set_field_err(err_out, "", field, "missing required field"); return false; }
    return param_parse_field(raw[..], out, "", field, err_out);
}

// Deserialize URL query string into typed struct `T` (Axum `Query<T>` equivalent).
//   - Query param cap overflow -> STATUS_PAYLOAD_TOO_LARGE (413)
//   - Missing required field or invalid type/range -> STATUS_BAD_REQUEST (400)
//   - Success -> STATUS_OK (200)
fn extract_query<T>(ctx: Context, out: T&, err_out: u8[>..]&) -> i64 {
    err_out.clear();
    if query_overflow(ctx) {
        err_out.append("Too many query parameters");
        return STATUS_PAYLOAD_TOO_LARGE;
    }
    const for <F, A> in fields<T> {
        let cnt = query_param_count(ctx, F);
        if cnt == 0 {
            const if has_default<A> {
                // Keep field's written default value.
            } else {
                let p: i32 = 0;
                if !kv_missing_val(out.A, F, err_out, p) {
                    return STATUS_BAD_REQUEST;
                }
            }
        } else {
            let p: i32 = 0;
            if !query_read_val(ctx, F, cnt, out.A, err_out, p) {
                return STATUS_BAD_REQUEST;
            }
        }
    }
    return STATUS_OK;
}

// Deserialize `application/x-www-form-urlencoded` body into typed struct `T` (Axum `Form<T>`).
//   - Missing or non-form Content-Type -> STATUS_UNSUPPORTED_MEDIA_TYPE (415)
//   - Body exceeds `max_body_bytes` or param cap overflow -> STATUS_PAYLOAD_TOO_LARGE (413)
//   - Missing required field or invalid type/range -> STATUS_UNPROCESSABLE_ENTITY (422)
//   - Success -> STATUS_OK (200)
fn extract_form<T>(ctx: Context, max_body_bytes: i64, out: T&, err_out: u8[>..]&) -> i64 {
    err_out.clear();
    if !sagada_req_is_form_ct(ctx.req.handle) {
        err_out.append("Expected request with `Content-Type: application/x-www-form-urlencoded`");
        return STATUS_UNSUPPORTED_MEDIA_TYPE;
    }
    if max_body_bytes > 0 && sagada_req_body_len(ctx.req.handle) > max_body_bytes {
        err_out.append("Request body exceeds maximum allowed size");
        return STATUS_PAYLOAD_TOO_LARGE;
    }
    if form_overflow(ctx) {
        err_out.append("Too many form parameters");
        return STATUS_PAYLOAD_TOO_LARGE;
    }
    const for <F, A> in fields<T> {
        let cnt = form_param_count(ctx, F);
        if cnt == 0 {
            const if has_default<A> {
                // Keep field's written default value.
            } else {
                let p: i32 = 0;
                if !kv_missing_val(out.A, F, err_out, p) {
                    return STATUS_UNPROCESSABLE_ENTITY;
                }
            }
        } else {
            let p: i32 = 0;
            if !form_read_val(ctx, F, cnt, out.A, err_out, p) {
                return STATUS_UNPROCESSABLE_ENTITY;
            }
        }
    }
    return STATUS_OK;
}

fn extract_form<T>(ctx: Context, out: T&, err_out: u8[>..]&) -> i64 {
    return extract_form(ctx, JSON_DEFAULT_BODY_LIMIT, out, err_out);
}

// ============================================================================
// Route Enum Registration & Compile-Time Exhaustive Dispatch
// ============================================================================

fn route_variant_id<E>(variant_name: const u8[:]) -> i64 {
    var idx: i64 = 1;
    const for <N, V> in variants<E> {
        if variant_name == N {
            return idx;
        }
        idx += 1;
    }
    return -1;
}

fn route_require_variant_id<E>(variant_name: const u8[:]) -> i64 {
    let id = route_variant_id<E>(variant_name);
    if id <= 0 {
        var msg: u8[>..] = [];
        msg.append("sagada::route: unknown route enum variant '");
        msg.append(variant_name);
        msg.append("'");
        sagada_stderr_writeln(msg[..]);
        assert(id > 0);
    }
    return id;
}

fn route<E>(r: Router, method: i64, pattern: const u8[:], variant_name: const u8[:]) -> i64 {
    let hid = route_require_variant_id<E>(variant_name);
    return route(r, method, pattern, hid);
}

fn route<E>(r: Router, method_str: const u8[:], pattern: const u8[:], variant_name: const u8[:]) -> i64 {
    let m = method_from_name(method_str);
    if m < 0 {
        var msg: u8[>..] = [];
        msg.append("sagada::route: unknown HTTP method '");
        msg.append(method_str);
        msg.append("'");
        sagada_stderr_writeln(msg[..]);
        assert(m >= 0);
    }
    return route<E>(r, m, pattern, variant_name);
}

fn get<E>(r: Router, pattern: const u8[:], variant_name: const u8[:]) -> i64     { return route<E>(r, METHOD_GET, pattern, variant_name); }
fn post<E>(r: Router, pattern: const u8[:], variant_name: const u8[:]) -> i64    { return route<E>(r, METHOD_POST, pattern, variant_name); }
fn put<E>(r: Router, pattern: const u8[:], variant_name: const u8[:]) -> i64     { return route<E>(r, METHOD_PUT, pattern, variant_name); }
fn patch<E>(r: Router, pattern: const u8[:], variant_name: const u8[:]) -> i64   { return route<E>(r, METHOD_PATCH, pattern, variant_name); }
fn delete<E>(r: Router, pattern: const u8[:], variant_name: const u8[:]) -> i64  { return route<E>(r, METHOD_DELETE, pattern, variant_name); }
fn head<E>(r: Router, pattern: const u8[:], variant_name: const u8[:]) -> i64    { return route<E>(r, METHOD_HEAD, pattern, variant_name); }
fn options<E>(r: Router, pattern: const u8[:], variant_name: const u8[:]) -> i64 { return route<E>(r, METHOD_OPTIONS, pattern, variant_name); }
fn any<E>(r: Router, pattern: const u8[:], variant_name: const u8[:]) -> i64     { return route<E>(r, METHOD_ANY, pattern, variant_name); }

fn fallback<E>(r: Router, variant_name: const u8[:]) {
    let hid = route_require_variant_id<E>(variant_name);
    fallback(r, hid);
}

fn method_not_allowed<E>(r: Router, variant_name: const u8[:]) {
    let hid = route_require_variant_id<E>(variant_name);
    method_not_allowed(r, hid);
}

// Route dispatcher & rejection trap:
//   - Fills each route variant's fields from `:param` / `*param` captures (400 on failure).
//   - Calls the overloaded handler `H(route_val, ctx)` (compile error if any variant is unhandled).
//   - Converts any return type via `into_response(...)` (each variant may return a different type).
//   - Catches short-circuit rejections thrown by `reject(...)`, `json<T>(ctx)`, `query<T>(ctx)`,
//     and `form<T>(ctx)` via `return ... from dispatch_routes_trap;`.
fn dispatch_routes_trap<E, H>(ctx: Context) -> Response {
    let hid = ctx.handler_id;
    var idx: i64 = 1;
    const for <N, V> in variants<E> {
        if hid == idx {
            var route_val: V = V { .. };
            var err: u8[>..] = [];
            if !fill_path_params(ctx, route_val, err) {
                return error_json(STATUS_BAD_REQUEST, err[..]);
            }
            return into_response(H(route_val, ctx));
        }
        idx += 1;
    }
    return error_json(STATUS_NOT_FOUND, "route not found");
}

// Default namespace dispatch (`fn sagada::handle(r: Api.Variant, ctx: sagada::Context)`)
fn dispatch_routes<E>(ctx: Context) -> Response {
    return dispatch_routes_trap<E>(ctx, handle);
}

// Explicit handler-set dispatch (`fn handle(r: Api.Variant, ctx: sagada::Context)` in user module)
fn dispatch_routes<E, H>(ctx: Context) -> Response {
    return dispatch_routes_trap<E>(ctx, H);
}

// ============================================================================
// Short-Circuiting Extractors & Rejections (sync route handlers)
// Note: Goose forbids `return ... from` targeting a `coro fn`; async coroutine
// handlers should use `extract_json` / `extract_query` / `extract_form`.
// ============================================================================

fn reject(res: Response) {
    return res from dispatch_routes_trap;
}

fn reject(code: i64, message: const u8[:]) {
    return error_json(code, message) from dispatch_routes_trap;
}

fn reject(code: i64, message: const u8[>..]) {
    return error_json(code, message[..]) from dispatch_routes_trap;
}

// Short-circuiting JSON extractor returning a fixed-size struct/value `T` directly.
fn json<T>(ctx: Context, max_body_bytes: i64) -> T {
    var out = default<T>();
    var err: u8[>..] = [];
    let rc = extract_json(ctx, max_body_bytes, out, err);
    if rc != STATUS_OK {
        return json_rejection(rc, err[..]) from dispatch_routes_trap;
    }
    return out;
}

fn json<T>(ctx: Context) -> T {
    return json<T>(ctx, JSON_DEFAULT_BODY_LIMIT);
}

// Short-circuiting out-param JSON extractor (works for both fixed structs and `root struct`s).
fn json<T>(ctx: Context, max_body_bytes: i64, out: T&) {
    var err: u8[>..] = [];
    let rc = extract_json(ctx, max_body_bytes, out, err);
    if rc != STATUS_OK {
        return json_rejection(rc, err[..]) from dispatch_routes_trap;
    }
}

fn json<T>(ctx: Context, out: T&) {
    json(ctx, JSON_DEFAULT_BODY_LIMIT, out);
}

fn json_enum<E>(ctx: Context, max_body_bytes: i64) -> E {
    var out = default<E>();
    var err: u8[>..] = [];
    let rc = extract_json_enum(ctx, max_body_bytes, out, err);
    if rc != STATUS_OK {
        return json_rejection(rc, err[..]) from dispatch_routes_trap;
    }
    return out;
}

fn json_enum<E>(ctx: Context) -> E {
    return json_enum<E>(ctx, JSON_DEFAULT_BODY_LIMIT);
}

fn json_enum<E>(ctx: Context, out: E&) {
    var err: u8[>..] = [];
    let rc = extract_json_enum(ctx, JSON_DEFAULT_BODY_LIMIT, out, err);
    if rc != STATUS_OK {
        return json_rejection(rc, err[..]) from dispatch_routes_trap;
    }
}

// Short-circuiting Query<T> extractor (400 on missing/bad param, 413 on overflow).
fn query<T>(ctx: Context) -> T {
    var out = default<T>();
    var err: u8[>..] = [];
    let rc = extract_query(ctx, out, err);
    if rc != STATUS_OK {
        return error_json(rc, err[..]) from dispatch_routes_trap;
    }
    return out;
}

// Short-circuiting out-param Query<T> extractor (also supports `root struct`s).
fn query<T>(ctx: Context, out: T&) {
    var err: u8[>..] = [];
    let rc = extract_query(ctx, out, err);
    if rc != STATUS_OK {
        return error_json(rc, err[..]) from dispatch_routes_trap;
    }
}

// Short-circuiting Form<T> extractor (415 wrong CT, 413 too large/overflow, 422 bad/missing field).
fn form<T>(ctx: Context, max_body_bytes: i64) -> T {
    var out = default<T>();
    var err: u8[>..] = [];
    let rc = extract_form(ctx, max_body_bytes, out, err);
    if rc != STATUS_OK {
        return error_json(rc, err[..]) from dispatch_routes_trap;
    }
    return out;
}

fn form<T>(ctx: Context) -> T {
    return form<T>(ctx, JSON_DEFAULT_BODY_LIMIT);
}

// Short-circuiting out-param Form<T> extractor (also supports `root struct`s).
fn form<T>(ctx: Context, max_body_bytes: i64, out: T&) {
    var err: u8[>..] = [];
    let rc = extract_form(ctx, max_body_bytes, out, err);
    if rc != STATUS_OK {
        return error_json(rc, err[..]) from dispatch_routes_trap;
    }
}

fn form<T>(ctx: Context, out: T&) {
    form(ctx, JSON_DEFAULT_BODY_LIMIT, out);
}

// ============================================================================
// Typed Shared State (`State<T>`) & Per-Request Extensions (`Extension<T>`)
// ============================================================================
// Binary wrappers use Goose's verified `to_bytes` / `from_bytes<T[>..]>` format
// (fast, zero-JSON, tamper-checked for fixed structs, primitives, and enums).
// JSON wrappers (`*_put_json` / `*_get_json`) also support `root struct`s with
// dynamic `u8[>..]` or `Item[>..]` fields.

fn state_put<T>(s: StateStore, key: const u8[:], val: T) {
    var box: T[>..] = [];
    box.push(val);
    let raw = box.to_bytes();
    sagada_state_set_str(s.handle, key, raw[..]);
}

fn state_put<T>(s: StateStore, key: const u8[>..], val: T) {
    state_put<T>(s, key[..], val);
}

fn state_get_typed<T>(s: StateStore, key: const u8[:]) -> T, bool {
    var raw: u8[>..] = [];
    if !sagada_state_get_str(s.handle, key, raw) {
        return default<T>(), false;
    }
    let box, ok = from_bytes<T[>..]>(raw[..]);
    if !ok || box.len != 1 {
        return default<T>(), false;
    }
    return box[0], true;
}

fn state_get_typed<T>(s: StateStore, key: const u8[>..]) -> T, bool {
    return state_get_typed<T>(s, key[..]);
}

fn state_get_typed<T>(s: StateStore, key: const u8[:], out: T&) -> bool {
    let val, ok = state_get_typed<T>(s, key);
    if !ok { return false; }
    out = val;
    return true;
}

fn state_get_typed<T>(s: StateStore, key: const u8[>..], out: T&) -> bool {
    return state_get_typed<T>(s, key[..], out);
}

fn state_put_json<T>(s: StateStore, key: const u8[:], val: const T&) {
    var buf: u8[>..] = [];
    json_write(buf, val);
    sagada_state_set_str(s.handle, key, buf[..]);
}

fn state_put_json<T>(s: StateStore, key: const u8[>..], val: const T&) {
    state_put_json(s, key[..], val);
}

fn state_get_json<T>(s: StateStore, key: const u8[:], out: T&) -> bool {
    var raw: u8[>..] = [];
    if !sagada_state_get_str(s.handle, key, raw) { return false; }
    var err: u8[>..] = [];
    return json_from_bytes(raw[..], out, err);
}

fn state_get_json<T>(s: StateStore, key: const u8[>..], out: T&) -> bool {
    return state_get_json(s, key[..], out);
}

fn ext_put<T>(ctx: Context, key: const u8[:], val: T) {
    var box: T[>..] = [];
    box.push(val);
    let raw = box.to_bytes();
    sagada_req_ext_set(ctx.req.handle, key, raw[..]);
}

fn ext_put<T>(ctx: Context, key: const u8[>..], val: T) {
    ext_put<T>(ctx, key[..], val);
}

fn ext_get_typed<T>(ctx: Context, key: const u8[:]) -> T, bool {
    var raw: u8[>..] = [];
    if !sagada_req_ext_get(ctx.req.handle, key, raw) {
        return default<T>(), false;
    }
    let box, ok = from_bytes<T[>..]>(raw[..]);
    if !ok || box.len != 1 {
        return default<T>(), false;
    }
    return box[0], true;
}

fn ext_get_typed<T>(ctx: Context, key: const u8[>..]) -> T, bool {
    return ext_get_typed<T>(ctx, key[..]);
}

fn ext_get_typed<T>(ctx: Context, key: const u8[:], out: T&) -> bool {
    let val, ok = ext_get_typed<T>(ctx, key);
    if !ok { return false; }
    out = val;
    return true;
}

fn ext_get_typed<T>(ctx: Context, key: const u8[>..], out: T&) -> bool {
    return ext_get_typed<T>(ctx, key[..], out);
}

fn ext_put_json<T>(ctx: Context, key: const u8[:], val: const T&) {
    var buf: u8[>..] = [];
    json_write(buf, val);
    sagada_req_ext_set(ctx.req.handle, key, buf[..]);
}

fn ext_put_json<T>(ctx: Context, key: const u8[>..], val: const T&) {
    ext_put_json(ctx, key[..], val);
}

fn ext_get_json<T>(ctx: Context, key: const u8[:], out: T&) -> bool {
    var raw: u8[>..] = [];
    if !sagada_req_ext_get(ctx.req.handle, key, raw) { return false; }
    var err: u8[>..] = [];
    return json_from_bytes(raw[..], out, err);
}

fn ext_get_json<T>(ctx: Context, key: const u8[>..], out: T&) -> bool {
    return ext_get_json(ctx, key[..], out);
}

// ============================================================================
// Enum-Based Middleware Layers (`layer_mw<Mw>`, `before`, `after`)
// ============================================================================
// Users define an enum of middleware variants (with optional fixed-size config
// fields) and implement ONLY the `before` and/or `after` hooks they need:
//   enum ApiMw { Auth { token: u8[..64] }, Audit }
//   fn sagada::before(m: ApiMw.Auth, ctx: sagada::Context) -> sagada::Response { ... }
//   fn sagada::after(m: ApiMw.Audit, ctx: sagada::Context, res: sagada::Response) -> sagada::Response { ... }
// Variants without a `before` or `after` overload automatically pass through!

fn before<M>(m: M, ctx: Context) -> Response {
    let _ = m;
    let _ = ctx;
    return mw_continue();
}

fn after<M>(m: M, ctx: Context, res: Response) -> Response {
    let _ = m;
    let _ = ctx;
    return res;
}

fn mw_add_layer_impl<Mw>(r: Router, route_id: i64, mw: Mw) {
    var box: Mw[>..] = [];
    box.push(mw);
    let raw = box.to_bytes();
    sagada_router_add_custom_layer_data(r.handle, route_id, 1, raw[..]);
}

fn layer_mw<Mw>(r: Router, mw: Mw) {
    mw_add_layer_impl<Mw>(r, 0, mw);
}

fn route_layer_mw<Mw>(r: Router, route_id: i64, mw: Mw) {
    mw_add_layer_impl<Mw>(r, route_id, mw);
}

fn mw_enum_dispatch_with<Mw, B, A>(ctx: Context, mw_id: i64, phase: i64, res: Response) -> Response {
    let _ = mw_id;
    var raw: u8[>..] = [];
    sagada_req_mw_cfg(ctx.req.handle, raw);
    if raw.len == 0 {
        if phase == MW_BEFORE { return mw_continue(); }
        return res;
    }
    let box, ok = from_bytes<Mw[>..]>(raw[..]);
    if !ok || box.len != 1 {
        if phase == MW_BEFORE { return mw_continue(); }
        return res;
    }
    match box[0] {
        const for <N, V> in variants<Mw> {
            V v => {
                if phase == MW_BEFORE {
                    return B(v, ctx);
                }
                return A(v, ctx, res);
            }
        }
    }
}

fn mw_enum_dispatch<Mw>(ctx: Context, mw_id: i64, phase: i64, res: Response) -> Response {
    return mw_enum_dispatch_with<Mw>(ctx, mw_id, phase, res, before, after);
}

// ============================================================================
// Worker Loops & TestClient Helpers for Enum Routes & Enum Middleware
// ============================================================================

// HTTP/1.1 sync workers
fn run_routes<E>(rt: baguio::CoroRuntime, wid: i64) {
    fn h(ctx: Context) -> Response { return dispatch_routes<E>(ctx); }
    run_worker(rt, wid, h);
}

fn run_routes<E, H>(rt: baguio::CoroRuntime, wid: i64) {
    fn h(ctx: Context) -> Response { return dispatch_routes<E>(ctx, H); }
    run_worker(rt, wid, h);
}

fn run_routes_mw<E, Mw>(rt: baguio::CoroRuntime, wid: i64) {
    fn h(ctx: Context) -> Response { return dispatch_routes<E>(ctx); }
    fn m(ctx: Context, mw_id: i64, phase: i64, res: Response) -> Response {
        return mw_enum_dispatch<Mw>(ctx, mw_id, phase, res);
    }
    run_worker_with_mw(rt, wid, h, m);
}

fn run_routes_mw<E, H, Mw>(rt: baguio::CoroRuntime, wid: i64) {
    fn h(ctx: Context) -> Response { return dispatch_routes<E>(ctx, H); }
    fn m(ctx: Context, mw_id: i64, phase: i64, res: Response) -> Response {
        return mw_enum_dispatch<Mw>(ctx, mw_id, phase, res);
    }
    run_worker_with_mw(rt, wid, h, m);
}

// HTTP/2 prior-knowledge (`h2c`) workers
fn run_h2c_routes<E>(rt: baguio::CoroRuntime, wid: i64) {
    fn h(ctx: Context) -> Response { return dispatch_routes<E>(ctx); }
    run_h2c_worker(rt, wid, h);
}

fn run_h2c_routes<E, H>(rt: baguio::CoroRuntime, wid: i64) {
    fn h(ctx: Context) -> Response { return dispatch_routes<E>(ctx, H); }
    run_h2c_worker(rt, wid, h);
}

fn run_h2c_routes_mw<E, Mw>(rt: baguio::CoroRuntime, wid: i64) {
    fn h(ctx: Context) -> Response { return dispatch_routes<E>(ctx); }
    fn m(ctx: Context, mw_id: i64, phase: i64, res: Response) -> Response {
        return mw_enum_dispatch<Mw>(ctx, mw_id, phase, res);
    }
    run_h2c_worker_with_mw(rt, wid, h, m);
}

fn run_h2c_routes_mw<E, H, Mw>(rt: baguio::CoroRuntime, wid: i64) {
    fn h(ctx: Context) -> Response { return dispatch_routes<E>(ctx, H); }
    fn m(ctx: Context, mw_id: i64, phase: i64, res: Response) -> Response {
        return mw_enum_dispatch<Mw>(ctx, mw_id, phase, res);
    }
    run_h2c_worker_with_mw(rt, wid, h, m);
}

// TLS 1.3 + ALPN (`h2` / `http/1.1`) workers
fn run_tls_routes<E>(rt: baguio::CoroRuntime, wid: i64) {
    fn h(ctx: Context) -> Response { return dispatch_routes<E>(ctx); }
    run_tls_worker(rt, wid, h);
}

fn run_tls_routes<E, H>(rt: baguio::CoroRuntime, wid: i64) {
    fn h(ctx: Context) -> Response { return dispatch_routes<E>(ctx, H); }
    run_tls_worker(rt, wid, h);
}

fn run_tls_routes_mw<E, Mw>(rt: baguio::CoroRuntime, wid: i64) {
    fn h(ctx: Context) -> Response { return dispatch_routes<E>(ctx); }
    fn m(ctx: Context, mw_id: i64, phase: i64, res: Response) -> Response {
        return mw_enum_dispatch<Mw>(ctx, mw_id, phase, res);
    }
    run_tls_worker_with_mw(rt, wid, h, m);
}

fn run_tls_routes_mw<E, H, Mw>(rt: baguio::CoroRuntime, wid: i64) {
    fn h(ctx: Context) -> Response { return dispatch_routes<E>(ctx, H); }
    fn m(ctx: Context, mw_id: i64, phase: i64, res: Response) -> Response {
        return mw_enum_dispatch<Mw>(ctx, mw_id, phase, res);
    }
    run_tls_worker_with_mw(rt, wid, h, m);
}

// HTTP/3 (QUIC) workers
fn run_h3_routes<E>(rt: baguio::CoroRuntime, wid: i64) {
    fn h(ctx: Context) -> Response { return dispatch_routes<E>(ctx); }
    run_h3_worker(rt, wid, h);
}

fn run_h3_routes<E, H>(rt: baguio::CoroRuntime, wid: i64) {
    fn h(ctx: Context) -> Response { return dispatch_routes<E>(ctx, H); }
    run_h3_worker(rt, wid, h);
}

fn run_h3_routes_mw<E, Mw>(rt: baguio::CoroRuntime, wid: i64) {
    fn h(ctx: Context) -> Response { return dispatch_routes<E>(ctx); }
    fn m(ctx: Context, mw_id: i64, phase: i64, res: Response) -> Response {
        return mw_enum_dispatch<Mw>(ctx, mw_id, phase, res);
    }
    run_h3_worker_with_mw(rt, wid, h, m);
}

fn run_h3_routes_mw<E, H, Mw>(rt: baguio::CoroRuntime, wid: i64) {
    fn h(ctx: Context) -> Response { return dispatch_routes<E>(ctx, H); }
    fn m(ctx: Context, mw_id: i64, phase: i64, res: Response) -> Response {
        return mw_enum_dispatch<Mw>(ctx, mw_id, phase, res);
    }
    run_h3_worker_with_mw(rt, wid, h, m);
}

// In-memory TestClient helpers for enum routes & enum middleware
fn oneshot_routes<E>(r: Router, req: Request) -> Response {
    fn h(ctx: Context) -> Response { return dispatch_routes<E>(ctx); }
    return oneshot_req(r, req, h);
}

fn oneshot_routes<E, H>(r: Router, req: Request) -> Response {
    fn h(ctx: Context) -> Response { return dispatch_routes<E>(ctx, H); }
    return oneshot_req(r, req, h);
}

fn oneshot_routes_mw<E, Mw>(r: Router, req: Request) -> Response {
    fn h(ctx: Context) -> Response { return dispatch_routes<E>(ctx); }
    fn m(ctx: Context, mw_id: i64, phase: i64, res: Response) -> Response {
        return mw_enum_dispatch<Mw>(ctx, mw_id, phase, res);
    }
    return oneshot_req(r, req, h, m);
}

fn oneshot_routes_mw<E, H, Mw>(r: Router, req: Request) -> Response {
    fn h(ctx: Context) -> Response { return dispatch_routes<E>(ctx, H); }
    fn m(ctx: Context, mw_id: i64, phase: i64, res: Response) -> Response {
        return mw_enum_dispatch<Mw>(ctx, mw_id, phase, res);
    }
    return oneshot_req(r, req, h, m);
}

fn test_routes_request<E>(r: Router, method: i64, target: const u8[:], body: const u8[:]) -> Response {
    let req = test_req_new(method, target, body);
    let res = oneshot_routes<E>(r, req);
    request_destroy(req);
    return res;
}

fn test_routes_request<E, H>(r: Router, method: i64, target: const u8[:], body: const u8[:]) -> Response {
    let req = test_req_new(method, target, body);
    let res = oneshot_routes<E>(r, req, H);
    request_destroy(req);
    return res;
}

fn test_routes_get<E>(r: Router, target: const u8[:]) -> Response {
    return test_routes_request<E>(r, METHOD_GET, target, "");
}

fn test_routes_get<E, H>(r: Router, target: const u8[:]) -> Response {
    return test_routes_request<E>(r, METHOD_GET, target, "", H);
}

fn test_routes_post_json<E>(r: Router, target: const u8[:], body: const u8[:]) -> Response {
    let req = test_req_new(METHOD_POST, target, body);
    test_req_header(req, "Content-Type", "application/json");
    let res = oneshot_routes<E>(r, req);
    request_destroy(req);
    return res;
}

fn test_routes_post_json<E, H>(r: Router, target: const u8[:], body: const u8[:]) -> Response {
    let req = test_req_new(METHOD_POST, target, body);
    test_req_header(req, "Content-Type", "application/json");
    let res = oneshot_routes<E>(r, req, H);
    request_destroy(req);
    return res;
}

fn test_routes_post_form<E>(r: Router, target: const u8[:], body: const u8[:]) -> Response {
    let req = test_req_new(METHOD_POST, target, body);
    test_req_header(req, "Content-Type", "application/x-www-form-urlencoded");
    let res = oneshot_routes<E>(r, req);
    request_destroy(req);
    return res;
}

fn test_routes_get_mw<E, Mw>(r: Router, target: const u8[:]) -> Response {
    let req = test_req_new(METHOD_GET, target, "");
    let res = oneshot_routes_mw<E, Mw>(r, req);
    request_destroy(req);
    return res;
}

fn test_routes_post_json_mw<E, Mw>(r: Router, target: const u8[:], body: const u8[:]) -> Response {
    let req = test_req_new(METHOD_POST, target, body);
    test_req_header(req, "Content-Type", "application/json");
    let res = oneshot_routes_mw<E, Mw>(r, req);
    request_destroy(req);
    return res;
}
