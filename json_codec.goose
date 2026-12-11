// sagada/json_codec.goose — Generic typed JSON serialization & deserialization
// built on Goose compile-time reflection (`const for ... in fields<T>`,
// `variants<E>`, `has_default<A>`) and stdlib `json::Reader` / `json::format_*`.
//
// Supported types out of the box:
//   - Primitives: `bool`, `i8`/`i16`/`i32`/`i64`, `u8`/`u16`/`u32`/`u64`, `f32`/`f64`
//   - Strings: `u8[>..]`, `u8[>..<]`, `u8[..]` (runtime-bounded), common `u8[..N]`
//     (4..4096), and (on write) `const u8[:]` / `u8[:]`
//   - Collections: `T[>..]`, `T[>..<]`, and fixed-size `T[N]`
//   - Nullability: `Nullable<T>` (`Null` <-> `null`, `Some { value }` <-> value)
//   - Structs (including nested structs and `root struct`s):
//       * Missing fields with a written default (`has_default`) keep their default
//       * Missing required fields fail with a dotted path (`user.address.zip`)
//       * Unknown JSON object keys are skipped cleanly (`json::skip`)
//   - Externally tagged enums (`variants<E>`):
//       * Unit variants: `"Variant"` (also accepts `{"Variant":{}}` on read)
//       * Payload variants: `{"Variant":{"field":...}}`
//       * Use `json_write_enum` / `json_read_enum` directly, wrap inline with
//         `JsonEnum<E>`, or register a 1-line hook in `namespace sagada;`:
//           fn sagada::json_write(out: u8[>..]&, v: const MyEnum&) { sagada::json_write_enum(out, v); }
//           fn sagada::json_read(r: json::Reader&, out: MyEnum&, st: sagada::JsonReadState&) -> bool {
//               return sagada::json_read_enum(r, out, st);
//           }
namespace sagada;

import std;
import json;

// ============================================================================
// Core Types: Nullable<T>, JsonEnum<E>, JsonReadState
// ============================================================================

// Explicit optional value wrapper for JSON `null` (Goose's `T?` is a nullable
// reference, not an optional plain value).
enum Nullable<T> {
    Null,
    Some { value: T },
}

fn nullable_null<T>() -> Nullable<T> {
    return Nullable<T>.Null;
}

fn nullable_some<T>(v: T) -> Nullable<T> {
    return Nullable<T>.Some { value: v };
}

fn nullable_is_null<T>(v: const Nullable<T>&) -> bool {
    match v {
        Null => { return true; },
        Some _ => { return false; },
    }
}

fn nullable_is_some<T>(v: const Nullable<T>&) -> bool {
    return !nullable_is_null(v);
}

// Optional zero-boilerplate wrapper for embedding an enum field inside a struct
// without declaring a custom `sagada::json_write` / `sagada::json_read` hook.
struct JsonEnum<E> {
    value: E,
}

// Mutable state threaded through recursive `json_read` calls (avoids owning
// local growable buffers inside `recursive fn` bodies).
root struct JsonReadState {
    path: u8[>..<] = [],
    err: u8[>..] = [],
    scratch: u8[>..] = [],
    seen: bool[>..<] = [],
}

// Priority tag for Goose overload ranking:
//   Rank 0: concrete exact match (primitives, strings, user hooks)
//   Rank 1: generic exact match (`T[>..]`, `T[>..<]`, `Nullable<T>`, `JsonEnum<E>`)
//   Rank 2: array-to-slice coercion (`const T[:]` on write, `T[:]` on read)
//   Rank 4: int-to-float conversion (`p: f64`) -> generic struct fallback (`fields<T>`)
const JSON_PRIO: i32 = 0;

// ============================================================================
// Path & Error Helpers
// ============================================================================

fn json_path_push_field(st: JsonReadState&, name: const u8[:]) -> i64 {
    let saved = st.path.len;
    if saved > 0 {
        st.path.push('.');
    }
    for i in name.len {
        st.path.push(name[i]);
    }
    return saved;
}

fn json_path_push_index(st: JsonReadState&, idx: i64) -> i64 {
    let saved = st.path.len;
    st.path.push('[');
    st.scratch.clear();
    format(st.scratch, idx);
    for i in st.scratch.len {
        st.path.push(st.scratch[i]);
    }
    st.path.push(']');
    return saved;
}

fn json_path_pop(st: JsonReadState&, saved: i64) {
    if st.path.len > saved {
        st.path.pop_n(st.path.len - saved);
    }
}

fn json_set_error(st: JsonReadState&, msg: const u8[:]) {
    if st.err.len > 0 { return; }
    if st.path.len > 0 {
        st.err.append(st.path[..]);
        st.err.append(": ");
    }
    st.err.append(msg);
}

fn json_set_reader_error(r: json::Reader&, st: JsonReadState&) {
    if st.err.len > 0 { return; }
    if st.path.len > 0 {
        st.err.append(st.path[..]);
        st.err.append(": ");
    }
    if r.error.len > 0 {
        st.err.append(r.error);
        st.err.append(" (at byte ");
        format(st.err, r.error_at);
        st.err.push(')');
    } else {
        st.err.append("invalid JSON value");
    }
}

// ============================================================================
// Serialization (`json_write` / `json_to_string` / `json_write_enum`)
// ============================================================================

// Rank 0: Concrete primitives and growable strings
fn json_write_val(out: u8[>..]&, v: const bool&, p: i32) {
    let _ = p;
    json::format_bool(out, v);
}

fn json_write_val(out: u8[>..]&, v: const i8&, p: i32) {
    let _ = p;
    json::format_int(out, v);
}

fn json_write_val(out: u8[>..]&, v: const i16&, p: i32) {
    let _ = p;
    json::format_int(out, v);
}

fn json_write_val(out: u8[>..]&, v: const i32&, p: i32) {
    let _ = p;
    json::format_int(out, v);
}

fn json_write_val(out: u8[>..]&, v: const i64&, p: i32) {
    let _ = p;
    json::format_int(out, v);
}

fn json_write_val(out: u8[>..]&, v: const u8&, p: i32) {
    let _ = p;
    json::format_int(out, v);
}

fn json_write_val(out: u8[>..]&, v: const u16&, p: i32) {
    let _ = p;
    json::format_int(out, v);
}

fn json_write_val(out: u8[>..]&, v: const u32&, p: i32) {
    let _ = p;
    json::format_int(out, v);
}

fn json_write_val(out: u8[>..]&, v: const u64&, p: i32) {
    let _ = p;
    format(out, v);
}

fn json_write_val(out: u8[>..]&, v: const f32&, p: i32) {
    let _ = p;
    json::format_number(out, v);
}

fn json_write_val(out: u8[>..]&, v: const f64&, p: i32) {
    let _ = p;
    json::format_number(out, v);
}

fn json_write_val(out: u8[>..]&, v: const u8[>..]&, p: i32) {
    let _ = p;
    json::format_string(out, v[..]);
}

fn json_write_val(out: u8[>..]&, v: const u8[>..<]&, p: i32) {
    let _ = p;
    json::format_string(out, v[..]);
}

// Rank 1: Disjoint generic containers (`T[>..]`, `T[>..<]`, `Nullable<T>`, `JsonEnum<E>`)
recursive fn json_write_val<T>(out: u8[>..]&, v: const T[>..]&, p: i32) {
    let _ = p;
    out.push('[');
    for i in v.len {
        if i > 0 { out.push(','); }
        json_write(out, v[i]);
    }
    out.push(']');
}

recursive fn json_write_val<T>(out: u8[>..]&, v: const T[>..<]&, p: i32) {
    let _ = p;
    out.push('[');
    for i in v.len {
        if i > 0 { out.push(','); }
        json_write(out, v[i]);
    }
    out.push(']');
}

recursive fn json_write_val<T>(out: u8[>..]&, v: const Nullable<T>&, p: i32) {
    let _ = p;
    match v {
        Null => { out.append("null"); },
        Some s => { json_write(out, s.value); },
    }
}

recursive fn json_write_val<E>(out: u8[>..]&, v: const JsonEnum<E>&, p: i32) {
    let _ = p;
    json_write_enum(out, v.value);
}

// Rank 2: Coerced slices (covers `const u8[:]`, `u8[:]`, `u8[..N]`, `u8[..]`, `T[N]`, `T[..N]`)
recursive fn json_write_val<T>(out: u8[>..]&, v: const T[:], p: i32) {
    let _ = p;
    const if same<T, u8> {
        json::format_string(out, v);
    } else {
        out.push('[');
        for i in v.len {
            if i > 0 { out.push(','); }
            json_write(out, v[i]);
        }
        out.push(']');
    }
}

// Rank 4 (`p: f64` int-to-float fallback): Generic struct serialization via `fields<T>`
recursive fn json_write_val<T>(out: u8[>..]&, v: const T&, p: f64) {
    let _ = p;
    out.push('{');
    var first = true;
    const for <N, A> in fields<T> {
        if !first { out.push(','); }
        first = false;
        json::format_key(out, N);
        json_write(out, v.A);
    }
    out.push('}');
}

// Externally tagged enum serialization (`"Unit"` or `{"Variant":{"field":...}}`).
recursive fn json_write_enum<E>(out: u8[>..]&, v: const E&) {
    match v {
        const for <N, V> in variants<E> {
            V payload => {
                var nfields: i64 = 0;
                const for <FN, FA> in fields<V> { nfields++; }
                if nfields == 0 {
                    json::format_string(out, N);
                } else {
                    out.push('{');
                    json::format_key(out, N);
                    out.push('{');
                    var first = true;
                    const for <FN, FA> in fields<V> {
                        if !first { out.push(','); }
                        first = false;
                        json::format_key(out, FN);
                        json_write(out, payload.FA);
                    }
                    out.push('}');
                    out.push('}');
                }
            },
        }
    }
}

// Public generic writer (users may declare concrete Rank 0 overloads
// `fn sagada::json_write(out: u8[>..]&, v: const MyType&)` for custom types or enums).
recursive fn json_write<T>(out: u8[>..]&, val: const T&) {
    json_write_val(out, val, JSON_PRIO);
}

// Ergonomic convenience serializers accepting `var`, `let`, `root struct`, or rvalue literals.
fn json_to_string(val) -> u8[>..] {
    var out: u8[>..] = [];
    json_write(out, val);
    return out;
}

fn json_enum_to_string(val) -> u8[>..] {
    var out: u8[>..] = [];
    json_write_enum(out, val);
    return out;
}

// ============================================================================
// Deserialization (`json_read` / `json_from_bytes` / `json_read_enum`)
// ============================================================================

fn json_read_u64_token(r: json::Reader&, out: u64&, st: JsonReadState&) -> bool {
    let c0 = json::peek(r);
    if c0 < '0' || c0 > '9' {
        json_set_error(st, "expected unsigned integer");
        return false;
    }
    var pos = r.pos;
    if c0 == '0' && pos + 1 < r.text.len && r.text[pos + 1] >= '0' && r.text[pos + 1] <= '9' {
        json::fail(r, "bad number");
        json_set_reader_error(r, st);
        return false;
    }
    var acc: u64 = 0;
    while pos < r.text.len {
        let ch = r.text[pos];
        if ch < '0' || ch > '9' { break; }
        let d: u64 = ch - '0';
        if acc > 1844674407370955161 || (acc == 1844674407370955161 && d > 5) {
            json_set_error(st, "integer out of range for u64");
            return false;
        }
        acc = acc * 10 + d;
        pos++;
    }
    if pos < r.text.len {
        let next = r.text[pos];
        if next == '.' || next == 'e' || next == 'E' {
            json_set_error(st, "expected unsigned integer");
            return false;
        }
    }
    r.pos = pos;
    out = acc;
    return true;
}

fn json_read_bounded_str<B>(r: json::Reader&, out: B&, st: JsonReadState&) -> bool {
    st.scratch.clear();
    let s = json::read_string(r, st.scratch);
    if r.error.len > 0 {
        json_set_reader_error(r, st);
        return false;
    }
    if s.len > out.cap {
        if st.err.len == 0 {
            if st.path.len > 0 {
                st.err.append(st.path[..]);
                st.err.append(": ");
            }
            st.err.append("string length ");
            format(st.err, s.len);
            st.err.append(" exceeds capacity ");
            format(st.err, out.cap);
        }
        return false;
    }
    out.clear();
    out.append(s);
    return true;
}

// Rank 0: Concrete primitives
fn json_read_val(r: json::Reader&, out: bool&, st: JsonReadState&, p: i32) -> bool {
    let _ = p;
    let v = json::read_bool(r);
    if r.error.len > 0 { json_set_reader_error(r, st); return false; }
    out = v;
    return true;
}

fn json_read_val(r: json::Reader&, out: i64&, st: JsonReadState&, p: i32) -> bool {
    let _ = p;
    let v = json::read_int(r);
    if r.error.len > 0 { json_set_reader_error(r, st); return false; }
    out = v;
    return true;
}

fn json_read_val(r: json::Reader&, out: i32&, st: JsonReadState&, p: i32) -> bool {
    let _ = p;
    let v = json::read_int(r);
    if r.error.len > 0 { json_set_reader_error(r, st); return false; }
    if v < -2147483648 || v > 2147483647 {
        json_set_error(st, "integer out of range for i32");
        return false;
    }
    out = v as i32;
    return true;
}

fn json_read_val(r: json::Reader&, out: i16&, st: JsonReadState&, p: i32) -> bool {
    let _ = p;
    let v = json::read_int(r);
    if r.error.len > 0 { json_set_reader_error(r, st); return false; }
    if v < -32768 || v > 32767 {
        json_set_error(st, "integer out of range for i16");
        return false;
    }
    out = v as i16;
    return true;
}

fn json_read_val(r: json::Reader&, out: i8&, st: JsonReadState&, p: i32) -> bool {
    let _ = p;
    let v = json::read_int(r);
    if r.error.len > 0 { json_set_reader_error(r, st); return false; }
    if v < -128 || v > 127 {
        json_set_error(st, "integer out of range for i8");
        return false;
    }
    out = v as i8;
    return true;
}

fn json_read_val(r: json::Reader&, out: u64&, st: JsonReadState&, p: i32) -> bool {
    let _ = p;
    return json_read_u64_token(r, out, st);
}

fn json_read_val(r: json::Reader&, out: u32&, st: JsonReadState&, p: i32) -> bool {
    let _ = p;
    let v = json::read_int(r);
    if r.error.len > 0 { json_set_reader_error(r, st); return false; }
    if v < 0 || v > 4294967295 {
        json_set_error(st, "integer out of range for u32");
        return false;
    }
    out = v as u32;
    return true;
}

fn json_read_val(r: json::Reader&, out: u16&, st: JsonReadState&, p: i32) -> bool {
    let _ = p;
    let v = json::read_int(r);
    if r.error.len > 0 { json_set_reader_error(r, st); return false; }
    if v < 0 || v > 65535 {
        json_set_error(st, "integer out of range for u16");
        return false;
    }
    out = v as u16;
    return true;
}

fn json_read_val(r: json::Reader&, out: u8&, st: JsonReadState&, p: i32) -> bool {
    let _ = p;
    let v = json::read_int(r);
    if r.error.len > 0 { json_set_reader_error(r, st); return false; }
    if v < 0 || v > 255 {
        json_set_error(st, "integer out of range for u8");
        return false;
    }
    out = v as u8;
    return true;
}

fn json_read_val(r: json::Reader&, out: f64&, st: JsonReadState&, p: i32) -> bool {
    let _ = p;
    let v = json::read_number(r);
    if r.error.len > 0 { json_set_reader_error(r, st); return false; }
    out = v;
    return true;
}

fn json_read_val(r: json::Reader&, out: f32&, st: JsonReadState&, p: i32) -> bool {
    let _ = p;
    let v = json::read_number(r);
    if r.error.len > 0 { json_set_reader_error(r, st); return false; }
    out = v as f32;
    return true;
}

// Rank 0: Owned growable and bounded strings
fn json_read_val(r: json::Reader&, out: u8[>..]&, st: JsonReadState&, p: i32) -> bool {
    let _ = p;
    st.scratch.clear();
    let s = json::read_string(r, st.scratch);
    if r.error.len > 0 { json_set_reader_error(r, st); return false; }
    out.clear();
    out.append(s);
    return true;
}

fn json_read_val(r: json::Reader&, out: u8[>..<]&, st: JsonReadState&, p: i32) -> bool {
    let _ = p;
    st.scratch.clear();
    let s = json::read_string(r, st.scratch);
    if r.error.len > 0 { json_set_reader_error(r, st); return false; }
    out.clear();
    for i in s.len { out.push(s[i]); }
    return true;
}

fn json_read_val(r: json::Reader&, out: u8[..]&, st: JsonReadState&, p: i32) -> bool {
    let _ = p;
    return json_read_bounded_str(r, out, st);
}

fn json_read_val(r: json::Reader&, out: u8[..4]&, st: JsonReadState&, p: i32) -> bool    { let _ = p; return json_read_bounded_str(r, out, st); }
fn json_read_val(r: json::Reader&, out: u8[..8]&, st: JsonReadState&, p: i32) -> bool    { let _ = p; return json_read_bounded_str(r, out, st); }
fn json_read_val(r: json::Reader&, out: u8[..12]&, st: JsonReadState&, p: i32) -> bool   { let _ = p; return json_read_bounded_str(r, out, st); }
fn json_read_val(r: json::Reader&, out: u8[..16]&, st: JsonReadState&, p: i32) -> bool   { let _ = p; return json_read_bounded_str(r, out, st); }
fn json_read_val(r: json::Reader&, out: u8[..20]&, st: JsonReadState&, p: i32) -> bool   { let _ = p; return json_read_bounded_str(r, out, st); }
fn json_read_val(r: json::Reader&, out: u8[..24]&, st: JsonReadState&, p: i32) -> bool   { let _ = p; return json_read_bounded_str(r, out, st); }
fn json_read_val(r: json::Reader&, out: u8[..32]&, st: JsonReadState&, p: i32) -> bool   { let _ = p; return json_read_bounded_str(r, out, st); }
fn json_read_val(r: json::Reader&, out: u8[..40]&, st: JsonReadState&, p: i32) -> bool   { let _ = p; return json_read_bounded_str(r, out, st); }
fn json_read_val(r: json::Reader&, out: u8[..48]&, st: JsonReadState&, p: i32) -> bool   { let _ = p; return json_read_bounded_str(r, out, st); }
fn json_read_val(r: json::Reader&, out: u8[..64]&, st: JsonReadState&, p: i32) -> bool   { let _ = p; return json_read_bounded_str(r, out, st); }
fn json_read_val(r: json::Reader&, out: u8[..80]&, st: JsonReadState&, p: i32) -> bool   { let _ = p; return json_read_bounded_str(r, out, st); }
fn json_read_val(r: json::Reader&, out: u8[..96]&, st: JsonReadState&, p: i32) -> bool   { let _ = p; return json_read_bounded_str(r, out, st); }
fn json_read_val(r: json::Reader&, out: u8[..128]&, st: JsonReadState&, p: i32) -> bool  { let _ = p; return json_read_bounded_str(r, out, st); }
fn json_read_val(r: json::Reader&, out: u8[..160]&, st: JsonReadState&, p: i32) -> bool  { let _ = p; return json_read_bounded_str(r, out, st); }
fn json_read_val(r: json::Reader&, out: u8[..192]&, st: JsonReadState&, p: i32) -> bool  { let _ = p; return json_read_bounded_str(r, out, st); }
fn json_read_val(r: json::Reader&, out: u8[..256]&, st: JsonReadState&, p: i32) -> bool  { let _ = p; return json_read_bounded_str(r, out, st); }
fn json_read_val(r: json::Reader&, out: u8[..384]&, st: JsonReadState&, p: i32) -> bool  { let _ = p; return json_read_bounded_str(r, out, st); }
fn json_read_val(r: json::Reader&, out: u8[..512]&, st: JsonReadState&, p: i32) -> bool  { let _ = p; return json_read_bounded_str(r, out, st); }
fn json_read_val(r: json::Reader&, out: u8[..1024]&, st: JsonReadState&, p: i32) -> bool { let _ = p; return json_read_bounded_str(r, out, st); }
fn json_read_val(r: json::Reader&, out: u8[..2048]&, st: JsonReadState&, p: i32) -> bool { let _ = p; return json_read_bounded_str(r, out, st); }
fn json_read_val(r: json::Reader&, out: u8[..4096]&, st: JsonReadState&, p: i32) -> bool { let _ = p; return json_read_bounded_str(r, out, st); }

// Rank 1: Disjoint generic containers (`T[>..]`, `T[>..<]`, `Nullable<T>`, `JsonEnum<E>`)
recursive fn json_read_val<T>(r: json::Reader&, out: T[>..]&, st: JsonReadState&, p: i32) -> bool {
    let _ = p;
    if json::peek(r) != '[' {
        json_set_error(st, "expected array");
        return false;
    }
    out.clear();
    var ok = true;
    var idx: i64 = 0;
    json::each_element(r) {
        if !ok {
            json::skip(r);
        } else {
            let saved = json_path_push_index(st, idx);
            out.push(default<T>());
            let elem_i = out.len - 1;
            if !json_read(r, out[elem_i], st) { ok = false; }
            json_path_pop(st, saved);
        }
        idx++;
    };
    if !ok { return false; }
    if r.error.len > 0 { json_set_reader_error(r, st); return false; }
    return true;
}

recursive fn json_read_val<T>(r: json::Reader&, out: T[>..<]&, st: JsonReadState&, p: i32) -> bool {
    let _ = p;
    if json::peek(r) != '[' {
        json_set_error(st, "expected array");
        return false;
    }
    out.clear();
    var ok = true;
    var idx: i64 = 0;
    json::each_element(r) {
        if !ok {
            json::skip(r);
        } else {
            let saved = json_path_push_index(st, idx);
            out.push(default<T>());
            let elem_i = out.len - 1;
            if !json_read(r, out[elem_i], st) { ok = false; }
            json_path_pop(st, saved);
        }
        idx++;
    };
    if !ok { return false; }
    if r.error.len > 0 { json_set_reader_error(r, st); return false; }
    return true;
}

recursive fn json_read_val<T>(r: json::Reader&, out: Nullable<T>&, st: JsonReadState&, p: i32) -> bool {
    let _ = p;
    if json::peek(r) == 'n' {
        json::word(r, "null");
        if r.error.len > 0 { json_set_reader_error(r, st); return false; }
        out = Nullable<T>.Null;
        return true;
    }
    var inner = default<T>();
    if !json_read(r, inner, st) { return false; }
    out = Nullable<T>.Some { value: inner };
    return true;
}

recursive fn json_read_val<E>(r: json::Reader&, out: JsonEnum<E>&, st: JsonReadState&, p: i32) -> bool {
    let _ = p;
    return json_read_enum(r, out.value, st);
}

// Rank 2: Fixed-size arrays `T[N]` via mutable slice `T[:]`
recursive fn json_read_val<T>(r: json::Reader&, out: T[:], st: JsonReadState&, p: i32) -> bool {
    let _ = p;
    if json::peek(r) != '[' {
        json_set_error(st, "expected array");
        return false;
    }
    var idx: i64 = 0;
    var ok = true;
    json::each_element(r) {
        if !ok {
            json::skip(r);
        } else if idx >= out.len {
            if st.err.len == 0 {
                if st.path.len > 0 {
                    st.err.append(st.path[..]);
                    st.err.append(": ");
                }
                st.err.append("expected array of length ");
                format(st.err, out.len);
                st.err.append(", got more elements");
            }
            ok = false;
            json::skip(r);
        } else {
            let saved = json_path_push_index(st, idx);
            out[idx] = default<T>();
            if !json_read(r, out[idx], st) { ok = false; }
            json_path_pop(st, saved);
        }
        idx++;
    };
    if !ok { return false; }
    if r.error.len > 0 { json_set_reader_error(r, st); return false; }
    if idx != out.len {
        if st.err.len == 0 {
            if st.path.len > 0 {
                st.err.append(st.path[..]);
                st.err.append(": ");
            }
            st.err.append("expected array of length ");
            format(st.err, out.len);
            st.err.append(", got ");
            format(st.err, idx);
        }
        return false;
    }
    return true;
}

// Rank 4 (`p: f64` int-to-float fallback): Generic struct deserialization via `fields<T>`
recursive fn json_read_struct<T>(r: json::Reader&, out: T&, st: JsonReadState&) -> bool {
    if json::peek(r) != '{' {
        json_set_error(st, "expected object");
        return false;
    }
    let base = st.seen.len;
    var field_count: i64 = 0;
    const for <N, A> in fields<T> {
        st.seen.push(false);
        field_count++;
    }
    var ok = true;
    json::each_member(r) { key =>
        if !ok {
            json::skip(r);
        } else {
            var matched = false;
            var fi: i64 = 0;
            const for <N, A> in fields<T> {
                if !matched && key == N {
                    matched = true;
                    st.seen[base + fi] = true;
                    let saved = json_path_push_field(st, N);
                    if !json_read(r, out.A, st) { ok = false; }
                    json_path_pop(st, saved);
                }
                fi++;
            }
            if !matched {
                json::skip(r);
            }
        }
    };
    if !ok {
        st.seen.pop_n(field_count);
        return false;
    }
    if r.error.len > 0 {
        json_set_reader_error(r, st);
        st.seen.pop_n(field_count);
        return false;
    }
    var check_i: i64 = 0;
    const for <N, A> in fields<T> {
        const if !has_default<A> {
            if !st.seen[base + check_i] {
                let saved = json_path_push_field(st, N);
                json_set_error(st, "missing required field");
                json_path_pop(st, saved);
                st.seen.pop_n(field_count);
                return false;
            }
        }
        check_i++;
    }
    st.seen.pop_n(field_count);
    return true;
}

recursive fn json_read_val<T>(r: json::Reader&, out: T&, st: JsonReadState&, p: f64) -> bool {
    let _ = p;
    return json_read_struct(r, out, st);
}

// Externally tagged enum deserialization:
//   - Unit variant: `"Variant"` or `{"Variant":{}}`
//   - Payload variant: `{"Variant":{"field":...}}`
recursive fn json_read_enum<E>(r: json::Reader&, out: E&, st: JsonReadState&) -> bool {
    let ch = json::peek(r);
    if ch == '"' {
        st.scratch.clear();
        let tag = json::read_string(r, st.scratch);
        if r.error.len > 0 { json_set_reader_error(r, st); return false; }
        var matched_payload = false;
        const for <N, V> in variants<E> {
            var vfields: i64 = 0;
            const for <FN, FA> in fields<V> { vfields++; }
            if tag == N {
                if vfields == 0 {
                    out = V { .. };
                    return true;
                }
                matched_payload = true;
            }
        }
        if matched_payload {
            json_set_error(st, "enum variant requires payload object");
        } else {
            json_set_error(st, "unknown enum variant");
        }
        return false;
    }
    if ch == '{' {
        var found = false;
        var ok = true;
        var count: i64 = 0;
        json::each_member(r) { tag =>
            count++;
            if count > 1 {
                json_set_error(st, "expected single-key object for enum");
                ok = false;
                json::skip(r);
            } else if !ok {
                json::skip(r);
            } else {
                const for <N, V> in variants<E> {
                    if !found && tag == N {
                        found = true;
                        let saved = json_path_push_field(st, N);
                        var payload = V { .. };
                        if !json_read_struct(r, payload, st) { ok = false; }
                        else { out = payload; }
                        json_path_pop(st, saved);
                    }
                }
                if !found {
                    json_set_error(st, "unknown enum variant");
                    ok = false;
                    json::skip(r);
                }
            }
        };
        if !ok { return false; }
        if r.error.len > 0 { json_set_reader_error(r, st); return false; }
        if !found || count != 1 {
            json_set_error(st, "expected single-key object for enum");
            return false;
        }
        return true;
    }
    json_set_error(st, "expected string or object for enum");
    return false;
}

// Public generic reader (users may declare concrete Rank 0 overloads
// `fn sagada::json_read(r: json::Reader&, out: MyType&, st: sagada::JsonReadState&) -> bool`).
recursive fn json_read<T>(r: json::Reader&, out: T&, st: JsonReadState&) -> bool {
    return json_read_val(r, out, st, JSON_PRIO);
}

// Convenience top-level deserializers from JSON bytes (`const u8[:]`).
fn json_from_bytes<T>(data: const u8[:], out: T&, err_out: u8[>..]&) -> bool {
    err_out.clear();
    var r = json::reader(data);
    var st = JsonReadState { .. };
    if !json_read(r, out, st) {
        if st.err.len > 0 {
            err_out.append(st.err[..]);
        } else {
            err_out.append(json::message(r)[..]);
        }
        return false;
    }
    if !json::finish(r) {
        err_out.append(json::message(r)[..]);
        return false;
    }
    return true;
}

fn json_enum_from_bytes<E>(data: const u8[:], out: E&, err_out: u8[>..]&) -> bool {
    err_out.clear();
    var r = json::reader(data);
    var st = JsonReadState { .. };
    if !json_read_enum(r, out, st) {
        if st.err.len > 0 {
            err_out.append(st.err[..]);
        } else {
            err_out.append(json::message(r)[..]);
        }
        return false;
    }
    if !json::finish(r) {
        err_out.append(json::message(r)[..]);
        return false;
    }
    return true;
}
