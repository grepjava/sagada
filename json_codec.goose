// sagada/json_codec.goose — Generic typed JSON serialization & deserialization
// built on Goose compile-time reflection (`const for ... in fields<T>`,
// `variants<E>`, `has_default<A>`) and stdlib `json::Reader` / `json::format_*`.
//
// Supported types out of the box:
//   - Primitives: `bool`, `i8`/`i16`/`i32`/`i64`, `u8`/`u16`/`u32`/`u64`, `f32`/`f64`
//     (non-finite floats `±Inf`/`NaN` are rejected on read as range errors)
//   - Strings: `u8[>..]`, `u8[>..<]`, `u8[..]` (runtime-bounded — initialize with
//     `= [..K]` for any arbitrary capacity K), `u8[..N]` for capacities `1..64`
//     plus common larger sizes up to `16384`, `JsonStr<u8[..K]>` for ANY
//     arbitrary capacity K, and (on write) `const u8[:]`
//   - Collections: `T[>..]`, `T[>..<]`, fixed-size `T[N]`, `u8[N]` for common
//     byte-array sizes (`1..64`, `96`, `128`, `192`, `256`, `384`, `512`, `768`,
//     `1024`, `2048`, `4096`), and `JsonBytes<u8[N]>` for ANY arbitrary fixed
//     byte-array length N (unlisted bare `u8[..K]` or `u8[N]` fail at compile
//     time with a clear `const assert` diagnostic)
//   - Nullability: `Nullable<T>` (`Null` <-> `null`, `Some { value }` <-> value)
//   - Structs (including nested structs and `root struct`s):
//       * Missing fields with a written default (`has_default`) keep their default
//       * Missing required fields fail with a dotted path (`user.address.zip`)
//       * Duplicate object keys (known or unknown) are rejected
//       * Unknown JSON object keys are skipped cleanly (`json::skip`)
//   - Decoded memory amplification budget: tracks allocated element & string
//     footprint (default `clamp(input.len * 12, 64 KiB, 16 MiB)`) to bound
//     arrays of large fixed-buffer structs.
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

extern fn sagada_hash_seed(k0_out: u64&, k1_out: u64&) -> bool;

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

// Optional zero-boilerplate wrapper for serializing/deserializing ANY bounded
// byte string `u8[..K]` (for arbitrary K) as a JSON string.
struct JsonStr<S> {
    value: S,
}

// Optional zero-boilerplate wrapper for serializing/deserializing ANY fixed
// byte array `u8[N]` (for arbitrary N) as a JSON integer array `[0, 1, ...]`.
struct JsonBytes<B> {
    value: B,
}

// Compact arena-indexed hash chain node (20 bytes) for O(1) LIFO-scoped
// duplicate unknown-key detection at every nesting depth.
struct JsonKeyNode {
    next: i32 = -1,
    obj_id: u32 = 0,
    hash: u32 = 0,
    off: u32 = 0,
    len: u32 = 0,
}

// Mutable state threaded through recursive `json_read` calls (avoids owning
// local growable buffers inside `recursive fn` bodies).
root struct JsonReadState {
    path: u8[>..<] = [],
    err: u8[>..] = [],
    scratch: u8[>..] = [],
    key_scratch: u8[>..] = [],
    seen: bool[>..<] = [],
    seen_keys: u8[>..<] = [],
    seen_keys_peak: i64 = 0,
    ht_buckets: i32[>..<] = [],
    ht_nodes: JsonKeyNode[>..<] = [],
    ht_nodes_peak: i64 = 0,
    next_obj_id: u32 = 1,
    hash_k0: u64 = 0,
    hash_k1: u64 = 0,
    hash_seeded: bool = false,
    alloc_bytes: i64 = 0,
    max_alloc_bytes: i64 = 0,
    measure_only: bool = false,
    internal_error: bool = false,
}

// Priority tag for Goose overload ranking:
//   Rank 0: concrete exact match (primitives, strings, user hooks)
//   Rank 1: generic exact match (`T[>..]`, `T[>..<]`, `Nullable<T>`, `JsonEnum<E>`)
//   Rank 2: array-to-slice coercion (`const T[:]` on write, `T[:]` on read)
//   Rank 4: int-to-float conversion (`p: f64`) -> generic struct fallback (`fields<T>`)
const JSON_PRIO: i32 = 0;

// ============================================================================
// Path, Allocation Budget, Duplicate-Key & Error Helpers
// ============================================================================

fn json_default_alloc_limit(input_len: i64) -> i64 {
    let min_lim: i64 = 65536;
    let max_lim: i64 = 16 * 1024 * 1024;
    if input_len <= 0 { return min_lim; }
    if input_len > max_lim / 12 { return max_lim; }
    let lim = input_len * 12;
    if lim < min_lim { return min_lim; }
    return lim;
}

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

fn json_hex_nibble(n: u8) -> u8 {
    return if n < 10 { '0' + n } else { 'a' + (n - 10) };
}

fn json_path_push_hex_esc(st: JsonReadState&, b: u8, unicode: bool) {
    st.path.push('\\');
    if unicode {
        st.path.push('u');
        st.path.push('0');
        st.path.push('0');
    } else {
        st.path.push('x');
    }
    st.path.push(json_hex_nibble((b >> 4) & 0x0F));
    st.path.push(json_hex_nibble(b & 0x0F));
}

// Push an untrusted decoded JSON key onto `st.path`, escaping control chars,
// quotes, backslashes, and invalid UTF-8 / lone-surrogate bytes so 422 error
// messages never contain raw NUL, newlines, quotes, or malformed UTF-8.
fn json_path_push_field_escaped(st: JsonReadState&, name: const u8[:]) -> i64 {
    let saved = st.path.len;
    var needs_bracket = name.len == 0;
    if !needs_bracket {
        for j in name.len {
            let c = name[j];
            if c == '.' || c == '[' || c == ']' {
                needs_bracket = true;
                break;
            }
        }
    }
    if needs_bracket {
        st.path.push('[');
        st.path.push('"');
    } else if saved > 0 {
        st.path.push('.');
    }
    let limit = if name.len > 128 { 128 } else { name.len };
    var i: i64 = 0;
    while i < limit {
        let b = name[i];
        if b >= 0x20 && b <= 0x7E {
            if b == '"' || b == '\\' {
                st.path.push('\\');
            }
            st.path.push(b);
            i += 1;
        } else if b == '\n' {
            st.path.push('\\'); st.path.push('n'); i += 1;
        } else if b == '\r' {
            st.path.push('\\'); st.path.push('r'); i += 1;
        } else if b == '\t' {
            st.path.push('\\'); st.path.push('t'); i += 1;
        } else if b == 0x08 {
            st.path.push('\\'); st.path.push('b'); i += 1;
        } else if b == 0x0C {
            st.path.push('\\'); st.path.push('f'); i += 1;
        } else if b < 0x20 || b == 0x7F {
            json_path_push_hex_esc(st, b, true);
            i += 1;
        } else if b >= 0xC2 && b <= 0xDF && i + 1 < limit {
            let b1 = name[i + 1];
            if (b1 & 0xC0) == 0x80 {
                st.path.push(b); st.path.push(b1); i += 2;
            } else {
                json_path_push_hex_esc(st, b, false); i += 1;
            }
        } else if b >= 0xE0 && b <= 0xEF && i + 2 < limit {
            let b1 = name[i + 1];
            let b2 = name[i + 2];
            let ok_b1 = if b == 0xE0 { b1 >= 0xA0 && b1 <= 0xBF }
                        else if b == 0xED { b1 >= 0x80 && b1 <= 0x9F }
                        else { (b1 & 0xC0) == 0x80 };
            if ok_b1 && (b2 & 0xC0) == 0x80 {
                st.path.push(b); st.path.push(b1); st.path.push(b2); i += 3;
            } else {
                json_path_push_hex_esc(st, b, false); i += 1;
            }
        } else if b >= 0xF0 && b <= 0xF4 && i + 3 < limit {
            let b1 = name[i + 1];
            let b2 = name[i + 2];
            let b3 = name[i + 3];
            let ok_b1 = if b == 0xF0 { b1 >= 0x90 && b1 <= 0xBF }
                        else if b == 0xF4 { b1 >= 0x80 && b1 <= 0x8F }
                        else { (b1 & 0xC0) == 0x80 };
            if ok_b1 && (b2 & 0xC0) == 0x80 && (b3 & 0xC0) == 0x80 {
                st.path.push(b); st.path.push(b1); st.path.push(b2); st.path.push(b3); i += 4;
            } else {
                json_path_push_hex_esc(st, b, false); i += 1;
            }
        } else {
            json_path_push_hex_esc(st, b, false);
            i += 1;
        }
    }
    if name.len > 128 {
        st.path.push('.'); st.path.push('.'); st.path.push('.');
    }
    if needs_bracket {
        st.path.push('"');
        st.path.push(']');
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

fn json_charge_alloc(st: JsonReadState&, bytes: i64) -> bool {
    if st.max_alloc_bytes <= 0 || bytes <= 0 { return true; }
    if bytes > st.max_alloc_bytes - st.alloc_bytes {
        json_set_error(st, "decoded allocation budget exceeded");
        return false;
    }
    st.alloc_bytes += bytes;
    return true;
}

fn json_ensure_hash_seed(st: JsonReadState&) -> bool {
    if st.hash_seeded { return true; }
    var k0: u64 = 0;
    var k1: u64 = 0;
    if !sagada_hash_seed(k0, k1) {
        st.internal_error = true;
        json_set_error(st, "failed to initialize hash seed");
        return false;
    }
    st.hash_k0 = k0;
    st.hash_k1 = k1;
    st.hash_seeded = true;
    return true;
}

inline fn json_rotl64(x: u64, b: u64) -> u64 {
    return (x << b) | (x >> (64 - b));
}

inline fn json_sipround(v0: u64&, v1: u64&, v2: u64&, v3: u64&) {
    v0 += v1;
    v1 = json_rotl64(v1, 13);
    v1 ^= v0;
    v0 = json_rotl64(v0, 32);
    v2 += v3;
    v3 = json_rotl64(v3, 16);
    v3 ^= v2;
    v0 += v3;
    v3 = json_rotl64(v3, 21);
    v3 ^= v0;
    v2 += v1;
    v1 = json_rotl64(v1, 17);
    v1 ^= v2;
    v2 = json_rotl64(v2, 32);
}

// Per-process CSPRNG-seeded SipHash-1-3 keyed on (k0, k1, obj_id, key) to
// defeat HashDoS key-collision attacks.
fn json_hash_key(k0: u64, k1: u64, obj_id: u32, key: const u8[:]) -> u64 {
    var v0: u64 = k0 ^ 0x736f6d6570736575;
    var v1: u64 = k1 ^ 0x646f72616e646f6d;
    var v2: u64 = k0 ^ 0x6c7967656e657261;
    var v3: u64 = k1 ^ 0x7465646279746573;

    // Domain-separate by object id.
    let om: u64 = obj_id;
    v3 ^= om;
    json_sipround(v0, v1, v2, v3);
    v0 ^= om;

    var i: i64 = 0;
    let n = key.len;
    while i + 8 <= n {
        let m: u64 = key[i]
            | ((key[i + 1] as u64) << 8)
            | ((key[i + 2] as u64) << 16)
            | ((key[i + 3] as u64) << 24)
            | ((key[i + 4] as u64) << 32)
            | ((key[i + 5] as u64) << 40)
            | ((key[i + 6] as u64) << 48)
            | ((key[i + 7] as u64) << 56);
        v3 ^= m;
        json_sipround(v0, v1, v2, v3);
        v0 ^= m;
        i += 8;
    }

    var tail: u64 = ((n as u64) & 0xFF) << 56;
    let rem = n - i;
    if rem >= 7 { tail |= (key[i + 6] as u64) << 48; }
    if rem >= 6 { tail |= (key[i + 5] as u64) << 40; }
    if rem >= 5 { tail |= (key[i + 4] as u64) << 32; }
    if rem >= 4 { tail |= (key[i + 3] as u64) << 24; }
    if rem >= 3 { tail |= (key[i + 2] as u64) << 16; }
    if rem >= 2 { tail |= (key[i + 1] as u64) << 8; }
    if rem >= 1 { tail |= key[i]; }

    v3 ^= tail;
    json_sipround(v0, v1, v2, v3);
    v0 ^= tail;

    v2 ^= 0xFF;
    json_sipround(v0, v1, v2, v3);
    json_sipround(v0, v1, v2, v3);
    json_sipround(v0, v1, v2, v3);
    return v0 ^ v1 ^ v2 ^ v3;
}

fn json_ht_grow(st: JsonReadState&) -> bool {
    let old_cap = st.ht_buckets.len;
    let new_cap: i64 = if old_cap == 0 { 64 } else { old_cap * 2 };
    if !json_charge_alloc(st, (new_cap - old_cap) * 4) {
        return false;
    }
    st.ht_buckets.clear();
    for _ in new_cap {
        st.ht_buckets.push(-1);
    }
    let mask = (new_cap - 1) as u64;
    for i in st.ht_nodes.len {
        let b = (st.ht_nodes[i].hash & mask) as i64;
        st.ht_nodes[i].next = st.ht_buckets[b];
        st.ht_buckets[b] = i as i32;
    }
    return true;
}

// Records an unknown object key in the current object (`obj_id`) in O(1) amortized time.
// Returns: 0 = added, 1 = duplicate key, 2 = error (allocation budget or seed failure).
fn json_seen_key_add(st: JsonReadState&, obj_id: u32, key: const u8[:]) -> i64 {
    if !json_ensure_hash_seed(st) { return 2; }
    if st.ht_buckets.len == 0 || st.ht_nodes.len >= st.ht_buckets.len {
        if !json_ht_grow(st) { return 2; }
    }
    let h = json_hash_key(st.hash_k0, st.hash_k1, obj_id, key);
    let h32 = (h ^ (h >> 32)) as! u32;
    let mask = (st.ht_buckets.len - 1) as u64;
    let b = (h32 & mask) as i64;
    var cur = st.ht_buckets[b];
    while cur >= 0 {
        let nd = st.ht_nodes[cur];
        if nd.obj_id == obj_id && nd.hash == h32 && nd.len == key.len {
            let off = nd.off as i64;
            let klen = nd.len as i64;
            if st.seen_keys[off..off + klen] == key {
                return 1;
            }
        }
        cur = nd.next;
    }
    if st.seen_keys.len > 2147483647 - key.len || st.ht_nodes.len >= 2147483647 {
        json_set_error(st, "decoded allocation budget exceeded");
        return 2;
    }
    let new_keys_len = st.seen_keys.len + key.len;
    let key_delta = if new_keys_len > st.seen_keys_peak { new_keys_len - st.seen_keys_peak } else { 0 };
    let new_nodes_len = st.ht_nodes.len + 1;
    let node_delta = if new_nodes_len > st.ht_nodes_peak { (new_nodes_len - st.ht_nodes_peak) * 20 } else { 0 };
    if key_delta + node_delta > 0 {
        if !json_charge_alloc(st, key_delta + node_delta) {
            return 2;
        }
    }
    if new_keys_len > st.seen_keys_peak { st.seen_keys_peak = new_keys_len; }
    if new_nodes_len > st.ht_nodes_peak { st.ht_nodes_peak = new_nodes_len; }

    let off = st.seen_keys.len;
    st.seen_keys.append(key);
    let node_idx = st.ht_nodes.len as i32;
    st.ht_nodes.push(JsonKeyNode {
        next: st.ht_buckets[b],
        obj_id: obj_id,
        hash: h32,
        off: off as u32,
        len: key.len as u32,
    });
    st.ht_buckets[b] = node_idx;
    return 0;
}

// O(k) LIFO cleanup of unknown keys added by the exiting object at ANY nesting depth.
fn json_ht_unwind(st: JsonReadState&, key_mark: i64, node_mark: i64) {
    if st.ht_nodes.len > node_mark {
        let mask = (st.ht_buckets.len - 1) as u64;
        var i = st.ht_nodes.len - 1;
        while i >= node_mark {
            let b = (st.ht_nodes[i].hash & mask) as i64;
            st.ht_buckets[b] = st.ht_nodes[i].next;
            i -= 1;
        }
        st.ht_nodes.pop_n(st.ht_nodes.len - node_mark);
    }
    if st.seen_keys.len > key_mark {
        st.seen_keys.pop_n(st.seen_keys.len - key_mark);
    }
}

fn json_struct_exit(st: JsonReadState&, field_count: i64, key_mark: i64, node_mark: i64) {
    if field_count > 0 {
        st.seen.pop_n(field_count);
    }
    json_ht_unwind(st, key_mark, node_mark);
}

// Exact decimal comparison of a validated JSON number token against the exact
// IEEE 754 binary32 overflow midpoint (2 - 2^-24)*2^127 =
// 340282356779733661637539395458142568448 (39 digits).
// Returns true iff |token| < halfway (so single-rounding to f32 yields finite ±FLT_MAX).
fn json_f32_token_below_halfway(tok: const u8[:]) -> bool {
    let half = "340282356779733661637539395458142568448";
    var pos: i64 = 0;
    if pos < tok.len && tok[pos] == '-' { pos += 1; }
    var seen_nz = false;
    var nz_in_int = false;
    var int_sig: i64 = 0;
    var lead_frac_z: i64 = 0;
    var sig_count: i64 = 0;
    var cmp: i64 = 0;
    var in_frac = false;
    while pos < tok.len {
        let c = tok[pos];
        if c == '.' {
            in_frac = true;
            pos += 1;
            continue;
        }
        if c == 'e' || c == 'E' { break; }
        if c >= '0' && c <= '9' {
            if !seen_nz {
                if c != '0' {
                    seen_nz = true;
                    nz_in_int = !in_frac;
                    if !in_frac { int_sig = 1; }
                    if c < half[0] { cmp = -1; } else if c > half[0] { cmp = 1; }
                    sig_count = 1;
                } else if in_frac {
                    lead_frac_z += 1;
                }
            } else {
                if !in_frac { int_sig += 1; }
                if sig_count < 39 {
                    if cmp == 0 {
                        if c < half[sig_count] { cmp = -1; }
                        else if c > half[sig_count] { cmp = 1; }
                    }
                    sig_count += 1;
                } else if cmp == 0 && c != '0' {
                    cmp = 1;
                }
            }
        }
        pos += 1;
    }
    var exp_val: i64 = 0;
    if pos < tok.len && (tok[pos] == 'e' || tok[pos] == 'E') {
        pos += 1;
        var exp_neg = false;
        if pos < tok.len && tok[pos] == '-' { exp_neg = true; pos += 1; }
        else if pos < tok.len && tok[pos] == '+' { pos += 1; }
        while pos < tok.len && tok[pos] >= '0' && tok[pos] <= '9' {
            if exp_val < 100000000 {
                exp_val = exp_val * 10 + (tok[pos] - '0');
            }
            pos += 1;
        }
        if exp_neg { exp_val = -exp_val; }
    }
    if !seen_nz { return true; }
    let exp10 = (if nz_in_int { int_sig } else { -lead_frac_z }) + exp_val;
    if exp10 < 39 { return true; }
    if exp10 > 39 { return false; }
    if cmp < 0 { return true; }
    if cmp > 0 { return false; }
    // All compared digits matched `half` so far. Since half[38] == '8' != '0',
    // any token with fewer than 39 explicit significant digits is strictly < half;
    // with >= 39 digits and cmp == 0, it equals `half` (which rounds to +Inf).
    return sig_count < 39;
}

fn json_is_finite_f64(v: f64) -> bool {
    return v == v && (v - v) == 0.0;
}

// ============================================================================
// Serialization (`json_write` / `json_to_string` / `json_write_enum`)
// ============================================================================

// Rank 0: Concrete primitives and strings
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

fn json_write_val(out: u8[>..]&, v: const u8[:]&, p: i32) {
    let _ = p;
    json::format_string(out, v);
}

fn json_write_val(out: u8[>..]&, v: const u8[..]&, p: i32) {
    let _ = p;
    json::format_string(out, v[..]);
}

// Matching set of `u8[..N]` bounded-string overloads on write and read so
// every bounded string round-trips as a JSON string, while fixed `u8[N]`
// arrays fall through to Rank 2 and round-trip as JSON byte arrays `[...]`.
fn json_write_val(out: u8[>..]&, v: const u8[..1]&, p: i32) { let _ = p; json::format_string(out, v[..]); }
fn json_write_val(out: u8[>..]&, v: const u8[..2]&, p: i32) { let _ = p; json::format_string(out, v[..]); }
fn json_write_val(out: u8[>..]&, v: const u8[..3]&, p: i32) { let _ = p; json::format_string(out, v[..]); }
fn json_write_val(out: u8[>..]&, v: const u8[..4]&, p: i32) { let _ = p; json::format_string(out, v[..]); }
fn json_write_val(out: u8[>..]&, v: const u8[..5]&, p: i32) { let _ = p; json::format_string(out, v[..]); }
fn json_write_val(out: u8[>..]&, v: const u8[..6]&, p: i32) { let _ = p; json::format_string(out, v[..]); }
fn json_write_val(out: u8[>..]&, v: const u8[..7]&, p: i32) { let _ = p; json::format_string(out, v[..]); }
fn json_write_val(out: u8[>..]&, v: const u8[..8]&, p: i32) { let _ = p; json::format_string(out, v[..]); }
fn json_write_val(out: u8[>..]&, v: const u8[..9]&, p: i32) { let _ = p; json::format_string(out, v[..]); }
fn json_write_val(out: u8[>..]&, v: const u8[..10]&, p: i32) { let _ = p; json::format_string(out, v[..]); }
fn json_write_val(out: u8[>..]&, v: const u8[..11]&, p: i32) { let _ = p; json::format_string(out, v[..]); }
fn json_write_val(out: u8[>..]&, v: const u8[..12]&, p: i32) { let _ = p; json::format_string(out, v[..]); }
fn json_write_val(out: u8[>..]&, v: const u8[..13]&, p: i32) { let _ = p; json::format_string(out, v[..]); }
fn json_write_val(out: u8[>..]&, v: const u8[..14]&, p: i32) { let _ = p; json::format_string(out, v[..]); }
fn json_write_val(out: u8[>..]&, v: const u8[..15]&, p: i32) { let _ = p; json::format_string(out, v[..]); }
fn json_write_val(out: u8[>..]&, v: const u8[..16]&, p: i32) { let _ = p; json::format_string(out, v[..]); }
fn json_write_val(out: u8[>..]&, v: const u8[..17]&, p: i32) { let _ = p; json::format_string(out, v[..]); }
fn json_write_val(out: u8[>..]&, v: const u8[..18]&, p: i32) { let _ = p; json::format_string(out, v[..]); }
fn json_write_val(out: u8[>..]&, v: const u8[..19]&, p: i32) { let _ = p; json::format_string(out, v[..]); }
fn json_write_val(out: u8[>..]&, v: const u8[..20]&, p: i32) { let _ = p; json::format_string(out, v[..]); }
fn json_write_val(out: u8[>..]&, v: const u8[..21]&, p: i32) { let _ = p; json::format_string(out, v[..]); }
fn json_write_val(out: u8[>..]&, v: const u8[..22]&, p: i32) { let _ = p; json::format_string(out, v[..]); }
fn json_write_val(out: u8[>..]&, v: const u8[..23]&, p: i32) { let _ = p; json::format_string(out, v[..]); }
fn json_write_val(out: u8[>..]&, v: const u8[..24]&, p: i32) { let _ = p; json::format_string(out, v[..]); }
fn json_write_val(out: u8[>..]&, v: const u8[..25]&, p: i32) { let _ = p; json::format_string(out, v[..]); }
fn json_write_val(out: u8[>..]&, v: const u8[..26]&, p: i32) { let _ = p; json::format_string(out, v[..]); }
fn json_write_val(out: u8[>..]&, v: const u8[..27]&, p: i32) { let _ = p; json::format_string(out, v[..]); }
fn json_write_val(out: u8[>..]&, v: const u8[..28]&, p: i32) { let _ = p; json::format_string(out, v[..]); }
fn json_write_val(out: u8[>..]&, v: const u8[..29]&, p: i32) { let _ = p; json::format_string(out, v[..]); }
fn json_write_val(out: u8[>..]&, v: const u8[..30]&, p: i32) { let _ = p; json::format_string(out, v[..]); }
fn json_write_val(out: u8[>..]&, v: const u8[..31]&, p: i32) { let _ = p; json::format_string(out, v[..]); }
fn json_write_val(out: u8[>..]&, v: const u8[..32]&, p: i32) { let _ = p; json::format_string(out, v[..]); }
fn json_write_val(out: u8[>..]&, v: const u8[..33]&, p: i32) { let _ = p; json::format_string(out, v[..]); }
fn json_write_val(out: u8[>..]&, v: const u8[..34]&, p: i32) { let _ = p; json::format_string(out, v[..]); }
fn json_write_val(out: u8[>..]&, v: const u8[..35]&, p: i32) { let _ = p; json::format_string(out, v[..]); }
fn json_write_val(out: u8[>..]&, v: const u8[..36]&, p: i32) { let _ = p; json::format_string(out, v[..]); }
fn json_write_val(out: u8[>..]&, v: const u8[..37]&, p: i32) { let _ = p; json::format_string(out, v[..]); }
fn json_write_val(out: u8[>..]&, v: const u8[..38]&, p: i32) { let _ = p; json::format_string(out, v[..]); }
fn json_write_val(out: u8[>..]&, v: const u8[..39]&, p: i32) { let _ = p; json::format_string(out, v[..]); }
fn json_write_val(out: u8[>..]&, v: const u8[..40]&, p: i32) { let _ = p; json::format_string(out, v[..]); }
fn json_write_val(out: u8[>..]&, v: const u8[..41]&, p: i32) { let _ = p; json::format_string(out, v[..]); }
fn json_write_val(out: u8[>..]&, v: const u8[..42]&, p: i32) { let _ = p; json::format_string(out, v[..]); }
fn json_write_val(out: u8[>..]&, v: const u8[..43]&, p: i32) { let _ = p; json::format_string(out, v[..]); }
fn json_write_val(out: u8[>..]&, v: const u8[..44]&, p: i32) { let _ = p; json::format_string(out, v[..]); }
fn json_write_val(out: u8[>..]&, v: const u8[..45]&, p: i32) { let _ = p; json::format_string(out, v[..]); }
fn json_write_val(out: u8[>..]&, v: const u8[..46]&, p: i32) { let _ = p; json::format_string(out, v[..]); }
fn json_write_val(out: u8[>..]&, v: const u8[..47]&, p: i32) { let _ = p; json::format_string(out, v[..]); }
fn json_write_val(out: u8[>..]&, v: const u8[..48]&, p: i32) { let _ = p; json::format_string(out, v[..]); }
fn json_write_val(out: u8[>..]&, v: const u8[..49]&, p: i32) { let _ = p; json::format_string(out, v[..]); }
fn json_write_val(out: u8[>..]&, v: const u8[..50]&, p: i32) { let _ = p; json::format_string(out, v[..]); }
fn json_write_val(out: u8[>..]&, v: const u8[..51]&, p: i32) { let _ = p; json::format_string(out, v[..]); }
fn json_write_val(out: u8[>..]&, v: const u8[..52]&, p: i32) { let _ = p; json::format_string(out, v[..]); }
fn json_write_val(out: u8[>..]&, v: const u8[..53]&, p: i32) { let _ = p; json::format_string(out, v[..]); }
fn json_write_val(out: u8[>..]&, v: const u8[..54]&, p: i32) { let _ = p; json::format_string(out, v[..]); }
fn json_write_val(out: u8[>..]&, v: const u8[..55]&, p: i32) { let _ = p; json::format_string(out, v[..]); }
fn json_write_val(out: u8[>..]&, v: const u8[..56]&, p: i32) { let _ = p; json::format_string(out, v[..]); }
fn json_write_val(out: u8[>..]&, v: const u8[..57]&, p: i32) { let _ = p; json::format_string(out, v[..]); }
fn json_write_val(out: u8[>..]&, v: const u8[..58]&, p: i32) { let _ = p; json::format_string(out, v[..]); }
fn json_write_val(out: u8[>..]&, v: const u8[..59]&, p: i32) { let _ = p; json::format_string(out, v[..]); }
fn json_write_val(out: u8[>..]&, v: const u8[..60]&, p: i32) { let _ = p; json::format_string(out, v[..]); }
fn json_write_val(out: u8[>..]&, v: const u8[..61]&, p: i32) { let _ = p; json::format_string(out, v[..]); }
fn json_write_val(out: u8[>..]&, v: const u8[..62]&, p: i32) { let _ = p; json::format_string(out, v[..]); }
fn json_write_val(out: u8[>..]&, v: const u8[..63]&, p: i32) { let _ = p; json::format_string(out, v[..]); }
fn json_write_val(out: u8[>..]&, v: const u8[..64]&, p: i32) { let _ = p; json::format_string(out, v[..]); }
fn json_write_val(out: u8[>..]&, v: const u8[..72]&, p: i32) { let _ = p; json::format_string(out, v[..]); }
fn json_write_val(out: u8[>..]&, v: const u8[..80]&, p: i32) { let _ = p; json::format_string(out, v[..]); }
fn json_write_val(out: u8[>..]&, v: const u8[..96]&, p: i32) { let _ = p; json::format_string(out, v[..]); }
fn json_write_val(out: u8[>..]&, v: const u8[..100]&, p: i32) { let _ = p; json::format_string(out, v[..]); }
fn json_write_val(out: u8[>..]&, v: const u8[..120]&, p: i32) { let _ = p; json::format_string(out, v[..]); }
fn json_write_val(out: u8[>..]&, v: const u8[..128]&, p: i32) { let _ = p; json::format_string(out, v[..]); }
fn json_write_val(out: u8[>..]&, v: const u8[..160]&, p: i32) { let _ = p; json::format_string(out, v[..]); }
fn json_write_val(out: u8[>..]&, v: const u8[..192]&, p: i32) { let _ = p; json::format_string(out, v[..]); }
fn json_write_val(out: u8[>..]&, v: const u8[..200]&, p: i32) { let _ = p; json::format_string(out, v[..]); }
fn json_write_val(out: u8[>..]&, v: const u8[..250]&, p: i32) { let _ = p; json::format_string(out, v[..]); }
fn json_write_val(out: u8[>..]&, v: const u8[..255]&, p: i32) { let _ = p; json::format_string(out, v[..]); }
fn json_write_val(out: u8[>..]&, v: const u8[..256]&, p: i32) { let _ = p; json::format_string(out, v[..]); }
fn json_write_val(out: u8[>..]&, v: const u8[..300]&, p: i32) { let _ = p; json::format_string(out, v[..]); }
fn json_write_val(out: u8[>..]&, v: const u8[..384]&, p: i32) { let _ = p; json::format_string(out, v[..]); }
fn json_write_val(out: u8[>..]&, v: const u8[..500]&, p: i32) { let _ = p; json::format_string(out, v[..]); }
fn json_write_val(out: u8[>..]&, v: const u8[..512]&, p: i32) { let _ = p; json::format_string(out, v[..]); }
fn json_write_val(out: u8[>..]&, v: const u8[..1000]&, p: i32) { let _ = p; json::format_string(out, v[..]); }
fn json_write_val(out: u8[>..]&, v: const u8[..1024]&, p: i32) { let _ = p; json::format_string(out, v[..]); }
fn json_write_val(out: u8[>..]&, v: const u8[..2048]&, p: i32) { let _ = p; json::format_string(out, v[..]); }
fn json_write_val(out: u8[>..]&, v: const u8[..4096]&, p: i32) { let _ = p; json::format_string(out, v[..]); }
fn json_write_val(out: u8[>..]&, v: const u8[..8192]&, p: i32) { let _ = p; json::format_string(out, v[..]); }
fn json_write_val(out: u8[>..]&, v: const u8[..16384]&, p: i32) { let _ = p; json::format_string(out, v[..]); }

// Common fixed-size byte arrays `u8[N]` round-trip as JSON integer arrays `[...]`.
fn json_write_byte_arr(out: u8[>..]&, v: const u8[:]) {
    out.push('[');
    for i in v.len {
        if i > 0 { out.push(','); }
        json::format_int(out, v[i]);
    }
    out.push(']');
}

fn json_write_val(out: u8[>..]&, v: const u8[1]&, p: i32) { let _ = p; json_write_byte_arr(out, v[..]); }
fn json_write_val(out: u8[>..]&, v: const u8[2]&, p: i32) { let _ = p; json_write_byte_arr(out, v[..]); }
fn json_write_val(out: u8[>..]&, v: const u8[3]&, p: i32) { let _ = p; json_write_byte_arr(out, v[..]); }
fn json_write_val(out: u8[>..]&, v: const u8[4]&, p: i32) { let _ = p; json_write_byte_arr(out, v[..]); }
fn json_write_val(out: u8[>..]&, v: const u8[5]&, p: i32) { let _ = p; json_write_byte_arr(out, v[..]); }
fn json_write_val(out: u8[>..]&, v: const u8[6]&, p: i32) { let _ = p; json_write_byte_arr(out, v[..]); }
fn json_write_val(out: u8[>..]&, v: const u8[7]&, p: i32) { let _ = p; json_write_byte_arr(out, v[..]); }
fn json_write_val(out: u8[>..]&, v: const u8[8]&, p: i32) { let _ = p; json_write_byte_arr(out, v[..]); }
fn json_write_val(out: u8[>..]&, v: const u8[9]&, p: i32) { let _ = p; json_write_byte_arr(out, v[..]); }
fn json_write_val(out: u8[>..]&, v: const u8[10]&, p: i32) { let _ = p; json_write_byte_arr(out, v[..]); }
fn json_write_val(out: u8[>..]&, v: const u8[11]&, p: i32) { let _ = p; json_write_byte_arr(out, v[..]); }
fn json_write_val(out: u8[>..]&, v: const u8[12]&, p: i32) { let _ = p; json_write_byte_arr(out, v[..]); }
fn json_write_val(out: u8[>..]&, v: const u8[13]&, p: i32) { let _ = p; json_write_byte_arr(out, v[..]); }
fn json_write_val(out: u8[>..]&, v: const u8[14]&, p: i32) { let _ = p; json_write_byte_arr(out, v[..]); }
fn json_write_val(out: u8[>..]&, v: const u8[15]&, p: i32) { let _ = p; json_write_byte_arr(out, v[..]); }
fn json_write_val(out: u8[>..]&, v: const u8[16]&, p: i32) { let _ = p; json_write_byte_arr(out, v[..]); }
fn json_write_val(out: u8[>..]&, v: const u8[17]&, p: i32) { let _ = p; json_write_byte_arr(out, v[..]); }
fn json_write_val(out: u8[>..]&, v: const u8[18]&, p: i32) { let _ = p; json_write_byte_arr(out, v[..]); }
fn json_write_val(out: u8[>..]&, v: const u8[19]&, p: i32) { let _ = p; json_write_byte_arr(out, v[..]); }
fn json_write_val(out: u8[>..]&, v: const u8[20]&, p: i32) { let _ = p; json_write_byte_arr(out, v[..]); }
fn json_write_val(out: u8[>..]&, v: const u8[21]&, p: i32) { let _ = p; json_write_byte_arr(out, v[..]); }
fn json_write_val(out: u8[>..]&, v: const u8[22]&, p: i32) { let _ = p; json_write_byte_arr(out, v[..]); }
fn json_write_val(out: u8[>..]&, v: const u8[23]&, p: i32) { let _ = p; json_write_byte_arr(out, v[..]); }
fn json_write_val(out: u8[>..]&, v: const u8[24]&, p: i32) { let _ = p; json_write_byte_arr(out, v[..]); }
fn json_write_val(out: u8[>..]&, v: const u8[25]&, p: i32) { let _ = p; json_write_byte_arr(out, v[..]); }
fn json_write_val(out: u8[>..]&, v: const u8[26]&, p: i32) { let _ = p; json_write_byte_arr(out, v[..]); }
fn json_write_val(out: u8[>..]&, v: const u8[27]&, p: i32) { let _ = p; json_write_byte_arr(out, v[..]); }
fn json_write_val(out: u8[>..]&, v: const u8[28]&, p: i32) { let _ = p; json_write_byte_arr(out, v[..]); }
fn json_write_val(out: u8[>..]&, v: const u8[29]&, p: i32) { let _ = p; json_write_byte_arr(out, v[..]); }
fn json_write_val(out: u8[>..]&, v: const u8[30]&, p: i32) { let _ = p; json_write_byte_arr(out, v[..]); }
fn json_write_val(out: u8[>..]&, v: const u8[31]&, p: i32) { let _ = p; json_write_byte_arr(out, v[..]); }
fn json_write_val(out: u8[>..]&, v: const u8[32]&, p: i32) { let _ = p; json_write_byte_arr(out, v[..]); }
fn json_write_val(out: u8[>..]&, v: const u8[33]&, p: i32) { let _ = p; json_write_byte_arr(out, v[..]); }
fn json_write_val(out: u8[>..]&, v: const u8[34]&, p: i32) { let _ = p; json_write_byte_arr(out, v[..]); }
fn json_write_val(out: u8[>..]&, v: const u8[35]&, p: i32) { let _ = p; json_write_byte_arr(out, v[..]); }
fn json_write_val(out: u8[>..]&, v: const u8[36]&, p: i32) { let _ = p; json_write_byte_arr(out, v[..]); }
fn json_write_val(out: u8[>..]&, v: const u8[37]&, p: i32) { let _ = p; json_write_byte_arr(out, v[..]); }
fn json_write_val(out: u8[>..]&, v: const u8[38]&, p: i32) { let _ = p; json_write_byte_arr(out, v[..]); }
fn json_write_val(out: u8[>..]&, v: const u8[39]&, p: i32) { let _ = p; json_write_byte_arr(out, v[..]); }
fn json_write_val(out: u8[>..]&, v: const u8[40]&, p: i32) { let _ = p; json_write_byte_arr(out, v[..]); }
fn json_write_val(out: u8[>..]&, v: const u8[41]&, p: i32) { let _ = p; json_write_byte_arr(out, v[..]); }
fn json_write_val(out: u8[>..]&, v: const u8[42]&, p: i32) { let _ = p; json_write_byte_arr(out, v[..]); }
fn json_write_val(out: u8[>..]&, v: const u8[43]&, p: i32) { let _ = p; json_write_byte_arr(out, v[..]); }
fn json_write_val(out: u8[>..]&, v: const u8[44]&, p: i32) { let _ = p; json_write_byte_arr(out, v[..]); }
fn json_write_val(out: u8[>..]&, v: const u8[45]&, p: i32) { let _ = p; json_write_byte_arr(out, v[..]); }
fn json_write_val(out: u8[>..]&, v: const u8[46]&, p: i32) { let _ = p; json_write_byte_arr(out, v[..]); }
fn json_write_val(out: u8[>..]&, v: const u8[47]&, p: i32) { let _ = p; json_write_byte_arr(out, v[..]); }
fn json_write_val(out: u8[>..]&, v: const u8[48]&, p: i32) { let _ = p; json_write_byte_arr(out, v[..]); }
fn json_write_val(out: u8[>..]&, v: const u8[49]&, p: i32) { let _ = p; json_write_byte_arr(out, v[..]); }
fn json_write_val(out: u8[>..]&, v: const u8[50]&, p: i32) { let _ = p; json_write_byte_arr(out, v[..]); }
fn json_write_val(out: u8[>..]&, v: const u8[51]&, p: i32) { let _ = p; json_write_byte_arr(out, v[..]); }
fn json_write_val(out: u8[>..]&, v: const u8[52]&, p: i32) { let _ = p; json_write_byte_arr(out, v[..]); }
fn json_write_val(out: u8[>..]&, v: const u8[53]&, p: i32) { let _ = p; json_write_byte_arr(out, v[..]); }
fn json_write_val(out: u8[>..]&, v: const u8[54]&, p: i32) { let _ = p; json_write_byte_arr(out, v[..]); }
fn json_write_val(out: u8[>..]&, v: const u8[55]&, p: i32) { let _ = p; json_write_byte_arr(out, v[..]); }
fn json_write_val(out: u8[>..]&, v: const u8[56]&, p: i32) { let _ = p; json_write_byte_arr(out, v[..]); }
fn json_write_val(out: u8[>..]&, v: const u8[57]&, p: i32) { let _ = p; json_write_byte_arr(out, v[..]); }
fn json_write_val(out: u8[>..]&, v: const u8[58]&, p: i32) { let _ = p; json_write_byte_arr(out, v[..]); }
fn json_write_val(out: u8[>..]&, v: const u8[59]&, p: i32) { let _ = p; json_write_byte_arr(out, v[..]); }
fn json_write_val(out: u8[>..]&, v: const u8[60]&, p: i32) { let _ = p; json_write_byte_arr(out, v[..]); }
fn json_write_val(out: u8[>..]&, v: const u8[61]&, p: i32) { let _ = p; json_write_byte_arr(out, v[..]); }
fn json_write_val(out: u8[>..]&, v: const u8[62]&, p: i32) { let _ = p; json_write_byte_arr(out, v[..]); }
fn json_write_val(out: u8[>..]&, v: const u8[63]&, p: i32) { let _ = p; json_write_byte_arr(out, v[..]); }
fn json_write_val(out: u8[>..]&, v: const u8[64]&, p: i32) { let _ = p; json_write_byte_arr(out, v[..]); }
fn json_write_val(out: u8[>..]&, v: const u8[96]&, p: i32) { let _ = p; json_write_byte_arr(out, v[..]); }
fn json_write_val(out: u8[>..]&, v: const u8[128]&, p: i32) { let _ = p; json_write_byte_arr(out, v[..]); }
fn json_write_val(out: u8[>..]&, v: const u8[192]&, p: i32) { let _ = p; json_write_byte_arr(out, v[..]); }
fn json_write_val(out: u8[>..]&, v: const u8[256]&, p: i32) { let _ = p; json_write_byte_arr(out, v[..]); }
fn json_write_val(out: u8[>..]&, v: const u8[384]&, p: i32) { let _ = p; json_write_byte_arr(out, v[..]); }
fn json_write_val(out: u8[>..]&, v: const u8[512]&, p: i32) { let _ = p; json_write_byte_arr(out, v[..]); }
fn json_write_val(out: u8[>..]&, v: const u8[768]&, p: i32) { let _ = p; json_write_byte_arr(out, v[..]); }
fn json_write_val(out: u8[>..]&, v: const u8[1024]&, p: i32) { let _ = p; json_write_byte_arr(out, v[..]); }
fn json_write_val(out: u8[>..]&, v: const u8[2048]&, p: i32) { let _ = p; json_write_byte_arr(out, v[..]); }
fn json_write_val(out: u8[>..]&, v: const u8[4096]&, p: i32) { let _ = p; json_write_byte_arr(out, v[..]); }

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

fn json_write_val<S>(out: u8[>..]&, v: const JsonStr<S>&, p: i32) {
    let _ = p;
    json::format_string(out, v.value[..]);
}

fn json_write_val<B>(out: u8[>..]&, v: const JsonBytes<B>&, p: i32) {
    let _ = p;
    json_write_byte_arr(out, v.value[..]);
}

// Rank 2: Fixed-size arrays `T[N]` and coerced slices -> JSON array `[...]`.
// Rejects unlisted `u8[..K]` / `u8[N]` at compile time rather than silently
// writing a bounded string as an integer array that fails to read back.
recursive fn json_write_val<T>(out: u8[>..]&, v: const T[:], p: i32) {
    let _ = p;
    const if same<T, u8> {
        const assert false, "unsupported u8[...] capacity: use u8[>..], u8[..] = [..K], sagada::JsonStr<u8[..K]>, or sagada::JsonBytes<u8[N]>";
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

// Parses a strict JSON integer token into `i64`, reporting range errors
// distinctly from syntax/type errors.
fn json_read_i64_token(r: json::Reader&, out: i64&, st: JsonReadState&, range_msg: const u8[:]) -> bool {
    let c0 = json::peek(r);
    var pos = r.pos;
    var neg = false;
    if c0 == '-' {
        neg = true;
        pos++;
    }
    if pos >= r.text.len || r.text[pos] < '0' || r.text[pos] > '9' {
        json_set_error(st, "expected integer");
        return false;
    }
    if r.text[pos] == '0' && pos + 1 < r.text.len && r.text[pos + 1] >= '0' && r.text[pos + 1] <= '9' {
        json::fail(r, "bad number");
        json_set_reader_error(r, st);
        return false;
    }
    var acc: u64 = 0;
    var overflow = false;
    while pos < r.text.len {
        let ch = r.text[pos];
        if ch < '0' || ch > '9' { break; }
        let d: u64 = ch - '0';
        if !overflow {
            if acc > 1844674407370955161 || (acc == 1844674407370955161 && d > 5) {
                overflow = true;
            } else {
                acc = acc * 10 + d;
            }
        }
        pos++;
    }
    if pos < r.text.len {
        let next = r.text[pos];
        if next == '.' || next == 'e' || next == 'E' {
            json_set_error(st, "expected integer");
            return false;
        }
    }
    if neg {
        if overflow || acc > 9223372036854775808 {
            json_set_error(st, range_msg);
            return false;
        }
        if acc == 9223372036854775808 {
            out = -9223372036854775807 - 1;
        } else {
            out = -(acc as i64);
        }
    } else {
        if overflow || acc > 9223372036854775807 {
            json_set_error(st, range_msg);
            return false;
        }
        out = acc as i64;
    }
    r.pos = pos;
    return true;
}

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
    var overflow = false;
    while pos < r.text.len {
        let ch = r.text[pos];
        if ch < '0' || ch > '9' { break; }
        let d: u64 = ch - '0';
        if !overflow {
            if acc > 1844674407370955161 || (acc == 1844674407370955161 && d > 5) {
                overflow = true;
            } else {
                acc = acc * 10 + d;
            }
        }
        pos++;
    }
    if pos < r.text.len {
        let next = r.text[pos];
        if next == '.' || next == 'e' || next == 'E' {
            json_set_error(st, "expected unsigned integer");
            return false;
        }
    }
    if overflow {
        json_set_error(st, "integer out of range for u64");
        return false;
    }
    r.pos = pos;
    out = acc;
    return true;
}

fn json_read_bounded_str<B>(r: json::Reader&, out: B&, st: JsonReadState&) -> bool {
    if st.measure_only {
        st.alloc_bytes += out.cap + 16;
        return true;
    }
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
            if out.cap == 0 {
                st.err.append("bounded string has capacity 0 (initialize field with e.g. `= [..64]` or use `u8[..N]` / `u8[>..]`)");
            } else {
                st.err.append("string length ");
                format(st.err, s.len);
                st.err.append(" exceeds capacity ");
                format(st.err, out.cap);
            }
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
    if st.measure_only { st.alloc_bytes += 1; return true; }
    let v = json::read_bool(r);
    if r.error.len > 0 { json_set_reader_error(r, st); return false; }
    out = v;
    return true;
}

fn json_read_val(r: json::Reader&, out: i64&, st: JsonReadState&, p: i32) -> bool {
    let _ = p;
    if st.measure_only { st.alloc_bytes += 8; return true; }
    return json_read_i64_token(r, out, st, "integer out of range for i64");
}

fn json_read_val(r: json::Reader&, out: i32&, st: JsonReadState&, p: i32) -> bool {
    let _ = p;
    if st.measure_only { st.alloc_bytes += 4; return true; }
    var v: i64 = 0;
    if !json_read_i64_token(r, v, st, "integer out of range for i32") { return false; }
    if v < -2147483648 || v > 2147483647 {
        json_set_error(st, "integer out of range for i32");
        return false;
    }
    out = v as i32;
    return true;
}

fn json_read_val(r: json::Reader&, out: i16&, st: JsonReadState&, p: i32) -> bool {
    let _ = p;
    if st.measure_only { st.alloc_bytes += 2; return true; }
    var v: i64 = 0;
    if !json_read_i64_token(r, v, st, "integer out of range for i16") { return false; }
    if v < -32768 || v > 32767 {
        json_set_error(st, "integer out of range for i16");
        return false;
    }
    out = v as i16;
    return true;
}

fn json_read_val(r: json::Reader&, out: i8&, st: JsonReadState&, p: i32) -> bool {
    let _ = p;
    if st.measure_only { st.alloc_bytes += 1; return true; }
    var v: i64 = 0;
    if !json_read_i64_token(r, v, st, "integer out of range for i8") { return false; }
    if v < -128 || v > 127 {
        json_set_error(st, "integer out of range for i8");
        return false;
    }
    out = v as i8;
    return true;
}

fn json_read_val(r: json::Reader&, out: u64&, st: JsonReadState&, p: i32) -> bool {
    let _ = p;
    if st.measure_only { st.alloc_bytes += 8; return true; }
    return json_read_u64_token(r, out, st);
}

fn json_read_val(r: json::Reader&, out: u32&, st: JsonReadState&, p: i32) -> bool {
    let _ = p;
    if st.measure_only { st.alloc_bytes += 4; return true; }
    var v: i64 = 0;
    if !json_read_i64_token(r, v, st, "integer out of range for u32") { return false; }
    if v < 0 || v > 4294967295 {
        json_set_error(st, "integer out of range for u32");
        return false;
    }
    out = v as u32;
    return true;
}

fn json_read_val(r: json::Reader&, out: u16&, st: JsonReadState&, p: i32) -> bool {
    let _ = p;
    if st.measure_only { st.alloc_bytes += 2; return true; }
    var v: i64 = 0;
    if !json_read_i64_token(r, v, st, "integer out of range for u16") { return false; }
    if v < 0 || v > 65535 {
        json_set_error(st, "integer out of range for u16");
        return false;
    }
    out = v as u16;
    return true;
}

fn json_read_val(r: json::Reader&, out: u8&, st: JsonReadState&, p: i32) -> bool {
    let _ = p;
    if st.measure_only { st.alloc_bytes += 1; return true; }
    var v: i64 = 0;
    if !json_read_i64_token(r, v, st, "integer out of range for u8") { return false; }
    if v < 0 || v > 255 {
        json_set_error(st, "integer out of range for u8");
        return false;
    }
    out = v as u8;
    return true;
}

fn json_read_val(r: json::Reader&, out: f64&, st: JsonReadState&, p: i32) -> bool {
    let _ = p;
    if st.measure_only { st.alloc_bytes += 8; return true; }
    let v = json::read_number(r);
    if r.error.len > 0 { json_set_reader_error(r, st); return false; }
    if !json_is_finite_f64(v) {
        json_set_error(st, "float out of range for f64");
        return false;
    }
    out = v;
    return true;
}

fn json_read_val(r: json::Reader&, out: f32&, st: JsonReadState&, p: i32) -> bool {
    let _ = p;
    if st.measure_only { st.alloc_bytes += 4; return true; }
    let _ = json::peek(r);
    let tok_start = r.pos;
    let v = json::read_number(r);
    if r.error.len > 0 { json_set_reader_error(r, st); return false; }
    let tok_end = r.pos;
    // IEEE 754 binary32 max finite value is (2 - 2^-23)*2^127 ~= 3.4028234663852886e38.
    // Halfway to 2^128 (overflow threshold under round-to-nearest-even) is
    // (2 - 2^-24)*2^127 = 3.4028235677973366e38 (exact in f64).
    // When |v| == f32_halfway (possible via double-rounding of a decimal strictly
    // below halfway), disambiguate exactly from the raw decimal token.
    let f32_halfway: f64 = 3.4028235677973366e38;
    let f32_max: f64 = 3.4028234663852886e38;
    if !json_is_finite_f64(v) || v > f32_halfway || v < -f32_halfway {
        json_set_error(st, "float out of range for f32");
        return false;
    }
    if v == f32_halfway || v == -f32_halfway {
        if !json_f32_token_below_halfway(r.text[tok_start..tok_end]) {
            json_set_error(st, "float out of range for f32");
            return false;
        }
    }
    var fv: f32 = 0.0;
    if v > f32_max {
        fv = f32_max as f32;
    } else if v < -f32_max {
        fv = (-f32_max) as f32;
    } else {
        fv = v as f32;
    }
    if !(fv == fv) || !json_is_finite_f64(fv) {
        json_set_error(st, "float out of range for f32");
        return false;
    }
    out = fv;
    return true;
}

// Rank 0: Owned growable and bounded strings
fn json_read_val(r: json::Reader&, out: u8[>..]&, st: JsonReadState&, p: i32) -> bool {
    let _ = p;
    if st.measure_only { st.alloc_bytes += 24; return true; }
    st.scratch.clear();
    let s = json::read_string(r, st.scratch);
    if r.error.len > 0 { json_set_reader_error(r, st); return false; }
    if !json_charge_alloc(st, s.len) { return false; }
    out.clear();
    out.append(s);
    return true;
}

fn json_read_val(r: json::Reader&, out: u8[>..<]&, st: JsonReadState&, p: i32) -> bool {
    let _ = p;
    if st.measure_only { st.alloc_bytes += 24; return true; }
    out.clear();
    st.scratch.clear();
    let s = json::read_string(r, st.scratch);
    if r.error.len > 0 { json_set_reader_error(r, st); return false; }
    if !json_charge_alloc(st, s.len) { return false; }
    out.append(s);
    return true;
}

fn json_read_val(r: json::Reader&, out: u8[..]&, st: JsonReadState&, p: i32) -> bool {
    let _ = p;
    return json_read_bounded_str(r, out, st);
}

fn json_read_val(r: json::Reader&, out: u8[..1]&, st: JsonReadState&, p: i32) -> bool { let _ = p; return json_read_bounded_str(r, out, st); }
fn json_read_val(r: json::Reader&, out: u8[..2]&, st: JsonReadState&, p: i32) -> bool { let _ = p; return json_read_bounded_str(r, out, st); }
fn json_read_val(r: json::Reader&, out: u8[..3]&, st: JsonReadState&, p: i32) -> bool { let _ = p; return json_read_bounded_str(r, out, st); }
fn json_read_val(r: json::Reader&, out: u8[..4]&, st: JsonReadState&, p: i32) -> bool { let _ = p; return json_read_bounded_str(r, out, st); }
fn json_read_val(r: json::Reader&, out: u8[..5]&, st: JsonReadState&, p: i32) -> bool { let _ = p; return json_read_bounded_str(r, out, st); }
fn json_read_val(r: json::Reader&, out: u8[..6]&, st: JsonReadState&, p: i32) -> bool { let _ = p; return json_read_bounded_str(r, out, st); }
fn json_read_val(r: json::Reader&, out: u8[..7]&, st: JsonReadState&, p: i32) -> bool { let _ = p; return json_read_bounded_str(r, out, st); }
fn json_read_val(r: json::Reader&, out: u8[..8]&, st: JsonReadState&, p: i32) -> bool { let _ = p; return json_read_bounded_str(r, out, st); }
fn json_read_val(r: json::Reader&, out: u8[..9]&, st: JsonReadState&, p: i32) -> bool { let _ = p; return json_read_bounded_str(r, out, st); }
fn json_read_val(r: json::Reader&, out: u8[..10]&, st: JsonReadState&, p: i32) -> bool { let _ = p; return json_read_bounded_str(r, out, st); }
fn json_read_val(r: json::Reader&, out: u8[..11]&, st: JsonReadState&, p: i32) -> bool { let _ = p; return json_read_bounded_str(r, out, st); }
fn json_read_val(r: json::Reader&, out: u8[..12]&, st: JsonReadState&, p: i32) -> bool { let _ = p; return json_read_bounded_str(r, out, st); }
fn json_read_val(r: json::Reader&, out: u8[..13]&, st: JsonReadState&, p: i32) -> bool { let _ = p; return json_read_bounded_str(r, out, st); }
fn json_read_val(r: json::Reader&, out: u8[..14]&, st: JsonReadState&, p: i32) -> bool { let _ = p; return json_read_bounded_str(r, out, st); }
fn json_read_val(r: json::Reader&, out: u8[..15]&, st: JsonReadState&, p: i32) -> bool { let _ = p; return json_read_bounded_str(r, out, st); }
fn json_read_val(r: json::Reader&, out: u8[..16]&, st: JsonReadState&, p: i32) -> bool { let _ = p; return json_read_bounded_str(r, out, st); }
fn json_read_val(r: json::Reader&, out: u8[..17]&, st: JsonReadState&, p: i32) -> bool { let _ = p; return json_read_bounded_str(r, out, st); }
fn json_read_val(r: json::Reader&, out: u8[..18]&, st: JsonReadState&, p: i32) -> bool { let _ = p; return json_read_bounded_str(r, out, st); }
fn json_read_val(r: json::Reader&, out: u8[..19]&, st: JsonReadState&, p: i32) -> bool { let _ = p; return json_read_bounded_str(r, out, st); }
fn json_read_val(r: json::Reader&, out: u8[..20]&, st: JsonReadState&, p: i32) -> bool { let _ = p; return json_read_bounded_str(r, out, st); }
fn json_read_val(r: json::Reader&, out: u8[..21]&, st: JsonReadState&, p: i32) -> bool { let _ = p; return json_read_bounded_str(r, out, st); }
fn json_read_val(r: json::Reader&, out: u8[..22]&, st: JsonReadState&, p: i32) -> bool { let _ = p; return json_read_bounded_str(r, out, st); }
fn json_read_val(r: json::Reader&, out: u8[..23]&, st: JsonReadState&, p: i32) -> bool { let _ = p; return json_read_bounded_str(r, out, st); }
fn json_read_val(r: json::Reader&, out: u8[..24]&, st: JsonReadState&, p: i32) -> bool { let _ = p; return json_read_bounded_str(r, out, st); }
fn json_read_val(r: json::Reader&, out: u8[..25]&, st: JsonReadState&, p: i32) -> bool { let _ = p; return json_read_bounded_str(r, out, st); }
fn json_read_val(r: json::Reader&, out: u8[..26]&, st: JsonReadState&, p: i32) -> bool { let _ = p; return json_read_bounded_str(r, out, st); }
fn json_read_val(r: json::Reader&, out: u8[..27]&, st: JsonReadState&, p: i32) -> bool { let _ = p; return json_read_bounded_str(r, out, st); }
fn json_read_val(r: json::Reader&, out: u8[..28]&, st: JsonReadState&, p: i32) -> bool { let _ = p; return json_read_bounded_str(r, out, st); }
fn json_read_val(r: json::Reader&, out: u8[..29]&, st: JsonReadState&, p: i32) -> bool { let _ = p; return json_read_bounded_str(r, out, st); }
fn json_read_val(r: json::Reader&, out: u8[..30]&, st: JsonReadState&, p: i32) -> bool { let _ = p; return json_read_bounded_str(r, out, st); }
fn json_read_val(r: json::Reader&, out: u8[..31]&, st: JsonReadState&, p: i32) -> bool { let _ = p; return json_read_bounded_str(r, out, st); }
fn json_read_val(r: json::Reader&, out: u8[..32]&, st: JsonReadState&, p: i32) -> bool { let _ = p; return json_read_bounded_str(r, out, st); }
fn json_read_val(r: json::Reader&, out: u8[..33]&, st: JsonReadState&, p: i32) -> bool { let _ = p; return json_read_bounded_str(r, out, st); }
fn json_read_val(r: json::Reader&, out: u8[..34]&, st: JsonReadState&, p: i32) -> bool { let _ = p; return json_read_bounded_str(r, out, st); }
fn json_read_val(r: json::Reader&, out: u8[..35]&, st: JsonReadState&, p: i32) -> bool { let _ = p; return json_read_bounded_str(r, out, st); }
fn json_read_val(r: json::Reader&, out: u8[..36]&, st: JsonReadState&, p: i32) -> bool { let _ = p; return json_read_bounded_str(r, out, st); }
fn json_read_val(r: json::Reader&, out: u8[..37]&, st: JsonReadState&, p: i32) -> bool { let _ = p; return json_read_bounded_str(r, out, st); }
fn json_read_val(r: json::Reader&, out: u8[..38]&, st: JsonReadState&, p: i32) -> bool { let _ = p; return json_read_bounded_str(r, out, st); }
fn json_read_val(r: json::Reader&, out: u8[..39]&, st: JsonReadState&, p: i32) -> bool { let _ = p; return json_read_bounded_str(r, out, st); }
fn json_read_val(r: json::Reader&, out: u8[..40]&, st: JsonReadState&, p: i32) -> bool { let _ = p; return json_read_bounded_str(r, out, st); }
fn json_read_val(r: json::Reader&, out: u8[..41]&, st: JsonReadState&, p: i32) -> bool { let _ = p; return json_read_bounded_str(r, out, st); }
fn json_read_val(r: json::Reader&, out: u8[..42]&, st: JsonReadState&, p: i32) -> bool { let _ = p; return json_read_bounded_str(r, out, st); }
fn json_read_val(r: json::Reader&, out: u8[..43]&, st: JsonReadState&, p: i32) -> bool { let _ = p; return json_read_bounded_str(r, out, st); }
fn json_read_val(r: json::Reader&, out: u8[..44]&, st: JsonReadState&, p: i32) -> bool { let _ = p; return json_read_bounded_str(r, out, st); }
fn json_read_val(r: json::Reader&, out: u8[..45]&, st: JsonReadState&, p: i32) -> bool { let _ = p; return json_read_bounded_str(r, out, st); }
fn json_read_val(r: json::Reader&, out: u8[..46]&, st: JsonReadState&, p: i32) -> bool { let _ = p; return json_read_bounded_str(r, out, st); }
fn json_read_val(r: json::Reader&, out: u8[..47]&, st: JsonReadState&, p: i32) -> bool { let _ = p; return json_read_bounded_str(r, out, st); }
fn json_read_val(r: json::Reader&, out: u8[..48]&, st: JsonReadState&, p: i32) -> bool { let _ = p; return json_read_bounded_str(r, out, st); }
fn json_read_val(r: json::Reader&, out: u8[..49]&, st: JsonReadState&, p: i32) -> bool { let _ = p; return json_read_bounded_str(r, out, st); }
fn json_read_val(r: json::Reader&, out: u8[..50]&, st: JsonReadState&, p: i32) -> bool { let _ = p; return json_read_bounded_str(r, out, st); }
fn json_read_val(r: json::Reader&, out: u8[..51]&, st: JsonReadState&, p: i32) -> bool { let _ = p; return json_read_bounded_str(r, out, st); }
fn json_read_val(r: json::Reader&, out: u8[..52]&, st: JsonReadState&, p: i32) -> bool { let _ = p; return json_read_bounded_str(r, out, st); }
fn json_read_val(r: json::Reader&, out: u8[..53]&, st: JsonReadState&, p: i32) -> bool { let _ = p; return json_read_bounded_str(r, out, st); }
fn json_read_val(r: json::Reader&, out: u8[..54]&, st: JsonReadState&, p: i32) -> bool { let _ = p; return json_read_bounded_str(r, out, st); }
fn json_read_val(r: json::Reader&, out: u8[..55]&, st: JsonReadState&, p: i32) -> bool { let _ = p; return json_read_bounded_str(r, out, st); }
fn json_read_val(r: json::Reader&, out: u8[..56]&, st: JsonReadState&, p: i32) -> bool { let _ = p; return json_read_bounded_str(r, out, st); }
fn json_read_val(r: json::Reader&, out: u8[..57]&, st: JsonReadState&, p: i32) -> bool { let _ = p; return json_read_bounded_str(r, out, st); }
fn json_read_val(r: json::Reader&, out: u8[..58]&, st: JsonReadState&, p: i32) -> bool { let _ = p; return json_read_bounded_str(r, out, st); }
fn json_read_val(r: json::Reader&, out: u8[..59]&, st: JsonReadState&, p: i32) -> bool { let _ = p; return json_read_bounded_str(r, out, st); }
fn json_read_val(r: json::Reader&, out: u8[..60]&, st: JsonReadState&, p: i32) -> bool { let _ = p; return json_read_bounded_str(r, out, st); }
fn json_read_val(r: json::Reader&, out: u8[..61]&, st: JsonReadState&, p: i32) -> bool { let _ = p; return json_read_bounded_str(r, out, st); }
fn json_read_val(r: json::Reader&, out: u8[..62]&, st: JsonReadState&, p: i32) -> bool { let _ = p; return json_read_bounded_str(r, out, st); }
fn json_read_val(r: json::Reader&, out: u8[..63]&, st: JsonReadState&, p: i32) -> bool { let _ = p; return json_read_bounded_str(r, out, st); }
fn json_read_val(r: json::Reader&, out: u8[..64]&, st: JsonReadState&, p: i32) -> bool { let _ = p; return json_read_bounded_str(r, out, st); }
fn json_read_val(r: json::Reader&, out: u8[..72]&, st: JsonReadState&, p: i32) -> bool { let _ = p; return json_read_bounded_str(r, out, st); }
fn json_read_val(r: json::Reader&, out: u8[..80]&, st: JsonReadState&, p: i32) -> bool { let _ = p; return json_read_bounded_str(r, out, st); }
fn json_read_val(r: json::Reader&, out: u8[..96]&, st: JsonReadState&, p: i32) -> bool { let _ = p; return json_read_bounded_str(r, out, st); }
fn json_read_val(r: json::Reader&, out: u8[..100]&, st: JsonReadState&, p: i32) -> bool { let _ = p; return json_read_bounded_str(r, out, st); }
fn json_read_val(r: json::Reader&, out: u8[..120]&, st: JsonReadState&, p: i32) -> bool { let _ = p; return json_read_bounded_str(r, out, st); }
fn json_read_val(r: json::Reader&, out: u8[..128]&, st: JsonReadState&, p: i32) -> bool { let _ = p; return json_read_bounded_str(r, out, st); }
fn json_read_val(r: json::Reader&, out: u8[..160]&, st: JsonReadState&, p: i32) -> bool { let _ = p; return json_read_bounded_str(r, out, st); }
fn json_read_val(r: json::Reader&, out: u8[..192]&, st: JsonReadState&, p: i32) -> bool { let _ = p; return json_read_bounded_str(r, out, st); }
fn json_read_val(r: json::Reader&, out: u8[..200]&, st: JsonReadState&, p: i32) -> bool { let _ = p; return json_read_bounded_str(r, out, st); }
fn json_read_val(r: json::Reader&, out: u8[..250]&, st: JsonReadState&, p: i32) -> bool { let _ = p; return json_read_bounded_str(r, out, st); }
fn json_read_val(r: json::Reader&, out: u8[..255]&, st: JsonReadState&, p: i32) -> bool { let _ = p; return json_read_bounded_str(r, out, st); }
fn json_read_val(r: json::Reader&, out: u8[..256]&, st: JsonReadState&, p: i32) -> bool { let _ = p; return json_read_bounded_str(r, out, st); }
fn json_read_val(r: json::Reader&, out: u8[..300]&, st: JsonReadState&, p: i32) -> bool { let _ = p; return json_read_bounded_str(r, out, st); }
fn json_read_val(r: json::Reader&, out: u8[..384]&, st: JsonReadState&, p: i32) -> bool { let _ = p; return json_read_bounded_str(r, out, st); }
fn json_read_val(r: json::Reader&, out: u8[..500]&, st: JsonReadState&, p: i32) -> bool { let _ = p; return json_read_bounded_str(r, out, st); }
fn json_read_val(r: json::Reader&, out: u8[..512]&, st: JsonReadState&, p: i32) -> bool { let _ = p; return json_read_bounded_str(r, out, st); }
fn json_read_val(r: json::Reader&, out: u8[..1000]&, st: JsonReadState&, p: i32) -> bool { let _ = p; return json_read_bounded_str(r, out, st); }
fn json_read_val(r: json::Reader&, out: u8[..1024]&, st: JsonReadState&, p: i32) -> bool { let _ = p; return json_read_bounded_str(r, out, st); }
fn json_read_val(r: json::Reader&, out: u8[..2048]&, st: JsonReadState&, p: i32) -> bool { let _ = p; return json_read_bounded_str(r, out, st); }
fn json_read_val(r: json::Reader&, out: u8[..4096]&, st: JsonReadState&, p: i32) -> bool { let _ = p; return json_read_bounded_str(r, out, st); }
fn json_read_val(r: json::Reader&, out: u8[..8192]&, st: JsonReadState&, p: i32) -> bool { let _ = p; return json_read_bounded_str(r, out, st); }
fn json_read_val(r: json::Reader&, out: u8[..16384]&, st: JsonReadState&, p: i32) -> bool { let _ = p; return json_read_bounded_str(r, out, st); }

fn json_read_byte_arr(r: json::Reader&, out: u8[:], st: JsonReadState&) -> bool {
    if st.measure_only {
        st.alloc_bytes += out.len;
        return true;
    }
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
            var b: u8 = 0;
            if !json_read_val(r, b, st, JSON_PRIO) { ok = false; }
            else { out[idx] = b; }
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

fn json_read_val(r: json::Reader&, out: u8[1]&, st: JsonReadState&, p: i32) -> bool { let _ = p; return json_read_byte_arr(r, out[..], st); }
fn json_read_val(r: json::Reader&, out: u8[2]&, st: JsonReadState&, p: i32) -> bool { let _ = p; return json_read_byte_arr(r, out[..], st); }
fn json_read_val(r: json::Reader&, out: u8[3]&, st: JsonReadState&, p: i32) -> bool { let _ = p; return json_read_byte_arr(r, out[..], st); }
fn json_read_val(r: json::Reader&, out: u8[4]&, st: JsonReadState&, p: i32) -> bool { let _ = p; return json_read_byte_arr(r, out[..], st); }
fn json_read_val(r: json::Reader&, out: u8[5]&, st: JsonReadState&, p: i32) -> bool { let _ = p; return json_read_byte_arr(r, out[..], st); }
fn json_read_val(r: json::Reader&, out: u8[6]&, st: JsonReadState&, p: i32) -> bool { let _ = p; return json_read_byte_arr(r, out[..], st); }
fn json_read_val(r: json::Reader&, out: u8[7]&, st: JsonReadState&, p: i32) -> bool { let _ = p; return json_read_byte_arr(r, out[..], st); }
fn json_read_val(r: json::Reader&, out: u8[8]&, st: JsonReadState&, p: i32) -> bool { let _ = p; return json_read_byte_arr(r, out[..], st); }
fn json_read_val(r: json::Reader&, out: u8[9]&, st: JsonReadState&, p: i32) -> bool { let _ = p; return json_read_byte_arr(r, out[..], st); }
fn json_read_val(r: json::Reader&, out: u8[10]&, st: JsonReadState&, p: i32) -> bool { let _ = p; return json_read_byte_arr(r, out[..], st); }
fn json_read_val(r: json::Reader&, out: u8[11]&, st: JsonReadState&, p: i32) -> bool { let _ = p; return json_read_byte_arr(r, out[..], st); }
fn json_read_val(r: json::Reader&, out: u8[12]&, st: JsonReadState&, p: i32) -> bool { let _ = p; return json_read_byte_arr(r, out[..], st); }
fn json_read_val(r: json::Reader&, out: u8[13]&, st: JsonReadState&, p: i32) -> bool { let _ = p; return json_read_byte_arr(r, out[..], st); }
fn json_read_val(r: json::Reader&, out: u8[14]&, st: JsonReadState&, p: i32) -> bool { let _ = p; return json_read_byte_arr(r, out[..], st); }
fn json_read_val(r: json::Reader&, out: u8[15]&, st: JsonReadState&, p: i32) -> bool { let _ = p; return json_read_byte_arr(r, out[..], st); }
fn json_read_val(r: json::Reader&, out: u8[16]&, st: JsonReadState&, p: i32) -> bool { let _ = p; return json_read_byte_arr(r, out[..], st); }
fn json_read_val(r: json::Reader&, out: u8[17]&, st: JsonReadState&, p: i32) -> bool { let _ = p; return json_read_byte_arr(r, out[..], st); }
fn json_read_val(r: json::Reader&, out: u8[18]&, st: JsonReadState&, p: i32) -> bool { let _ = p; return json_read_byte_arr(r, out[..], st); }
fn json_read_val(r: json::Reader&, out: u8[19]&, st: JsonReadState&, p: i32) -> bool { let _ = p; return json_read_byte_arr(r, out[..], st); }
fn json_read_val(r: json::Reader&, out: u8[20]&, st: JsonReadState&, p: i32) -> bool { let _ = p; return json_read_byte_arr(r, out[..], st); }
fn json_read_val(r: json::Reader&, out: u8[21]&, st: JsonReadState&, p: i32) -> bool { let _ = p; return json_read_byte_arr(r, out[..], st); }
fn json_read_val(r: json::Reader&, out: u8[22]&, st: JsonReadState&, p: i32) -> bool { let _ = p; return json_read_byte_arr(r, out[..], st); }
fn json_read_val(r: json::Reader&, out: u8[23]&, st: JsonReadState&, p: i32) -> bool { let _ = p; return json_read_byte_arr(r, out[..], st); }
fn json_read_val(r: json::Reader&, out: u8[24]&, st: JsonReadState&, p: i32) -> bool { let _ = p; return json_read_byte_arr(r, out[..], st); }
fn json_read_val(r: json::Reader&, out: u8[25]&, st: JsonReadState&, p: i32) -> bool { let _ = p; return json_read_byte_arr(r, out[..], st); }
fn json_read_val(r: json::Reader&, out: u8[26]&, st: JsonReadState&, p: i32) -> bool { let _ = p; return json_read_byte_arr(r, out[..], st); }
fn json_read_val(r: json::Reader&, out: u8[27]&, st: JsonReadState&, p: i32) -> bool { let _ = p; return json_read_byte_arr(r, out[..], st); }
fn json_read_val(r: json::Reader&, out: u8[28]&, st: JsonReadState&, p: i32) -> bool { let _ = p; return json_read_byte_arr(r, out[..], st); }
fn json_read_val(r: json::Reader&, out: u8[29]&, st: JsonReadState&, p: i32) -> bool { let _ = p; return json_read_byte_arr(r, out[..], st); }
fn json_read_val(r: json::Reader&, out: u8[30]&, st: JsonReadState&, p: i32) -> bool { let _ = p; return json_read_byte_arr(r, out[..], st); }
fn json_read_val(r: json::Reader&, out: u8[31]&, st: JsonReadState&, p: i32) -> bool { let _ = p; return json_read_byte_arr(r, out[..], st); }
fn json_read_val(r: json::Reader&, out: u8[32]&, st: JsonReadState&, p: i32) -> bool { let _ = p; return json_read_byte_arr(r, out[..], st); }
fn json_read_val(r: json::Reader&, out: u8[33]&, st: JsonReadState&, p: i32) -> bool { let _ = p; return json_read_byte_arr(r, out[..], st); }
fn json_read_val(r: json::Reader&, out: u8[34]&, st: JsonReadState&, p: i32) -> bool { let _ = p; return json_read_byte_arr(r, out[..], st); }
fn json_read_val(r: json::Reader&, out: u8[35]&, st: JsonReadState&, p: i32) -> bool { let _ = p; return json_read_byte_arr(r, out[..], st); }
fn json_read_val(r: json::Reader&, out: u8[36]&, st: JsonReadState&, p: i32) -> bool { let _ = p; return json_read_byte_arr(r, out[..], st); }
fn json_read_val(r: json::Reader&, out: u8[37]&, st: JsonReadState&, p: i32) -> bool { let _ = p; return json_read_byte_arr(r, out[..], st); }
fn json_read_val(r: json::Reader&, out: u8[38]&, st: JsonReadState&, p: i32) -> bool { let _ = p; return json_read_byte_arr(r, out[..], st); }
fn json_read_val(r: json::Reader&, out: u8[39]&, st: JsonReadState&, p: i32) -> bool { let _ = p; return json_read_byte_arr(r, out[..], st); }
fn json_read_val(r: json::Reader&, out: u8[40]&, st: JsonReadState&, p: i32) -> bool { let _ = p; return json_read_byte_arr(r, out[..], st); }
fn json_read_val(r: json::Reader&, out: u8[41]&, st: JsonReadState&, p: i32) -> bool { let _ = p; return json_read_byte_arr(r, out[..], st); }
fn json_read_val(r: json::Reader&, out: u8[42]&, st: JsonReadState&, p: i32) -> bool { let _ = p; return json_read_byte_arr(r, out[..], st); }
fn json_read_val(r: json::Reader&, out: u8[43]&, st: JsonReadState&, p: i32) -> bool { let _ = p; return json_read_byte_arr(r, out[..], st); }
fn json_read_val(r: json::Reader&, out: u8[44]&, st: JsonReadState&, p: i32) -> bool { let _ = p; return json_read_byte_arr(r, out[..], st); }
fn json_read_val(r: json::Reader&, out: u8[45]&, st: JsonReadState&, p: i32) -> bool { let _ = p; return json_read_byte_arr(r, out[..], st); }
fn json_read_val(r: json::Reader&, out: u8[46]&, st: JsonReadState&, p: i32) -> bool { let _ = p; return json_read_byte_arr(r, out[..], st); }
fn json_read_val(r: json::Reader&, out: u8[47]&, st: JsonReadState&, p: i32) -> bool { let _ = p; return json_read_byte_arr(r, out[..], st); }
fn json_read_val(r: json::Reader&, out: u8[48]&, st: JsonReadState&, p: i32) -> bool { let _ = p; return json_read_byte_arr(r, out[..], st); }
fn json_read_val(r: json::Reader&, out: u8[49]&, st: JsonReadState&, p: i32) -> bool { let _ = p; return json_read_byte_arr(r, out[..], st); }
fn json_read_val(r: json::Reader&, out: u8[50]&, st: JsonReadState&, p: i32) -> bool { let _ = p; return json_read_byte_arr(r, out[..], st); }
fn json_read_val(r: json::Reader&, out: u8[51]&, st: JsonReadState&, p: i32) -> bool { let _ = p; return json_read_byte_arr(r, out[..], st); }
fn json_read_val(r: json::Reader&, out: u8[52]&, st: JsonReadState&, p: i32) -> bool { let _ = p; return json_read_byte_arr(r, out[..], st); }
fn json_read_val(r: json::Reader&, out: u8[53]&, st: JsonReadState&, p: i32) -> bool { let _ = p; return json_read_byte_arr(r, out[..], st); }
fn json_read_val(r: json::Reader&, out: u8[54]&, st: JsonReadState&, p: i32) -> bool { let _ = p; return json_read_byte_arr(r, out[..], st); }
fn json_read_val(r: json::Reader&, out: u8[55]&, st: JsonReadState&, p: i32) -> bool { let _ = p; return json_read_byte_arr(r, out[..], st); }
fn json_read_val(r: json::Reader&, out: u8[56]&, st: JsonReadState&, p: i32) -> bool { let _ = p; return json_read_byte_arr(r, out[..], st); }
fn json_read_val(r: json::Reader&, out: u8[57]&, st: JsonReadState&, p: i32) -> bool { let _ = p; return json_read_byte_arr(r, out[..], st); }
fn json_read_val(r: json::Reader&, out: u8[58]&, st: JsonReadState&, p: i32) -> bool { let _ = p; return json_read_byte_arr(r, out[..], st); }
fn json_read_val(r: json::Reader&, out: u8[59]&, st: JsonReadState&, p: i32) -> bool { let _ = p; return json_read_byte_arr(r, out[..], st); }
fn json_read_val(r: json::Reader&, out: u8[60]&, st: JsonReadState&, p: i32) -> bool { let _ = p; return json_read_byte_arr(r, out[..], st); }
fn json_read_val(r: json::Reader&, out: u8[61]&, st: JsonReadState&, p: i32) -> bool { let _ = p; return json_read_byte_arr(r, out[..], st); }
fn json_read_val(r: json::Reader&, out: u8[62]&, st: JsonReadState&, p: i32) -> bool { let _ = p; return json_read_byte_arr(r, out[..], st); }
fn json_read_val(r: json::Reader&, out: u8[63]&, st: JsonReadState&, p: i32) -> bool { let _ = p; return json_read_byte_arr(r, out[..], st); }
fn json_read_val(r: json::Reader&, out: u8[64]&, st: JsonReadState&, p: i32) -> bool { let _ = p; return json_read_byte_arr(r, out[..], st); }
fn json_read_val(r: json::Reader&, out: u8[96]&, st: JsonReadState&, p: i32) -> bool { let _ = p; return json_read_byte_arr(r, out[..], st); }
fn json_read_val(r: json::Reader&, out: u8[128]&, st: JsonReadState&, p: i32) -> bool { let _ = p; return json_read_byte_arr(r, out[..], st); }
fn json_read_val(r: json::Reader&, out: u8[192]&, st: JsonReadState&, p: i32) -> bool { let _ = p; return json_read_byte_arr(r, out[..], st); }
fn json_read_val(r: json::Reader&, out: u8[256]&, st: JsonReadState&, p: i32) -> bool { let _ = p; return json_read_byte_arr(r, out[..], st); }
fn json_read_val(r: json::Reader&, out: u8[384]&, st: JsonReadState&, p: i32) -> bool { let _ = p; return json_read_byte_arr(r, out[..], st); }
fn json_read_val(r: json::Reader&, out: u8[512]&, st: JsonReadState&, p: i32) -> bool { let _ = p; return json_read_byte_arr(r, out[..], st); }
fn json_read_val(r: json::Reader&, out: u8[768]&, st: JsonReadState&, p: i32) -> bool { let _ = p; return json_read_byte_arr(r, out[..], st); }
fn json_read_val(r: json::Reader&, out: u8[1024]&, st: JsonReadState&, p: i32) -> bool { let _ = p; return json_read_byte_arr(r, out[..], st); }
fn json_read_val(r: json::Reader&, out: u8[2048]&, st: JsonReadState&, p: i32) -> bool { let _ = p; return json_read_byte_arr(r, out[..], st); }
fn json_read_val(r: json::Reader&, out: u8[4096]&, st: JsonReadState&, p: i32) -> bool { let _ = p; return json_read_byte_arr(r, out[..], st); }

// Rank 1: Disjoint generic containers (`T[>..]`, `T[>..<]`, `Nullable<T>`, `JsonEnum<E>`)
recursive fn json_read_val<T>(r: json::Reader&, out: T[>..]&, st: JsonReadState&, p: i32) -> bool {
    let _ = p;
    if st.measure_only { st.alloc_bytes += 24; return true; }
    if json::peek(r) != '[' {
        json_set_error(st, "expected array");
        return false;
    }
    out.clear();
    var ok = true;
    var idx: i64 = 0;
    var elem_sz: i64 = 0;
    var elem_measured = false;
    json::each_element(r) {
        if !ok {
            json::skip(r);
        } else {
            let saved = json_path_push_index(st, idx);
            if elem_measured {
                if !json_charge_alloc(st, elem_sz) {
                    ok = false;
                    json::skip(r);
                } else {
                    out.push(default<T>());
                    let elem_i = out.len - 1;
                    if !json_read(r, out[elem_i], st) { ok = false; }
                }
            } else {
                out.push(default<T>());
                let elem_i = out.len - 1;
                var empty_r = json::reader("");
                let before = st.alloc_bytes;
                let saved_err_len = st.err.len;
                let saved_path_len = st.path.len;
                let saved_seen_len = st.seen.len;
                let saved_key_len = st.seen_keys.len;
                let saved_node_len = st.ht_nodes.len;
                let saved_next_obj = st.next_obj_id;
                st.measure_only = true;
                let m_ok = json_read(empty_r, out[elem_i], st);
                st.measure_only = false;
                elem_sz = st.alloc_bytes - before;
                st.alloc_bytes = before;
                let custom_errored = (!m_ok) || (st.err.len > saved_err_len);
                if saved_err_len == 0 { st.err.clear(); }
                json_path_pop(st, saved_path_len);
                if st.seen.len > saved_seen_len {
                    st.seen.pop_n(st.seen.len - saved_seen_len);
                }
                json_ht_unwind(st, saved_key_len, saved_node_len);
                st.next_obj_id = saved_next_obj;
                if custom_errored {
                    out[elem_i] = default<T>();
                    if elem_sz < 64 { elem_sz = 64; }
                } else if elem_sz < 1 {
                    elem_sz = 1;
                }
                elem_measured = true;
                if !json_charge_alloc(st, elem_sz) {
                    out.clear();
                    ok = false;
                    json::skip(r);
                } else {
                    if !json_read(r, out[elem_i], st) { ok = false; }
                }
            }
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
    if st.measure_only { st.alloc_bytes += 24; return true; }
    if json::peek(r) != '[' {
        json_set_error(st, "expected array");
        return false;
    }
    out.clear();
    var ok = true;
    var idx: i64 = 0;
    var elem_sz: i64 = 0;
    var elem_measured = false;
    json::each_element(r) {
        if !ok {
            json::skip(r);
        } else {
            let saved = json_path_push_index(st, idx);
            if elem_measured {
                if !json_charge_alloc(st, elem_sz) {
                    ok = false;
                    json::skip(r);
                } else {
                    out.push(default<T>());
                    let elem_i = out.len - 1;
                    if !json_read(r, out[elem_i], st) { ok = false; }
                }
            } else {
                out.push(default<T>());
                let elem_i = out.len - 1;
                var empty_r = json::reader("");
                let before = st.alloc_bytes;
                let saved_err_len = st.err.len;
                let saved_path_len = st.path.len;
                let saved_seen_len = st.seen.len;
                let saved_key_len = st.seen_keys.len;
                let saved_node_len = st.ht_nodes.len;
                let saved_next_obj = st.next_obj_id;
                st.measure_only = true;
                let m_ok = json_read(empty_r, out[elem_i], st);
                st.measure_only = false;
                elem_sz = st.alloc_bytes - before;
                st.alloc_bytes = before;
                let custom_errored = (!m_ok) || (st.err.len > saved_err_len);
                if saved_err_len == 0 { st.err.clear(); }
                json_path_pop(st, saved_path_len);
                if st.seen.len > saved_seen_len {
                    st.seen.pop_n(st.seen.len - saved_seen_len);
                }
                json_ht_unwind(st, saved_key_len, saved_node_len);
                st.next_obj_id = saved_next_obj;
                if custom_errored {
                    out[elem_i] = default<T>();
                    if elem_sz < 64 { elem_sz = 64; }
                } else if elem_sz < 1 {
                    elem_sz = 1;
                }
                elem_measured = true;
                if !json_charge_alloc(st, elem_sz) {
                    out.clear();
                    ok = false;
                    json::skip(r);
                } else {
                    if !json_read(r, out[elem_i], st) { ok = false; }
                }
            }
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
    if st.measure_only {
        var inner_m = default<T>();
        st.alloc_bytes += 8;
        let _ = json_read(r, inner_m, st);
        return true;
    }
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

fn json_read_val<S>(r: json::Reader&, out: JsonStr<S>&, st: JsonReadState&, p: i32) -> bool {
    let _ = p;
    return json_read_bounded_str(r, out.value, st);
}

fn json_read_val<B>(r: json::Reader&, out: JsonBytes<B>&, st: JsonReadState&, p: i32) -> bool {
    let _ = p;
    return json_read_byte_arr(r, out.value[..], st);
}

// Rank 2: Fixed-size arrays `T[N]` via mutable slice `T[:]`.
// Rejects unlisted `u8[..K]` / `u8[N]` at compile time.
recursive fn json_read_val<T>(r: json::Reader&, out: T[:], st: JsonReadState&, p: i32) -> bool {
    let _ = p;
    const if same<T, u8> {
        const assert false, "unsupported u8[...] capacity: use u8[>..], u8[..] = [..K], sagada::JsonStr<u8[..K]>, or sagada::JsonBytes<u8[N]>";
    } else {
        if st.measure_only {
            if out.len > 0 {
                let before = st.alloc_bytes;
                let _ = json_read(r, out[0], st);
                let elem_sz = st.alloc_bytes - before;
                st.alloc_bytes = before + out.len * elem_sz;
            }
            return true;
        }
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
}

// Rank 4 (`p: f64` int-to-float fallback): Generic struct deserialization via `fields<T>`
recursive fn json_read_struct<T>(r: json::Reader&, out: T&, st: JsonReadState&) -> bool {
    if st.measure_only {
        let before = st.alloc_bytes;
        const for <N, A> in fields<T> {
            let _ = json_read(r, out.A, st);
        }
        if st.alloc_bytes - before < 8 {
            st.alloc_bytes = before + 8;
        }
        return true;
    }
    if json::peek(r) != '{' {
        json_set_error(st, "expected object");
        return false;
    }
    r.pos++;
    let base = st.seen.len;
    let key_mark = st.seen_keys.len;
    let node_mark = st.ht_nodes.len;
    let obj_id = st.next_obj_id;
    st.next_obj_id++;
    var field_count: i64 = 0;
    const for <N, A> in fields<T> {
        st.seen.push(false);
        field_count++;
    }
    var ok = true;
    if json::peek(r) == '}' {
        r.pos++;
    } else {
        loop {
            if json::peek(r) != '"' {
                json::fail(r, "expected a key");
                ok = false;
                break;
            }
            var matched_fi: i64 = -1;
            var dup_unknown = false;
            var dup_saved: i64 = 0;
            {
                st.key_scratch.clear();
                let key = json::read_string(r, st.key_scratch);
                if r.error.len > 0 {
                    ok = false;
                } else {
                    var fi: i64 = 0;
                    const for <N, A> in fields<T> {
                        if matched_fi < 0 && key == N {
                            matched_fi = fi;
                        }
                        fi++;
                    }
                    if matched_fi < 0 {
                        let add_rc = json_seen_key_add(st, obj_id, key);
                        if add_rc == 1 {
                            dup_saved = json_path_push_field_escaped(st, key);
                            dup_unknown = true;
                        } else if add_rc == 2 {
                            ok = false;
                        }
                    }
                }
            }
            if dup_unknown {
                json_set_error(st, "duplicate field");
                json_path_pop(st, dup_saved);
                ok = false;
            }
            if !ok { break; }
            if json::peek(r) != ':' {
                json::fail(r, "expected ':'");
                ok = false;
                break;
            }
            r.pos++;
            if matched_fi >= 0 {
                var fi: i64 = 0;
                const for <N, A> in fields<T> {
                    if fi == matched_fi {
                        if st.seen[base + fi] {
                            let saved = json_path_push_field(st, N);
                            json_set_error(st, "duplicate field");
                            json_path_pop(st, saved);
                            ok = false;
                        } else {
                            st.seen[base + fi] = true;
                            let saved = json_path_push_field(st, N);
                            if !json_read(r, out.A, st) { ok = false; }
                            json_path_pop(st, saved);
                        }
                    }
                    fi++;
                }
            } else {
                json::skip(r);
                if r.error.len > 0 { ok = false; }
            }
            if !ok { break; }
            let sep = json::peek(r);
            if sep == ',' { r.pos++; continue; }
            if sep == '}' { r.pos++; break; }
            json::fail(r, "expected ',' or '}'");
            ok = false;
            break;
        }
    }
    if !ok {
        if r.error.len > 0 { json_set_reader_error(r, st); }
        json_struct_exit(st, field_count, key_mark, node_mark);
        return false;
    }
    if r.error.len > 0 {
        json_set_reader_error(r, st);
        json_struct_exit(st, field_count, key_mark, node_mark);
        return false;
    }
    var check_i: i64 = 0;
    const for <N, A> in fields<T> {
        const if !has_default<A> {
            if !st.seen[base + check_i] {
                let saved = json_path_push_field(st, N);
                json_set_error(st, "missing required field");
                json_path_pop(st, saved);
                json_struct_exit(st, field_count, key_mark, node_mark);
                return false;
            }
        }
        check_i++;
    }
    json_struct_exit(st, field_count, key_mark, node_mark);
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
    if st.measure_only {
        var max_v: i64 = 8;
        const for <N, V> in variants<E> {
            var payload_m = V { .. };
            let before = st.alloc_bytes;
            let _ = json_read_struct(r, payload_m, st);
            let v_sz = st.alloc_bytes - before;
            st.alloc_bytes = before;
            if v_sz > max_v { max_v = v_sz; }
        }
        st.alloc_bytes += max_v + 8;
        return true;
    }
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
        r.pos++;
        var found = false;
        var ok = true;
        var count: i64 = 0;
        if json::peek(r) == '}' {
            r.pos++;
        } else {
            loop {
                if json::peek(r) != '"' {
                    json::fail(r, "expected a key");
                    ok = false;
                    break;
                }
                var matched_vi: i64 = -1;
                {
                    st.key_scratch.clear();
                    let tag = json::read_string(r, st.key_scratch);
                    if r.error.len > 0 {
                        ok = false;
                    } else {
                        var vi: i64 = 0;
                        const for <N, V> in variants<E> {
                            if matched_vi < 0 && tag == N {
                                matched_vi = vi;
                            }
                            vi++;
                        }
                    }
                }
                if !ok { break; }
                if json::peek(r) != ':' {
                    json::fail(r, "expected ':'");
                    ok = false;
                    break;
                }
                r.pos++;
                count++;
                if count > 1 {
                    json_set_error(st, "expected single-key object for enum");
                    ok = false;
                    break;
                }
                if matched_vi < 0 {
                    json_set_error(st, "unknown enum variant");
                    ok = false;
                    break;
                }
                found = true;
                var vi: i64 = 0;
                const for <N, V> in variants<E> {
                    if vi == matched_vi {
                        let saved = json_path_push_field(st, N);
                        var payload = V { .. };
                        if !json_read_struct(r, payload, st) { ok = false; }
                        else { out = payload; }
                        json_path_pop(st, saved);
                    }
                    vi++;
                }
                if !ok { break; }
                let sep = json::peek(r);
                if sep == ',' { r.pos++; continue; }
                if sep == '}' { r.pos++; break; }
                json::fail(r, "expected ',' or '}'");
                ok = false;
                break;
            }
        }
        if !ok {
            if r.error.len > 0 { json_set_reader_error(r, st); }
            return false;
        }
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

// Top-level deserializers returning HTTP status (200 OK, 422 schema/budget error, 500 internal error).
fn json_from_bytes_status<T>(data: const u8[:], max_alloc_bytes: i64, out: T&, err_out: u8[>..]&) -> i64 {
    err_out.clear();
    var r = json::reader(data);
    var st = JsonReadState { max_alloc_bytes: max_alloc_bytes, .. };
    if !json_read(r, out, st) {
        if st.err.len > 0 {
            err_out.append(st.err[..]);
        } else {
            err_out.append(json::message(r)[..]);
        }
        if st.internal_error { return STATUS_INTERNAL_SERVER_ERROR; }
        return STATUS_UNPROCESSABLE_ENTITY;
    }
    if !json::finish(r) {
        err_out.append(json::message(r)[..]);
        return STATUS_UNPROCESSABLE_ENTITY;
    }
    return STATUS_OK;
}

// Convenience top-level deserializers from JSON bytes (`const u8[:]`).
fn json_from_bytes_limited<T>(data: const u8[:], max_alloc_bytes: i64, out: T&, err_out: u8[>..]&) -> bool {
    return json_from_bytes_status(data, max_alloc_bytes, out, err_out) == STATUS_OK;
}

fn json_from_bytes<T>(data: const u8[:], out: T&, err_out: u8[>..]&) -> bool {
    return json_from_bytes_limited(data, json_default_alloc_limit(data.len), out, err_out);
}

fn json_enum_from_bytes_status<E>(data: const u8[:], max_alloc_bytes: i64, out: E&, err_out: u8[>..]&) -> i64 {
    err_out.clear();
    var r = json::reader(data);
    var st = JsonReadState { max_alloc_bytes: max_alloc_bytes, .. };
    if !json_read_enum(r, out, st) {
        if st.err.len > 0 {
            err_out.append(st.err[..]);
        } else {
            err_out.append(json::message(r)[..]);
        }
        if st.internal_error { return STATUS_INTERNAL_SERVER_ERROR; }
        return STATUS_UNPROCESSABLE_ENTITY;
    }
    if !json::finish(r) {
        err_out.append(json::message(r)[..]);
        return STATUS_UNPROCESSABLE_ENTITY;
    }
    return STATUS_OK;
}

fn json_enum_from_bytes_limited<E>(data: const u8[:], max_alloc_bytes: i64, out: E&, err_out: u8[>..]&) -> bool {
    return json_enum_from_bytes_status(data, max_alloc_bytes, out, err_out) == STATUS_OK;
}

fn json_enum_from_bytes<E>(data: const u8[:], out: E&, err_out: u8[>..]&) -> bool {
    return json_enum_from_bytes_limited(data, json_default_alloc_limit(data.len), out, err_out);
}
