# Sagada Roadmap

Completed phases (Phases 0–10) are tracked in [PHASES.MD](PHASES.MD). This document tracks the next-stage architecture and ergonomics milestones in execution order.

---

## Execution Order

1. **Tier 1 — Shrink C Surface: Leaf Codecs & Hand-Rolled Crypto** — **DONE** (`~1,700` lines C removed)
2. **Tier 2 — Shrink C Surface: HTTP/1.1 Parsing, Formatting & Middleware** — **DONE** (`~1,420` lines C removed)
3. **Typed JSON Serialization & Deserialization** (`json_write<T>`, `json_read<T>`, `extract_json<T>`, `json_response`) — **DONE**
4. **Axum-Style Handler, Extractor, Response & Middleware Ergonomics** (`ergonomics.goose`) — **DONE**
5. **Tier 3 — Deep Protocol Engines (Evaluate Post-Benchmark)** (HTTP/2, HTTP/3, QUIC framing) — **Deferred**

---

## 1. Architecture: Shrinking the C Surface

### Baseline vs Current Surface
- **Baseline:** `12,782` lines of C (`11,819` in `src/*.c`, `963` in `include/sagada.h` + `src/sagada_internal.h`) vs `~6,430` lines of Goose (`*.goose`).
- **Current (after Tier 1 + Tier 2 + Typed JSON + Ergonomics):** `~10,500` lines of C (`9,595` in `src/*.c`, `906` in headers — including security hardening & KMP multipart pre-scan, with `~5,800` lines in deferred Tier 3/4 `sagada_h2.c`, `sagada_h3.c`, `sagada_quic.c`, `sagada_tls.c`) vs `13,627` lines of Goose (`*.goose`).
- **Real Goose constraint:** `root struct` can own multiple `u8[>..]` growable buffers as a local variable, but cannot live inside `baguio`'s `slot_pool<T>`, cannot be sent over `qput`/`qpoll`, and cannot persist across `coro fn` yields. `thread_fn` workers also cannot share mutable Goose structs or cross-thread locks/atomics directly.
- **Unlock:** Separate *cross-yield / cross-thread storage* (tiny generic C handles like `sagada_bufbag_*`, plus OpenSSL and rwlocked stores) from *untrusted-input protocol parsing & formatting* (pure, bounds-checked Goose operating on `const u8[:]` / `u8[>..]&`).

### Tier 1 — Leaf Codecs & Hand-Rolled Crypto (Completed)
- [x] **Generic cross-yield byte buffer handle (`sagada_bufbag_*`)**: Reusable C primitive in `src/sagada_state.c` (`create`/`destroy`/`append`/`set`/`read`/`read_range`/`peek_byte`/`consume`/`clear`/`len`/`get_i64`/`set_i64`) with O(1) read-offset consumption so Goose codecs persist byte buffers across `coro fn` yields without bespoke C decoders or quadratic copies.
- [x] **WebSockets (`src/sagada_ws.c`: 425 → 0 lines C)**:
  - Moved SHA-1/Base64 accept-key derivation, RFC 6455 frame & close encoding, and in-place frame decoding / unmasking / fragment reassembly / close-code & strict UTF-8 validation into pure Goose in `ws.goose`.
  - Deleted `src/sagada_ws.c`.
- [x] **Crypto & Compression (`src/sagada_crypto_gzip.c`: 1,050 → 148 lines C)**:
  - Replaced ~600 lines of hand-rolled C SHA-256, HMAC-SHA256, and ChaCha20-Poly1305 with an OpenSSL `EVP_*` + strict `RAND_bytes` shim (no insecure fallback).
  - Moved Base64URL and signed/encrypted cookie wire formatting to `cookies.goose`.
  - Moved RFC 1950 zlib Deflate, RFC 1951 raw Deflate, and RFC 1952 Gzip compression/decompression into pure Goose in `compression.goose`, with RFC 9110 q-value negotiation and `Vary: Accept-Encoding` executed in `middleware.goose`.
- [x] **Observability (`src/sagada_obs.c`: 472 → 127 lines C)**:
  - Moved W3C `traceparent`/`tracestate` parsing & formatting and RFC 8259 JSON access-log formatting (reusing stdlib `json::format_*`) into `observability.goose`.
  - Kept only the mutex-protected `AccessLogSink` ring buffer and wall-clock/stderr helpers in C.

### Tier 2 — HTTP/1.1 Parsing, State Formatting & Middleware (Completed)
- [x] **HTTP/1.1 Codec & Extractors (`src/sagada_http.c`: 1,663 → ~900 lines C)**:
  - Kept a thin flat `Request`/`Response` field, KV, and parse-once query/form/multipart cache handle for cross-yield state (plus linear-time KMP multipart pre-scan & shared RFC 2046 boundary parser).
  - Moved strict HTTP/1.1 request-line/header/chunked parsers, wire response serializer, URL percent-decoding, Base64, query/form/cookie/multipart parsers, and `parse_i64`/`parse_f64` into pure Goose (`http.goose` / `extract.goose`).
- [x] **State & Metrics Formatting (`src/sagada_state.c`: 786 → ~700 lines C, including `sagada_bufbag_*`)**:
  - Moved Prometheus 0.0.4 text exposition formatting into `observability.goose`.
  - Kept the rwlocked `StateStore` map, lock-free atomic `ServerMetrics` counters/histograms, and `sagada_bufbag_*` in C.
- [x] **Router Middleware Execution (`src/sagada_router.c`: 1,223 → ~950 lines C)**:
  - Moved CORS header evaluation, compression negotiation, body-limit/rate-limit/header/request-id/trace/JSON-log middleware execution into `middleware.goose` (using single-lock `sagada_router_layer_snapshot`) and `Allow` header formatting into `router.goose`.
  - Kept the rwlocked segment radix-trie matcher in C for concurrent worker reads.

### Tier 3 — Deep Protocol Engines (Deferred — Evaluate Post-Benchmark)
- `src/sagada_h2.c`, `src/sagada_h3.c`, and non-crypto QUIC packet/frame/loss logic in `src/sagada_quic.c`.
- Evaluate moving stateless sub-codecs (HPACK/QPACK Huffman & integer codecs, frame/varint parsers) to Goose while benchmarking against the ~98k req/s HTTP/2 baseline before touching stateful multi-stream tables.

### Tier 4 — Keep in C (Irreducible Core: ~1,500–2,000 lines)
- **OpenSSL FFI**: TLS 1.3 BIO/ALPN/SNI (`src/sagada_tls.c`), QUIC TLS 1.3/HKDF/AEAD crypto, OpenSSL `EVP_*` + `RAND_bytes` shim.
- **Cross-thread concurrency & OS primitives**: rwlock/mutex wrappers, `StateStore`, atomic `ServerMetrics`, `AccessLogSink`, `RufhStore` atomic file ops/lock, `sagada_bufbag_*`, and thin cross-yield storage handles.

---

## 2. Typed JSON Serialization & Deserialization (`json_codec.goose`) (Completed)

**Goal:** Bring Axum-level `Json<T>` extractor and `Json(value)` response ergonomics to `sagada`, and establish the compile-time reflection conventions (`const for ... in fields<T>`, `variants<E>`, `has_default`, nullability, nested types, path-qualified errors) that future data layers (such as a Postgres row mapper) can reuse.

### Core Codec API (`json_codec.goose`)
- [x] **`json_write<T>(out: u8[>..]&, val: const T&)` / `json_to_string(val) -> u8[>..]`**: Generic serializer built on Goose stdlib `json::format_*` (Ryu floats, RFC 8259 string escaping, full unsigned 64-bit `u64`).
- [x] **`json_read<T>(r: json::Reader&, out: T&, st: JsonReadState&) -> bool` / `json_from_bytes<T>(data: const u8[:], out: T&, err_out: u8[>..]&) -> bool`** (plus `json_from_bytes_limited<T>`): Generic streaming deserializer built on Goose stdlib `json::Reader` (`each_member`, `each_element`, `skip`).
- [x] **Supported types**:
  - Primitives: `bool`, `i8`/`i16`/`i32`/`i64`, `u8`/`u16`/`u32`/`u64` (with strict integer range checks), `f32`/`f64` (rejecting non-finite `±Inf`/`NaN` overflow).
  - Strings: `u8[>..]`, `u8[>..<]`, `u8[..]` (runtime-bounded — initialize with `= [..N]`), common static-capacity `u8[..N]` (`1..64` plus common sizes up to `16384`), `JsonStr<u8[..K]>` for any arbitrary capacity `K`, and `const u8[:]` on write.
  - Collections: `T[>..]`, `T[>..<]`, fixed-size `T[N]`, common `u8[N]` byte arrays (`1..64`, `96`, `128`, `192`, `256`, `384`, `512`, `768`, `1024`, `2048`, `4096`), and `JsonBytes<u8[N]>` for any arbitrary length `N`. *(Note: unlisted bare `u8[..K]` / `u8[N]` capacities fail at compile time with a diagnostic pointing to `JsonStr<...>` / `JsonBytes<...>` instead of silently serializing as integer arrays.)*
  - Compound types: nested `struct`s, `root struct`s, and externally tagged `enum`s (`"Unit"` / `{"Variant": {...}}`) via `json_write_enum`/`json_read_enum`, inline `JsonEnum<E>`, or 1-line custom `sagada::json_write` / `sagada::json_read` overloads.
  - Explicit nullability via `enum Nullable<T> { Null, Some { value: T } }` (with `nullable_null`, `nullable_some`, `nullable_is_null`, `nullable_is_some`).

### Decoding Semantics
- [x] **Missing fields**: Fields declaring a default (`has_default<A>`) keep their default; missing required fields fail with a missing-field error.
- [x] **Duplicate keys**: Rejected across both known struct fields and unknown object keys (no silent overwrite/merge).
- [x] **Unknown keys**: Skipped cleanly via `json::skip` (forward-compatible by default).
- [x] **Allocation budget**: Tracks decoded element and string footprint (`clamp(input.len * 12, 64 KiB, 16 MiB)` by default) to prevent memory amplification via arrays of large fixed-buffer structs.
- [x] **Path-qualified errors**: Full dotted/indexed paths reported on failure (e.g. `user.zip: missing required field`, `items[1].sku: missing required field`, `theme.Rgb.r: integer out of range for u8`, `["a.b"]` for dotted keys).
- [x] **Field naming**: Exact Goose struct field names (`camelCase`/`snake_case` renaming deferred until needed).

### `sagada` HTTP Integration (`extract.goose` / `response.goose`)
- [x] **`extract_json<T>(ctx, [max_body_bytes,] out, err_out) -> i64`** (and `extract_json_enum<E>`, `extract_json_body`):
  - `415 Unsupported Media Type` for non-JSON `Content-Type` (strictly accepts `application/json` and `application/<subtype>+json` after stripping `;...` parameters)
  - `413 Payload Too Large` when body exceeds `max_body_bytes` (default `JSON_DEFAULT_BODY_LIMIT = 2 MiB`, or route `layer_body_limit`), paired with `json_rejection(413)`
  - `400 Bad Request` for empty or syntactically invalid JSON
  - `422 Unprocessable Entity` for valid JSON failing schema/type/range/duplicate-key/budget/required-field checks (with path-qualified error detail in `err_out`, paired with `json_rejection(rc, err[..])`)
- [x] **`json_response(val)` / `json_response(code, val)`** (and `json_response_enum`): Serialize directly into a `Response` with `Content-Type: application/json`.
- [x] **Test coverage (`test/test_typed_json.goose`)**: Unit round-trips, defaults, unknown keys, duplicate keys, `Nullable<T>`, enums, float/int range, byte arrays, allocation-budget DoS, capacity/length/path errors, and HTTP `201`/`415`/`413`/`400`/`422` integration tests.

---

## 3. Axum-Style Ergonomics (`ergonomics.goose`, `response.goose`, `server.goose`, `router.goose`) (Completed)

**Goal:** Eliminate integer route/middleware IDs, manual dispatch switches, repetitive extraction error boilerplate, stringly-typed state, and per-transport server proliferation using Goose's compile-time `variants<E>`, `fields<T>`, overloaded case functions, and `return ... from` non-local returns.

- [x] **1. Per-handler route enums (`route<E>`, `get<E>`/…, `fallback<E>`, `method_not_allowed<E>`, `dispatch_routes<E>`, `run_routes*<E>`)**:
  - Define an enum of routes (`enum Api { CreateTodo, GetTodo { id: i64 }, ... }`) and one `fn sagada::handle(r: Api.Variant, ctx: sagada::Context)` per variant (or pass a custom handler overload set `H` via `run_routes<E, H>`).
  - Compile-time exhaustiveness via `const for <N, V> in variants<E>` (missing a variant handler is a compile error; unknown variant names fail fast on startup).
- [x] **2. Typed path parameters (`fill_path_params<V>`)**:
  - Route enum variant fields are automatically parsed from `:param` / `*param` captures (supporting all integer/float/bool types, strings, `u8[..N]`, defaults, and `Nullable<T>`), returning `400 Bad Request` JSON on missing or invalid values.
- [x] **3. Typed query and form structs (`extract_query<T>`, `extract_form<T>`, `query<T>`, `form<T>`)**:
  - Reuses the reflection rules of `json_codec`: defaults, required fields, `Nullable<T>`, repeated-key arrays (`U[>..]`), strict integer/float range checks, and `400`/`413`/`415`/`422` rejections.
- [x] **4. Short-circuiting extractors & rejections (`json<T>`, `json_enum<E>`, `query<T>`, `form<T>`, `reject`)**:
  - Powered by Goose's `return ... from dispatch_routes_trap` in sync handlers (async `coro fn` handlers continue to use non-throwing `extract_json` / `extract_query` / `extract_form`).
- [x] **5. Extensible `IntoResponse` (`into_response`, `StatusBody<T>`, `reply`, `created`)**:
  - Each route variant handler can return a different type (`Response`, `const u8[:]`, `u8[>..]`, `i64` status code, `StatusBody<T>`, or any JSON-serializable `T`), and users can extend it via `fn sagada::into_response(v: MyType) -> sagada::Response`.
- [x] **6. Typed shared state & per-request extensions (`state_put<T>` / `state_get_typed<T>`, `ext_put<T>` / `ext_get_typed<T>`)**:
  - Verified binary serialization via Goose's `to_bytes`/`from_bytes<T[>..]>` for fixed structs/enums/primitives, plus `*_put_json` / `*_get_json` for dynamic `root struct`s.
- [x] **7. Enum-based middleware layers (`layer_mw<Mw>`, `route_layer_mw<Mw>`, `sagada::before`, `sagada::after`, `run_routes_mw<E, Mw>`)**:
  - Middleware variants carry typed config serialized directly into router layer storage (cloned cleanly across `nest`/`merge`), with default pass-through `before`/`after` overloads so each variant only implements the hook(s) it needs.
- [x] **8. Unified transport `BindSpec`, chainable UFCS builders & router/string cleanups**:
  - `BindSpec` (`bind_tcp`, `bind_unix`, `bind_h2c`, `bind_tls`, `bind_h3`) with overloaded `start` / `serve`.
  - Chainable UFCS response builders: `.status()`, `.header()`, `.add_header()`, `.cookie()`, `.body()`, `.close()`.
  - `nest_owned` / `merge_owned` (auto-destroying sub-routers), `u8[>..]` rvalue overloads across response/state/extract/router APIs, and `oneshot_routes*` / `test_routes_*` test helpers.
- [x] **9. Updated examples & comprehensive test suite**:
  - [`test/test_ergonomics.goose`](test/test_ergonomics.goose) (18th suite in `test/run_tests.sh`) covering all 9 areas end-to-end.
  - Updated [`examples/rest_api.goose`](examples/rest_api.goose), [`examples/hello_world.goose`](examples/hello_world.goose), [`examples/observability_server.goose`](examples/observability_server.goose), [`examples/webtransport_server.goose`](examples/webtransport_server.goose), and [`examples/http_bench.goose`](examples/http_bench.goose).
