# Sagada Roadmap

Completed phases (Phases 0–10) are tracked in [PHASES.MD](PHASES.MD). This document tracks the next-stage architecture and ergonomics milestones in execution order.

---

## Execution Order

1. **Tier 1 — Shrink C Surface: Leaf Codecs & Hand-Rolled Crypto** — **DONE** (`~1,700` lines C removed)
2. **Tier 2 — Shrink C Surface: HTTP/1.1 Parsing, Formatting & Middleware** — **DONE** (`~1,420` lines C removed)
3. **Typed JSON Serialization & Deserialization** (`json_write<T>`, `json_read<T>`, `extract_json<T>`, `json_response`) — **DONE**
4. **Tier 3 — Deep Protocol Engines (Evaluate Post-Benchmark)** (HTTP/2, HTTP/3, QUIC framing) — **Deferred**

---

## 1. Architecture: Shrinking the C Surface

### Baseline vs Current Surface
- **Baseline:** `12,782` lines of C (`11,819` in `src/*.c`, `963` in `include/sagada.h` + `src/sagada_internal.h`) vs `~6,430` lines of Goose (`*.goose`).
- **After Tier 1 + Tier 2 + Typed JSON:** `9,661` lines of C (`8,792` in `src/*.c`, `869` in headers — **-3,121 lines C / -24.4%**, with `5,806` of the remaining C lines in deferred Tier 3/4 `sagada_h2.c`, `sagada_h3.c`, `sagada_quic.c`, `sagada_tls.c`) vs `9,990` lines of Goose (`*.goose`, now exceeding C).
- **Real Goose constraint:** `root struct` can own multiple `u8[>..]` growable buffers as a local variable, but cannot live inside `baguio`'s `slot_pool<T>`, cannot be sent over `qput`/`qpoll`, and cannot persist across `coro fn` yields. `thread_fn` workers also cannot share mutable Goose structs or cross-thread locks/atomics directly.
- **Unlock:** Separate *cross-yield / cross-thread storage* (tiny generic C handles like `sagada_bufbag_*`, plus OpenSSL and rwlocked stores) from *untrusted-input protocol parsing & formatting* (pure, bounds-checked Goose operating on `const u8[:]` / `u8[>..]&`).

### Tier 1 — Leaf Codecs & Hand-Rolled Crypto (Completed)
- [x] **Generic cross-yield byte buffer handle (`sagada_bufbag_*`)**: Reusable C primitive in `src/sagada_state.c` (`create`/`destroy`/`append`/`consume`/`clear`/`slice`/`len`) so Goose codecs persist byte buffers across `coro fn` yields without bespoke C decoders.
- [x] **WebSockets (`src/sagada_ws.c`: 425 → 0 lines C)**:
  - Moved SHA-1/Base64 accept-key derivation, RFC 6455 frame & close encoding, and frame decoding / unmasking / fragment reassembly into pure Goose in `ws.goose`.
  - Deleted `src/sagada_ws.c`.
- [x] **Crypto & Compression (`src/sagada_crypto_gzip.c`: 1,050 → 148 lines C)**:
  - Replaced ~600 lines of hand-rolled C SHA-256, HMAC-SHA256, and ChaCha20-Poly1305 with an OpenSSL `EVP_*` + `RAND_bytes` shim.
  - Moved Base64URL and signed/encrypted cookie wire formatting to `cookies.goose`.
  - Moved RFC 1951 Deflate + RFC 1952 Gzip compression/decompression into pure Goose in `compression.goose`, with response compression executed in `middleware.goose`.
- [x] **Observability (`src/sagada_obs.c`: 472 → 127 lines C)**:
  - Moved W3C `traceparent`/`tracestate` parsing & formatting and RFC 8259 JSON access-log formatting (reusing stdlib `json::format_*`) into `observability.goose`.
  - Kept only the mutex-protected `AccessLogSink` ring buffer and wall-clock/stderr helpers in C.

### Tier 2 — HTTP/1.1 Parsing, State Formatting & Middleware (Completed)
- [x] **HTTP/1.1 Codec & Extractors (`src/sagada_http.c`: 1,663 → 662 lines C)**:
  - Kept a thin flat `Request`/`Response` field & KV storage handle for cross-yield state.
  - Moved HTTP/1.1 request-line/header/chunked parsers, wire response serializer, URL percent-decoding, Base64, query/form/cookie/multipart parsers, and `parse_i64`/`parse_f64` into pure Goose (`http.goose` / `extract.goose`).
- [x] **State & Metrics Formatting (`src/sagada_state.c`: 786 → 650 lines C, including +100 lines for `sagada_bufbag_*`)**:
  - Moved Prometheus 0.0.4 text exposition formatting into `observability.goose`.
  - Kept the rwlocked `StateStore` map, lock-free atomic `ServerMetrics` counters/histograms, and `sagada_bufbag_*` in C.
- [x] **Router Middleware Execution (`src/sagada_router.c`: 1,223 → 904 lines C)**:
  - Moved CORS header evaluation, compression negotiation, body-limit/rate-limit/header/request-id/trace/JSON-log middleware execution into `middleware.goose` and `Allow` header formatting into `router.goose`.
  - Kept the rwlocked segment radix-trie matcher in C for concurrent worker reads.

### Tier 3 — Deep Protocol Engines (Deferred — Evaluate Post-Benchmark)
- `src/sagada_h2.c` (1,439 lines), `src/sagada_h3.c` (1,853 lines), and non-crypto QUIC packet/frame/loss logic in `src/sagada_quic.c` (~1,400 of 1,993 lines).
- Evaluate moving stateless sub-codecs (HPACK/QPACK Huffman & integer codecs, frame/varint parsers) to Goose while benchmarking against the ~98k req/s HTTP/2 baseline before touching stateful multi-stream tables.

### Tier 4 — Keep in C (Irreducible Core: ~1,500–2,000 lines)
- **OpenSSL FFI**: TLS 1.3 BIO/ALPN/SNI (`src/sagada_tls.c`), QUIC TLS 1.3/HKDF/AEAD crypto, OpenSSL `EVP_*` + `RAND_bytes` shim.
- **Cross-thread concurrency & OS primitives**: rwlock/mutex wrappers, `StateStore`, atomic `ServerMetrics`, `AccessLogSink`, `RufhStore` atomic file ops/lock, `sagada_bufbag_*`, and thin cross-yield storage handles.

---

## 2. Typed JSON Serialization & Deserialization (`json_codec.goose`) (Completed)

**Goal:** Bring Axum-level `Json<T>` extractor and `Json(value)` response ergonomics to `sagada`, and establish the compile-time reflection conventions (`const for ... in fields<T>`, `variants<E>`, `has_default`, nullability, nested types, path-qualified errors) that future data layers (such as a Postgres row mapper) can reuse.

### Core Codec API (`json_codec.goose`)
- [x] **`json_write<T>(out: u8[>..]&, val: const T&)` / `json_to_string(val) -> u8[>..]`**: Generic serializer built on Goose stdlib `json::format_*` (Ryu floats, RFC 8259 string escaping, full unsigned 64-bit `u64`).
- [x] **`json_read<T>(r: json::Reader&, out: T&, st: JsonReadState&) -> bool` / `json_from_bytes<T>(data: const u8[:], out: T&, err_out: u8[>..]&) -> bool`**: Generic streaming deserializer built on Goose stdlib `json::Reader` (`each_member`, `each_element`, `skip`).
- [x] **Supported types**:
  - Primitives: `bool`, `i8`/`i16`/`i32`/`i64`, `u8`/`u16`/`u32`/`u64` (with strict range checks), `f32`/`f64`.
  - Strings: `u8[>..]`, `u8[>..<]`, `u8[..]`, common static-capacity `u8[..N]` (`4..4096`) with capacity checks, and `const u8[:]` / `u8[:]` on write.
  - Collections: `T[>..]`, `T[>..<]`, and fixed-size `T[N]` (with exact length validation).
  - Compound types: nested `struct`s, `root struct`s, and externally tagged `enum`s (`"Unit"` / `{"Variant": {...}}`) via `json_write_enum`/`json_read_enum`, inline `JsonEnum<E>`, or 1-line custom `sagada::json_write` / `sagada::json_read` overloads.
  - Explicit nullability via `enum Nullable<T> { Null, Some { value: T } }` (with `nullable_null`, `nullable_some`, `nullable_is_null`, `nullable_is_some`).

### Decoding Semantics
- [x] **Missing fields**: Fields declaring a default (`has_default<A>`) keep their default; missing required fields fail with a missing-field error.
- [x] **Unknown keys**: Skipped cleanly via `json::skip` (forward-compatible by default).
- [x] **Path-qualified errors**: Full dotted/indexed paths reported on failure (e.g. `user.zip: missing required field`, `items[1].sku: missing required field`, `theme.Rgb.r: integer out of range for u8`).
- [x] **Field naming**: Exact Goose struct field names (`camelCase`/`snake_case` renaming deferred until needed).

### `sagada` HTTP Integration (`extract.goose` / `response.goose`)
- [x] **`extract_json<T>(ctx, out, err_out) -> i64`** (and `extract_json_enum<E>`):
  - `415 Unsupported Media Type` for non-JSON `Content-Type` (accepts `application/json` and `+json`)
  - `413 Payload Too Large` when body exceeds route `layer_body_limit`
  - `400 Bad Request` for empty or syntactically invalid JSON
  - `422 Unprocessable Entity` for valid JSON failing schema/type/range/required-field checks (with path-qualified error detail in `err_out`, paired with `json_rejection(rc, err[..])`)
- [x] **`json_response(val)` / `json_response(code, val)`** (and `json_response_enum`): Serialize directly into a `Response` with `Content-Type: application/json`.
- [x] **Test coverage (`test/test_typed_json.goose`)**: Unit round-trips, defaults, unknown keys, `Nullable<T>`, enums, range/capacity/length/path errors, and HTTP `201`/`415`/`413`/`400`/`422` integration tests.

### Packaging Path
- Implemented and verified in `sagada` (`json_codec.goose`); ready to consider upstreaming the core codec to the Goose standard library once idioms stabilize.
