# sagada — Phased Roadmap to Axum & Modern HTTP Parity

This document tracks the phased engineering roadmap for **`sagada`** — an Axum-inspired ergonomic async web framework for **The Goose Programming Language**, built directly on top of [`baguio`](../baguio) as its Tokio-style work-stealing async runtime.

All async scheduling, TCP/UDP/Unix networking, buffered I/O, timers, cancellation, semaphores, OS signals, and async filesystem operations delegate to `baguio`, while `sagada` provides a zero-warning, zero-dependency C11 protocol, routing, state, crypto, compression, WebSocket, and RUFH engine (compiled automatically via [`sagada.build`](sagada.build)) paired with idiomatic Goose APIs.

---

## Progress Tracker

| Phase | Scope | Status | Verification |
|---|---|---|---|
| **Phase 0** | Package scaffold (`sagada.build`, `sagada.goose`, `include/sagada.h`, `src/sagada_internal.h`) & `baguio` dependency wiring | **Complete** | Zero-warning C11 build via `goose build`; cross-platform POSIX/Win32 lock & alias-safe buffer primitives |
| **Phase 1** | HTTP/1.1 protocol engine, Request/Response wire codecs & segment radix-tree Router | **Complete** | 2/2 core suites (`test_http_parser`: incremental head, chunked, 100-continue, limits, HEAD stripping; `test_router`: static > `:param`/`{param}` > `*wild`/`{*wild}`, `nest`, `merge`, `405+Allow`, `HEAD`, `fallback`) |
| **Phase 2** | Extractors, ergonomic Responses, thread-safe `StateStore`, `RateLimiter` & `ServerMetrics` | **Complete** | 3/3 suites (`test_extractors`: Path, Query, Header, Bearer/Basic auth, Cookie, Body, Json + stdlib `json::parse` + 415/400/422 rejections, Form, Multipart, Extensions, StateStore) |
| **Phase 3** | Tower-style onion Middleware & built-in HTTP layers (`layer` vs `route_layer`) | **Complete** | 4/4 suites (`test_middleware`: outer-to-inner ordering, `RequestId`, `Trace`, `CORS` + preflight, `BodyLimit`, `Timeout`, `ConcurrencyLimit`, `RateLimit`, `SetResponseHeader`, `NormalizePath`, custom short-circuiting) |
| **Phase 4** | Multi-core HTTP/1.1 Server (`baguio::CoroRuntime`), sync & async `coro fn` handlers, timeout racing & graceful shutdown | **Complete** | 6/6 suites (`test_server_http`: 8 concurrent clients × 5 keep-alive/chunked/100-continue/413 reqs on 4 workers = 40 reqs; `test_async_handlers`: async sleep, `route_layer_timeout_ms` → `504`, live SSE) |
| **Phase 5** | Real-Time Streaming: RFC 6455 WebSockets & Server-Sent Events (SSE) | **Complete** | 7/7 suites (`test_websocket`: RFC 6455 §4.2.2 test vector, 101 upgrade, masked Text/Binary echo, fragmented continuation reassembly, Ping/Pong, Close handshake; `examples/websocket_chat.goose`) |
| **Phase 6** | Static File Serving (`ServeDir`/`ServeFile`), ETag/304, Range/206/416, async `baguio::fs`, TestClient, Sanitizer Audit & Benchmarks | **Complete** | 9/9 suites (`test_static_files`: sync + live async `baguio::fs_read`; `test_bench_soak`: 3,200 reqs in 16–23 ms; 4/4 examples; **258k–363k req/s** plaintext & **289k–322k req/s** JSON+layers on 4 workers) |
| **Phase 7** | Chunked Streaming Bodies, **RUFH Resumable Uploads** (`draft-ietf-httpbis-resumable-upload`), Compression (`gzip`/`deflate`), Signed & Encrypted Cookie Jar (HMAC-SHA256 / ChaCha20-Poly1305) & Unix Domain Socket Server | **Complete** | 11/11 suites (`test_rufh_uploads`: live wire `104` + `201`, disconnect/resume `HEAD`+`PATCH`, `409`/`413`/`415`/`DELETE`, atomic disk `.part`→`.done`, TTL sweep; `test_phase7_features`: live `ChunkStream`, `layer_compression` gzip/deflate, signed & AEAD CookieJar + key rotation, live `start_unix_server` keep-alive over `baguio::UnixListener`; `test/run_sanitizers.sh` strict C11 + UBSan across all 6 C engines) |
| **Phase 8** | TLS 1.3 (ALPN `h2`/`http/1.1`, SNI, hot-reload) & HTTP/2 (RFC 9113 + HPACK RFC 7541) | **Complete** | 13/13 suites (`test_http2`: HPACK static/dynamic/Huffman, live `h2c` 5-stream mux + PING + RST_STREAM, 100B→512B `WINDOW_UPDATE` backpressure, HTTP/2 RUFH `104` interim + `201`/`HEAD`/`PATCH`; `test_tls`: TLS 1.3 + ALPN `http/1.1` & `h2` on same port, real CA verify, zero-downtime `tls_reload()`; `run_sanitizers.sh` strict C11 + UBSan across all 8 C engines + RFC 7541 App. C.4 vectors) |
| **Phase 9** | **HTTP/3** (RFC 9114 + QUIC RFC 9000 + QPACK RFC 9204 over `baguio::UdpSocket`) & **WebTransport** (`draft-ietf-webtrans-http3` + RFC 9221/9297 datagrams) | **Complete** | 15/15 suites (`test_http3`: RFC 9001 A.1, QPACK static+dynamic+post-base+Huffman, `layer_alt_svc`, live UDP QUIC v1 TLS 1.3 handshake, 4-way H3 mux + Tower middleware, H3 RUFH `104` interim + `201`/`HEAD`/`PATCH`, simulated drop + PTO retx, live UDP Connection Migration; `test_webtransport`: Extended `CONNECT` accept/`403` reject, bi/uni streams, RFC 9297 datagram burst, `DRAIN`/`CLOSE` capsules; `examples/webtransport_server.goose`; `run_sanitizers.sh` strict C11 + UBSan across all 10 C engines) |
| **Phase 10** | Production Observability (Prometheus `/metrics`, W3C `traceparent`/`tracestate`, structured JSON logs) & cross-platform Linux/macOS/Windows CI | **Complete** | 16/16 suites (`test_observability`: live `/metrics` Prometheus 0.0.4 combining `ServerMetrics` + `baguio::Metrics`/`WorkerMetrics`/`PollHistogram`/RSS, W3C `traceparent`/`tracestate` propagation, `json::parse`-verified RFC 8259 JSON access logs & `AccessLogSink`; `examples/observability_server.goose`; `.github/workflows/ci.yml` Linux/macOS/Windows matrix; `run_sanitizers.sh` strict C11 + UBSan across all 11 C engines) |

---

## Phase Dependency Overview

```
Phase 0 (Package Scaffold, baguio Wiring & C11 Primitives)               [COMPLETE]
   └──► Phase 1 (HTTP/1.1 Parser/Serializer & Radix-Tree Router)         [COMPLETE]
           └──► Phase 2 (Extractors, Responses, StateStore & Metrics)    [COMPLETE]
                   └──► Phase 3 (Tower Onion Middleware & 10 Layers)     [COMPLETE]
                           └──► Phase 4 (Multi-Core Sync/Async Server)   [COMPLETE]
                                   ├──► Phase 5 (WebSockets & SSE)       [COMPLETE]
                                   ├──► Phase 6 (Static/FS, Audit, Bench)[COMPLETE]
                                   ├──► Phase 7 (Streaming, RUFH, Gzip,  [COMPLETE]
                                   │             CookieJar, Unix Sockets)
                                   │       └──► Phase 8 (TLS 1.3 & HTTP/2)           [COMPLETE]
                                   │               └──► Phase 9 (HTTP/3 & WebTransport) [COMPLETE]
                                   │                       └──► Phase 10 (Observability & Cross-OS CI) [COMPLETE]
```

---

## Phase 0: Package Scaffold & C11 Foundation — Complete

**Goal:** Establish the `sagada` Goose package layout, automatic C11 sidecar build, and `baguio` integration with zero raw sockets or threads inside `sagada`.

- [x] [`sagada.build`](sagada.build): Package build sidecar compiling all 6 C11 engine sources with `-std=c11 -O2` (`pthread` on Linux/macOS, `ws2_32` on Windows).
- [x] [`sagada.goose`](sagada.goose): Package entry importing `baguio from "../baguio"` and re-exporting all Goose modules.
- [x] [`include/sagada.h`](include/sagada.h): Stable C11 FFI header aligned with Goose `const u8[:]` slice and `gs_rref` buffer-builder ABI.
- [x] [`src/sagada_internal.h`](src/sagada_internal.h): Cross-platform `sg_rwlock_t` / `sg_mutex_t` (POSIX `pthread` & Win32 `SRWLOCK`/`CRITICAL_SECTION`), alias-safe growable `sg_buf_t` (`memmove`), KV store, and ASCII/URL utilities.

---

## Phase 1: HTTP/1.1 Protocol Engine & Radix-Tree Router — Complete

**Parity Target:** `http::Request`/`Response`, `hyper` HTTP/1.1 parsing & serialization, and `axum::Router` / `matchit` radix-tree routing.

### 1.1 HTTP/1.1 Codec ([`src/sagada_http.c`](src/sagada_http.c), [`http.goose`](http.goose))
- [x] Full HTTP/1.1 head parser (`sagada_req_parse_head`) and incremental line-by-line accumulator (`sagada_req_feed_head_line`) paired with `baguio::BufReader`.
- [x] Enforced protocol limits (`max_headers`, `max_header_bytes` → `431`, `max_uri_bytes` → `414`, `max_body_bytes` → `413`).
- [x] Incremental `Transfer-Encoding: chunked` state-machine decoder (`sagada_req_feed_chunked`) supporting arbitrary byte boundaries.
- [x] `Expect: 100-continue` detection and `Keep-Alive` / `Connection: close` semantics for HTTP/1.0 and HTTP/1.1.
- [x] Wire serializer (`sagada_resp_serialize`) with automatic `Content-Length`, `Connection`, multi-value headers, `104 Upload Resumption Supported`, and `HEAD` body stripping.

### 1.2 Segment Radix-Tree Router ([`src/sagada_router.c`](src/sagada_router.c), [`router.goose`](router.goose))
- [x] Segment radix tree with deterministic backtracking priority: static > `:param` / `{param}` > `*wild` / `{*wild}`.
- [x] HTTP verb helpers: `get`, `post`, `put`, `patch`, `delete`, `head`, `options`, `any`, `route`.
- [x] Composition: `nest(app, prefix, sub)`, `merge(app, other)`, `fallback(app, hid)`, `method_not_allowed(app, hid)`.
- [x] Automatic `405 Method Not Allowed` with RFC-compliant `Allow` header and automatic `HEAD` fallback to `GET` handlers.
- [x] `rwlock`-protected concurrent route matching safe across all `baguio` worker threads.

### Verification
- [x] [`test/test_http_parser.goose`](test/test_http_parser.goose) — PASS
- [x] [`test/test_router.goose`](test/test_router.goose) — PASS

---

## Phase 2: Extractors, Responses & Thread-Safe Shared State — Complete

**Parity Target:** `axum::extract::*`, `axum::response::IntoResponse`, and `axum::extract::State<Arc<T>>`.

### 2.1 Extractors ([`extract.goose`](extract.goose))
- [x] Path extractors (`path_param`, `path_param_i64`, `matched_path`).
- [x] Lazy URL-decoded Query extractors (`query_param`, `query_param_i64`, `query_count_for`, `query_param_at`).
- [x] Header & Auth extractors (`header`, `header_count_for`, `header_at`, `bearer_token`, `basic_auth` with Base64 decode).
- [x] Cookie extractor (`cookie`) & URL-encoded Form extractor (`form_field`).
- [x] `multipart/form-data` extractor (`multipart_count`, `multipart_name`, `multipart_filename`, `multipart_content_type`, `multipart_data`).
- [x] JSON extractor (`extract_json_body` + stdlib `json::parse` + `json_rejection` producing Axum-parity `415`/`400`/`422`).
- [x] Per-request `Extensions` (`ext_set`, `ext_get`, `ext_set_i64`, `ext_get_i64`) for middleware-to-handler data passing.

### 2.2 Responses ([`response.goose`](response.goose))
- [x] `text`, `html`, `json_raw`, `bytes`, `status`, `no_content`, `error_json`, `bad_request`, `unauthorized`, `forbidden`, `not_found`, `conflict`, `payload_too_large`, `unsupported_media_type`, `unprocessable`, `too_many_requests`, `internal_error`, `gateway_timeout`.
- [x] Redirects: `redirect_to` (`303`), `redirect_found` (`302`), `redirect_temporary` (`307`), `redirect_permanent` (`308`).
- [x] Fluent mutators: `with_status`, `with_header`, `append_header`, `with_body`, `with_close`, `set_cookie` (with `Path`, `Max-Age`, `HttpOnly`, `Secure`, `SameSite`).

### 2.3 Shared State, Rate Limiter & Metrics ([`src/sagada_state.c`](src/sagada_state.c), [`state.goose`](state.goose))
- [x] `StateStore`: thread-safe rwlock KV map (`state_set`/`state_get`/`state_remove`/`state_contains`/`state_keys`), atomic `i64` counters (`state_incr`/`state_get_i64`), and `u64` handle registry (`state_set_handle`/`state_get_handle`).
- [x] `RateLimiter`: thread-safe token-bucket limiter with monotonic refill and `Retry-After` calculation.
- [x] `ServerMetrics`: lock-free atomic counters (`total_requests`, `active_conns`, `total_conns`, `status_2xx/3xx/4xx/5xx`, `bytes_in/out`, `ws_upgrades`, `sse_streams`, `timeouts`, `rate_limited`).

### Verification
- [x] [`test/test_extractors.goose`](test/test_extractors.goose) — PASS

---

## Phase 3: Tower-Style Onion Middleware & Built-In Layers — Complete

**Parity Target:** `tower::Layer`, `tower_http::*`, `Router::layer` vs `Router::route_layer`.

- [x] Exact outer-to-inner BEFORE and inner-to-outer AFTER onion execution ([`middleware.goose`](middleware.goose)), with clean short-circuiting so only entered layers unwind on AFTER.
- [x] Built-in layers (both global `layer_*` and per-route `route_layer_*`):
  - [x] `RequestId` (`x-request-id` propagate or generate)
  - [x] `Trace` (request method, path, status, latency µs)
  - [x] `CORS` (`layer_cors_permissive` & configurable `layer_cors` with automatic `OPTIONS` preflight handling)
  - [x] `BodyLimit` (`413 Payload Too Large`, enforced pre-read via `Content-Length` and streaming during chunked reads)
  - [x] `Timeout` (`504 Gateway Timeout`, enforced in async `coro fn` server via `baguio::Select` / `wait_sleep_until`)
  - [x] `ConcurrencyLimit` (backed by `baguio::Semaphore` async permit acquisition)
  - [x] `RateLimit` (`429 Too Many Requests` + `Retry-After` backed by `RateLimiter`)
  - [x] `SetResponseHeader` (`layer_set_header` & `layer_set_header_if_missing`)
  - [x] `NormalizePath` (trailing slash normalization with alias-safe in-place path rewrite)
  - [x] `Compression` (`layer_compression` / `layer_compression_min_bytes`, Phase 7)
  - [x] Custom user middleware (`layer_middleware` / `route_layer_middleware`)

### Verification
- [x] [`test/test_middleware.goose`](test/test_middleware.goose) — PASS

---

## Phase 4: Multi-Core HTTP/1.1 Server on `baguio` — Complete

**Parity Target:** `axum::serve`, `hyper` HTTP/1.1 keep-alive connection loop, async `coro fn` handlers, graceful shutdown.

- [x] Shared non-blocking `ConnState` state machine ([`server.goose`](server.goose)) on `baguio::CoroRuntime`, `IoReg` (`TcpListener`/`TcpStream` & `UnixListener`/`UnixStream`), `BufReader`/`BufWriter`, `Select`, `Semaphore`, `CancellationToken`, and `TaskTracker`.
- [x] **Sync Server** (`HttpTask`, `run_worker`, `run_worker_with_mw`, `start_server`, `serve`, `serve_with_shutdown`): zero coroutine boilerplate for synchronous handlers.
- [x] **Async Server** (`AsyncHttpTask<C>`, `run_async_worker`, `run_async_worker_with_mw`, `start_async_server`, `serve_async_with_shutdown`): full `coro fn` handler support yielding any `baguio::Wait` with automatic request deadline wrapping (`wrap_wait_with_deadline` aligned to `baguio::now_ns()`).
- [x] Graceful shutdown via `CancellationToken` + `TaskTracker` draining + `baguio::signal_ctrl_c` (`serve`).

### Verification
- [x] [`test/test_server_http.goose`](test/test_server_http.goose) — PASS (40 live requests across 8 concurrent clients on 4 workers: keep-alive, chunked, `Expect: 100-continue`, `413` body limit)
- [x] [`test/test_async_handlers.goose`](test/test_async_handlers.goose) — PASS (async sleep, `route_layer_timeout_ms(40)` → `504`, live SSE)

---

## Phase 5: Real-Time Streaming — WebSockets & SSE — Complete

**Parity Target:** `axum::extract::ws::WebSocketUpgrade` (RFC 6455) and `axum::response::Sse` (WHATWG SSE).

### 5.1 WebSockets ([`src/sagada_ws.c`](src/sagada_ws.c), [`ws.goose`](ws.goose))
- [x] Self-contained RFC 6455 SHA-1 + Base64 `Sec-WebSocket-Accept` handshake validation.
- [x] Non-blocking `ws_begin_upgrade`, `ws_try_next`, `ws_wait_readable`, `ws_try_flush`, `ws_wait_writable`, `ws_payload`, `ws_queue_text/binary/ping/pong/close`, and masked client encoders `ws_encode_client_*`.
- [x] Full client unmasking, 7-bit / 16-bit / 64-bit payload lengths, fragmented continuation frame reassembly, Ping/Pong, and Close code/reason echo.

### 5.2 Server-Sent Events ([`sse.goose`](sse.goose))
- [x] Non-blocking `sse_begin` (`text/event-stream`, `Cache-Control: no-cache`, `X-Accel-Buffering: no`), `sse_queue_event` (multi-line `data:` splitting, `event:`, `id:`, `retry:`), `sse_queue_data`, `sse_queue_comment`, `sse_try_flush`, `sse_wait_writable`.

### Verification
- [x] [`test/test_websocket.goose`](test/test_websocket.goose) — PASS (RFC 6455 §4.2.2 test vector, text, 2-part fragmented text, ping/pong, binary with NUL byte, close handshake)
- [x] [`examples/websocket_chat.goose`](examples/websocket_chat.goose) — PASS

---

## Phase 6: Static Files, TestClient, Sanitizer Audit, Examples & Benchmarks — Complete

**Parity Target:** `tower_http::services::ServeDir` / `ServeFile`, `tower::ServiceExt::oneshot`, production audit & benchmarking.

### 6.1 Static File Serving ([`static_files.goose`](static_files.goose))
- [x] `serve_dir` / `serve_file` with MIME detection (20+ web types), automatic `index.html` resolution, FNV-1a `ETag` + `If-None-Match` (`304 Not Modified`), `Range` (`206 Partial Content` for bounded/suffix/open-ended ranges, `416 Range Not Satisfiable`), and plain + percent-encoded `..` path traversal guard (`403 Forbidden`).
- [x] Non-blocking async file serving (`static_fs_start` + `yield baguio::wait_join(op.join)` + `static_fs_finish`) offloaded to `baguio::Runtime` via `baguio::fs_read`.

### 6.2 Testing Utilities ([`testing.goose`](testing.goose))
- [x] Zero-socket in-memory `oneshot_req`, `test_request`, `test_get`, `test_get_mw`, `test_post`, `test_post_json`.
- [x] Non-blocking flat `HttpClientOp` (`http_client_begin`, `http_client_try_step`, `http_client_wait`, `http_client_destroy`) safe across `coro fn` yield points.

### 6.3 Audits, Examples & Benchmarks
- [x] 4 runnable examples verified: [`hello_world.goose`](examples/hello_world.goose), [`rest_api.goose`](examples/rest_api.goose), [`websocket_chat.goose`](examples/websocket_chat.goose), [`http_bench.goose`](examples/http_bench.goose).
- [x] Measured 4-worker keep-alive throughput (64 clients × 500 reqs = 32,000 reqs): **258k–363k req/s** (`GET /plaintext`) and **289k–322k req/s** (`GET /users/:id` JSON + 2 middleware layers).

---

## Phase 7: Streaming Bodies, RUFH Resumable Uploads, Compression, Cookie Jar & Unix Domain Sockets — Complete

**Parity Target:** `axum::body::Body` chunked streaming, IETF **RUFH** (`draft-ietf-httpbis-resumable-upload`), `tower_http::compression`, `axum_extra::extract::cookie::{SignedCookieJar, PrivateCookieJar}`, and `baguio::UnixListener` serving.

### 7.1 Chunked Streaming Response Bodies ([`stream.goose`](stream.goose))
- [x] Flat copyable `ChunkStream` handle safe across `coro fn` yields: `stream_begin`, `stream_queue_chunk` (hex-framed HTTP/1.1 `Transfer-Encoding: chunked`), `stream_queue_finish` (`0\r\n\r\n`), `stream_try_flush`, `stream_wait_writable`.

### 7.2 RUFH Resumable Uploads ([`src/sagada_rufh.c`](src/sagada_rufh.c), [`rufh.goose`](rufh.goose))
- [x] Thread-safe C11 upload session store (`RufhStore`) with OS CSPRNG 128-bit unguessable upload tokens, memory-backed or disk-backed storage (`.part` → atomic `rename()` `.done`), RFC 8941 Structured Field Boolean parsing (`Upload-Complete: ?0` / `?1`), `Upload-Limit` formatting, and monotonic TTL expiration + sweeping (`rufh_sweep_expired`).
- [x] **Upload Creation** (`POST` via `rufh_handle_create` / `rufh_dispatch`): supports optional interim **`104 Upload Resumption Supported`** (`rufh_queue_104`, `rufh_try_flush_104`, `STATUS_UPLOAD_RESUMPTION_SUPPORTED = 104`) carrying `Location` + `Upload-Limit`, followed by `201 Created`, `Upload-Offset`, `Upload-Complete`, and `max-size` (`413`) / `Upload-Length` (`400`) validation.
- [x] **Offset Discovery** (`HEAD` via `rufh_handle_head`): returns `204 No Content` with `Upload-Offset`, `Upload-Complete`, `Upload-Length`, `Cache-Control: no-store`, or `404 Not Found` if unknown/expired.
- [x] **Upload Appending / Resumption** (`PATCH` via `rufh_handle_patch`): enforces `Content-Type: application/partial-upload` (`415`), validates `Upload-Offset` (`409 Conflict` with current `Upload-Offset` for recovery + concurrent busy lock), returns `204 No Content` while `?0`, and atomically finalizes with `200 OK` on `?1`.
- [x] **Upload Cancellation** (`DELETE` via `rufh_handle_delete`): unlinks partial/done artifacts and returns `204 No Content`.

### 7.3 Compression, Signed/Encrypted Cookie Jar & Unix Domain Sockets
- [x] **Compression** ([`src/sagada_crypto_gzip.c`](src/sagada_crypto_gzip.c), [`compression.goose`](compression.goose), [`router.goose`](router.goose)): self-contained C11 RFC 1951 Deflate (LZ77 hash-chain + fixed Huffman encoder; full stored/fixed/dynamic Huffman decoder) & RFC 1952 GZIP (IEEE CRC-32), wired into `layer_compression` / `layer_compression_min_bytes` / `route_layer_compression*` with `Accept-Encoding` negotiation (including `;q=0`), minimum byte threshold, and `Vary: Accept-Encoding`.
- [x] **Signed & Private Cookie Jar** ([`src/sagada_crypto_gzip.c`](src/sagada_crypto_gzip.c), [`cookies.goose`](cookies.goose)): self-contained FIPS 180-4 SHA-256, RFC 2104 HMAC-SHA256, RFC 8439 ChaCha20-Poly1305 AEAD, RFC 4648 §5 Base64url, constant-time MAC/tag verification, cookie-name AAD binding (preventing cross-cookie transplants), fresh OS CSPRNG 96-bit nonces, and zero-downtime key rotation (`signed_cookie_rotate`, `private_cookie_rotate`).
- [x] **Unix Domain Socket HTTP/1.1 Server** ([`server.goose`](server.goose)): unified `IoReg` connection loop powering `start_unix_server`, `start_async_unix_server`, `serve_unix_with_shutdown`, and `serve_async_unix_with_shutdown` over `baguio::UnixListener`.

### Verification
- [x] [`test/test_rufh_uploads.goose`](test/test_rufh_uploads.goose) — PASS (in-memory & disk `.part`→`.done`, `POST`/`HEAD`/`PATCH`/`DELETE`, `400`/`404`/`409`/`413`/`415`, TTL sweep, live TCP `104 Upload Resumption Supported` + `201 Created` + reconnect/resume)
- [x] [`test/test_phase7_features.goose`](test/test_phase7_features.goose) — PASS (live TCP `ChunkStream`, `layer_compression` gzip/deflate + `;q=0` + small-body skip + CRC-32 corruption rejection, signed & AEAD CookieJar tamper/swap/rotation, live keep-alive HTTP/1.1 over `start_unix_server`)
- [x] [`test/run_tests.sh`](test/run_tests.sh) — **11/11** Goose test suites PASS
- [x] [`test/run_sanitizers.sh`](test/run_sanitizers.sh) & [`test/c_audit.c`](test/c_audit.c) — Zero warnings under strict C11 + zero traps under UBSan across all 6 C11 engine files (HTTP, Router, State, WebSocket, Crypto/GZIP, multi-threaded RUFH)

---

## Phase 8: TLS 1.3 & HTTP/2 — Complete

**Parity Target:** `axum-server` TLS 1.3 (ALPN `h2`, `http/1.1`) and `hyper` HTTP/2 stream multiplexing (RFC 9113 + HPACK RFC 7541).

### 8.1 Non-Blocking TLS 1.3, ALPN & SNI ([`src/sagada_tls.c`](src/sagada_tls.c), [`tls.goose`](tls.goose))
- [x] Memory-BIO (`BIO_s_mem`) OpenSSL TLS 1.3/1.2 engine keeping 100% of socket I/O on `baguio::TcpStream` + `baguio::CoroRuntime` (`TlsConfig`, `TlsConn`, `tls_server_new`, `tls_server_new_tls13`, `tls_client_new`, `tls_handshake`, `tls_alpn`, `tls_sni`, `tls_version`, `tls_read_plain`, `tls_write_plain`, `tls_shutdown`).
- [x] Rwlock-protected zero-downtime certificate & private-key hot-reload (`tls_reload`) and in-memory ECDSA P-256 self-signed certificate generation (`tls_generate_self_signed`).

### 8.2 HTTP/2 (RFC 9113) & HPACK (RFC 7541) ([`src/sagada_h2.c`](src/sagada_h2.c), [`http2.goose`](http2.goose))
- [x] Complete zero-dependency C11 HPACK codec: 61-entry RFC 7541 Appendix A Static Table, FIFO Dynamic Table with 32-byte overhead & eviction/size updates, prefix integer codec, and full RFC 7541 Appendix B Huffman encoder + binary-trie decoder (verified against RFC 7541 Appendix C.4.1–C.4.3 exact hex vectors).
- [x] Full RFC 9113 multiplexed HTTP/2 framing & flow-control engine (`DATA`, `HEADERS`, `PRIORITY`, `RST_STREAM`, `SETTINGS`, `PING`, `GOAWAY`, `WINDOW_UPDATE`, `CONTINUATION`) with per-stream & connection send/receive windows, backpressure buffering flushed automatically on `WINDOW_UPDATE`, graceful `GOAWAY` (`REFUSED_STREAM` for subsequent streams), and `1xx` interim `HEADERS` support (`sagada_h2_conn_send_interim`).

### 8.3 Unified Multi-Protocol Servers ([`server.goose`](server.goose), [`rufh.goose`](rufh.goose))
- [x] **Cleartext HTTP/2 (`h2c`)**: `start_h2c_server`, `serve_h2c_with_shutdown`, `run_h2c_worker`, `run_h2c_worker_with_mw`.
- [x] **Single-Port TLS 1.3 + ALPN Auto-Negotiation**: `start_tls_server`, `serve_tls_with_shutdown`, `run_tls_worker`, `run_tls_worker_with_mw` — automatically routes ALPN `"h2"` connections to the multiplexed HTTP/2 engine and ALPN `"http/1.1"` connections to the full keep-alive HTTP/1.1 engine on the same listener port.
- [x] Transparent dispatch through `sagada::Router`, Tower-style onion middleware layers, extractors, `ServerMetrics`, and **RUFH resumable uploads** (emitting live HTTP/2 `104 Upload Resumption Supported` interim `HEADERS` frames via `rufh_queue_104`).

### Verification
- [x] [`test/test_http2.goose`](test/test_http2.goose) — PASS (HPACK round-trip, live `h2c` 5-stream multiplexing + `PING ACK` + `RST_STREAM` + Tower middleware, 100B→512B `WINDOW_UPDATE` flow-control backpressure, live HTTP/2 RUFH upload with `104` interim `HEADERS` + `201` + `HEAD` + `PATCH`)
- [x] [`test/test_tls.goose`](test/test_tls.goose) — PASS (in-memory ECDSA P-256 cert gen, live TLS 1.3 + ALPN `"http/1.1"` keep-alive & ALPN `"h2"` multiplexed HTTP/2 on the same port with real CA verification, zero-downtime `tls_reload()` verified against new CA cert)
- [x] [`test/run_tests.sh`](test/run_tests.sh) — **13/13** Goose test suites PASS
- [x] [`test/run_sanitizers.sh`](test/run_sanitizers.sh) & [`test/c_audit.c`](test/c_audit.c) — Zero warnings under strict C11 + zero traps under UBSan across all **8** C11 engines (including RFC 7541 Appendix C.4 Huffman vectors, HTTP/2 flow control & GOAWAY, and TLS 1.3 handshake + hot-reload)

---

## Phase 9: HTTP/3 (QUIC / QPACK) & WebTransport over HTTP/3 — Complete

**Parity Target:** **HTTP/3** (RFC 9114), **QUIC v1** (RFC 9000 / 9001 / 9002), **QPACK** (RFC 9204), **QUIC & HTTP Datagrams** (RFC 9221 / 9297), and **WebTransport over HTTP/3** (`draft-ietf-webtrans-http3`), built directly on **`baguio::UdpSocket`** (zero raw sockets inside C).

### 9.1 QUIC v1 Transport over `baguio::UdpSocket` ([`src/sagada_quic.c`](src/sagada_quic.c), [`quic.goose`](quic.goose))
- [x] Non-blocking QUIC v1 packet framing (Long Initial/Handshake & 1-RTT Short headers, RFC 9000 varint codec, Connection ID routing table via `QuicEndpoint`, and zero-socket UDP I/O driven by `baguio::UdpSocket` + `baguio::Select`).
- [x] RFC 9001 TLS 1.3 QUIC-TLS integration (`SSL_set_quic_tls_cbs`, ALPN `"h3"`, per-encryption-level `CRYPTO` streams, HKDF-SHA256/SHA384 Initial/Handshake/1-RTT key derivation verified against RFC 9001 Appendix A.1, AES-128-GCM / AES-256-GCM / ChaCha20-Poly1305 AEAD + Header Protection).
- [x] Out-of-order `CRYPTO` & `STREAM` offset reassembly, bidirectional & unidirectional QUIC streams, `ACK` / `PING` / `RESET_STREAM` / `STOP_SENDING` / `HANDSHAKE_DONE` / `CONNECTION_CLOSE`, RFC 9002 ACK retirement + RTT estimation + PTO loss-recovery retransmissions (`on_timeout`), and live **Connection Migration** on authenticated 1-RTT packets from a new peer address/port.
- [x] RFC 9221 unreliable `DATAGRAM` frames (`0x30`/`0x31`) negotiated via `max_datagram_frame_size (0x20)` transport parameter (`65535`).

### 9.2 HTTP/3 & QPACK ([`src/sagada_h3.c`](src/sagada_h3.c), [`http3.goose`](http3.goose), [`router.goose`](router.goose), [`server.goose`](server.goose), [`rufh.goose`](rufh.goose))
- [x] Complete RFC 9204 QPACK codec: 99-entry Appendix A Static Table, FIFO Dynamic Table with relative & post-base indexing, encoder/decoder unidirectional stream instructions, and shared RFC 7541/9204 Huffman coding.
- [x] RFC 9114 HTTP/3 connection & multi-connection server endpoint (`H3Conn`, `H3Server`): Control (`0x00`), QPACK Encoder (`0x02`), and QPACK Decoder (`0x03`) unidirectional streams; `SETTINGS` advertising `QPACK_MAX_TABLE_CAPACITY`, `ENABLE_CONNECT_PROTOCOL=1`, `H3_DATAGRAM=1`, and `WEBTRANSPORT_MAX_SESSIONS=64`; multiplexed `HEADERS`/`DATA` request/response streams; and `1xx` interim `HEADERS` (`h3_send_interim`).
- [x] `layer_alt_svc(router, port, max_age_secs)` helper emitting `Alt-Svc: h3=":<port>"; ma=<max_age>` (RFC 7838 / 9114).
- [x] Live `baguio::UdpSocket` HTTP/3 + WebTransport server (`start_h3_server`, `serve_h3_with_shutdown`, `run_h3_worker`, `run_h3_worker_with_mw`, `run_h3_wt_worker`, `run_h3_wt_worker_with_mw`) dispatching transparently through `sagada::Router`, Tower-style layers, extractors, `ServerMetrics`, and **RUFH resumable uploads** (emitting live HTTP/3 `104 Upload Resumption Supported` interim `HEADERS` via `rufh_queue_104`).

### 9.3 WebTransport over HTTP/3 ([`src/sagada_h3.c`](src/sagada_h3.c), [`webtransport.goose`](webtransport.goose))
- [x] Extended `CONNECT` (`:protocol = webtransport`) session negotiation with accept (`200 OK`, keeping CONNECT stream open for capsules) & reject (`wt_accept`, `wt_reject`, `wt_client_connect`, `wt_is_established`).
- [x] Flat, copyable `WtSession` handle supporting bidirectional streams (`0x41` + `session_id`: `wt_open_bi`/`wt_pop_bi`), unidirectional streams (`0x54` + `session_id`: `wt_open_uni`/`wt_pop_uni`), RFC 9297 HTTP/3 Datagrams (`quarter_stream_id = session_id / 4`: `wt_send_datagram`/`wt_pop_datagram`), and session capsules (`DRAIN_WEBTRANSPORT_SESSION = 0x78ae`, `CLOSE_WEBTRANSPORT_SESSION = 0x2843`: `wt_send_drain`, `wt_send_close`, `wt_is_draining`, `wt_is_closed`).

### Verification
- [x] [`test/test_http3.goose`](test/test_http3.goose) — PASS (RFC 9001 A.1 vector, QPACK static+dynamic+post-base+Huffman, `layer_alt_svc`, live UDP QUIC v1 TLS 1.3 handshake with real CA verification, 4-way multiplexed HTTP/3 + Tower middleware, live HTTP/3 RUFH upload with `104` interim + `201` + `HEAD` + `PATCH`, simulated UDP packet drop + PTO retransmission recovery, live UDP Connection Migration to new ephemeral port)
- [x] [`test/test_webtransport.goose`](test/test_webtransport.goose) — PASS (live UDP HTTP/3 + WebTransport coexistence, Extended `CONNECT` accept & `403` reject, server-initiated uni stream, 2 concurrent client bi streams, client uni stream, 5-packet RFC 9297 datagram burst echo, `DRAIN_WEBTRANSPORT_SESSION` & `CLOSE_WEBTRANSPORT_SESSION` capsules)
- [x] [`examples/webtransport_server.goose`](examples/webtransport_server.goose) — PASS (runnable HTTP/3 + WebTransport bi-stream & datagram echo server demo)
- [x] [`test/run_tests.sh`](test/run_tests.sh) — **15/15** Goose test suites PASS
- [x] [`test/run_sanitizers.sh`](test/run_sanitizers.sh) & [`test/c_audit.c`](test/c_audit.c) — Zero warnings under strict C11 + zero traps under UBSan across all **10** C11 engines (including RFC 9001 A.1, QPACK, QUIC v1 handshake/PTO/migration, HTTP/3, and WebTransport)

---

## Phase 10: Observability & Cross-Platform CI — Complete

**Parity Target:** Production telemetry export, distributed tracing, and verified multi-OS builds.

### 10.1 Prometheus `/metrics` & `baguio` Runtime Telemetry ([`src/sagada_state.c`](src/sagada_state.c), [`state.goose`](state.goose), [`observability.goose`](observability.goose))
- [x] Extended lock-free `ServerMetrics` with protocol-partitioned counters (`http/1.1`, `http/2`, `http/3`), WebTransport sessions & RFC 9297 datagrams (`in`/`out`), RUFH upload lifecycle counters (`created`, `completed`, `resumed`), and an 11-bucket cumulative request latency histogram (`sagada_http_request_duration_seconds`).
- [x] Built-in Prometheus Text Exposition Format 0.0.4 `/metrics` handler (`prometheus_handler`, `prometheus_response`, `prometheus_response_with_runtime`, `metrics_render_prometheus`, `baguio_render_prometheus`, `attach_baguio_runtime`) exporting both `sagada_*` metrics and `baguio_*` runtime/worker telemetry (`baguio::Metrics`, per-worker `baguio::WorkerMetrics`, `baguio::PollHistogram` cumulative buckets + `p50`/`p95`/`p99`, and `baguio::process_rss_bytes`).

### 10.2 W3C Trace Context & Structured JSON Access Logs ([`src/sagada_obs.c`](src/sagada_obs.c), [`src/sagada_router.c`](src/sagada_router.c), [`observability.goose`](observability.goose))
- [x] W3C Trace Context Level 1 parser, generator, formatter, and `tracestate` upsert (`w3c_parse_traceparent`, `w3c_generate_traceparent`, `w3c_format_traceparent`, `w3c_tracestate_upsert`) with strict validation (version `00`..`fe`, rejecting `ff`, uppercase hex, all-zero `trace-id`/`parent-id`).
- [x] Propagation & context extractors (`layer_trace_context`, `trace_id`, `span_id`, `parent_span_id`, `traceparent`, `tracestate`): preserves incoming `trace-id`, mints fresh CSPRNG 64-bit child `span-id`, and emits `traceparent`/`tracestate` on responses.
- [x] Structured RFC 8259 JSON-escaped access logs (`layer_trace_json`, `layer_trace_json_with_sink`) with thread-safe ring-buffer `AccessLogSink`, emitting `ts_unix_ms`, `level` (`info`/`warn`/`error`), `proto` (`HTTP/1.1`/`HTTP/2`/`HTTP/3`), `method`, `path`, `matched_path`, `status`, `latency_us`, `req_bytes`, `resp_bytes`, `request_id`, `trace_id`, `span_id`, `parent_span_id`, `traceparent`, and `tracestate`.

### 10.3 Cross-Platform CI Matrix ([`.github/workflows/ci.yml`](.github/workflows/ci.yml), [`test/run_sanitizers.sh`](test/run_sanitizers.sh))
- [x] Automated GitHub Actions CI workflow verifying:
  - **Linux (`ubuntu-latest`, `epoll`)**: strict C11 + full **ASan + UBSan + TSan** (`REQUIRE_SANITIZERS=1`) + full 16-suite Goose test run against sibling `grepjava/baguio`.
  - **macOS (`macos-latest`, `kqueue`)**: Homebrew OpenSSL 3 + strict C11 + ASan + UBSan.
  - **Windows (`windows-latest`, `WSAPoll` / `SRWLOCK` / `BCrypt`)**: MSYS2 UCRT64 GCC + OpenSSL 3 strict C11 audit.

### Verification
- [x] [`test/test_observability.goose`](test/test_observability.goose) — PASS (W3C Trace Context validation, live HTTP/1.1 server + `baguio::Runtime` 16-task `PollHistogram`, live `/metrics` Prometheus 0.0.4 verification, RUFH upload counters, and stdlib `json::parse` verification of structured JSON access logs)
- [x] [`examples/observability_server.goose`](examples/observability_server.goose) — PASS (runnable `/metrics` + W3C `traceparent` + structured JSON access log demo)
- [x] [`test/run_tests.sh`](test/run_tests.sh) — **16/16** Goose test suites PASS
- [x] [`test/run_sanitizers.sh`](test/run_sanitizers.sh) & [`test/c_audit.c`](test/c_audit.c) — Zero warnings under strict C11 + zero traps under UBSan across all **11** C11 engines
