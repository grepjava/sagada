# sagadasagada —— Phased Roadmap to Axum ParityPhased Roadmap to Axum & Modern HTTP Parity

This document tracks the phased engineering roadmap for **`sagada`** — an Axum-inspired ergonomic async web framework for **The Goose Programming Language**, built directly on top of [`baguio`](../baguio) as its Tokio-style work-stealing async runtime.

All async scheduling, networking, buffered I/O, timers, cancellation, semaphores, OS signals, and async filesystem operations delegate to `baguio`, while `sagada` provides a zero-warning C11 protocol/routing/state/WebSocket engine (compiled automatically via [`sagada.build`](sagada.build)) paired with idiomatic Goose APIs.
This document tracks the phased engineering roadmap for **`sagada`** — an Axum-inspired ergonomic async web framework for **The Goose Programming Language**, built directly on top of [`baguio`](../baguio) as its Tokio-style work-stealing async runtime.

All async scheduling, TCP/UDP/Unix networking, buffered I/O, timers, cancellation, semaphores, OS signals, and async filesystem operations delegate to `baguio`, while `sagada` provides a zero-warning C11 protocol/routing/state/WebSocket engine (compiled automatically via [`sagada.build`](sagada.build)) paired with idiomatic Goose APIs.

---

## ProgressProgress TrackerTracker

| Phase | Scope | Status | Verification |
|---|---|---|---|
| **Phase 0** | Package scaffold (`sagada.build`, `sagada.goose`, `include/sagada.h`, `src/sagada_internal.h`) & `baguio` dependency wiring | **Complete** | Zero-warning C11 build via `goose build`; cross-platform POSIX/Win32 lock & alias-safe buffer primitives |
| **Phase 1** | HTTP/1.1 protocol engine, Request/Response wire codecs & segment radix-tree Router | **Complete** | 2/2 core suites (`test_http_parser`: incremental head, chunked, 100-continue, limits, HEAD stripping; `test_router`: static > `:param`/`{param}` > `*wild`/`{*wild}`, `nest`, `merge`, `405+Allow`, `HEAD`, `fallback`) |
| **Phase 2** | Extractors, ergonomic Responses, thread-safe `StateStore`, `RateLimiter` & `ServerMetrics` | **Complete** | 3/3 suites (`test_extractors`: Path, Query, Header, Bearer/Basic auth, Cookie, Body, Json + stdlib `json::parse` + 415/400/422 rejections, Form, Multipart, Extensions, StateStore) |
| **Phase 3** | Tower-style onion Middleware & built-in HTTP layers (`layer` vs `route_layer`) | **Complete** | 4/4 suites (`test_middleware`: outer-to-inner ordering, `RequestId`, `Trace`, `CORS` + preflight, `BodyLimit`, `Timeout`, `ConcurrencyLimit`, `RateLimit`, `SetResponseHeader`, `NormalizePath`, custom short-circuiting) |
| **Phase 4** | Multi-core HTTP/1.1 Server (`baguio::CoroRuntime`), sync & async `coro fn` handlers, timeout racing & graceful shutdown | **Complete** | 6/6 suites (`test_server_http`: 8 concurrent clients × 5 keep-alive/chunked/100-continue/413 reqs on 4 workers = 40 reqs; `test_async_handlers`: async sleep, `route_layer_timeout_ms` → `504`, live SSE) |
| **Phase 5** | Real-Time Streaming: RFC 6455 WebSockets & Server-Sent Events (SSE) | **Complete** | 7/7 suites (`test_websocket`: RFC 6455 §4.2.2 test vector, 101 upgrade, masked Text/Binary echo, fragmented continuation reassembly, Ping/Pong, Close handshake; `examples/websocket_chat.goose`) |
| **Phase 6** | Static File Serving (`ServeDir`/`ServeFile`), ETag/304, Range/206/416, async `baguio::fs`, TestClient, Sanitizer Audit & Benchmarks | **Complete** | 9/9 suites (`test_static_files`: sync + live async `baguio::fs_read`; `test_bench_soak`: 3,200 reqs in 16–23 ms; `test/run_sanitizers.sh`: strict C11 + UBSan trap-on-error across 6,000 multi-threaded ops; 4/4 examples; **258k–363k req/s** plaintext & **289k–322k req/s** JSON+layers on 4 workers) |
| **Phase 7** | Streaming request/response bodies, compression (`gzip`/`deflate`), signed/encrypted cookie jar & Unix domain socket listener | **Planned** | — |
| **Phase 8** | TLS (`rustls`/OpenSSL wrapper) & HTTP/2 multiplexing, OpenTelemetry tracing hooks, macOS/Windows CI matrix | **Planned** | — |
| Phase | Scope | Status | Verification |
|---|---|---|---|
| **Phase 0** | Package scaffold (`sagada.build`, `sagada.goose`, `include/sagada.h`, `src/sagada_internal.h`) & `baguio` dependency wiring | **Complete** | Zero-warning C11 build via `goose build`; cross-platform POSIX/Win32 lock & alias-safe buffer primitives |
| **Phase 1** | HTTP/1.1 protocol engine, Request/Response wire codecs & segment radix-tree Router | **Complete** | 2/2 core suites (`test_http_parser`: incremental head, chunked, 100-continue, limits, HEAD stripping; `test_router`: static > `:param`/`{param}` > `*wild`/`{*wild}`, `nest`, `merge`, `405+Allow`, `HEAD`, `fallback`) |
| **Phase 2** | Extractors, ergonomic Responses, thread-safe `StateStore`, `RateLimiter` & `ServerMetrics` | **Complete** | 3/3 suites (`test_extractors`: Path, Query, Header, Bearer/Basic auth, Cookie, Body, Json + stdlib `json::parse` + 415/400/422 rejections, Form, Multipart, Extensions, StateStore) |
| **Phase 3** | Tower-style onion Middleware & built-in HTTP layers (`layer` vs `route_layer`) | **Complete** | 4/4 suites (`test_middleware`: outer-to-inner ordering, `RequestId`, `Trace`, `CORS` + preflight, `BodyLimit`, `Timeout`, `ConcurrencyLimit`, `RateLimit`, `SetResponseHeader`, `NormalizePath`, custom short-circuiting) |
| **Phase 4** | Multi-core HTTP/1.1 Server (`baguio::CoroRuntime`), sync & async `coro fn` handlers, timeout racing & graceful shutdown | **Complete** | 6/6 suites (`test_server_http`: 8 concurrent clients × 5 keep-alive/chunked/100-continue/413 reqs on 4 workers = 40 reqs; `test_async_handlers`: async sleep, `route_layer_timeout_ms` → `504`, live SSE) |
| **Phase 5** | Real-Time Streaming: RFC 6455 WebSockets & Server-Sent Events (SSE) | **Complete** | 7/7 suites (`test_websocket`: RFC 6455 §4.2.2 test vector, 101 upgrade, masked Text/Binary echo, fragmented continuation reassembly, Ping/Pong, Close handshake; `examples/websocket_chat.goose`) |
| **Phase 6** | Static File Serving (`ServeDir`/`ServeFile`), ETag/304, Range/206/416, async `baguio::fs`, TestClient, Sanitizer Audit & Benchmarks | **Complete** | 9/9 suites (`test_static_files`: sync + live async `baguio::fs_read`; `test_bench_soak`: 3,200 reqs in 16–23 ms; `test/run_sanitizers.sh`: strict C11 + UBSan trap-on-error across 6,000 multi-threaded ops; 4/4 examples; **258k–363k req/s** plaintext & **289k–322k req/s** JSON+layers on 4 workers) |
| **Phase 7** | Streaming bodies, **RUFH Resumable Uploads** (`draft-ietf-httpbis-resumable-upload`), compression, signed cookie jar & Unix domain sockets | **Planned** | — |
| **Phase 8** | TLS 1.3 & HTTP/2 (HPACK + stream multiplexing) | **Planned** | — |
| **Phase 9** | **HTTP/3** (RFC 9114 + QUIC RFC 9000 + QPACK RFC 9204 over `baguio::UdpSocket`) & **WebTransport** (`draft-ietf-webtrans-http3` + RFC 9221/9297 datagrams) | **Planned** | — |
| **Phase 10** | Production Observability (Prometheus `/metrics`, W3C `traceparent`, JSON logs) & cross-platform Linux/macOS/Windows CI | **Planned** | — |

------

## Phase Dependency Overview
## Phase Dependency Overview

```
Phase 0 (Package Scaffold, baguio Wiring & C11 Primitives)             [COMPLETE]
   └──► Phase 1 (HTTP/1.1 Parser/Serializer & Radix-Tree Router)       [COMPLETE]
           ├──► Phase 2 (Extractors, Responses, StateStore & Metrics)  [COMPLETE]
           │       └──► Phase 3 (Tower Onion Middleware & 10 Layers)   [COMPLETE]
           │               └──► Phase 4 (Multi-Core Sync/Async Server) [COMPLETE]
           │                       ├──► Phase 5 (WebSockets & SSE)     [COMPLETE]
           │                       ├──► Phase 6 (Static/FS, Audit, Bench) [COMPLETE]
           │                       └──► Phase 7 (Streaming, Compression, UDS)
           │                               └──► Phase 8 (TLS, HTTP/2, OTel, Cross-OS CI)
```
```
Phase 0 (Package Scaffold, baguio Wiring & C11 Primitives)               [COMPLETE]
   └──► Phase 1 (HTTP/1.1 Parser/Serializer & Radix-Tree Router)         [COMPLETE]
           └──► Phase 2 (Extractors, Responses, StateStore & Metrics)    [COMPLETE]
                   └──► Phase 3 (Tower Onion Middleware & 10 Layers)     [COMPLETE]
                           └──► Phase 4 (Multi-Core Sync/Async Server)   [COMPLETE]
                                   ├──► Phase 5 (WebSockets & SSE)       [COMPLETE]
                                   ├──► Phase 6 (Static/FS, Audit, Bench)[COMPLETE]
                                   ├──► Phase 7 (Streaming, RUFH Uploads, Compression, UDS)
                                   │       └──► Phase 8 (TLS 1.3 & HTTP/2)
                                   │               └──► Phase 9 (HTTP/3 over baguio::UdpSocket & WebTransport)
                                   │                       └──► Phase 10 (Observability & Cross-OS CI)
```

---

## Phase 0: Package Scaffold & C11 Foundation — Complete

**Goal:** Establish the `sagada` Goose package layout, automatic C11 sidecar build, and `baguio` integration with zero raw sockets or threads inside `sagada`.

- [x] [`sagada.build`](sagada.build): Package build sidecar compiling `src/sagada_http.c`, `src/sagada_router.c`, `src/sagada_state.c`, `src/sagada_ws.c` with `-std=c11 -O2` (`pthread` on Linux/macOS, `ws2_32` on Windows).
- [x] [`sagada.goose`](sagada.goose): Package entry importing `baguio from "../baguio"` and re-exporting all 11 Goose modules.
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
- [x] Wire serializer (`sagada_resp_serialize`) with automatic `Content-Length`, `Connection`, multi-value headers, and `HEAD` body stripping.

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
- [x] `StateStore`: thread-safe rwlock KV map (`state_set`/`state_get`/`state_remove`/`state_contains`/`state_keys`), atomic `i64` counters (`state_incr`/`state_get_i64`), and `u64` handle registry (`state_set_handle`/`state_get_handle` for sharing `baguio` channels, semaphores, or runtimes).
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
  - [x] Custom user middleware (`layer_middleware` / `route_layer_middleware`)

### Verification
- [x] [`test/test_middleware.goose`](test/test_middleware.goose) — PASS

---

## Phase 4: Multi-Core HTTP/1.1 Server on `baguio` — Complete

**Parity Target:** `axum::serve`, `hyper` HTTP/1.1 keep-alive connection loop, async `coro fn` handlers, graceful shutdown.

- [x] Shared non-blocking `ConnState` state machine ([`server.goose`](server.goose)) on `baguio::CoroRuntime`, `TcpListener`/`TcpStream`, `BufReader`/`BufWriter`, `Select`, `Semaphore`, `CancellationToken`, and `TaskTracker`.
- [x] **Sync Server** (`HttpTask`, `run_worker`, `run_worker_with_mw`, `start_server`, `serve`, `serve_with_shutdown`): zero coroutine boilerplate for synchronous handlers.
- [x] **Async Server** (`AsyncHttpTask<C>`, `run_async_worker`, `run_async_worker_with_mw`, `start_async_server`, `serve_async_with_shutdown`): full `coro fn` handler support yielding any `baguio::Wait` (timers, channels, mutexes, TCP, `fs_read`, select) with automatic request deadline wrapping (`wrap_wait_with_deadline` aligned to `baguio::now_ns()`).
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
- [x] [`test/run_tests.sh`](test/run_tests.sh): All **9/9** Goose test suites pass.
- [x] [`test/run_sanitizers.sh`](test/run_sanitizers.sh) & [`test/c_audit.c`](test/c_audit.c): Zero warnings under `-std=c11 -O2 -D_FORTIFY_SOURCE=2 -fstack-protector-strong -Wall -Wextra -Werror -Wpedantic -Wshadow -Wstrict-prototypes -Wformat=2`; zero undefined behavior under `-fsanitize=undefined -fsanitize-undefined-trap-on-error` across 6,000 multi-threaded router/state/rate-limiter/metrics/chunked/multipart/WS ops.
- [x] 4 runnable examples verified: [`hello_world.goose`](examples/hello_world.goose), [`rest_api.goose`](examples/rest_api.goose), [`websocket_chat.goose`](examples/websocket_chat.goose), [`http_bench.goose`](examples/http_bench.goose).
- [x] Measured 4-worker keep-alive throughput (64 clients × 500 reqs = 32,000 reqs): **258k–363k req/s** (`GET /plaintext`) and **289k–322k req/s** (`GET /users/:id` JSON + 2 middleware layers).

---

## Phase 7: Streaming Bodies, Compression, Cookie Jar & Unix Domain Sockets — Planned

**Parity Target:** `axum::body::Body` chunked response streaming, `tower_http::compression`, `axum_extra::extract::CookieJar`, and `baguio::UnixListener` serving.

- [ ] Streaming chunked HTTP/1.1 response writer (`stream_begin`, `stream_queue_chunk`, `stream_finish`) for large downloads and LLM/NDJSON token streaming.
- [ ] Streaming request body reader for uploads exceeding in-memory buffer caps.
- [ ] `CompressionLayer` (`Accept-Encoding: gzip` / `deflate` response compression with minimum size threshold and `Vary: Accept-Encoding`).
- [ ] Signed & encrypted `CookieJar` (HMAC-SHA256 / ChaCha20-Poly1305) with key rotation support.
- [ ] `start_unix_server` / `serve_unix` accepting HTTP/1.1 connections over `baguio::UnixListener` (reverse-proxy / sidecar deployments).
- [ ] `test/test_streaming_compression.goose` covering chunked streaming, gzip round-trip, signed cookies, and Unix socket HTTP serving.

---

## Phase 8: TLS, HTTP/2, Observability & Cross-Platform CI — Planned

**Parity Target:** `axum-server` TLS, `hyper` HTTP/2, structured telemetry export, and full Linux/macOS/Windows verification.

- [ ] Optional TLS acceptor layer (`TlsConfig` with ALPN `h2` / `http/1.1`).
- [ ] HTTP/2 framing, HPACK header compression, and per-connection stream multiplexing onto `baguio::CoroRuntime`.
- [ ] Prometheus `/metrics` built-in handler exposing `ServerMetrics` + `baguio` runtime telemetry histograms (`baguio::WorkerTelemetry`).
- [ ] W3C `traceparent` propagation & structured JSON access logs in `TraceLayer`.
- [ ] Automated CI matrix verifying Linux (`epoll`), macOS (`kqueue`), and Windows (`WSAPoll`) builds, plus ASan/UBSan/TSan runs on sanitizer-enabled runners.
---

## Phase 0: Package Scaffold & C11 Foundation — Complete

**Goal:** Establish the `sagada` Goose package layout, automatic C11 sidecar build, and `baguio` integration with zero raw sockets or threads inside `sagada`.

- [x] [`sagada.build`](sagada.build): Package build sidecar compiling `src/sagada_http.c`, `src/sagada_router.c`, `src/sagada_state.c`, `src/sagada_ws.c` with `-std=c11 -O2` (`pthread` on Linux/macOS, `ws2_32` on Windows).
- [x] [`sagada.goose`](sagada.goose): Package entry importing `baguio from "../baguio"` and re-exporting all 11 Goose modules.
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
- [x] Wire serializer (`sagada_resp_serialize`) with automatic `Content-Length`, `Connection`, multi-value headers, and `HEAD` body stripping.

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
- [x] `StateStore`: thread-safe rwlock KV map (`state_set`/`state_get`/`state_remove`/`state_contains`/`state_keys`), atomic `i64` counters (`state_incr`/`state_get_i64`), and `u64` handle registry (`state_set_handle`/`state_get_handle` for sharing `baguio` channels, semaphores, or runtimes).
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
  - [x] Custom user middleware (`layer_middleware` / `route_layer_middleware`)

### Verification
- [x] [`test/test_middleware.goose`](test/test_middleware.goose) — PASS

---

## Phase 4: Multi-Core HTTP/1.1 Server on `baguio` — Complete

**Parity Target:** `axum::serve`, `hyper` HTTP/1.1 keep-alive connection loop, async `coro fn` handlers, graceful shutdown.

- [x] Shared non-blocking `ConnState` state machine ([`server.goose`](server.goose)) on `baguio::CoroRuntime`, `TcpListener`/`TcpStream`, `BufReader`/`BufWriter`, `Select`, `Semaphore`, `CancellationToken`, and `TaskTracker`.
- [x] **Sync Server** (`HttpTask`, `run_worker`, `run_worker_with_mw`, `start_server`, `serve`, `serve_with_shutdown`): zero coroutine boilerplate for synchronous handlers.
- [x] **Async Server** (`AsyncHttpTask<C>`, `run_async_worker`, `run_async_worker_with_mw`, `start_async_server`, `serve_async_with_shutdown`): full `coro fn` handler support yielding any `baguio::Wait` (timers, channels, mutexes, TCP, `fs_read`, select) with automatic request deadline wrapping (`wrap_wait_with_deadline` aligned to `baguio::now_ns()`).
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
- [x] [`test/run_tests.sh`](test/run_tests.sh): All **9/9** Goose test suites pass.
- [x] [`test/run_sanitizers.sh`](test/run_sanitizers.sh) & [`test/c_audit.c`](test/c_audit.c): Zero warnings under `-std=c11 -O2 -D_FORTIFY_SOURCE=2 -fstack-protector-strong -Wall -Wextra -Werror -Wpedantic -Wshadow -Wstrict-prototypes -Wformat=2`; zero undefined behavior under `-fsanitize=undefined -fsanitize-undefined-trap-on-error` across 6,000 multi-threaded router/state/rate-limiter/metrics/chunked/multipart/WS ops.
- [x] 4 runnable examples verified: [`hello_world.goose`](examples/hello_world.goose), [`rest_api.goose`](examples/rest_api.goose), [`websocket_chat.goose`](examples/websocket_chat.goose), [`http_bench.goose`](examples/http_bench.goose).
- [x] Measured 4-worker keep-alive throughput (64 clients × 500 reqs = 32,000 reqs): **258k–363k req/s** (`GET /plaintext`) and **289k–322k req/s** (`GET /users/:id` JSON + 2 middleware layers).

---

## Phase 7: Streaming Bodies, RUFH Resumable Uploads, Compression, Cookie Jar & UDS — Planned

**Parity Target:** `axum::body::Body` chunked streaming, IETF **RUFH** (`draft-ietf-httpbis-resumable-upload`), `tower_http::compression`, `axum_extra::extract::CookieJar`, and `baguio::UnixListener` serving.

### 7.1 Streaming Request & Response Bodies
- [ ] Chunked HTTP/1.1 response streaming writer (`stream_begin`, `stream_queue_chunk`, `stream_try_flush`, `stream_finish`) for large downloads and NDJSON/LLM token streams.
- [ ] Incremental streaming request body reader for uploads exceeding in-memory buffer limits.

### 7.2 RUFH Resumable Uploads (`draft-ietf-httpbis-resumable-upload`)
- [ ] C11 upload session manager (`src/sagada_rufh.c`) + Goose module (`rufh.goose`) with RFC 8941 Structured Fields parsing (`Upload-Complete: ?0` / `?1`, `Upload-Offset`, `Upload-Length`, `Upload-Limit`, `Upload-Draft-Interop-Version`).
- [ ] **Upload Creation**: `POST` / `PUT` with `Upload-Complete: ?0` emits interim **`104 Upload Resumption Supported`** with `Location: <upload-resource-url>` and `Upload-Limit` (plus `201 Created` / `Upload-Offset` on interrupted creation).
- [ ] **Offset Discovery**: `HEAD <upload-url>` returns `204 No Content` (or `200`) with `Upload-Offset: <bytes_received>`, `Upload-Complete: ?0|?1`, and `Cache-Control: no-store`.
- [ ] **Upload Appending / Resumption**: `PATCH <upload-url>` with `Content-Type: application/partial-upload`, `Upload-Offset`, and `Upload-Complete: ?0|?1`:
  - Returns `204 No Content` + updated `Upload-Offset` while incomplete (`?0`).
  - Returns final application response once complete (`?1`), atomically finalizing the uploaded object.
  - Enforces strict concurrency & offset invariants (`409 Conflict` on offset mismatch or concurrent append lock, `412`/`413` on size/quota limits, `404`/`410` on expired/cancelled upload).
- [ ] **Upload Cancellation & Expiry**: `DELETE <upload-url>` → `204 No Content` removing partial files and releasing state; background TTL sweep using `baguio` timers.
- [ ] Async disk-backed storage using `baguio::fs` (`fs_file_create`, `fs_file_seek`, `fs_file_write`, atomic `fs_rename`) + `StateStore` metadata so partial uploads survive interruptions without blocking worker threads.
- [ ] End-to-end tests (`test/test_rufh_uploads.goose`) verifying normal upload, mid-stream TCP disconnect & resume from `HEAD` offset, multi-chunk `PATCH` assembly, `409 Conflict` out-of-order offset rejection, `DELETE` cancellation, and `104` interim response wire format.

### 7.3 Compression, Cookie Jar & Unix Domain Sockets
- [ ] `CompressionLayer` (`Accept-Encoding: gzip` / `deflate` with minimum byte threshold and `Vary: Accept-Encoding`).
- [ ] Signed & encrypted `CookieJar` (HMAC-SHA256 / ChaCha20-Poly1305) with key rotation support.
- [ ] `start_unix_server` / `serve_unix` serving HTTP/1.1 over `baguio::UnixListener`.

---

## Phase 8: TLS 1.3 & HTTP/2 — Planned

**Parity Target:** `axum-server` TLS 1.3 (ALPN `h2`, `http/1.1`) and `hyper` HTTP/2 stream multiplexing (RFC 9113 + HPACK RFC 7541).

- [ ] Non-blocking TLS 1.3 transport wrapper (`tls.goose` / `src/sagada_tls.c`) driven over `baguio::TcpStream` with SNI, ALPN negotiation (`h2`, `http/1.1`), and zero-downtime certificate reload.
- [ ] HTTP/2 connection & frame codec (`DATA`, `HEADERS`, `PRIORITY`, `RST_STREAM`, `SETTINGS`, `PING`, `GOAWAY`, `WINDOW_UPDATE`, `CONTINUATION`) with HPACK static/dynamic table compression and per-stream/connection flow-control windows.
- [ ] Per-stream dispatch into the exact same `sagada::Router`, onion middleware stack, sync/async handlers, SSE, and RUFH resumable uploads (including `104` interim `HEADERS` frames).
- [ ] Verification suite (`test/test_http2.goose`) covering multiplexed concurrent streams, HPACK round-trips, flow-control backpressure, `RST_STREAM`, `GOAWAY` graceful drain, and RUFH over HTTP/2.

---

## Phase 9: HTTP/3 (QUIC / QPACK) & WebTransport over HTTP/3 — Planned

**Parity Target:** **HTTP/3** (RFC 9114), **QUIC v1** (RFC 9000 / 9001 / 9002), **QPACK** (RFC 9204), **QUIC & HTTP Datagrams** (RFC 9221 / 9297), and **WebTransport over HTTP/3** (`draft-ietf-webtrans-http3`), built directly on **`baguio::UdpSocket`**.

### 9.1 QUIC Transport over `baguio::UdpSocket` (`src/sagada_quic.c`, `quic.goose`)
- [ ] UDP packet reactor on `baguio::CoroRuntime` + `baguio::UdpSocket` (single or `SO_REUSEPORT` multi-worker UDP sockets, Connection ID routing table, stateless reset tokens, Retry / address validation).
- [ ] QUIC v1 packet framing (Long/Short headers, header protection, TLS 1.3 `CRYPTO` stream integration with ALPN `h3`, Initial/Handshake/1-RTT key derivation, 0-RTT early data for safe idempotent requests).
- [ ] Reliability, loss recovery, PTO timers (scheduled via `baguio` timing wheel), ACK generation, NewReno/CUBIC congestion control, flow control, bidirectional & unidirectional QUIC streams, and connection migration.
- [ ] RFC 9221 `DATAGRAM` frames (`max_datagram_frame_size` transport parameter) for unreliable low-latency messaging.

### 9.2 HTTP/3 & QPACK (`src/sagada_h3.c`, `http3.goose`)
- [ ] HTTP/3 control stream (`SETTINGS`, `GOAWAY`, `MAX_PUSH_ID`, `CANCEL_PUSH`), QPACK encoder/decoder unidirectional streams (RFC 9204 static + dynamic table, Huffman coding), and request/response bidirectional streams (`HEADERS`, `DATA`, trailers).
- [ ] Automatic `Alt-Svc: h3=":port"; ma=86400` header layer for HTTP/1.1 & HTTP/2 upgrade discovery.
- [ ] Unified handler dispatch: existing `sagada::Router`, extractors, middleware layers, SSE, static files, and RUFH resumable uploads work transparently over HTTP/3 (`start_h3_server` / `serve_h3`).
- [ ] Verification suite (`test/test_http3.goose`) covering 1-RTT & 0-RTT requests, QPACK header compression, multiplexed streams, packet loss recovery, connection migration, and RUFH resumable uploads over HTTP/3.

### 9.3 WebTransport over HTTP/3 (`src/sagada_wt.c`, `webtransport.goose`)
- [ ] Extended `CONNECT` negotiation (`SETTINGS_ENABLE_CONNECT_PROTOCOL`, `SETTINGS_H3_DATAGRAM`, `SETTINGS_WEBTRANSPORT_MAX_SESSIONS`, `:protocol = webtransport`, `Sec-WebTransport-Http3-Draft`).
- [ ] Flat, copyable `WtSession` handle (mirroring `WsConn` ergonomics inside `coro fn` handlers):
  - [ ] `wt_accept(ctx)` → `200 OK` session establishment
  - [ ] Bidirectional streams: `wt_accept_bi`, `wt_open_bi`, non-blocking stream read/write + `baguio::Wait`
  - [ ] Unidirectional streams: `wt_accept_uni`, `wt_open_uni`
  - [ ] HTTP/3 Datagrams (RFC 9297 Quarter Stream ID framing): `wt_try_recv_datagram`, `wt_send_datagram`
  - [ ] Session capsules: `CLOSE_WEBTRANSPORT_SESSION` (`u32` application error code + UTF-8 reason) & `DRAIN_WEBTRANSPORT_SESSION`
- [ ] Verification suite (`test/test_webtransport.goose`) & runnable example (`examples/webtransport_server.goose`) testing concurrent bi/uni streams, unreliable datagram echo, flow control, and graceful session close.

---

## Phase 10: Observability & Cross-Platform CI — Planned

**Parity Target:** Production telemetry export, distributed tracing, and verified multi-OS builds.

- [ ] Built-in Prometheus `/metrics` handler exporting `ServerMetrics` (HTTP/1.1, HTTP/2, HTTP/3, WebSocket, SSE, WebTransport, RUFH counters) + `baguio::WorkerTelemetry` latency histograms.
- [ ] W3C `traceparent` / `tracestate` propagation and structured JSON access logs in `TraceLayer`.
- [ ] Automated CI matrix verifying Linux (`epoll`), macOS (`kqueue`), and Windows (`WSAPoll`), including full ASan + UBSan + TSan runs on sanitizer-enabled runners.
