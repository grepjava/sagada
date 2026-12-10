# sagada

An Axum-inspired ergonomic async web framework for [The Goose Programming Language](https://github.com/aardappel/goose), built on top of [`baguio`](../baguio) as its Tokio-style work-stealing async runtime.

`sagada` pairs a zero-warning C11 HTTP/1.1, HTTP/2 (RFC 9113 + HPACK), HTTP/3 (RFC 9114 + QUIC v1 RFC 9000/9001/9002 + QPACK RFC 9204 + RFC 9221/9297 Datagrams), WebTransport over HTTP/3, TLS 1.3 (ALPN/SNI memory BIOs), radix-tree routing, state, crypto/GZIP, RFC 6455 WebSocket, and RUFH resumable-upload engine (compiled automatically via Goose's package build sidecar [`sagada.build`](sagada.build)) with idiomatic Goose APIs for routing, extractors, responses, Tower-HTTP middleware layers, multi-core TCP & Unix domain socket HTTP/1.1 servers, async `coro fn` handlers, chunked streaming, RUFH resumable uploads, compression, signed/encrypted cookies, WebSockets, SSE, static file serving, and in-memory testing.

---

## Architecture

All networking, event loops, work-stealing scheduling, buffered I/O, timers, cancellation, semaphores, signals, and async filesystem operations flow through **`baguio`** — `sagada` performs zero raw socket or OS thread management of its own.

```
                         Incoming TCP Connections
                                    │
                     ┌──────────────▼──────────────┐
                     │    baguio::TcpListener       │
                     │    (CoroRuntime workers)     │
                     └──────────────┬──────────────┘
                                    │ spawns per-connection task
                     ┌──────────────▼──────────────┐
                     │     HTTP/1.1 ConnState      │
                     │  • baguio::BufReader/Writer │
                     │  • Keep-Alive & Pipelining  │
                     │  • Chunked + 100-continue   │
                     │  • Semaphore concurrency    │
                     └──────────────┬──────────────┘
                                    │
                     ┌──────────────▼──────────────┐
                     │   Segment Radix-Tree Router │
                     │  • :param / {param}         │
                     │  • *wild  / {*wild}         │
                     │  • nest / merge / fallback  │
                     │  • Auto 405+Allow & HEAD    │
                     └──────────────┬──────────────┘
                                    │
                     ┌──────────────▼──────────────┐
                     │   Tower-Style Onion Layers  │
                     │  RequestId • Trace • CORS   │
                     │  BodyLimit • Timeout (504)  │
                     │  RateLimit • Concurrency    │
                     │  NormalizePath • Custom MW  │
                     └──────────────┬──────────────┘
                                    │
           ┌────────────────────────┼────────────────────────┐
           ▼                        ▼                        ▼
   Sync `fn` Handler       Async `coro fn` Handler    Upgraded Streams
   (zero boilerplate)      (timers, channels, fs)     (WebSocket / SSE)
```

---

## Axum-to-Sagada Parity Matrix

| Axum / Tower Concept | Sagada Equivalent | Module |
|---|---|---|
| `Router::new()` / `.route()` / `get`/`post`/… | `router_new()`, `get()`, `post()`, `put()`, `patch()`, `delete()`, `head()`, `options()`, `any()` | [`router.goose`](router.goose) |
| `:id`, `{id}`, `*path`, `{*path}` | Native radix tree (static > param > wildcard backtracking) | [`src/sagada_router.c`](src/sagada_router.c) |
| `.nest()` / `.merge()` / `.fallback()` | `nest()`, `merge()`, `fallback()`, `method_not_allowed()` | [`router.goose`](router.goose) |
| Automatic `405` + `Allow` & `HEAD` fallback | Built into router matching & response serializer | [`src/sagada_router.c`](src/sagada_router.c) |
| `.with_state(Arc<T>)` | `with_state(app, store)` + thread-safe `StateStore` (rwlock KV, counters, handles) | [`state.goose`](state.goose) |
| `Path<T>`, `Query<T>`, `HeaderMap`, `TypedHeader` | `path_param`, `path_param_i64`, `query_param`, `query_param_i64`, `header`, `bearer_token`, `basic_auth`, `cookie` | [`extract.goose`](extract.goose) |
| `Json<T>`, `Form<T>`, `Multipart`, `Bytes`, `Extension<T>` | `extract_json_body` (+ stdlib `json::parse`) & `json_rejection` (415/400/422), `form_field`, `multipart_*`, `body_bytes`, `ext_set`/`ext_get` | [`extract.goose`](extract.goose) |
| `IntoResponse` (`Html`, `Json`, `Redirect`, status tuples) | `text`, `html`, `json_raw`, `bytes`, `status`, `no_content`, `redirect_*`, `error_json`, `with_header`, `set_cookie` | [`response.goose`](response.goose) |
| `tower_http` layers + `.layer()` / `.route_layer()` | `layer_request_id`, `layer_trace`, `layer_cors*`, `layer_body_limit`, `layer_timeout_ms`, `layer_concurrency_limit`, `layer_rate_limit`, `layer_set_header*`, `layer_normalize_path`, `layer_middleware`, plus `route_layer_*` | [`router.goose`](router.goose), [`middleware.goose`](middleware.goose) |
| `axum::serve` + graceful shutdown | `start_server`, `start_async_server`, `stop_server`, `serve`, `serve_with_shutdown`, `serve_async_with_shutdown` | [`server.goose`](server.goose) |
| `axum::extract::ws::WebSocketUpgrade` | `ws_begin_upgrade`, `ws_try_next`, `ws_wait_readable`, `ws_try_flush`, `ws_wait_writable`, `ws_payload`, `ws_queue_*` | [`ws.goose`](ws.goose), [`src/sagada_ws.c`](src/sagada_ws.c) |
| `axum::response::Sse` | `sse_begin`, `sse_queue_event`, `sse_queue_data`, `sse_queue_comment`, `sse_try_flush`, `sse_wait_writable` | [`sse.goose`](sse.goose) |
| `tower_http::services::ServeDir` / `ServeFile` | `serve_dir`, `serve_file`, `static_fs_start` + `static_fs_finish` (async via `baguio::fs_read`), ETag/304, Range/206/416, traversal guard | [`static_files.goose`](static_files.goose) |
| `axum::body::Body` chunked streaming | `stream_begin`, `stream_queue_chunk`, `stream_queue_finish`, `stream_try_flush`, `stream_wait_writable` | [`stream.goose`](stream.goose) |
| IETF **RUFH** (`draft-ietf-httpbis-resumable-upload`) | `RufhStore`, `rufh_dispatch`, `rufh_queue_104` (`104`), `POST`/`HEAD`/`PATCH`/`DELETE`, atomic `.part`→`.done`, TTL sweep | [`rufh.goose`](rufh.goose), [`src/sagada_rufh.c`](src/sagada_rufh.c) |
| `tower_http::compression` (`gzip`/`deflate`) | `layer_compression`, `layer_compression_min_bytes`, `gzip_*`, `deflate_*`, `Vary: Accept-Encoding` | [`compression.goose`](compression.goose), [`src/sagada_crypto_gzip.c`](src/sagada_crypto_gzip.c) |
| `axum_extra::extract::cookie::{Signed,Private}CookieJar` | `set_signed_cookie`, `signed_cookie*` (HMAC-SHA256), `set_private_cookie`, `private_cookie*` (ChaCha20-Poly1305 + AAD + key rotation) | [`cookies.goose`](cookies.goose), [`src/sagada_crypto_gzip.c`](src/sagada_crypto_gzip.c) |
| Unix Domain Socket HTTP/1.1 server | `start_unix_server`, `start_async_unix_server`, `serve_unix_with_shutdown` on `baguio::UnixListener` | [`server.goose`](server.goose) |
| `axum-server` TLS 1.3 + ALPN (`h2` / `http/1.1`) | `tls_server_new*`, `tls_reload` (zero-downtime), `tls_generate_self_signed`, `start_tls_server` (auto-negotiates `h2` & `http/1.1` on same port) | [`tls.goose`](tls.goose), [`src/sagada_tls.c`](src/sagada_tls.c) |
| `hyper` HTTP/2 (RFC 9113 + HPACK RFC 7541) | `H2Conn`, `HpackCodec`, `start_h2c_server`, multiplexed streams, flow control, `GOAWAY`, `104` interim `HEADERS` | [`http2.goose`](http2.goose), [`src/sagada_h2.c`](src/sagada_h2.c) |
| HTTP/3 (RFC 9114 + QUIC v1 + QPACK RFC 9204) | `QuicEndpoint`/`QuicConn`, `H3Server`/`H3Conn`, `QpackCodec`, `start_h3_server` on `baguio::UdpSocket`, PTO loss recovery, connection migration, `layer_alt_svc`, HTTP/3 `104` RUFH | [`quic.goose`](quic.goose), [`http3.goose`](http3.goose), [`src/sagada_quic.c`](src/sagada_quic.c), [`src/sagada_h3.c`](src/sagada_h3.c) |
| WebTransport over HTTP/3 (`draft-ietf-webtrans-http3`) | `WtSession`, Extended `CONNECT`, bi/uni streams (`0x41`/`0x54`), RFC 9297 datagrams, `DRAIN`/`CLOSE` capsules, `run_h3_wt_worker` | [`webtransport.goose`](webtransport.goose), [`src/sagada_h3.c`](src/sagada_h3.c) |
| Prometheus `/metrics`, W3C `traceparent`, JSON logs | `prometheus_handler`, `baguio_render_prometheus`, `layer_trace_context`, `layer_trace_json*`, `AccessLogSink` | [`observability.goose`](observability.goose), [`src/sagada_obs.c`](src/sagada_obs.c) |
| `tower::ServiceExt::oneshot` | `oneshot_req`, `test_get`, `test_post`, `test_post_json`, `test_request`, `http_client_*` | [`testing.goose`](testing.goose) |

---

## Quickstart

### 1. Sync HTTP/1.1 Server

```goose
import std;
import baguio from "../baguio";
import sagada from "../sagada";

const R_HELLO: i64 = 1;

fn dispatch(ctx: sagada::Context) -> sagada::Response {
    if sagada::handler_id(ctx) == R_HELLO {
        let name, _ = sagada::path_param(ctx, "name");
        return sagada::json_raw(str("{\"hello\":\"", name[..], "\"}")[..]);
    }
    return sagada::not_found("Not Found");
}

thread_fn worker(rt: baguio::CoroRuntime, wid: i64) {
    sagada::run_worker(rt, wid, dispatch);
}

fn main() {
    let app = sagada::router_new();
    let _ = sagada::get(app, "/hello/:name", R_HELLO);
    sagada::layer_request_id(app, "x-request-id");

    var cfg = sagada::server_config_default();
    cfg.workers = 4;
    sagada::serve(app, "127.0.0.1", 8080, cfg, worker);
    sagada::router_destroy(app);
}
```

### 2. Async `coro fn` Handlers (Timers, Channels, WebSockets, SSE, Async FS)

```goose
coro fn async_dispatch(ctx: sagada::Context) -> sagada::Response
    yield baguio::Wait resume baguio::Event
{
    let hid = sagada::handler_id(ctx);
    if hid == R_SLEEP {
        let _ = yield baguio::wait_sleep_ms(10);
        return sagada::text("woke up!");
    }
    if hid == R_WS {
        let ws = sagada::ws_begin_upgrade(ctx);
        if !ws.ok { return sagada::bad_request("upgrade required"); }
        while !sagada::ws_try_flush(ws) {
            let _ = yield sagada::ws_wait_writable(ws);
        }
        loop {
            let ev = sagada::ws_try_next(ws);
            if ev.kind == sagada::WS_WOULD_BLOCK {
                let _ = yield sagada::ws_wait_readable(ws);
                continue;
            }
            if ev.kind != sagada::WS_TEXT { break; }
            { sagada::ws_queue_text(ws, sagada::ws_payload(ws)[..]); }
            while !sagada::ws_try_flush(ws) {
                let _ = yield sagada::ws_wait_writable(ws);
            }
        }
        sagada::ws_destroy(ws);
        return sagada::response_upgraded();
    }
    return sagada::not_found("Not Found");
}
```

---

## Package Layout

```
sagada/
├── sagada.build           # Package build sidecar (compiles C11 engine automatically)
├── sagada.goose           # Package entry point (re-exports all modules + imports baguio)
├── http.goose             # HTTP methods, status codes, Request/Response/Context handles & FFI
├── state.goose            # Thread-safe StateStore, RateLimiter, ServerMetrics
├── response.goose         # Ergonomic response builders, redirects, cookies, JSON errors
├── extract.goose          # Path, Query, Header, Auth, Cookie, Body, Json, Form, Multipart, Ext
├── router.goose           # Radix-tree Router, nest/merge/fallback, Tower-HTTP layers
├── middleware.goose       # Onion-model layer execution & custom middleware pipeline
├── server.goose           # Multi-core HTTP/1.1, Unix, h2c, TLS 1.3+ALPN & HTTP/3+WT servers
├── tls.goose              # Non-blocking TLS 1.3, ALPN, SNI & zero-downtime cert reload
├── http2.goose            # RFC 9113 HTTP/2 multiplexed streams & RFC 7541 HPACK codec
├── quic.goose             # RFC 9000/9001/9002/9221 QUIC v1 transport on baguio::UdpSocket
├── http3.goose            # RFC 9114 HTTP/3 & RFC 9204 QPACK engine bindings
├── webtransport.goose     # WebTransport over HTTP/3 (bi/uni streams, datagrams, capsules)
├── ws.goose               # RFC 6455 WebSocket upgrade & non-blocking frame API
├── sse.goose              # Server-Sent Events (text/event-stream) streaming API
├── stream.goose           # HTTP/1.1 Transfer-Encoding: chunked streaming response API
├── rufh.goose             # RUFH Resumable Uploads (104/POST/HEAD/PATCH/DELETE + store)
├── compression.goose      # RFC 1951 Deflate & RFC 1952 GZIP helpers
├── cookies.goose          # Signed (HMAC-SHA256) & Private (ChaCha20-Poly1305) CookieJar
├── static_files.goose     # ServeDir / ServeFile, ETag/304, Range/206/416, async baguio::fs
├── observability.goose    # Prometheus /metrics (sagada + baguio), W3C traceparent, JSON logs
├── testing.goose          # In-memory oneshot TestClient & non-blocking HTTP/1.1 test client
├── include/sagada.h       # Public C11 FFI header
├── src/
│   ├── sagada_internal.h  # Cross-platform rwlock/mutex, alias-safe buffer, KV & ASCII helpers
│   ├── sagada_http.c      # HTTP/1.1 parser, chunked/multipart/query/cookie codecs, serializer
│   ├── sagada_router.c    # Compressed segment radix tree, nest/merge, built-in layer engine
│   ├── sagada_state.c     # Rwlock StateStore, token-bucket RateLimiter, lock-free Metrics
│   ├── sagada_ws.c        # Self-contained SHA-1, Base64, RFC 6455 frame codec
│   ├── sagada_crypto_gzip.c # SHA-256, HMAC-SHA256, ChaCha20-Poly1305, Base64url, Deflate/GZIP
│   ├── sagada_rufh.c      # Thread-safe RUFH resumable upload session store (memory/disk)
│   ├── sagada_tls.c       # OpenSSL memory-BIO TLS 1.3 / ALPN / SNI / cert hot-reload
│   ├── sagada_h2.c        # Pure C11 RFC 9113 HTTP/2 & RFC 7541 HPACK + Huffman engine
│   ├── sagada_quic.c      # RFC 9000/9001/9002/9221 QUIC v1 transport + OpenSSL QUIC-TLS
│   ├── sagada_h3.c        # RFC 9114 HTTP/3, RFC 9204 QPACK, RFC 9297 Datagrams & WebTransport
│   └── sagada_obs.c       # W3C Trace Context (traceparent/tracestate), JSON logs & AccessLogSink
├── examples/
│   ├── hello_world.goose  # Concise quickstart with live loopback requests
│   ├── rest_api.goose     # Nested `/api/v1` JSON CRUD API + Bearer auth + StateStore
│   ├── websocket_chat.goose # Live WebSocket echo + SSE stream on async server
│   ├── webtransport_server.goose # Live HTTP/3 + WebTransport bi-stream & datagram echo demo
│   ├── observability_server.goose # Prometheus /metrics + W3C traceparent + JSON access log demo
│   └── http_bench.goose   # Multi-core keep-alive throughput benchmark
└── test/
    ├── run_tests.sh       # Automated runner for all 16 Goose test suites
    ├── run_sanitizers.sh  # Strict C11 warning/hardening + UBSan/ASan/TSan audit
    ├── c_audit.c          # Standalone multi-threaded C11 engine stress harness
    └── test_*.goose       # 16 comprehensive unit, integration, protocol, and soak suites
```

---

## Benchmarks

Measured on Linux x86\_64 using [`examples/http_bench.goose`](examples/http_bench.goose) (4 `baguio` server worker threads, 64 concurrent HTTP/1.1 keep-alive client coroutines × 500 requests = 32,000 requests per run):

| Workload | Requests | Wall Time | Throughput |
|---|---|---|---|
| `GET /plaintext` (static radix route, no middleware) | 32,000 | 88–124 ms | **258,000 – 363,000 req/s** |
| `GET /users/:id` (path param + JSON + `RequestId` + `SetResponseHeader`) | 32,000 | 99–110 ms | **289,000 – 322,000 req/s** |

---

## Running Tests & Audits

```bash
# Run all 16 Goose unit, protocol, integration, WebSocket, SSE, static-file, and soak suites
bash test/run_tests.sh

# Run strict C11 warning/hardening audit (-Wall -Wextra -Werror -Wpedantic -Wshadow) + UBSan/ASan/TSan
bash test/run_sanitizers.sh

# Build & run any example
goose build examples/rest_api.goose -o /tmp/rest_api && /tmp/rest_api
```
