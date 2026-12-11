# sagada

An Axum-inspired ergonomic async web framework for [The Goose Programming Language](https://github.com/aardappel/goose), built on top of [`baguio`](https://github.com/grepjava/baguio) as its Tokio-style work-stealing async runtime.

`sagada` pairs a zero-warning C11 HTTP/1.1, HTTP/2 (RFC 9113 + HPACK), HTTP/3 (RFC 9114 + QUIC v1 RFC 9000/9001/9002 + QPACK RFC 9204 + RFC 9221/9297 Datagrams), WebTransport over HTTP/3, TLS 1.3 (ALPN/SNI memory BIOs), radix-tree routing, state, crypto/GZIP, RFC 6455 WebSocket, and RUFH resumable-upload engine (compiled automatically via Goose's package build sidecar [`sagada.build`](sagada.build)) with idiomatic Goose APIs for per-handler route enums, typed path/query/form/JSON extractors with short-circuiting rejections, extensible `IntoResponse` and chainable response builders, Tower-HTTP & enum middleware layers, typed shared state/extensions, unified multi-transport servers (`bind_tcp`/`bind_unix`/`bind_h2c`/`bind_tls`/`bind_h3`), async `coro fn` handlers, chunked streaming, RUFH resumable uploads, compression, signed/encrypted cookies, WebSockets, SSE, static file serving, and in-memory testing.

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
                     │  NormalizePath • Enum MW    │
                     └──────────────┬──────────────┘
                                    │
           ┌────────────────────────┼────────────────────────┐
           ▼                        ▼                        ▼
   Route Enum `handle`     Async `coro fn` Handler    Upgraded Streams
   (typed Path/Json/Query) (timers, channels, fs)     (WebSocket / SSE)
```

---

## Axum-to-Sagada Parity Matrix

| Axum / Tower Concept | Sagada Equivalent | Module |
|---|---|---|
| `Router::new()` / `.route()` / `get(handler)` | `enum Api { ... }` + per-variant `fn sagada::handle(r: Api.Variant, ctx)` (compile-time exhaustive), `route<E>()`, `get<E>()`, `post<E>()`, `put<E>()`, `patch<E>()`, `delete<E>()`, `head<E>()`, `options<E>()`, `any<E>()` (plus low-level integer IDs) | [`ergonomics.goose`](ergonomics.goose), [`router.goose`](router.goose) |
| `:id`, `{id}`, `*path`, `{*path}` & `Path<T>` | Native radix tree (static > param > wildcard backtracking) + typed route-variant path fields (`fill_path_params<V>`, auto `400` on missing/invalid) & `path_param` / `path_param_i64` | [`src/sagada_router.c`](src/sagada_router.c), [`ergonomics.goose`](ergonomics.goose), [`extract.goose`](extract.goose) |
| `.nest()` / `.merge()` / `.fallback()` | `nest()`, `nest_owned()`, `merge()`, `merge_owned()`, `fallback()`, `fallback<E>()`, `method_not_allowed()`, `method_not_allowed<E>()` | [`router.goose`](router.goose), [`ergonomics.goose`](ergonomics.goose) |
| Automatic `405` + `Allow` & `HEAD` fallback | Built into router matching & response serializer | [`src/sagada_router.c`](src/sagada_router.c) |
| `.with_state(Arc<T>)` / `State<T>` | `with_state(app, store)` + thread-safe `StateStore` (`state_put<T>` / `state_get_typed<T>`, `state_put_json` / `state_get_json`, rwlock KV, counters, handles) | [`state.goose`](state.goose), [`ergonomics.goose`](ergonomics.goose) |
| `Query<T>`, `Form<T>`, `HeaderMap`, `TypedHeader` | `query<T>` / `extract_query<T>` (400/413), `form<T>` / `extract_form<T>` (415/413/422) with defaults, `Nullable<T>`, and repeated-key arrays; plus `query_param*`, `form_param*`, `header`, `bearer_token`, `basic_auth`, `cookie` | [`ergonomics.goose`](ergonomics.goose), [`extract.goose`](extract.goose) |
| `Json<T>`, `?` rejections, `Multipart`, `Bytes`, `Extension<T>` | Short-circuiting `json<T>` / `json_enum<E>` / `reject(...)`, `extract_json<T>`, `json_response`, `json_rejection` (415/413/400/422/500), `multipart_*`, `body_bytes`, `ext_put<T>` / `ext_get_typed<T>` / `ext_put_json` / `ext_get_json` | [`ergonomics.goose`](ergonomics.goose), [`extract.goose`](extract.goose), [`json_codec.goose`](json_codec.goose) |
| `IntoResponse` (`Html`, `Json`, `Redirect`, `(StatusCode, T)`) | Extensible `into_response(...)` (heterogeneous return types per variant + custom `fn sagada::into_response(v: MyType)`), `StatusBody<T>` / `reply` / `created`, chainable UFCS builders (`.status()`, `.header()`, `.add_header()`, `.cookie()`, `.body()`, `.close()`), `text`, `html`, `json_raw`, `bytes`, `no_content`, `redirect_*`, `error_json` | [`response.goose`](response.goose) |
| `tower_http` layers + `.layer()` / `.route_layer()` | `layer_request_id`, `layer_trace`, `layer_cors*`, `layer_body_limit`, `layer_timeout_ms`, `layer_concurrency_limit`, `layer_rate_limit`, `layer_set_header*`, `layer_normalize_path`, enum middleware (`layer_mw<Mw>`, `route_layer_mw<Mw>`, `sagada::before`, `sagada::after`, `run_routes_mw<E, Mw>`), plus `route_layer_*` | [`router.goose`](router.goose), [`middleware.goose`](middleware.goose), [`ergonomics.goose`](ergonomics.goose) |
| `axum::serve` + graceful shutdown | Unified `BindSpec` (`bind_tcp`, `bind_unix`, `bind_h2c`, `bind_tls`, `bind_h3`) with `start` / `serve`, `stop_server`, `run_routes*` (HTTP/1.1, h2c, TLS, H3), plus `start_async_server` / `serve_async_with_shutdown` | [`server.goose`](server.goose), [`ergonomics.goose`](ergonomics.goose) |
| `axum::extract::ws::WebSocketUpgrade` | `ws_begin_upgrade`, `ws_try_next`, `ws_wait_readable`, `ws_try_flush`, `ws_wait_writable`, `ws_payload`, `ws_queue_*` | [`ws.goose`](ws.goose) |
| `axum::response::Sse` | `sse_begin`, `sse_queue_event`, `sse_queue_data`, `sse_queue_comment`, `sse_try_flush`, `sse_wait_writable` | [`sse.goose`](sse.goose) |
| `tower_http::services::ServeDir` / `ServeFile` | `serve_dir`, `serve_file`, `static_fs_start` + `static_fs_finish` (async via `baguio::fs_read`), ETag/304, Range/206/416, traversal guard | [`static_files.goose`](static_files.goose) |
| `axum::body::Body` chunked streaming | `stream_begin`, `stream_queue_chunk`, `stream_queue_finish`, `stream_try_flush`, `stream_wait_writable` | [`stream.goose`](stream.goose) |
| IETF **RUFH** (`draft-ietf-httpbis-resumable-upload`) | `RufhStore`, `rufh_dispatch`, `rufh_queue_104` (`104`), `POST`/`HEAD`/`PATCH`/`DELETE`, atomic `.part`→`.done`, TTL sweep | [`rufh.goose`](rufh.goose), [`src/sagada_rufh.c`](src/sagada_rufh.c) |
| `tower_http::compression` (`gzip`/`deflate`) | `layer_compression`, `layer_compression_min_bytes`, `gzip_*`, `deflate_*`, `Vary: Accept-Encoding` | [`compression.goose`](compression.goose) |
| `axum_extra::extract::cookie::{Signed,Private}CookieJar` | `set_signed_cookie`, `signed_cookie*` (HMAC-SHA256), `set_private_cookie`, `private_cookie*` (ChaCha20-Poly1305 + AAD + key rotation) | [`cookies.goose`](cookies.goose), [`src/sagada_crypto_gzip.c`](src/sagada_crypto_gzip.c) |
| Unix Domain Socket HTTP/1.1 server | `bind_unix(path)` with `start`/`serve` (or `start_unix_server` / `start_async_unix_server`) on `baguio::UnixListener` | [`server.goose`](server.goose) |
| `axum-server` TLS 1.3 + ALPN (`h2` / `http/1.1`) | `tls_server_new*`, `tls_reload` (zero-downtime), `tls_generate_self_signed`, `bind_tls(addr, port, tls)` + `run_tls_routes*` (auto-negotiates `h2` & `http/1.1` on same port) | [`tls.goose`](tls.goose), [`src/sagada_tls.c`](src/sagada_tls.c) |
| `hyper` HTTP/2 (RFC 9113 + HPACK RFC 7541) | `H2Conn`, `HpackCodec`, `bind_h2c(addr, port)` + `run_h2c_routes*`, multiplexed streams, flow control, `GOAWAY`, `104` interim `HEADERS` | [`http2.goose`](http2.goose), [`src/sagada_h2.c`](src/sagada_h2.c) |
| HTTP/3 (RFC 9114 + QUIC v1 + QPACK RFC 9204) | `QuicEndpoint`/`QuicConn`, `H3Server`/`H3Conn`, `QpackCodec`, `bind_h3(addr, port, tls)` + `run_h3_routes*` on `baguio::UdpSocket`, PTO loss recovery, connection migration, `layer_alt_svc`, HTTP/3 `104` RUFH | [`quic.goose`](quic.goose), [`http3.goose`](http3.goose), [`src/sagada_quic.c`](src/sagada_quic.c), [`src/sagada_h3.c`](src/sagada_h3.c) |
| WebTransport over HTTP/3 (`draft-ietf-webtrans-http3`) | `WtSession`, Extended `CONNECT`, bi/uni streams (`0x41`/`0x54`), RFC 9297 datagrams, `DRAIN`/`CLOSE` capsules, `run_h3_wt_worker` | [`webtransport.goose`](webtransport.goose), [`src/sagada_h3.c`](src/sagada_h3.c) |
| Prometheus `/metrics`, W3C `traceparent`, JSON logs | `prometheus_handler`, `baguio_render_prometheus`, `layer_trace_context`, `layer_trace_json*`, `AccessLogSink` | [`observability.goose`](observability.goose), [`src/sagada_obs.c`](src/sagada_obs.c) |
| `tower::ServiceExt::oneshot` | `oneshot_routes<E>`, `oneshot_routes_mw<E, Mw>`, `test_routes_get`, `test_routes_post_json`, `test_routes_post_form`, `oneshot_req`, `test_get`, `test_post`, `test_post_json`, `http_client_*` | [`testing.goose`](testing.goose), [`ergonomics.goose`](ergonomics.goose) |

---

## Quickstart

### 1. Ergonomic Sync HTTP/1.1 Server (Route Enum, Typed Extractors & Enum Middleware)

Define one enum variant per route (with typed path parameters as variant fields), one `sagada::handle` function per variant (enforced exhaustively at compile time), and return any `IntoResponse` type (`Response`, strings, `i64` status codes, `StatusBody<T>`, or any JSON-serializable struct):

```goose
import std;
import baguio from "../baguio";
import sagada from "../sagada";

struct Todo      { id: i64 = 0, title: u8[..128] = [], done: bool = false }
struct NewTodo   { title: u8[..128] }
struct ListQuery { page: i64 = 1, limit: i64 = 20 }

enum Api {
    Health,
    CreateTodo,
    GetTodo { id: i64 },
}

enum ApiMw {
    Auth { token: u8[..64] },
}

fn sagada::before(m: ApiMw.Auth, ctx: sagada::Context) -> sagada::Response {
    let tok, ok = sagada::bearer_token(ctx);
    if !ok || tok[..] != m.token[..] {
        return sagada::error_json(sagada::STATUS_UNAUTHORIZED, "unauthorized");
    }
    return sagada::mw_continue();
}

fn sagada::handle(r: Api.Health, ctx: sagada::Context) -> const u8[:] {
    let _ = r; let _ = ctx;
    return "ok";
}

fn sagada::handle(r: Api.CreateTodo, ctx: sagada::Context) -> sagada::Response {
    let _ = r;
    let body = sagada::json<NewTodo>(ctx);   // auto 415 / 413 / 400 / 422 on failure
    if body.title.len == 0 {
        sagada::reject(sagada::STATUS_UNPROCESSABLE_ENTITY, "missing title");
    }
    let id = sagada::state_incr(ctx.state, "next_id");
    let todo = Todo { id: id, title: body.title, done: false };
    sagada::state_put(ctx.state, str("todo:", id), todo);
    return sagada::json_response(sagada::STATUS_CREATED, todo)
        .header("Location", str("/todos/", id));
}

fn sagada::handle(r: Api.GetTodo, ctx: sagada::Context) -> Todo {
    let _q = sagada::query<ListQuery>(ctx);  // auto 400 on invalid query params
    let todo, found = sagada::state_get_typed<Todo>(ctx.state, str("todo:", r.id));
    if !found { sagada::reject(sagada::STATUS_NOT_FOUND, "todo not found"); }
    return todo;                             // auto 200 application/json via IntoResponse
}

thread_fn worker(rt: baguio::CoroRuntime, wid: i64) {
    sagada::run_routes_mw<Api, ApiMw>(rt, wid);
}

fn main() {
    let store = sagada::state_new();
    let app = sagada::router_new();
    sagada::with_state(app, store);
    let _ = sagada::get<Api>(app, "/health", "Health");
    let _ = sagada::post<Api>(app, "/todos", "CreateTodo");
    let _ = sagada::get<Api>(app, "/todos/:id", "GetTodo");
    sagada::layer_mw<ApiMw>(app, ApiMw.Auth { token: "secret-token" });
    sagada::layer_request_id(app, "x-request-id");

    var cfg = sagada::server_config_default();
    cfg.workers = 4;
    sagada::serve(app, sagada::bind_tcp("127.0.0.1", 8080), cfg, worker);
    sagada::router_destroy(app);
    sagada::state_destroy(store);
}
```

> **Note:** You can also use `run_routes<Api>` when you don't need custom enum middleware, `run_h2c_routes*` / `run_tls_routes*` / `run_h3_routes*` for HTTP/2, TLS 1.3+ALPN, and HTTP/3, or `oneshot_routes<Api>` / `test_routes_get<Api>` for zero-socket unit tests.

### 2. Async `coro fn` Handlers (Timers, Channels, WebSockets, SSE, Async FS)

For handlers that suspend across `baguio::Wait` events, use `start_async_server` / `run_async_worker` with a `coro fn` dispatcher (and the non-throwing `extract_json` / `extract_query` / `extract_form` APIs, as Goose forbids `return ... from` targeting coroutines):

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
├── response.goose         # IntoResponse, StatusBody<T>, chainable UFCS builders, redirects, cookies
├── extract.goose          # Path, Query, Header, Auth, Cookie, Body, Json, Form, Multipart, Ext
├── json_codec.goose       # Generic typed JSON serializer/deserializer (reflection-based)
├── router.goose           # Radix-tree Router, nest/nest_owned/merge/merge_owned/fallback, layers
├── middleware.goose       # Onion-model layer execution & custom/enum middleware pipeline
├── ergonomics.goose       # Route enums, typed Path/Query/Form, short-circuit json/reject, typed State/Ext, enum MW, run_routes*
├── server.goose           # Unified BindSpec + multi-core HTTP/1.1, Unix, h2c, TLS 1.3+ALPN & HTTP/3+WT servers
├── tls.goose              # Non-blocking TLS 1.3, ALPN, SNI & zero-downtime cert reload
├── http2.goose            # RFC 9113 HTTP/2 multiplexed streams & RFC 7541 HPACK codec
├── quic.goose             # RFC 9000/9001/9002/9221 QUIC v1 transport on baguio::UdpSocket
├── http3.goose            # RFC 9114 HTTP/3 & RFC 9204 QPACK engine bindings
├── webtransport.goose     # WebTransport over HTTP/3 (bi/uni streams, datagrams, capsules)
├── ws.goose               # RFC 6455 WebSocket upgrade & non-blocking frame API
├── sse.goose              # Server-Sent Events (text/event-stream) streaming API
├── stream.goose           # HTTP/1.1 Transfer-Encoding: chunked streaming response API
├── rufh.goose             # RUFH Resumable Uploads (104/POST/HEAD/PATCH/DELETE + store)
├── compression.goose      # RFC 1950 zlib Deflate, RFC 1951 raw Deflate & RFC 1952 GZIP
├── cookies.goose          # Signed (HMAC-SHA256) & Private (ChaCha20-Poly1305) CookieJar
├── static_files.goose     # ServeDir / ServeFile, ETag/304, Range/206/416, async baguio::fs
├── observability.goose    # Prometheus /metrics (sagada + baguio), W3C traceparent, JSON logs
├── testing.goose          # In-memory oneshot TestClient & non-blocking HTTP/1.1 test client
├── include/sagada.h       # Public C11 FFI header
├── src/
│   ├── sagada_internal.h  # Cross-platform rwlock/mutex, alias-safe buffer, KV & ASCII helpers
│   ├── sagada_http.c      # Cross-yield Request/Response storage & parse-once query/form/mp caches
│   ├── sagada_router.c    # Compressed segment radix tree, nest/merge, layer config store
│   ├── sagada_state.c     # Rwlock StateStore, RateLimiter, lock-free Metrics & BufBag
│   ├── sagada_crypto_gzip.c # OpenSSL EVP (SHA-256, HMAC, ChaCha20-Poly1305) & strict RAND_bytes
│   ├── sagada_rufh.c      # Thread-safe RUFH resumable upload session store (memory/disk)
│   ├── sagada_tls.c       # OpenSSL memory-BIO TLS 1.3 / ALPN / SNI / cert hot-reload
│   ├── sagada_h2.c        # Pure C11 RFC 9113 HTTP/2 & RFC 7541 HPACK + Huffman engine
│   ├── sagada_quic.c      # RFC 9000/9001/9002/9221 QUIC v1 transport + OpenSSL QUIC-TLS
│   ├── sagada_h3.c        # RFC 9114 HTTP/3, RFC 9204 QPACK, RFC 9297 Datagrams & WebTransport
│   └── sagada_obs.c       # W3C Trace Context (traceparent/tracestate), JSON logs & AccessLogSink
├── examples/
│   ├── hello_world.goose          # Concise route-enum quickstart with live loopback requests
│   ├── rest_api.goose             # Nested `/api/v1` CRUD API: route enum, `json<T>`, `reject`, `ApiMw`, typed `StateStore`
│   ├── websocket_chat.goose       # Live WebSocket echo + SSE stream on async `coro fn` server
│   ├── webtransport_server.goose  # Live HTTP/3 + WebTransport bi-stream & datagram echo demo
│   ├── observability_server.goose # Prometheus `/metrics` + W3C `traceparent` + JSON access log demo
│   └── http_bench.goose           # Multi-core keep-alive plaintext & typed-JSON throughput benchmark
└── test/
    ├── run_tests.sh       # Automated runner for all 18 Goose test suites
    ├── run_sanitizers.sh  # Strict C11 warning/hardening + UBSan/ASan/TSan audit
    ├── c_audit.c          # Standalone multi-threaded C11 engine stress harness
    └── test_*.goose       # 18 comprehensive unit, integration, protocol, ergonomics, and soak suites
```

---

## Benchmarks

### Cross-Host vs Axum 0.8.9 (Gigabit Ethernet)

Measured over 1 Gbps Ethernet (`0.37 ms` avg RTT) from a 24-thread Core i9-12900KF load generator (`oha 1.17.0`, 2 s warmup + 10 s measured, 0 errors) against an 8-thread Core i5-8250U server running identical 8-worker **Sagada** (`-O2`, route-enum + `sagada::json<T>` + `IntoResponse`) and **Axum 0.8.9** (`--release`, `serde_json 1.0.157`, `tower-http 0.6.11`):

| Protocol / Workload | Sagada req/s | Axum 0.8.9 req/s | Delta | Sagada / Axum CPU (µs/req) |
| :--- | ---: | ---: | ---: | :---: |
| **HTTP/1.1** `GET /plaintext` (`c=256`) | **200,634** | 198,067 | **+1.3%** | 27.1 / 24.1 µs |
| **HTTP/1.1** `GET /mw/users/42` (`c=256`) | **186,101** | 183,461 | **+1.4%** | 32.9 / 32.4 µs |
| **HTTP/1.1** `POST /json` (`c=256`) | **192,278** | 190,597 | **+0.9%** | 31.1 / 30.4 µs |
| **HTTP/1.1** `POST /json/order` (`c=256`, nested 4-item) | **158,699** | 156,847 | **+1.2%** | **39.8** / 41.2 µs |
| **HTTP/2 (`h2c`)** `GET /plaintext` (`c=32, p=8`) | **696,539** | 244,261 | **+185.2% (2.85×)** | **10.9** / 29.2 µs |
| **HTTP/2 (`h2c`)** `POST /json` (`c=32, p=8`) | **500,881** | 220,025 | **+127.6% (2.28×)** | **15.0** / 33.5 µs |
| **HTTP/2 (`h2c`)** `POST /json/order` (`c=32, p=8`, nested 4-item) | **249,620** | 170,608 | **+46.3% (1.46×)** | **26.1** / 42.8 µs |

- **RSS Footprint**: `8.2 MB` for Sagada H2C across ~31M requests vs `19.1 MB` for Axum (**2.3× smaller**).
- Full machine specs, methodology, latency percentiles (`p50`/`p95`/`p99`), and all 18 workloads are documented in [**BENCHMARK.MD**](BENCHMARK.MD).

### Local Loopback Self-Benchmark

On Linux x86\_64 using [`examples/http_bench.goose`](examples/http_bench.goose) (4 `baguio` worker threads, 64 concurrent keep-alive client coroutines × 500 requests = 32,000 requests):

| Workload | Requests | Wall Time | Throughput |
|---|---|---|---|
| `GET /plaintext` (static radix route, no middleware) | 32,000 | 88–124 ms | **258,000 – 363,000 req/s** |
| `GET /users/:id` (typed path param + typed JSON + `RequestId` + `SetResponseHeader`) | 32,000 | 88–110 ms | **289,000 – 360,000 req/s** |

---

## Running Tests & Audits

```bash
# Run all 18 Goose unit, protocol, integration, WebSocket, SSE, static-file, ergonomics, and soak suites
bash test/run_tests.sh

# Run strict C11 warning/hardening audit (-Wall -Wextra -Werror -Wpedantic -Wshadow) + UBSan/ASan/TSan
bash test/run_sanitizers.sh

# Build & run any example
goose build examples/rest_api.goose -o ./rest_api && ./rest_api
```
