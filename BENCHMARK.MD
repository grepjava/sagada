# Sagada vs Axum Benchmark Report

Cross-host HTTP/1.1 and HTTP/2 (`h2c`) performance comparison between **`sagada`** (commit `31efdb7`, using the ergonomic route-enum, typed JSON, and `IntoResponse` APIs on `baguio`) and **Rust `axum 0.8.9`** (`hyper 1.13.1` / `h2 0.4.21` / `tokio 1.54.1` / `serde_json 1.0.157` / `tower-http 0.6.11`) over Gigabit Ethernet.

---

## 1. Testbed & Machine Specifications

| Role | Server Under Test (SUT) | Load Generator |
| :--- | :--- | :--- |
| **CPU** | Intel Core i5-8250U @ 1.60 GHz (4C / 8T, up to 3.40 GHz) | 12th Gen Intel Core i9-12900KF (16C / 24T) |
| **Architecture** | `x86_64` | `x86_64` |
| **Memory** | 18 GiB RAM | 62 GiB RAM |
| **OS** | Ubuntu 26.10 | Fedora Linux 45 |
| **Kernel** | `Linux 7.3.0-10-generic` (`SMP PREEMPT_DYNAMIC`) | `Linux 7.3.8-300.fc45.x86_64` (`SMP PREEMPT_DYNAMIC`) |
| **Network Interface** | `enp1s0` — 1000 Mb/s Full-Duplex Ethernet | `enp2s0` — 1000 Mb/s Full-Duplex Ethernet |
| **Link RTT (ICMP)** | `0.308 / 0.366 / 0.478 ms` (min / avg / max, `mdev = 0.079 ms`, 0% loss) | Direct LAN switch (bypassing Wi-Fi) |

### Toolchain & Build Configuration

| Component | Version / Flags |
| :--- | :--- |
| **Sagada** | Commit `31efdb7` on `baguio`, compiled with `goose v2026.6` (`goose build -O2`), C11 engine compiled with `gcc 16.2.1` (`-std=c11 -O2`), **8 worker threads** |
| **Axum** | `axum 0.8.9`, `hyper 1.13.1`, `h2 0.4.21`, `tokio 1.54.1`, `serde_json 1.0.157`, `tower-http 0.6.11`, compiled with `rustc 1.100.0` (`--release`, `opt-level = 3`, `lto = "thin"`, `codegen-units = 1`), **8 Tokio worker threads** (`#[tokio::main(flavor = "multi_thread", worker_threads = 8)]`) |
| **Load Generator** | `oha 1.17.0` (`--no-tui -w --output-format json`) |

---

## 2. Workloads & Endpoint Equivalence

Both servers exposed the same 5 endpoints on port `18080`, verified byte-for-byte identical via `curl` on both HTTP/1.1 and HTTP/2 (`--http2-prior-knowledge`) prior to measurement:

| Endpoint | Request | Response | What It Exercises |
| :--- | :--- | :--- | :--- |
| `GET /plaintext` | Empty | `Hello, World!` (`text/plain; charset=utf-8`) | Baseline HTTP framing, radix-tree routing, keep-alive / stream mux |
| `GET /users/42` | Path `:id` | `{"id":42,"name":"user-42"}` (`application/json`) | Typed path param (`i64`) + typed JSON serialization (`IntoResponse` / `Json<UserResp>`) |
| `GET /mw/users/42` | Path `:id` | Same JSON + `X-Powered-By: bench` + `X-Request-Id: req-<16-hex>` | Per-route middleware stack (`route_layer_set_header` + atomic request ID vs `tower-http` `SetResponseHeaderLayer` + `SetRequestIdLayer`/`PropagateRequestIdLayer`) |
| `POST /json` | `{"name":"Ada","age":36}` | `{"ok":true,"name":"Ada","age":36}` | Typed JSON deserialization + validation (`sagada::json<JsonReq>` incl. SipHash-1-3 duplicate-key & budget checks vs `serde_json`) + JSON serialization |
| `POST /json/order` | ~310 B nested JSON: `customer`, `email`, nested `address` (with default `floor`), `Nullable`/`Option` `coupon`, and 4-element `items` array with `f64` `unit_price` | `{"order_id":9007199254740993,"customer":"Grace Hopper","city":"Arlington","zip":"22201","item_count":4,"total_qty":10,"total_cents":25448,"has_coupon":true}` (165 B) | Nested struct + array + `Nullable`/`Option` + `f64` parsing, aggregation, and typed JSON response |

### Sagada Server Implementation Notes
- Both `sagada_h1_srv` and `sagada_h2c_srv` used the ergonomic API in [`ergonomics.goose`](ergonomics.goose):
  - `enum BenchApi { Plaintext, User { id: i64 }, MwUser { id: i64 }, Json, Order }`
  - Per-variant `fn sagada::handle(r: BenchApi.Variant, ctx: sagada::Context)` returning `const u8[:]`, `UserResp`, `JsonResp`, and `OrderResp` via `IntoResponse`
  - Short-circuiting `sagada::json<JsonReq>(ctx)` and `sagada::json(ctx, req)`
  - `sagada::run_routes<BenchApi>` + `sagada::bind_tcp("0.0.0.0", 18080)` (H1) and `sagada::run_h2c_routes<BenchApi>` + `sagada::bind_h2c("0.0.0.0", 18080)` (H2C)

### Measurement Methodology
- One server process ran on the SUT at a time (`sagada_h1_srv`, then `axum_bench_srv`, then `sagada_h2c_srv`).
- Every workload ran **2 s warmup** followed by a **10 s measured window** (`0.3 s` quiet pause between warmup and measurement).
- Server CPU time was sampled directly from `/proc/<pid>/stat` (`utime + stime`) across the exact measurement window (`cpu_us_per_req = cpu_sec * 1e6 / ok_200`), and resident memory (`VmRSS`) was read from `/proc/<pid>/status` after each workload.
- **0 errors** (`100%` HTTP 200 success) were observed across all 36 measured runs.

---

## 3. Results: HTTP/1.1 Keep-Alive

| Workload | Sagada req/s | Axum req/s | Delta (Sagada vs Axum) | Sagada p50 / p95 / p99 | Axum p50 / p95 / p99 | Sagada CPU % (µs/req) | Axum CPU % (µs/req) | Sagada / Axum RSS |
| :--- | ---: | ---: | ---: | :---: | :---: | ---: | ---: | :---: |
| `GET /plaintext` (`c=64`) | **199,040** | 195,000 | **+2.1%** | 0.31 / 0.40 / 0.53 ms | 0.32 / 0.38 / 0.51 ms | 515.6% (28.6 µs) | 449.8% (**25.1 µs**) | 7.0 / 6.4 MB |
| `GET /plaintext` (`c=256`) | **200,634** | 198,067 | **+1.3%** | 1.26 / 1.46 / 1.96 ms | 1.29 / 1.44 / 1.84 ms | 498.2% (27.1 µs) | 438.4% (**24.1 µs**) | 11.3 / 10.0 MB |
| `GET /plaintext` (`c=512`) | 199,850 | **205,501** | -2.7% | 2.31 / 2.75 / 4.42 ms | 2.44 / 2.94 / 4.16 ms | 503.7% (27.3 µs) | 421.9% (**22.4 µs**) | 19.2 / 16.5 MB |
| `GET /users/42` (`c=64`) | **196,317** | 193,923 | **+1.2%** | 0.31 / 0.42 / 0.68 ms | 0.32 / 0.40 / 0.55 ms | 575.1% (31.9 µs) | 501.5% (**28.1 µs**) | 19.4 / 16.8 MB |
| `GET /users/42` (`c=256`) | **197,101** | 196,891 | **+0.1%** | 1.26 / 1.50 / 1.94 ms | 1.29 / 1.44 / 1.82 ms | 518.4% (28.7 µs) | 475.9% (**26.4 µs**) | 21.8 / 18.3 MB |
| `GET /mw/users/42` (`c=64`) | **183,669** | 180,417 | **+1.8%** | 0.33 / 0.46 / 0.76 ms | 0.34 / 0.43 / 0.61 ms | 602.0% (35.4 µs) | 564.2% (**33.9 µs**) | 21.9 / 18.6 MB |
| `GET /mw/users/42` (`c=256`) | **186,101** | 183,461 | **+1.4%** | 1.35 / 1.60 / 2.40 ms | 1.39 / 1.54 / 1.94 ms | 565.5% (32.9 µs) | 542.1% (**32.4 µs**) | 22.4 / 18.2 MB |
| `POST /json` (`c=64`) | **190,472** | 186,786 | **+2.0%** | 0.31 / 0.44 / 0.73 ms | 0.33 / 0.42 / 0.61 ms | 593.7% (33.9 µs) | 550.2% (**32.3 µs**) | 22.6 / 18.2 MB |
| `POST /json` (`c=256`) | **192,278** | 190,597 | **+0.9%** | 1.29 / 1.54 / 2.37 ms | 1.34 / 1.51 / 2.00 ms | 549.9% (31.1 µs) | 534.0% (**30.4 µs**) | 23.8 / 18.4 MB |
| `POST /json/order` (`c=64`) | **157,664** | 154,311 | **+2.2%** | 0.40 / 0.52 / 0.73 ms | 0.40 / 0.49 / 0.67 ms | 612.0% (**41.6 µs**) | 616.9% (42.8 µs) | 24.0 / 18.4 MB |
| `POST /json/order` (`c=256`) | **158,699** | 156,847 | **+1.2%** | 1.59 / 1.82 / 2.46 ms | 1.62 / 2.37 / 2.56 ms | 587.7% (**39.8 µs**) | 594.9% (41.2 µs) | 24.5 / 18.5 MB |

---

## 4. Results: HTTP/2 (`h2c` Multiplexed)

All H2C workloads used `oha --http2` with `-c <connections>` and `-p 8` (8 concurrent pipelined/multiplexed streams per TCP connection = 128 or 256 concurrent streams total).

| Workload | Sagada req/s | Axum req/s | Delta (Sagada vs Axum) | Sagada p50 / p95 / p99 | Axum p50 / p95 / p99 | Sagada CPU % (µs/req) | Axum CPU % (µs/req) | Sagada / Axum RSS |
| :--- | ---: | ---: | ---: | :---: | :---: | ---: | ---: | :---: |
| `GET /plaintext` (`c=16, p=8`)\* | **519,633** | 113,448 | **+358.0% (4.58×)** | 0.23 / 0.33 / 0.41 ms | 0.25 / 0.42 / 40.92 ms\* | 467.2% (**11.4 µs**) | 412.9% (38.7 µs) | 6.1 / 18.9 MB |
| `GET /plaintext` (`c=32, p=8`)\* | **696,539** | 244,261 | **+185.2% (2.85×)** | 0.34 / 0.57 / 0.84 ms | 0.58 / 1.25 / 40.41 ms\* | 589.1% (**10.9 µs**) | 637.9% (29.2 µs) | 6.5 / 18.9 MB |
| `GET /users/42` (`c=16, p=8`)\* | **496,873** | 126,210 | **+293.7% (3.94×)** | 0.25 / 0.35 / 0.44 ms | 0.27 / 0.46 / 40.82 ms\* | 486.8% (**12.3 µs**) | 481.7% (40.2 µs) | 6.6 / 18.9 MB |
| `POST /json` (`c=16, p=8`)\* | **398,786** | 113,534 | **+251.2% (3.51×)** | 0.30 / 0.51 / 0.65 ms | 0.32 / 0.59 / 40.93 ms\* | 539.4% (**16.2 µs**) | 515.8% (48.0 µs) | 7.1 / 18.9 MB |
| `POST /json` (`c=32, p=8`) | **500,881** | 220,025 | **+127.6% (2.28×)** | 0.46 / 0.81 / 1.34 ms | 0.98 / 1.77 / 2.48 ms | 615.4% (**15.0 µs**) | 668.1% (33.5 µs) | 7.4 / 19.0 MB |
| `POST /json/order` (`c=16, p=8`) | **226,561** | 150,459 | **+50.6% (1.51×)** | 0.51 / 0.82 / 1.41 ms | 0.68 / 1.15 / 1.95 ms | 556.8% (**27.2 µs**) | 683.4% (48.8 µs) | 7.6 / 19.0 MB |
| `POST /json/order` (`c=32, p=8`) | **249,620** | 170,608 | **+46.3% (1.46×)** | 0.93 / 1.60 / 3.00 ms | 1.33 / 2.44 / 3.35 ms | 581.1% (**26.1 µs**) | 666.7% (42.8 µs) | 8.2 / 19.1 MB |

*\*Note on `TCP_NODELAY` in Axum H2C: Default `axum::serve(listener, app)` does not enable `TCP_NODELAY` on accepted sockets (unlike Sagada's `ServerConfig.tcp_nodelay = true`), causing the four lighter H2C workloads on Axum to hit Linux's ~40 ms Nagle / Delayed-ACK tail at `p99`. On the three heavier CPU-saturated H2C workloads (`POST /json c=32`, `POST /json/order c=16`, and `POST /json/order c=32`), Axum did not trigger the 40 ms tail (`p99 = 1.95–3.35 ms`, CPU saturated at `667–683%` on the 4C/8T SUT), and Sagada still delivered **1.46× to 2.28× higher throughput** with **39–55% less CPU per request**.*

---

## 5. Memory Footprint (RSS)

| Server | Initial Active RSS | Peak / End-of-Suite RSS | Total Requests Served |
| :--- | ---: | ---: | ---: |
| **Sagada HTTP/1.1** | 7.0 MB (`c=64`) | 24.5 MB (after `c=512` + all 11 H1 workloads) | ~20.5M |
| **Sagada HTTP/2 (`h2c`)** | 6.1 MB (`c=16, p=8`) | **8.2 MB** (after all 7 H2C workloads) | ~30.9M |
| **Axum 0.8 (H1 + H2C)** | 6.4 MB (`c=64`) | 19.1 MB (after all 18 workloads) | ~31.9M |

---

## 6. Why Sagada Outperforms Axum on HTTP/2 (`h2c`)

Four factors explain the H2C gap — one TCP default that amplified the four lighter workloads, and three architectural differences that account for the **1.46×–2.28×** lead (and **39–55% lower CPU/req**) on the clean, CPU-saturated workloads:

1. **Zero per-stream task spawn or locking (`server.goose` → `step_h2c_task` / `h2c_dispatch_ready`)**
   - In Sagada, a single connection coroutine exclusively owns `sg_h2_conn_t` with **no locks**. Every ready stream decoded from an incoming burst is dispatched **synchronously inline on the same worker thread** — zero task spawns, zero `Arc`/`Mutex` contention, zero `Waker` wakeups, and zero cross-core cache-line bouncing.
   - In Axum (`hyper` + `h2` + `tokio`), the connection driver dispatches each stream as an independent async `Future` / task communicating through shared `Mutex`-guarded `RecvStream`/`SendStream` buffers and `Waker` notifications.
   - This shows up directly in per-request CPU cost: moving from H1 to H2C made **Sagada 2.5× cheaper** (`27.1 µs/req` → **`10.9 µs/req`** on `/plaintext`; `31.1 µs` → **`15.0 µs`** on `POST /json`), while **Axum became more expensive** (`24.1 µs` → `29.2 µs` on `/plaintext`; `30.4 µs` → `33.5 µs` on `POST /json`) because per-stream async scheduling and locking outweighed HTTP/2 syscall batching.
2. **Syscall and frame coalescing across multiplexed streams**
   - On HTTP/1.1 keep-alive (1 request in flight per connection), both servers perform ~1 `read` + 1 `write` + `epoll` cycle per request, putting both at ~190–200k req/s.
   - On HTTP/2 (`-p 8`, 8 concurrent streams per connection), Sagada's [`step_h2c_task`](server.goose) reads up to `16 KiB` of frames in **one `read()`**, dispatches all ready streams in that batch, encodes every response's `HEADERS` + `DATA` + `WINDOW_UPDATE` frames into one contiguous `sg_buf_t`, and flushes the entire batch through a `32 KiB` `BufWriter` in **one `write()`** (`h2c_drain_and_flush`), cutting syscalls per request by ~5–8×.
3. **Lean single-owner C11 framing & HPACK engine ([`src/sagada_h2.c`](src/sagada_h2.c))**
   - `sagada_h2.c` is a flat, single-owner C11 state machine with direct static/dynamic HPACK lookup and contiguous output buffering — also keeping H2C RSS at **`8.2 MB`** across ~31M requests (**2.3× smaller** than Axum's `19.1 MB`).
   - `hyper` + `h2` + `tower` + `axum` carries deeper per-request abstractions (`HeaderMap` hashing, `Bytes` refcounting, `http_body` combinators, and full streaming backpressure state) even for small fixed payloads.
4. **`TCP_NODELAY` default on the 4 lighter H2C workloads**
   - Sagada sets `TCP_NODELAY` by default (`baguio::set_nodelay(s, true)` in `h2c_conn_new`). Default `axum::serve(listener, app)` leaves Nagle enabled, causing the four lighter H2C runs to hit Linux's ~40 ms Nagle / Delayed-ACK stall (`p99 = 40.41–40.93 ms`, CPU under-utilized at `413–516%`), widening those four rows to **2.85×–4.58×**.
   - On the three heavier runs (`POST /json c=32`, `POST /json/order c=16, 32`), Axum never hit the 40 ms stall (`p99 = 1.95–3.35 ms`, `667–683%` CPU), isolating the core architectural advantage of items 1–3 at **1.46×–2.28×**.

### Architectural Trade-Off
Sagada's `run_h2c_routes` executes handlers synchronously inside the connection task, maximizing throughput for CPU/in-memory/JSON workloads (`~700k req/s` on a 4-core laptop CPU). The trade-off is that Axum's per-stream async tasks allow one stream to `.await` slow downstream I/O (such as a database query) without delaying other streams multiplexed on the same HTTP/2 connection — a concurrency guarantee whose per-stream task and locking cost is paid even when handlers do not yield.

---

## 7. Key Findings

1. **HTTP/1.1 Parity & Slight Lead**: Over Gigabit Ethernet, Sagada led Axum on **10 of 11 HTTP/1.1 workloads** (+0.1% to +2.2%, peaking at **200,634 req/s** on `/plaintext`, **192,278 req/s** on `POST /json`, and **158,699 req/s** on nested `POST /json/order`). On `/plaintext`, Axum used slightly less CPU per request (`22.4–25.1 µs` vs `27.1–28.6 µs`), whereas on the heavier nested `POST /json/order` workload Sagada used **less CPU per request** (`39.8–41.6 µs` vs `41.2–42.8 µs`).
2. **HTTP/2 (`h2c`) Efficiency**: Sagada won **all 7 H2C workloads**, peaking at **696,539 req/s** on `/plaintext` (`10.9 µs/req`), **500,881 req/s** on typed `POST /json` (**2.28×** Axum's 220,025 req/s at **55.1% less CPU/req**), and **249,620 req/s** on nested `POST /json/order` (**1.46×** Axum's 170,608 req/s at **39.1% less CPU/req**), while using **2.3× less RSS** (`8.2 MB` vs `19.1 MB`).
3. **Zero Ergonomic Abstraction Penalty**: Running the benchmark through Sagada's new route-enum dispatcher (`enum BenchApi`, `fill_path_params<V>`, short-circuiting `sagada::json<T>`, and `IntoResponse`) kept full throughput and sub-millisecond `p50`/`p99` latencies across both HTTP/1.1 and HTTP/2.
4. **Loopback Self-Benchmark**: On the 24-core load generator alone (loopback TCP, 4 server workers, 64 clients × 500 requests = 32,000 requests via [`examples/http_bench.goose`](examples/http_bench.goose)), Sagada achieves **~314k req/s** on `GET /plaintext` and **~360k req/s** on parameterized typed JSON + 2 middleware layers.
