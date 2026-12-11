// sagada/server.goose — Multi-core HTTP/1.1 Server Engine built directly on
// baguio::CoroRuntime, TcpListener/TcpStream, BufReader/BufWriter, Select,
// CancellationToken, TaskTracker, Semaphore, and SignalStream.
namespace sagada;

import std;
import baguio from "../baguio";
import .http;
import .state;
import .response;
import .router;
import .middleware;
import .tls;
import .http2;
import .quic;
import .http3;
import .webtransport;

// ============================================================================
// Server Configuration & Handle
// ============================================================================

struct ServerConfig {
    workers: i64               = 4,
    backlog: i64               = 1024,
    read_buf_cap: i64          = 8192,
    write_buf_cap: i64         = 8192,
    max_headers: i64           = 100,
    max_header_bytes: i64      = 65536,
    max_uri_bytes: i64         = 8192,
    max_body_bytes: i64        = 2097152,   // 2 MiB default (exact Axum DefaultBodyLimit!)
    header_timeout_ms: i64     = 10000,     // 10s
    keep_alive_timeout_ms: i64 = 60000,     // 60s
    request_timeout_ms: i64    = 0,         // 0 = no global timeout (override via layer_timeout_ms)
    tcp_nodelay: bool          = true,
}

fn server_config_default() -> ServerConfig {
    return ServerConfig { .. };
}

struct ServerHandle {
    crt: baguio::CoroRuntime,
    port: i64 = 0,
    cancel: baguio::CancellationToken,
    owns_cancel: bool = false,
    tracker: baguio::TaskTracker,
    metrics: ServerMetrics,
    router: Router,
}

// ============================================================================
// Internal Connection State Machine (shared between Sync and Async servers)
// ============================================================================

const CONN_READ_HEAD: i64       = 0;
const CONN_FLUSH_100: i64       = 1;
const CONN_READ_BODY: i64       = 2;
const CONN_ACQUIRE_SEM: i64     = 3;
const CONN_DISPATCH: i64        = 4;
const CONN_POLL_ASYNC: i64      = 5;
const CONN_FLUSH_RESP: i64      = 6;
const CONN_DONE: i64            = 7;

struct AcceptState {
    crt: baguio::CoroRuntime,
    is_unix: bool = false,
    listener: baguio::TcpListener,
    unix_listener: baguio::UnixListener,
    router: Router,
    cfg: ServerConfig,
    cancel: baguio::CancellationToken,
    tracker: baguio::TaskTracker,
    metrics: ServerMetrics,
}

struct ConnState {
    crt: baguio::CoroRuntime,
    stream: baguio::IoReg,
    peer_port: i64 = 0,
    reader: baguio::BufReader,
    writer: baguio::BufWriter,
    req: Request,
    router: Router,
    cfg: ServerConfig,
    cancel: baguio::CancellationToken,
    tracker: baguio::TaskTracker,
    metrics: ServerMetrics,

    phase: i64 = 0,
    served_reqs: i64 = 0,
    head_bytes_in: i64 = 0,
    body_rem: i64 = 0,
    eff_body_limit: i64 = 0,
    keep_alive: bool = true,
    close_after: bool = false,

    // Match & middleware state
    match_rc: i64 = 0,
    handler_id: i64 = 0,
    route_id: i64 = 0,
    eff_route_id: i64 = 0,
    allow_mask: i64 = 0,
    head_fb: bool = false,
    entered_layers: i64 = 0,
    req_start_ns: i64 = 0,

    // Concurrency & async timeout state
    sem_handle: u64 = 0,
    sem_held: bool = false,
    async_deadline_ns: i64 = 0,
    async_raced_timeout: bool = false,
}

fn conn_state_new_io(crt: baguio::CoroRuntime, io: baguio::IoReg, peer_port: i64,
                     router: Router, cfg: ServerConfig,
                     cancel: baguio::CancellationToken, tracker: baguio::TaskTracker,
                     metrics: ServerMetrics) -> ConnState {
    baguio::tracker_enter(tracker);
    if metrics.handle != 0 {
        sagada_metrics_on_conn_open(metrics.handle);
    }
    let req = request_new();
    sagada_req_set_peer_port(req.handle, peer_port);
    return ConnState {
        crt: crt,
        stream: io,
        peer_port: peer_port,
        reader: baguio::buf_reader_new(io, cfg.read_buf_cap),
        writer: baguio::buf_writer_new(io, cfg.write_buf_cap),
        req: req,
        router: router,
        cfg: cfg,
        cancel: cancel,
        tracker: tracker,
        metrics: metrics,
        phase: CONN_READ_HEAD,
        ..
    };
}

fn conn_state_new(crt: baguio::CoroRuntime, stream: baguio::TcpStream,
                  router: Router, cfg: ServerConfig,
                  cancel: baguio::CancellationToken, tracker: baguio::TaskTracker,
                  metrics: ServerMetrics) -> ConnState {
    if cfg.tcp_nodelay {
        let _ = baguio::set_nodelay(stream, true);
    }
    let pp = baguio::peer_port(stream);
    return conn_state_new_io(crt, baguio::as_io(stream), pp, router, cfg, cancel, tracker, metrics);
}

fn conn_state_new_unix(crt: baguio::CoroRuntime, stream: baguio::UnixStream,
                       router: Router, cfg: ServerConfig,
                       cancel: baguio::CancellationToken, tracker: baguio::TaskTracker,
                       metrics: ServerMetrics) -> ConnState {
    return conn_state_new_io(crt, baguio::as_io(stream), 0, router, cfg, cancel, tracker, metrics);
}

fn conn_release_sem(c: ConnState&) {
    if c.sem_held && c.sem_handle != 0 {
        baguio::release(baguio::Semaphore { handle: c.sem_handle }, 1);
        c.sem_held = false;
    }
}

fn conn_cleanup(c: ConnState&) {
    conn_release_sem(c);
    if c.req.handle != 0 {
        request_destroy(c.req);
        c.req = Request { handle: 0 };
    }
    if c.reader.handle != 0 {
        baguio::buf_reader_destroy(c.reader);
        c.reader = baguio::BufReader { io: baguio::IoReg { .. }, handle: 0 };
    }
    if c.writer.handle != 0 {
        baguio::buf_writer_destroy(c.writer);
        c.writer = baguio::BufWriter { io: baguio::IoReg { .. }, handle: 0 };
    }
    if baguio::is_valid(c.stream) {
        let _ = baguio::shutdown_write(c.stream);
        baguio::close(c.stream);
        c.stream = baguio::IoReg { drv: 0, id: 0 };
    }
    if c.metrics.handle != 0 {
        sagada_metrics_on_conn_close(c.metrics.handle);
    }
    if c.tracker.handle != 0 {
        baguio::tracker_exit(c.tracker);
        c.tracker = baguio::TaskTracker { handle: 0 };
    }
    c.phase = CONN_DONE;
}

fn conn_make_context(c: ConnState) -> Context {
    return Context {
        req: c.req,
        router: c.router,
        state: router_state(c.router),
        metrics: c.metrics,
        handler_id: c.handler_id,
        route_id: c.route_id,
        crt: c.crt,
        stream: c.stream,
        reader: c.reader,
        writer: c.writer,
        cancel: c.cancel,
        h2_conn: 0,
        h2_stream_id: 0,
        h3_conn: 0,
        h3_stream_id: -1,
    };
}

fn conn_queue_response(c: ConnState&, res: Response, record_metrics: bool) {
    let status_code = sagada_resp_status(res.handle);
    let close_req   = sagada_resp_should_close(res.handle);
    let ka          = c.keep_alive && !c.close_after && !close_req && !baguio::is_cancelled(c.cancel);
    if !ka { c.close_after = true; }

    var wire: u8[>..] = [];
    sagada_resp_serialize(res.handle, ka, wire);
    let bytes_out = wire.len;
    let _ = baguio::buf_writer_write(c.writer, wire[..]);

    if record_metrics && c.metrics.handle != 0 {
        let bytes_in = c.head_bytes_in + sagada_req_body_len(c.req.handle);
        let t0 = sagada_req_start_ns(c.req.handle);
        let dur_us = if t0 > 0 { (sagada_monotonic_ns() - t0) / 1000 } else { 0 };
        sagada_metrics_on_request_proto(c.metrics.handle, 1, status_code, bytes_in, bytes_out, dur_us);
    }
    response_destroy(res);
    c.phase = CONN_FLUSH_RESP;
}

fn conn_queue_protocol_error(c: ConnState&, status_code: i64) {
    c.keep_alive  = false;
    c.close_after = true;
    let msg = status_reason(status_code);
    let res = text(status_code, msg[..]);
    sagada_resp_set_close(res.handle, true);
    conn_queue_response(c, res, true);
}

fn conn_wait_readable(c: ConnState, timeout_ms: i64) -> baguio::PollStep {
    var spec = baguio::select_biased();
    baguio::on_readable(spec, c.stream);
    if c.cancel.handle != 0 {
        baguio::on_cancel(spec, c.cancel);
    }
    if timeout_ms > 0 {
        baguio::on_timeout_ms(spec, timeout_ms);
    }
    return baguio::PollStep { wait: baguio::wait_select(spec), suspended: true };
}

fn conn_wait_writable(c: ConnState) -> baguio::PollStep {
    var spec = baguio::select_biased();
    baguio::on_writable(spec, c.stream);
    if c.cancel.handle != 0 {
        baguio::on_cancel(spec, c.cancel);
    }
    return baguio::PollStep { wait: baguio::wait_select(spec), suspended: true };
}

fn is_non_io_wake(ev: baguio::Event) -> bool {
    if ev == baguio::Event.Closed || ev == baguio::Event.Cancelled || ev == baguio::Event.Timeout {
        return true;
    }
    match ev {
        Selected s => {
            // Branch 0 is always the I/O stream; branch >= 1 is cancel or timeout.
            return s.branch != 0;
        },
        _ => { return false; },
    }
}

// Step READ_HEAD, FLUSH_100, READ_BODY, ACQUIRE_SEM, and FLUSH_RESP (common to Sync & Async!).
// Returns:
//   - PollStep with suspended=true  -> yield to baguio
//   - PollStep with suspended=false -> either CONN_DISPATCH ready (c.phase == CONN_DISPATCH)
//                                      or connection closed (c.phase == CONN_DONE)
fn conn_step_io(c: ConnState&, ev: baguio::Event) -> baguio::PollStep {
    var cur_ev = ev;
    loop {
        if c.phase == CONN_READ_HEAD {
            if is_non_io_wake(cur_ev) {
                conn_cleanup(c);
                return baguio::PollStep { wait: baguio::wait_yield(), suspended: false };
            }
            cur_ev = baguio::Event.Ready;

            var line_rc: i64 = 0;
            var n: i64 = 0;
            {
                var line: u8[>..] = [];
                n = baguio::buf_reader_try_read_line(c.reader, line);
                if n > 0 {
                    if c.head_bytes_in == 0 {
                        c.req_start_ns = sagada_monotonic_ns();
                    }
                    c.head_bytes_in += n;
                    line_rc = sagada_req_feed_head_line(
                        c.req.handle, line[..],
                        c.cfg.max_headers, c.cfg.max_header_bytes, c.cfg.max_uri_bytes
                    );
                }
            }
            if n == baguio::IO_WOULD_BLOCK {
                let tmo = if c.head_bytes_in == 0 && c.served_reqs > 0 {
                    c.cfg.keep_alive_timeout_ms
                } else {
                    c.cfg.header_timeout_ms
                };
                return conn_wait_readable(c, tmo);
            }
            if n <= 0 {
                conn_cleanup(c);
                return baguio::PollStep { wait: baguio::wait_yield(), suspended: false };
            }
            if line_rc < 0 {
                conn_queue_protocol_error(c, -line_rc);
                continue;
            }
            if line_rc == 0 {
                continue; // more header lines
            }

            // Head complete!
            sagada_req_set_start_ns(c.req.handle, c.req_start_ns);
            c.keep_alive  = sagada_req_keep_alive(c.req.handle);
            c.close_after = !c.keep_alive;

            // Pre-match router to find effective route-level body limit & concurrency limit
            var hid: i64 = 0;
            var rid: i64 = 0;
            var allow_mask: i64 = 0;
            var head_fb = false;
            c.match_rc   = sagada_router_match(c.router.handle, c.req.handle,
                                               hid, rid, allow_mask, head_fb);
            c.handler_id = hid;
            c.route_id   = rid;
            c.allow_mask = allow_mask;
            c.head_fb    = head_fb;
            c.eff_route_id = if c.match_rc == MATCH_OK { rid } else { 0 };
            c.eff_body_limit = sagada_router_max_body_bytes(
                c.router.handle, c.eff_route_id, c.cfg.max_body_bytes
            );

            let is_chunked = sagada_req_is_chunked(c.req.handle);
            let cl = sagada_req_content_length(c.req.handle);
            if !is_chunked && c.eff_body_limit > 0 && cl > c.eff_body_limit {
                if c.metrics.handle != 0 { sagada_metrics_on_body_limit(c.metrics.handle); }
                conn_queue_protocol_error(c, STATUS_PAYLOAD_TOO_LARGE);
                continue;
            }
            c.body_rem = if is_chunked { -1 } else { cl };

            if sagada_req_expect_continue(c.req.handle) && (is_chunked || cl > 0) {
                let _ = baguio::buf_writer_write(c.writer, "HTTP/1.1 100 Continue\r\n\r\n");
                c.phase = CONN_FLUSH_100;
                continue;
            }
            if is_chunked || cl > 0 {
                c.phase = CONN_READ_BODY;
            } else {
                c.phase = CONN_ACQUIRE_SEM;
            }
            continue;
        }

        if c.phase == CONN_FLUSH_100 {
            if is_non_io_wake(cur_ev) {
                conn_cleanup(c);
                return baguio::PollStep { wait: baguio::wait_yield(), suspended: false };
            }
            cur_ev = baguio::Event.Ready;
            let frc = baguio::buf_writer_try_flush(c.writer);
            if frc == baguio::IO_WOULD_BLOCK {
                return conn_wait_writable(c);
            }
            if frc < 0 {
                conn_cleanup(c);
                return baguio::PollStep { wait: baguio::wait_yield(), suspended: false };
            }
            c.phase = CONN_READ_BODY;
            continue;
        }

        if c.phase == CONN_READ_BODY {
            if is_non_io_wake(cur_ev) {
                conn_cleanup(c);
                return baguio::PollStep { wait: baguio::wait_yield(), suspended: false };
            }
            cur_ev = baguio::Event.Ready;

            if sagada_req_is_chunked(c.req.handle) {
                var n: i64 = 0;
                var chk_rc: i64 = 0;
                {
                    var line: u8[>..] = [];
                    n = baguio::buf_reader_try_read_line(c.reader, line);
                    if n > 0 {
                        var consumed: i64 = 0;
                        chk_rc = sagada_req_feed_chunked(
                            c.req.handle, line[..], c.eff_body_limit, consumed
                        );
                    }
                }
                if n == baguio::IO_WOULD_BLOCK {
                    return conn_wait_readable(c, c.cfg.header_timeout_ms);
                }
                if n <= 0 {
                    conn_cleanup(c);
                    return baguio::PollStep { wait: baguio::wait_yield(), suspended: false };
                }
                if chk_rc < 0 {
                    if chk_rc == -STATUS_PAYLOAD_TOO_LARGE && c.metrics.handle != 0 {
                        sagada_metrics_on_body_limit(c.metrics.handle);
                    }
                    conn_queue_protocol_error(c, -chk_rc);
                    continue;
                }
                if chk_rc == 1 {
                    c.phase = CONN_ACQUIRE_SEM;
                }
                continue;
            } else {
                if c.body_rem <= 0 {
                    c.phase = CONN_ACQUIRE_SEM;
                    continue;
                }
                let take = if c.body_rem > 65536 { 65536 } else { c.body_rem };
                var n: i64 = 0;
                var app_rc: i64 = 0;
                {
                    var chunk: u8[>..] = [];
                    n = baguio::buf_reader_try_read_exact(c.reader, take, chunk);
                    if n > 0 {
                        app_rc = sagada_req_append_body(c.req.handle, chunk[..], c.eff_body_limit);
                    }
                }
                if n == baguio::IO_WOULD_BLOCK {
                    return conn_wait_readable(c, c.cfg.header_timeout_ms);
                }
                if n <= 0 {
                    conn_cleanup(c);
                    return baguio::PollStep { wait: baguio::wait_yield(), suspended: false };
                }
                if app_rc < 0 {
                    if app_rc == -STATUS_PAYLOAD_TOO_LARGE && c.metrics.handle != 0 {
                        sagada_metrics_on_body_limit(c.metrics.handle);
                    }
                    conn_queue_protocol_error(c, -app_rc);
                    continue;
                }
                c.body_rem -= n;
                if c.body_rem <= 0 {
                    c.phase = CONN_ACQUIRE_SEM;
                }
                continue;
            }
        }

        if c.phase == CONN_ACQUIRE_SEM {
            let sem_h = sagada_router_concurrency_sem(c.router.handle, c.eff_route_id);
            if sem_h != 0 && !c.sem_held {
                let sem = baguio::Semaphore { handle: sem_h };
                if baguio::try_acquire(sem, 1) {
                    c.sem_handle = sem_h;
                    c.sem_held   = true;
                } else {
                    if cur_ev == baguio::Event.Cancelled || cur_ev == baguio::Event.Closed {
                        conn_cleanup(c);
                        return baguio::PollStep { wait: baguio::wait_yield(), suspended: false };
                    }
                    return baguio::PollStep { wait: baguio::wait_semaphore(sem, 1), suspended: true };
                }
            }
            c.phase = CONN_DISPATCH;
            return baguio::PollStep { wait: baguio::wait_yield(), suspended: false };
        }

        if c.phase == CONN_FLUSH_RESP {
            if is_non_io_wake(cur_ev) {
                conn_cleanup(c);
                return baguio::PollStep { wait: baguio::wait_yield(), suspended: false };
            }
            cur_ev = baguio::Event.Ready;
            let frc = baguio::buf_writer_try_flush(c.writer);
            if frc == baguio::IO_WOULD_BLOCK {
                return conn_wait_writable(c);
            }
            if frc < 0 {
                conn_cleanup(c);
                return baguio::PollStep { wait: baguio::wait_yield(), suspended: false };
            }

            c.served_reqs += 1;
            if c.close_after || !c.keep_alive || baguio::is_cancelled(c.cancel) {
                conn_cleanup(c);
                return baguio::PollStep { wait: baguio::wait_yield(), suspended: false };
            }
            // Reset for next keep-alive request on same TCP connection!
            sagada_req_reset(c.req.handle);
            sagada_req_set_peer_port(c.req.handle, c.peer_port);
            c.head_bytes_in = 0;
            c.body_rem      = 0;
            c.entered_layers = 0;
            c.phase         = CONN_READ_HEAD;
            continue;
        }

        return baguio::PollStep { wait: baguio::wait_yield(), suspended: false };
    }
}

// ============================================================================
// Sync HTTP Server Task & Worker Loop (Zero Coroutine Boilerplate!)
// ============================================================================

enum HttpTask {
    Accept { s: AcceptState },
    Conn   { c: ConnState },
}

fn step_http_task<H, M>(frame: HttpTask&, ev: baguio::Event) -> baguio::PollStep {
    match frame {
        Accept a => {
            let s = a.s;
            if baguio::is_cancelled(s.cancel) {
                if s.is_unix { baguio::close(s.unix_listener); } else { baguio::close(s.listener); }
                return baguio::PollStep { wait: baguio::wait_yield(), suspended: false };
            }
            if s.is_unix {
                loop {
                    let ustream, st = baguio::try_accept(s.unix_listener);
                    if st == 0 {
                        let c = conn_state_new_unix(s.crt, ustream, s.router, s.cfg,
                                                    s.cancel, s.tracker, s.metrics);
                        baguio::coro_spawn<HttpTask>(s.crt, HttpTask.Conn { c: c });
                    } else if st == baguio::IO_WOULD_BLOCK {
                        var spec = baguio::select_biased();
                        baguio::on_readable(spec, s.unix_listener);
                        baguio::on_cancel(spec, s.cancel);
                        frame = HttpTask.Accept { s: s };
                        return baguio::PollStep { wait: baguio::wait_select(spec), suspended: true };
                    } else {
                        break;
                    }
                }
                baguio::close(s.unix_listener);
            } else {
                loop {
                    let stream, st = baguio::try_accept(s.listener);
                    if st == 0 {
                        let c = conn_state_new(s.crt, stream, s.router, s.cfg,
                                               s.cancel, s.tracker, s.metrics);
                        baguio::coro_spawn<HttpTask>(s.crt, HttpTask.Conn { c: c });
                    } else if st == baguio::IO_WOULD_BLOCK {
                        var spec = baguio::select_biased();
                        baguio::on_readable(spec, s.listener);
                        baguio::on_cancel(spec, s.cancel);
                        frame = HttpTask.Accept { s: s };
                        return baguio::PollStep { wait: baguio::wait_select(spec), suspended: true };
                    } else {
                        break;
                    }
                }
                baguio::close(s.listener);
            }
            return baguio::PollStep { wait: baguio::wait_yield(), suspended: false };
        },
        Conn b => {
            var c = b.c;
            var cur_ev = ev;
            loop {
                let io_st = conn_step_io(c, cur_ev);
                cur_ev = baguio::Event.Ready;
                if io_st.suspended {
                    frame = HttpTask.Conn { c: c };
                    return io_st;
                }
                if c.phase == CONN_DONE {
                    return baguio::PollStep { wait: baguio::wait_yield(), suspended: false };
                }
                if c.phase == CONN_DISPATCH {
                    let ctx = conn_make_context(c);
                    let short_res, entered = run_layers_before(ctx, c.eff_route_id, c.match_rc == MATCH_OK, M);
                    var res = short_res;
                    if res.handle == 0 {
                        if c.match_rc == MATCH_OK {
                            res = H(ctx);
                            if res.handle == 0 {
                                res = internal_error("handler returned null response");
                            }
                            if c.head_fb {
                                sagada_resp_set_head_only(res.handle, true);
                            }
                        } else {
                            res = make_unmatched_response(c.match_rc, c.allow_mask);
                        }
                    }
                    conn_release_sem(c);
                    let elapsed_us = (sagada_monotonic_ns() - c.req_start_ns) / 1000;
                    res = run_layers_after(ctx, c.eff_route_id, entered, res, elapsed_us, M);
                    conn_queue_response(c, res, true);
                    continue;
                }
            }
        },
    }
}

fn run_worker<H>(rt: baguio::CoroRuntime, wid: i64) {
    fn step(frame: HttpTask&, ev: baguio::Event) -> baguio::PollStep {
        return step_http_task(frame, ev, H, no_middleware);
    }
    baguio::coro_worker_loop<HttpTask>(rt, wid, step);
}

fn run_worker_with_mw<H, M>(rt: baguio::CoroRuntime, wid: i64) {
    fn step(frame: HttpTask&, ev: baguio::Event) -> baguio::PollStep {
        return step_http_task(frame, ev, H, M);
    }
    baguio::coro_worker_loop<HttpTask>(rt, wid, step);
}

// ============================================================================
// Async (`coro fn`) HTTP Server Task & Worker Loop (Timers, Channels, WS, SSE!)
// ============================================================================

enum AsyncHttpTask<C> {
    Accept { s: AcceptState },
    Conn   { c: ConnState },
    Active { c: ConnState, f: C },
}

// Wrap a coroutine's yielded Wait with an absolute request timeout deadline (via baguio::Select).
fn wrap_wait_with_deadline(w: baguio::Wait, deadline_ns: i64) -> baguio::Wait, bool {
    if deadline_ns <= 0 { return w, false; }
    var spec = baguio::select_biased();
    var wrapped = true;
    match w {
        IoReadable r    => { baguio::on_readable(spec, r.io); },
        IoWritable r    => { baguio::on_writable(spec, r.io); },
        ChannelRecv r   => { baguio::on_recv(spec, r.ch); },
        ChannelSend r   => { baguio::on_send(spec, r.ch); },
        UnboundedRecv r => { baguio::on_unbounded_recv(spec, r.ch); },
        Oneshot r       => { baguio::on_oneshot(spec, r.os); },
        Notify r        => { baguio::on_notify(spec, r.notify); },
        Watch r         => { baguio::on_watch(spec, r.rx); },
        Broadcast r     => { baguio::on_broadcast(spec, r.rx); },
        Mutex r         => { baguio::on_mutex(spec, r.mutex); },
        RwRead r        => { baguio::on_rw_read(spec, r.rw); },
        RwWrite r       => { baguio::on_rw_write(spec, r.rw); },
        Cancelled r     => { baguio::on_cancel(spec, r.token); },
        Join r          => { baguio::on_join(spec, r.handle); },
        SleepMs r       => {
            let target = baguio::now_ns() + r.ms * 1000000;
            if target > deadline_ns {
                return baguio::wait_sleep_until(deadline_ns), true;
            }
            return w, false;
        },
        SleepNs r       => {
            let target = baguio::now_ns() + r.ns;
            if target > deadline_ns {
                return baguio::wait_sleep_until(deadline_ns), true;
            }
            return w, false;
        },
        SleepUntil r    => {
            if r.deadline_ns > deadline_ns {
                return baguio::wait_sleep_until(deadline_ns), true;
            }
            return w, false;
        },
        _ => { wrapped = false; },
    }
    if !wrapped { return w, false; }
    baguio::on_timeout_at(spec, deadline_ns);
    return baguio::wait_select(spec), true;
}

fn step_async_http_task<C, Mk, M>(frame: AsyncHttpTask<C>&, ev: baguio::Event) -> baguio::PollStep {
    match frame {
        Accept a => {
            let s = a.s;
            if baguio::is_cancelled(s.cancel) {
                if s.is_unix { baguio::close(s.unix_listener); } else { baguio::close(s.listener); }
                return baguio::PollStep { wait: baguio::wait_yield(), suspended: false };
            }
            if s.is_unix {
                loop {
                    let ustream, st = baguio::try_accept(s.unix_listener);
                    if st == 0 {
                        let c = conn_state_new_unix(s.crt, ustream, s.router, s.cfg,
                                                    s.cancel, s.tracker, s.metrics);
                        baguio::coro_spawn<AsyncHttpTask<C>>(s.crt, AsyncHttpTask<C>.Conn { c: c });
                    } else if st == baguio::IO_WOULD_BLOCK {
                        var spec = baguio::select_biased();
                        baguio::on_readable(spec, s.unix_listener);
                        baguio::on_cancel(spec, s.cancel);
                        frame = AsyncHttpTask<C>.Accept { s: s };
                        return baguio::PollStep { wait: baguio::wait_select(spec), suspended: true };
                    } else {
                        break;
                    }
                }
                baguio::close(s.unix_listener);
            } else {
                loop {
                    let stream, st = baguio::try_accept(s.listener);
                    if st == 0 {
                        let c = conn_state_new(s.crt, stream, s.router, s.cfg,
                                               s.cancel, s.tracker, s.metrics);
                        baguio::coro_spawn<AsyncHttpTask<C>>(s.crt, AsyncHttpTask<C>.Conn { c: c });
                    } else if st == baguio::IO_WOULD_BLOCK {
                        var spec = baguio::select_biased();
                        baguio::on_readable(spec, s.listener);
                        baguio::on_cancel(spec, s.cancel);
                        frame = AsyncHttpTask<C>.Accept { s: s };
                        return baguio::PollStep { wait: baguio::wait_select(spec), suspended: true };
                    } else {
                        break;
                    }
                }
                baguio::close(s.listener);
            }
            return baguio::PollStep { wait: baguio::wait_yield(), suspended: false };
        },
        Conn b => {
            var c = b.c;
            var cur_ev = ev;
            loop {
                let io_st = conn_step_io(c, cur_ev);
                cur_ev = baguio::Event.Ready;
                if io_st.suspended {
                    frame = AsyncHttpTask<C>.Conn { c: c };
                    return io_st;
                }
                if c.phase == CONN_DONE {
                    return baguio::PollStep { wait: baguio::wait_yield(), suspended: false };
                }
                if c.phase == CONN_DISPATCH {
                    let ctx = conn_make_context(c);
                    let short_res, entered = run_layers_before(ctx, c.eff_route_id, c.match_rc == MATCH_OK, M);
                    c.entered_layers = entered;
                    if short_res.handle != 0 {
                        conn_release_sem(c);
                        let elapsed_us = (sagada_monotonic_ns() - c.req_start_ns) / 1000;
                        let res = run_layers_after(ctx, c.eff_route_id, entered, short_res, elapsed_us, M);
                        conn_queue_response(c, res, true);
                        continue;
                    }
                    if c.match_rc != MATCH_OK {
                        conn_release_sem(c);
                        let r0 = make_unmatched_response(c.match_rc, c.allow_mask);
                        let elapsed_us = (sagada_monotonic_ns() - c.req_start_ns) / 1000;
                        let res = run_layers_after(ctx, c.eff_route_id, entered, r0, elapsed_us, M);
                        conn_queue_response(c, res, true);
                        continue;
                    }

                    // Launch user's async `coro fn` handler!
                    let tmo_ms = sagada_router_timeout_ms(
                        c.router.handle, c.eff_route_id, c.cfg.request_timeout_ms
                    );
                    c.async_deadline_ns = if tmo_ms > 0 {
                        baguio::now_ns() + tmo_ms * 1000000
                    } else {
                        0
                    };
                    c.async_raced_timeout = false;
                    c.phase = CONN_POLL_ASYNC;
                    var f = Mk(ctx);
                    let st = baguio::poll_coro(f, baguio::Event.Ready);
                    if !st.suspended {
                        var res = result(f);
                        conn_release_sem(c);
                        if res.handle != 0 && sagada_resp_is_upgraded(res.handle) {
                            response_destroy(res);
                            conn_cleanup(c);
                            return baguio::PollStep { wait: baguio::wait_yield(), suspended: false };
                        }
                        if res.handle == 0 {
                            res = internal_error("handler returned null response");
                        }
                        if c.head_fb { sagada_resp_set_head_only(res.handle, true); }
                        let elapsed_us = (sagada_monotonic_ns() - c.req_start_ns) / 1000;
                        res = run_layers_after(ctx, c.eff_route_id, entered, res, elapsed_us, M);
                        conn_queue_response(c, res, true);
                        continue;
                    }
                    let wrapped_w, raced = wrap_wait_with_deadline(st.wait, c.async_deadline_ns);
                    c.async_raced_timeout = raced;
                    frame = AsyncHttpTask<C>.Active { c: c, f: f };
                    return baguio::PollStep { wait: wrapped_w, suspended: true };
                }
            }
        },
        Active act => {
            var c = act.c;
            var f = act.f;

            // Check if request timeout fired
            var timed_out = false;
            var resume_ev = ev;
            if c.async_deadline_ns > 0 {
                if c.async_raced_timeout {
                    match ev {
                        Selected s => {
                            if s.branch == 1 {
                                timed_out = true;
                            } else {
                                resume_ev = baguio::Event.Ready;
                            }
                        },
                        Timeout => { timed_out = true; },
                        _ => {},
                    }
                }
                if !timed_out && baguio::now_ns() >= c.async_deadline_ns {
                    timed_out = true;
                }
            }

            if timed_out {
                conn_release_sem(c);
                if c.metrics.handle != 0 { sagada_metrics_on_timeout(c.metrics.handle); }
                let ctx = conn_make_context(c);
                let elapsed_us = (sagada_monotonic_ns() - c.req_start_ns) / 1000;
                let res = run_layers_after(
                    ctx, c.eff_route_id, c.entered_layers,
                    gateway_timeout("Gateway Timeout"), elapsed_us, M
                );
                conn_queue_response(c, res, true);
                let io_st = conn_step_io(c, baguio::Event.Ready);
                if io_st.suspended {
                    frame = AsyncHttpTask<C>.Conn { c: c };
                    return io_st;
                }
                if c.phase == CONN_DISPATCH {
                    frame = AsyncHttpTask<C>.Conn { c: c };
                    return baguio::PollStep { wait: baguio::wait_yield(), suspended: true };
                }
                return baguio::PollStep { wait: baguio::wait_yield(), suspended: false };
            }

            let st = baguio::poll_coro(f, resume_ev);
            if st.suspended {
                let wrapped_w, raced = wrap_wait_with_deadline(st.wait, c.async_deadline_ns);
                c.async_raced_timeout = raced;
                frame = AsyncHttpTask<C>.Active { c: c, f: f };
                return baguio::PollStep { wait: wrapped_w, suspended: true };
            }

            // Coroutine finished!
            var res = result(f);
            conn_release_sem(c);
            if res.handle != 0 && sagada_resp_is_upgraded(res.handle) {
                response_destroy(res);
                conn_cleanup(c);
                return baguio::PollStep { wait: baguio::wait_yield(), suspended: false };
            }
            if res.handle == 0 {
                res = internal_error("handler returned null response");
            }
            if c.head_fb { sagada_resp_set_head_only(res.handle, true); }
            let ctx = conn_make_context(c);
            let elapsed_us = (sagada_monotonic_ns() - c.req_start_ns) / 1000;
            res = run_layers_after(ctx, c.eff_route_id, c.entered_layers, res, elapsed_us, M);
            conn_queue_response(c, res, true);

            let io_st = conn_step_io(c, baguio::Event.Ready);
            if io_st.suspended {
                frame = AsyncHttpTask<C>.Conn { c: c };
                return io_st;
            }
            if c.phase == CONN_DISPATCH {
                frame = AsyncHttpTask<C>.Conn { c: c };
                return baguio::PollStep { wait: baguio::wait_yield(), suspended: true };
            }
            return baguio::PollStep { wait: baguio::wait_yield(), suspended: false };
        },
    }
}

fn run_async_worker<C, Mk>(rt: baguio::CoroRuntime, wid: i64) {
    fn step(frame: AsyncHttpTask<C>&, ev: baguio::Event) -> baguio::PollStep {
        return step_async_http_task<C>(frame, ev, Mk, no_middleware);
    }
    baguio::coro_worker_loop<AsyncHttpTask<C>>(rt, wid, step);
}

fn run_async_worker_with_mw<C, Mk, M>(rt: baguio::CoroRuntime, wid: i64) {
    fn step(frame: AsyncHttpTask<C>&, ev: baguio::Event) -> baguio::PollStep {
        return step_async_http_task<C>(frame, ev, Mk, M);
    }
    baguio::coro_worker_loop<AsyncHttpTask<C>>(rt, wid, step);
}

// ============================================================================
// High-Level Server Start / Stop / Serve APIs (`axum::serve`)
// ============================================================================

// Start a multi-core sync HTTP/1.1 server in the background on `addr:port` (port=0 for ephemeral).
fn start_server<W>(router: Router, addr: const u8[:], port: i64, cfg: ServerConfig,
                   shutdown_tok: baguio::CancellationToken) -> ServerHandle, i64[>..] {
    let workers = if cfg.workers > 0 { cfg.workers } else { 1 };
    let crt = baguio::coro_runtime_new(workers);
    let tids = baguio::coro_start_workers(crt, W);

    let listener = baguio::tcp_bind(crt, addr, port, cfg.backlog);
    assert(baguio::is_valid(listener));
    let bound_port = baguio::local_port(listener);

    let owns_cancel = shutdown_tok.handle == 0;
    let cancel = if owns_cancel { baguio::cancel_token_new() } else { shutdown_tok };
    let tracker = baguio::task_tracker_new();
    let metrics = metrics_new();

    baguio::coro_spawn<HttpTask>(crt, HttpTask.Accept {
        s: AcceptState {
            crt: crt,
            is_unix: false,
            listener: listener,
            unix_listener: baguio::UnixListener { drv: 0, id: 0 },
            router: router,
            cfg: cfg,
            cancel: cancel,
            tracker: tracker,
            metrics: metrics,
        },
    });

    let handle = ServerHandle {
        crt: crt,
        port: bound_port,
        cancel: cancel,
        owns_cancel: owns_cancel,
        tracker: tracker,
        metrics: metrics,
        router: router,
    };
    return handle, tids;
}

fn start_server<W>(router: Router, addr: const u8[:], port: i64,
                   cfg: ServerConfig) -> ServerHandle, i64[>..] {
    return start_server(router, addr, port, cfg, baguio::CancellationToken { handle: 0 }, W);
}

// Start a multi-core async (`coro fn`) HTTP/1.1 server in the background.
fn start_async_server<C, W>(router: Router, addr: const u8[:], port: i64, cfg: ServerConfig,
                            shutdown_tok: baguio::CancellationToken) -> ServerHandle, i64[>..] {
    let workers = if cfg.workers > 0 { cfg.workers } else { 1 };
    let crt = baguio::coro_runtime_new(workers);
    let tids = baguio::coro_start_workers(crt, W);

    let listener = baguio::tcp_bind(crt, addr, port, cfg.backlog);
    assert(baguio::is_valid(listener));
    let bound_port = baguio::local_port(listener);

    let owns_cancel = shutdown_tok.handle == 0;
    let cancel = if owns_cancel { baguio::cancel_token_new() } else { shutdown_tok };
    let tracker = baguio::task_tracker_new();
    let metrics = metrics_new();

    baguio::coro_spawn<AsyncHttpTask<C>>(crt, AsyncHttpTask<C>.Accept {
        s: AcceptState {
            crt: crt,
            is_unix: false,
            listener: listener,
            unix_listener: baguio::UnixListener { drv: 0, id: 0 },
            router: router,
            cfg: cfg,
            cancel: cancel,
            tracker: tracker,
            metrics: metrics,
        },
    });

    let handle = ServerHandle {
        crt: crt,
        port: bound_port,
        cancel: cancel,
        owns_cancel: owns_cancel,
        tracker: tracker,
        metrics: metrics,
        router: router,
    };
    return handle, tids;
}

fn start_async_server<C, W>(router: Router, addr: const u8[:], port: i64,
                            cfg: ServerConfig) -> ServerHandle, i64[>..] {
    return start_async_server<C>(router, addr, port, cfg, baguio::CancellationToken { handle: 0 }, W);
}

// Gracefully shut down a running server: stop accepting, cancel idle keep-alive conns,
// drain in-flight tasks via TaskTracker, and tear down baguio::CoroRuntime cleanly.
fn stop_server(srv: ServerHandle, tids: const i64[:]) {
    baguio::cancel(srv.cancel);
    let _ = baguio::close(srv.tracker);
    baguio::wait_blocking(srv.tracker);
    baguio::coro_wait_idle(srv.crt);
    baguio::coro_close(srv.crt, tids);
    baguio::destroy(srv.tracker);
    if srv.owns_cancel {
        baguio::destroy(srv.cancel);
    }
    metrics_destroy(srv.metrics);
}

// Blocking `axum::serve` with graceful shutdown via `CancellationToken`.
fn serve_with_shutdown<W>(router: Router, addr: const u8[:], port: i64, cfg: ServerConfig,
                          shutdown_tok: baguio::CancellationToken) {
    let srv, tids = start_server(router, addr, port, cfg, shutdown_tok, W);
    baguio::wait_cancelled_blocking(srv.cancel);
    stop_server(srv, tids[..]);
}

// Blocking `axum::serve` for async (`coro fn`) servers with graceful shutdown.
fn serve_async_with_shutdown<C, W>(router: Router, addr: const u8[:], port: i64, cfg: ServerConfig,
                                   shutdown_tok: baguio::CancellationToken) {
    let srv, tids = start_async_server<C>(router, addr, port, cfg, shutdown_tok, W);
    baguio::wait_cancelled_blocking(srv.cancel);
    stop_server(srv, tids[..]);
}

// Blocking `axum::serve` with Ctrl+C graceful shutdown (using `baguio::signal_ctrl_c`).
fn serve<W>(router: Router, addr: const u8[:], port: i64, cfg: ServerConfig) {
    let srv, tids = start_server(router, addr, port, cfg, W);
    let sig = baguio::signal_ctrl_c(srv.crt);
    loop {
        if baguio::signal_try_recv(sig) > 0 { break; }
        baguio::sleep_blocking_ms(25);
    }
    baguio::close(sig);
    stop_server(srv, tids[..]);
}

// ============================================================================
// Unix Domain Socket HTTP/1.1 Server (`baguio::UnixListener`)
// ============================================================================

fn start_unix_server<W>(router: Router, path: const u8[:], cfg: ServerConfig,
                        shutdown_tok: baguio::CancellationToken) -> ServerHandle, i64[>..] {
    let workers = if cfg.workers > 0 { cfg.workers } else { 1 };
    let crt = baguio::coro_runtime_new(workers);
    let tids = baguio::coro_start_workers(crt, W);

    let ulistener = baguio::unix_bind(crt, path, cfg.backlog);
    assert(baguio::is_valid(ulistener));

    let owns_cancel = shutdown_tok.handle == 0;
    let cancel = if owns_cancel { baguio::cancel_token_new() } else { shutdown_tok };
    let tracker = baguio::task_tracker_new();
    let metrics = metrics_new();

    baguio::coro_spawn<HttpTask>(crt, HttpTask.Accept {
        s: AcceptState {
            crt: crt,
            is_unix: true,
            listener: baguio::TcpListener { drv: 0, id: 0 },
            unix_listener: ulistener,
            router: router,
            cfg: cfg,
            cancel: cancel,
            tracker: tracker,
            metrics: metrics,
        },
    });

    let handle = ServerHandle {
        crt: crt,
        port: 0,
        cancel: cancel,
        owns_cancel: owns_cancel,
        tracker: tracker,
        metrics: metrics,
        router: router,
    };
    return handle, tids;
}

fn start_unix_server<W>(router: Router, path: const u8[:], cfg: ServerConfig) -> ServerHandle, i64[>..] {
    return start_unix_server(router, path, cfg, baguio::CancellationToken { handle: 0 }, W);
}

fn start_async_unix_server<C, W>(router: Router, path: const u8[:], cfg: ServerConfig,
                                 shutdown_tok: baguio::CancellationToken) -> ServerHandle, i64[>..] {
    let workers = if cfg.workers > 0 { cfg.workers } else { 1 };
    let crt = baguio::coro_runtime_new(workers);
    let tids = baguio::coro_start_workers(crt, W);

    let ulistener = baguio::unix_bind(crt, path, cfg.backlog);
    assert(baguio::is_valid(ulistener));

    let owns_cancel = shutdown_tok.handle == 0;
    let cancel = if owns_cancel { baguio::cancel_token_new() } else { shutdown_tok };
    let tracker = baguio::task_tracker_new();
    let metrics = metrics_new();

    baguio::coro_spawn<AsyncHttpTask<C>>(crt, AsyncHttpTask<C>.Accept {
        s: AcceptState {
            crt: crt,
            is_unix: true,
            listener: baguio::TcpListener { drv: 0, id: 0 },
            unix_listener: ulistener,
            router: router,
            cfg: cfg,
            cancel: cancel,
            tracker: tracker,
            metrics: metrics,
        },
    });

    let handle = ServerHandle {
        crt: crt,
        port: 0,
        cancel: cancel,
        owns_cancel: owns_cancel,
        tracker: tracker,
        metrics: metrics,
        router: router,
    };
    return handle, tids;
}

fn start_async_unix_server<C, W>(router: Router, path: const u8[:], cfg: ServerConfig) -> ServerHandle, i64[>..] {
    return start_async_unix_server<C>(router, path, cfg, baguio::CancellationToken { handle: 0 }, W);
}

fn serve_unix_with_shutdown<W>(router: Router, path: const u8[:], cfg: ServerConfig,
                               shutdown_tok: baguio::CancellationToken) {
    let srv, tids = start_unix_server(router, path, cfg, shutdown_tok, W);
    baguio::wait_cancelled_blocking(srv.cancel);
    stop_server(srv, tids[..]);
}

fn serve_async_unix_with_shutdown<C, W>(router: Router, path: const u8[:], cfg: ServerConfig,
                                        shutdown_tok: baguio::CancellationToken) {
    let srv, tids = start_async_unix_server<C>(router, path, cfg, shutdown_tok, W);
    baguio::wait_cancelled_blocking(srv.cancel);
    stop_server(srv, tids[..]);
}


// ============================================================================
// HTTP/2 Prior-Knowledge Server (`h2c` over `baguio::TcpListener`)
// ============================================================================

struct H2cConnState {
    crt: baguio::CoroRuntime,
    stream: baguio::IoReg,
    writer: baguio::BufWriter,
    router: Router,
    cfg: ServerConfig,
    cancel: baguio::CancellationToken,
    tracker: baguio::TaskTracker,
    metrics: ServerMetrics,
    h2: H2Conn,
    peer_port: i64 = 0,
    goaway_sent: bool = false,
    done: bool = false,
}

fn h2c_conn_new(crt: baguio::CoroRuntime, s: baguio::TcpStream, router: Router,
                cfg: ServerConfig, cancel: baguio::CancellationToken,
                tracker: baguio::TaskTracker, metrics: ServerMetrics) -> H2cConnState {
    let io = baguio::as_io(s);
    let _ = baguio::set_nodelay(s, true);
    let peer_port = baguio::peer_port(s);
    let w = baguio::buf_writer_new(io, 32768);
    let h2 = h2_conn_new(100, 16384, 65535);
    if metrics.handle != 0 { sagada_metrics_on_conn_open(metrics.handle); }
    if tracker.handle != 0 { baguio::tracker_enter(tracker); }
    return H2cConnState {
        crt: crt,
        stream: io,
        writer: w,
        router: router,
        cfg: cfg,
        cancel: cancel,
        tracker: tracker,
        metrics: metrics,
        h2: h2,
        peer_port: peer_port,
        goaway_sent: false,
        done: false,
    };
}

fn h2c_conn_cleanup(c: H2cConnState&) {
    if c.done { return; }
    c.done = true;
    h2_conn_destroy(c.h2);
    c.h2 = H2Conn { handle: 0 };
    if c.writer.handle != 0 {
        baguio::buf_writer_destroy(c.writer);
        c.writer = baguio::BufWriter { io: baguio::IoReg { drv: 0, id: 0 }, handle: 0 };
    }
    if baguio::is_valid(c.stream) {
        baguio::close(c.stream);
        c.stream = baguio::IoReg { drv: 0, id: 0 };
    }
    if c.metrics.handle != 0 {
        sagada_metrics_on_conn_close(c.metrics.handle);
        c.metrics = ServerMetrics { handle: 0 };
    }
    if c.tracker.handle != 0 {
        baguio::tracker_exit(c.tracker);
        c.tracker = baguio::TaskTracker { handle: 0 };
    }
}

fn h2c_drain_and_flush(c: H2cConnState&) -> i64 {
    let out = h2_conn_drain_out(c.h2);
    if out.len > 0 {
        let _ = baguio::buf_writer_write(c.writer, out[..]);
    }
    if baguio::buf_writer_pending(c.writer) > 0 {
        return baguio::buf_writer_try_flush(c.writer);
    }
    return 0;
}

fn h2c_dispatch_ready<H, M>(c: H2cConnState&) {
    loop {
        let req, sid = h2_conn_pop_ready_stream(c.h2);
        if req.handle == 0 { break; }
        sagada_req_set_peer_port(req.handle, c.peer_port);
        let bytes_in = sagada_req_body_len(req.handle);
        let ctx = Context {
            req: req,
            router: c.router,
            state: router_state(c.router),
            metrics: c.metrics,
            handler_id: 0,
            route_id: 0,
            crt: c.crt,
            stream: c.stream,
            reader: baguio::BufReader { io: baguio::IoReg { drv: 0, id: 0 }, handle: 0 },
            writer: c.writer,
            cancel: c.cancel,
            h2_conn: c.h2.handle,
            h2_stream_id: sid,
            h3_conn: 0,
            h3_stream_id: -1,
        };
        let res = dispatch_sync(ctx, H, M);
        let status_code = sagada_resp_status(res.handle);
        let bytes_out   = sagada_resp_body_len(res.handle);
        let is_head     = sagada_req_method(req.handle) == METHOD_HEAD;
        sagada_h2_conn_send_response(c.h2.handle, sid, res.handle, is_head);
        if c.metrics.handle != 0 {
            let t0 = sagada_req_start_ns(req.handle);
            let dur_us = if t0 > 0 { (sagada_monotonic_ns() - t0) / 1000 } else { 0 };
            sagada_metrics_on_request_proto(c.metrics.handle, 2, status_code, bytes_in, bytes_out, dur_us);
        }
        response_destroy(res);
        sagada_req_destroy(req.handle);
    }
}

enum H2cTask {
    Accept { s: AcceptState },
    Conn   { c: H2cConnState },
}

fn step_h2c_task<H, M>(frame: H2cTask&, ev: baguio::Event) -> baguio::PollStep {
    match frame {
        Accept a => {
            let s = a.s;
            if baguio::is_cancelled(s.cancel) {
                baguio::close(s.listener);
                return baguio::PollStep { wait: baguio::wait_yield(), suspended: false };
            }
            loop {
                let stream, st = baguio::try_accept(s.listener);
                if st == 0 {
                    let c = h2c_conn_new(s.crt, stream, s.router, s.cfg,
                                         s.cancel, s.tracker, s.metrics);
                    baguio::coro_spawn<H2cTask>(s.crt, H2cTask.Conn { c: c });
                } else if st == baguio::IO_WOULD_BLOCK {
                    var spec = baguio::select_biased();
                    baguio::on_readable(spec, s.listener);
                    baguio::on_cancel(spec, s.cancel);
                    frame = H2cTask.Accept { s: s };
                    return baguio::PollStep { wait: baguio::wait_select(spec), suspended: true };
                } else {
                    break;
                }
            }
            baguio::close(s.listener);
            return baguio::PollStep { wait: baguio::wait_yield(), suspended: false };
        },
        Conn b => {
            var c = b.c;
            if ev == baguio::Event.Cancelled || baguio::is_cancelled(c.cancel) {
                if !c.goaway_sent {
                    h2_conn_send_goaway(c.h2, 0, "server shutdown");
                    c.goaway_sent = true;
                }
                let _ = h2c_drain_and_flush(c);
                h2c_conn_cleanup(c);
                return baguio::PollStep { wait: baguio::wait_yield(), suspended: false };
            }

            loop {
                let frc = h2c_drain_and_flush(c);
                if frc < 0 && frc != baguio::IO_WOULD_BLOCK {
                    h2c_conn_cleanup(c);
                    return baguio::PollStep { wait: baguio::wait_yield(), suspended: false };
                }
                if h2_conn_is_closed(c.h2) {
                    if baguio::buf_writer_pending(c.writer) == 0 {
                        h2c_conn_cleanup(c);
                        return baguio::PollStep { wait: baguio::wait_yield(), suspended: false };
                    }
                    var spec = baguio::select_biased();
                    baguio::on_writable(spec, c.stream);
                    baguio::on_cancel(spec, c.cancel);
                    frame = H2cTask.Conn { c: c };
                    return baguio::PollStep { wait: baguio::wait_select(spec), suspended: true };
                }

                var rx: u8[>..] = [];
                let n = baguio::try_read(c.stream, rx, 16384);
                if n > 0 {
                    let feed_rc = h2_conn_feed(c.h2, rx[..]);
                    h2c_dispatch_ready(c, H, M);
                    let frc2 = h2c_drain_and_flush(c);
                    if feed_rc < 0 || (frc2 < 0 && frc2 != baguio::IO_WOULD_BLOCK) {
                        if baguio::buf_writer_pending(c.writer) == 0 {
                            h2c_conn_cleanup(c);
                            return baguio::PollStep { wait: baguio::wait_yield(), suspended: false };
                        }
                    }
                    continue;
                }
                if n == baguio::IO_WOULD_BLOCK {
                    var spec = baguio::select_biased();
                    baguio::on_readable(spec, c.stream);
                    if baguio::buf_writer_pending(c.writer) > 0 {
                        baguio::on_writable(spec, c.stream);
                    }
                    baguio::on_cancel(spec, c.cancel);
                    frame = H2cTask.Conn { c: c };
                    return baguio::PollStep { wait: baguio::wait_select(spec), suspended: true };
                }
                // EOF or socket error
                let _ = h2c_drain_and_flush(c);
                h2c_conn_cleanup(c);
                return baguio::PollStep { wait: baguio::wait_yield(), suspended: false };
            }
        },
    }
}

fn run_h2c_worker<H>(rt: baguio::CoroRuntime, wid: i64) {
    fn step(frame: H2cTask&, ev: baguio::Event) -> baguio::PollStep {
        return step_h2c_task(frame, ev, H, no_middleware);
    }
    baguio::coro_worker_loop<H2cTask>(rt, wid, step);
}

fn run_h2c_worker_with_mw<H, M>(rt: baguio::CoroRuntime, wid: i64) {
    fn step(frame: H2cTask&, ev: baguio::Event) -> baguio::PollStep {
        return step_h2c_task(frame, ev, H, M);
    }
    baguio::coro_worker_loop<H2cTask>(rt, wid, step);
}

fn start_h2c_server<W>(router: Router, addr: const u8[:], port: i64, cfg: ServerConfig,
                       shutdown_tok: baguio::CancellationToken) -> ServerHandle, i64[>..] {
    let workers = if cfg.workers > 0 { cfg.workers } else { 1 };
    let crt = baguio::coro_runtime_new(workers);
    let tids = baguio::coro_start_workers(crt, W);

    let listener = baguio::tcp_bind(crt, addr, port, cfg.backlog);
    assert(baguio::is_valid(listener));
    let bound_port = baguio::local_port(listener);

    let owns_cancel = shutdown_tok.handle == 0;
    let cancel = if owns_cancel { baguio::cancel_token_new() } else { shutdown_tok };
    let tracker = baguio::task_tracker_new();
    let metrics = metrics_new();

    baguio::coro_spawn<H2cTask>(crt, H2cTask.Accept {
        s: AcceptState {
            crt: crt,
            is_unix: false,
            listener: listener,
            unix_listener: baguio::UnixListener { drv: 0, id: 0 },
            router: router,
            cfg: cfg,
            cancel: cancel,
            tracker: tracker,
            metrics: metrics,
        },
    });

    let handle = ServerHandle {
        crt: crt,
        port: bound_port,
        cancel: cancel,
        owns_cancel: owns_cancel,
        tracker: tracker,
        metrics: metrics,
        router: router,
    };
    return handle, tids;
}

fn start_h2c_server<W>(router: Router, addr: const u8[:], port: i64,
                       cfg: ServerConfig) -> ServerHandle, i64[>..] {
    return start_h2c_server(router, addr, port, cfg, baguio::CancellationToken { handle: 0 }, W);
}

fn serve_h2c_with_shutdown<W>(router: Router, addr: const u8[:], port: i64, cfg: ServerConfig,
                              shutdown_tok: baguio::CancellationToken) {
    let srv, tids = start_h2c_server(router, addr, port, cfg, shutdown_tok, W);
    baguio::wait_cancelled_blocking(srv.cancel);
    stop_server(srv, tids[..]);
}

// ============================================================================
// TLS 1.3 + ALPN Auto-Negotiating Server (`h2` & `http/1.1` on the Same Port!)
// ============================================================================

const TLS_PROTO_HANDSHAKE: i64 = 0;
const TLS_PROTO_H1: i64        = 1;
const TLS_PROTO_H2: i64        = 2;

const TLS_H1_HEAD: i64         = 0;
const TLS_H1_BODY_FIXED: i64   = 1;
const TLS_H1_BODY_CHUNKED: i64 = 2;

struct TlsAcceptState {
    crt: baguio::CoroRuntime,
    listener: baguio::TcpListener,
    router: Router,
    cfg: ServerConfig,
    tls_cfg: TlsConfig,
    cancel: baguio::CancellationToken,
    tracker: baguio::TaskTracker,
    metrics: ServerMetrics,
}

struct TlsConnState {
    crt: baguio::CoroRuntime,
    stream: baguio::IoReg,
    writer: baguio::BufWriter,
    router: Router,
    cfg: ServerConfig,
    cancel: baguio::CancellationToken,
    tracker: baguio::TaskTracker,
    metrics: ServerMetrics,
    tls: TlsConn,
    h2: H2Conn,
    req: Request,
    proto: i64 = 0,
    h1_phase: i64 = 0,
    h1_body_rem: i64 = 0,
    h1_keep_alive: bool = true,
    h1_head_bytes: i64 = 0,
    peer_port: i64 = 0,
    goaway_sent: bool = false,
    close_after_flush: bool = false,
    done: bool = false,
}

fn tls_conn_state_new(crt: baguio::CoroRuntime, s: baguio::TcpStream, router: Router,
                      cfg: ServerConfig, tls_cfg: TlsConfig,
                      cancel: baguio::CancellationToken,
                      tracker: baguio::TaskTracker, metrics: ServerMetrics) -> TlsConnState {
    let io = baguio::as_io(s);
    let _ = baguio::set_nodelay(s, true);
    let peer_port = baguio::peer_port(s);
    let w = baguio::buf_writer_new(io, 32768);
    let tc = tls_conn_server(tls_cfg);
    if metrics.handle != 0 { sagada_metrics_on_conn_open(metrics.handle); }
    if tracker.handle != 0 { baguio::tracker_enter(tracker); }
    return TlsConnState {
        crt: crt,
        stream: io,
        writer: w,
        router: router,
        cfg: cfg,
        cancel: cancel,
        tracker: tracker,
        metrics: metrics,
        tls: tc,
        h2: H2Conn { handle: 0 },
        req: Request { handle: 0 },
        proto: TLS_PROTO_HANDSHAKE,
        h1_phase: TLS_H1_HEAD,
        h1_body_rem: 0,
        h1_keep_alive: true,
        h1_head_bytes: 0,
        peer_port: peer_port,
        goaway_sent: false,
        close_after_flush: false,
        done: false,
    };
}

fn tls_conn_cleanup(c: TlsConnState&) {
    if c.done { return; }
    c.done = true;
    if c.h2.handle != 0 {
        h2_conn_destroy(c.h2);
        c.h2 = H2Conn { handle: 0 };
    }
    if c.req.handle != 0 {
        sagada_req_destroy(c.req.handle);
        c.req = Request { handle: 0 };
    }
    if c.tls.handle != 0 {
        tls_conn_destroy(c.tls);
        c.tls = TlsConn { handle: 0 };
    }
    if c.writer.handle != 0 {
        baguio::buf_writer_destroy(c.writer);
        c.writer = baguio::BufWriter { io: baguio::IoReg { drv: 0, id: 0 }, handle: 0 };
    }
    if baguio::is_valid(c.stream) {
        baguio::close(c.stream);
        c.stream = baguio::IoReg { drv: 0, id: 0 };
    }
    if c.metrics.handle != 0 {
        sagada_metrics_on_conn_close(c.metrics.handle);
        c.metrics = ServerMetrics { handle: 0 };
    }
    if c.tracker.handle != 0 {
        baguio::tracker_exit(c.tracker);
        c.tracker = baguio::TaskTracker { handle: 0 };
    }
}

fn tls_flush_encrypted(c: TlsConnState&) -> i64 {
    let enc = tls_drain_encrypted(c.tls);
    if enc.len > 0 {
        let _ = baguio::buf_writer_write(c.writer, enc[..]);
    }
    if baguio::buf_writer_pending(c.writer) > 0 {
        return baguio::buf_writer_try_flush(c.writer);
    }
    return 0;
}

fn tls_h2_pump_out(c: TlsConnState&) -> i64 {
    if c.h2.handle != 0 {
        let h2_out = h2_conn_drain_out(c.h2);
        if h2_out.len > 0 {
            let _ = tls_write_plain(c.tls, h2_out[..]);
        }
    }
    return tls_flush_encrypted(c);
}

fn tls_h2_dispatch_ready<H, M>(c: TlsConnState&) {
    loop {
        let req, sid = h2_conn_pop_ready_stream(c.h2);
        if req.handle == 0 { break; }
        sagada_req_set_peer_port(req.handle, c.peer_port);
        let bytes_in = sagada_req_body_len(req.handle);
        let ctx = Context {
            req: req,
            router: c.router,
            state: router_state(c.router),
            metrics: c.metrics,
            handler_id: 0,
            route_id: 0,
            crt: c.crt,
            stream: c.stream,
            reader: baguio::BufReader { io: baguio::IoReg { drv: 0, id: 0 }, handle: 0 },
            writer: c.writer,
            cancel: c.cancel,
            h2_conn: c.h2.handle,
            h2_stream_id: sid,
            h3_conn: 0,
            h3_stream_id: -1,
        };
        let res = dispatch_sync(ctx, H, M);
        let status_code = sagada_resp_status(res.handle);
        let bytes_out   = sagada_resp_body_len(res.handle);
        let is_head     = sagada_req_method(req.handle) == METHOD_HEAD;
        sagada_h2_conn_send_response(c.h2.handle, sid, res.handle, is_head);
        if c.metrics.handle != 0 {
            let t0 = sagada_req_start_ns(req.handle);
            let dur_us = if t0 > 0 { (sagada_monotonic_ns() - t0) / 1000 } else { 0 };
            sagada_metrics_on_request_proto(c.metrics.handle, 2, status_code, bytes_in, bytes_out, dur_us);
        }
        response_destroy(res);
        sagada_req_destroy(req.handle);
    }
}

fn tls_h1_process<H, M>(c: TlsConnState&) {
    loop {
        if c.close_after_flush { return; }
        let rx_len = sagada_tls_rx_len(c.tls.handle);
        if c.h1_phase == TLS_H1_HEAD {
            if rx_len <= 0 { return; }
            var buf: u8[>..] = [];
            sagada_tls_rx_peek(c.tls.handle, buf);
            let hrc = sagada_req_parse_head(
                c.req.handle, buf[..],
                c.cfg.max_headers, c.cfg.max_header_bytes, c.cfg.max_uri_bytes
            );
            if hrc == 0 { return; }
            if hrc < 0 {
                let err_status = 0 - hrc;
                let eres = response_new(err_status);
                var wire: u8[>..] = [];
                sagada_resp_serialize(eres.handle, false, wire);
                let _ = tls_write_plain(c.tls, wire[..]);
                response_destroy(eres);
                c.close_after_flush = true;
                return;
            }
            sagada_tls_rx_consume(c.tls.handle, hrc);
            c.h1_head_bytes = hrc;
            c.h1_keep_alive = sagada_req_keep_alive(c.req.handle);
            if sagada_req_expect_continue(c.req.handle) {
                let _ = tls_write_plain(c.tls, "HTTP/1.1 100 Continue\r\n\r\n");
            }
            if sagada_req_is_chunked(c.req.handle) {
                c.h1_phase = TLS_H1_BODY_CHUNKED;
                continue;
            }
            let cl = sagada_req_content_length(c.req.handle);
            if cl > 0 {
                if c.cfg.max_body_bytes > 0 && cl > c.cfg.max_body_bytes {
                    let eres = payload_too_large("Payload Too Large");
                    var wire: u8[>..] = [];
                    sagada_resp_serialize(eres.handle, false, wire);
                    let _ = tls_write_plain(c.tls, wire[..]);
                    response_destroy(eres);
                    c.close_after_flush = true;
                    return;
                }
                c.h1_body_rem = cl;
                c.h1_phase = TLS_H1_BODY_FIXED;
                continue;
            }
            // Body empty -> dispatch immediately!
        } else if c.h1_phase == TLS_H1_BODY_FIXED {
            if c.h1_body_rem > 0 {
                if rx_len <= 0 { return; }
                var buf: u8[>..] = [];
                sagada_tls_rx_peek(c.tls.handle, buf);
                let take = if buf.len > c.h1_body_rem { c.h1_body_rem } else { buf.len };
                let arc = sagada_req_append_body(c.req.handle, buf[0..take], c.cfg.max_body_bytes);
                sagada_tls_rx_consume(c.tls.handle, take);
                if arc < 0 {
                    let eres = payload_too_large("Payload Too Large");
                    var wire: u8[>..] = [];
                    sagada_resp_serialize(eres.handle, false, wire);
                    let _ = tls_write_plain(c.tls, wire[..]);
                    response_destroy(eres);
                    c.close_after_flush = true;
                    return;
                }
                c.h1_body_rem -= take;
                if c.h1_body_rem > 0 { return; }
            }
        } else if c.h1_phase == TLS_H1_BODY_CHUNKED {
            if rx_len <= 0 { return; }
            var buf: u8[>..] = [];
            sagada_tls_rx_peek(c.tls.handle, buf);
            var consumed: i64 = 0;
            let crc = sagada_req_feed_chunked(c.req.handle, buf[..], c.cfg.max_body_bytes, consumed);
            if consumed > 0 { sagada_tls_rx_consume(c.tls.handle, consumed); }
            if crc == 0 { return; }
            if crc < 0 {
                let eres = response_new(0 - crc);
                var wire: u8[>..] = [];
                sagada_resp_serialize(eres.handle, false, wire);
                let _ = tls_write_plain(c.tls, wire[..]);
                response_destroy(eres);
                c.close_after_flush = true;
                return;
            }
        }

        // Dispatch complete HTTP/1.1 request!
        sagada_req_set_peer_port(c.req.handle, c.peer_port);
        let bytes_in = c.h1_head_bytes + sagada_req_body_len(c.req.handle);
        let ctx = Context {
            req: c.req,
            router: c.router,
            state: router_state(c.router),
            metrics: c.metrics,
            handler_id: 0,
            route_id: 0,
            crt: c.crt,
            stream: c.stream,
            reader: baguio::BufReader { io: baguio::IoReg { drv: 0, id: 0 }, handle: 0 },
            writer: c.writer,
            cancel: c.cancel,
            h2_conn: 0,
            h2_stream_id: 0,
            h3_conn: 0,
            h3_stream_id: -1,
        };
        let res = dispatch_sync(ctx, H, M);
        let status_code = sagada_resp_status(res.handle);
        let close_req   = sagada_resp_should_close(res.handle);
        let ka          = c.h1_keep_alive && !close_req && !baguio::is_cancelled(c.cancel);
        var wire: u8[>..] = [];
        sagada_resp_serialize(res.handle, ka, wire);
        let bytes_out = wire.len;
        let _ = tls_write_plain(c.tls, wire[..]);
        if c.metrics.handle != 0 {
            let t0 = sagada_req_start_ns(c.req.handle);
            let dur_us = if t0 > 0 { (sagada_monotonic_ns() - t0) / 1000 } else { 0 };
            sagada_metrics_on_request_proto(c.metrics.handle, 1, status_code, bytes_in, bytes_out, dur_us);
        }
        response_destroy(res);

        if !ka {
            c.close_after_flush = true;
            return;
        }
        sagada_req_reset(c.req.handle);
        c.h1_phase = TLS_H1_HEAD;
        c.h1_body_rem = 0;
        c.h1_head_bytes = 0;
    }
}

enum TlsTask {
    Accept { s: TlsAcceptState },
    Conn   { c: TlsConnState },
}

fn step_tls_task<H, M>(frame: TlsTask&, ev: baguio::Event) -> baguio::PollStep {
    match frame {
        Accept a => {
            let s = a.s;
            if baguio::is_cancelled(s.cancel) {
                baguio::close(s.listener);
                return baguio::PollStep { wait: baguio::wait_yield(), suspended: false };
            }
            loop {
                let stream, st = baguio::try_accept(s.listener);
                if st == 0 {
                    let c = tls_conn_state_new(s.crt, stream, s.router, s.cfg, s.tls_cfg,
                                               s.cancel, s.tracker, s.metrics);
                    baguio::coro_spawn<TlsTask>(s.crt, TlsTask.Conn { c: c });
                } else if st == baguio::IO_WOULD_BLOCK {
                    var spec = baguio::select_biased();
                    baguio::on_readable(spec, s.listener);
                    baguio::on_cancel(spec, s.cancel);
                    frame = TlsTask.Accept { s: s };
                    return baguio::PollStep { wait: baguio::wait_select(spec), suspended: true };
                } else {
                    break;
                }
            }
            baguio::close(s.listener);
            return baguio::PollStep { wait: baguio::wait_yield(), suspended: false };
        },
        Conn b => {
            var c = b.c;
            if c.tls.handle == 0 || ev == baguio::Event.Cancelled || baguio::is_cancelled(c.cancel) {
                if c.proto == TLS_PROTO_H2 && c.h2.handle != 0 && !c.goaway_sent {
                    h2_conn_send_goaway(c.h2, 0, "server shutdown");
                    c.goaway_sent = true;
                    let _ = tls_h2_pump_out(c);
                }
                if c.tls.handle != 0 {
                    tls_shutdown(c.tls);
                    let _ = tls_flush_encrypted(c);
                }
                tls_conn_cleanup(c);
                return baguio::PollStep { wait: baguio::wait_yield(), suspended: false };
            }

            loop {
                let frc = if c.proto == TLS_PROTO_H2 {
                    tls_h2_pump_out(c)
                } else {
                    tls_flush_encrypted(c)
                };
                if frc < 0 && frc != baguio::IO_WOULD_BLOCK {
                    tls_conn_cleanup(c);
                    return baguio::PollStep { wait: baguio::wait_yield(), suspended: false };
                }
                if c.close_after_flush || (c.proto == TLS_PROTO_H2 && h2_conn_is_closed(c.h2)) {
                    if baguio::buf_writer_pending(c.writer) == 0 {
                        tls_shutdown(c.tls);
                        let _ = tls_flush_encrypted(c);
                        tls_conn_cleanup(c);
                        return baguio::PollStep { wait: baguio::wait_yield(), suspended: false };
                    }
                    var spec = baguio::select_biased();
                    baguio::on_writable(spec, c.stream);
                    baguio::on_cancel(spec, c.cancel);
                    frame = TlsTask.Conn { c: c };
                    return baguio::PollStep { wait: baguio::wait_select(spec), suspended: true };
                }

                // Step TLS handshake if not yet completed
                if c.proto == TLS_PROTO_HANDSHAKE {
                    let hrc = tls_handshake(c.tls);
                    let _ = tls_flush_encrypted(c);
                    if hrc == TLS_HANDSHAKE_ERR {
                        tls_conn_cleanup(c);
                        return baguio::PollStep { wait: baguio::wait_yield(), suspended: false };
                    }
                    if hrc == TLS_HANDSHAKE_OK {
                        let alpn = tls_alpn(c.tls);
                        if alpn[..] == "h2" {
                            c.h2 = h2_conn_new(100, 16384, 65535);
                            c.proto = TLS_PROTO_H2;
                            let _ = tls_h2_pump_out(c);
                        } else {
                            c.req = Request { handle: sagada_req_create() };
                            c.proto = TLS_PROTO_H1;
                        }
                        continue;
                    }
                } else {
                    // Drain any already-buffered plaintext in SSL before reading socket
                    let plain, prc = tls_read_plain(c.tls, 16384);
                    if prc > 0 {
                        if c.proto == TLS_PROTO_H2 {
                            let feed_rc = h2_conn_feed(c.h2, plain[..]);
                            tls_h2_dispatch_ready(c, H, M);
                            let _ = tls_h2_pump_out(c);
                            if feed_rc < 0 { c.close_after_flush = true; }
                        } else {
                            sagada_tls_rx_append(c.tls.handle, plain[..]);
                            tls_h1_process(c, H, M);
                            let _ = tls_flush_encrypted(c);
                        }
                        continue;
                    }
                    if prc == TLS_IO_EOF || prc == TLS_IO_ERR {
                        let _ = tls_flush_encrypted(c);
                        tls_conn_cleanup(c);
                        return baguio::PollStep { wait: baguio::wait_yield(), suspended: false };
                    }
                }

                // Read encrypted bytes from baguio::TcpStream
                var enc_in: u8[>..] = [];
                let n = baguio::try_read(c.stream, enc_in, 16384);
                if n > 0 {
                    let _ = tls_feed_encrypted(c.tls, enc_in[..]);
                    continue;
                }
                if n == baguio::IO_WOULD_BLOCK {
                    var spec = baguio::select_biased();
                    baguio::on_readable(spec, c.stream);
                    if baguio::buf_writer_pending(c.writer) > 0 {
                        baguio::on_writable(spec, c.stream);
                    }
                    baguio::on_cancel(spec, c.cancel);
                    frame = TlsTask.Conn { c: c };
                    return baguio::PollStep { wait: baguio::wait_select(spec), suspended: true };
                }
                // EOF or socket error
                let _ = tls_flush_encrypted(c);
                tls_conn_cleanup(c);
                return baguio::PollStep { wait: baguio::wait_yield(), suspended: false };
            }
        },
    }
}

fn run_tls_worker<H>(rt: baguio::CoroRuntime, wid: i64) {
    fn step(frame: TlsTask&, ev: baguio::Event) -> baguio::PollStep {
        return step_tls_task(frame, ev, H, no_middleware);
    }
    baguio::coro_worker_loop<TlsTask>(rt, wid, step);
}

fn run_tls_worker_with_mw<H, M>(rt: baguio::CoroRuntime, wid: i64) {
    fn step(frame: TlsTask&, ev: baguio::Event) -> baguio::PollStep {
        return step_tls_task(frame, ev, H, M);
    }
    baguio::coro_worker_loop<TlsTask>(rt, wid, step);
}

fn start_tls_server<W>(router: Router, tls_cfg: TlsConfig, addr: const u8[:], port: i64,
                       cfg: ServerConfig, shutdown_tok: baguio::CancellationToken) -> ServerHandle, i64[>..] {
    let workers = if cfg.workers > 0 { cfg.workers } else { 1 };
    let crt = baguio::coro_runtime_new(workers);
    let tids = baguio::coro_start_workers(crt, W);

    let listener = baguio::tcp_bind(crt, addr, port, cfg.backlog);
    assert(baguio::is_valid(listener));
    let bound_port = baguio::local_port(listener);

    let owns_cancel = shutdown_tok.handle == 0;
    let cancel = if owns_cancel { baguio::cancel_token_new() } else { shutdown_tok };
    let tracker = baguio::task_tracker_new();
    let metrics = metrics_new();

    baguio::coro_spawn<TlsTask>(crt, TlsTask.Accept {
        s: TlsAcceptState {
            crt: crt,
            listener: listener,
            router: router,
            cfg: cfg,
            tls_cfg: tls_cfg,
            cancel: cancel,
            tracker: tracker,
            metrics: metrics,
        },
    });

    let handle = ServerHandle {
        crt: crt,
        port: bound_port,
        cancel: cancel,
        owns_cancel: owns_cancel,
        tracker: tracker,
        metrics: metrics,
        router: router,
    };
    return handle, tids;
}

fn start_tls_server<W>(router: Router, tls_cfg: TlsConfig, addr: const u8[:], port: i64,
                       cfg: ServerConfig) -> ServerHandle, i64[>..] {
    return start_tls_server(router, tls_cfg, addr, port, cfg, baguio::CancellationToken { handle: 0 }, W);
}

fn serve_tls_with_shutdown<W>(router: Router, tls_cfg: TlsConfig, addr: const u8[:], port: i64,
                              cfg: ServerConfig, shutdown_tok: baguio::CancellationToken) {
    let srv, tids = start_tls_server(router, tls_cfg, addr, port, cfg, shutdown_tok, W);
    baguio::wait_cancelled_blocking(srv.cancel);
    stop_server(srv, tids[..]);
}


// ============================================================================
// HTTP/3 (RFC 9114 + QUIC v1) & WebTransport Server on baguio::UdpSocket
// ============================================================================

struct H3ServeState {
    crt: baguio::CoroRuntime,
    udp: baguio::UdpSocket,
    h3_srv: H3Server,
    router: Router,
    cfg: ServerConfig,
    tls_cfg: TlsConfig,
    cancel: baguio::CancellationToken,
    tracker: baguio::TaskTracker,
    metrics: ServerMetrics,
}

enum H3Task {
    Serve { s: H3ServeState },
}

fn h3_drain_tx_udp(s: H3ServeState) {
    loop {
        let pkt, addr, port, n = h3_server_pop_tx(s.h3_srv);
        if n <= 0 { break; }
        if addr.len > 0 && port > 0 {
            let _ = baguio::try_send_to(s.udp, pkt[..], addr[..], port);
        }
    }
}

fn step_h3_task<H, M, Wt>(frame: H3Task&, ev: baguio::Event) -> baguio::PollStep {
    match frame {
        Serve a => {
            var s = a.s;
            if ev == baguio::Event.Cancelled || baguio::is_cancelled(s.cancel) {
                h3_drain_tx_udp(s);
                h3_server_destroy(s.h3_srv);
                baguio::close(s.udp);
                baguio::tracker_exit(s.tracker);
                return baguio::PollStep { wait: baguio::wait_yield(), suspended: false };
            }

            // Check QUIC RFC 9002 PTO timers (O(in-flight) monotonic-clock check)
            h3_server_on_timeout(s.h3_srv);

            // 1. Drain all inbound UDP datagrams from baguio::UdpSocket
            loop {
                var dgram: u8[>..] = [];
                var peer_addr: u8[>..] = [];
                let n, peer_port = baguio::try_recv_from(s.udp, dgram, 65535, peer_addr);
                if n > 0 {
                    let _ = h3_server_feed_udp(s.h3_srv, dgram[..], peer_addr[..], peer_port);
                    continue;
                }
                break;
            }

            // 2. Dispatch all completed HTTP/3 requests through Router + Tower middleware
            loop {
                let req, h3, sid = h3_server_pop_request(s.h3_srv);
                if req.handle == 0 { break; }
                let bytes_in = sagada_req_body_len(req.handle);
                let ctx = Context {
                    req: req,
                    router: s.router,
                    state: router_state(s.router),
                    metrics: s.metrics,
                    handler_id: 0,
                    route_id: 0,
                    crt: s.crt,
                    stream: baguio::IoReg { drv: 0, id: 0 },
                    reader: baguio::BufReader { io: baguio::IoReg { drv: 0, id: 0 }, handle: 0 },
                    writer: baguio::BufWriter { io: baguio::IoReg { drv: 0, id: 0 }, handle: 0 },
                    cancel: s.cancel,
                    h2_conn: 0,
                    h2_stream_id: 0,
                    h3_conn: h3.handle,
                    h3_stream_id: sid,
                };
                let res = dispatch_sync(ctx, H, M);
                let status_code = sagada_resp_status(res.handle);
                let bytes_out = sagada_resp_body_len(res.handle);
                let is_head = sagada_req_method(req.handle) == METHOD_HEAD;
                h3_send_response(h3, sid, res, is_head);
                if s.metrics.handle != 0 {
                    let t0 = sagada_req_start_ns(req.handle);
                    let dur_us = if t0 > 0 { (sagada_monotonic_ns() - t0) / 1000 } else { 0 };
                    sagada_metrics_on_request_proto(s.metrics.handle, 3, status_code, bytes_in, bytes_out, dur_us);
                }
                response_destroy(res);
                request_destroy(req);
            }

            // 3. Poll WebTransport session callback on every active HTTP/3 connection
            let cc = h3_server_conn_count(s.h3_srv);
            let st = router_state(s.router);
            var ci: i64 = 0;
            while ci < cc {
                let h3 = h3_server_h3_at(s.h3_srv, ci);
                if h3.handle != 0 {
                    h3_conn_poll(h3);
                    Wt(h3, st);
                }
                ci += 1;
            }

            // 4. Flush all outbound QUIC packets over baguio::UdpSocket
            h3_drain_tx_udp(s);

            // 5. Park on baguio::Select (UDP readable | cancel | 20ms QUIC PTO tick)
            var spec = baguio::select_biased();
            baguio::on_readable(spec, baguio::as_io(s.udp));
            baguio::on_cancel(spec, s.cancel);
            baguio::on_timeout_ms(spec, 20);
            frame = H3Task.Serve { s: s };
            return baguio::PollStep { wait: baguio::wait_select(spec), suspended: true };
        },
    }
}

fn run_h3_worker<H>(rt: baguio::CoroRuntime, wid: i64) {
    fn step(frame: H3Task&, ev: baguio::Event) -> baguio::PollStep {
        return step_h3_task(frame, ev, H, no_middleware, no_wt_handler);
    }
    baguio::coro_worker_loop<H3Task>(rt, wid, step);
}

fn run_h3_worker_with_mw<H, M>(rt: baguio::CoroRuntime, wid: i64) {
    fn step(frame: H3Task&, ev: baguio::Event) -> baguio::PollStep {
        return step_h3_task(frame, ev, H, M, no_wt_handler);
    }
    baguio::coro_worker_loop<H3Task>(rt, wid, step);
}

fn run_h3_wt_worker<H, Wt>(rt: baguio::CoroRuntime, wid: i64) {
    fn step(frame: H3Task&, ev: baguio::Event) -> baguio::PollStep {
        return step_h3_task(frame, ev, H, no_middleware, Wt);
    }
    baguio::coro_worker_loop<H3Task>(rt, wid, step);
}

fn run_h3_wt_worker_with_mw<H, M, Wt>(rt: baguio::CoroRuntime, wid: i64) {
    fn step(frame: H3Task&, ev: baguio::Event) -> baguio::PollStep {
        return step_h3_task(frame, ev, H, M, Wt);
    }
    baguio::coro_worker_loop<H3Task>(rt, wid, step);
}

fn start_h3_server<W>(router: Router, tls_cfg: TlsConfig, addr: const u8[:], port: i64,
                      cfg: ServerConfig, shutdown_tok: baguio::CancellationToken) -> ServerHandle, i64[>..] {
    let workers = if cfg.workers > 0 { cfg.workers } else { 1 };
    let crt = baguio::coro_runtime_new(workers);
    let tids = baguio::coro_start_workers(crt, W);

    let udp = baguio::udp_bind(crt, addr, port);
    assert(baguio::is_valid(udp));
    let bound_port = baguio::local_port(udp);

    let owns_cancel = shutdown_tok.handle == 0;
    let cancel = if owns_cancel { baguio::cancel_token_new() } else { shutdown_tok };
    let tracker = baguio::task_tracker_new();
    let metrics = metrics_new();
    let h3_srv = h3_server_new(tls_cfg);
    assert(h3_srv.handle != 0);

    baguio::tracker_enter(tracker);
    baguio::coro_spawn<H3Task>(crt, H3Task.Serve {
        s: H3ServeState {
            crt: crt,
            udp: udp,
            h3_srv: h3_srv,
            router: router,
            cfg: cfg,
            tls_cfg: tls_cfg,
            cancel: cancel,
            tracker: tracker,
            metrics: metrics,
        },
    });

    let handle = ServerHandle {
        crt: crt,
        port: bound_port,
        cancel: cancel,
        owns_cancel: owns_cancel,
        tracker: tracker,
        metrics: metrics,
        router: router,
    };
    return handle, tids;
}

fn start_h3_server<W>(router: Router, tls_cfg: TlsConfig, addr: const u8[:], port: i64,
                      cfg: ServerConfig) -> ServerHandle, i64[>..] {
    return start_h3_server(router, tls_cfg, addr, port, cfg, baguio::CancellationToken { handle: 0 }, W);
}

fn serve_h3_with_shutdown<W>(router: Router, tls_cfg: TlsConfig, addr: const u8[:], port: i64,
                             cfg: ServerConfig, shutdown_tok: baguio::CancellationToken) {
    let srv, tids = start_h3_server(router, tls_cfg, addr, port, cfg, shutdown_tok, W);
    baguio::wait_cancelled_blocking(srv.cancel);
    stop_server(srv, tids[..]);
}


// ============================================================================
// Unified Transport BindSpec & Overloaded `start` / `serve` API
// ============================================================================

enum BindSpec {
    Tcp  { addr: u8[..256], port: i64 },
    Unix { path: u8[..256] },
    H2c  { addr: u8[..256], port: i64 },
    Tls  { addr: u8[..256], port: i64, tls: TlsConfig },
    H3   { addr: u8[..256], port: i64, tls: TlsConfig },
}

fn bind_copy_str(src: const u8[:]) -> u8[..256] {
    var out: u8[..256] = [];
    assert(src.len <= 256);
    out.append(src);
    return out;
}

fn bind_tcp(addr: const u8[:], port: i64) -> BindSpec {
    return BindSpec.Tcp { addr: bind_copy_str(addr), port: port };
}

fn bind_tcp(addr: const u8[>..], port: i64) -> BindSpec {
    return bind_tcp(addr[..], port);
}

fn bind_unix(path: const u8[:]) -> BindSpec {
    return BindSpec.Unix { path: bind_copy_str(path) };
}

fn bind_unix(path: const u8[>..]) -> BindSpec {
    return bind_unix(path[..]);
}

fn bind_h2c(addr: const u8[:], port: i64) -> BindSpec {
    return BindSpec.H2c { addr: bind_copy_str(addr), port: port };
}

fn bind_h2c(addr: const u8[>..], port: i64) -> BindSpec {
    return bind_h2c(addr[..], port);
}

fn bind_tls(addr: const u8[:], port: i64, tls: TlsConfig) -> BindSpec {
    return BindSpec.Tls { addr: bind_copy_str(addr), port: port, tls: tls };
}

fn bind_tls(addr: const u8[>..], port: i64, tls: TlsConfig) -> BindSpec {
    return bind_tls(addr[..], port, tls);
}

fn bind_h3(addr: const u8[:], port: i64, tls: TlsConfig) -> BindSpec {
    return BindSpec.H3 { addr: bind_copy_str(addr), port: port, tls: tls };
}

fn bind_h3(addr: const u8[>..], port: i64, tls: TlsConfig) -> BindSpec {
    return bind_h3(addr[..], port, tls);
}

// Start a background server for any transport described by `BindSpec`.
fn start<W>(router: Router, spec: BindSpec, cfg: ServerConfig,
            shutdown_tok: baguio::CancellationToken) -> ServerHandle, i64[>..] {
    match spec {
        Tcp t  => { return start_server(router, t.addr[..], t.port, cfg, shutdown_tok, W); },
        Unix u => { return start_unix_server(router, u.path[..], cfg, shutdown_tok, W); },
        H2c h  => { return start_h2c_server(router, h.addr[..], h.port, cfg, shutdown_tok, W); },
        Tls t  => { return start_tls_server(router, t.tls, t.addr[..], t.port, cfg, shutdown_tok, W); },
        H3 q   => { return start_h3_server(router, q.tls, q.addr[..], q.port, cfg, shutdown_tok, W); },
    }
}

fn start<W>(router: Router, spec: BindSpec, cfg: ServerConfig) -> ServerHandle, i64[>..] {
    return start(router, spec, cfg, baguio::CancellationToken { handle: 0 }, W);
}

// Blocking `serve` for any `BindSpec` with graceful shutdown via `CancellationToken`.
fn serve<W>(router: Router, spec: BindSpec, cfg: ServerConfig,
            shutdown_tok: baguio::CancellationToken) {
    let srv, tids = start(router, spec, cfg, shutdown_tok, W);
    baguio::wait_cancelled_blocking(srv.cancel);
    stop_server(srv, tids[..]);
}

// Blocking `serve` for any `BindSpec` with Ctrl+C graceful shutdown.
fn serve<W>(router: Router, spec: BindSpec, cfg: ServerConfig) {
    let srv, tids = start(router, spec, cfg, W);
    let sig = baguio::signal_ctrl_c(srv.crt);
    loop {
        if baguio::signal_try_recv(sig) > 0 { break; }
        baguio::sleep_blocking_ms(25);
    }
    baguio::close(sig);
    stop_server(srv, tids[..]);
}
