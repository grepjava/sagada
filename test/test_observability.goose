// Test Suite 16: Phase 10 Production Observability
//   - W3C Trace Context Level 1 (`traceparent` / `tracestate`) parser, generator, propagation
//   - Structured RFC 8259 JSON access logs in `TraceLayer` + thread-safe `AccessLogSink`
//   - Built-in Prometheus `/metrics` handler exporting `ServerMetrics` (HTTP/1.1/2/3,
//     WS, SSE, WebTransport, RUFH, request latency histogram) + `baguio` Runtime/Worker
//     telemetry & `PollHistogram` latency buckets.
import std;
import json;
import baguio from "../../baguio";
import sagada from "..";

const R_USER: i64    = 1;
const R_BOOM: i64    = 2;
const R_UPLOAD: i64  = 3;
const R_METRICS: i64 = 4;

fn bytes_contains(hay: const u8[:], needle: const u8[:]) -> bool {
    if needle.len == 0 { return true; }
    if hay.len < needle.len { return false; }
    let limit = hay.len - needle.len + 1;
    for i in limit {
        var ok = true;
        for j in needle.len {
            if hay[i + j] != needle[j] {
                ok = false;
                break;
            }
        }
        if ok { return true; }
    }
    return false;
}

fn bg_task_handler(ctx: baguio::WorkerContext&) {
    baguio::complete_raw(ctx, ctx.arg0 * 2 + 1);
}

thread_fn bg_worker(rt: baguio::Runtime, wid: i64) {
    baguio::run_raw_worker(rt, wid, bg_task_handler);
}

fn app_handler(ctx: sagada::Context) -> sagada::Response {
    match ctx.handler_id {
        R_USER => {
            let uid, ok = sagada::path_param(ctx, "id");
            assert(ok);
            let tid = sagada::trace_id(ctx);
            let sid = sagada::span_id(ctx);
            let psid = sagada::parent_span_id(ctx);
            let tp = sagada::traceparent(ctx);
            assert(tid.len == 32 && sid.len == 16 && tp.len == 55);
            var body: u8[>..] = [];
            body.append("user=");
            body.append(uid[..]);
            body.append(" trace=");
            body.append(tid[..]);
            body.append(" span=");
            body.append(sid[..]);
            body.append(" parent=");
            body.append(psid[..]);
            return sagada::text(sagada::STATUS_OK, body[..]);
        },
        R_BOOM => {
            return sagada::internal_error("simulated failure");
        },
        R_UPLOAD => {
            let h, ok = sagada::state_get_handle(ctx.state, "rufh_store");
            assert(ok && h != 0);
            let store = sagada::RufhStore { handle: h };
            return sagada::rufh_handle_create(ctx, store, "/uploads", false);
        },
        R_METRICS => {
            return sagada::prometheus_handler(ctx);
        },
        _ => {
            return sagada::not_found("not found");
        },
    }
}

thread_fn srv_worker(rt: baguio::CoroRuntime, wid: i64) {
    sagada::run_worker(rt, wid, app_handler);
}

fn req_payload(idx: i64) -> const u8[:] {
    if idx == 0 {
        return "GET /users/42 HTTP/1.1\r\nHost: localhost\r\nConnection: keep-alive\r\ntraceparent: 00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01\r\ntracestate: rojo=00f067aa,congo=abc\r\n\r\n";
    }
    if idx == 1 {
        return "GET /users/99 HTTP/1.1\r\nHost: localhost\r\nConnection: keep-alive\r\n\r\n";
    }
    if idx == 2 {
        return "GET /boom HTTP/1.1\r\nHost: localhost\r\nConnection: keep-alive\r\n\r\n";
    }
    if idx == 3 {
        return "GET /missing HTTP/1.1\r\nHost: localhost\r\nConnection: keep-alive\r\n\r\n";
    }
    if idx == 4 {
        return "POST /uploads HTTP/1.1\r\nHost: localhost\r\nConnection: keep-alive\r\nUpload-Complete: ?1\r\nContent-Type: application/octet-stream\r\nContent-Length: 11\r\n\r\nhello-rufh!";
    }
    return "GET /metrics HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n";
}

fn verify_obs_response(idx: i64, resp_status: i64, scratch: sagada::StateStore) {
    let ct, _      = sagada::state_get(scratch, "ct");
    let cc, _      = sagada::state_get(scratch, "cc");
    let tp, _      = sagada::state_get(scratch, "tp");
    let ts, _      = sagada::state_get(scratch, "ts");
    let rid_hdr, _ = sagada::state_get(scratch, "rid");
    let body, _    = sagada::state_get(scratch, "body");

    if idx == 0 {
        assert(resp_status == 200);
        assert(rid_hdr.len > 0);
        assert(tp.len == 55);
        let ptid, ppid, pflg, pok = sagada::w3c_parse_traceparent(tp[..]);
        assert(pok);
        assert(ptid[..] == "4bf92f3577b34da6a3ce929d0e0e4736");
        assert(ppid[..] != "00f067aa0ba902b7"); // new child span minted!
        assert(pflg[..] == "01");
        assert(ts[..] == "rojo=00f067aa,congo=abc");
        assert(bytes_contains(body[..], "user=42 "));
        assert(bytes_contains(body[..], "trace=4bf92f3577b34da6a3ce929d0e0e4736"));
        assert(bytes_contains(body[..], "parent=00f067aa0ba902b7"));
    } else if idx == 1 {
        assert(resp_status == 200);
        assert(tp.len == 55);
        let ptid, ppid, _, pok = sagada::w3c_parse_traceparent(tp[..]);
        assert(pok && ptid.len == 32 && ppid.len == 16);
        assert(ptid[..] != "4bf92f3577b34da6a3ce929d0e0e4736");
    } else if idx == 2 {
        assert(resp_status == 500);
        assert(tp.len == 55);
    } else if idx == 3 {
        assert(resp_status == 404);
        assert(tp.len == 55);
    } else if idx == 4 {
        assert(resp_status == 201);
    } else if idx == 5 {
        assert(resp_status == 200);
        assert(ct[..] == sagada::PROMETHEUS_CONTENT_TYPE);
        assert(cc[..] == "no-store");
        assert(bytes_contains(body[..], "# TYPE sagada_http_requests_total counter"));
        assert(bytes_contains(body[..], "sagada_http_requests_total 5"));
        assert(bytes_contains(body[..], "sagada_http_requests_by_protocol_total{protocol=\"http/1.1\"} 5"));
        assert(bytes_contains(body[..], "sagada_http_requests_by_protocol_total{protocol=\"http/2\"} 0"));
        assert(bytes_contains(body[..], "sagada_http_requests_by_protocol_total{protocol=\"http/3\"} 0"));
        assert(bytes_contains(body[..], "sagada_http_responses_total{class=\"2xx\"} 3"));
        assert(bytes_contains(body[..], "sagada_http_responses_total{class=\"4xx\"} 1"));
        assert(bytes_contains(body[..], "sagada_http_responses_total{class=\"5xx\"} 1"));
        assert(bytes_contains(body[..], "sagada_rufh_uploads_total{event=\"created\"} 1"));
        assert(bytes_contains(body[..], "sagada_rufh_uploads_total{event=\"completed\"} 1"));
        assert(bytes_contains(body[..], "sagada_http_request_duration_seconds_bucket{le=\"+Inf\"} 5"));
        assert(bytes_contains(body[..], "sagada_http_request_duration_seconds_count 5"));
        assert(bytes_contains(body[..], "# TYPE baguio_runtime_workers gauge"));
        assert(bytes_contains(body[..], "baguio_runtime_workers 2"));
        assert(bytes_contains(body[..], "baguio_tasks_spawned_total 16"));
        assert(bytes_contains(body[..], "baguio_tasks_completed_total 16"));
        assert(bytes_contains(body[..], "baguio_worker_polls_total{worker=\"0\"}"));
        assert(bytes_contains(body[..], "baguio_worker_poll_duration_seconds_bucket{le=\"0.00001\"}"));
        assert(bytes_contains(body[..], "baguio_worker_poll_duration_seconds_bucket{le=\"+Inf\"} 16"));
        assert(bytes_contains(body[..], "baguio_worker_poll_duration_seconds_count 16"));
        assert(bytes_contains(body[..], "baguio_worker_poll_duration_quantile_seconds{quantile=\"0.99\"}"));
        assert(bytes_contains(body[..], "baguio_process_resident_memory_bytes "));
    }
}

coro fn obs_client(crt: baguio::CoroRuntime, port: i64, done: baguio::UnboundedChannel) -> i64
    yield baguio::Wait resume baguio::Event
{
    let stream, st = baguio::tcp_connect(crt, "127.0.0.1", port);
    assert(baguio::is_valid(stream));
    if st == 0 {
        loop {
            let _ = yield baguio::wait_writable(stream);
            let fst = baguio::tcp_finish_connect(stream);
            if fst == 1 { break; }
            assert(fst == 0);
        }
    }
    baguio::set_nodelay(stream, true);

    let reader = baguio::buf_reader_new(stream, 16384);
    let writer = baguio::buf_writer_new(stream, 8192);
    let scratch = sagada::state_new();

    var idx: i64 = 0;
    while idx < 6 {
        let _ = baguio::buf_writer_write(writer, req_payload(idx));
        while baguio::buf_writer_try_flush(writer) == baguio::IO_WOULD_BLOCK {
            let _ = yield baguio::wait_writable(stream);
        }

        sagada::state_set(scratch, "ct", "");
        sagada::state_set(scratch, "cc", "");
        sagada::state_set(scratch, "tp", "");
        sagada::state_set(scratch, "ts", "");
        sagada::state_set(scratch, "rid", "");
        sagada::state_set(scratch, "body", "");

        var resp_status: i64 = 0;
        var cl: i64 = 0;
        loop {
            var n: i64 = 0;
            var done_h = false;
            {
                var line: u8[>..] = [];
                n = baguio::buf_reader_try_read_line(reader, line);
                if n > 0 {
                    if n == 2 && line[0] == 13 && line[1] == 10 {
                        done_h = true;
                    } else if sagada::sagada_ascii_istarts_with(line[..], "HTTP/1.") && line.len >= 12 {
                        let v, ok = sagada::parse_i64(line[9..12]);
                        if ok { resp_status = v; }
                    } else if sagada::sagada_ascii_istarts_with(line[..], "Content-Length: ") {
                        let v, ok = sagada::parse_i64(line[16..line.len - 2]);
                        if ok { cl = v; }
                    } else if sagada::sagada_ascii_istarts_with(line[..], "Content-Type: ") {
                        sagada::state_set(scratch, "ct", line[14..line.len - 2]);
                    } else if sagada::sagada_ascii_istarts_with(line[..], "Cache-Control: ") {
                        sagada::state_set(scratch, "cc", line[15..line.len - 2]);
                    } else if sagada::sagada_ascii_istarts_with(line[..], "traceparent: ") {
                        sagada::state_set(scratch, "tp", line[13..line.len - 2]);
                    } else if sagada::sagada_ascii_istarts_with(line[..], "tracestate: ") {
                        sagada::state_set(scratch, "ts", line[12..line.len - 2]);
                    } else if sagada::sagada_ascii_istarts_with(line[..], "X-Request-Id: ") {
                        sagada::state_set(scratch, "rid", line[14..line.len - 2]);
                    }
                }
            }
            if n == baguio::IO_WOULD_BLOCK { let _ = yield baguio::wait_readable(stream); continue; }
            assert(n > 0);
            if done_h { break; }
        }

        if cl > 0 {
            loop {
                var n: i64 = 0;
                {
                    var tmp: u8[>..] = [];
                    n = baguio::buf_reader_try_read_exact(reader, cl, tmp);
                    if n == cl { sagada::state_set(scratch, "body", tmp[..]); }
                }
                if n == baguio::IO_WOULD_BLOCK { let _ = yield baguio::wait_readable(stream); continue; }
                assert(n == cl);
                break;
            }
        }

        verify_obs_response(idx, resp_status, scratch);
        idx += 1;
    }

    sagada::state_destroy(scratch);
    baguio::buf_reader_destroy(reader);
    baguio::buf_writer_destroy(writer);
    baguio::shutdown_write(stream);
    baguio::close(stream);
    baguio::send_raw(done, 1);
    return 1;
}

fn step_obs_client(f: obs_client&, ev: baguio::Event) -> baguio::PollStep {
    return baguio::poll_coro(f, ev);
}

thread_fn obs_client_worker(rt: baguio::CoroRuntime, wid: i64) {
    baguio::coro_worker_loop<obs_client>(rt, wid, step_obs_client);
}

fn main() {
    // 1. W3C Trace Context Level 1 unit checks
    {
        let tc_tid, tc_pid, tc_flg, ok = sagada::w3c_parse_traceparent("00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01");
        assert(ok);
        assert(tc_tid[..] == "4bf92f3577b34da6a3ce929d0e0e4736");
        assert(tc_pid[..] == "00f067aa0ba902b7");
        assert(tc_flg[..] == "01");

        let _, _, _, bad1 = sagada::w3c_parse_traceparent("ff-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01");
        assert(!bad1);
        let _, _, _, bad2 = sagada::w3c_parse_traceparent("00-00000000000000000000000000000000-00f067aa0ba902b7-01");
        assert(!bad2);
        let _, _, _, bad3 = sagada::w3c_parse_traceparent("00-4bf92f3577b34da6a3ce929d0e0e4736-0000000000000000-01");
        assert(!bad3);

        let gen = sagada::w3c_generate_traceparent();
        let gtid, gpid, _, gok = sagada::w3c_parse_traceparent(gen[..]);
        assert(gok && gtid.len == 32 && gpid.len == 16);

        let fmt, fok = sagada::w3c_format_traceparent(gtid[..], gpid[..], "01");
        assert(fok && fmt[..] == gen[..]);

        let ts = sagada::w3c_tracestate_upsert("rojo=00f067aa,congo=old", "congo", "fresh");
        assert(ts[..] == "congo=fresh,rojo=00f067aa");
    }

    // 2. Spin up a real baguio::Runtime & execute 16 tasks so PollHistogram has real samples
    let bg_rt = baguio::runtime_new(2);
    let bg_tids = baguio::start_workers(bg_rt, bg_worker);
    var jhs: baguio::JoinHandle[>..] = [];
    for i in 16 {
        jhs.push(baguio::spawn_raw(bg_rt, 1, i, 0));
    }
    for i in 16 {
        let v, ok = baguio::join_raw(jhs[i]);
        assert(ok && v == i * 2 + 1);
    }

    // 3. Spin up live sagada HTTP server with RequestId + Structured JSON TraceLayer + /metrics
    let store = sagada::state_new();
    let rufh = sagada::rufh_store_new(1048576, 60);
    sagada::state_set_handle(store, "rufh_store", rufh.handle);
    sagada::attach_baguio_runtime(store, bg_rt);

    let sink = sagada::log_sink_new(64);
    let app = sagada::router_new();
    sagada::with_state(app, store);
    let _ = sagada::get(app, "/users/:id", R_USER);
    let _ = sagada::get(app, "/boom", R_BOOM);
    let _ = sagada::post(app, "/uploads", R_UPLOAD);
    let _ = sagada::get(app, "/metrics", R_METRICS);
    // RequestId runs before TraceJson so structured JSON logs include `request_id`!
    sagada::layer_trace_json_with_sink(app, sink, false);
    sagada::layer_request_id(app);

    var cfg = sagada::server_config_default();
    cfg.workers = 2;
    let srv, srv_tids = sagada::start_server(app, "127.0.0.1", 0, cfg, srv_worker);

    // 4. Drive live client
    let cli_crt = baguio::coro_runtime_new(1);
    let cli_tids = baguio::coro_start_workers(cli_crt, obs_client_worker);
    let done = baguio::unbounded_channel_new();
    baguio::coro_spawn<obs_client>(cli_crt, obs_client { crt: cli_crt, port: srv.port, done: done });
    let res_n, rok = baguio::recv_blocking_raw(done);
    assert(rok && res_n == 1);

    baguio::coro_wait_idle(cli_crt);
    baguio::coro_close(cli_crt, cli_tids[..]);
    baguio::destroy(done);

    // 5. Parse & assert EVERY structured JSON access log entry with stdlib json::parse!
    assert(sagada::log_sink_count(sink) == 6);

    // Entry 0: GET /users/42 -> 200 info with propagated W3C traceparent + parent_span_id + tracestate + request_id
    {
        let raw, ok = sagada::log_sink_get(sink, 0);
        assert(ok);
        var doc: json::Node[>..] = [];
        var dec: u8[>..] = [];
        let root, err = json::parse(raw[..], doc, dec);
        assert(err.len == 0);
        let ts_ms, tok = json::as_i64(json::member(root, "ts_unix_ms"));
        let lvl, lok   = json::as_string(json::member(root, "level"));
        let proto, pok = json::as_string(json::member(root, "proto"));
        let meth, mok  = json::as_string(json::member(root, "method"));
        let path, paok = json::as_string(json::member(root, "path"));
        let mp, mpok   = json::as_string(json::member(root, "matched_path"));
        let st, stok   = json::as_i64(json::member(root, "status"));
        let lat, laok  = json::as_i64(json::member(root, "latency_us"));
        let rid, ridok = json::as_string(json::member(root, "request_id"));
        let tid, tidok = json::as_string(json::member(root, "trace_id"));
        let sid, sidok = json::as_string(json::member(root, "span_id"));
        let psid, psok = json::as_string(json::member(root, "parent_span_id"));
        let tst, tsok  = json::as_string(json::member(root, "tracestate"));
        assert(tok && ts_ms > 1700000000000);
        assert(lok && lvl == "info");
        assert(pok && proto == "HTTP/1.1");
        assert(mok && meth == "GET");
        assert(paok && path == "/users/42");
        assert(mpok && mp == "/users/:id");
        assert(stok && st == 200);
        assert(laok && lat >= 0);
        assert(ridok && rid.len > 0);
        assert(tidok && tid == "4bf92f3577b34da6a3ce929d0e0e4736");
        assert(sidok && sid.len == 16 && sid != "00f067aa0ba902b7");
        assert(psok && psid == "00f067aa0ba902b7");
        assert(tsok && tst == "rojo=00f067aa,congo=abc");
    }

    // Entry 2: GET /boom -> 500 error
    {
        let raw, ok = sagada::log_sink_get(sink, 2);
        assert(ok);
        var doc: json::Node[>..] = [];
        var dec: u8[>..] = [];
        let root, err = json::parse(raw[..], doc, dec);
        assert(err.len == 0);
        let lvl, lok = json::as_string(json::member(root, "level"));
        let st, stok = json::as_i64(json::member(root, "status"));
        assert(lok && lvl == "error" && stok && st == 500);
    }

    // Entry 3: GET /missing -> 404 warn
    {
        let raw, ok = sagada::log_sink_get(sink, 3);
        assert(ok);
        var doc: json::Node[>..] = [];
        var dec: u8[>..] = [];
        let root, err = json::parse(raw[..], doc, dec);
        assert(err.len == 0);
        let lvl, lok = json::as_string(json::member(root, "level"));
        let st, stok = json::as_i64(json::member(root, "status"));
        assert(lok && lvl == "warn" && stok && st == 404);
    }

    // Verify ServerMetrics snapshot after all 6 requests (including /metrics)
    let snap = sagada::metrics_snapshot(srv.metrics);
    assert(snap.total_requests == 6);
    assert(snap.http1_requests == 6);
    assert(snap.rufh_created == 1 && snap.rufh_completed == 1);
    assert(snap.latency_count == 6);

    // Shutdown cleanly
    sagada::stop_server(srv, srv_tids[..]);
    baguio::shutdown(bg_rt);
    baguio::join_workers(bg_tids[..]);
    baguio::destroy(bg_rt);
    sagada::router_destroy(app);
    sagada::log_sink_destroy(sink);
    sagada::rufh_store_destroy(rufh);
    sagada::state_destroy(store);

    // W3C Trace Context multi-header & size-limit regression tests
    {
        // 1. Multiple tracestate headers combined in order + W3C 32-member / 512-byte caps
        let req1 = sagada::test_req_new(sagada::METHOD_GET, "/users/1", "");
        sagada::test_req_header(req1, "traceparent", "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01");
        sagada::test_req_header(req1, "tracestate", "rojo=00f067aa");
        sagada::test_req_header(req1, "tracestate", "congo=t61rcWkgMzE");
        sagada::w3c_apply_before(req1.handle);
        var ts1: u8[>..] = [];
        assert(sagada::sagada_req_ext_get(req1.handle, "sagada.tracestate", ts1));
        assert(ts1[..] == "rojo=00f067aa,congo=t61rcWkgMzE");
        sagada::request_destroy(req1);

        // 2. Oversized tracestate (>32 members & >512 bytes) truncated to W3C limits
        var huge_ts: u8[>..] = [];
        for i in 60 {
            if i > 0 { huge_ts.push(','); }
            huge_ts.append("v");
            format(huge_ts, i);
            huge_ts.append("=0123456789abcdef");
        }
        let up = sagada::w3c_tracestate_upsert(huge_ts[..], "me", "val");
        assert(up.len <= 512);
        assert(bytes_contains(up[..], "me=val,v0=0123456789abcdef"));

        // 40 tiny entries -> capped at 32 members
        var many_ts: u8[>..] = [];
        for i in 40 {
            if i > 0 { many_ts.push(','); }
            many_ts.append("k");
            format(many_ts, i);
            many_ts.append("=1");
        }
        let up32 = sagada::w3c_tracestate_upsert(many_ts[..], "top", "1");
        var commas: i64 = 0;
        for i in up32.len {
            if up32[i] == ',' { commas += 1; }
        }
        assert(commas == 31 && up32.len <= 512);

        // 3. Multiple traceparent headers -> ignored, fresh trace minted, incoming tracestate dropped
        let req2 = sagada::test_req_new(sagada::METHOD_GET, "/users/2", "");
        sagada::test_req_header(req2, "traceparent", "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01");
        sagada::test_req_header(req2, "traceparent", "00-11111111111111111111111111111111-2222222222222222-01");
        sagada::test_req_header(req2, "tracestate", "rojo=00f067aa");
        sagada::w3c_apply_before(req2.handle);
        var tid2: u8[>..] = [];
        assert(sagada::sagada_req_ext_get(req2.handle, "sagada.trace_id", tid2));
        assert(tid2.len == 32);
        assert(tid2[..] != "4bf92f3577b34da6a3ce929d0e0e4736");
        assert(tid2[..] != "11111111111111111111111111111111");
        var ts2: u8[>..] = [];
        assert(!sagada::sagada_req_ext_get(req2.handle, "sagada.tracestate", ts2));
        sagada::request_destroy(req2);

        // 4. W3C Trace Context Level 1 §3.3.1.3 tracestate key & value validation
        let req3 = sagada::test_req_new(sagada::METHOD_GET, "/users/3", "");
        sagada::test_req_header(req3, "traceparent", "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01");
        sagada::test_req_header(req3, "tracestate", "BadKey=1, 1digit=2, a@b@c=3, @sys=4, ten@=5, ten@123456789012345=6, ok_k=val ue, 1t@sys=ok2, bad_val=x=y, empty_v=, bad_ctrl=a\x01b");
        sagada::w3c_apply_before(req3.handle);
        var ts3: u8[>..] = [];
        assert(sagada::sagada_req_ext_get(req3.handle, "sagada.tracestate", ts3));
        assert(ts3[..] == "ok_k=val ue,1t@sys=ok2");
        sagada::request_destroy(req3);

        // w3c_tracestate_upsert rejects invalid keys and values, leaving valid state untouched
        let base_ts = "ok_k=val ue,1t@sys=ok2";
        assert(sagada::w3c_tracestate_upsert(base_ts, "BadUpper", "1")[..] == base_ts);
        assert(sagada::w3c_tracestate_upsert(base_ts, "1bad", "1")[..] == base_ts);
        assert(sagada::w3c_tracestate_upsert(base_ts, "a@b@c", "1")[..] == base_ts);
        assert(sagada::w3c_tracestate_upsert(base_ts, "good", "")[..] == base_ts);
        assert(sagada::w3c_tracestate_upsert(base_ts, "good", "trail ")[..] == base_ts);
        assert(sagada::w3c_tracestate_upsert(base_ts, "good", "a=b")[..] == base_ts);
        assert(sagada::w3c_tracestate_upsert(base_ts, "good", "a,b")[..] == base_ts);
        assert(sagada::w3c_tracestate_upsert(base_ts, "good", "bad\r\n")[..] == base_ts);
        assert(sagada::w3c_tracestate_upsert(base_ts, "good-k_1*2/3", "v1")[..] == "good-k_1*2/3=v1,ok_k=val ue,1t@sys=ok2");
        assert(sagada::w3c_tracestate_upsert(base_ts, "9tenant@sys_1", "v2")[..] == "9tenant@sys_1=v2,ok_k=val ue,1t@sys=ok2");

        // 5. W3C Trace Context Level 1 §3.3.1.4 truncation: >128-char entries dropped from right BEFORE short entries
        var w3c_ts: u8[>..] = [];
        w3c_ts.append("a=1,long1=");
        for _ in 180 { w3c_ts.push('x'); }
        w3c_ts.append(",mid=");
        for _ in 180 { w3c_ts.push('y'); }
        w3c_ts.append(",long2=");
        for _ in 180 { w3c_ts.push('z'); }
        w3c_ts.append(",short_tail=ok");
        // Total > 512 bytes: dropping `long2` (>128 chars, rightmost long entry) drops total <= 512,
        // preserving `short_tail=ok` to the right!
        let req4 = sagada::test_req_new(sagada::METHOD_GET, "/users/4", "");
        sagada::test_req_header(req4, "traceparent", "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01");
        sagada::test_req_header(req4, "tracestate", w3c_ts[..]);
        sagada::w3c_apply_before(req4.handle);
        var ts4: u8[>..] = [];
        assert(sagada::sagada_req_ext_get(req4.handle, "sagada.tracestate", ts4));
        assert(ts4.len <= 512);
        assert(bytes_contains(ts4[..], "a=1,long1="));
        assert(bytes_contains(ts4[..], ",mid="));
        assert(!bytes_contains(ts4[..], "long2="));
        assert(bytes_contains(ts4[..], ",short_tail=ok"));
        sagada::request_destroy(req4);
    }

    print("test_observability: PASS (Prometheus /metrics + baguio PollHistogram + W3C traceparent/tracestate + JSON logs)\n");
}
