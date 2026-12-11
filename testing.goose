// sagada/testing.goose — In-memory Axum TestClient (`tower::ServiceExt::oneshot`)
// and non-blocking async HTTP/1.1 loopback client helpers for integration testing.
namespace sagada;

import std;
import baguio from "../baguio";
import .http;
import .state;
import .response;
import .router;
import .middleware;

// ============================================================================
// In-Memory Oneshot Request Dispatch (No TCP socket required!)
// ============================================================================

fn test_req_new(method: i64, target: const u8[:], body: const u8[:]) -> Request {
    let req = request_new();
    sagada_req_init_direct(req.handle, method, target, body);
    return req;
}

fn test_req_header(req: Request, key: const u8[:], val: const u8[:]) {
    sagada_req_add_header(req.handle, key, val);
}

fn oneshot_req<H, M>(router: Router, req: Request) -> Response {
    let ctx = Context {
        req: req,
        router: router,
        state: router_state(router),
        metrics: ServerMetrics { handle: 0 },
        handler_id: 0,
        route_id: 0,
        crt: baguio::CoroRuntime { handle: 0, num_workers: 0 },
        stream: baguio::IoReg { drv: 0, id: 0 },
        reader: baguio::BufReader { io: baguio::IoReg { drv: 0, id: 0 }, handle: 0 },
        writer: baguio::BufWriter { io: baguio::IoReg { drv: 0, id: 0 }, handle: 0 },
        cancel: baguio::CancellationToken { handle: 0 },
        h2_conn: 0,
        h2_stream_id: 0,
        h3_conn: 0,
        h3_stream_id: -1,
    };
    return dispatch_sync(ctx, H, M);
}

fn oneshot_req<H>(router: Router, req: Request) -> Response {
    return oneshot_req(router, req, H, no_middleware);
}

fn test_request<H, M>(router: Router, method: i64, target: const u8[:],
                      body: const u8[:]) -> Response {
    let req = test_req_new(method, target, body);
    let res = oneshot_req(router, req, H, M);
    request_destroy(req);
    return res;
}

fn test_request<H>(router: Router, method: i64, target: const u8[:],
                   body: const u8[:]) -> Response {
    return test_request(router, method, target, body, H, no_middleware);
}

fn test_get<H>(router: Router, target: const u8[:]) -> Response {
    return test_request(router, METHOD_GET, target, "", H, no_middleware);
}

fn test_get_mw<H, M>(router: Router, target: const u8[:]) -> Response {
    return test_request(router, METHOD_GET, target, "", H, M);
}

fn test_post<H>(router: Router, target: const u8[:], body: const u8[:]) -> Response {
    return test_request(router, METHOD_POST, target, body, H, no_middleware);
}

fn test_post_json<H>(router: Router, target: const u8[:], body: const u8[:]) -> Response {
    let req = test_req_new(METHOD_POST, target, body);
    test_req_header(req, "Content-Type", "application/json");
    let res = oneshot_req(router, req, H, no_middleware);
    request_destroy(req);
    return res;
}

// ============================================================================
// Non-Blocking HTTP/1.1 Loopback Client (for live server integration tests)
// Flat state machine safe across `coro fn` yield points.
// ============================================================================

const HTTP_CLIENT_ERROR: i64      = -1;
const HTTP_CLIENT_DONE: i64       = 0;
const HTTP_CLIENT_WAIT_WRITE: i64 = 1;
const HTTP_CLIENT_WAIT_READ: i64  = 2;

struct HttpClientOp {
    stream: baguio::IoReg,
    reader: baguio::BufReader,
    writer: baguio::BufWriter,
    resp: Response,
    phase: i64 = 0, // 0=flush, 1=status, 2=headers, 3=body, 4=done
    content_len: i64 = 0,
    has_cl: bool = false,
    body_rem: i64 = 0,
}

fn http_client_begin(stream: baguio::TcpStream, raw_req: const u8[:],
                     resp_out: Response) -> HttpClientOp {
    let reader = baguio::buf_reader_new(stream, 8192);
    let writer = baguio::buf_writer_new(stream, 8192);
    let _ = baguio::buf_writer_write(writer, raw_req);
    return HttpClientOp {
        stream: baguio::as_io(stream),
        reader: reader,
        writer: writer,
        resp: resp_out,
        phase: 0,
        content_len: 0,
        has_cl: false,
        body_rem: 0,
    };
}

fn http_client_try_step(op: HttpClientOp&) -> i64 {
    loop {
        if op.phase == 0 {
            let n = baguio::buf_writer_try_flush(op.writer);
            if n == baguio::IO_WOULD_BLOCK { return HTTP_CLIENT_WAIT_WRITE; }
            if n < 0 { return HTTP_CLIENT_ERROR; }
            op.phase = 1;
            continue;
        }
        if op.phase == 1 {
            var line: u8[>..] = [];
            let n = baguio::buf_reader_try_read_line(op.reader, line);
            if n == baguio::IO_WOULD_BLOCK { return HTTP_CLIENT_WAIT_READ; }
            if n < 12 { return HTTP_CLIENT_ERROR; }
            let code, ok = parse_i64(line[9..12]);
            if !ok { return HTTP_CLIENT_ERROR; }
            sagada_resp_set_status(op.resp.handle, code);
            op.phase = 2;
            continue;
        }
        if op.phase == 2 {
            var line: u8[>..] = [];
            let n = baguio::buf_reader_try_read_line(op.reader, line);
            if n == baguio::IO_WOULD_BLOCK { return HTTP_CLIENT_WAIT_READ; }
            if n <= 0 { return HTTP_CLIENT_ERROR; }
            if n == 1 || (n == 2 && line[0] == 13 && line[1] == 10) {
                op.body_rem = if op.has_cl && op.content_len > 0 { op.content_len } else { 0 };
                op.phase = if op.body_rem > 0 { 3 } else { 4 };
                continue;
            }
            var lend = line.len;
            if lend > 0 && line[lend - 1] == 10 { lend -= 1; }
            if lend > 0 && line[lend - 1] == 13 { lend -= 1; }
            var col: i64 = -1;
            for i in lend {
                if line[i] == ':' { col = i; break; }
            }
            if col > 0 {
                var vs = col + 1;
                while vs < lend && (line[vs] == ' ' || line[vs] == '\t') { vs += 1; }
                let k = line[0..col];
                let v = line[vs..lend];
                sagada_resp_append_header(op.resp.handle, k, v);
                if sagada_ascii_ieq(k, "content-length") {
                    let parsed, pok = parse_i64(v);
                    if pok { op.content_len = parsed; op.has_cl = true; }
                }
            }
            continue;
        }
        if op.phase == 3 {
            if op.body_rem <= 0 {
                op.phase = 4;
                return HTTP_CLIENT_DONE;
            }
            let take = if op.body_rem > 65536 { 65536 } else { op.body_rem };
            var chunk: u8[>..] = [];
            let n = baguio::buf_reader_try_read_exact(op.reader, take, chunk);
            if n == baguio::IO_WOULD_BLOCK { return HTTP_CLIENT_WAIT_READ; }
            if n <= 0 { return HTTP_CLIENT_ERROR; }
            sagada_resp_append_body(op.resp.handle, chunk[..]);
            op.body_rem -= n;
            continue;
        }
        return HTTP_CLIENT_DONE;
    }
}

fn http_client_wait(op: HttpClientOp, step_res: i64) -> baguio::Wait {
    if step_res == HTTP_CLIENT_WAIT_WRITE {
        return baguio::wait_writable(op.stream);
    }
    return baguio::wait_readable(op.stream);
}

fn http_client_destroy(op: HttpClientOp) {
    baguio::buf_reader_destroy(op.reader);
    baguio::buf_writer_destroy(op.writer);
}
