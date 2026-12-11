// Test Suite 1: HTTP/1.1 Parser, Chunked Decoder, Extractors (Query, Form,
// Cookie, Multipart, URL/Base64), and Response Wire Serializer.
import std;
import baguio from "../../baguio";
import sagada from "..";

const R_OVF_FORM: i64     = 1;
const R_OVF_QUERY: i64    = 2;
const R_OVF_MP: i64       = 3;
const R_OVF_AUTH_MP: i64  = 4;
const R_OVF_RAW: i64      = 5;
const R_OVF_FALLBACK: i64 = 6;
const R_OVF_MNA: i64      = 7;
const MW_OVF_AUTH: i64    = 10;
const MW_OVF_AFTER: i64   = 11;

fn ovf_mw(ctx: sagada::Context, mw_id: i64, phase: i64, res: sagada::Response) -> sagada::Response {
    if mw_id == MW_OVF_AUTH && phase == sagada::MW_BEFORE {
        let _ = sagada::state_incr(ctx.state, "mw_ran", 1);
        let tok, ok = sagada::bearer_token(ctx);
        if !ok || tok[..] != "ok" {
            return sagada::unauthorized("need auth");
        }
        return sagada::mw_continue();
    }
    if mw_id == MW_OVF_AFTER && phase == sagada::MW_AFTER {
        let _, _ = sagada::query_param(ctx, "late");
        return res;
    }
    return res;
}

fn ovf_dispatch(ctx: sagada::Context) -> sagada::Response {
    let _ = sagada::state_incr(ctx.state, "handler_ran", 1);
    match sagada::handler_id(ctx) {
        R_OVF_FORM => {
            let v, ok = sagada::form_param(ctx, "late");
            if ok { return sagada::text(v[..]); }
            return sagada::text("missing");
        },
        R_OVF_QUERY => {
            let v, ok = sagada::query_param(ctx, "late");
            if ok { return sagada::text(v[..]); }
            return sagada::text("missing");
        },
        R_OVF_MP => {
            return sagada::text(str(sagada::multipart_count(ctx)));
        },
        R_OVF_AUTH_MP => sagada::text(str(sagada::multipart_count(ctx))),
        R_OVF_RAW => {
            let _, fok = sagada::form_param(ctx, "late");
            assert(!fok);
            return sagada::text(str("raw:", sagada::body_len(ctx)));
        },
        R_OVF_FALLBACK => {
            let _ = sagada::state_incr(ctx.state, "fb_ran", 1);
            let _, _ = sagada::form_param(ctx, "late");
            return sagada::not_found("custom fallback");
        },
        R_OVF_MNA => {
            let _ = sagada::state_incr(ctx.state, "mna_ran", 1);
            let _, _ = sagada::form_param(ctx, "late");
            return sagada::text(sagada::STATUS_METHOD_NOT_ALLOWED, "custom 405");
        },
        _ => sagada::not_found("nope"),
    }
}

fn main() {
    // 1. Request line + headers + keep-alive + Content-Length
    {
        let req = sagada::request_new();
        let raw = str("POST /api/items/42?tag=go%20fast&tag=async&q=hello+world HTTP/1.1\r\n",
                  "Host: localhost:3000\r\n",
                  "Content-Type: application/x-www-form-urlencoded\r\n",
                  "Content-Length: 23\r\n",
                  "Cookie: session=abc123; theme=\"dark\"\r\n",
                  "X-Multi: one\r\n",
                  "x-multi: two\r\n",
                  "Expect: 100-continue\r\n",
                  "\r\n");
        let consumed = sagada::sagada_req_parse_head(req.handle, raw[..], 100, 65536, 8192);
        assert(consumed == raw.len);
        assert(sagada::sagada_req_method(req.handle) == sagada::METHOD_POST);
        assert(sagada::sagada_req_http_minor(req.handle) == 1);
        assert(sagada::sagada_req_keep_alive(req.handle));
        assert(sagada::sagada_req_expect_continue(req.handle));
        assert(sagada::sagada_req_content_length(req.handle) == 23);

        let body_rc = sagada::sagada_req_append_body(req.handle, "user=alice&age=30&ok=1!", 1024);
        assert(body_rc == 23);

        let ctx = sagada::Context {
            req: req,
            router: sagada::Router { .. },
            state: sagada::StateStore { .. },
            metrics: sagada::ServerMetrics { .. },
            crt: baguio::CoroRuntime { .. },
            stream: baguio::IoReg { .. },
            reader: baguio::BufReader { io: baguio::IoReg { .. }, handle: 0 },
            writer: baguio::BufWriter { io: baguio::IoReg { .. }, handle: 0 },
            cancel: baguio::CancellationToken { .. },
            ..
        };

        let p = sagada::path(ctx);
        assert(p[..] == "/api/items/42");
        let q, qok = sagada::query_param(ctx, "q");
        assert(qok && q[..] == "hello world");
        assert(sagada::query_param_count(ctx, "tag") == 2);
        let t0, t0ok = sagada::query_param_at(ctx, "tag", 0);
        let t1, t1ok = sagada::query_param_at(ctx, "tag", 1);
        assert(t0ok && t0[..] == "go fast");
        assert(t1ok && t1[..] == "async");

        let host, hok = sagada::header(ctx, "host");
        assert(hok && host[..] == "localhost:3000");

        let sess, sok = sagada::cookie(ctx, "session");
        let theme, thok = sagada::cookie(ctx, "theme");
        assert(sok && sess[..] == "abc123");
        assert(thok && theme[..] == "dark");

        let user, uok = sagada::form_param(ctx, "user");
        let age, aok = sagada::form_param_i64(ctx, "age");
        assert(uok && user[..] == "alice");
        assert(aok && age == 30);

        sagada::request_destroy(req);
    }

    // 2. Chunked Transfer-Encoding incremental decoding (split across feeds)
    {
        let req = sagada::request_new();
        let head = "POST /upload HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n";
        assert(sagada::sagada_req_parse_head(req.handle, head, 100, 65536, 8192) == head.len);
        assert(sagada::sagada_req_is_chunked(req.handle));

        var c1: i64 = 0;
        let rc1 = sagada::sagada_req_feed_chunked(req.handle, "5\r\nHello", 1024, c1);
        assert(rc1 == 0 && c1 == 8);
        var c2: i64 = 0;
        let rc2 = sagada::sagada_req_feed_chunked(req.handle, "\r\n7;ext=1\r\n Sagada\r\n0\r\nX-Trailer: ok\r\n\r\n", 1024, c2);
        assert(rc2 == 1);

        var body: u8[>..] = [];
        sagada::sagada_req_body(req.handle, body);
        assert(body[..] == "Hello Sagada");

        // Verify chunked body limit returns -413
        sagada::sagada_req_reset(req.handle);
        assert(sagada::sagada_req_parse_head(req.handle, head, 100, 65536, 8192) == head.len);
        var c3: i64 = 0;
        let rc3 = sagada::sagada_req_feed_chunked(req.handle, "a\r\n0123456789\r\n0\r\n\r\n", 4, c3);
        assert(rc3 == -413);

        sagada::request_destroy(req);
    }

    // 3. Protocol error codes (400 malformed, 414 URI too long, 431 headers too large)
    {
        let req = sagada::request_new();
        assert(sagada::sagada_req_parse_head(req.handle, "BOGUS / HTTP/1.1\r\n\r\n", 100, 65536, 8192) == -400);
        assert(sagada::sagada_req_parse_head(req.handle, "GET /abcdef HTTP/1.1\r\n\r\n", 100, 65536, 4) == -414);
        assert(sagada::sagada_req_parse_head(req.handle, "GET / HTTP/1.1\r\nA: 1\r\nB: 2\r\n\r\n", 1, 65536, 8192) == -431);
        sagada::request_destroy(req);
    }

    // 4. Multipart form-data parsing
    {
        let body = str("--bnd123\r\n",
                   "Content-Disposition: form-data; name=\"title\"\r\n\r\n",
                   "Sagada Report\r\n",
                   "--bnd123\r\n",
                   "Content-Disposition: form-data; name=\"file\"; filename=\"hello.txt\"\r\n",
                   "Content-Type: text/plain\r\n\r\n",
                   "File contents here!\r\n",
                   "--bnd123--\r\n");
        let req = sagada::test_req_new(sagada::METHOD_POST, "/upload", body[..]);
        sagada::test_req_header(req, "Content-Type", "multipart/form-data; boundary=bnd123");
        let ctx = sagada::Context {
            req: req,
            router: sagada::Router { .. },
            state: sagada::StateStore { .. },
            metrics: sagada::ServerMetrics { .. },
            crt: baguio::CoroRuntime { .. },
            stream: baguio::IoReg { .. },
            reader: baguio::BufReader { io: baguio::IoReg { .. }, handle: 0 },
            writer: baguio::BufWriter { io: baguio::IoReg { .. }, handle: 0 },
            cancel: baguio::CancellationToken { .. },
            ..
        };
        assert(sagada::multipart_count(ctx) == 2);
        let n0, ok0 = sagada::multipart_name(ctx, 0);
        let d0, dok0 = sagada::multipart_data(ctx, 0);
        assert(ok0 && n0[..] == "title");
        assert(dok0 && d0[..] == "Sagada Report");

        let n1, ok1 = sagada::multipart_name(ctx, 1);
        let fn1, fok1 = sagada::multipart_filename(ctx, 1);
        let ct1, cok1 = sagada::multipart_content_type(ctx, 1);
        let d1, dok1 = sagada::multipart_data(ctx, 1);
        assert(ok1 && n1[..] == "file");
        assert(fok1 && fn1[..] == "hello.txt");
        assert(cok1 && ct1[..] == "text/plain");
        assert(dok1 && d1[..] == "File contents here!");
        sagada::request_destroy(req);
    }

    // 5. URL encode/decode, Base64, Response serializer (including HEAD stripping)
    {
        let enc = sagada::url_encode("a b/c?d=1");
        let dec = sagada::url_decode(enc[..]);
        assert(dec[..] == "a b/c?d=1");

        let b64 = sagada::base64_encode("alice:s3cr3t");
        assert(b64[..] == "YWxpY2U6czNjcjN0");
        let raw_b64, ok = sagada::base64_decode(b64[..]);
        assert(ok && raw_b64[..] == "alice:s3cr3t");

        var r = sagada::text("pong");
        r = sagada::with_header(r, "X-Test", "ok");
        var wire: u8[>..] = [];
        sagada::sagada_resp_serialize(r.handle, true, wire);
        assert(wire[..] == "HTTP/1.1 200 OK\r\nContent-Type: text/plain; charset=utf-8\r\nX-Test: ok\r\nContent-Length: 4\r\nConnection: keep-alive\r\n\r\npong");

        // HEAD mode keeps Content-Length: 4 but omits body!
        sagada::sagada_resp_set_head_only(r.handle, true);
        var wire_head: u8[>..] = [];
        sagada::sagada_resp_serialize(r.handle, false, wire_head);
        assert(wire_head[..] == "HTTP/1.1 200 OK\r\nContent-Type: text/plain; charset=utf-8\r\nX-Test: ok\r\nContent-Length: 4\r\nConnection: close\r\n\r\n");
        sagada::response_destroy(r);
    }

    // 6. Byte-by-byte chunked multipart stress test
    {
        let req = sagada::request_new();
        let head = str("POST /api/upload?tag=a%20b&tag=c HTTP/1.1\r\n",
                       "Host: localhost\r\n",
                       "Transfer-Encoding: chunked\r\n",
                       "Content-Type: multipart/form-data; boundary=----B\r\n\r\n");
        assert(sagada::sagada_req_parse_head(req.handle, head[..], 100, 65536, 8192) == head.len);
        let chunked = str("35\r\n",
                          "------B\r\nContent-Disposition: form-data; name=\"a\"\r\n\r\n",
                          "\r\n12\r\n",
                          "HELLO\r\n------B--\r\n",
                          "\r\n0\r\n\r\n");
        var rc: i64 = 0;
        for idx in chunked.len {
            var c: i64 = 0;
            rc = sagada::sagada_req_feed_chunked(req.handle, chunked[idx..idx + 1], 1024 * 1024, c);
            assert(rc >= 0 && c == 1);
        }
        assert(rc == 1);
        let ctx = sagada::Context {
            req: req,
            router: sagada::Router { .. },
            state: sagada::StateStore { .. },
            metrics: sagada::ServerMetrics { .. },
            crt: baguio::CoroRuntime { .. },
            stream: baguio::IoReg { .. },
            reader: baguio::BufReader { io: baguio::IoReg { .. }, handle: 0 },
            writer: baguio::BufWriter { io: baguio::IoReg { .. }, handle: 0 },
            cancel: baguio::CancellationToken { .. },
            ..
        };
        assert(sagada::multipart_count(ctx) == 1);
        let d0, dok = sagada::multipart_data(ctx, 0);
        assert(dok && d0[..] == "HELLO");
        sagada::request_destroy(req);
    }


    // 7. HTTP/1.1 request smuggling hardening (CL+TE, invalid TE, signed CL, bare LF)
    {
        let req = sagada::request_new();
        // Content-Length + Transfer-Encoding together -> 400
        assert(sagada::sagada_req_parse_head(req.handle,
            "POST / HTTP/1.1\r\nHost: a\r\nContent-Length: 5\r\nTransfer-Encoding: chunked\r\n\r\n",
            100, 65536, 8192) == -400);
        // Transfer-Encoding: gzip (non-chunked) -> 400
        assert(sagada::sagada_req_parse_head(req.handle,
            "POST / HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: gzip\r\n\r\n",
            100, 65536, 8192) == -400);
        // Transfer-Encoding: chunked, gzip -> 400
        assert(sagada::sagada_req_parse_head(req.handle,
            "POST / HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: chunked, gzip\r\n\r\n",
            100, 65536, 8192) == -400);
        // Duplicate Transfer-Encoding: chunked -> 400
        assert(sagada::sagada_req_parse_head(req.handle,
            "POST / HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: chunked\r\nTransfer-Encoding: chunked\r\n\r\n",
            100, 65536, 8192) == -400);
        // Content-Length with leading + or - or junk -> 400
        assert(sagada::sagada_req_parse_head(req.handle,
            "POST / HTTP/1.1\r\nHost: a\r\nContent-Length: +5\r\n\r\n",
            100, 65536, 8192) == -400);
        assert(sagada::sagada_req_parse_head(req.handle,
            "POST / HTTP/1.1\r\nHost: a\r\nContent-Length: -1\r\n\r\n",
            100, 65536, 8192) == -400);
        assert(sagada::sagada_req_parse_head(req.handle,
            "POST / HTTP/1.1\r\nHost: a\r\nContent-Length: 5x\r\n\r\n",
            100, 65536, 8192) == -400);
        // Bare-LF request line & bare-LF header line -> 400
        assert(sagada::sagada_req_parse_head(req.handle,
            "GET / HTTP/1.1\nHost: a\r\n\r\n",
            100, 65536, 8192) == -400);
        assert(sagada::sagada_req_parse_head(req.handle,
            "GET / HTTP/1.1\r\nHost: a\n\r\n",
            100, 65536, 8192) == -400);
        // Bare-LF in feed_head_line -> -400
        sagada::sagada_req_reset(req.handle);
        assert(sagada::sagada_req_feed_head_line(req.handle, "GET / HTTP/1.1\n", 100, 65536, 8192) == -400);

        // Bare-LF in chunked framing -> -400
        sagada::sagada_req_reset(req.handle);
        let chead = "POST /c HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n";
        assert(sagada::sagada_req_parse_head(req.handle, chead, 100, 65536, 8192) == chead.len);
        var cc: i64 = 0;
        assert(sagada::sagada_req_feed_chunked(req.handle, "5\nhello\r\n0\r\n\r\n", 1024, cc) == -400);

        // Chunk-size near INT64_MAX overflow check -> -413 (no signed addition overflow!)
        sagada::sagada_req_reset(req.handle);
        assert(sagada::sagada_req_parse_head(req.handle, chead, 100, 65536, 8192) == chead.len);
        assert(sagada::sagada_req_append_body(req.handle, "abcd", 1024) == 4);
        assert(sagada::sagada_req_feed_chunked(req.handle, "7fffffffffffffff\r\n", 1024, cc) == -413);

        sagada::request_destroy(req);
    }

    // 8. Parse-once multipart/form/query cache consistency & reset invalidation
    {
        var mp: u8[>..] = [];
        for i in 200 {
            mp.append("--b\r\nContent-Disposition: form-data; name=\"p");
            format(mp, i);
            mp.append("\"\r\n\r\nval");
            format(mp, i);
            mp.append("\r\n");
        }
        mp.append("--b--\r\n");
        let req = sagada::test_req_new(sagada::METHOD_POST, "/mp?k=v1&k=v2", mp[..]);
        sagada::test_req_header(req, "Content-Type", "multipart/form-data; boundary=b");
        let ctx = sagada::Context {
            req: req,
            router: sagada::Router { .. },
            state: sagada::StateStore { .. },
            metrics: sagada::ServerMetrics { .. },
            crt: baguio::CoroRuntime { .. },
            stream: baguio::IoReg { .. },
            reader: baguio::BufReader { io: baguio::IoReg { .. }, handle: 0 },
            writer: baguio::BufWriter { io: baguio::IoReg { .. }, handle: 0 },
            cancel: baguio::CancellationToken { .. },
            ..
        };
        assert(sagada::multipart_count(ctx) == 200);
        for i in 200 {
            let nm, nok = sagada::multipart_name(ctx, i);
            let dt, dok = sagada::multipart_data(ctx, i);
            assert(nok && dok);
            if i == 0   { assert(nm[..] == "p0" && dt[..] == "val0"); }
            if i == 199 { assert(nm[..] == "p199" && dt[..] == "val199"); }
        }
        let qv, qok = sagada::query_param(ctx, "k");
        assert(qok && qv[..] == "v1" && sagada::query_param_count(ctx, "k") == 2);

        // Reset invalidates cached query/form/multipart entries
        sagada::sagada_req_reset(req.handle);
        sagada::sagada_req_init_direct(req.handle, sagada::METHOD_POST, "/mp?k=fresh", "a=1&b=2");
        let qv2, qok2 = sagada::query_param(ctx, "k");
        assert(qok2 && qv2[..] == "fresh" && sagada::query_param_count(ctx, "k") == 1);
        // Without form Content-Type, form_param does not parse arbitrary bodies
        let _, fok_noct = sagada::form_param(ctx, "b");
        assert(!fok_noct);
        // Adding Content-Type invalidates form cache and parses URL-encoded form
        sagada::test_req_header(req, "Content-Type", "application/x-www-form-urlencoded");
        let fv, fok = sagada::form_param(ctx, "b");
        assert(fok && fv[..] == "2");
        assert(sagada::multipart_count(ctx) == 0);
        sagada::request_destroy(req);
    }

    // 11. RFC 9112 §7.1.1 chunk extensions, trailer count/syntax cap, and HTTP/1.0 chunked keep-alive
    {
        // Valid chunk extensions (token + quoted-string with escape)
        let req_ok = sagada::sagada_req_create();
        var consumed: i64 = 0;
        let rc_ok = sagada::sagada_req_feed_chunked(
            req_ok, "5;ext=1;q=\"a\\\"b\"\r\nhello\r\n0\r\nX-Checksum: abc\r\n\r\n", 1024, consumed);
        assert(rc_ok == 1);
        var b_ok: u8[>..] = [];
        sagada::sagada_req_body(req_ok, b_ok);
        assert(b_ok[..] == "hello");
        sagada::sagada_req_destroy(req_ok);

        // Invalid chunk extension with CTL byte (5;\x01junk) -> -400
        let req_ctl = sagada::sagada_req_create();
        var bad_ext: u8[>..] = [];
        bad_ext.append("5;");
        bad_ext.push(1);
        bad_ext.append("junk\r\nhello\r\n0\r\n\r\n");
        let rc_ctl = sagada::sagada_req_feed_chunked(req_ctl, bad_ext[..], 1024, consumed);
        assert(rc_ctl == -400);
        sagada::sagada_req_destroy(req_ctl);

        // Invalid chunk extension (unterminated quote / stray space) -> -400
        let req_q = sagada::sagada_req_create();
        assert(sagada::sagada_req_feed_chunked(req_q, "5;k=\"unterm\r\nhello\r\n0\r\n\r\n", 1024, consumed) == -400);
        sagada::sagada_req_destroy(req_q);
        let req_sp = sagada::sagada_req_create();
        assert(sagada::sagada_req_feed_chunked(req_sp, "5;bad ext\r\nhello\r\n0\r\n\r\n", 1024, consumed) == -400);
        sagada::sagada_req_destroy(req_sp);

        // Malformed trailer line (no ':') -> -400
        let req_mtr = sagada::sagada_req_create();
        assert(sagada::sagada_req_feed_chunked(req_mtr, "0\r\nNotAHeader\r\n\r\n", 1024, consumed) == -400);
        sagada::sagada_req_destroy(req_mtr);

        // Excessive trailer lines (>100) -> -431
        let req_tr = sagada::sagada_req_create();
        var many_tr: u8[>..] = [];
        many_tr.append("0\r\n");
        for i in 120 {
            many_tr.append("X-Tr: v\r\n");
        }
        many_tr.append("\r\n");
        assert(sagada::sagada_req_feed_chunked(req_tr, many_tr[..], 1024, consumed) == -431);
        sagada::sagada_req_destroy(req_tr);

        // HTTP/1.0 with Transfer-Encoding: chunked + Connection: keep-alive -> keep_alive == false
        let req_h10 = sagada::sagada_req_create();
        let h10 = "POST /up HTTP/1.0\r\nHost: localhost\r\nConnection: keep-alive\r\nTransfer-Encoding: chunked\r\n\r\n";
        assert(sagada::sagada_req_parse_head(req_h10, h10, 64, 8192, 4096) > 0);
        assert(sagada::sagada_req_is_chunked(req_h10));
        assert(!sagada::sagada_req_keep_alive(req_h10));
        sagada::sagada_req_destroy(req_h10);
    }

    // 12. Compact single-arena form cache stress + multipart cache invalidation on late header
    {
        // >65,536 form pairs must NOT silently drop late parameters: fail closed + HTTP 413
        var big_form: u8[>..] = [];
        big_form.append("first=ok");
        for _ in 70000 {
            big_form.append("&a");
        }
        big_form.append("&late=yes");
        let req_f = sagada::test_req_new(sagada::METHOD_POST, "/form", big_form[..]);
        sagada::test_req_header(req_f, "Content-Type", "application/x-www-form-urlencoded");
        let ctx_f = sagada::Context {
            req: req_f,
            router: sagada::Router { .. },
            state: sagada::StateStore { .. },
            metrics: sagada::ServerMetrics { .. },
            crt: baguio::CoroRuntime { .. },
            stream: baguio::IoReg { .. },
            reader: baguio::BufReader { io: baguio::IoReg { .. }, handle: 0 },
            writer: baguio::BufWriter { io: baguio::IoReg { .. }, handle: 0 },
            cancel: baguio::CancellationToken { .. },
            ..
        };
        let _, fok = sagada::form_param(ctx_f, "first");
        assert(!fok);
        let _, lok = sagada::form_param(ctx_f, "late");
        assert(!lok);
        assert(sagada::form_overflow(ctx_f));
        assert(sagada::extract_form_check(ctx_f) == sagada::STATUS_PAYLOAD_TOO_LARGE);
        sagada::request_destroy(req_f);

        // Through full HTTP router dispatch: >65,536 query/form/multipart entries are rejected
        // with HTTP 413 BEFORE custom MW_BEFORE middleware and BEFORE any matched handler
        // (including fallback() and method_not_allowed()) runs!
        let ovf_st = sagada::state_new();
        sagada::state_set_i64(ovf_st, "handler_ran", 0);
        sagada::state_set_i64(ovf_st, "mw_ran", 0);
        sagada::state_set_i64(ovf_st, "fb_ran", 0);
        sagada::state_set_i64(ovf_st, "mna_ran", 0);
        let app_ovf = sagada::router_new();
        sagada::with_state(app_ovf, ovf_st);
        let _ = sagada::post(app_ovf, "/form", R_OVF_FORM);
        let _ = sagada::get(app_ovf, "/query", R_OVF_QUERY);
        let _ = sagada::post(app_ovf, "/mp", R_OVF_MP);
        let r_auth_mp = sagada::post(app_ovf, "/auth_mp", R_OVF_AUTH_MP);
        sagada::route_layer_middleware(app_ovf, r_auth_mp, MW_OVF_AUTH);
        let _ = sagada::post(app_ovf, "/raw", R_OVF_RAW);

        // 12a. Form overflow (`application/x-www-form-urlencoded`): 413 before handler runs
        let req_f_ct = sagada::test_req_new(sagada::METHOD_POST, "/form", big_form[..]);
        sagada::test_req_header(req_f_ct, "Content-Type", "application/x-www-form-urlencoded; charset=utf-8");
        let r_ovf_f = sagada::oneshot_req(app_ovf, req_f_ct, ovf_dispatch, ovf_mw);
        assert(sagada::resp_status(r_ovf_f) == 413);
        sagada::request_destroy(req_f_ct);
        sagada::response_destroy(r_ovf_f);

        // 12b. Query overflow: query_count stays >= 0 (0), checked APIs report ok==false, router returns 413 pre-handler
        var big_q: u8[>..] = [];
        big_q.append("/query?");
        for _ in 65536 {
            big_q.append("a&");
        }
        big_q.append("late=yes");
        let req_q = sagada::test_req_new(sagada::METHOD_GET, big_q[..], "");
        let ctx_q = sagada::Context {
            req: req_q,
            router: sagada::Router { .. },
            state: sagada::StateStore { .. },
            metrics: sagada::ServerMetrics { .. },
            crt: baguio::CoroRuntime { .. },
            stream: baguio::IoReg { .. },
            reader: baguio::BufReader { io: baguio::IoReg { .. }, handle: 0 },
            writer: baguio::BufWriter { io: baguio::IoReg { .. }, handle: 0 },
            cancel: baguio::CancellationToken { .. },
            ..
        };
        assert(sagada::query_count(ctx_q) == 0);
        let qn, qnok = sagada::query_count_checked(ctx_q);
        assert(!qnok && qn == 0);
        let qk, qkok = sagada::query_param_count_checked(ctx_q, "a");
        assert(!qkok && qk == 0);
        assert(sagada::query_overflow(ctx_q));
        assert(sagada::extract_query_check(ctx_q) == sagada::STATUS_PAYLOAD_TOO_LARGE);
        sagada::request_destroy(req_q);

        let r_ovf_q = sagada::test_request(app_ovf, sagada::METHOD_GET, big_q[..], "", ovf_dispatch, ovf_mw);
        assert(sagada::resp_status(r_ovf_q) == 413);
        sagada::response_destroy(r_ovf_q);

        // 12c. Multipart overflow (>65,536 parts): rejected with 413 pre-handler
        var big_mp: u8[>..] = [];
        for _ in 65537 {
            big_mp.append("--B\n\n\n\n");
        }
        big_mp.append("--B--\n");
        let req_mp_ovf = sagada::test_req_new(sagada::METHOD_POST, "/mp", big_mp[..]);
        sagada::test_req_header(req_mp_ovf, "Content-Type", "multipart/form-data; foo=\"x; boundary=fake\"; boundary=\"B\"");
        let r_ovf_mp = sagada::oneshot_req(app_ovf, req_mp_ovf, ovf_dispatch, ovf_mw);
        assert(sagada::resp_status(r_ovf_mp) == 413);
        sagada::request_destroy(req_mp_ovf);
        sagada::response_destroy(r_ovf_mp);

        // 12d. Custom MW_BEFORE middleware (auth/CSRF) does NOT run against empty parameters on
        //      an overflowing request: rejected with 413 before MW_BEFORE executes!
        let req_auth_mp = sagada::test_req_new(sagada::METHOD_POST, "/auth_mp", big_mp[..]);
        sagada::test_req_header(req_auth_mp, "Content-Type", "multipart/form-data; boundary=B");
        let r_auth_ovf = sagada::oneshot_req(app_ovf, req_auth_mp, ovf_dispatch, ovf_mw);
        assert(sagada::resp_status(r_auth_ovf) == 413);
        sagada::request_destroy(req_auth_mp);
        sagada::response_destroy(r_auth_ovf);
        let mw_ran_ovf, mw_ok0 = sagada::state_get_i64(ovf_st, "mw_ran");
        assert(mw_ok0 && mw_ran_ovf == 0);

        // Normal (non-overflowing) unauthenticated request still runs auth middleware -> 401
        let req_auth_ok = sagada::test_req_new(sagada::METHOD_POST, "/auth_mp", "--B\n\nbody\n--B--\n");
        sagada::test_req_header(req_auth_ok, "Content-Type", "multipart/form-data; boundary=B");
        let r_401 = sagada::oneshot_req(app_ovf, req_auth_ok, ovf_dispatch, ovf_mw);
        assert(sagada::resp_status(r_401) == 401);
        sagada::request_destroy(req_auth_ok);
        sagada::response_destroy(r_401);
        let mw_ran_ok, mw_ok1 = sagada::state_get_i64(ovf_st, "mw_ran");
        assert(mw_ok1 && mw_ran_ok == 1);

        // 12e. Unmatched routes (without fallback/MNA handlers) return 404/405 without scanning
        let req_404 = sagada::test_req_new(sagada::METHOD_POST, "/does-not-exist", big_form[..]);
        sagada::test_req_header(req_404, "Content-Type", "application/x-www-form-urlencoded");
        let r_404 = sagada::oneshot_req(app_ovf, req_404, ovf_dispatch, ovf_mw);
        assert(sagada::resp_status(r_404) == 404);
        sagada::request_destroy(req_404);
        sagada::response_destroy(r_404);

        let req_405 = sagada::test_req_new(sagada::METHOD_DELETE, "/form", big_form[..]);
        sagada::test_req_header(req_405, "Content-Type", "application/x-www-form-urlencoded");
        let r_405 = sagada::oneshot_req(app_ovf, req_405, ovf_dispatch, ovf_mw);
        assert(sagada::resp_status(r_405) == 405);
        sagada::request_destroy(req_405);
        sagada::response_destroy(r_405);

        // 12e2. Custom fallback() and method_not_allowed() handlers (which match with route_id == 0)
        //       ARE protected by the pre-handler cap check -> 413 before handler executes!
        let app_fb = sagada::router_new();
        sagada::with_state(app_fb, ovf_st);
        let _ = sagada::post(app_fb, "/only_post", R_OVF_FORM);
        sagada::fallback(app_fb, R_OVF_FALLBACK);
        sagada::method_not_allowed(app_fb, R_OVF_MNA);
        let req_fb_ovf = sagada::test_req_new(sagada::METHOD_POST, "/unknown", big_form[..]);
        sagada::test_req_header(req_fb_ovf, "Content-Type", "application/x-www-form-urlencoded");
        let r_fb_ovf = sagada::oneshot_req(app_fb, req_fb_ovf, ovf_dispatch, ovf_mw);
        assert(sagada::resp_status(r_fb_ovf) == 413);
        sagada::request_destroy(req_fb_ovf);
        sagada::response_destroy(r_fb_ovf);

        let req_mna_ovf = sagada::test_req_new(sagada::METHOD_PUT, "/only_post", big_form[..]);
        sagada::test_req_header(req_mna_ovf, "Content-Type", "application/x-www-form-urlencoded");
        let r_mna_ovf = sagada::oneshot_req(app_fb, req_mna_ovf, ovf_dispatch, ovf_mw);
        assert(sagada::resp_status(r_mna_ovf) == 413);
        sagada::request_destroy(req_mna_ovf);
        sagada::response_destroy(r_mna_ovf);
        sagada::router_destroy(app_fb);

        // Verify NONE of the overflowed / unauthorized / unmatched / fallback / MNA requests ran any handler!
        let h_ran, h_ok = sagada::state_get_i64(ovf_st, "handler_ran");
        assert(h_ok && h_ran == 0);
        let fb_ran, fb_ok = sagada::state_get_i64(ovf_st, "fb_ran");
        assert(fb_ok && fb_ran == 0);
        let mna_ran, mna_ok = sagada::state_get_i64(ovf_st, "mna_ran");
        assert(mna_ok && mna_ran == 0);

        // 12f. Non-form / raw bodies (missing Content-Type, text/plain, application/json) are NOT
        //      false-rejected as 413 AND form_param refuses to parse them (zero bypass!).
        let r_raw_noct = sagada::test_request(app_ovf, sagada::METHOD_POST, "/raw", big_form[..], ovf_dispatch, ovf_mw);
        assert(sagada::resp_status(r_raw_noct) == 200);
        sagada::response_destroy(r_raw_noct);

        let req_raw_tp = sagada::test_req_new(sagada::METHOD_POST, "/raw", big_form[..]);
        sagada::test_req_header(req_raw_tp, "Content-Type", "text/plain");
        let r_raw_tp = sagada::oneshot_req(app_ovf, req_raw_tp, ovf_dispatch, ovf_mw);
        assert(sagada::resp_status(r_raw_tp) == 200);
        sagada::request_destroy(req_raw_tp);
        sagada::response_destroy(r_raw_tp);

        // 12g. Malformed multipart boundaries (`boundary=B junk`, `charset=utf-8 boundary=B`, >70B, `text/plain`)
        //      yield 0 parts identically in both pre-check and multipart_count (no parser mismatch!)
        let bad_mp_cts: const u8[:][4] = [
            "multipart/form-data; boundary=B junk",
            "multipart/form-data; charset=utf-8 boundary=B",
            "text/plain; boundary=B",
            "multipart/form-data; boundary=0123456789012345678901234567890123456789012345678901234567890123456789X",
        ];
        for ci in bad_mp_cts.len {
            let req_bm = sagada::test_req_new(sagada::METHOD_POST, "/mp", big_mp[..]);
            sagada::test_req_header(req_bm, "Content-Type", bad_mp_cts[ci]);
            let r_bm = sagada::oneshot_req(app_ovf, req_bm, ovf_dispatch, ovf_mw);
            assert(sagada::resp_status(r_bm) == 200 && sagada::resp_body(r_bm)[..] == "0");
            sagada::request_destroy(req_bm);
            sagada::response_destroy(r_bm);
        }

        // 12h. Exact 65,536 form pairs: 65,535 `a&` + `late=yes` -> 200 OK with "yes"
        var max_form: u8[>..] = [];
        for _ in 65535 {
            max_form.append("a&");
        }
        max_form.append("late=yes");
        let req_ok_f = sagada::test_req_new(sagada::METHOD_POST, "/form", max_form[..]);
        sagada::test_req_header(req_ok_f, "Content-Type", "application/x-www-form-urlencoded");
        let r_ok_f = sagada::oneshot_req(app_ovf, req_ok_f, ovf_dispatch, ovf_mw);
        assert(sagada::resp_status(r_ok_f) == 200 && sagada::resp_body(r_ok_f)[..] == "yes");
        sagada::request_destroy(req_ok_f);
        sagada::response_destroy(r_ok_f);

        sagada::router_destroy(app_ovf);
        sagada::state_destroy(ovf_st);

        // Multipart cache invalidated when Content-Type header is added later
        let mp_body = "--B\r\nContent-Disposition: form-data; name=\"k\"\r\n\r\nval\r\n--B--\r\n";
        let req_m = sagada::test_req_new(sagada::METHOD_POST, "/mp", mp_body);
        let ctx_m = sagada::Context {
            req: req_m,
            router: sagada::Router { .. },
            state: sagada::StateStore { .. },
            metrics: sagada::ServerMetrics { .. },
            crt: baguio::CoroRuntime { .. },
            stream: baguio::IoReg { .. },
            reader: baguio::BufReader { io: baguio::IoReg { .. }, handle: 0 },
            writer: baguio::BufWriter { io: baguio::IoReg { .. }, handle: 0 },
            cancel: baguio::CancellationToken { .. },
            ..
        };
        assert(sagada::multipart_count(ctx_m) == 0);
        sagada::test_req_header(req_m, "Content-Type", "multipart/form-data; boundary=B");
        assert(sagada::multipart_count(ctx_m) == 1);
        let pn, pnok = sagada::multipart_name(ctx_m, 0);
        let pd, pdok = sagada::multipart_data(ctx_m, 0);
        assert(pnok && pdok && pn[..] == "k" && pd[..] == "val");
        sagada::request_destroy(req_m);
    }

    print("test_http_parser: ALL PASSED!\n");
}
