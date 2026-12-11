// Test Suite 1: HTTP/1.1 Parser, Chunked Decoder, Extractors (Query, Form,
// Cookie, Multipart, URL/Base64), and Response Wire Serializer.
import std;
import baguio from "../../baguio";
import sagada from "..";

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
        let fv, fok = sagada::form_param(ctx, "b");
        assert(fok && fv[..] == "2");
        assert(sagada::multipart_count(ctx) == 0);
        sagada::request_destroy(req);
    }

    print("test_http_parser: ALL PASSED!\n");
}
