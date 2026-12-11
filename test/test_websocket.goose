// Test Suite 7: RFC 6455 WebSocket Upgrade, Handshake Test Vector, Masked Text/Binary
// Echo, Fragmented Continuation Frame Reassembly, Ping/Pong, and Close Handshake.
import std;
import baguio from "../../baguio";
import sagada from "..";

const R_WS: i64 = 1;

coro fn ws_dispatch(ctx: sagada::Context) -> sagada::Response
    yield baguio::Wait resume baguio::Event
{
    if sagada::handler_id(ctx) != R_WS {
        return sagada::not_found("not found");
    }
    let ws = sagada::ws_begin_upgrade(ctx);
    if !ws.ok {
        return sagada::bad_request("websocket upgrade required");
    }
    while !sagada::ws_try_flush(ws) {
        let ev = yield sagada::ws_wait_writable(ws);
        if ev == baguio::Event.Closed || ev == baguio::Event.Cancelled {
            sagada::ws_destroy(ws);
            return sagada::response_upgraded();
        }
    }

    loop {
        let ev = sagada::ws_try_next(ws);
        if ev.kind == sagada::WS_WOULD_BLOCK {
            let wev = yield sagada::ws_wait_readable(ws);
            if wev == baguio::Event.Closed || wev == baguio::Event.Cancelled { break; }
            continue;
        }
        if ev.kind == sagada::WS_EOF || ev.kind == sagada::WS_ERROR {
            break;
        }
        if ev.kind == sagada::WS_CLOSE {
            {
                let reason = sagada::ws_payload(ws);
                sagada::ws_queue_close(ws, ev.close_code, reason[..]);
            }
            while !sagada::ws_try_flush(ws) {
                let wev = yield sagada::ws_wait_writable(ws);
                if wev == baguio::Event.Closed || wev == baguio::Event.Cancelled { break; }
            }
            break;
        }
        if ev.kind == sagada::WS_PING {
            {
                let p = sagada::ws_payload(ws);
                sagada::ws_queue_pong(ws, p[..]);
            }
            while !sagada::ws_try_flush(ws) {
                let wev = yield sagada::ws_wait_writable(ws);
                if wev == baguio::Event.Closed || wev == baguio::Event.Cancelled { break; }
            }
            continue;
        }
        if ev.kind == sagada::WS_TEXT {
            {
                let msg = sagada::ws_payload(ws);
                sagada::ws_queue_text(ws, str("echo:", msg[..])[..]);
            }
            while !sagada::ws_try_flush(ws) {
                let wev = yield sagada::ws_wait_writable(ws);
                if wev == baguio::Event.Closed || wev == baguio::Event.Cancelled { break; }
            }
            continue;
        }
        if ev.kind == sagada::WS_BINARY {
            {
                let bin = sagada::ws_payload(ws);
                sagada::ws_queue_binary(ws, bin[..]);
            }
            while !sagada::ws_try_flush(ws) {
                let wev = yield sagada::ws_wait_writable(ws);
                if wev == baguio::Event.Closed || wev == baguio::Event.Cancelled { break; }
            }
            continue;
        }
    }
    sagada::ws_destroy(ws);
    return sagada::response_upgraded();
}

fn make_ws(ctx: sagada::Context) -> ws_dispatch {
    return ws_dispatch { ctx: ctx };
}

thread_fn ws_srv_worker(rt: baguio::CoroRuntime, wid: i64) {
    sagada::run_async_worker<ws_dispatch>(rt, wid, make_ws);
}

coro fn ws_client(crt: baguio::CoroRuntime, port: i64, done: baguio::UnboundedChannel) -> i64
    yield baguio::Wait resume baguio::Event
{
    let s, cst = baguio::tcp_connect(crt, "127.0.0.1", port);
    assert(baguio::is_valid(s));
    if cst == 0 {
        loop {
            let _ = yield baguio::wait_writable(s);
            let fst = baguio::tcp_finish_connect(s);
            if fst == 1 { break; }
        }
    }
    baguio::set_nodelay(s, true);

    let reader = baguio::buf_reader_new(s, 8192);
    let writer = baguio::buf_writer_new(s, 8192);

    // 1. Send RFC 6455 Upgrade handshake with standard test key
    let _ = baguio::buf_writer_write(writer,
        "GET /ws HTTP/1.1\r\nHost: localhost\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n");
    while baguio::buf_writer_try_flush(writer) == baguio::IO_WOULD_BLOCK {
        let _ = yield baguio::wait_writable(s);
    }

    // Verify 101 Switching Protocols + RFC 6455 Sec-WebSocket-Accept
    var got_101 = false;
    var got_accept = false;
    loop {
        var n: i64 = 0;
        var done_h = false;
        {
            var line: u8[>..] = [];
            n = baguio::buf_reader_try_read_line(reader, line);
            if n > 0 {
                if n == 2 && line[0] == 13 && line[1] == 10 { done_h = true; }
                else if line.len >= 12 && line[9] == '1' && line[10] == '0' && line[11] == '1' { got_101 = true; }
                else if line[..] == "Sec-WebSocket-Accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo=\r\n" { got_accept = true; }
            }
        }
        if n == baguio::IO_WOULD_BLOCK { let _ = yield baguio::wait_readable(s); continue; }
        assert(n > 0);
        if done_h { break; }
    }
    assert(got_101 && got_accept);

    // 2. Send: (a) Text frame, (b) Fragmented 2-part Text frame, (c) Ping, (d) Binary, (e) Close
    {
        let f1 = sagada::ws_encode_client_frame(sagada::WS_TEXT, "hello ws", true, 305419896);
        let f2a = sagada::ws_encode_client_frame(sagada::WS_TEXT, "frag-", false, 11111111);
        let f2b = sagada::ws_encode_client_frame(0, "complete", true, 22222222);
        let f3 = sagada::ws_encode_client_frame(sagada::WS_PING, "keepalive", true, 33333333);
        let f4 = sagada::ws_encode_client_frame(sagada::WS_BINARY, "BIN\x00DATA", true, 44444444);
        let f5 = sagada::ws_encode_client_close(1000, "normal", 55555555);
        let _ = baguio::buf_writer_write(writer, f1[..]);
        let _ = baguio::buf_writer_write(writer, f2a[..]);
        let _ = baguio::buf_writer_write(writer, f2b[..]);
        let _ = baguio::buf_writer_write(writer, f3[..]);
        let _ = baguio::buf_writer_write(writer, f4[..]);
        let _ = baguio::buf_writer_write(writer, f5[..]);
    }
    while baguio::buf_writer_try_flush(writer) == baguio::IO_WOULD_BLOCK {
        let _ = yield baguio::wait_writable(s);
    }

    // 3. Receive and verify all 5 server frames using sagada's WS decoder!
    let cws = sagada::WsConn {
        stream: baguio::as_io(s),
        reader: reader,
        writer: writer,
        decoder: sagada::sagada_ws_decoder_create_client(1048576),
        cancel: baguio::CancellationToken { .. },
        ok: true,
        closed: false,
    };

    var msg_idx: i64 = 0;
    while msg_idx < 5 {
        let e = sagada::ws_try_next(cws);
        if e.kind == sagada::WS_WOULD_BLOCK {
            let _ = yield sagada::ws_wait_readable(cws);
            continue;
        }
        if msg_idx == 0 {
            assert(e.kind == sagada::WS_TEXT);
            { assert(sagada::ws_payload(cws)[..] == "echo:hello ws"); }
        } else if msg_idx == 1 {
            assert(e.kind == sagada::WS_TEXT);
            { assert(sagada::ws_payload(cws)[..] == "echo:frag-complete"); }
        } else if msg_idx == 2 {
            assert(e.kind == sagada::WS_PONG);
            { assert(sagada::ws_payload(cws)[..] == "keepalive"); }
        } else if msg_idx == 3 {
            assert(e.kind == sagada::WS_BINARY);
            { assert(sagada::ws_payload(cws)[..] == "BIN\x00DATA"); }
        } else if msg_idx == 4 {
            assert(e.kind == sagada::WS_CLOSE && e.close_code == 1000);
            { assert(sagada::ws_payload(cws)[..] == "normal"); }
        }
        msg_idx += 1;
    }

    sagada::ws_destroy(cws);
    baguio::buf_reader_destroy(reader);
    baguio::buf_writer_destroy(writer);
    baguio::close(s);
    baguio::send_raw(done, 1);
    return 1;
}

fn step_wc(f: ws_client&, ev: baguio::Event) -> baguio::PollStep {
    return baguio::poll_coro(f, ev);
}

thread_fn wc_worker(rt: baguio::CoroRuntime, wid: i64) {
    baguio::coro_worker_loop<ws_client>(rt, wid, step_wc);
}

fn test_ws_decoder_byte_by_byte() {
    let dec = sagada::sagada_ws_decoder_create(1024 * 1024);
    var wire: u8[>..] = [];
    // Fragmented text frame with interleaved Ping + 16-bit payload length + Close
    sagada::sagada_ws_encode_frame(sagada::WS_TEXT, "hello ", false, true, 0x12345678, wire);
    sagada::sagada_ws_encode_frame(sagada::WS_PING, "mid", true, true, 0x55667788, wire);
    sagada::sagada_ws_encode_frame(0, "world!", true, true, 0x9ABCDEF0, wire);
    var medium: u8[>..] = [];
    var m: i64 = 0;
    while m < 200 { medium.push('x'); m += 1; }
    sagada::sagada_ws_encode_frame(sagada::WS_BINARY, medium[..], true, true, 0xCAFEBABE, wire);
    sagada::sagada_ws_encode_close(1000, "bye", true, 0x11223344, wire);

    var messages: i64 = 0;
    var i: i64 = 0;
    while i < wire.len {
        sagada::sagada_ws_decoder_feed(dec, wire[i..i + 1]);
        loop {
            var code: i64 = 0;
            var plen: i64 = 0;
            let kind = sagada::sagada_ws_decoder_poll(dec, code, plen);
            if kind == sagada::WS_WOULD_BLOCK { break; }
            assert(kind > 0);
            var out: u8[>..] = [];
            sagada::sagada_ws_decoder_payload(dec, out);
            if messages == 0 {
                assert(kind == sagada::WS_PING && out[..] == "mid");
            } else if messages == 1 {
                assert(kind == sagada::WS_TEXT && plen == 12 && out[..] == "hello world!");
            } else if messages == 2 {
                assert(kind == sagada::WS_BINARY && plen == 200 && out[..] == medium[..]);
            } else if messages == 3 {
                assert(kind == sagada::WS_CLOSE && code == 1000 && out[..] == "bye");
            }
            messages += 1;
        }
        i += 1;
    }
    assert(messages == 4);
    sagada::sagada_ws_decoder_destroy(dec);

    // Reject RSV bits and oversized messages
    let dec2 = sagada::sagada_ws_decoder_create(16);
    var bad_rsv: u8[2] = [0x91, 0x00];
    sagada::sagada_ws_decoder_feed(dec2, bad_rsv[..]);
    var c2: i64 = 0;
    var l2: i64 = 0;
    assert(sagada::sagada_ws_decoder_poll(dec2, c2, l2) == sagada::WS_ERROR);
    sagada::sagada_ws_decoder_destroy(dec2);

    let dec3 = sagada::sagada_ws_decoder_create(16);
    var big: u8[>..] = [];
    sagada::sagada_ws_encode_frame(sagada::WS_TEXT, "12345678901234567890", true, true, 0x11223344, big);
    sagada::sagada_ws_decoder_feed(dec3, big[..]);
    assert(sagada::sagada_ws_decoder_poll(dec3, c2, l2) == sagada::WS_ERROR);
    sagada::sagada_ws_decoder_destroy(dec3);
}


fn test_ws_protocol_hardening_and_linear_perf() {
    var code: i64 = 0;
    var plen: i64 = 0;

    // 1. Unmasked client frame rejected by server decoder, accepted by client decoder
    {
        let srv_dec = sagada::sagada_ws_decoder_create(1024);
        var unmasked: u8[>..] = [];
        sagada::sagada_ws_encode_frame(sagada::WS_TEXT, "hello", true, false, 0, unmasked);
        sagada::sagada_ws_decoder_feed(srv_dec, unmasked[..]);
        assert(sagada::sagada_ws_decoder_poll(srv_dec, code, plen) == sagada::WS_ERROR);
        sagada::sagada_ws_decoder_destroy(srv_dec);

        let cli_dec = sagada::sagada_ws_decoder_create_client(1024);
        sagada::sagada_ws_decoder_feed(cli_dec, unmasked[..]);
        assert(sagada::sagada_ws_decoder_poll(cli_dec, code, plen) == sagada::WS_TEXT && plen == 5);
        sagada::sagada_ws_decoder_destroy(cli_dec);
    }

    // 2. Oversized & fragmented control frames rejected IMMEDIATELY on header (before payload!)
    {
        let dec = sagada::sagada_ws_decoder_create(1024 * 1024);
        // FIN=1, PING (0x89), MASK=1, len=126 (0xFE) -> control frame > 125 bytes, NO payload sent!
        var hdr_big_ping: u8[2] = [0x89, 0xFE];
        sagada::sagada_ws_decoder_feed(dec, hdr_big_ping[..]);
        assert(sagada::sagada_ws_decoder_poll(dec, code, plen) == sagada::WS_ERROR);
        sagada::sagada_ws_decoder_destroy(dec);

        let dec2 = sagada::sagada_ws_decoder_create(1024);
        // FIN=0, PING (0x09), MASK=1, len=0 (0x80) -> fragmented control frame rejected immediately!
        var hdr_frag_ping: u8[2] = [0x09, 0x80];
        sagada::sagada_ws_decoder_feed(dec2, hdr_frag_ping[..]);
        assert(sagada::sagada_ws_decoder_poll(dec2, code, plen) == sagada::WS_ERROR);
        sagada::sagada_ws_decoder_destroy(dec2);

        // Oversized data frame rejected on header before payload arrives
        let dec3 = sagada::sagada_ws_decoder_create(100);
        // FIN=1, BINARY (0x82), MASK=1, len=126 (0xFE), ext16=500 (0x01 0xF4), mask=0..0
        var hdr_big_data: u8[8] = [0x82, 0xFE, 0x01, 0xF4, 0, 0, 0, 0];
        sagada::sagada_ws_decoder_feed(dec3, hdr_big_data[..]);
        assert(sagada::sagada_ws_decoder_poll(dec3, code, plen) == sagada::WS_ERROR);
        sagada::sagada_ws_decoder_destroy(dec3);
    }

    // 3. RFC 6455 close code validation
    {
        var bad_codes: i64[8] = [999, 1004, 1005, 1006, 1015, 2999, 5000, 1016];
        for i in bad_codes.len {
            let dec = sagada::sagada_ws_decoder_create(1024);
            var raw_c: u8[2] = [((bad_codes[i] >> 8) & 0xFF) as u8, (bad_codes[i] & 0xFF) as u8];
            var wire: u8[>..] = [];
            sagada::sagada_ws_encode_frame(sagada::WS_CLOSE, raw_c[..], true, true, 0x12345678, wire);
            sagada::sagada_ws_decoder_feed(dec, wire[..]);
            assert(sagada::sagada_ws_decoder_poll(dec, code, plen) == sagada::WS_ERROR && code == 1002);
            sagada::sagada_ws_decoder_destroy(dec);
        }
        // 1-byte close payload is invalid
        {
            let dec = sagada::sagada_ws_decoder_create(1024);
            var wire: u8[>..] = [];
            var one: u8[1] = [0x03];
            sagada::sagada_ws_encode_frame(sagada::WS_CLOSE, one[..], true, true, 0x12345678, wire);
            sagada::sagada_ws_decoder_feed(dec, wire[..]);
            assert(sagada::sagada_ws_decoder_poll(dec, code, plen) == sagada::WS_ERROR);
            sagada::sagada_ws_decoder_destroy(dec);
        }
        // Valid close codes (1000, 1001, 3000, 4999) and empty 0-byte close accepted
        var good_codes: i64[4] = [1000, 1001, 3000, 4999];
        for i in good_codes.len {
            let dec = sagada::sagada_ws_decoder_create(1024);
            var wire: u8[>..] = [];
            sagada::sagada_ws_encode_close(good_codes[i], "ok", true, 0x12345678, wire);
            sagada::sagada_ws_decoder_feed(dec, wire[..]);
            assert(sagada::sagada_ws_decoder_poll(dec, code, plen) == sagada::WS_CLOSE && code == good_codes[i]);
            sagada::sagada_ws_decoder_destroy(dec);
        }
        {
            let dec = sagada::sagada_ws_decoder_create(1024);
            var wire: u8[>..] = [];
            sagada::sagada_ws_encode_frame(sagada::WS_CLOSE, "", true, true, 0x12345678, wire);
            sagada::sagada_ws_decoder_feed(dec, wire[..]);
            assert(sagada::sagada_ws_decoder_poll(dec, code, plen) == sagada::WS_CLOSE && code == 1005);
            sagada::sagada_ws_decoder_destroy(dec);
        }
    }

    // 4. Strict RFC 3629 UTF-8 validation on TEXT frames & CLOSE reasons
    {
        // Invalid single byte 0xFF in text
        let dec1 = sagada::sagada_ws_decoder_create(1024);
        var bad1: u8[2] = [0x61, 0xFF];
        var w1: u8[>..] = [];
        sagada::sagada_ws_encode_frame(sagada::WS_TEXT, bad1[..], true, true, 0x11111111, w1);
        sagada::sagada_ws_decoder_feed(dec1, w1[..]);
        assert(sagada::sagada_ws_decoder_poll(dec1, code, plen) == sagada::WS_ERROR);
        sagada::sagada_ws_decoder_destroy(dec1);

        // Overlong UTF-8 0xC0 0xAF in text
        let dec2 = sagada::sagada_ws_decoder_create(1024);
        var bad2: u8[2] = [0xC0, 0xAF];
        var w2: u8[>..] = [];
        sagada::sagada_ws_encode_frame(sagada::WS_TEXT, bad2[..], true, true, 0x22222222, w2);
        sagada::sagada_ws_decoder_feed(dec2, w2[..]);
        assert(sagada::sagada_ws_decoder_poll(dec2, code, plen) == sagada::WS_ERROR);
        sagada::sagada_ws_decoder_destroy(dec2);

        // UTF-16 surrogate U+D800 (0xED 0xA0 0x80) in close reason -> 1007
        let dec3 = sagada::sagada_ws_decoder_create(1024);
        var bad3: u8[5] = [0x03, 0xE8, 0xED, 0xA0, 0x80];
        var w3: u8[>..] = [];
        sagada::sagada_ws_encode_frame(sagada::WS_CLOSE, bad3[..], true, true, 0x33333333, w3);
        sagada::sagada_ws_decoder_feed(dec3, w3[..]);
        assert(sagada::sagada_ws_decoder_poll(dec3, code, plen) == sagada::WS_ERROR && code == 1007);
        sagada::sagada_ws_decoder_destroy(dec3);

        // Valid multi-byte UTF-8 ("é" = 0xC3 0xA9) split across two text fragments -> valid!
        let dec4 = sagada::sagada_ws_decoder_create(1024);
        var f_a: u8[2] = ['h', 0xC3];
        var f_b: u8[2] = [0xA9, '!'];
        var w4: u8[>..] = [];
        sagada::sagada_ws_encode_frame(sagada::WS_TEXT, f_a[..], false, true, 0x44444444, w4);
        sagada::sagada_ws_encode_frame(0, f_b[..], true, true, 0x55555555, w4);
        sagada::sagada_ws_decoder_feed(dec4, w4[..]);
        assert(sagada::sagada_ws_decoder_poll(dec4, code, plen) == sagada::WS_TEXT && plen == 4);
        sagada::sagada_ws_decoder_destroy(dec4);
    }

    // 5. Linear-time incremental decode of a 2 MiB frame fed in 4 KiB chunks + 1,000 tiny frames
    {
        let total_sz: i64 = 2 * 1024 * 1024;
        var big_pay: u8[>..] = [];
        for i in total_sz { big_pay.push((i & 255) as u8); }
        var wire: u8[>..] = [];
        sagada::sagada_ws_encode_frame(sagada::WS_BINARY, big_pay[..], true, true, 0xDEADBEEF, wire);

        let dec = sagada::sagada_ws_decoder_create(4 * 1024 * 1024);
        let t0 = sagada::sagada_unix_time_ms();
        var pos: i64 = 0;
        var got = false;
        while pos < wire.len {
            var end = pos + 4096;
            if end > wire.len { end = wire.len; }
            sagada::sagada_ws_decoder_feed(dec, wire[pos..end]);
            let k = sagada::sagada_ws_decoder_poll(dec, code, plen);
            if end < wire.len {
                assert(k == sagada::WS_WOULD_BLOCK);
            } else {
                assert(k == sagada::WS_BINARY && plen == total_sz);
                got = true;
            }
            pos = end;
        }
        assert(got);
        var out: u8[>..] = [];
        sagada::sagada_ws_decoder_payload(dec, out);
        assert(out.len == total_sz && out[0] == 0 && out[255] == 255 && out[total_sz - 1] == 255);

        // 1,000 tiny frames in one batch (O(1) offset consume, no per-frame memmove)
        var tiny_wire: u8[>..] = [];
        for n in 1000 {
            sagada::sagada_ws_encode_frame(sagada::WS_TEXT, "ping1234", true, true, 0x10203040, tiny_wire);
        }
        sagada::sagada_ws_decoder_feed(dec, tiny_wire[..]);
        var cnt: i64 = 0;
        while cnt < 1000 {
            let k = sagada::sagada_ws_decoder_poll(dec, code, plen);
            assert(k == sagada::WS_TEXT && plen == 8);
            cnt += 1;
        }
        let elapsed_ms = sagada::sagada_unix_time_ms() - t0;
        assert(elapsed_ms < 2000);
        sagada::sagada_ws_decoder_destroy(dec);
    }

    // 6. Client decoder rejects masked server frames (1002); exact RFC 6455 error codes (1002/1007/1009)
    {
        // Client decoder rejects masked frame from server with 1002
        let cli = sagada::sagada_ws_decoder_create_client(1024);
        var masked_srv: u8[>..] = [];
        sagada::sagada_ws_encode_frame(sagada::WS_TEXT, "oops", true, true, 0xAABBCCDD, masked_srv);
        sagada::sagada_ws_decoder_feed(cli, masked_srv[..]);
        assert(sagada::sagada_ws_decoder_poll(cli, code, plen) == sagada::WS_ERROR && code == 1002);
        sagada::sagada_ws_decoder_destroy(cli);

        // Oversized payload reports 1009 (Message Too Big)
        let small = sagada::sagada_ws_decoder_create(4);
        var big_w: u8[>..] = [];
        sagada::sagada_ws_encode_frame(sagada::WS_BINARY, "12345", true, true, 0x11223344, big_w);
        sagada::sagada_ws_decoder_feed(small, big_w[..]);
        assert(sagada::sagada_ws_decoder_poll(small, code, plen) == sagada::WS_ERROR && code == 1009);
        sagada::sagada_ws_decoder_destroy(small);

        // Invalid UTF-8 in text frame reports 1007 (Invalid frame payload data)
        let udec = sagada::sagada_ws_decoder_create(1024);
        var bad_u: u8[2] = [0xC3, 0x28];
        var uw: u8[>..] = [];
        sagada::sagada_ws_encode_frame(sagada::WS_TEXT, bad_u[..], true, true, 0x55667788, uw);
        sagada::sagada_ws_decoder_feed(udec, uw[..]);
        assert(sagada::sagada_ws_decoder_poll(udec, code, plen) == sagada::WS_ERROR && code == 1007);
        sagada::sagada_ws_decoder_destroy(udec);
    }

    // 7. Close encoder never emits wire-forbidden codes (1005/1006) and never splits UTF-8 at 123 bytes
    {
        // Wire-forbidden codes 1005 & 1006 produce empty 0-byte close frames that decode cleanly
        var forbid: i64[3] = [1005, 1006, 1015];
        for i in forbid.len {
            let dec = sagada::sagada_ws_decoder_create_client(1024);
            var w: u8[>..] = [];
            sagada::sagada_ws_encode_close(forbid[i], "ignored", false, 0, w);
            sagada::sagada_ws_decoder_feed(dec, w[..]);
            assert(sagada::sagada_ws_decoder_poll(dec, code, plen) == sagada::WS_CLOSE);
            assert(code == 1005 && plen == 0);
            sagada::sagada_ws_decoder_destroy(dec);
        }

        // 70 x 2-byte UTF-8 "é" (0xC3 0xA9) = 140 bytes -> truncated to 122 bytes (61 full chars), valid UTF-8!
        var long_utf8: u8[>..] = [];
        for _ in 70 {
            long_utf8.push(0xC3);
            long_utf8.push(0xA9);
        }
        var cw: u8[>..] = [];
        sagada::sagada_ws_encode_close(1000, long_utf8[..], false, 0, cw);
        let cdec = sagada::sagada_ws_decoder_create_client(1024);
        sagada::sagada_ws_decoder_feed(cdec, cw[..]);
        assert(sagada::sagada_ws_decoder_poll(cdec, code, plen) == sagada::WS_CLOSE);
        assert(code == 1000 && plen == 122);
        sagada::sagada_ws_decoder_destroy(cdec);
    }
}

fn main() {
    // Verify RFC 6455 §4.2.2 accept key vector directly
    let acc = sagada::ws_accept_key("dGhlIHNhbXBsZSBub25jZQ==");
    assert(acc[..] == "s3pPLMBiTxaQ9kYGzzhZRbK+xOo=");

    test_ws_decoder_byte_by_byte();
    test_ws_protocol_hardening_and_linear_perf();

    let app = sagada::router_new();
    let _ = sagada::get(app, "/ws", R_WS);

    var cfg = sagada::server_config_default();
    cfg.workers = 2;
    let srv, srv_tids = sagada::start_async_server<ws_dispatch>(app, "127.0.0.1", 0, cfg, ws_srv_worker);

    let ccrt = baguio::coro_runtime_new(1);
    let ctids = baguio::coro_start_workers(ccrt, wc_worker);
    let done = baguio::unbounded_channel_new();

    baguio::coro_spawn<ws_client>(ccrt, ws_client { crt: ccrt, port: srv.port, done: done });
    let r, ok = baguio::recv_blocking_raw(done);
    assert(ok && r == 1);

    baguio::coro_wait_idle(ccrt);
    baguio::coro_close(ccrt, ctids[..]);
    baguio::destroy(done);

    let snap = sagada::metrics_snapshot(srv.metrics);
    assert(snap.ws_upgrades == 1);

    sagada::stop_server(srv, srv_tids[..]);
    sagada::router_destroy(app);
    print("test_websocket: ALL PASSED! (ws_upgrades=", snap.ws_upgrades, ")\n");
}
