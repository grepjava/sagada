// sagada/stream.goose — Chunked Transfer-Encoding Streaming Response (`Body::from_stream`)
// over baguio::IoReg & BufWriter (zero-allocation flat handle safe across coro fn yields).
namespace sagada;

import std;
import baguio from "../baguio";
import .http;

// Flat copyable chunked-response stream handle (safe across coro fn yields).
struct ChunkStream {
    stream: baguio::IoReg,
    writer: baguio::BufWriter,
    cancel: baguio::CancellationToken,
    ok: bool = false,
}

fn append_hex_u64(out: u8[>..]&, val: i64) {
    let digits = "0123456789abcdef";
    if val <= 0 {
        out.append("0");
        return;
    }
    var tmp: u8[16] = [0; 16];
    var n: i64 = 0;
    var v = val;
    while v > 0 && n < 16 {
        tmp[n] = digits[v & 15];
        v = v >> 4;
        n += 1;
    }
    var i = n - 1;
    while i >= 0 {
        out.push(tmp[i]);
        i -= 1;
    }
}

// Begin an HTTP/1.1 `Transfer-Encoding: chunked` streaming response.
// After flushing chunks + `stream_queue_finish`, return `sagada::response_upgraded()`.
fn stream_begin(ctx: Context, status_code: i64, content_type: const u8[:]) -> ChunkStream {
    if !baguio::is_valid(ctx.stream) {
        return ChunkStream {
            stream: ctx.stream,
            writer: ctx.writer,
            cancel: ctx.cancel,
            ok: false,
        };
    }
    let code = if status_code > 0 { status_code } else { STATUS_OK };
    let reason = status_reason(code);
    var head: u8[>..] = [];
    head.append("HTTP/1.1 ");
    format(head, code);
    head.append(" ");
    head.append(reason[..]);
    head.append("\r\nContent-Type: ");
    if content_type.len > 0 {
        head.append(content_type);
    } else {
        head.append("application/octet-stream");
    }
    head.append("\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n");
    let _ = baguio::buf_writer_write(ctx.writer, head[..]);
    return ChunkStream {
        stream: ctx.stream,
        writer: ctx.writer,
        cancel: ctx.cancel,
        ok: true,
    };
}

fn stream_begin(ctx: Context, content_type: const u8[:]) -> ChunkStream {
    return stream_begin(ctx, STATUS_OK, content_type);
}

// Queue one HTTP/1.1 chunk (`<hex-len>\r\n<data>\r\n`). Empty chunks are ignored.
fn stream_queue_chunk(st: ChunkStream, data: const u8[:]) {
    if !st.ok || data.len <= 0 { return; }
    var hdr: u8[>..] = [];
    append_hex_u64(hdr, data.len);
    hdr.append("\r\n");
    let _ = baguio::buf_writer_write(st.writer, hdr[..]);
    let _ = baguio::buf_writer_write(st.writer, data);
    let _ = baguio::buf_writer_write(st.writer, "\r\n");
}

// Queue the terminating zero-length chunk (`0\r\n\r\n`).
fn stream_queue_finish(st: ChunkStream) {
    if !st.ok { return; }
    let _ = baguio::buf_writer_write(st.writer, "0\r\n\r\n");
}

// Non-blocking flush. Returns true when buffer is drained (or errored); false on IO_WOULD_BLOCK.
fn stream_try_flush(st: ChunkStream) -> bool {
    return baguio::buf_writer_try_flush(st.writer) != baguio::IO_WOULD_BLOCK;
}

fn stream_wait_writable(st: ChunkStream) -> baguio::Wait {
    if st.cancel.handle != 0 {
        var spec = baguio::select_new();
        baguio::on_writable(spec, st.stream);
        baguio::on_cancel(spec, st.cancel);
        return baguio::wait_select(spec);
    }
    return baguio::wait_writable(st.stream);
}
