// sagada/sse.goose — Server-Sent Events (`axum::response::Sse`) async streaming
// over baguio::TcpStream & BufWriter.
namespace sagada;

import std;
import baguio from "../baguio";
import .http;
import .state;

// Flat copyable SSE stream handle (safe across coro fn yields).
struct SseStream {
    stream: baguio::IoReg,
    writer: baguio::BufWriter,
    cancel: baguio::CancellationToken,
    ok: bool = false,
}

// Begin an SSE response (`text/event-stream`), queueing HTTP/1.1 headers into `ctx.writer`.
// Flush with `while !sagada::sse_try_flush(sse) { let _ = yield sagada::sse_wait_writable(sse); }`.
fn sse_begin(ctx: Context) -> SseStream {
    if !baguio::is_valid(ctx.stream) {
        return SseStream {
            stream: ctx.stream,
            writer: ctx.writer,
            cancel: ctx.cancel,
            ok: false,
        };
    }
    let _ = baguio::buf_writer_write(ctx.writer,
        "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nCache-Control: no-cache\r\nConnection: close\r\nX-Accel-Buffering: no\r\n\r\n");
    if ctx.metrics.handle != 0 {
        sagada_metrics_on_sse_start(ctx.metrics.handle);
    }
    return SseStream {
        stream: ctx.stream,
        writer: ctx.writer,
        cancel: ctx.cancel,
        ok: true,
    };
}

// Queue a formatted SSE event (supports multi-line data, optional event name, id, retry_ms).
fn sse_queue_event(sse: SseStream, event_name: const u8[:], data: const u8[:],
                   id: const u8[:], retry_ms: i64) {
    var frame: u8[>..] = [];
    if event_name.len > 0 {
        frame.append("event: ");
        frame.append(event_name);
        frame.append("\n");
    }
    if id.len > 0 {
        frame.append("id: ");
        frame.append(id);
        frame.append("\n");
    }
    if retry_ms > 0 {
        frame.append("retry: ");
        format(frame, retry_ms);
        frame.append("\n");
    }
    // Split data by '\n' so each line gets its own `data: ` prefix per WHATWG SSE spec.
    var start: i64 = 0;
    for i in data.len {
        if data[i] == '\n' {
            frame.append("data: ");
            frame.append(data[start..i]);
            frame.append("\n");
            start = i + 1;
        }
    }
    frame.append("data: ");
    frame.append(data[start..]);
    frame.append("\n\n");
    let _ = baguio::buf_writer_write(sse.writer, frame[..]);
}

fn sse_queue_data(sse: SseStream, data: const u8[:]) {
    sse_queue_event(sse, "", data, "", 0);
}

fn sse_queue_comment(sse: SseStream, comment: const u8[:]) {
    var frame: u8[>..] = [];
    frame.append(": ");
    frame.append(comment);
    frame.append("\n\n");
    let _ = baguio::buf_writer_write(sse.writer, frame[..]);
}

// Returns true when flush completed (or errored); false on IO_WOULD_BLOCK.
fn sse_try_flush(sse: SseStream) -> bool {
    return baguio::buf_writer_try_flush(sse.writer) != baguio::IO_WOULD_BLOCK;
}

fn sse_wait_writable(sse: SseStream) -> baguio::Wait {
    if sse.cancel.handle != 0 {
        var spec = baguio::select_new();
        baguio::on_writable(spec, sse.stream);
        baguio::on_cancel(spec, sse.cancel);
        return baguio::wait_select(spec);
    }
    return baguio::wait_writable(sse.stream);
}
