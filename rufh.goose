// sagada/rufh.goose — Resumable Uploads for HTTP (RUFH — draft-ietf-httpbis-resumable-upload):
//   - `104 Upload Resumption Supported` interim response helper
//   - `POST` upload creation (`Upload-Complete: ?0` / `?1`, `Upload-Length`, `Location`, `Upload-Limit`)
//   - `HEAD` offset discovery (`Upload-Offset`, `Upload-Complete`, `Cache-Control: no-store`)
//   - `PATCH` resumable chunk append (`Content-Type: application/partial-upload`, `Upload-Offset`, 409 recovery)
//   - `DELETE` upload cancellation & cleanup
//   - Memory-backed or atomic disk-backed (`.part` -> rename `.done`) session store with TTL sweeping
namespace sagada;

import std;
import baguio from "../baguio";
import .http;
import .extract;
import .response;
import .http2;
import .http3;

extern fn sagada_rufh_store_create(base_dir: const u8[:], max_size: i64, ttl_secs: i64) -> u64;
extern fn sagada_rufh_store_set_ttl_ms(store_h: u64, ttl_ms: i64);
extern fn sagada_rufh_store_destroy(store_h: u64);
extern fn sagada_rufh_create(store_h: u64, declared_len: i64,
                             content_type: const u8[:], initial_body: const u8[:],
                             complete: bool, id_out: u8[>..]&, offset_out: i64&) -> i64;
extern fn sagada_rufh_info(store_h: u64, upload_id: const u8[:],
                           offset_out: i64&, declared_len_out: i64&,
                           complete_out: bool&, path_out: u8[>..]&) -> bool;
extern fn sagada_rufh_append(store_h: u64, upload_id: const u8[:],
                             req_offset: i64, chunk: const u8[:],
                             complete: bool, new_offset_out: i64&) -> i64;
extern fn sagada_rufh_cancel(store_h: u64, upload_id: const u8[:]) -> bool;
extern fn sagada_rufh_read_data(store_h: u64, upload_id: const u8[:], out: u8[>..]&) -> bool;
extern fn sagada_rufh_sweep_expired(store_h: u64) -> i64;
extern fn sagada_rufh_count(store_h: u64) -> i64;
extern fn sagada_rufh_parse_complete(hdr_val: const u8[:]) -> i64;
extern fn sagada_rufh_format_limit(store_h: u64, out: u8[>..]&);

// Flat copyable handle safe across baguio worker threads & coro fn yields.
struct RufhStore {
    handle: u64 = 0,
}

// Create an in-memory RUFH store (max_size <= 0 = unlimited, ttl_secs <= 0 = no expiry).
fn rufh_store_new(max_size: i64, ttl_secs: i64) -> RufhStore {
    return RufhStore { handle: sagada_rufh_store_create("", max_size, ttl_secs) };
}

// Create a disk-backed RUFH store writing `<base_dir>/<id>.part` and atomically renaming to `.done`.
fn rufh_store_new_disk(base_dir: const u8[:], max_size: i64, ttl_secs: i64) -> RufhStore {
    return RufhStore { handle: sagada_rufh_store_create(base_dir, max_size, ttl_secs) };
}

fn rufh_store_set_ttl_ms(store: RufhStore, ttl_ms: i64) {
    if store.handle != 0 { sagada_rufh_store_set_ttl_ms(store.handle, ttl_ms); }
}

fn rufh_store_destroy(store: RufhStore) {
    if store.handle != 0 { sagada_rufh_store_destroy(store.handle); }
}

fn rufh_read_data(store: RufhStore, upload_id: const u8[:]) -> u8[>..], bool {
    var out: u8[>..] = [];
    let ok = sagada_rufh_read_data(store.handle, upload_id, out);
    return out, ok;
}

fn rufh_info(store: RufhStore, upload_id: const u8[:]) -> i64, i64, bool, u8[>..], bool {
    var offset: i64 = 0;
    var declared: i64 = -1;
    var complete = false;
    var path_out: u8[>..] = [];
    let ok = sagada_rufh_info(store.handle, upload_id, offset, declared, complete, path_out);
    return offset, declared, complete, path_out, ok;
}

fn rufh_sweep_expired(store: RufhStore) -> i64 {
    return sagada_rufh_sweep_expired(store.handle);
}

fn rufh_count(store: RufhStore) -> i64 {
    return sagada_rufh_count(store.handle);
}

// Queue a `104 Upload Resumption Supported` interim response on either HTTP/2
// (interim HEADERS frame without END_STREAM) or HTTP/1.1 (`ctx.writer`).
// No-op for in-memory TestClient requests.
fn rufh_queue_104(ctx: Context, location: const u8[:], store: RufhStore) {
    var lim: u8[>..] = [];
    sagada_rufh_format_limit(store.handle, lim);
    if ctx.h3_conn != 0 && ctx.h3_stream_id >= 0 {
        var hdrs: u8[>..] = [];
        hdrs.append("Location: ");
        hdrs.append(location);
        hdrs.append("\r\n");
        if lim.len > 0 {
            hdrs.append("Upload-Limit: ");
            hdrs.append(lim[..]);
            hdrs.append("\r\n");
        }
        sagada_h3_send_interim(
            ctx.h3_conn, ctx.h3_stream_id, STATUS_UPLOAD_RESUMPTION_SUPPORTED, hdrs[..]
        );
        return;
    }
    if ctx.h2_conn != 0 && ctx.h2_stream_id > 0 {
        var hdrs: u8[>..] = [];
        hdrs.append("Location: ");
        hdrs.append(location);
        hdrs.append("\r\n");
        if lim.len > 0 {
            hdrs.append("Upload-Limit: ");
            hdrs.append(lim[..]);
            hdrs.append("\r\n");
        }
        sagada_h2_conn_send_interim(
            ctx.h2_conn, ctx.h2_stream_id, STATUS_UPLOAD_RESUMPTION_SUPPORTED, hdrs[..]
        );
        return;
    }
    if !baguio::is_valid(ctx.stream) { return; }
    var wire: u8[>..] = [];
    wire.append("HTTP/1.1 104 Upload Resumption Supported\r\nLocation: ");
    wire.append(location);
    wire.append("\r\n");
    if lim.len > 0 {
        wire.append("Upload-Limit: ");
        wire.append(lim[..]);
        wire.append("\r\n");
    }
    wire.append("\r\n");
    let _ = baguio::buf_writer_write(ctx.writer, wire[..]);
}

// Non-blocking flush helper for async (`coro fn`) handlers that emit `104` early.
fn rufh_try_flush_104(ctx: Context) -> bool {
    return baguio::buf_writer_try_flush(ctx.writer) != baguio::IO_WOULD_BLOCK;
}

fn rufh_wait_writable(ctx: Context) -> baguio::Wait {
    if ctx.cancel.handle != 0 {
        var spec = baguio::select_new();
        baguio::on_writable(spec, ctx.stream);
        baguio::on_cancel(spec, ctx.cancel);
        return baguio::wait_select(spec);
    }
    return baguio::wait_writable(ctx.stream);
}

fn rufh_make_location(mount_prefix: const u8[:], upload_id: const u8[:]) -> u8[>..] {
    var loc: u8[>..] = [];
    loc.append(mount_prefix);
    if loc.len == 0 || loc[loc.len - 1] != '/' {
        loc.append("/");
    }
    loc.append(upload_id);
    return loc;
}

fn rufh_format_i64(v: i64) -> u8[>..] {
    var out: u8[>..] = [];
    format(out, v);
    return out;
}

fn rufh_attach_limit(res: Response, store: RufhStore) -> Response {
    var lim: u8[>..] = [];
    sagada_rufh_format_limit(store.handle, lim);
    if lim.len > 0 {
        return with_header(res, "Upload-Limit", lim[..]);
    }
    return res;
}

// Handle `POST <mount_prefix>` upload creation per draft-ietf-httpbis-resumable-upload §3.1.
fn rufh_handle_create(ctx: Context, store: RufhStore, mount_prefix: const u8[:], send_104: bool) -> Response {
    var complete = true;
    let uc_hdr, has_uc = header(ctx, "Upload-Complete");
    if has_uc {
        let parsed = sagada_rufh_parse_complete(uc_hdr[..]);
        if parsed < 0 {
            return bad_request("Invalid Upload-Complete header (expected ?0 or ?1)");
        }
        complete = parsed == 1;
    }

    var declared_len: i64 = -1;
    let ul_hdr, has_ul = header(ctx, "Upload-Length");
    if has_ul {
        let v, ok = parse_i64(ul_hdr[..]);
        if !ok || v < 0 {
            return bad_request("Invalid Upload-Length header");
        }
        declared_len = v;
    }

    let ct, _ = content_type(ctx);
    let body = body_bytes(ctx);

    var upload_id: u8[>..] = [];
    var offset: i64 = 0;
    let st = sagada_rufh_create(store.handle, declared_len, ct[..], body[..], complete, upload_id, offset);
    if st == STATUS_PAYLOAD_TOO_LARGE {
        return rufh_attach_limit(payload_too_large("Upload exceeds max-size limit"), store);
    }
    if st == STATUS_BAD_REQUEST {
        return bad_request("Upload length mismatch");
    }
    if st != STATUS_CREATED {
        return internal_error("Failed to create upload session");
    }

    if ctx.metrics.handle != 0 {
        sagada_metrics_on_rufh_event(ctx.metrics.handle, 1);
        if complete { sagada_metrics_on_rufh_event(ctx.metrics.handle, 2); }
    }
    let loc = rufh_make_location(mount_prefix, upload_id[..]);
    if send_104 {
        rufh_queue_104(ctx, loc[..], store);
    }

    let off_str = rufh_format_i64(offset);
    var res = status(STATUS_CREATED);
    res = with_header(res, "Location", loc[..]);
    res = with_header(res, "Upload-Offset", off_str[..]);
    res = with_header(res, "Upload-Complete", if complete { "?1" } else { "?0" });
    res = with_header(res, "Cache-Control", "no-store");
    res = rufh_attach_limit(res, store);
    return res;
}

// Handle `HEAD <mount_prefix>/{id}` offset discovery per draft-ietf-httpbis-resumable-upload §3.2.
fn rufh_handle_head(ctx: Context, store: RufhStore, upload_id: const u8[:]) -> Response {
    var offset: i64 = 0;
    var declared: i64 = -1;
    var complete = false;
    var p: u8[>..] = [];
    if !sagada_rufh_info(store.handle, upload_id, offset, declared, complete, p) {
        return not_found("Upload session not found");
    }
    let off_str = rufh_format_i64(offset);
    var res = no_content();
    res = with_header(res, "Upload-Offset", off_str[..]);
    res = with_header(res, "Upload-Complete", if complete { "?1" } else { "?0" });
    res = with_header(res, "Cache-Control", "no-store");
    if declared >= 0 {
        let dec_str = rufh_format_i64(declared);
        res = with_header(res, "Upload-Length", dec_str[..]);
    }
    res = rufh_attach_limit(res, store);
    return res;
}

// Handle `PATCH <mount_prefix>/{id}` resumable chunk append per draft-ietf-httpbis-resumable-upload §3.3.
fn rufh_handle_patch(ctx: Context, store: RufhStore, upload_id: const u8[:]) -> Response {
    let ct, has_ct = content_type(ctx);
    if !has_ct || !sagada_ascii_istarts_with(ct[..], "application/partial-upload") {
        return unsupported_media_type("Expected Content-Type: application/partial-upload");
    }

    let uo_hdr, has_uo = header(ctx, "Upload-Offset");
    if !has_uo {
        return bad_request("Missing Upload-Offset header");
    }
    let req_offset, uo_ok = parse_i64(uo_hdr[..]);
    if !uo_ok || req_offset < 0 {
        return bad_request("Invalid Upload-Offset header");
    }

    var complete = true;
    let uc_hdr, has_uc = header(ctx, "Upload-Complete");
    if has_uc {
        let parsed = sagada_rufh_parse_complete(uc_hdr[..]);
        if parsed < 0 {
            return bad_request("Invalid Upload-Complete header (expected ?0 or ?1)");
        }
        complete = parsed == 1;
    }

    let chunk = body_bytes(ctx);
    var new_offset: i64 = 0;
    let st = sagada_rufh_append(store.handle, upload_id, req_offset, chunk[..], complete, new_offset);

    if st == STATUS_NOT_FOUND {
        return not_found("Upload session not found");
    }
    if st == STATUS_CONFLICT {
        let cur_str = rufh_format_i64(new_offset);
        var res = conflict("Upload-Offset conflict or upload already complete");
        res = with_header(res, "Upload-Offset", cur_str[..]);
        res = with_header(res, "Cache-Control", "no-store");
        return res;
    }
    if st == STATUS_PAYLOAD_TOO_LARGE {
        return rufh_attach_limit(payload_too_large("Upload exceeds max-size limit"), store);
    }
    if st == STATUS_BAD_REQUEST {
        return bad_request("Upload length mismatch");
    }
    if st != STATUS_OK && st != STATUS_NO_CONTENT {
        return internal_error("Failed to append upload chunk");
    }

    if ctx.metrics.handle != 0 {
        sagada_metrics_on_rufh_event(ctx.metrics.handle, 3);
        if st == STATUS_OK { sagada_metrics_on_rufh_event(ctx.metrics.handle, 2); }
    }
    let off_str = rufh_format_i64(new_offset);
    var res = if st == STATUS_OK { text(STATUS_OK, "Upload complete") } else { no_content() };
    res = with_header(res, "Upload-Offset", off_str[..]);
    res = with_header(res, "Upload-Complete", if complete { "?1" } else { "?0" });
    res = with_header(res, "Cache-Control", "no-store");
    return res;
}

// Handle `DELETE <mount_prefix>/{id}` upload cancellation per draft-ietf-httpbis-resumable-upload §3.4.
fn rufh_handle_delete(ctx: Context, store: RufhStore, upload_id: const u8[:]) -> Response {
    if !sagada_rufh_cancel(store.handle, upload_id) {
        return not_found("Upload session not found");
    }
    return with_header(no_content(), "Cache-Control", "no-store");
}

// Unified dispatcher for routes registered on `<mount_prefix>` (`POST`) and
// `<mount_prefix>/{id}` (`HEAD`, `PATCH`, `DELETE`).
fn rufh_dispatch(ctx: Context, store: RufhStore, mount_prefix: const u8[:], send_104: bool) -> Response {
    let m = method(ctx);
    if m == METHOD_POST {
        return rufh_handle_create(ctx, store, mount_prefix, send_104);
    }
    let upload_id, has_id = path_param(ctx, "id");
    if !has_id || upload_id.len == 0 {
        return bad_request("Missing upload id");
    }
    if m == METHOD_HEAD {
        return rufh_handle_head(ctx, store, upload_id[..]);
    }
    if m == METHOD_PATCH {
        return rufh_handle_patch(ctx, store, upload_id[..]);
    }
    if m == METHOD_DELETE {
        return rufh_handle_delete(ctx, store, upload_id[..]);
    }
    return status(STATUS_METHOD_NOT_ALLOWED);
}

fn rufh_dispatch(ctx: Context, store: RufhStore, mount_prefix: const u8[:]) -> Response {
    return rufh_dispatch(ctx, store, mount_prefix, false);
}
