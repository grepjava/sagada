// sagada/static_files.goose — Static file & directory serving (`tower_http::services::ServeDir`
// / `ServeFile`) with path traversal protection, MIME detection, ETag/If-None-Match (304),
// HTTP Range requests (206 / 416), index.html resolution, and async baguio::fs support.
namespace sagada;

import std;
import os;
import baguio from "../baguio";
import .http;
import .response;
import .extract;

// ============================================================================
// MIME Type Detection & Path Safety
// ============================================================================

fn mime_type_for_path(p: const u8[:]) -> const u8[:] {
    var dot: i64 = -1;
    var i = p.len - 1;
    while i >= 0 {
        if p[i] == '.' { dot = i; break; }
        if p[i] == '/' || p[i] == '\\' { break; }
        i -= 1;
    }
    if dot < 0 || dot + 1 >= p.len { return "application/octet-stream"; }
    let ext = p[dot + 1..];
    if sagada_ascii_ieq(ext, "html") || sagada_ascii_ieq(ext, "htm") { return "text/html; charset=utf-8"; }
    if sagada_ascii_ieq(ext, "css")  { return "text/css; charset=utf-8"; }
    if sagada_ascii_ieq(ext, "js") || sagada_ascii_ieq(ext, "mjs") { return "application/javascript; charset=utf-8"; }
    if sagada_ascii_ieq(ext, "json") { return "application/json; charset=utf-8"; }
    if sagada_ascii_ieq(ext, "txt") || sagada_ascii_ieq(ext, "md") { return "text/plain; charset=utf-8"; }
    if sagada_ascii_ieq(ext, "xml")  { return "application/xml; charset=utf-8"; }
    if sagada_ascii_ieq(ext, "svg")  { return "image/svg+xml"; }
    if sagada_ascii_ieq(ext, "png")  { return "image/png"; }
    if sagada_ascii_ieq(ext, "jpg") || sagada_ascii_ieq(ext, "jpeg") { return "image/jpeg"; }
    if sagada_ascii_ieq(ext, "gif")  { return "image/gif"; }
    if sagada_ascii_ieq(ext, "webp") { return "image/webp"; }
    if sagada_ascii_ieq(ext, "ico")  { return "image/x-icon"; }
    if sagada_ascii_ieq(ext, "wasm") { return "application/wasm"; }
    if sagada_ascii_ieq(ext, "pdf")  { return "application/pdf"; }
    if sagada_ascii_ieq(ext, "woff") { return "font/woff"; }
    if sagada_ascii_ieq(ext, "woff2"){ return "font/woff2"; }
    if sagada_ascii_ieq(ext, "mp4")  { return "video/mp4"; }
    if sagada_ascii_ieq(ext, "mp3")  { return "audio/mpeg"; }
    return "application/octet-stream";
}

// Validate a relative request path and join cleanly onto `root_dir`.
// Rejects null bytes, backslashes, and any `..` traversal segment.
fn safe_join_path(root_dir: const u8[:], rel_path: const u8[:]) -> u8[>..], bool {
    var out: u8[>..] = [];
    let decoded = url_decode(rel_path);
    for i in decoded.len {
        let c = decoded[i];
        if c == 0 || c == '\\' {
            return out, false;
        }
    }
    var seg_start: i64 = 0;
    for i in decoded.len + 1 {
        if i == decoded.len || decoded[i] == '/' {
            let seg = decoded[seg_start..i];
            if seg == ".." {
                return out, false;
            }
            seg_start = i + 1;
        }
    }
    out.append(root_dir);
    if out.len == 0 || out[out.len - 1] != '/' {
        out.push('/');
    }
    var start: i64 = 0;
    while start < decoded.len && decoded[start] == '/' { start += 1; }
    out.append(decoded[start..]);
    return out, true;
}

// Compute a fast FNV-1a 64-bit ETag over file length and contents.
fn compute_etag(data: const u8[:]) -> u8[>..] {
    var h: u64 = 14695981039346656037;
    for i in data.len {
        h ^= data[i];
        h *= 1099511628211;
    }
    var out: u8[>..] = [];
    out.append("\"");
    format(out, data.len);
    out.append("-");
    format(out, h);
    out.append("\"");
    return out;
}

// Parse a single HTTP `Range: bytes=start-end` header against `total_len`.
// Returns (start, end_inclusive, ok, has_range).
fn parse_byte_range(ctx: Context, total_len: i64) -> i64, i64, bool, bool {
    let hdr, has_r = header(ctx, "Range");
    if !has_r { return 0, 0, true, false; }
    if !sagada_ascii_istarts_with(hdr[..], "bytes=") {
        return 0, 0, false, true;
    }
    let spec = hdr[6..];
    var dash: i64 = -1;
    for i in spec.len {
        if spec[i] == '-' { dash = i; break; }
        if spec[i] == ',' { return 0, 0, false, true; }
    }
    if dash < 0 || total_len <= 0 { return 0, 0, false, true; }
    let left  = spec[0..dash];
    let right = spec[dash + 1..];

    if left.len == 0 {
        let n, ok = parse_i64(right);
        if !ok || n <= 0 { return 0, 0, false, true; }
        let start = if n >= total_len { 0 } else { total_len - n };
        return start, total_len - 1, true, true;
    }
    let start, sok = parse_i64(left);
    if !sok || start < 0 || start >= total_len { return 0, 0, false, true; }
    if right.len == 0 {
        return start, total_len - 1, true, true;
    }
    let end_req, eok = parse_i64(right);
    if !eok || end_req < start { return 0, 0, false, true; }
    let end = if end_req >= total_len { total_len - 1 } else { end_req };
    return start, end, true, true;
}

// Build a static file Response from already-loaded file bytes (shared by sync & async paths).
fn build_static_response(ctx: Context, file_path: const u8[:], data: const u8[:]) -> Response {
    let mime = mime_type_for_path(file_path);
    let etag = compute_etag(data);

    let inm, has_inm = header(ctx, "If-None-Match");
    if has_inm && (inm[..] == etag[..] || inm[..] == "*") {
        let r304 = status(STATUS_NOT_MODIFIED);
        sagada_resp_set_header(r304.handle, "ETag", etag[..]);
        return r304;
    }

    let rstart, rend, rok, has_range = parse_byte_range(ctx, data.len);
    if has_range {
        if !rok {
            let r416 = status(STATUS_RANGE_NOT_SATISFIABLE);
            var cr: u8[>..] = [];
            cr.append("bytes */");
            format(cr, data.len);
            sagada_resp_set_header(r416.handle, "Content-Range", cr[..]);
            return r416;
        }
        let r206 = response_new(STATUS_PARTIAL_CONTENT);
        sagada_resp_set_header(r206.handle, "Content-Type", mime);
        sagada_resp_set_header(r206.handle, "ETag", etag[..]);
        sagada_resp_set_header(r206.handle, "Accept-Ranges", "bytes");
        var cr: u8[>..] = [];
        cr.append("bytes ");
        format(cr, rstart);
        cr.append("-");
        format(cr, rend);
        cr.append("/");
        format(cr, data.len);
        sagada_resp_set_header(r206.handle, "Content-Range", cr[..]);
        sagada_resp_set_body(r206.handle, data[rstart..rend + 1]);
        return r206;
    }

    let r = bytes(data, mime);
    sagada_resp_set_header(r.handle, "ETag", etag[..]);
    sagada_resp_set_header(r.handle, "Accept-Ranges", "bytes");
    return r;
}

// Synchronously serve a single file (`ServeFile`).
fn serve_file(ctx: Context, file_path: const u8[:]) -> Response {
    if !file_exists(file_path) {
        return not_found("File Not Found");
    }
    var data: u8[>..] = [];
    if !read_file(file_path, data) {
        return internal_error("Failed to read file");
    }
    return build_static_response(ctx, file_path, data[..]);
}

// Synchronously serve a file under `root_dir` (`ServeDir`).
// Automatically resolves directories to `index.html` and blocks path traversal (`..`).
fn serve_dir(ctx: Context, root_dir: const u8[:], rel_path: const u8[:]) -> Response {
    let full, safe = safe_join_path(root_dir, rel_path);
    if !safe {
        return forbidden("Forbidden");
    }
    var target: u8[>..] = [];
    target.append(full[..]);
    if is_dir(target[..]) {
        if target.len == 0 || target[target.len - 1] != '/' {
            target.push('/');
        }
        target.append("index.html");
    }
    return serve_file(ctx, target[..]);
}

// Flat handle for non-blocking async file reads offloaded to `baguio::Runtime` (`baguio::fs`).
struct AsyncFileOp {
    join: baguio::JoinHandle,
    err_status: i64 = 0, // 0 = in-flight, 403 = forbidden, 404 = not found
}

// Start an async `baguio::fs_read` for `root_dir`/`rel_path`.
// Inside an async `coro fn` handler:
//   let op = sagada::static_fs_start(fs_rt, root, rel);
//   if op.err_status != 0 { return sagada::status(op.err_status); }
//   let _ = yield baguio::wait_join(op.join);
//   return sagada::static_fs_finish(ctx, op, root, rel);
fn static_fs_start(fs_rt: baguio::Runtime, root_dir: const u8[:], rel_path: const u8[:]) -> AsyncFileOp {
    let full, safe = safe_join_path(root_dir, rel_path);
    if !safe {
        return AsyncFileOp { join: baguio::JoinHandle { .. }, err_status: STATUS_FORBIDDEN };
    }
    var target: u8[>..] = [];
    target.append(full[..]);
    if is_dir(target[..]) {
        if target.len == 0 || target[target.len - 1] != '/' {
            target.push('/');
        }
        target.append("index.html");
    }
    if !file_exists(target[..]) {
        return AsyncFileOp { join: baguio::JoinHandle { .. }, err_status: STATUS_NOT_FOUND };
    }
    let jh = baguio::fs_read(fs_rt, target[..]);
    return AsyncFileOp { join: jh, err_status: 0 };
}

fn static_fs_finish(ctx: Context, op: AsyncFileOp,
                    root_dir: const u8[:], rel_path: const u8[:]) -> Response {
    var data: u8[>..] = [];
    let rc = baguio::fs_join_bytes(op.join, data);
    if rc < 0 {
        return not_found("File Not Found");
    }
    let full, _ = safe_join_path(root_dir, rel_path);
    var target: u8[>..] = [];
    target.append(full[..]);
    if is_dir(target[..]) {
        if target.len == 0 || target[target.len - 1] != '/' {
            target.push('/');
        }
        target.append("index.html");
    }
    return build_static_response(ctx, target[..], data[..]);
}
