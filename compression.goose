// sagada/compression.goose — RFC 1951 Deflate & RFC 1952 GZIP compression/decompression
// (pairs with `layer_compression` / `route_layer_compression` in router.goose).
namespace sagada;

import std;

extern fn sagada_deflate_compress(input: const u8[:], out: u8[>..]&);
extern fn sagada_deflate_decompress(input: const u8[:], max_out: i64, out: u8[>..]&) -> bool;
extern fn sagada_gzip_compress(input: const u8[:], out: u8[>..]&);
extern fn sagada_gzip_decompress(input: const u8[:], max_out: i64, out: u8[>..]&) -> bool;

fn deflate_compress(data: const u8[:]) -> u8[>..] {
    var out: u8[>..] = [];
    sagada_deflate_compress(data, out);
    return out;
}

fn deflate_decompress(data: const u8[:], max_out: i64) -> u8[>..], bool {
    var out: u8[>..] = [];
    let ok = sagada_deflate_decompress(data, max_out, out);
    return out, ok;
}

fn deflate_decompress(data: const u8[:]) -> u8[>..], bool {
    return deflate_decompress(data, 64 * 1024 * 1024);
}

fn gzip_compress(data: const u8[:]) -> u8[>..] {
    var out: u8[>..] = [];
    sagada_gzip_compress(data, out);
    return out;
}

fn gzip_decompress(data: const u8[:], max_out: i64) -> u8[>..], bool {
    var out: u8[>..] = [];
    let ok = sagada_gzip_decompress(data, max_out, out);
    return out, ok;
}

fn gzip_decompress(data: const u8[:]) -> u8[>..], bool {
    return gzip_decompress(data, 64 * 1024 * 1024);
}
