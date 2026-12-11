// sagada/compression.goose — Pure-Goose IEEE CRC-32, Adler-32, RFC 1951 Raw Deflate
// (LZ77 + Fixed Huffman encoder; Stored + Fixed + Dynamic Huffman decoder),
// RFC 1950 Zlib (`Content-Encoding: deflate`), RFC 1952 GZIP, and HTTP
// Accept-Encoding q-value response compression middleware.
namespace sagada;

import baguio from "../baguio";

import std;
import .http;

// ============================================================================
// IEEE CRC-32, Adler-32 & Endian Helpers
// ============================================================================

fn comp_crc32(data: const u8[:]) -> u32 {
    var crc: u32 = 0xFFFFFFFF;
    var i: i64 = 0;
    while i < data.len {
        crc ^= data[i];
        var b: i64 = 0;
        while b < 8 {
            let mask: u32 = 0 - (crc & 1);
            crc = (crc >> 1) ^ (0xEDB88320 & mask);
            b += 1;
        }
        i += 1;
    }
    return crc ^ 0xFFFFFFFF;
}

fn comp_adler32(data: const u8[:]) -> u32 {
    var s1: u32 = 1;
    var s2: u32 = 0;
    var i: i64 = 0;
    while i < data.len {
        s1 = (s1 + data[i]) % 65521;
        s2 = (s2 + s1) % 65521;
        i += 1;
    }
    return (s2 << 16) | s1;
}

fn comp_le32(data: const u8[:], off: i64) -> u32 {
    return data[off] |
           ((data[off + 1] as u32) << 8) |
           ((data[off + 2] as u32) << 16) |
           ((data[off + 3] as u32) << 24);
}

fn comp_be32(data: const u8[:], off: i64) -> u32 {
    return ((data[off] as u32) << 24) |
           ((data[off + 1] as u32) << 16) |
           ((data[off + 2] as u32) << 8) |
           data[off + 3];
}

fn comp_append_le32(out: u8[>..]&, v: u32) {
    out.push((v & 0xFF) as u8);
    out.push(((v >> 8) & 0xFF) as u8);
    out.push(((v >> 16) & 0xFF) as u8);
    out.push(((v >> 24) & 0xFF) as u8);
}

fn comp_append_be32(out: u8[>..]&, v: u32) {
    out.push(((v >> 24) & 0xFF) as u8);
    out.push(((v >> 16) & 0xFF) as u8);
    out.push(((v >> 8) & 0xFF) as u8);
    out.push((v & 0xFF) as u8);
}

// ============================================================================
// RFC 1951 Deflate Tables & Bitstream Writer
// ============================================================================

const COMP_LEN_BASE: i64[29] = [
    3, 4, 5, 6, 7, 8, 9, 10, 11, 13, 15, 17, 19, 23, 27, 31,
    35, 43, 51, 59, 67, 83, 99, 115, 131, 163, 195, 227, 258
];

const COMP_LEN_EXTRA: i64[29] = [
    0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 2, 2,
    3, 3, 3, 3, 4, 4, 4, 4, 5, 5, 5, 5, 0
];

const COMP_DIST_BASE: i64[30] = [
    1, 2, 3, 4, 5, 7, 9, 13, 17, 25, 33, 49, 65, 97, 129, 193,
    257, 385, 513, 769, 1025, 1537, 2049, 3073, 4097, 6145, 8193, 12289, 16385, 24577
];

const COMP_DIST_EXTRA: i64[30] = [
    0, 0, 0, 0, 1, 1, 2, 2, 3, 3, 4, 4, 5, 5, 6, 6,
    7, 7, 8, 8, 9, 9, 10, 10, 11, 11, 12, 12, 13, 13
];

struct CompBitWriter {
    bitbuf: u32 = 0,
    bitcnt: i64 = 0,
}

fn comp_bitw_put(bw: CompBitWriter&, out: u8[>..]&, bits: u32, nbits: i64) {
    bw.bitbuf |= bits << (bw.bitcnt as u32);
    bw.bitcnt += nbits;
    while bw.bitcnt >= 8 {
        out.push((bw.bitbuf & 0xFF) as u8);
        bw.bitbuf >>= 8;
        bw.bitcnt -= 8;
    }
}

fn comp_bitw_flush(bw: CompBitWriter&, out: u8[>..]&) {
    if bw.bitcnt > 0 {
        out.push((bw.bitbuf & 0xFF) as u8);
        bw.bitbuf = 0;
        bw.bitcnt = 0;
    }
}

fn comp_revbits(v_in: u32, n: i64) -> u32 {
    var v = v_in;
    var r: u32 = 0;
    var i: i64 = 0;
    while i < n {
        r = (r << 1) | (v & 1);
        v >>= 1;
        i += 1;
    }
    return r;
}

// Fixed Huffman literal/length symbol emission (RFC 1951 §3.2.6)
fn comp_put_fixed_litlen(bw: CompBitWriter&, out: u8[>..]&, sym: i64) {
    if sym <= 143 {
        comp_bitw_put(bw, out, comp_revbits((0x30 + sym) as u32, 8), 8);
    } else if sym <= 255 {
        comp_bitw_put(bw, out, comp_revbits((0x190 + (sym - 144)) as u32, 9), 9);
    } else if sym <= 279 {
        comp_bitw_put(bw, out, comp_revbits((sym - 256) as u32, 7), 7);
    } else {
        comp_bitw_put(bw, out, comp_revbits((0xC0 + (sym - 280)) as u32, 8), 8);
    }
}

fn comp_put_match(bw: CompBitWriter&, out: u8[>..]&, match_len: i64, match_dist: i64) {
    var li: i64 = 0;
    while li < 28 && COMP_LEN_BASE[li + 1] <= match_len { li += 1; }
    comp_put_fixed_litlen(bw, out, 257 + li);
    if COMP_LEN_EXTRA[li] > 0 {
        comp_bitw_put(bw, out, (match_len - COMP_LEN_BASE[li]) as u32, COMP_LEN_EXTRA[li]);
    }
    var di: i64 = 0;
    while di < 29 && COMP_DIST_BASE[di + 1] <= match_dist { di += 1; }
    comp_bitw_put(bw, out, comp_revbits(di as u32, 5), 5);
    if COMP_DIST_EXTRA[di] > 0 {
        comp_bitw_put(bw, out, (match_dist - COMP_DIST_BASE[di]) as u32, COMP_DIST_EXTRA[di]);
    }
}

// Fast LZ77 + Fixed Huffman RFC 1951 raw deflate encoder
fn sagada_raw_deflate_compress(src: const u8[:], out: u8[>..]&) {
    var bw = CompBitWriter { .. };
    // BFINAL=1, BTYPE=01 (fixed Huffman)
    comp_bitw_put(bw, out, 1, 1);
    comp_bitw_put(bw, out, 1, 2);

    if src.len > 0 {
        var head: i32[8192] = [-1; 8192];
        var pos: i64 = 0;
        while pos < src.len {
            var best_len: i64 = 0;
            var best_dist: i64 = 0;
            if pos + 3 <= src.len {
                let h = ((((src[pos] as u32) << 10) ^
                          ((src[pos + 1] as u32) << 5) ^
                          src[pos + 2]) & 8191) as i64;
                let prev = head[h] as i64;
                head[h] = pos as i32;
                if prev >= 0 {
                    let dist = pos - prev;
                    if dist >= 1 && dist <= 32768 {
                        var max_l = src.len - pos;
                        if max_l > 258 { max_l = 258; }
                        var ml: i64 = 0;
                        while ml < max_l && src[prev + ml] == src[pos + ml] { ml += 1; }
                        if ml >= 3 {
                            best_len = ml;
                            best_dist = dist;
                        }
                    }
                }
            }
            if best_len >= 3 {
                comp_put_match(bw, out, best_len, best_dist);
                var k: i64 = 1;
                while k < best_len && pos + k + 3 <= src.len {
                    let hk = ((((src[pos + k] as u32) << 10) ^
                               ((src[pos + k + 1] as u32) << 5) ^
                               src[pos + k + 2]) & 8191) as i64;
                    head[hk] = (pos + k) as i32;
                    k += 1;
                }
                pos += best_len;
            } else {
                comp_put_fixed_litlen(bw, out, src[pos]);
                pos += 1;
            }
        }
    }

    comp_put_fixed_litlen(bw, out, 256); // End of block
    comp_bitw_flush(bw, out);
}

// RFC 1950 zlib-wrapped deflate (the format required by HTTP `Content-Encoding: deflate` per RFC 9110 §8.4.2)
fn sagada_deflate_compress(src: const u8[:], out: u8[>..]&) {
    out.push(0x78); // CMF: CM=8 (deflate), CINFO=7 (32K window)
    out.push(0x9C); // FLG: FLEVEL=2, FDICT=0, FCHECK=28 ((0x78*256+0x9C)%31 == 0)
    sagada_raw_deflate_compress(src, out);
    comp_append_be32(out, comp_adler32(src));
}

fn sagada_gzip_compress(src: const u8[:], out: u8[>..]&) {
    var hdr: u8[10] = [0x1F, 0x8B, 0x08, 0x00, 0, 0, 0, 0, 0x00, 0xFF];
    out.append(hdr[..]);
    sagada_raw_deflate_compress(src, out);
    let crc = comp_crc32(src);
    let isize = ((src.len as u64) & 0xFFFFFFFF) as u32;
    comp_append_le32(out, crc);
    comp_append_le32(out, isize);
}

// ============================================================================
// Full RFC 1951 Deflate Decompressor (Stored + Fixed + Dynamic Huffman)
// ============================================================================

struct CompBitReader {
    pos: i64 = 0,
    bitbuf: u32 = 0,
    bitcnt: i64 = 0,
    err: bool = false,
}

fn comp_bitr_get(br: CompBitReader&, src: const u8[:], n: i64) -> u32 {
    while br.bitcnt < n {
        if br.pos >= src.len {
            br.err = true;
            return 0;
        }
        br.bitbuf |= (src[br.pos] as u32) << (br.bitcnt as u32);
        br.pos += 1;
        br.bitcnt += 8;
    }
    let v = br.bitbuf & (((1 as u32) << (n as u32)) - 1);
    br.bitbuf >>= n as u32;
    br.bitcnt -= n;
    return v;
}

struct CompHuff {
    count: u16[16],
    symbol: u16[288],
}

fn comp_huff_build(h: CompHuff&, lengths: const u8[:], off: i64, nsyms: i64) -> bool {
    var i: i64 = 0;
    while i < 16 { h.count[i] = 0; i += 1; }
    i = 0;
    while i < nsyms {
        let l = lengths[off + i] as i64;
        if l > 15 { return false; }
        h.count[l] += 1;
        i += 1;
    }
    if h.count[0] == nsyms { return true; }
    var left: i64 = 1;
    var blen: i64 = 1;
    while blen <= 15 {
        left <<= 1;
        left -= h.count[blen];
        if left < 0 { return false; }
        blen += 1;
    }
    var offs: u16[16] = [0; 16];
    blen = 1;
    while blen < 15 {
        offs[blen + 1] = offs[blen] + h.count[blen];
        blen += 1;
    }
    var sym: i64 = 0;
    while sym < nsyms {
        let l = lengths[off + sym] as i64;
        if l != 0 {
            let slot = offs[l] as i64;
            h.symbol[slot] = sym as u16;
            offs[l] += 1;
        }
        sym += 1;
    }
    return true;
}

fn comp_huff_decode(br: CompBitReader&, src: const u8[:], h: CompHuff&) -> i64 {
    var code: i64 = 0;
    var first: i64 = 0;
    var index: i64 = 0;
    var blen: i64 = 1;
    while blen <= 15 {
        code |= comp_bitr_get(br, src, 1);
        if br.err { return -1; }
        let cnt = h.count[blen] as i64;
        if code - cnt < first {
            return h.symbol[index + (code - first)];
        }
        index += cnt;
        first = (first + cnt) << 1;
        code <<= 1;
        blen += 1;
    }
    br.err = true;
    return -1;
}

fn comp_inflate_codes(br: CompBitReader&, src: const u8[:],
                      lencode: CompHuff&, distcode: CompHuff&,
                      out: u8[>..]&, start_len: i64, max_out: i64) -> bool {
    loop {
        let sym = comp_huff_decode(br, src, lencode);
        if sym < 0 { return false; }
        if sym < 256 {
            if max_out > 0 && (out.len - start_len) >= max_out { return false; }
            out.push(sym as u8);
        } else if sym == 256 {
            return true;
        } else {
            let li = sym - 257;
            if li >= 29 { return false; }
            let extra_l = if COMP_LEN_EXTRA[li] > 0 { comp_bitr_get(br, src, COMP_LEN_EXTRA[li]) as i64 } else { 0 };
            let mlen = COMP_LEN_BASE[li] + extra_l;
            let dsym = comp_huff_decode(br, src, distcode);
            if dsym < 0 || dsym >= 30 || br.err { return false; }
            let extra_d = if COMP_DIST_EXTRA[dsym] > 0 { comp_bitr_get(br, src, COMP_DIST_EXTRA[dsym]) as i64 } else { 0 };
            let dist = COMP_DIST_BASE[dsym] + extra_d;
            if br.err || dist <= 0 || dist > (out.len - start_len) { return false; }
            if max_out > 0 && (out.len - start_len) + mlen > max_out { return false; }
            var i: i64 = 0;
            while i < mlen {
                let b = out[out.len - dist];
                out.push(b);
                i += 1;
            }
        }
    }
}

fn sagada_raw_deflate_decompress(src: const u8[:], max_out: i64, out: u8[>..]&) -> bool {
    if src.len <= 0 { return false; }
    let start_len = out.len;
    var br = CompBitReader { .. };
    loop {
        let bfinal = comp_bitr_get(br, src, 1);
        let btype  = comp_bitr_get(br, src, 2);
        if br.err { out.resize(start_len); return false; }

        if btype == 0 {
            br.bitbuf = 0;
            br.bitcnt = 0;
            if br.pos + 4 > src.len { out.resize(start_len); return false; }
            let blen = src[br.pos] | ((src[br.pos + 1] as u16) << 8);
            let nlen = src[br.pos + 2] | ((src[br.pos + 3] as u16) << 8);
            br.pos += 4;
            let ilen = blen as i64;
            if (blen ^ 0xFFFF) != nlen || br.pos + ilen > src.len {
                out.resize(start_len);
                return false;
            }
            if max_out > 0 && (out.len - start_len) + ilen > max_out {
                out.resize(start_len);
                return false;
            }
            out.append(src[br.pos..br.pos + ilen]);
            br.pos += ilen;
        } else if btype == 1 {
            var ll: u8[288] = [0; 288];
            var dl: u8[30]  = [5; 30];
            var i: i64 = 0;
            while i <= 143 { ll[i] = 8; i += 1; }
            while i <= 255 { ll[i] = 9; i += 1; }
            while i <= 279 { ll[i] = 7; i += 1; }
            while i <= 287 { ll[i] = 8; i += 1; }
            var lh = CompHuff { count: [0; 16], symbol: [0; 288] };
            var dh = CompHuff { count: [0; 16], symbol: [0; 288] };
            if !comp_huff_build(lh, ll[..], 0, 288) || !comp_huff_build(dh, dl[..], 0, 30) {
                out.resize(start_len);
                return false;
            }
            if !comp_inflate_codes(br, src, lh, dh, out, start_len, max_out) {
                out.resize(start_len);
                return false;
            }
        } else if btype == 2 {
            let nlen  = (comp_bitr_get(br, src, 5) as i64) + 257;
            let ndist = (comp_bitr_get(br, src, 5) as i64) + 1;
            let ncode = (comp_bitr_get(br, src, 4) as i64) + 4;
            if br.err || nlen > 286 || ndist > 30 {
                out.resize(start_len);
                return false;
            }
            let order: i64[19] = [16, 17, 18, 0, 8, 7, 9, 6, 10, 5, 11, 4, 12, 3, 13, 2, 14, 1, 15];
            var clen: u8[19] = [0; 19];
            var i: i64 = 0;
            while i < ncode {
                clen[order[i]] = comp_bitr_get(br, src, 3) as u8;
                i += 1;
            }
            if br.err { out.resize(start_len); return false; }
            var ch = CompHuff { count: [0; 16], symbol: [0; 288] };
            if !comp_huff_build(ch, clen[..], 0, 19) { out.resize(start_len); return false; }

            var lengths: u8[320] = [0; 320];
            var idx: i64 = 0;
            let total = nlen + ndist;
            while idx < total {
                let sym = comp_huff_decode(br, src, ch);
                if sym < 0 { out.resize(start_len); return false; }
                if sym < 16 {
                    lengths[idx] = sym as u8;
                    idx += 1;
                } else {
                    var rep_val: u8 = 0;
                    var rep_cnt: i64 = 0;
                    if sym == 16 {
                        if idx == 0 { out.resize(start_len); return false; }
                        rep_val = lengths[idx - 1];
                        rep_cnt = 3 + (comp_bitr_get(br, src, 2) as i64);
                    } else if sym == 17 {
                        rep_cnt = 3 + (comp_bitr_get(br, src, 3) as i64);
                    } else {
                        rep_cnt = 11 + (comp_bitr_get(br, src, 7) as i64);
                    }
                    if br.err || idx + rep_cnt > total {
                        out.resize(start_len);
                        return false;
                    }
                    var r: i64 = 0;
                    while r < rep_cnt {
                        lengths[idx] = rep_val;
                        idx += 1;
                        r += 1;
                    }
                }
            }
            var lh = CompHuff { count: [0; 16], symbol: [0; 288] };
            var dh = CompHuff { count: [0; 16], symbol: [0; 288] };
            if !comp_huff_build(lh, lengths[..], 0, nlen) ||
               !comp_huff_build(dh, lengths[..], nlen, ndist) {
                out.resize(start_len);
                return false;
            }
            if !comp_inflate_codes(br, src, lh, dh, out, start_len, max_out) {
                out.resize(start_len);
                return false;
            }
        } else {
            out.resize(start_len);
            return false;
        }
        if bfinal != 0 { break; }
    }
    if br.err { out.resize(start_len); return false; }
    return true;
}

// RFC 1950 zlib-wrapped deflate decompressor with CMF/FLG + Adler-32 verification
fn sagada_deflate_decompress(src: const u8[:], max_out: i64, out: u8[>..]&) -> bool {
    if src.len < 6 { return false; }
    let cmf = src[0];
    let flg = src[1];
    if (cmf & 0x0F) != 8 || (cmf >> 4) > 7 { return false; }
    if ((((cmf as u32) * 256) + flg) % 31) != 0 { return false; }
    if (flg & 0x20) != 0 { return false; } // FDICT not supported

    let start_len = out.len;
    if !sagada_raw_deflate_decompress(src[2..src.len - 4], max_out, out) {
        return false;
    }
    let exp_adler = comp_be32(src, src.len - 4);
    let got_adler = comp_adler32(out[start_len..]);
    if got_adler != exp_adler {
        out.resize(start_len);
        return false;
    }
    return true;
}

fn sagada_gzip_decompress(src: const u8[:], max_out: i64, out: u8[>..]&) -> bool {
    if src.len < 18 { return false; }
    if src[0] != 0x1F || src[1] != 0x8B || src[2] != 0x08 { return false; }
    let flg = src[3];
    var pos: i64 = 10;
    if (flg & 0x04) != 0 {
        if pos + 2 > src.len { return false; }
        let xlen = src[pos] | ((src[pos + 1] as i64) << 8);
        pos += 2 + xlen;
    }
    if (flg & 0x08) != 0 {
        while pos < src.len && src[pos] != 0 { pos += 1; }
        pos += 1;
    }
    if (flg & 0x10) != 0 {
        while pos < src.len && src[pos] != 0 { pos += 1; }
        pos += 1;
    }
    if (flg & 0x02) != 0 {
        pos += 2;
    }
    if pos + 8 > src.len { return false; }

    let start_len = out.len;
    if !sagada_raw_deflate_decompress(src[pos..src.len - 8], max_out, out) {
        return false;
    }
    let produced = out.len - start_len;
    let exp_crc   = comp_le32(src, src.len - 8);
    let exp_isize = comp_le32(src, src.len - 4);
    let got_crc   = comp_crc32(out[start_len..]);
    if got_crc != exp_crc || (((produced as u64) & 0xFFFFFFFF) as u32) != exp_isize {
        out.resize(start_len);
        return false;
    }
    return true;
}

// ============================================================================
// Public Compression API
// ============================================================================

fn raw_deflate_compress(data: const u8[:]) -> u8[>..] {
    var out: u8[>..] = [];
    sagada_raw_deflate_compress(data, out);
    return out;
}

fn raw_deflate_decompress(data: const u8[:], max_out: i64) -> u8[>..], bool {
    var out: u8[>..] = [];
    let ok = sagada_raw_deflate_decompress(data, max_out, out);
    return out, ok;
}

fn raw_deflate_decompress(data: const u8[:]) -> u8[>..], bool {
    return raw_deflate_decompress(data, 64 * 1024 * 1024);
}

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

// ============================================================================
// Response Compression Middleware (LAYER_COMPRESSION)
// ============================================================================

// Parse RFC 9110 §12.4.2 qvalue ("0"["." 0*3DIGIT] | "1"["." 0*3"0"]) into 0..1000, or -1 if invalid.
fn comp_parse_qvalue(raw: const u8[:]) -> i64 {
    var s: i64 = 0;
    var e = raw.len;
    while s < e && (raw[s] == ' ' || raw[s] == '\t') { s += 1; }
    while e > s && (raw[e - 1] == ' ' || raw[e - 1] == '\t') { e -= 1; }
    let v = raw[s..e];
    if v.len == 0 { return -1; }
    if v[0] == '1' {
        if v.len == 1 { return 1000; }
        if v[1] != '.' || v.len > 5 { return -1; }
        var k: i64 = 2;
        while k < v.len {
            if v[k] != '0' { return -1; }
            k += 1;
        }
        return 1000;
    }
    if v[0] == '0' {
        if v.len == 1 { return 0; }
        if v[1] != '.' || v.len > 5 { return -1; }
        var q: i64 = 0;
        var scale: i64 = 100;
        var k: i64 = 2;
        while k < v.len {
            let c = v[k];
            if c < '0' || c > '9' { return -1; }
            q += (c - '0') * scale;
            scale /= 10;
            k += 1;
        }
        return q;
    }
    return -1;
}

// Returns 1 for gzip, 2 for deflate, 0 for none.
// Honors RFC 9110 Accept-Encoding q-values (0..1000), `*` wildcard, and `q=0` exclusions.
fn comp_select_encoding(ae: const u8[:]) -> i64 {
    if ae.len <= 0 { return 0; }
    var q_gzip: i64 = -1;
    var q_deflate: i64 = -1;
    var q_star: i64 = -1;

    var i: i64 = 0;
    while i < ae.len {
        while i < ae.len && (ae[i] == ' ' || ae[i] == '\t' || ae[i] == ',') { i += 1; }
        let start = i;
        while i < ae.len && ae[i] != ',' { i += 1; }
        var end = i;
        while end > start && (ae[end - 1] == ' ' || ae[end - 1] == '\t') { end -= 1; }
        if end <= start { continue; }

        var tok_end = start;
        while tok_end < end && ae[tok_end] != ';' { tok_end += 1; }
        var tok_trim = tok_end;
        while tok_trim > start && (ae[tok_trim - 1] == ' ' || ae[tok_trim - 1] == '\t') { tok_trim -= 1; }

        var q: i64 = 1000;
        var q_valid = true;
        var p = tok_end;
        while p < end {
            if ae[p] == ';' { p += 1; }
            while p < end && (ae[p] == ' ' || ae[p] == '\t') { p += 1; }
            let pstart = p;
            while p < end && ae[p] != ';' { p += 1; }
            var pend = p;
            while pend > pstart && (ae[pend - 1] == ' ' || ae[pend - 1] == '\t') { pend -= 1; }
            if pend > pstart {
                var eq = pstart;
                while eq < pend && ae[eq] != '=' { eq += 1; }
                var ke = eq;
                while ke > pstart && (ae[ke - 1] == ' ' || ae[ke - 1] == '\t') { ke -= 1; }
                if eq < pend && (ke - pstart) == 1 && (ae[pstart] == 'q' || ae[pstart] == 'Q') {
                    let parsed = comp_parse_qvalue(ae[eq + 1..pend]);
                    if parsed < 0 {
                        q_valid = false;
                    } else {
                        q = parsed;
                    }
                    break;
                }
            }
        }
        if !q_valid { continue; }

        let tok = ae[start..tok_trim];
        if sagada_ascii_ieq(tok, "gzip") || sagada_ascii_ieq(tok, "x-gzip") {
            if q_gzip < 0 || q > q_gzip { q_gzip = q; }
        } else if sagada_ascii_ieq(tok, "deflate") {
            if q_deflate < 0 || q > q_deflate { q_deflate = q; }
        } else if tok.len == 1 && tok[0] == '*' {
            if q_star < 0 || q > q_star { q_star = q; }
        }
    }

    let eff_gzip = if q_gzip >= 0 { q_gzip } else if q_star >= 0 { q_star } else { 0 };
    let eff_deflate = if q_deflate >= 0 { q_deflate } else if q_star >= 0 { q_star } else { 0 };
    if eff_gzip <= 0 && eff_deflate <= 0 { return 0; }
    if eff_gzip >= eff_deflate { return 1; }
    return 2;
}

fn comp_append_vary_ae(resp_h: u64) {
    var vary: u8[>..] = [];
    if sagada_resp_header_get(resp_h, "Vary", vary) && vary.len > 0 {
        if !http_contains_token_ci(vary[..], "*") &&
           !http_contains_token_ci(vary[..], "accept-encoding") {
            vary.append(", Accept-Encoding");
            sagada_resp_set_header(resp_h, "Vary", vary[..]);
        }
    } else {
        sagada_resp_set_header(resp_h, "Vary", "Accept-Encoding");
    }
}

fn apply_compression_layer(req_h: u64, resp_h: u64, min_bytes: i64) {
    let status = sagada_resp_status(resp_h);
    if sagada_resp_is_upgraded(resp_h) || status < 200 || status == 204 || status == 304 {
        return;
    }
    if sagada_resp_has_header(resp_h, "Content-Encoding") {
        return;
    }
    let blen = sagada_resp_body_len(resp_h);
    if blen <= 0 || blen < min_bytes {
        return;
    }

    // Response representation varies on Accept-Encoding even when sent uncompressed.
    comp_append_vary_ae(resp_h);

    var ae: u8[>..] = [];
    if !sagada_req_header_get(req_h, "accept-encoding", ae) {
        return;
    }
    let enc = comp_select_encoding(ae[..]);
    if enc == 0 { return; }

    var body: u8[>..] = [];
    sagada_resp_body(resp_h, body);
    var comp: u8[>..] = [];
    if enc == 1 {
        sagada_gzip_compress(body[..], comp);
    } else {
        sagada_deflate_compress(body[..], comp);
    }
    if comp.len > 0 {
        sagada_resp_set_body(resp_h, comp[..]);
        if enc == 1 {
            sagada_resp_set_header(resp_h, "Content-Encoding", "gzip");
        } else {
            sagada_resp_set_header(resp_h, "Content-Encoding", "deflate");
        }
    }
}
