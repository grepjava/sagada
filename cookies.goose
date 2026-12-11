// sagada/cookies.goose — Signed (HMAC-SHA256) & Private/Encrypted (ChaCha20-Poly1305 AEAD)
// Cookie Jar with constant-time verification, cookie-name AAD binding, and key rotation
// (`axum-extra::extract::cookie::{SignedCookieJar, PrivateCookieJar}`).
namespace sagada;

import baguio from "../baguio";

import std;
import base64;
import .http;
import .extract;
import .response;

extern fn sagada_random_bytes(n: i64, out: u8[>..]&) -> bool;
extern fn sagada_sha256(data: const u8[:], out: u8[>..]&);
extern fn sagada_hmac_sha256(key: const u8[:], data: const u8[:], out: u8[>..]&);
extern fn sagada_aead_seal(key32: const u8[:], nonce12: const u8[:],
                           aad: const u8[:], plaintext: const u8[:], out: u8[>..]&) -> bool;
extern fn sagada_aead_open(key32: const u8[:], nonce12: const u8[:],
                           aad: const u8[:], ct_and_tag: const u8[:], out: u8[>..]&) -> bool;

// ============================================================================
// Pure-Goose Base64URL (RFC 4648 §5, unpadded) & Helpers
// ============================================================================

fn cookie_b64url_encode(src: const u8[:], out: u8[>..]&) {
    let start = out.len;
    base64::encode(out, src);
    var i = start;
    while i < out.len {
        if out[i] == '+' { out[i] = '-'; }
        else if out[i] == '/' { out[i] = '_'; }
        i += 1;
    }
    while out.len > start && out[out.len - 1] == '=' {
        out.resize(out.len - 1);
    }
}

fn cookie_b64url_decode(src: const u8[:], out: u8[>..]&) -> bool {
    if src.len % 4 == 1 { return false; }
    var std_b64: u8[>..] = [];
    var i: i64 = 0;
    while i < src.len {
        let c = src[i];
        if c == '+' || c == '/' || c == '=' { return false; }
        if c == '-' { std_b64.push('+'); }
        else if c == '_' { std_b64.push('/'); }
        else { std_b64.push(c); }
        i += 1;
    }
    while std_b64.len % 4 != 0 {
        std_b64.push('=');
    }
    return base64::decode(out, std_b64[..]);
}

fn cookie_ct_eq(a: const u8[:], b: const u8[:]) -> bool {
    if a.len != b.len { return false; }
    var diff: u8 = 0;
    var i: i64 = 0;
    while i < a.len {
        diff |= a[i] ^ b[i];
        i += 1;
    }
    return diff == 0;
}

fn cookie_derive_key32(key: const u8[:]) -> u8[>..] {
    var k32: u8[>..] = [];
    if key.len == 32 {
        k32.append(key);
        return k32;
    }
    sagada_sha256(key, k32);
    return k32;
}

// ============================================================================
// Standalone Crypto & Cookie Wire Codec
// ============================================================================

fn sha256(data: const u8[:]) -> u8[>..] {
    var out: u8[>..] = [];
    sagada_sha256(data, out);
    return out;
}

fn hmac_sha256(key: const u8[:], data: const u8[:]) -> u8[>..] {
    var out: u8[>..] = [];
    sagada_hmac_sha256(key, data, out);
    return out;
}

// Signed cookie wire format: `<base64url(hmac_sha256(key32, name + "=" + value))>.<value>`
fn sagada_cookie_sign(key: const u8[:], name: const u8[:], value: const u8[:], out: u8[>..]&) {
    let k32 = cookie_derive_key32(key);
    var msg: u8[>..] = [];
    msg.append(name);
    msg.push('=');
    msg.append(value);
    var mac: u8[>..] = [];
    sagada_hmac_sha256(k32[..], msg[..], mac);
    cookie_b64url_encode(mac[..], out);
    out.push('.');
    out.append(value);
}

fn sagada_cookie_verify(key: const u8[:], name: const u8[:], signed_val: const u8[:], out: u8[>..]&) -> bool {
    if signed_val.len < 44 { return false; }
    if signed_val[43] != '.' { return false; }
    var got_mac: u8[>..] = [];
    if !cookie_b64url_decode(signed_val[..43], got_mac) || got_mac.len != 32 {
        return false;
    }
    let val = signed_val[44..];
    let k32 = cookie_derive_key32(key);
    var msg: u8[>..] = [];
    msg.append(name);
    msg.push('=');
    msg.append(val);
    var exp_mac: u8[>..] = [];
    sagada_hmac_sha256(k32[..], msg[..], exp_mac);
    if !cookie_ct_eq(got_mac[..], exp_mac[..]) {
        return false;
    }
    out.append(val);
    return true;
}

// Private (encrypted) cookie wire format: `base64url(nonce[12] || ciphertext || tag[16])`
// with AAD = cookie name (prevents cross-cookie transplant attacks).
fn sagada_cookie_encrypt(key: const u8[:], name: const u8[:], plaintext: const u8[:], out: u8[>..]&) {
    let k32 = cookie_derive_key32(key);
    var raw: u8[>..] = [];
    if !sagada_random_bytes(12, raw) || raw.len != 12 { return; }
    var nonce: u8[12] = [0; 12];
    var i: i64 = 0;
    while i < 12 { nonce[i] = raw[i]; i += 1; }
    if !sagada_aead_seal(k32[..], nonce[..], name, plaintext, raw) {
        return;
    }
    cookie_b64url_encode(raw[..], out);
}

fn sagada_cookie_decrypt(key: const u8[:], name: const u8[:], sealed: const u8[:], out: u8[>..]&) -> bool {
    if sealed.len <= 0 { return false; }
    var raw: u8[>..] = [];
    if !cookie_b64url_decode(sealed, raw) || raw.len < 28 {
        return false;
    }
    let k32 = cookie_derive_key32(key);
    return sagada_aead_open(k32[..], raw[..12], name, raw[12..], out);
}

fn cookie_sign(key: const u8[:], name: const u8[:], value: const u8[:]) -> u8[>..] {
    var out: u8[>..] = [];
    sagada_cookie_sign(key, name, value, out);
    return out;
}

fn cookie_verify(key: const u8[:], name: const u8[:], signed_val: const u8[:]) -> u8[>..], bool {
    var out: u8[>..] = [];
    let ok = sagada_cookie_verify(key, name, signed_val, out);
    return out, ok;
}

fn cookie_encrypt(key: const u8[:], name: const u8[:], plaintext: const u8[:]) -> u8[>..] {
    var out: u8[>..] = [];
    sagada_cookie_encrypt(key, name, plaintext, out);
    return out;
}

fn cookie_decrypt(key: const u8[:], name: const u8[:], sealed: const u8[:]) -> u8[>..], bool {
    var out: u8[>..] = [];
    let ok = sagada_cookie_decrypt(key, name, sealed, out);
    return out, ok;
}

// ============================================================================
// Signed Cookie Jar (HMAC-SHA256)
// ============================================================================

fn set_signed_cookie(r: Response, key: const u8[:], name: const u8[:], value: const u8[:],
                     path: const u8[:], max_age: i64, http_only: bool, secure: bool,
                     same_site: const u8[:]) -> Response {
    let signed = cookie_sign(key, name, value);
    return set_cookie(r, name, signed[..], path, max_age, http_only, secure, same_site);
}

fn set_signed_cookie(r: Response, key: const u8[:], name: const u8[:], value: const u8[:]) -> Response {
    return set_signed_cookie(r, key, name, value, "/", -1, true, false, "Lax");
}

fn signed_cookie(ctx: Context, key: const u8[:], name: const u8[:]) -> u8[>..], bool {
    var out: u8[>..] = [];
    let raw, ok = cookie(ctx, name);
    if !ok { return out, false; }
    let vok = sagada_cookie_verify(key, name, raw[..], out);
    return out, vok;
}

// Key-rotation verification: tries `primary_key`, falls back to `fallback_key`.
fn signed_cookie_rotate(ctx: Context, primary_key: const u8[:], fallback_key: const u8[:],
                        name: const u8[:]) -> u8[>..], bool {
    var out: u8[>..] = [];
    let raw, ok = cookie(ctx, name);
    if !ok { return out, false; }
    if sagada_cookie_verify(primary_key, name, raw[..], out) {
        return out, true;
    }
    if fallback_key.len > 0 {
        let vok = sagada_cookie_verify(fallback_key, name, raw[..], out);
        return out, vok;
    }
    return out, false;
}

// ============================================================================
// Private / Encrypted Cookie Jar (ChaCha20-Poly1305 AEAD, AAD = cookie name)
// ============================================================================

fn set_private_cookie(r: Response, key: const u8[:], name: const u8[:], value: const u8[:],
                      path: const u8[:], max_age: i64, http_only: bool, secure: bool,
                      same_site: const u8[:]) -> Response {
    let sealed = cookie_encrypt(key, name, value);
    if sealed.len == 0 { return r; }
    return set_cookie(r, name, sealed[..], path, max_age, http_only, secure, same_site);
}

fn set_private_cookie(r: Response, key: const u8[:], name: const u8[:], value: const u8[:]) -> Response {
    return set_private_cookie(r, key, name, value, "/", -1, true, false, "Lax");
}

fn private_cookie(ctx: Context, key: const u8[:], name: const u8[:]) -> u8[>..], bool {
    var out: u8[>..] = [];
    let raw, ok = cookie(ctx, name);
    if !ok { return out, false; }
    let dok = sagada_cookie_decrypt(key, name, raw[..], out);
    return out, dok;
}

// Key-rotation decryption: tries `primary_key`, falls back to `fallback_key`.
fn private_cookie_rotate(ctx: Context, primary_key: const u8[:], fallback_key: const u8[:],
                         name: const u8[:]) -> u8[>..], bool {
    var out: u8[>..] = [];
    let raw, ok = cookie(ctx, name);
    if !ok { return out, false; }
    if sagada_cookie_decrypt(primary_key, name, raw[..], out) {
        return out, true;
    }
    if fallback_key.len > 0 {
        let dok = sagada_cookie_decrypt(fallback_key, name, raw[..], out);
        return out, dok;
    }
    return out, false;
}
