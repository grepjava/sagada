// sagada/cookies.goose — Signed (HMAC-SHA256) & Private/Encrypted (ChaCha20-Poly1305 AEAD)
// Cookie Jar with constant-time verification, cookie-name AAD binding, and key rotation
// (`axum-extra::extract::cookie::{SignedCookieJar, PrivateCookieJar}`).
namespace sagada;

import std;
import .http;
import .extract;
import .response;

extern fn sagada_sha256(data: const u8[:], out: u8[>..]&);
extern fn sagada_hmac_sha256(key: const u8[:], data: const u8[:], out: u8[>..]&);
extern fn sagada_cookie_sign(key: const u8[:], name: const u8[:], value: const u8[:], out: u8[>..]&);
extern fn sagada_cookie_verify(key: const u8[:], name: const u8[:], signed_val: const u8[:], out: u8[>..]&) -> bool;
extern fn sagada_cookie_encrypt(key: const u8[:], name: const u8[:], plaintext: const u8[:], out: u8[>..]&);
extern fn sagada_cookie_decrypt(key: const u8[:], name: const u8[:], sealed: const u8[:], out: u8[>..]&) -> bool;

// ============================================================================
// Standalone Crypto & Cookie Primitives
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
