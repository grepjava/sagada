// sagada/tls.goose — Non-blocking TLS 1.3 / ALPN / SNI engine backed by OpenSSL
// memory BIOs (`src/sagada_tls.c`) so 100% of socket I/O stays on `baguio`.
namespace sagada;

// ============================================================================
// Constants & Flat Handles
// ============================================================================

const TLS_HANDSHAKE_OK: i64      = 1;
const TLS_HANDSHAKE_WANT_IO: i64 = 0;
const TLS_HANDSHAKE_ERR: i64     = -1;

const TLS_IO_WANT_IO: i64 = 0;
const TLS_IO_EOF: i64     = -1;
const TLS_IO_ERR: i64     = -2;

struct TlsConfig {
    handle: u64 = 0,
}

struct TlsConn {
    handle: u64 = 0,
}

// ============================================================================
// Native FFI Declarations (src/sagada_tls.c)
// ============================================================================

extern fn sagada_tls_ctx_create_server(cert_pem: const u8[:], key_pem: const u8[:],
                                       alpn_csv: const u8[:], tls13_only: bool) -> u64;
extern fn sagada_tls_ctx_reload(ctx_h: u64, cert_pem: const u8[:], key_pem: const u8[:]) -> bool;
extern fn sagada_tls_ctx_create_client(alpn_csv: const u8[:], ca_pem: const u8[:],
                                       insecure_skip_verify: bool) -> u64;
extern fn sagada_tls_ctx_destroy(ctx_h: u64);
extern fn sagada_tls_generate_self_signed(cn: const u8[:], cert_pem_out: u8[>..]&, key_pem_out: u8[>..]&) -> bool;

extern fn sagada_tls_conn_create_server(ctx_h: u64) -> u64;
extern fn sagada_tls_conn_create_client(ctx_h: u64, sni: const u8[:]) -> u64;
extern fn sagada_tls_conn_destroy(conn_h: u64);
extern fn sagada_tls_feed_encrypted(conn_h: u64, data: const u8[:]) -> i64;
extern fn sagada_tls_drain_encrypted(conn_h: u64, out: u8[>..]&) -> i64;
extern fn sagada_tls_handshake(conn_h: u64) -> i64;
extern fn sagada_tls_alpn(conn_h: u64, out: u8[>..]&);
extern fn sagada_tls_sni(conn_h: u64, out: u8[>..]&);
extern fn sagada_tls_version(conn_h: u64, out: u8[>..]&);
extern fn sagada_tls_read_plain(conn_h: u64, max_bytes: i64, out: u8[>..]&) -> i64;
extern fn sagada_tls_write_plain(conn_h: u64, data: const u8[:]) -> i64;
extern fn sagada_tls_shutdown(conn_h: u64);
extern fn sagada_tls_rx_append(conn_h: u64, data: const u8[:]);
extern fn sagada_tls_rx_len(conn_h: u64) -> i64;
extern fn sagada_tls_rx_peek(conn_h: u64, out: u8[>..]&);
extern fn sagada_tls_rx_consume(conn_h: u64, n: i64);

// ============================================================================
// Ergonomic Goose API
// ============================================================================

// Generate an ephemeral self-signed ECDSA P-256 X.509 certificate + PEM key in memory.
fn tls_generate_self_signed(cn: const u8[:]) -> u8[>..], u8[>..], bool {
    var cert: u8[>..] = [];
    var key: u8[>..]  = [];
    let ok = sagada_tls_generate_self_signed(cn, cert, key);
    return cert, key, ok;
}

// Create a server TLS context (TLS 1.3 preferred, TLS 1.2 compatible) advertising `alpn_csv`
// (e.g. "h2,http/1.1" or "http/1.1").
fn tls_server_new(cert_pem: const u8[:], key_pem: const u8[:], alpn_csv: const u8[:]) -> TlsConfig {
    return TlsConfig { handle: sagada_tls_ctx_create_server(cert_pem, key_pem, alpn_csv, false) };
}

// Create a strict TLS 1.3-only server TLS context.
fn tls_server_new_tls13(cert_pem: const u8[:], key_pem: const u8[:], alpn_csv: const u8[:]) -> TlsConfig {
    return TlsConfig { handle: sagada_tls_ctx_create_server(cert_pem, key_pem, alpn_csv, true) };
}

// Zero-downtime certificate & private key hot-reload on a live server TlsConfig.
fn tls_reload(cfg: TlsConfig, cert_pem: const u8[:], key_pem: const u8[:]) -> bool {
    return sagada_tls_ctx_reload(cfg.handle, cert_pem, key_pem);
}

// Create a client TLS context with ALPN offer list and optional custom CA PEM.
fn tls_client_new(alpn_csv: const u8[:], ca_pem: const u8[:], insecure_skip_verify: bool) -> TlsConfig {
    return TlsConfig { handle: sagada_tls_ctx_create_client(alpn_csv, ca_pem, insecure_skip_verify) };
}

fn tls_destroy(cfg: TlsConfig) {
    if cfg.handle != 0 {
        sagada_tls_ctx_destroy(cfg.handle);
    }
}

fn tls_conn_server(cfg: TlsConfig) -> TlsConn {
    return TlsConn { handle: sagada_tls_conn_create_server(cfg.handle) };
}

fn tls_conn_client(cfg: TlsConfig, sni: const u8[:]) -> TlsConn {
    return TlsConn { handle: sagada_tls_conn_create_client(cfg.handle, sni) };
}

fn tls_conn_destroy(conn: TlsConn) {
    if conn.handle != 0 {
        sagada_tls_conn_destroy(conn.handle);
    }
}

fn tls_feed_encrypted(conn: TlsConn, data: const u8[:]) -> i64 {
    return sagada_tls_feed_encrypted(conn.handle, data);
}

fn tls_drain_encrypted(conn: TlsConn) -> u8[>..] {
    var out: u8[>..] = [];
    let _ = sagada_tls_drain_encrypted(conn.handle, out);
    return out;
}

fn tls_handshake(conn: TlsConn) -> i64 {
    return sagada_tls_handshake(conn.handle);
}

fn tls_alpn(conn: TlsConn) -> u8[>..] {
    var out: u8[>..] = [];
    sagada_tls_alpn(conn.handle, out);
    return out;
}

fn tls_sni(conn: TlsConn) -> u8[>..] {
    var out: u8[>..] = [];
    sagada_tls_sni(conn.handle, out);
    return out;
}

fn tls_version(conn: TlsConn) -> u8[>..] {
    var out: u8[>..] = [];
    sagada_tls_version(conn.handle, out);
    return out;
}

fn tls_read_plain(conn: TlsConn, max_bytes: i64) -> u8[>..], i64 {
    var out: u8[>..] = [];
    let rc = sagada_tls_read_plain(conn.handle, max_bytes, out);
    return out, rc;
}

fn tls_write_plain(conn: TlsConn, data: const u8[:]) -> i64 {
    return sagada_tls_write_plain(conn.handle, data);
}

fn tls_shutdown(conn: TlsConn) {
    if conn.handle != 0 {
        sagada_tls_shutdown(conn.handle);
    }
}
