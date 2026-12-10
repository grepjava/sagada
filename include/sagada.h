/* sagada.h — Axum-inspired ergonomic async web framework engine for Goose
 * (built on top of baguio's work-stealing async runtime & I/O reactor).
 *
 * Native C11 modules provide:
 *   - High-speed HTTP/1.1 request parser (request line, headers, Content-Length,
 *     Transfer-Encoding: chunked, Expect: 100-continue), URL/query/form/cookie/
 *     multipart extractors, and zero-copy Response serializer (sagada_http.c).
 *   - Compressed radix-tree Router (matchit-inspired) supporting :param, {param},
 *     *wildcard, {*wildcard}, method bitmasks, automatic 405+Allow & HEAD,
 *     nest, merge, fallback, and composable Tower-style layer stacks (sagada_router.c).
 *   - Thread-safe StateStore (rwlock KV, atomic counters, handle registry),
 *     token-bucket RateLimiter, and lock-free ServerMetrics (sagada_state.c).
 *   - RFC 6455 WebSocket handshake (SHA-1 + Base64) and frame codec (sagada_ws.c).
 */

#ifndef SAGADA_H
#define SAGADA_H

#include <stdint.h>
#include <stdbool.h>
#include "goose.h"

#ifdef __cplusplus
extern "C" {
#endif

/* Goose `const u8[:]` slice layout across extern fn (spec §7.10). */
typedef struct {
    const uint8_t *data;
    int64_t len;
} sagada_bytes_t;

/* ==========================================================================
 * HTTP Methods
 * ========================================================================== */

#define SAGADA_METHOD_ANY      0
#define SAGADA_METHOD_GET      1
#define SAGADA_METHOD_POST     2
#define SAGADA_METHOD_PUT      3
#define SAGADA_METHOD_PATCH    4
#define SAGADA_METHOD_DELETE   5
#define SAGADA_METHOD_HEAD     6
#define SAGADA_METHOD_OPTIONS  7
#define SAGADA_METHOD_TRACE    8
#define SAGADA_METHOD_CONNECT  9

/* Parse status codes for incremental HTTP parsing */
#define SAGADA_PARSE_OK          0
#define SAGADA_PARSE_INCOMPLETE  1
#define SAGADA_PARSE_ERROR      -1

/* Route match status codes */
#define SAGADA_MATCH_OK          0
#define SAGADA_MATCH_NOT_FOUND   1
#define SAGADA_MATCH_METHOD_NA   2

/* Built-in layer kinds */
#define SAGADA_LAYER_CUSTOM            1
#define SAGADA_LAYER_REQUEST_ID        2
#define SAGADA_LAYER_TRACE             3
#define SAGADA_LAYER_CORS              4
#define SAGADA_LAYER_BODY_LIMIT        5
#define SAGADA_LAYER_TIMEOUT           6
#define SAGADA_LAYER_CONCURRENCY       7
#define SAGADA_LAYER_RATE_LIMIT        8
#define SAGADA_LAYER_SET_HEADER        9
#define SAGADA_LAYER_NORMALIZE_PATH    10
#define SAGADA_LAYER_COMPRESSION       11
#define SAGADA_LAYER_TRACE_CONTEXT     12
#define SAGADA_LAYER_TRACE_JSON        13

/* WebSocket frame kinds */
#define SAGADA_WS_INCOMPLETE  0
#define SAGADA_WS_TEXT        1
#define SAGADA_WS_BINARY      2
#define SAGADA_WS_CLOSE       8
#define SAGADA_WS_PING        9
#define SAGADA_WS_PONG        10
#define SAGADA_WS_ERROR      -1
#define SAGADA_WS_EOF        -2

/* HTTP/2 frame types (RFC 9113 Section 6) */
#define SAGADA_H2_DATA          0
#define SAGADA_H2_HEADERS       1
#define SAGADA_H2_PRIORITY      2
#define SAGADA_H2_RST_STREAM    3
#define SAGADA_H2_SETTINGS      4
#define SAGADA_H2_PUSH_PROMISE  5
#define SAGADA_H2_PING          6
#define SAGADA_H2_GOAWAY        7
#define SAGADA_H2_WINDOW_UPDATE 8
#define SAGADA_H2_CONTINUATION  9

/* HTTP/2 frame flags */
#define SAGADA_H2_FLAG_END_STREAM  0x01
#define SAGADA_H2_FLAG_ACK         0x01
#define SAGADA_H2_FLAG_END_HEADERS 0x04
#define SAGADA_H2_FLAG_PADDED      0x08
#define SAGADA_H2_FLAG_PRIORITY    0x20

/* ==========================================================================
 * HTTP Request API (src/sagada_http.c)
 * ========================================================================== */

uint64_t sagada_req_create(void);
void     sagada_req_destroy(uint64_t req_h);
void     sagada_req_reset(uint64_t req_h);

/* Parse HTTP/1.x request line + headers from raw bytes.
 * Returns:
 *   > 0 : bytes consumed for head (body starts at this offset)
 *     0 : incomplete (need more bytes)
 *   < 0 : parse error (negated HTTP status code, e.g., -400, -414, -431)
 */
int64_t  sagada_req_parse_head(uint64_t req_h, sagada_bytes_t data,
                               int64_t max_headers, int64_t max_header_bytes,
                               int64_t max_uri_bytes);
/* Incremental line-by-line head accumulator (pairs cleanly with baguio::BufReader::read_line).
 * Returns: 0 = need more lines, 1 = head complete & parsed, < 0 = negated HTTP status. */
int64_t  sagada_req_feed_head_line(uint64_t req_h, sagada_bytes_t line,
                                   int64_t max_headers, int64_t max_header_bytes,
                                   int64_t max_uri_bytes);

/* Direct construction (used by in-memory TestClient & unit tests). */
void     sagada_req_init_direct(uint64_t req_h, int64_t method,
                                sagada_bytes_t target, sagada_bytes_t body);
void     sagada_req_add_header(uint64_t req_h, sagada_bytes_t key, sagada_bytes_t val);

/* Body feeding (fixed Content-Length or incremental Transfer-Encoding: chunked). */
int64_t  sagada_req_append_body(uint64_t req_h, sagada_bytes_t data, int64_t max_body_bytes);
/* Feed chunked bytes. Writes consumed byte count into *consumed_out.
 * Returns: 1 = chunked stream complete, 0 = need more bytes, < 0 = negated HTTP status (-400, -413). */
int64_t  sagada_req_feed_chunked(uint64_t req_h, sagada_bytes_t data,
                                 int64_t max_body_bytes, int64_t *consumed_out);

/* Request metadata getters */
int64_t  sagada_req_method(uint64_t req_h);
int64_t  sagada_req_http_minor(uint64_t req_h);
int64_t  sagada_req_proto(uint64_t req_h);
void     sagada_req_set_proto(uint64_t req_h, int64_t proto_ver);
bool     sagada_req_keep_alive(uint64_t req_h);
bool     sagada_req_is_chunked(uint64_t req_h);
bool     sagada_req_expect_continue(uint64_t req_h);
int64_t  sagada_req_content_length(uint64_t req_h);
void     sagada_req_uri(uint64_t req_h, gs_rref out);
void     sagada_req_path(uint64_t req_h, gs_rref out);
void     sagada_req_raw_query(uint64_t req_h, gs_rref out);
void     sagada_req_matched_path(uint64_t req_h, gs_rref out);
void     sagada_req_set_matched_path(uint64_t req_h, sagada_bytes_t tmpl);
void     sagada_req_set_path(uint64_t req_h, sagada_bytes_t new_path);
int64_t  sagada_req_peer_port(uint64_t req_h);
void     sagada_req_set_peer_port(uint64_t req_h, int64_t port);
int64_t  sagada_req_start_ns(uint64_t req_h);
void     sagada_req_set_start_ns(uint64_t req_h, int64_t ns);

/* Headers */
int64_t  sagada_req_header_count(uint64_t req_h);
bool     sagada_req_header_get(uint64_t req_h, sagada_bytes_t key, gs_rref out);
int64_t  sagada_req_header_count_for(uint64_t req_h, sagada_bytes_t key);
bool     sagada_req_header_get_at(uint64_t req_h, sagada_bytes_t key, int64_t idx, gs_rref out);
bool     sagada_req_header_key_at(uint64_t req_h, int64_t idx, gs_rref out);
bool     sagada_req_header_val_at(uint64_t req_h, int64_t idx, gs_rref out);

/* Body */
int64_t  sagada_req_body_len(uint64_t req_h);
void     sagada_req_body(uint64_t req_h, gs_rref out);

/* Path parameters (captured by router) */
void     sagada_req_clear_params(uint64_t req_h);
void     sagada_req_add_param(uint64_t req_h, sagada_bytes_t key, sagada_bytes_t val);
int64_t  sagada_req_param_count(uint64_t req_h);
bool     sagada_req_param_get(uint64_t req_h, sagada_bytes_t key, gs_rref out);

/* Query parameters (URL-decoded, lazy-parsed) */
int64_t  sagada_req_query_count(uint64_t req_h);
bool     sagada_req_query_get(uint64_t req_h, sagada_bytes_t key, gs_rref out);
int64_t  sagada_req_query_count_for(uint64_t req_h, sagada_bytes_t key);
bool     sagada_req_query_get_at(uint64_t req_h, sagada_bytes_t key, int64_t idx, gs_rref out);

/* Cookies (lazy-parsed from Cookie header) */
bool     sagada_req_cookie_get(uint64_t req_h, sagada_bytes_t name, gs_rref out);

/* Form (application/x-www-form-urlencoded, lazy-parsed) */
bool     sagada_req_form_get(uint64_t req_h, sagada_bytes_t key, gs_rref out);

/* Multipart (multipart/form-data, lazy-parsed) */
int64_t  sagada_req_multipart_count(uint64_t req_h);
bool     sagada_req_multipart_name(uint64_t req_h, int64_t idx, gs_rref out);
bool     sagada_req_multipart_filename(uint64_t req_h, int64_t idx, gs_rref out);
bool     sagada_req_multipart_content_type(uint64_t req_h, int64_t idx, gs_rref out);
bool     sagada_req_multipart_data(uint64_t req_h, int64_t idx, gs_rref out);

/* Per-request Extensions (middleware -> handler) */
void     sagada_req_ext_set(uint64_t req_h, sagada_bytes_t key, sagada_bytes_t val);
bool     sagada_req_ext_get(uint64_t req_h, sagada_bytes_t key, gs_rref out);
void     sagada_req_ext_set_i64(uint64_t req_h, sagada_bytes_t key, int64_t val);
bool     sagada_req_ext_get_i64(uint64_t req_h, sagada_bytes_t key, int64_t *val_out);

/* URL / string / parsing helpers */
void     sagada_url_decode(sagada_bytes_t in, bool plus_as_space, gs_rref out);
void     sagada_url_encode(sagada_bytes_t in, gs_rref out);
bool     sagada_parse_i64(sagada_bytes_t s, int64_t *out_val);
bool     sagada_parse_f64(sagada_bytes_t s, double *out_val);
void     sagada_status_reason(int64_t status, gs_rref out);
int64_t  sagada_method_parse(sagada_bytes_t s);
void     sagada_method_to_str(int64_t method, gs_rref out);
bool     sagada_ascii_ieq(sagada_bytes_t a, sagada_bytes_t b);
bool     sagada_ascii_istarts_with(sagada_bytes_t s, sagada_bytes_t prefix);
void     sagada_base64_encode(sagada_bytes_t in, gs_rref out);
bool     sagada_base64_decode(sagada_bytes_t in, gs_rref out);

/* ==========================================================================
 * HTTP Response API (src/sagada_http.c)
 * ========================================================================== */

uint64_t sagada_resp_create(int64_t status);
void     sagada_resp_destroy(uint64_t resp_h);
void     sagada_resp_set_status(uint64_t resp_h, int64_t status);
int64_t  sagada_resp_status(uint64_t resp_h);
void     sagada_resp_set_header(uint64_t resp_h, sagada_bytes_t key, sagada_bytes_t val);
void     sagada_resp_append_header(uint64_t resp_h, sagada_bytes_t key, sagada_bytes_t val);
bool     sagada_resp_has_header(uint64_t resp_h, sagada_bytes_t key);
bool     sagada_resp_header_get(uint64_t resp_h, sagada_bytes_t key, gs_rref out);
int64_t  sagada_resp_header_count(uint64_t resp_h);
bool     sagada_resp_header_key_at(uint64_t resp_h, int64_t idx, gs_rref out);
bool     sagada_resp_header_val_at(uint64_t resp_h, int64_t idx, gs_rref out);
void     sagada_resp_set_body(uint64_t resp_h, sagada_bytes_t data);
void     sagada_resp_append_body(uint64_t resp_h, sagada_bytes_t data);
int64_t  sagada_resp_body_len(uint64_t resp_h);
void     sagada_resp_body(uint64_t resp_h, gs_rref out);
void     sagada_resp_set_upgraded(uint64_t resp_h, bool upgraded);
bool     sagada_resp_is_upgraded(uint64_t resp_h);
void     sagada_resp_set_head_only(uint64_t resp_h, bool head_only);
void     sagada_resp_set_close(uint64_t resp_h, bool close_conn);
bool     sagada_resp_should_close(uint64_t resp_h);
void     sagada_resp_serialize(uint64_t resp_h, bool keep_alive, gs_rref out);

/* ==========================================================================
 * Radix-Tree Router & Layers API (src/sagada_router.c)
 * ========================================================================== */

uint64_t sagada_router_create(void);
void     sagada_router_destroy(uint64_t router_h);

/* Add route for method (or SAGADA_METHOD_ANY). Returns route_id (>= 1) or -1 on error. */
int64_t  sagada_router_add(uint64_t router_h, int64_t method,
                           sagada_bytes_t pattern, int64_t handler_id);

/* Fallbacks */
void     sagada_router_set_fallback(uint64_t router_h, int64_t handler_id);
void     sagada_router_set_method_not_allowed(uint64_t router_h, int64_t handler_id);

/* Composition: nest & merge (sub_router is cloned into parent; caller still owns sub_router). */
bool     sagada_router_nest(uint64_t router_h, sagada_bytes_t prefix, uint64_t sub_router_h);
bool     sagada_router_merge(uint64_t router_h, uint64_t other_router_h);

/* Attach shared StateStore handle (u64) to router */
void     sagada_router_set_state(uint64_t router_h, uint64_t state_h);
uint64_t sagada_router_state(uint64_t router_h);

/* Attach layers to router (applies to all routes) or to a specific route_id (route_id > 0).
 * Layers added later wrap layers added earlier (exact Tower/Axum outer-to-inner semantics!). */
void     sagada_router_add_custom_layer(uint64_t router_h, int64_t route_id, int64_t mw_id);
void     sagada_router_add_request_id_layer(uint64_t router_h, int64_t route_id,
                                            sagada_bytes_t header_name);
void     sagada_router_add_trace_layer(uint64_t router_h, int64_t route_id, bool enabled);
void     sagada_router_add_cors_layer(uint64_t router_h, int64_t route_id,
                                      sagada_bytes_t allow_origin,
                                      sagada_bytes_t allow_methods,
                                      sagada_bytes_t allow_headers,
                                      sagada_bytes_t expose_headers,
                                      bool allow_credentials,
                                      int64_t max_age_secs);
void     sagada_router_add_body_limit_layer(uint64_t router_h, int64_t route_id, int64_t max_bytes);
void     sagada_router_add_timeout_layer(uint64_t router_h, int64_t route_id, int64_t timeout_ms);
void     sagada_router_add_concurrency_layer(uint64_t router_h, int64_t route_id, uint64_t sem_handle);
void     sagada_router_add_rate_limit_layer(uint64_t router_h, int64_t route_id, uint64_t limiter_handle);
void     sagada_router_add_set_header_layer(uint64_t router_h, int64_t route_id,
                                            sagada_bytes_t key, sagada_bytes_t val,
                                            bool only_if_missing);
void     sagada_router_add_normalize_path_layer(uint64_t router_h, int64_t route_id);
void     sagada_router_add_compression_layer(uint64_t router_h, int64_t route_id, int64_t min_bytes);
void     sagada_router_add_trace_context_layer(uint64_t router_h, int64_t route_id);
void     sagada_router_add_trace_json_layer(uint64_t router_h, int64_t route_id,
                                            uint64_t sink_handle, bool emit_stderr);

/* Query effective router-level limits before body read */
int64_t  sagada_router_max_body_bytes(uint64_t router_h, int64_t route_id, int64_t default_limit);
int64_t  sagada_router_timeout_ms(uint64_t router_h, int64_t route_id, int64_t default_timeout_ms);
uint64_t sagada_router_concurrency_sem(uint64_t router_h, int64_t route_id);
bool     sagada_router_has_normalize_path(uint64_t router_h);
int64_t  sagada_router_route_count(uint64_t router_h);

/* Route matching: fills req_h params + matched_path.
 * Returns SAGADA_MATCH_OK / SAGADA_MATCH_NOT_FOUND / SAGADA_MATCH_METHOD_NA.
 * Writes matched handler_id, route_id, allow_mask (for 405), and is_head_fallback. */
int64_t  sagada_router_match(uint64_t router_h, uint64_t req_h,
                             int64_t *handler_id_out, int64_t *route_id_out,
                             int64_t *allow_mask_out, bool *head_fallback_out);

/* Layer inspection for resolved route (ordered outermost [0] -> innermost [count-1]) */
int64_t  sagada_router_layer_count(uint64_t router_h, int64_t route_id);
int64_t  sagada_router_layer_kind(uint64_t router_h, int64_t route_id, int64_t idx);
int64_t  sagada_router_layer_param_i64(uint64_t router_h, int64_t route_id, int64_t idx);
uint64_t sagada_router_layer_param_u64(uint64_t router_h, int64_t route_id, int64_t idx);

/* Execute built-in layer BEFORE phase (idx in [0..count-1]).
 * Returns 0 to continue, or a non-zero Response handle to short-circuit (e.g., CORS preflight, 429, 413). */
uint64_t sagada_router_run_layer_before(uint64_t router_h, int64_t route_id, int64_t idx,
                                        uint64_t req_h, uint64_t metrics_h);
/* Execute built-in layer AFTER phase (idx in [count-1..0]). Mutates resp_h in place. */
void     sagada_router_run_layer_after(uint64_t router_h, int64_t route_id, int64_t idx,
                                       uint64_t req_h, uint64_t resp_h, int64_t elapsed_us);

/* Format Allow header from method bitmask */
void     sagada_format_allow_header(int64_t allow_mask, gs_rref out);

/* ==========================================================================
 * Thread-Safe StateStore, RateLimiter & ServerMetrics (src/sagada_state.c)
 * ========================================================================== */

uint64_t sagada_state_create(void);
void     sagada_state_destroy(uint64_t state_h);

void     sagada_state_set_str(uint64_t state_h, sagada_bytes_t key, sagada_bytes_t val);
bool     sagada_state_get_str(uint64_t state_h, sagada_bytes_t key, gs_rref out);
bool     sagada_state_remove_str(uint64_t state_h, sagada_bytes_t key);
bool     sagada_state_contains_str(uint64_t state_h, sagada_bytes_t key);
int64_t  sagada_state_str_count(uint64_t state_h);
void     sagada_state_str_keys(uint64_t state_h, gs_rref out); /* newline-delimited keys */

void     sagada_state_set_i64(uint64_t state_h, sagada_bytes_t key, int64_t val);
bool     sagada_state_get_i64(uint64_t state_h, sagada_bytes_t key, int64_t *val_out);
int64_t  sagada_state_incr(uint64_t state_h, sagada_bytes_t key, int64_t delta);

void     sagada_state_set_handle(uint64_t state_h, sagada_bytes_t key, uint64_t handle);
bool     sagada_state_get_handle(uint64_t state_h, sagada_bytes_t key, uint64_t *handle_out);

/* Token-bucket RateLimiter */
uint64_t sagada_limiter_create(int64_t capacity, int64_t refill_per_sec);
void     sagada_limiter_destroy(uint64_t lim_h);
bool     sagada_limiter_try_acquire(uint64_t lim_h, int64_t tokens);
int64_t  sagada_limiter_retry_after_secs(uint64_t lim_h);

/* ServerMetrics */
uint64_t sagada_metrics_create(void);
void     sagada_metrics_destroy(uint64_t m_h);
void     sagada_metrics_on_conn_open(uint64_t m_h);
void     sagada_metrics_on_conn_close(uint64_t m_h);
void     sagada_metrics_on_request(uint64_t m_h, int64_t status, int64_t bytes_in, int64_t bytes_out);
void     sagada_metrics_on_ws_upgrade(uint64_t m_h);
void     sagada_metrics_on_sse_start(uint64_t m_h);
void     sagada_metrics_on_timeout(uint64_t m_h);
void     sagada_metrics_on_rate_limited(uint64_t m_h);
void     sagada_metrics_on_body_limit(uint64_t m_h);
void     sagada_metrics_on_request_proto(uint64_t m_h, int64_t proto_ver, int64_t status,
                                         int64_t bytes_in, int64_t bytes_out, int64_t duration_us);
void     sagada_metrics_observe_duration_us(uint64_t m_h, int64_t duration_us);
void     sagada_metrics_on_wt_session(uint64_t m_h);
void     sagada_metrics_on_wt_datagram(uint64_t m_h, bool is_tx);
void     sagada_metrics_on_rufh_event(uint64_t m_h, int64_t kind);

int64_t  sagada_metrics_total_requests(uint64_t m_h);
int64_t  sagada_metrics_active_conns(uint64_t m_h);
int64_t  sagada_metrics_total_conns(uint64_t m_h);
int64_t  sagada_metrics_status_2xx(uint64_t m_h);
int64_t  sagada_metrics_status_3xx(uint64_t m_h);
int64_t  sagada_metrics_status_4xx(uint64_t m_h);
int64_t  sagada_metrics_status_5xx(uint64_t m_h);
int64_t  sagada_metrics_bytes_in(uint64_t m_h);
int64_t  sagada_metrics_bytes_out(uint64_t m_h);
int64_t  sagada_metrics_ws_upgrades(uint64_t m_h);
int64_t  sagada_metrics_sse_streams(uint64_t m_h);
int64_t  sagada_metrics_timeouts(uint64_t m_h);
int64_t  sagada_metrics_rate_limited(uint64_t m_h);
int64_t  sagada_metrics_body_limit(uint64_t m_h);
int64_t  sagada_metrics_http1_requests(uint64_t m_h);
int64_t  sagada_metrics_http2_requests(uint64_t m_h);
int64_t  sagada_metrics_http3_requests(uint64_t m_h);
int64_t  sagada_metrics_wt_sessions(uint64_t m_h);
int64_t  sagada_metrics_wt_datagrams_in(uint64_t m_h);
int64_t  sagada_metrics_wt_datagrams_out(uint64_t m_h);
int64_t  sagada_metrics_rufh_created(uint64_t m_h);
int64_t  sagada_metrics_rufh_completed(uint64_t m_h);
int64_t  sagada_metrics_rufh_resumed(uint64_t m_h);
int64_t  sagada_metrics_latency_count(uint64_t m_h);
int64_t  sagada_metrics_latency_sum_us(uint64_t m_h);
int64_t  sagada_metrics_latency_bucket(uint64_t m_h, int64_t idx);
void     sagada_metrics_render_prometheus(uint64_t m_h, gs_rref out);

/* Monotonic clock & unique request id generator */
int64_t  sagada_monotonic_ns(void);
void     sagada_next_request_id(gs_rref out);

/* ==========================================================================
 * WebSocket RFC 6455 Codec (src/sagada_ws.c)
 * ========================================================================== */

void     sagada_ws_accept_key(sagada_bytes_t client_key, gs_rref out);

uint64_t sagada_ws_decoder_create(int64_t max_message_bytes);
void     sagada_ws_decoder_destroy(uint64_t dec_h);
/* Feed raw bytes into decoder. */
void     sagada_ws_decoder_feed(uint64_t dec_h, sagada_bytes_t data);
/* Try to pop next complete message (reassembling fragmented frames).
 * Returns SAGADA_WS_INCOMPLETE (0) if more bytes needed,
 * SAGADA_WS_TEXT/BINARY/CLOSE/PING/PONG on message, or SAGADA_WS_ERROR (-1).
 * Appends payload into payload_out; for CLOSE frames sets *close_code_out. */
int64_t  sagada_ws_decoder_next(uint64_t dec_h, gs_rref payload_out, int64_t *close_code_out);
int64_t  sagada_ws_decoder_poll(uint64_t dec_h, int64_t *close_code_out, int64_t *len_out);
void     sagada_ws_decoder_payload(uint64_t dec_h, gs_rref out);

/* Encode a single WebSocket frame (masked=false for server->client, masked=true for client->server). */
void     sagada_ws_encode_frame(int64_t opcode, sagada_bytes_t payload, bool fin, bool masked,
                                uint32_t mask_key, gs_rref out);
void     sagada_ws_encode_close(int64_t code, sagada_bytes_t reason, bool masked,
                                uint32_t mask_key, gs_rref out);


/* ==========================================================================
 * Crypto, Signed & Encrypted Cookie Jar & Compression (src/sagada_crypto_gzip.c)
 * ========================================================================== */

void     sagada_sha256(sagada_bytes_t data, gs_rref out);
void     sagada_hmac_sha256(sagada_bytes_t key, sagada_bytes_t data, gs_rref out);

void     sagada_cookie_sign(sagada_bytes_t key, sagada_bytes_t name,
                            sagada_bytes_t value, gs_rref out);
bool     sagada_cookie_verify(sagada_bytes_t key, sagada_bytes_t name,
                              sagada_bytes_t signed_val, gs_rref out);
void     sagada_cookie_encrypt(sagada_bytes_t key, sagada_bytes_t name,
                               sagada_bytes_t plaintext, gs_rref out);
bool     sagada_cookie_decrypt(sagada_bytes_t key, sagada_bytes_t name,
                               sagada_bytes_t sealed, gs_rref out);

void     sagada_deflate_compress(sagada_bytes_t in, gs_rref out);
bool     sagada_deflate_decompress(sagada_bytes_t in, int64_t max_out, gs_rref out);
void     sagada_gzip_compress(sagada_bytes_t in, gs_rref out);
bool     sagada_gzip_decompress(sagada_bytes_t in, int64_t max_out, gs_rref out);

/* ==========================================================================
 * RUFH Resumable Uploads Store (src/sagada_rufh.c)
 * ========================================================================== */

uint64_t sagada_rufh_store_create(sagada_bytes_t base_dir, int64_t max_size, int64_t ttl_secs);
void     sagada_rufh_store_set_ttl_ms(uint64_t store_h, int64_t ttl_ms);
void     sagada_rufh_store_destroy(uint64_t store_h);

int64_t  sagada_rufh_create(uint64_t store_h, int64_t declared_len,
                            sagada_bytes_t content_type, sagada_bytes_t initial_body,
                            bool complete, gs_rref id_out, int64_t *offset_out);
bool     sagada_rufh_info(uint64_t store_h, sagada_bytes_t upload_id,
                          int64_t *offset_out, int64_t *declared_len_out,
                          bool *complete_out, gs_rref path_out);
int64_t  sagada_rufh_append(uint64_t store_h, sagada_bytes_t upload_id,
                            int64_t req_offset, sagada_bytes_t chunk,
                            bool complete, int64_t *new_offset_out);
bool     sagada_rufh_cancel(uint64_t store_h, sagada_bytes_t upload_id);
bool     sagada_rufh_read_data(uint64_t store_h, sagada_bytes_t upload_id, gs_rref out);
int64_t  sagada_rufh_sweep_expired(uint64_t store_h);
int64_t  sagada_rufh_count(uint64_t store_h);
int64_t  sagada_rufh_parse_complete(sagada_bytes_t hdr_val);
void     sagada_rufh_format_limit(uint64_t store_h, gs_rref out);

/* ==========================================================================
 * TLS 1.3 / ALPN / SNI Non-Blocking Engine (src/sagada_tls.c)
 * ========================================================================== */

uint64_t sagada_tls_ctx_create_server(sagada_bytes_t cert_pem, sagada_bytes_t key_pem,
                                      sagada_bytes_t alpn_csv, bool tls13_only);
bool     sagada_tls_ctx_reload(uint64_t ctx_h, sagada_bytes_t cert_pem, sagada_bytes_t key_pem);
uint64_t sagada_tls_ctx_create_client(sagada_bytes_t alpn_csv, sagada_bytes_t ca_pem,
                                      bool insecure_skip_verify);
void     sagada_tls_ctx_destroy(uint64_t ctx_h);
bool     sagada_tls_generate_self_signed(sagada_bytes_t cn, gs_rref cert_pem_out, gs_rref key_pem_out);

uint64_t sagada_tls_conn_create_server(uint64_t ctx_h);
uint64_t sagada_tls_conn_create_client(uint64_t ctx_h, sagada_bytes_t sni);
void     sagada_tls_conn_destroy(uint64_t conn_h);
int64_t  sagada_tls_feed_encrypted(uint64_t conn_h, sagada_bytes_t data);
int64_t  sagada_tls_drain_encrypted(uint64_t conn_h, gs_rref out);
int64_t  sagada_tls_handshake(uint64_t conn_h);
void     sagada_tls_alpn(uint64_t conn_h, gs_rref out);
void     sagada_tls_sni(uint64_t conn_h, gs_rref out);
void     sagada_tls_version(uint64_t conn_h, gs_rref out);
int64_t  sagada_tls_read_plain(uint64_t conn_h, int64_t max_bytes, gs_rref out);
int64_t  sagada_tls_write_plain(uint64_t conn_h, sagada_bytes_t data);
void     sagada_tls_shutdown(uint64_t conn_h);
void     sagada_tls_rx_append(uint64_t conn_h, sagada_bytes_t data);
int64_t  sagada_tls_rx_len(uint64_t conn_h);
void     sagada_tls_rx_peek(uint64_t conn_h, gs_rref out);
void     sagada_tls_rx_consume(uint64_t conn_h, int64_t n);

/* ==========================================================================
 * HTTP/2 (RFC 9113) & HPACK (RFC 7541) Engine (src/sagada_h2.c)
 * ========================================================================== */

uint64_t sagada_hpack_create(int64_t max_table_bytes);
void     sagada_hpack_destroy(uint64_t hp_h);
void     sagada_hpack_encode_kv(uint64_t hp_h, sagada_bytes_t key, sagada_bytes_t val,
                                bool allow_index, gs_rref out);
bool     sagada_hpack_decode_to_text(uint64_t hp_h, sagada_bytes_t block, gs_rref out);

uint64_t sagada_h2_conn_create(int64_t max_concurrent_streams,
                               int64_t max_frame_size,
                               int64_t initial_window_size);
void     sagada_h2_conn_destroy(uint64_t h2_h);
int64_t  sagada_h2_conn_feed(uint64_t h2_h, sagada_bytes_t data);
uint64_t sagada_h2_conn_pop_ready_stream(uint64_t h2_h, int64_t *stream_id_out);
void     sagada_h2_conn_send_interim(uint64_t h2_h, int64_t stream_id, int64_t status_code,
                                     sagada_bytes_t extra_headers_crlf);
void     sagada_h2_conn_send_response(uint64_t h2_h, int64_t stream_id, uint64_t resp_h, bool head_only);
void     sagada_h2_conn_send_goaway(uint64_t h2_h, int64_t error_code, sagada_bytes_t debug_msg);
int64_t  sagada_h2_conn_drain_out(uint64_t h2_h, gs_rref out);
bool     sagada_h2_conn_is_closed(uint64_t h2_h);
int64_t  sagada_h2_conn_active_streams(uint64_t h2_h);
bool     sagada_h2_conn_goaway_received(uint64_t h2_h);
int64_t  sagada_h2_conn_rst_count(uint64_t h2_h);

void     sagada_h2_client_preface(gs_rref out);
void     sagada_h2_client_encode_frame(int64_t frame_type, int64_t flags, int64_t stream_id,
                                       sagada_bytes_t payload, gs_rref out);
void     sagada_h2_client_encode_request(uint64_t hpack_h, int64_t stream_id,
                                         sagada_bytes_t method, sagada_bytes_t path,
                                         sagada_bytes_t authority, sagada_bytes_t extra_headers_crlf,
                                         sagada_bytes_t body, bool end_stream, gs_rref out);
int64_t  sagada_h2_client_parse_frame(sagada_bytes_t buf, int64_t offset,
                                      int64_t *type_out, int64_t *flags_out,
                                      int64_t *stream_id_out, gs_rref payload_out);

/* ==========================================================================
 * QUIC v1 Transport Engine (RFC 9000 / 9001 / 9002 / 9221) (src/sagada_quic.c)
 * ========================================================================== */

bool     sagada_quic_test_initial_vector(void);

uint64_t sagada_quic_endpoint_create(uint64_t tls_ctx_h);
void     sagada_quic_endpoint_destroy(uint64_t ep_h);
uint64_t sagada_quic_endpoint_feed_udp(uint64_t ep_h, sagada_bytes_t dgram,
                                       sagada_bytes_t peer_addr, int64_t peer_port);
int64_t  sagada_quic_endpoint_pop_tx(uint64_t ep_h, gs_rref pkt_out,
                                     gs_rref peer_addr_out, int64_t *peer_port_out);
void     sagada_quic_endpoint_on_timeout(uint64_t ep_h);
int64_t  sagada_quic_endpoint_conn_count(uint64_t ep_h);
uint64_t sagada_quic_endpoint_conn_at(uint64_t ep_h, int64_t idx);

uint64_t sagada_quic_client_create(uint64_t tls_ctx_h, sagada_bytes_t sni);
void     sagada_quic_conn_destroy(uint64_t conn_h);
bool     sagada_quic_conn_feed_udp(uint64_t conn_h, sagada_bytes_t dgram);
int64_t  sagada_quic_conn_pop_tx(uint64_t conn_h, gs_rref pkt_out);
void     sagada_quic_conn_on_timeout(uint64_t conn_h);
bool     sagada_quic_conn_is_established(uint64_t conn_h);
bool     sagada_quic_conn_is_closed(uint64_t conn_h);
void     sagada_quic_conn_alpn(uint64_t conn_h, gs_rref out);
int64_t  sagada_quic_conn_peer_max_datagram(uint64_t conn_h);
int64_t  sagada_quic_conn_retx_count(uint64_t conn_h);
int64_t  sagada_quic_conn_migration_count(uint64_t conn_h);
void     sagada_quic_conn_drop_next_tx(uint64_t conn_h, int64_t count);
void     sagada_quic_conn_close(uint64_t conn_h, int64_t app_err, sagada_bytes_t reason);

int64_t  sagada_quic_stream_open(uint64_t conn_h, bool bidirectional);
int64_t  sagada_quic_stream_write(uint64_t conn_h, int64_t stream_id,
                                  sagada_bytes_t data, bool fin);
int64_t  sagada_quic_stream_read(uint64_t conn_h, int64_t stream_id,
                                 int64_t max_bytes, gs_rref out, bool *fin_out);
void     sagada_quic_stream_reset(uint64_t conn_h, int64_t stream_id, int64_t app_err);
int64_t  sagada_quic_stream_count(uint64_t conn_h);
int64_t  sagada_quic_stream_id_at(uint64_t conn_h, int64_t idx);
bool     sagada_quic_stream_has_data(uint64_t conn_h, int64_t stream_id);
bool     sagada_quic_send_datagram(uint64_t conn_h, sagada_bytes_t data);
int64_t  sagada_quic_pop_datagram(uint64_t conn_h, gs_rref out);

/* ==========================================================================
 * HTTP/3 (RFC 9114), QPACK (RFC 9204), RFC 9297 Datagrams & WebTransport
 * (src/sagada_h3.c)
 * ========================================================================== */

uint64_t sagada_qpack_create(int64_t max_table_bytes);
void     sagada_qpack_destroy(uint64_t qp_h);
void     sagada_qpack_encode_headers(uint64_t qp_h, sagada_bytes_t headers_crlf,
                                     bool allow_dyn, gs_rref enc_stream_out, gs_rref block_out);
void     sagada_qpack_feed_encoder_stream(uint64_t qp_h, sagada_bytes_t data);
bool     sagada_qpack_decode_to_text(uint64_t qp_h, sagada_bytes_t hdr_block, gs_rref out);

uint64_t sagada_h3_conn_create(uint64_t quic_conn_h, bool is_server);
void     sagada_h3_conn_destroy(uint64_t h3_h);
void     sagada_h3_conn_poll(uint64_t h3_h);
bool     sagada_h3_conn_peer_settings_ready(uint64_t h3_h);
uint64_t sagada_h3_conn_quic(uint64_t h3_h);

uint64_t sagada_h3_pop_ready_request(uint64_t h3_h, int64_t *stream_id_out);
void     sagada_h3_send_interim(uint64_t h3_h, int64_t stream_id, int64_t status_code,
                                sagada_bytes_t extra_headers_crlf);
void     sagada_h3_send_response(uint64_t h3_h, int64_t stream_id, uint64_t resp_h, bool head_only);

int64_t  sagada_h3_client_send_request(uint64_t h3_h, sagada_bytes_t method,
                                       sagada_bytes_t path, sagada_bytes_t authority,
                                       sagada_bytes_t extra_headers_crlf, sagada_bytes_t body);
int64_t  sagada_h3_client_poll_response(uint64_t h3_h, int64_t stream_id,
                                        int64_t *status_out, int64_t *interim_status_out,
                                        gs_rref interim_hdrs_out, gs_rref hdrs_out, gs_rref body_out);

int64_t  sagada_wt_pop_session(uint64_t h3_h, gs_rref path_out);
void     sagada_wt_accept(uint64_t h3_h, int64_t session_id);
void     sagada_wt_reject(uint64_t h3_h, int64_t session_id, int64_t status_code);
int64_t  sagada_wt_client_connect(uint64_t h3_h, sagada_bytes_t path, sagada_bytes_t authority);
bool     sagada_wt_is_established(uint64_t h3_h, int64_t session_id);
int64_t  sagada_wt_open_bi(uint64_t h3_h, int64_t session_id);
int64_t  sagada_wt_pop_bi(uint64_t h3_h, int64_t session_id);
int64_t  sagada_wt_open_uni(uint64_t h3_h, int64_t session_id);
int64_t  sagada_wt_pop_uni(uint64_t h3_h, int64_t session_id);
bool     sagada_wt_send_datagram(uint64_t h3_h, int64_t session_id, sagada_bytes_t data);
int64_t  sagada_wt_pop_datagram(uint64_t h3_h, int64_t session_id, gs_rref out);
void     sagada_wt_send_drain(uint64_t h3_h, int64_t session_id);
void     sagada_wt_send_close(uint64_t h3_h, int64_t session_id, int64_t err_code, sagada_bytes_t reason);
bool     sagada_wt_is_draining(uint64_t h3_h, int64_t session_id);
bool     sagada_wt_is_closed(uint64_t h3_h, int64_t session_id, int64_t *err_out, gs_rref reason_out);
int64_t  sagada_wt_session_count(uint64_t h3_h);
int64_t  sagada_wt_session_id_at(uint64_t h3_h, int64_t idx);
void     sagada_wt_session_path(uint64_t h3_h, int64_t session_id, gs_rref path_out);

uint64_t sagada_h3_server_create(uint64_t tls_ctx_h);
void     sagada_h3_server_destroy(uint64_t srv_h);
uint64_t sagada_h3_server_feed_udp(uint64_t srv_h, sagada_bytes_t dgram,
                                   sagada_bytes_t peer_addr, int64_t peer_port);
int64_t  sagada_h3_server_pop_tx(uint64_t srv_h, gs_rref pkt_out,
                                 gs_rref peer_addr_out, int64_t *peer_port_out);
void     sagada_h3_server_on_timeout(uint64_t srv_h);
uint64_t sagada_h3_server_pop_request(uint64_t srv_h, uint64_t *h3_conn_out, int64_t *stream_id_out);
int64_t  sagada_h3_server_conn_count(uint64_t srv_h);
uint64_t sagada_h3_server_h3_at(uint64_t srv_h, int64_t idx);
uint64_t sagada_h3_server_quic_at(uint64_t srv_h, int64_t idx);

/* ==========================================================================
 * Production Observability: W3C Trace Context & Structured JSON Logs (sagada_obs.c)
 * ========================================================================== */

int64_t  sagada_unix_time_ms(void);
bool     sagada_w3c_parse_traceparent(sagada_bytes_t hdr,
                                      gs_rref trace_id_out,
                                      gs_rref parent_id_out,
                                      gs_rref flags_out);
void     sagada_w3c_generate_traceparent(gs_rref out);
bool     sagada_w3c_format_traceparent(sagada_bytes_t trace_id,
                                       sagada_bytes_t span_id,
                                       sagada_bytes_t flags,
                                       gs_rref out);
void     sagada_w3c_tracestate_upsert(sagada_bytes_t existing,
                                      sagada_bytes_t vendor_key,
                                      sagada_bytes_t vendor_val,
                                      gs_rref out);

uint64_t sagada_log_sink_create(int64_t max_entries);
void     sagada_log_sink_destroy(uint64_t sink_h);
int64_t  sagada_log_sink_count(uint64_t sink_h);
bool     sagada_log_sink_get(uint64_t sink_h, int64_t idx, gs_rref out);
void     sagada_log_sink_clear(uint64_t sink_h);

#ifdef __cplusplus
}
#endif

#endif /* SAGADA_H */
