#ifndef SOLARIS_HTTP2_CLIENT_H
#define SOLARIS_HTTP2_CLIENT_H

#include "contracts/io/carrier.h"

typedef struct solaris_http2_client solaris_http2_client_t;
enum { SOLARIS_HTTP2_DEFAULT, SOLARIS_HTTP2_CHROME_159 };
enum { SOLARIS_HTTP2_REQUEST_BODY = 1u, SOLARIS_HTTP2_EARLY_OPEN = 2u };
enum { SOLARIS_HTTP2_INFORMATIONAL, SOLARIS_HTTP2_FINAL, SOLARIS_HTTP2_TRAILERS };

typedef struct solaris_http2_header {
    const char *name;
    const char *value;
    int sensitive; /* never index */
} solaris_http2_header_t;

typedef struct solaris_http2_client_options {
    solaris_stream_factory_t carrier;
    solaris_address_t peer;
    solaris_dialer_options_t dialer;
    uint32_t profile;
    size_t max_streams; /* 0 uses 100 */
    /* Largest encoded request header block, kept in one HEADERS frame.
     * 0 uses SOLARIS_HTTP2_HEADER_BLOCK; at most SOLARIS_HTTP2_HEADER_BLOCK_MAX. */
    size_t header_block;
    /* Nonzero: PING after this long without a received frame and fail the
     * connection with ETIMEDOUT when no ACK arrives within ping_timeout_ms
     * (0 uses 15000). */
    uint64_t keepalive_ms, ping_timeout_ms;
    /* A carrier can validate an already-open transport, e.g. TLS ALPN. */
    solaris_status_t (*check_carrier)(void *context, solaris_stream_t *carrier);
    void (*on_goaway)(void *context, int32_t last_stream_id, uint32_t error);
    void (*on_closing)(void *context, solaris_status_t status);
    void (*on_close)(void *context);
    void *context;
} solaris_http2_client_options_t;

typedef struct solaris_http2_request {
    /* Chain-independent, NUL-terminated fields, copied at submission. Supply
     * pseudo-headers first; the Chrome profile orders known pseudo-headers
     * as Chromium does. Regular field order is controlled by the caller. */
    const solaris_http2_header_t *headers;
    size_t header_count;
    uint32_t flags;
    /* on_header and on_headers run inside the parser: inspect the borrowed
     * fields only, without calling back into any client/stream operation.
     * A non-OK result closes only this stream. An application may see an
     * informational block followed by final headers and optional trailers. */
    solaris_status_t (*on_header)(void *context, const uint8_t *name, size_t name_length,
        const uint8_t *value, size_t value_length);
    solaris_status_t (*on_headers)(void *context, uint32_t kind, unsigned status, int end_stream);
    /* These callbacks run outside the parser; on_drained follows on_close
     * and is not invoked for a rejected open. */
    void (*on_reset)(void *context, uint32_t error);
    void (*on_drained)(void *context);
    void *context;
} solaris_http2_request_t;

/* Internal, owner-only, prior-knowledge HTTP/2 over any stream factory. Use
 * an empty carrier for plain TCP; TLS/ALPN is the caller's responsibility.
 * Dialer parent scopes are fences for both accepted and rejected opens.
 * Close/drain has no replay; connection failure closes every live stream. */
solaris_status_t solaris_http2_client_open(solaris_executor_t *owner, const solaris_http2_client_options_t *options,
    solaris_http2_client_t **out);
void solaris_http2_client_close(solaris_http2_client_t *client, solaris_status_t status);
/* Stop admitting requests and close when the last stream drains. */
void solaris_http2_client_retire(solaris_http2_client_t *client);
/* A request without BODY sends END_STREAM on HEADERS. Without EARLY_OPEN,
 * on_open waits for final response headers; the caller chooses which status
 * codes to accept via on_headers. Reads respect per-stream pause and credit. */
solaris_status_t solaris_http2_request_open(solaris_http2_client_t *client,
    const solaris_dialer_options_t *options, const solaris_http2_request_t *request,
    const solaris_stream_callbacks_t *callbacks, void *context, solaris_stream_t **out);

#endif
