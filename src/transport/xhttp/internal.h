#ifndef SOLARIS_XHTTP_INTERNAL_H
#define SOLARIS_XHTTP_INTERNAL_H

#include "config/outbound/proxy.h"
#include "transport/http2/client.h"

/* Xray splithttp client, HTTP/2 only. Names below follow the pinned Xray
 * v26.10.31 fields (transport/internet/splithttp, infra/conf). */
enum { XHTTP_AUTO, XHTTP_PACKET_UP, XHTTP_STREAM_UP, XHTTP_STREAM_ONE };
enum {
    XHTTP_PATH, XHTTP_QUERY, XHTTP_HEADER, XHTTP_COOKIE, XHTTP_QUERY_IN_HEADER,
    XHTTP_BODY, XHTTP_DATA_AUTO
};
enum { XHTTP_REPEAT_X, XHTTP_TOKENISH };
enum {
    XHTTP_KEY_MAX = 64, XHTTP_HOST_MAX = 256, XHTTP_PATH_MAX = 1024, XHTTP_TABLE_MAX = 128,
    XHTTP_USER_HEADERS = 16, XHTTP_USER_HEADER_BYTES = 2048,
    /* A conservative request block keeps every HEADERS frame whole. */
    XHTTP_HEADER_BLOCK = 16384 - 5,
    /* Upper bounds of the pinned Chrome fetch masquerade in request.c. */
    XHTTP_MASQUERADE_FIELDS = 13, XHTTP_MASQUERADE_BYTES = 640
};

typedef struct solaris_xhttp_range { int32_t from, to; } solaris_xhttp_range_t;

typedef struct solaris_xhttp_config {
    char host[XHTTP_HOST_MAX];       /* empty: TLS identity, as Xray's serverName/address */
    char path[XHTTP_PATH_MAX];       /* GetNormalizedPath, Go-escaped */
    char query[XHTTP_PATH_MAX];      /* raw query after '?' in path */
    uint32_t mode;
    size_t header_count;
    struct { uint16_t name, value; } headers[XHTTP_USER_HEADERS]; /* offsets in header_text */
    char header_text[XHTTP_USER_HEADER_BYTES];
    int masquerade;                  /* no User-Agent, or "chrome": pinned Chrome fetch headers */
    solaris_xhttp_range_t padding;   /* GetNormalizedXPaddingBytes */
    int obfs;
    uint32_t padding_placement, padding_method;
    char padding_key[XHTTP_KEY_MAX], padding_header[XHTTP_KEY_MAX];
    char method[16];
    uint32_t session_placement, seq_placement, data_placement;
    char session_key[XHTTP_KEY_MAX], seq_key[XHTTP_KEY_MAX], data_key[XHTTP_KEY_MAX];
    char session_table[XHTTP_TABLE_MAX];
    solaris_xhttp_range_t session_length, chunk;  /* chunk: GetNormalizedUplinkChunkSize */
    int no_grpc;
    solaris_xhttp_range_t max_post, min_interval; /* normalized sc* ranges */
    solaris_xhttp_range_t concurrency, connections, reuse, requests, reusable;
    int64_t keepalive_seconds;       /* hKeepAlivePeriod: 0 is 45 s, negative disables */
} solaris_xhttp_config_t;

/* Offline compile helpers, exposed for contract tests. */
solaris_status_t solaris_xhttp_parse_range(const char *text, solaris_xhttp_range_t *out);
solaris_status_t solaris_xhttp_compile(const solaris_config_view_t *view, const solaris_config_sink_t *sink,
    int tls, int reality, solaris_budget_t *budget, void **out);

/* Request construction. Randomness comes from the outbound's crypto source. */
solaris_status_t solaris_xhttp_random(const solaris_crypto_source_t *crypto, uint8_t *out, size_t size);
solaris_status_t solaris_xhttp_between(const solaris_crypto_source_t *crypto, solaris_xhttp_range_t range, int32_t *out);
size_t solaris_xhttp_huffman_length(const char *text, size_t length);
/* Writes length padding bytes (repeat-x or tokenish) and the NUL. */
solaris_status_t solaris_xhttp_padding(const solaris_crypto_source_t *crypto, uint32_t method, int32_t length,
    char *out, size_t capacity);
/* GenerateSessionID: table/length when set, otherwise a v4 UUID. */
solaris_status_t solaris_xhttp_session_id(const solaris_xhttp_config_t *config, const solaris_crypto_source_t *crypto,
    char *out, size_t capacity);

/* One request's fields plus builder scratch; heap allocated, transient.
 * Field strings point into text until solaris_http2_request_open copies them. */
typedef struct solaris_xhttp_request {
    solaris_http2_header_t fields[64];
    size_t count;
    struct { const char *name; char *value; unsigned rank; } entries[64];
    size_t entry_count, text_used, cookie_length, query_count;
    struct { char key[128], value[XHTTP_PATH_MAX]; } query[16];
    char text[16384], cookie[8192], encoded[12288], scratch[XHTTP_PATH_MAX * 2 + XHTTP_HOST_MAX + 6144];
} solaris_xhttp_request_t;
typedef struct solaris_xhttp_target {
    const char *method;      /* NULL: GET */
    const char *session;     /* NULL or "" for stream-one */
    const char *seq;         /* packet-up uploads only */
    const uint8_t *data;     /* header/cookie uplink payload */
    size_t data_length;
    int64_t content_length;  /* -1: streaming or no body */
    int grpc;                /* stream-up/stream-one body request */
} solaris_xhttp_target_t;
/* FillStreamRequest/FillPacketRequest for one HTTP/2 request. */
solaris_status_t solaris_xhttp_request_build(const solaris_xhttp_config_t *config, const char *authority,
    const solaris_crypto_source_t *crypto, const solaris_xhttp_target_t *target, solaris_xhttp_request_t *out);

/* Runtime: one pool (XMUX manager) per outbound instance on its owner. */
typedef struct solaris_xhttp_pool solaris_xhttp_pool_t;
typedef struct solaris_xhttp_client solaris_xhttp_client_t;
struct solaris_xhttp_client {
    solaris_xhttp_client_t *next;
    solaris_xhttp_pool_t *pool;
    solaris_http2_client_t *h2;
    solaris_deadline_t *idle;
    size_t holders, running, active;
    int32_t left_usage, left_requests;
    uint64_t unreusable_ns;       /* zero: no hMaxReusableSecs */
    uint64_t idle_since_ns;       /* when active last became zero */
    int listed, closed;
};
struct solaris_xhttp_pool {
    solaris_scope_t scope;
    solaris_scope_t *instance;
    size_t references, streams, clients;
    solaris_xhttp_client_t *list;
    int32_t concurrency, connections;
    uint32_t mode;
    int retired, done;
    solaris_proxy_transport_t secure;
    solaris_crypto_source_t crypto;
    char authority[XHTTP_HOST_MAX + 2];
    solaris_xhttp_config_t config;
};
/* getXmuxClient(create): one holder reference, released by client_drop.
 * After retire only a live stream (existing) may still get a connection. */
solaris_status_t solaris_xhttp_client_select(solaris_xhttp_pool_t *pool, int existing, solaris_xhttp_client_t **out);
void solaris_xhttp_client_hold(solaris_xhttp_client_t *client);
void solaris_xhttp_client_drop(solaris_xhttp_client_t *client);
/* Opens one request on the client's connection and counts it for idle expiry. */
solaris_status_t solaris_xhttp_client_request(solaris_xhttp_client_t *client, const solaris_dialer_options_t *options,
    const solaris_http2_request_t *request, const solaris_stream_callbacks_t *callbacks, void *context,
    solaris_stream_t **out);
void solaris_xhttp_client_finished(solaris_xhttp_client_t *client);
void solaris_xhttp_stream_released(solaris_xhttp_pool_t *pool);

solaris_status_t solaris_xhttp_stream_open(solaris_xhttp_pool_t *pool, const solaris_dialer_options_t *options,
    const solaris_stream_callbacks_t *callbacks, void *context, solaris_stream_t **out);

#endif
