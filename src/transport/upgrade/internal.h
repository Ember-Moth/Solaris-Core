#ifndef SOLARIS_UPGRADE_INTERNAL_H
#define SOLARIS_UPGRADE_INTERNAL_H

#include "config/outbound/proxy.h"
#include "transport/stream/filter.h"

/* Shared HTTP/1.1 Upgrade client for the ws and httpupgrade proxy networks
 * (Xray v26.10.31 transport/internet/{websocket,httpupgrade}). The request is
 * the Chrome 159 WebSocket opening handshake; see TLS_BACKEND.md. */
enum {
    UPGRADE_HOST_MAX = 256, UPGRADE_PATH_MAX = 1024, UPGRADE_TARGET_MAX = 3 * UPGRADE_PATH_MAX + 1,
    UPGRADE_HEADERS = 16, UPGRADE_HEADER_BYTES = 2048,
    UPGRADE_RESPONSE_MAX = 16384, UPGRADE_RECEIVE = 65536
};

typedef struct solaris_upgrade_config {
    char host[UPGRADE_HOST_MAX];          /* empty: TLS identity, then server address */
    char target[UPGRADE_TARGET_MAX];      /* escaped request-target, ed removed */
    int websocket, tls;
    size_t header_count;
    struct { uint16_t name, value; } headers[UPGRADE_HEADERS]; /* offsets in header_text */
    char header_text[UPGRADE_HEADER_BYTES];
} solaris_upgrade_config_t;

/* Field names in host, path, headers order. */
solaris_status_t solaris_upgrade_compile(const solaris_config_view_t *view, const solaris_config_sink_t *sink,
    const char *const names[3], int websocket, int tls, int reality, solaris_budget_t *budget, void **out);

/* One instance per outbound on its owner; each open stream's codec holds a
 * reference, so the secure transport outlives every stream. */
typedef struct solaris_upgrade_network {
    size_t references;
    solaris_executor_t *owner;
    const solaris_stream_codec_ops_t *codec;
    solaris_proxy_transport_t secure;   /* ALPN http/1.1 */
    solaris_crypto_source_t crypto;
    int retired;
    char host[UPGRADE_HOST_MAX + 8];    /* Host value, with a non-default port */
    char origin[UPGRADE_HOST_MAX + 16];
    solaris_upgrade_config_t config;
} solaris_upgrade_network_t;

/* Host: GetHostAndOptionalPort of the URL Chrome would open. */
solaris_status_t solaris_upgrade_host(const solaris_upgrade_config_t *config, const solaris_proxy_transport_t *secure,
    char *out, size_t capacity);
solaris_status_t solaris_upgrade_create(const void *config, const solaris_module_services_t *services,
    const solaris_proxy_transport_t *secure, const solaris_stream_codec_ops_t *codec, void **state);
solaris_status_t solaris_upgrade_open(void *state, const solaris_dialer_options_t *options,
    const solaris_stream_callbacks_t *callbacks, void *context, solaris_stream_t **out);
void solaris_upgrade_retain(void *state);
void solaris_upgrade_retire(void *state);
void solaris_upgrade_release(void *state);
void solaris_upgrade_free_config(void *config);

/* The opening handshake; key is the 24-character Sec-WebSocket-Key. */
solaris_status_t solaris_upgrade_request(const solaris_upgrade_network_t *network, const char *key,
    solaris_budget_t *budget, solaris_buffer_t **out);
/* Validates one response head including its final CRLFCRLF. accept is the
 * expected Sec-WebSocket-Accept (NULL: not required, httpupgrade). */
solaris_status_t solaris_upgrade_response(const uint8_t *head, size_t size, const char *accept);

/* Codec state shared by both networks; the frame fields are ws only. */
typedef struct solaris_upgrade_codec {
    solaris_upgrade_network_t *network;
    solaris_budget_t *budget;
    char accept[32];
    int ready;
    /* RFC 6455 receive state. */
    uint64_t payload_left;
    int frame_active, fragmented, close_received, close_sent, ping_pending;
    size_t close_length, ping_length;
    uint8_t close_code[2], ping[125];
} solaris_upgrade_codec_t;

solaris_status_t solaris_upgrade_codec_create(const void *parameters, solaris_budget_t *budget, void **state);
solaris_status_t solaris_upgrade_codec_start(void *state, solaris_buffer_t **preface);
/* Consumes the response head; EAGAIN until it is complete. */
solaris_status_t solaris_upgrade_codec_handshake(solaris_upgrade_codec_t *codec, const uint8_t *wire, size_t size,
    size_t *consumed);
int solaris_upgrade_codec_ready(void *state);
void solaris_upgrade_codec_destroy(void *state);

/* The per-network codecs, for contract tests. */
extern const solaris_stream_codec_ops_t solaris_upgrade_ws_codec, solaris_upgrade_httpupgrade_codec;
/* The engine crypto source, else BoringSSL's generator. */
solaris_status_t solaris_upgrade_random(const solaris_upgrade_network_t *network, uint8_t *out, size_t size);
/* RFC 4648 base64, padded and NUL-terminated. */
size_t solaris_upgrade_base64(const uint8_t *data, size_t size, char *out);

#endif
