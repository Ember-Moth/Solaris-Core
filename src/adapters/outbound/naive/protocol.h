#ifndef SOLARIS_NAIVE_PROTOCOL_H
#define SOLARIS_NAIVE_PROTOCOL_H

#include "contracts/runtime/crypto.h"
#include "transport/http2/client.h"
#include "transport/stream/filter.h"

enum {
    SOLARIS_NAIVE_CREDENTIAL_MAX = 255,
    SOLARIS_NAIVE_AUTH_CAPACITY = 6 + 4 * ((2 * SOLARIS_NAIVE_CREDENTIAL_MAX + 3) / 3) + 1,
    SOLARIS_NAIVE_PADDING_FRAMES = 8,
    SOLARIS_NAIVE_PADDING_HEADER_MAX = 61,
    SOLARIS_NAIVE_HEADER_COUNT = 5
};
typedef struct solaris_naive_headers {
    solaris_http2_header_t fields[SOLARIS_NAIVE_HEADER_COUNT];
    size_t count;
    char authority[264];
    char padding[SOLARIS_NAIVE_PADDING_HEADER_MAX + 1];
} solaris_naive_headers_t;

void solaris_naive_basic_auth(const char *username, const char *password,
    char out[SOLARIS_NAIVE_AUTH_CAPACITY]);
solaris_status_t solaris_naive_headers(const solaris_address_t *peer, const char *auth,
    const solaris_crypto_source_t *crypto, solaris_naive_headers_t *out);
solaris_status_t solaris_naive_padding_mode(int padding_present, const uint8_t *reply, size_t size, int *enabled);

typedef struct solaris_naive_padding_state {
    int enabled, encoded, omit_reply_padding;
} solaris_naive_padding_state_t;
typedef struct solaris_naive_padding_parameters {
    solaris_crypto_source_t crypto;
    /* Synchronous handoff between filter.create and carrier.open. The carrier
     * may change the mode until the first outbound bytes have been encoded. */
    solaris_naive_padding_state_t **negotiated;
    int sing_uot;
} solaris_naive_padding_parameters_t;
extern const solaris_stream_codec_ops_t solaris_naive_padding_codec;

#endif
