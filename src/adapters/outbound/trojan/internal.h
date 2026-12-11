#ifndef SOLARIS_TROJAN_INTERNAL_H
#define SOLARIS_TROJAN_INTERNAL_H

#include "transport/datagram/stream.h"
#include "transport/stream/filter.h"

enum {
    SOLARIS_TROJAN_AUTH_SIZE = 56,
    SOLARIS_TROJAN_CONNECT = 1,
    SOLARIS_TROJAN_UDP_ASSOCIATE = 3
};

typedef struct solaris_trojan_stream_parameters {
    const uint8_t *auth;
    const solaris_address_t *destination;
} solaris_trojan_stream_parameters_t;

extern const solaris_stream_codec_ops_t solaris_trojan_stream_codec;
/* The datagram codec's create parameters are the 56 lowercase ASCII hex bytes. */
extern const solaris_datagram_codec_ops_t solaris_trojan_datagram_codec;

#endif
