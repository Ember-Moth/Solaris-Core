#ifndef SOLARIS_NAIVE_INTERNAL_H
#define SOLARIS_NAIVE_INTERNAL_H

#include "adapters/outbound/naive/protocol.h"
#include "config/outbound/proxy.h"
#include "transport/session/pool.h"

typedef struct solaris_naive_parameters {
    solaris_proxy_transport_t *transport;
    solaris_crypto_source_t crypto;
    char auth[SOLARIS_NAIVE_AUTH_CAPACITY];
    int padding_known, padding_enabled; /* per proxy on this owner, across TLS connections */
} solaris_naive_parameters_t;

extern const solaris_session_native_ops_t solaris_naive_session_ops;

#endif
