#ifndef SOLARIS_SNIFF_CLIENT_HELLO_H
#define SOLARIS_SNIFF_CLIENT_HELLO_H
#include "contracts/policy/sniff.h"

/* TLS handshake messages, either bare (e.g. QUIC CRYPTO) or inside TLS
 * plaintext records. A ClientHello may span any number of complete records
 * and the last record may itself be a partial TCP prefix. */
solaris_sniff_result_t solaris_sniff_client_hello(const uint8_t *data, size_t length, int records, char domain[256]);
#endif
