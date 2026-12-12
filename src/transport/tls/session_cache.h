#ifndef SOLARIS_TLS_SESSION_CACHE_H
#define SOLARIS_TLS_SESSION_CACHE_H

#include "contracts/io/address.h"
#include "contracts/io/buffer.h"
#include <openssl/ssl.h>

typedef struct solaris_tls_session_cache solaris_tls_session_cache_t;

typedef struct solaris_tls_session_key {
    solaris_address_t endpoint;
    uint64_t trust_id;
    uint32_t cipher_profile;
    uint16_t minimum_version;
    char identity[254];
    uint8_t alpn_hash[32];
} solaris_tls_session_key_t;

solaris_status_t solaris_tls_cache_create(solaris_budget_t *control, solaris_budget_t *budget,
    size_t buffer_limit, uint64_t network_revision, solaris_tls_session_cache_t **out);
void solaris_tls_cache_destroy(solaris_tls_session_cache_t *cache);
/* Zero flushes unconditionally; a nonzero revision only flushes on change. */
void solaris_tls_cache_invalidate(solaris_tls_session_cache_t *cache, uint64_t network_revision);
/* Any thread. Drops expired tickets, or every entry when all is nonzero;
 * returns the entries removed. */
size_t solaris_tls_cache_trim(solaris_tls_session_cache_t *cache, int all);
/* A nonzero view restricts lookup and insertion to the committed network. */
uint64_t solaris_tls_cache_generation(solaris_tls_session_cache_t *cache, uint64_t view);
/* IPv4/IPv6 fallback key for static RSA only; family zero means unavailable. */
SSL_SESSION *solaris_tls_cache_lookup(solaris_tls_session_cache_t *cache, uint64_t generation,
    const solaris_tls_session_key_t *key, const solaris_address_t *peer, SSL_CTX *ctx);
void solaris_tls_cache_insert(solaris_tls_session_cache_t *cache, uint64_t generation,
    const solaris_tls_session_key_t *key, const solaris_address_t *peer, const SSL_SESSION *session);

#endif
