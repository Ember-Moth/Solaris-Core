#ifndef SOLARIS_TLS_H
#define SOLARIS_TLS_H

#include "contracts/io/carrier.h"

typedef struct solaris_tls_context solaris_tls_context_t;
enum { SOLARIS_TLS_1_2 = 0x0303, SOLARIS_TLS_1_3 = 0x0304 };
enum { SOLARIS_TLS_CIPHERS_DEFAULT = 0, SOLARIS_TLS_CIPHERS_HTTP2 = 1 };
#define SOLARIS_TLS_MAX_ALPN_OFFER 1024u
#define SOLARIS_TLS_MAX_ALPN_PROTOCOL 255u
struct ssl_st;
/* A handshake-only TLS carrier negotiates TLS over a framing carrier that
 * emits one complete TLS record per read during the handshake, then passes
 * that carrier's application bytes through. configure is called synchronously;
 * ready is called with the carrier still live, after the final TLS write
 * completes and before any application I/O. The context is retained on owner
 * before configure and released after SSL destruction (including rejection). */
typedef struct solaris_tls_handshake_only {
    void *context;
    solaris_status_t (*configure)(void *context, struct ssl_st *ssl);
    solaris_status_t (*ready)(void *context);
    void (*retain)(void *context);
    void (*release)(void *context);
} solaris_tls_handshake_only_t;
/* Optional replacement for PKI authentication. The static ops live for the
 * life of the stream. configure consumes borrowed config synchronously and
 * returns owner-local state; destroy accepts partial state (also on failure).
 * No application I/O is allowed until authenticated reports success. */
typedef struct solaris_tls_auth {
    solaris_status_t (*configure)(const solaris_buffer_t *config, solaris_budget_t *budget,
        struct ssl_st *ssl, void **state);
    int (*authenticated)(const void *state);
    void (*destroy)(void *state);
} solaris_tls_auth_t;

typedef struct solaris_tls_open_options {
    /* TLS wire format: nonempty one-byte-length-prefixed binary protocol names.
     * Copied before return; zero length uses the Chrome h2,http/1.1 offer. */
    const uint8_t *alpn;
    size_t alpn_length;
    int require_alpn;
    /* An HTTP/2-only caller can require ECDHE + AEAD in TLS 1.2.
     * This narrows the shared TLS offer and leaves TLS 1.3 unchanged. */
    uint32_t cipher_profile;
    /* Optional absolute owner-clock deadline for TCP connect + TLS handshake.
     * Zero preserves the existing dialer.open_timeout_ms behavior. */
    uint64_t deadline_ns;
    const solaris_tls_handshake_only_t *handshake_only;
    const solaris_tls_auth_t *auth;
    const solaris_buffer_t *auth_config;
} solaris_tls_open_options_t;

/* Immutable, shareable trust configuration. PEM roots (at most
 * SOLARIS_TRUST_PEM_MAX_BYTES) are copied/parsed now. With
 * SOLARIS_TLS_TRUST_SYSTEM the operating system's store (roots.h) is trusted
 * too and the PEM may be empty: platforms that list their roots add them now,
 * which may read files once per process, so create contexts off owner loops;
 * the others evaluate each server chain on the owner loop's thread pool. Without
 * the flag at least one PEM CA is required (EINVAL); ENOTSUP when the flag
 * brings no roots and the PEM is empty. TLS >= 1.2; chain and DNS/IP identity
 * verification are mandatory and the ClientHello does not depend on the trust.
 * BoringSSL's internal allocations are not part of the Solaris buffer budget.
 * SSL handshake size and BIO capacity are bounded independently. */
enum { SOLARIS_TLS_TRUST_SYSTEM = 1u };
solaris_status_t solaris_tls_context_create_ex(solaris_budget_t *budget,
    const void *ca_pem, size_t ca_pem_length, uint32_t flags, solaris_tls_context_t **out);
/* PEM only: solaris_tls_context_create_ex with no flags. */
solaris_status_t solaris_tls_context_create(solaris_budget_t *budget,
    const void *ca_pem, size_t ca_pem_length, solaris_tls_context_t **out);
void solaris_tls_context_retain(solaris_tls_context_t *context);
void solaris_tls_context_release(solaris_tls_context_t *context);

/* HTTP/1.1-only convenience entry used by the HTTP probe. identity is a DNS
 * name or numerical IP, never an empty name. The factory,
 * identity and options are copied/consumed before return; factory.context is
 * borrowed as documented by the carrier contract. A context reference is
 * retained until close. Pending writes count plaintext; wire buffers have
 * independent fixed bounds. Successful write completion means all generated
 * records have completed their underlying writes. */
solaris_status_t solaris_tls_open(solaris_executor_t *owner,
    solaris_tls_context_t *context, const char *identity, uint16_t minimum_version,
    const solaris_stream_factory_t *carrier, const solaris_dialer_options_t *options,
    const solaris_address_t *peer, const solaris_stream_callbacks_t *callbacks,
    void *callback_context, solaris_stream_t **out);

/* Extended opt-in form; trust may be NULL only with an explicit auth profile.
 * The outer
 * dialer.parent_scope is a same-owner, live cleanup fence. TLS retains it
 * through SSL/BIO/inner transport destruction, including rejected opens.
 * Inner carrier options carry the TLS scope as their parent. Custom carriers
 * must honor that fence for asynchronous cleanup after rejection. */
solaris_status_t solaris_tls_open_ex(solaris_executor_t *owner,
    solaris_tls_context_t *context, const char *identity, uint16_t minimum_version,
    const solaris_tls_open_options_t *tls_options,
    const solaris_stream_factory_t *carrier, const solaris_dialer_options_t *options,
    const solaris_address_t *peer, const solaris_stream_callbacks_t *callbacks,
    void *callback_context, solaris_stream_t **out);
/* Owner-only, copies binary bytes without a NUL terminator. Before successful
 * handshake: EAGAIN. A successful handshake without ALPN returns length zero.
 * EMSGSIZE reports required length; length may be queried with NULL/zero buffer.
 * Only the actual TLS stream is accepted, not an arbitrary outer wrapper. */
solaris_status_t solaris_tls_selected_alpn(solaris_stream_t *stream,
    void *out, size_t capacity, size_t *length);

/* REALITY adds Ed25519 for its authenticated certificate. */
int solaris_tls_set_chrome_verify_prefs(struct ssl_st *ssl, int allow_ed25519);

/* Optional TLS transport for callers that can also run without TLS. A
 * non-null trust context always came from the registered backend. */
typedef struct solaris_tls_backend {
    solaris_status_t (*create_context)(solaris_budget_t *budget,
        const void *ca_pem, size_t ca_pem_length, uint32_t flags, solaris_tls_context_t **out);
    void (*retain_context)(solaris_tls_context_t *context);
    void (*release_context)(solaris_tls_context_t *context);
    solaris_status_t (*open)(solaris_executor_t *owner, solaris_tls_context_t *context,
        const char *identity, uint16_t minimum_version, const solaris_tls_open_options_t *tls_options,
        const solaris_stream_factory_t *carrier, const solaris_dialer_options_t *options,
        const solaris_address_t *peer, const solaris_stream_callbacks_t *callbacks,
        void *callback_context, solaris_stream_t **out);
    solaris_status_t (*selected_alpn)(solaris_stream_t *stream, void *out, size_t capacity, size_t *length);
    solaris_status_t (*create_cache)(solaris_budget_t *control, solaris_budget_t *budget,
        size_t buffer_limit, uint64_t network_revision, struct solaris_tls_session_cache **out);
    void (*invalidate_cache)(struct solaris_tls_session_cache *cache, uint64_t network_revision);
    void (*destroy_cache)(struct solaris_tls_session_cache *cache);
    size_t (*trim_cache)(struct solaris_tls_session_cache *cache, int all);
} solaris_tls_backend_t;
extern const solaris_tls_backend_t *const solaris_tls_backend;

#endif
