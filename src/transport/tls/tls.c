#include "transport/tls/tls.h"
#include "transport/tls/chrome_trust_anchor_ids.h"
#include "transport/tls/roots.h"
#include "transport/tls/session_cache.h"
#include "runtime/executor/uv.h"
#include <assert.h>
#include <limits.h>
#include <stdatomic.h>
#include <string.h>
#include <brotli/decode.h>
#include <openssl/bio.h>
#include <openssl/err.h>
#include <openssl/pem.h>
#include <openssl/pool.h>
#include <openssl/sha.h>
#include <openssl/ssl.h>
#include <openssl/x509.h>
#include <uv.h>

#define TLS_RECORD_BYTES 16384u
#define TLS_BIO_BYTES 32768u
/* At most 256 KiB accepted by the carrier, plus one staged BIO output. */
#define TLS_WIRE_REQUESTS 8u
#define TLS_CERT_BYTES (256u * 1024u)
#define TLS_PUMP_STEPS 32u
enum { TLS_WRITE, TLS_SHUTDOWN, TLS_RAW };

/* anchors counts the host PEM roots in native's store. system is set when the
 * OS store evaluates chains itself (roots.h); listed OS roots are in the store. */
struct solaris_tls_context {
    atomic_size_t references; SSL_CTX *native; uint64_t id; size_t anchors;
    const solaris_tls_roots_t *system;
};

static atomic_uint_fast64_t next_trust_id = 1u;
static uv_once_t session_once = UV_ONCE_INIT;
static int session_index = -1;
static int new_session(SSL *ssl, SSL_SESSION *session);

static void init_session_index(void)
{ session_index = SSL_get_ex_new_index(0, NULL, NULL, NULL, NULL); }

static uint64_t trust_id(void)
{
    uint_fast64_t id = atomic_load_explicit(&next_trust_id, memory_order_relaxed);
    do {
        if (id == UINT64_MAX) return 0u;
    } while (!atomic_compare_exchange_weak_explicit(&next_trust_id, &id, id + 1u,
        memory_order_relaxed, memory_order_relaxed));
    return (uint64_t)id;
}

static int decompress_certificate(SSL *ssl, CRYPTO_BUFFER **out, size_t length,
    const uint8_t *compressed, size_t compressed_length)
{
    (void)ssl;
    if (!length || length > TLS_CERT_BYTES) return 0;
    uint8_t *data = NULL;
    CRYPTO_BUFFER *certificate = CRYPTO_BUFFER_alloc(&data, length);
    if (!certificate) return 0;
    size_t decoded = length;
    if (BrotliDecoderDecompress(compressed_length, compressed, &decoded, data) != BROTLI_DECODER_RESULT_SUCCESS ||
        decoded != length) {
        CRYPTO_BUFFER_free(certificate); return 0;
    }
    *out = certificate;
    return 1;
}

static SSL_CTX *client_context(void)
{
    SSL_CTX *native = SSL_CTX_new(TLS_client_method());
    if (native != NULL) {
        SSL_CTX_set_verify(native, SSL_VERIFY_PEER, NULL);
        SSL_CTX_set_max_cert_list(native, TLS_CERT_BYTES);
        SSL_CTX_set_session_cache_mode(native, SSL_SESS_CACHE_OFF);
        SSL_CTX_set_grease_enabled(native, 1);
        if (!SSL_CTX_add_cert_compression_alg(native, TLSEXT_cert_compression_brotli, NULL, decompress_certificate)) {
            SSL_CTX_free(native); return NULL;
        }
    }
    return native;
}

int solaris_tls_set_chrome_verify_prefs(SSL *ssl, int allow_ed25519)
{
    static const uint16_t signatures[] = {SSL_SIGN_ML_DSA_44, SSL_SIGN_ML_DSA_65, SSL_SIGN_ML_DSA_87,
        SSL_SIGN_ECDSA_SECP256R1_SHA256, SSL_SIGN_RSA_PSS_RSAE_SHA256, SSL_SIGN_RSA_PKCS1_SHA256,
        SSL_SIGN_ECDSA_SECP384R1_SHA384, SSL_SIGN_RSA_PSS_RSAE_SHA384, SSL_SIGN_RSA_PKCS1_SHA384,
        SSL_SIGN_RSA_PSS_RSAE_SHA512, SSL_SIGN_RSA_PKCS1_SHA512, SSL_SIGN_ED25519};
    return SSL_set_verify_algorithm_prefs(ssl, signatures,
        sizeof(signatures) / sizeof(signatures[0]) - (allow_ed25519 ? 0u : 1u));
}

/* Chrome 159.0.8154.59, with the AES-accelerated order on every host. See
 * TLS_BACKEND.md for the upstream settings and protocol-specific restrictions. */
static int configure_chrome(SSL *ssl, const solaris_tls_open_options_t *options)
{
    static const uint16_t ciphers[] = {
        SSL_CIPHER_AES_128_GCM_SHA256, SSL_CIPHER_AES_256_GCM_SHA384, SSL_CIPHER_CHACHA20_POLY1305_SHA256};
    static const uint16_t groups[] = {SSL_GROUP_X25519_MLKEM768, SSL_GROUP_X25519,
        SSL_GROUP_SECP256R1, SSL_GROUP_SECP384R1};
    static const char http2_ciphers[] =
        "ECDHE-ECDSA-AES128-GCM-SHA256:ECDHE-RSA-AES128-GCM-SHA256:"
        "ECDHE-ECDSA-AES256-GCM-SHA384:ECDHE-RSA-AES256-GCM-SHA384:"
        "ECDHE-ECDSA-CHACHA20-POLY1305:ECDHE-RSA-CHACHA20-POLY1305";
    static const char chrome_ciphers[] =
        "ECDHE-ECDSA-AES128-GCM-SHA256:ECDHE-RSA-AES128-GCM-SHA256:"
        "ECDHE-ECDSA-AES256-GCM-SHA384:ECDHE-RSA-AES256-GCM-SHA384:"
        "ECDHE-ECDSA-CHACHA20-POLY1305:ECDHE-RSA-CHACHA20-POLY1305:"
        "ECDHE-RSA-AES128-SHA:ECDHE-RSA-AES256-SHA:AES128-GCM-SHA256:AES256-GCM-SHA384:AES128-SHA:AES256-SHA";
    if (!SSL_set1_tls13_ciphers(ssl, ciphers, NULL, sizeof(ciphers) / sizeof(ciphers[0])) ||
        !SSL_set_strict_cipher_list(ssl, options->cipher_profile == SOLARIS_TLS_CIPHERS_HTTP2 ? http2_ciphers : chrome_ciphers) ||
        !SSL_set1_group_ids(ssl, groups, sizeof(groups) / sizeof(groups[0])) ||
        !SSL_set1_client_key_shares(ssl, groups, 2u) || !solaris_tls_set_chrome_verify_prefs(ssl, 0) ||
        SSL_set_alpn_protos(ssl, options->alpn, options->alpn_length) != 0) return 0;
    /* This is a wire hint only; verification uses the context's trust. */
    if (!SSL_set1_requested_trust_anchors(ssl, chrome_trust_anchor_ids, sizeof(chrome_trust_anchor_ids))) return 0;
    SSL_set_permute_extensions(ssl, 1);
    SSL_set_enable_ech_grease(ssl, 1);
    SSL_enable_signed_cert_timestamps(ssl);
    SSL_enable_ocsp_stapling(ssl);
    SSL_set_alps_use_new_codepoint(ssl, 1);
    for (size_t offset = 0u; offset < options->alpn_length;) {
        size_t length = options->alpn[offset++];
        if (length == 2u && !memcmp(options->alpn + offset, "h2", 2u))
            return SSL_add_application_settings(ssl, options->alpn + offset, length, NULL, 0u);
        offset += length;
    }
    return 1;
}

/* Host PEM roots: at least one certificate, every one stored. */
static solaris_status_t add_pem(X509_STORE *store, const void *pem, size_t length, size_t *count)
{
    BIO *input = BIO_new_mem_buf(pem, (int)length);
    if (input == NULL) return SOLARIS_ENOMEM;
    int valid = 1;
    for (;;) {
        X509 *cert = PEM_read_bio_X509(input, NULL, NULL, NULL);
        if (cert == NULL) break;
        if (!X509_STORE_add_cert(store, cert)) valid = 0;
        X509_free(cert);
        (*count)++;
    }
    BIO_free(input);
    ERR_clear_error();
    return *count && valid ? SOLARIS_OK : SOLARIS_EINVAL;
}

solaris_status_t solaris_tls_context_create_ex(solaris_budget_t *budget,
    const void *ca_pem, size_t ca_pem_length, uint32_t flags, solaris_tls_context_t **out)
{
    if (out == NULL) return SOLARIS_EINVAL;
    *out = NULL;
    if (budget == NULL || (flags & ~(uint32_t)SOLARIS_TLS_TRUST_SYSTEM) || (ca_pem == NULL && ca_pem_length) ||
        ca_pem_length > SOLARIS_TRUST_PEM_MAX_BYTES) return SOLARIS_EINVAL;
    const solaris_tls_roots_t *roots = (flags & SOLARIS_TLS_TRUST_SYSTEM) ? solaris_tls_roots : NULL;
    if ((flags & SOLARIS_TLS_TRUST_SYSTEM) && roots == NULL) return SOLARIS_ENOTSUP;
    if (roots == NULL && ca_pem_length == 0u) return SOLARIS_EINVAL;
    solaris_tls_context_t *context = solaris_memory_allocate(budget, sizeof(*context));
    if (context == NULL) return SOLARIS_ENOMEM;
    memset(context, 0, sizeof(*context));
    atomic_init(&context->references, 1u);
    context->native = client_context();
    if (context->native == NULL) { solaris_memory_free(context); return SOLARIS_ENOMEM; }
    if (!SSL_CTX_set_min_proto_version(context->native, TLS1_2_VERSION)) {
        solaris_tls_context_release(context); return SOLARIS_EIO;
    }
    X509_STORE *store = SSL_CTX_get_cert_store(context->native);
    solaris_status_t rc = ca_pem_length ? add_pem(store, ca_pem, ca_pem_length, &context->anchors) : SOLARIS_OK;
    if (rc == SOLARIS_OK && roots != NULL && roots->load != NULL) {
        int added = roots->load(store);
        ERR_clear_error();
        rc = added < 0 ? SOLARIS_ENOMEM : !added && !context->anchors ? SOLARIS_ENOTSUP : SOLARIS_OK;
    } else if (roots != NULL) context->system = roots;
    if (rc != SOLARIS_OK) { solaris_tls_context_release(context); return rc; }
    context->id = trust_id();
    uv_once(&session_once, init_session_index);
    if (context->id && session_index >= 0) {
        SSL_CTX_set_session_cache_mode(context->native, SSL_SESS_CACHE_CLIENT | SSL_SESS_CACHE_NO_INTERNAL);
        SSL_CTX_sess_set_new_cb(context->native, new_session);
        SSL_CTX_set_timeout(context->native, 3600u);
        SSL_CTX_set_reverify_on_resume(context->native, 1);
    }
    *out = context;
    return SOLARIS_OK;
}

solaris_status_t solaris_tls_context_create(solaris_budget_t *budget,
    const void *ca_pem, size_t ca_pem_length, solaris_tls_context_t **out)
{ return solaris_tls_context_create_ex(budget, ca_pem, ca_pem_length, 0u, out); }

void solaris_tls_context_retain(solaris_tls_context_t *context)
{ (void)atomic_fetch_add_explicit(&context->references, 1u, memory_order_relaxed); }
void solaris_tls_context_release(solaris_tls_context_t *context)
{
    if (context != NULL && atomic_fetch_sub_explicit(&context->references, 1u, memory_order_acq_rel) == 1u) {
        SSL_CTX_free(context->native); solaris_memory_free(context);
    }
}

typedef struct tls_write {
    struct tls_write *next;
    solaris_slice_t slice;
    size_t offset;
    solaris_io_done_fn callback;
    void *context;
    struct tls_stream *tls;
    unsigned int wire_writes;
    solaris_status_t status;
    int kind;
} tls_write_t;

typedef struct tls_resumption {
    solaris_tls_session_cache_t *cache;
    solaris_tls_session_key_t key;
    solaris_address_t physical_peer; /* only used to bind static RSA */
    uint64_t generation;
} tls_resumption_t;

/* With an evaluating OS store (roots.h), the handshake waits in
 * SSL_ERROR_WANT_CERTIFICATE_VERIFY while the owner loop's thread pool checks
 * the chain. The job holds a scope reference, so the stream outlives it. */
typedef struct tls_verify {
    uv_work_t work;
    struct tls_stream *tls;
    solaris_status_t (*evaluate)(CRYPTO_BUFFER *const *chain, size_t count, const char *identity);
    CRYPTO_BUFFER **chain;
    size_t count;
    solaris_status_t status;
    int pending, done;
    char identity[254];
} tls_verify_t;

typedef struct tls_stream {
    solaris_stream_t stream, *wire;
    solaris_scope_t scope;
    solaris_scope_t *parent_scope;
    solaris_deferred_t pump;
    solaris_deadline_t *deadline;
    uint64_t open_deadline_ns;
    solaris_tls_context_t *trust;
    tls_resumption_t *resumption;
    tls_verify_t *verify;
    solaris_tls_handshake_only_t handshake_only;
    const solaris_tls_auth_t *auth;
    void *auth_state;
    SSL *ssl;
    BIO *bio;
    solaris_dialer_options_t options;
    solaris_stream_callbacks_t callbacks;
    void *context;
    solaris_io_snapshot_t stats;
    tls_write_t *head, *tail, *submit;
    unsigned int wire_writes;
    const solaris_buffer_t *input;
    size_t input_offset;
    uint8_t record_header[5];
    size_t record_header_size, record_remaining;
    solaris_buffer_t *output;
    tls_write_t *output_request;
    solaris_buffer_t *alpn_offer;
    uint8_t selected_alpn[SOLARIS_TLS_MAX_ALPN_PROTOCOL];
    size_t selected_alpn_length;
    solaris_status_t close_status;
    int accepted, connected, opened, handshake_done, reading;
    int close_requested, writable_requested, write_error, wire_shutting;
    int shutdown_requested, notify_sent, wire_eof, wire_gone, bio_eof;
    int record_complete, want_input, raw_requested;
    int require_alpn;
} tls_stream_t;

static void schedule(tls_stream_t *tls);
static void fail(tls_stream_t *tls, solaris_status_t status);

static void finish_request(tls_stream_t *tls, solaris_status_t status)
{
    tls_write_t *request = tls->head;
    if (tls->submit == request) tls->submit = request->next;
    tls->head = request->next;
    if (tls->head == NULL) tls->tail = NULL;
    if (request->kind == TLS_WRITE) {
        tls->stats.pending_bytes -= request->slice.length;
        tls->stats.pending_requests--;
        if (status == SOLARIS_OK) tls->stats.bytes_written += request->slice.length;
    } else if (status == SOLARIS_OK && request->kind == TLS_SHUTDOWN) tls->stats.write_shutdown = 1u;
    request->callback(request->context, status);
    solaris_buffer_release(request->slice.buffer);
    solaris_memory_free(request);
    if (tls->writable_requested && !tls->scope.cancelled && !tls->shutdown_requested) {
        tls->writable_requested = 0;
        if (tls->callbacks.on_writable != NULL) tls->callbacks.on_writable(tls->context, &tls->stream);
    }
}

static void cancel(void *context)
{
    tls_stream_t *tls = context;
    if (!tls->close_requested) { tls->close_requested = 1; tls->close_status = SOLARIS_ECANCELLED; }
    if (tls->wire != NULL) (void)solaris_stream_close(tls->wire);
    if (tls->deadline != NULL) solaris_deadline_cancel(tls->deadline);
    if (tls->verify != NULL && tls->verify->pending) (void)uv_cancel((uv_req_t *)&tls->verify->work);
    if (tls->accepted) schedule(tls);
}

static void destroyed(void *context)
{
    tls_stream_t *tls = context;
    assert(tls->head == NULL && tls->wire == NULL);
    if (tls->accepted) tls->callbacks.on_close(tls->context, &tls->stream, tls->close_status);
    SSL_free(tls->ssl); BIO_free(tls->bio);
    solaris_memory_free(tls->resumption);
    solaris_memory_free(tls->verify);
    if (tls->handshake_only.release) tls->handshake_only.release(tls->handshake_only.context);
    if (tls->auth) tls->auth->destroy(tls->auth_state);
    solaris_tls_context_release(tls->trust);
    solaris_buffer_release(tls->input); solaris_buffer_release(tls->output);
    solaris_buffer_release(tls->alpn_offer);
    solaris_scope_t *parent = tls->parent_scope;
    solaris_memory_free(tls);
    if (parent) solaris_scope_release(parent);
}

static solaris_status_t select_alpn(tls_stream_t *tls)
{
    const uint8_t *selected = NULL; unsigned length = 0;
    SSL_get0_alpn_selected(tls->ssl, &selected, &length);
    if (!length) return tls->require_alpn ? SOLARIS_ENOTSUP : SOLARIS_OK;
    if (!selected || length > sizeof(tls->selected_alpn) || !tls->alpn_offer) return SOLARIS_EIO;
    const uint8_t *offer = solaris_buffer_data(tls->alpn_offer);
    size_t size = solaris_buffer_length(tls->alpn_offer);
    for (size_t offset = 0; offset < size;) {
        size_t count = offer[offset++];
        if (count == length && !memcmp(offer + offset, selected, count)) {
            memcpy(tls->selected_alpn, selected, count); tls->selected_alpn_length = count; return SOLARIS_OK;
        }
        offset += count;
    }
    return SOLARIS_EIO;
}

static int new_session(SSL *ssl, SSL_SESSION *session)
{
    tls_stream_t *tls = SSL_get_ex_data(ssl, session_index);
    /* TLS 1.2 can call back inside SSL_do_handshake, before on_open. Both
     * versions must obey the same identity and ALPN checks as the stream. */
    if (tls && tls->resumption && !tls->scope.cancelled && SSL_get_verify_result(ssl) == X509_V_OK &&
        select_alpn(tls) == SOLARIS_OK) {
        tls_resumption_t *r = tls->resumption;
        solaris_tls_cache_insert(r->cache, r->generation, &r->key, &r->physical_peer, session);
    }
    return 0; /* BoringSSL still owns the SSL_SESSION; the cache stores DER. */
}

/* BoringSSL only reverifies resumed chains through custom verification.
 * Apply the same store, server purpose and DNS/IP parameters as its normal
 * X.509 path, also if the peer declines the offered session. */
static enum ssl_verify_result_t verify_session(SSL *ssl, uint8_t *alert)
{
    STACK_OF(X509) *chain = SSL_get_peer_cert_chain(ssl);
    X509 *leaf = chain ? sk_X509_value(chain, 0) : NULL;
    X509_STORE_CTX *verify = X509_STORE_CTX_new();
    X509_STORE *store = SSL_CTX_get_cert_store(SSL_get_SSL_CTX(ssl));
    int valid = leaf && verify && X509_STORE_CTX_init(verify, store, leaf, chain) &&
        X509_STORE_CTX_set_default(verify, "ssl_server") &&
        X509_VERIFY_PARAM_set1(X509_STORE_CTX_get0_param(verify), SSL_get0_param(ssl));
    if (valid) {
        valid = X509_verify_cert(verify) == 1;
        if (!valid) *alert = (uint8_t)SSL_alert_from_verify_result(X509_STORE_CTX_get_error(verify));
    } else *alert = SSL_AD_INTERNAL_ERROR;
    X509_STORE_CTX_free(verify);
    if (valid) ERR_clear_error();
    return valid ? ssl_verify_ok : ssl_verify_invalid;
}

static void release_chain(tls_verify_t *verify)
{
    for (size_t i = 0u; i < verify->count; ++i) CRYPTO_BUFFER_free(verify->chain[i]);
    solaris_memory_free(verify->chain);
    verify->chain = NULL; verify->count = 0u;
}
static void evaluate_chain(uv_work_t *work)
{
    tls_verify_t *verify = work->data;
    verify->status = verify->evaluate(verify->chain, verify->count, verify->identity);
}
static void evaluated(uv_work_t *work, int status)
{
    tls_verify_t *verify = work->data;
    tls_stream_t *tls = verify->tls;
    release_chain(verify);
    verify->pending = 0; verify->done = 1;
    if (status == UV_ECANCELED) verify->status = SOLARIS_ECANCELLED;
    if (!tls->scope.cancelled) {
        if (verify->status == SOLARIS_OK || verify->status == SOLARIS_EACCESS) schedule(tls);
        else fail(tls, verify->status);
    }
    solaris_scope_release(&tls->scope);
}

/* Fresh and resumed handshakes alike. Host PEM roots join the OS store: a
 * chain they anchor passes here on the owner, any other goes to the OS. */
static enum ssl_verify_result_t verify_system(SSL *ssl, uint8_t *alert)
{
    tls_stream_t *tls = SSL_get_ex_data(ssl, session_index);
    tls_verify_t *verify = tls->verify;
    if (verify->pending) return ssl_verify_retry;
    if (verify->done) {
        verify->done = 0;
        if (verify->status == SOLARIS_OK) return ssl_verify_ok;
        *alert = SSL_AD_BAD_CERTIFICATE;
        return ssl_verify_invalid;
    }
    if (tls->trust->anchors && verify_session(ssl, alert) == ssl_verify_ok) return ssl_verify_ok;
    ERR_clear_error();
    *alert = SSL_AD_INTERNAL_ERROR;
    const STACK_OF(CRYPTO_BUFFER) *chain = SSL_get0_peer_certificates(ssl);
    size_t count = chain ? sk_CRYPTO_BUFFER_num(chain) : 0u;
    if (count == 0u) { *alert = SSL_AD_BAD_CERTIFICATE; return ssl_verify_invalid; }
    verify->chain = solaris_memory_allocate(solaris_executor_budget(tls->scope.owner), count * sizeof(*verify->chain));
    if (verify->chain == NULL) return ssl_verify_invalid;
    for (; verify->count < count; ++verify->count) {
        verify->chain[verify->count] = sk_CRYPTO_BUFFER_value(chain, verify->count);
        CRYPTO_BUFFER_up_ref(verify->chain[verify->count]);
    }
    verify->work.data = verify;
    if (uv_queue_work(solaris_executor_loop(tls->scope.owner), &verify->work, evaluate_chain, evaluated) != 0) {
        release_chain(verify); return ssl_verify_invalid;
    }
    verify->pending = 1;
    solaris_scope_retain(&tls->scope);
    return ssl_verify_retry;
}

static void offer_session(tls_stream_t *tls, solaris_stream_t *wire)
{
    tls_resumption_t *r = tls->resumption;
    if (!r) return;
    if (solaris_tcp_peer_address(wire, &r->physical_peer) != SOLARIS_OK)
        r->physical_peer.family = 0u;
    SSL_SESSION *session = solaris_tls_cache_lookup(r->cache, r->generation, &r->key, &r->physical_peer,
        SSL_get_SSL_CTX(tls->ssl));
    if (session && SSL_set_session(tls->ssl, session) && tls->verify == NULL)
        SSL_set_custom_verify(tls->ssl, SSL_VERIFY_PEER, verify_session);
    SSL_SESSION_free(session);
}

static void fail(tls_stream_t *tls, solaris_status_t status)
{
    if (tls->close_requested) return;
    tls->close_requested = 1; tls->close_status = status;
    solaris_scope_cancel(&tls->scope);
}
/* A closing carrier rejects calls with ECLOSED and then reports why it closed
 * through wire_close. Adopting ECLOSED here would hide that cause (for example
 * ENOMEM after a failed read buffer), so wait for the close callback. */
static void wire_failed(tls_stream_t *tls, solaris_status_t status)
{
    if (status != SOLARIS_ECLOSED) fail(tls, status);
}

static void deadline(void *context, solaris_status_t status)
{
    tls_stream_t *tls = context;
    tls->deadline = NULL;
    if (status == SOLARIS_OK && !tls->opened) fail(tls, SOLARIS_ETIMEDOUT);
    solaris_scope_release(&tls->scope);
}

static void wire_open(void *context, solaris_stream_t *wire, solaris_status_t status)
{
    tls_stream_t *tls = context;
    if (!tls->scope.cancelled) {
        if (status != SOLARIS_OK) fail(tls, status);
        else { offer_session(tls, wire); tls->connected = 1; schedule(tls); }
    }
}

static void wire_data(void *context, solaris_stream_t *wire, const solaris_buffer_t *buffer)
{
    tls_stream_t *tls = context;
    if (tls->scope.cancelled) return;
    assert(tls->input == NULL);
    tls->input = buffer; tls->input_offset = 0u; solaris_buffer_retain(buffer);
    (void)solaris_stream_set_reading(wire, 0);
    schedule(tls);
}

static void wire_eof(void *context, solaris_stream_t *wire)
{
    (void)wire;
    tls_stream_t *tls = context;
    tls->wire_eof = 1;
    if (!tls->scope.cancelled) schedule(tls);
}
static void wire_writable(void *context, solaris_stream_t *wire)
{ (void)wire; if (!((tls_stream_t *)context)->scope.cancelled) schedule(context); }
static void wire_close(void *context, solaris_stream_t *wire, solaris_status_t status)
{
    (void)wire;
    tls_stream_t *tls = context;
    tls->wire = NULL; tls->wire_gone = 1;
    if (!tls->scope.cancelled) {
        if (status == SOLARIS_OK && tls->wire_eof && (tls->opened || !tls->handshake_only.ready)) schedule(tls);
        else fail(tls, status == SOLARIS_OK ? SOLARIS_EIO : status);
    }
    solaris_scope_release(&tls->scope);
}

static const solaris_stream_callbacks_t wire_callbacks = {
    wire_open, wire_data, wire_eof, wire_writable, wire_close
};

static void wire_written(void *context, solaris_status_t status)
{
    tls_stream_t *tls = context;
    tls->wire_writes--;
    if (!tls->scope.cancelled) {
        if (status != SOLARIS_OK) fail(tls, status);
        else schedule(tls);
    }
    solaris_scope_release(&tls->scope);
}

/* Write completions belong to the producing plaintext request, not to a
 * whole burst. Keep the successful prefix even if a later piece fails. */
static void finish_writes(tls_stream_t *tls)
{
    while (!tls->scope.cancelled && tls->head != NULL && tls->head->kind == TLS_WRITE) {
        tls_write_t *request = tls->head;
        if (request->status != SOLARIS_OK) { fail(tls, request->status); break; }
        if (request == tls->submit || request->wire_writes != 0u) break;
        finish_request(tls, SOLARIS_OK);
    }
}
static void write_failed(tls_stream_t *tls, tls_write_t *request, solaris_status_t status)
{
    if (request->status == SOLARIS_OK) request->status = status;
    tls->write_error = 1;
    finish_writes(tls);
}
static void data_written(void *context, solaris_status_t status)
{
    tls_write_t *request = context;
    tls_stream_t *tls = request->tls;
    tls->wire_writes--; request->wire_writes--;
    if (status == SOLARIS_OK) finish_writes(tls);
    else if (!tls->scope.cancelled) write_failed(tls, request, status);
    schedule(tls);
    solaris_scope_release(&tls->scope);
}
static int submit_wire(tls_stream_t *tls, const solaris_slice_t *slice, tls_write_t *request)
{
    if (tls->wire_writes >= TLS_WIRE_REQUESTS) return 0;
    solaris_status_t rc = solaris_stream_write(tls->wire, slice,
        request != NULL ? data_written : wire_written, request != NULL ? (void *)request : tls);
    if (rc == SOLARIS_OK) {
        tls->wire_writes++;
        if (request != NULL) request->wire_writes++;
        solaris_scope_retain(&tls->scope);
        return 1;
    }
    if (rc != SOLARIS_EAGAIN && rc != SOLARIS_ECLOSED) {
        if (request != NULL) write_failed(tls, request, rc);
        else fail(tls, rc);
    }
    return 0;
}
static void wire_shutdown(void *context, solaris_status_t status)
{
    tls_stream_t *tls = context;
    tls->wire_shutting = 0;
    if (!tls->scope.cancelled) {
        assert(tls->head != NULL && tls->head->kind == TLS_SHUTDOWN);
        finish_request(tls, status);
        if (status != SOLARIS_OK || tls->stats.read_eof) fail(tls, status);
        else schedule(tls);
    }
    solaris_scope_release(&tls->scope);
}

/* The paired BIO bounds each output buffer. Drain it in one copy, including
 * the record overhead; the output slot preserves bytes across EAGAIN. */
static int stage_output(tls_stream_t *tls, tls_write_t *request)
{
    size_t count = BIO_pending(tls->bio);
    if (count == 0u) return 1;
    /* An outer TLS control record must never cross the raw write barrier. */
    if (tls->stats.raw_write) { fail(tls, SOLARIS_EIO); return 0; }
    assert(tls->output == NULL && count <= TLS_BIO_BYTES);
    solaris_status_t rc = solaris_buffer_allocate(solaris_executor_budget(tls->scope.owner), count, &tls->output);
    if (rc == SOLARIS_OK) {
        int got = BIO_read(tls->bio, solaris_buffer_mutable_data(tls->output), (int)count);
        if (got == (int)count) {
            (void)solaris_buffer_set_length(tls->output, count); solaris_buffer_publish(tls->output);
            tls->output_request = request;
            return 1;
        }
        rc = SOLARIS_EIO;
    }
    if (request != NULL) write_failed(tls, request, rc);
    else fail(tls, rc);
    return 0;
}

/* True when all BIO output has been admitted, not necessarily completed. */
static int flush_wire(tls_stream_t *tls)
{
    while (!tls->scope.cancelled && !tls->write_error) {
        if (tls->output == NULL && !stage_output(tls, NULL)) break;
        if (tls->output == NULL) return 1;
        solaris_slice_t slice = {tls->output, 0u, solaris_buffer_length(tls->output)};
        tls_write_t *request = tls->output_request;
        if (!submit_wire(tls, &slice, request)) break;
        solaris_buffer_release(tls->output); tls->output = NULL; tls->output_request = NULL;
        if (request != NULL && request->offset == request->slice.length) tls->submit = request->next;
    }
    return 0;
}

static int feed_wire(tls_stream_t *tls)
{
    if (tls->stats.raw_read || !tls->want_input ||
        (tls->handshake_done && (!tls->reading || tls->handshake_only.ready))) return 0;
    if (tls->input == NULL) {
        if (tls->wire_eof && !tls->bio_eof) { (void)BIO_shutdown_wr(tls->bio); tls->bio_eof = 1; return 1; }
        return 0;
    }
    if (tls->record_complete) {
        tls->record_complete = 0; tls->record_header_size = 0u; tls->record_remaining = 0u;
    }
    size_t remaining = solaris_buffer_length(tls->input) - tls->input_offset;
    size_t amount = tls->record_header_size < 5u ? 5u - tls->record_header_size : tls->record_remaining;
    if (amount > remaining) amount = remaining;
    const uint8_t *input = solaris_buffer_data(tls->input) + tls->input_offset;
    int written = BIO_write(tls->bio, input, (int)amount);
    if (written > 0) {
        tls->input_offset += (size_t)written;
        if (tls->record_header_size < 5u) {
            memcpy(tls->record_header + tls->record_header_size, input, (size_t)written);
            tls->record_header_size += (size_t)written;
            if (tls->record_header_size == 5u) {
                tls->record_remaining = ((size_t)tls->record_header[3] << 8u) | tls->record_header[4];
                if (tls->record_header[1] != 3u || tls->record_header[0] < 20u || tls->record_header[0] > 23u ||
                    tls->record_remaining > TLS_RECORD_BYTES + 2048u) { fail(tls, SOLARIS_EIO); return 0; }
            }
        } else tls->record_remaining -= (size_t)written;
        if (tls->record_header_size == 5u && tls->record_remaining == 0u) {
            tls->record_complete = 1; tls->want_input = 0;
        }
    }
    else if (!BIO_should_retry(tls->bio)) { fail(tls, SOLARIS_EIO); return 0; }
    if (tls->input_offset == solaris_buffer_length(tls->input)) {
        solaris_buffer_release(tls->input); tls->input = NULL; tls->input_offset = 0u;
    }
    return written > 0;
}

/* SSL_get_error must immediately follow its SSL operation, before callbacks
 * or BIO work can alter the thread's error queue. */
static int ssl_result(tls_stream_t *tls, int result, tls_write_t *request)
{
    int error = SSL_get_error(tls->ssl, result);
    if (error == SSL_ERROR_WANT_READ) {
        int changed = !tls->want_input; tls->want_input = 1; return changed;
    }
    /* flush_wire drains the BIO pair; an evaluated chain reschedules the pump. */
    if (error == SSL_ERROR_WANT_WRITE || error == SSL_ERROR_WANT_CERTIFICATE_VERIFY) return 0;
    if (error == SSL_ERROR_ZERO_RETURN && tls->handshake_done) {
        if (!tls->stats.read_eof) {
            tls->stats.read_eof = 1u;
            if (tls->callbacks.on_eof != NULL) tls->callbacks.on_eof(tls->context, &tls->stream);
            if (tls->stats.write_shutdown && !tls->scope.cancelled) fail(tls, SOLARIS_OK);
        }
        return 0;
    }
    tls->stats.last_system_error = (int32_t)ERR_peek_error();
    solaris_status_t status = SSL_get_verify_result(tls->ssl) == X509_V_OK ? SOLARIS_EIO : SOLARIS_EACCESS;
    if (request != NULL) write_failed(tls, request, status);
    else fail(tls, status);
    ERR_clear_error();
    return 0;
}

static int read_raw_data(tls_stream_t *tls)
{
    size_t pending = (size_t)SSL_pending(tls->ssl);
    size_t amount = pending != 0u ? pending : tls->input != NULL ? solaris_buffer_length(tls->input) - tls->input_offset : 0u;
    if (amount == 0u) {
        if (tls->wire_eof && !tls->stats.read_eof) {
            tls->stats.read_eof = 1u;
            if (tls->callbacks.on_eof != NULL) tls->callbacks.on_eof(tls->context, &tls->stream);
            if (!tls->scope.cancelled && (tls->stats.write_shutdown || tls->wire_gone)) fail(tls, SOLARIS_OK);
            return 1;
        }
        return 0;
    }
    if (amount > tls->options.read_chunk_size) amount = tls->options.read_chunk_size;
    solaris_buffer_t *buffer;
    solaris_status_t rc = solaris_buffer_allocate(solaris_executor_budget(tls->scope.owner), amount, &buffer);
    if (rc != SOLARIS_OK) { fail(tls, rc); return 0; }
    if (pending != 0u) {
        /* Only plaintext from the already authenticated current record is
         * drained here. No subsequent record is fed to SSL after transition. */
        int count = SSL_read(tls->ssl, solaris_buffer_mutable_data(buffer), (int)amount);
        if (count <= 0) { solaris_buffer_release(buffer); fail(tls, SOLARIS_EIO); return 0; }
        amount = (size_t)count;
    } else {
        memcpy(solaris_buffer_mutable_data(buffer), solaris_buffer_data(tls->input) + tls->input_offset, amount);
        tls->input_offset += amount;
        if (tls->input_offset == solaris_buffer_length(tls->input)) {
            solaris_buffer_release(tls->input); tls->input = NULL; tls->input_offset = 0u;
        }
    }
    (void)solaris_buffer_set_length(buffer, amount); solaris_buffer_publish(buffer);
    tls->stats.bytes_read += amount; tls->callbacks.on_data(tls->context, &tls->stream, buffer);
    solaris_buffer_release(buffer); return 1;
}

static void opened(tls_stream_t *tls)
{
    if (tls->deadline != NULL) solaris_deadline_cancel(tls->deadline);
    tls->opened = 1;
    tls->callbacks.on_open(tls->context, &tls->stream, SOLARIS_OK);
}

static void pump(void *context)
{
    tls_stream_t *tls = context;
    unsigned int step = 0u;
    while (!tls->scope.cancelled && tls->connected && step++ < TLS_PUMP_STEPS) {
        int progress = feed_wire(tls);
        if (tls->scope.cancelled) break;
        if (!tls->handshake_done) {
            if (solaris_executor_now_ns(tls->scope.owner) >= tls->open_deadline_ns) {
                fail(tls, SOLARIS_ETIMEDOUT); break;
            }
            ERR_clear_error();
            int rc = SSL_do_handshake(tls->ssl);
            if (rc == 1) {
                if (solaris_executor_now_ns(tls->scope.owner) >= tls->open_deadline_ns) {
                    fail(tls, SOLARIS_ETIMEDOUT); break;
                }
                if (tls->auth && !tls->auth->authenticated(tls->auth_state)) {
                    fail(tls, SOLARIS_EACCESS); break;
                }
                solaris_status_t alpn_status = select_alpn(tls);
                if (alpn_status != SOLARIS_OK) { fail(tls, alpn_status); break; }
                tls->handshake_done = 1;
                if (!tls->handshake_only.ready) opened(tls);
                progress = 1;
            } else progress |= ssl_result(tls, rc, NULL);
        }
        if (tls->scope.cancelled) break;
        int admitted = flush_wire(tls);
        if (tls->scope.cancelled) break;
        int drained = admitted && tls->wire_writes == 0u;
        if (tls->handshake_done && !tls->opened && drained) {
            if (!tls->record_complete || tls->input || BIO_pending(SSL_get_rbio(tls->ssl)) || SSL_pending(tls->ssl)) {
                fail(tls, SOLARIS_EIO); break;
            }
            solaris_status_t rc = solaris_executor_now_ns(tls->scope.owner) >= tls->open_deadline_ns ?
                SOLARIS_ETIMEDOUT : tls->handshake_only.ready(tls->handshake_only.context);
            if (rc != SOLARIS_OK) { fail(tls, rc); break; }
            tls->stats.raw_read = 1u; tls->stats.raw_write = 1u;
            opened(tls); progress = 1;
        }
        if (tls->opened && tls->submit != NULL && admitted && !tls->wire_shutting && !tls->scope.cancelled &&
            (tls->submit->kind == TLS_WRITE || (drained && tls->submit == tls->head))) {
            tls_write_t *request = tls->submit;
            if (request->kind == TLS_RAW) {
                tls->stats.raw_write = 1u; finish_request(tls, SOLARIS_OK); progress = 1;
            } else if (request->kind == TLS_SHUTDOWN) {
                if (!tls->notify_sent && !tls->stats.raw_write && !tls->stats.raw_read) {
                    ERR_clear_error();
                    int rc = SSL_shutdown(tls->ssl);
                    if (rc >= 0) { tls->notify_sent = 1; progress = 1; }
                    else progress |= ssl_result(tls, rc, NULL);
                } else {
                    solaris_status_t rc = solaris_stream_shutdown_write(tls->wire, wire_shutdown, tls);
                    if (rc == SOLARIS_OK) { tls->wire_shutting = 1; solaris_scope_retain(&tls->scope); }
                    else wire_failed(tls, rc);
                }
            } else if (request->offset == request->slice.length) {
                tls->submit = request->next; finish_writes(tls); progress = 1;
            } else if (tls->wire_writes < TLS_WIRE_REQUESTS) {
                size_t amount = request->slice.length - request->offset;
                if (tls->stats.raw_write) {
                    if (amount > TLS_BIO_BYTES) amount = TLS_BIO_BYTES;
                    solaris_slice_t slice = {request->slice.buffer, request->slice.offset + request->offset, amount};
                    if (submit_wire(tls, &slice, request)) {
                        request->offset += amount; progress = 1;
                        if (request->offset == request->slice.length) tls->submit = request->next;
                    }
                } else {
                    if (amount > TLS_RECORD_BYTES) amount = TLS_RECORD_BYTES;
                    const uint8_t *input = solaris_buffer_data(request->slice.buffer) + request->slice.offset + request->offset;
                    ERR_clear_error();
                    int rc = SSL_write(tls->ssl, input, (int)amount);
                    if (rc > 0) { request->offset += (size_t)rc; progress = 1; }
                    else progress |= ssl_result(tls, rc, request);
                    if (!tls->scope.cancelled && !tls->write_error && stage_output(tls, request)) (void)flush_wire(tls);
                }
            }
        }
        if (tls->scope.cancelled) break;
        if (tls->opened && tls->reading && !tls->stats.read_eof) {
            if (tls->stats.raw_read) progress |= read_raw_data(tls);
            else {
            solaris_buffer_t *buffer = NULL;
            solaris_status_t rc = solaris_buffer_allocate(solaris_executor_budget(tls->scope.owner),
                tls->options.read_chunk_size, &buffer);
            if (rc != SOLARIS_OK) { fail(tls, rc); break; }
            ERR_clear_error();
            int count = SSL_read(tls->ssl, solaris_buffer_mutable_data(buffer), (int)tls->options.read_chunk_size);
            if (count > 0) {
                (void)solaris_buffer_set_length(buffer, (size_t)count); solaris_buffer_publish(buffer);
                tls->stats.bytes_read += (uint64_t)count;
                tls->callbacks.on_data(tls->context, &tls->stream, buffer); progress = 1;
            } else progress |= ssl_result(tls, count, NULL);
            solaris_buffer_release(buffer);
            }
        }
        if (tls->scope.cancelled) break;
        (void)flush_wire(tls);
        if (!progress) break;
    }
    if (tls->scope.cancelled) {
        solaris_status_t status = tls->close_status == SOLARIS_OK ? SOLARIS_ECANCELLED : tls->close_status;
        if (!tls->opened) { tls->opened = 1; tls->callbacks.on_open(tls->context, &tls->stream, status); }
        tls->output_request = NULL;
        while (tls->head != NULL && tls->head->wire_writes == 0u) finish_request(tls, status);
    } else {
        if (tls->wire != NULL && !tls->wire_eof) {
            int want = tls->input == NULL && (!tls->handshake_done || (tls->opened && tls->reading && !tls->stats.read_eof));
            solaris_status_t rc = solaris_stream_set_reading(tls->wire, want);
            if (rc != SOLARIS_OK) wire_failed(tls, rc);
        }
        if (step > TLS_PUMP_STEPS && !tls->scope.cancelled) schedule(tls);
    }
    solaris_scope_release(&tls->scope);
}

static void schedule(tls_stream_t *tls)
{
    if (tls->pump.queued) return;
    solaris_scope_retain(&tls->scope);
    solaris_status_t rc = solaris_executor_defer(tls->scope.owner, &tls->pump);
    assert(rc == SOLARIS_OK); (void)rc;
}

static solaris_status_t enqueue(tls_stream_t *tls, const solaris_slice_t *slice,
    int kind, solaris_io_done_fn done, void *context)
{
    if (tls->scope.cancelled || tls->shutdown_requested || !solaris_executor_accepting(tls->scope.owner))
        return SOLARIS_ECLOSED;
    if (!tls->opened) return SOLARIS_EBUSY;
    if (kind == TLS_RAW && tls->handshake_only.ready) return SOLARIS_ENOTSUP;
    if (kind == TLS_RAW && tls->raw_requested) return SOLARIS_EBUSY;
    if (slice != NULL) {
        if (slice->length > tls->options.pending_byte_limit) return SOLARIS_EMSGSIZE;
        if (tls->stats.pending_requests >= tls->options.pending_request_limit ||
            tls->stats.pending_bytes > tls->options.pending_byte_limit - slice->length) {
            tls->writable_requested = 1; return SOLARIS_EAGAIN;
        }
    }
    tls_write_t *request = solaris_memory_allocate(solaris_executor_budget(tls->scope.owner), sizeof(*request));
    if (request == NULL) return SOLARIS_ENOMEM;
    memset(request, 0, sizeof(*request));
    request->callback = done; request->context = context; request->kind = kind; request->tls = tls;
    if (slice != NULL) {
        request->slice = *slice; solaris_buffer_retain(slice->buffer);
        tls->stats.pending_requests++; tls->stats.pending_bytes += slice->length;
    } else if (kind == TLS_SHUTDOWN) tls->shutdown_requested = 1;
    else tls->raw_requested = 1;
    if (tls->tail != NULL) tls->tail->next = request;
    else tls->head = request;
    if (tls->submit == NULL) tls->submit = request;
    tls->tail = request;
    schedule(tls);
    return SOLARIS_OK;
}
static solaris_status_t write_stream(void *state, const solaris_slice_t *slice, solaris_io_done_fn done, void *context)
{ return enqueue(state, slice, TLS_WRITE, done, context); }
static solaris_status_t shutdown_stream(void *state, solaris_io_done_fn done, void *context)
{ return enqueue(state, NULL, TLS_SHUTDOWN, done, context); }
static uint32_t raw_capabilities(void *state)
{
    tls_stream_t *tls = state;
    return tls->scope.cancelled || tls->handshake_only.ready ? 0u : SOLARIS_STREAM_RAW_READ | SOLARIS_STREAM_RAW_WRITE;
}
static solaris_status_t read_raw(void *state)
{
    tls_stream_t *tls = state;
    if (tls->scope.cancelled) return SOLARIS_ECLOSED;
    if (tls->handshake_only.ready) return SOLARIS_ENOTSUP;
    if (tls->stats.raw_read) return SOLARIS_OK;
    if (!tls->handshake_done || !tls->record_complete || BIO_pending(SSL_get_rbio(tls->ssl)) != 0u) return SOLARIS_EBUSY;
    tls->stats.raw_read = 1u; schedule(tls); return SOLARIS_OK;
}
static solaris_status_t write_raw(void *state, solaris_io_done_fn done, void *context)
{ return enqueue(state, NULL, TLS_RAW, done, context); }
static solaris_status_t reading(void *state, int enabled)
{
    tls_stream_t *tls = state;
    if (tls->scope.cancelled || (enabled && tls->stats.read_eof)) return SOLARIS_ECLOSED;
    tls->reading = enabled;
    if (!enabled && tls->handshake_done && tls->wire != NULL) (void)solaris_stream_set_reading(tls->wire, 0);
    schedule(tls); return SOLARIS_OK;
}
static solaris_status_t close_stream(void *state)
{ fail(state, SOLARIS_OK); return SOLARIS_OK; }
static solaris_status_t snapshot(void *state, solaris_io_snapshot_t *out)
{ *out = ((tls_stream_t *)state)->stats; return SOLARIS_OK; }
static const solaris_stream_raw_ops_t raw_operations = {raw_capabilities, read_raw, write_raw};
static const solaris_stream_ops_t operations = {write_stream, shutdown_stream, reading, close_stream, snapshot, &raw_operations};

solaris_status_t solaris_tls_open_ex(solaris_executor_t *owner,
    solaris_tls_context_t *trust, const char *identity, uint16_t minimum_version,
    const solaris_tls_open_options_t *tls_options,
    const solaris_stream_factory_t *carrier, const solaris_dialer_options_t *options,
    const solaris_address_t *peer, const solaris_stream_callbacks_t *callbacks,
    void *callback_context, solaris_stream_t **out)
{
    if (out == NULL) return SOLARIS_EINVAL;
    *out = NULL;
    if (owner == NULL || identity == NULL || identity[0] == '\0' ||
        strlen(identity) > 253u || (minimum_version != SOLARIS_TLS_1_2 && minimum_version != SOLARIS_TLS_1_3) ||
        peer == NULL || callbacks == NULL || callbacks->on_open == NULL ||
        callbacks->on_data == NULL || callbacks->on_close == NULL) return SOLARIS_EINVAL;
    if (!solaris_executor_is_owner(owner)) return SOLARIS_ETHREAD;
    solaris_tls_open_options_t extra = {0}; if (tls_options) extra = *tls_options;
    if ((trust == NULL && extra.auth == NULL) || ((extra.auth == NULL) != (extra.auth_config == NULL)) ||
        (extra.auth && (extra.handshake_only || !extra.auth->configure ||
            !extra.auth->authenticated || !extra.auth->destroy)) ||
        (extra.require_alpn != 0 && extra.require_alpn != 1) ||
        extra.cipher_profile > SOLARIS_TLS_CIPHERS_HTTP2 ||
        (extra.alpn_length && !extra.alpn) || extra.alpn_length > SOLARIS_TLS_MAX_ALPN_OFFER ||
        (extra.require_alpn && !extra.alpn_length) ||
        (extra.handshake_only && (!extra.handshake_only->configure || !extra.handshake_only->ready ||
            !extra.handshake_only->retain || !extra.handshake_only->release))) return SOLARIS_EINVAL;
    for (size_t offset = 0; offset < extra.alpn_length;) {
        size_t count = extra.alpn[offset++];
        if (!count || count > extra.alpn_length - offset) return SOLARIS_EINVAL;
        offset += count;
    }
    static const uint8_t chrome_alpn[] = {2u, 'h', '2', 8u, 'h', 't', 't', 'p', '/', '1', '.', '1'};
    if (!extra.alpn_length) { extra.alpn = chrome_alpn; extra.alpn_length = sizeof(chrome_alpn); }
    solaris_address_t name;
    if (solaris_address_parse(identity, 443u, &name) != SOLARIS_OK) return SOLARIS_EINVAL;
    tls_stream_t *tls = solaris_memory_allocate(solaris_executor_budget(owner), sizeof(*tls));
    if (tls == NULL) return SOLARIS_ENOMEM;
    memset(tls, 0, sizeof(*tls));
    solaris_status_t rc = solaris_dialer_options_normalize(options, &tls->options);
    if (rc != SOLARIS_OK) { solaris_memory_free(tls); return rc; }
    if (tls->options.parent_scope) {
        if (tls->options.parent_scope->owner != owner) { solaris_memory_free(tls); return SOLARIS_ETHREAD; }
        if (tls->options.parent_scope->cancelled || tls->options.parent_scope->finishing) { solaris_memory_free(tls); return SOLARIS_ECLOSED; }
    }
    tls->require_alpn = extra.require_alpn;
    if (extra.alpn_length) {
        rc = solaris_buffer_copy(solaris_executor_budget(owner), extra.alpn, extra.alpn_length, &tls->alpn_offer);
        if (rc != SOLARIS_OK) { destroyed(tls); return rc; }
    }
    SSL_CTX *native = trust ? trust->native : client_context();
    if (native == NULL) { destroyed(tls); return SOLARIS_ENOMEM; }
    tls->ssl = SSL_new(native);
    if (!trust) SSL_CTX_free(native);
    BIO *internal = NULL;
    if (tls->ssl == NULL || !BIO_new_bio_pair(&internal, TLS_BIO_BYTES, &tls->bio, TLS_BIO_BYTES)) {
        BIO_free(internal); destroyed(tls); return SOLARIS_ENOMEM;
    }
    SSL_set_bio(tls->ssl, internal, internal);
    SSL_set_connect_state(tls->ssl);
    SSL_set_early_data_enabled(tls->ssl, 0);
    if (!SSL_set_min_proto_version(tls->ssl, minimum_version) || !SSL_set_max_proto_version(tls->ssl, TLS1_3_VERSION) ||
        !configure_chrome(tls->ssl, &extra)) {
        destroyed(tls); return SOLARIS_EIO;
    }
    int valid = name.family == SOLARIS_ADDRESS_DOMAIN ?
        SSL_set1_host(tls->ssl, identity) && SSL_set_tlsext_host_name(tls->ssl, identity) :
        X509_VERIFY_PARAM_set1_ip_asc(SSL_get0_param(tls->ssl), identity);
    if (!valid) { destroyed(tls); return SOLARIS_EINVAL; }
    if (trust && trust->system) {
        tls->verify = solaris_memory_allocate(solaris_executor_budget(owner), sizeof(*tls->verify));
        if (tls->verify == NULL) { destroyed(tls); return SOLARIS_ENOMEM; }
        memset(tls->verify, 0, sizeof(*tls->verify));
        tls->verify->tls = tls; tls->verify->evaluate = trust->system->evaluate;
        memcpy(tls->verify->identity, identity, strlen(identity) + 1u);
        if (session_index < 0 || !SSL_set_ex_data(tls->ssl, session_index, tls)) { destroyed(tls); return SOLARIS_ENOMEM; }
        SSL_set_custom_verify(tls->ssl, SSL_VERIFY_PEER, verify_system);
    }
    if (extra.handshake_only) {
        tls->handshake_only = *extra.handshake_only;
        tls->handshake_only.retain(tls->handshake_only.context);
        rc = tls->handshake_only.configure(tls->handshake_only.context, tls->ssl);
        if (rc != SOLARIS_OK) { destroyed(tls); return rc; }
    }
    if (extra.auth) {
        tls->auth = extra.auth;
        rc = tls->auth->configure(extra.auth_config, solaris_executor_budget(owner), tls->ssl, &tls->auth_state);
        if (rc != SOLARIS_OK) { destroyed(tls); return rc; }
    }
    tls->trust = trust;
    if (trust) solaris_tls_context_retain(trust);
    if (trust && trust->id && !extra.auth && !extra.handshake_only && session_index >= 0) {
        solaris_tls_session_cache_t *cache = solaris_executor_tls_sessions(owner);
        uint64_t generation = solaris_tls_cache_generation(cache, tls->options.lookup_view.network_revision);
        if (generation) {
            tls_resumption_t *r = solaris_memory_allocate(solaris_executor_budget(owner), sizeof(*r));
            if (r && SSL_set_ex_data(tls->ssl, session_index, tls)) {
                *r = (tls_resumption_t){.cache = cache, .generation = generation,
                    .key = {.endpoint = *peer, .trust_id = trust->id, .minimum_version = minimum_version,
                        .cipher_profile = extra.cipher_profile}};
                memcpy(r->key.identity, identity, strlen(identity) + 1u);
                (void)SHA256(extra.alpn, extra.alpn_length, r->key.alpn_hash);
                tls->resumption = r;
            } else solaris_memory_free(r);
        }
    }
    tls->stream = (solaris_stream_t){&operations, tls, owner};
    tls->callbacks = *callbacks; tls->context = callback_context; tls->reading = 1; tls->want_input = 1;
    tls->stats.max_message_bytes = tls->options.pending_byte_limit;
    tls->pump.run = pump; tls->pump.context = tls;
    rc = solaris_scope_init(&tls->scope, owner, cancel, destroyed, tls);
    if (rc != SOLARIS_OK) { destroyed(tls); return rc; }
    if (tls->options.parent_scope) {
        tls->parent_scope = tls->options.parent_scope; solaris_scope_retain(tls->parent_scope);
    }
    uint64_t now = solaris_executor_now_ns(owner), duration = tls->options.open_timeout_ms * UINT64_C(1000000);
    if (extra.deadline_ns) {
        if (extra.deadline_ns <= now) { fail(tls, SOLARIS_ETIMEDOUT); return SOLARIS_ETIMEDOUT; }
        tls->open_deadline_ns = extra.deadline_ns;
    } else {
        if (duration > UINT64_MAX - now) { fail(tls, SOLARIS_EOVERFLOW); return SOLARIS_EOVERFLOW; }
        tls->open_deadline_ns = now + duration;
    }
    uint64_t delay = (tls->open_deadline_ns - now - 1) / UINT64_C(1000000) + 1;
    solaris_scope_retain(&tls->scope);
    rc = solaris_deadline_start(owner, delay, deadline, tls, &tls->deadline);
    if (rc != SOLARIS_OK) { solaris_scope_release(&tls->scope); fail(tls, rc); return rc; }
    /* BIO output and its bounded window must fit even if a caller selects
     * tiny plaintext limits. */
    solaris_dialer_options_t wire_options = tls->options;
    wire_options.parent_scope = &tls->scope;
    now = solaris_executor_now_ns(owner);
    if (now >= tls->open_deadline_ns) { fail(tls, SOLARIS_ETIMEDOUT); return SOLARIS_ETIMEDOUT; }
    wire_options.open_timeout_ms = (tls->open_deadline_ns - now - 1) / UINT64_C(1000000) + 1;
    if (wire_options.pending_byte_limit < TLS_WIRE_REQUESTS * TLS_BIO_BYTES)
        wire_options.pending_byte_limit = TLS_WIRE_REQUESTS * TLS_BIO_BYTES;
    wire_options.pending_request_limit = TLS_WIRE_REQUESTS;
    wire_options.read_chunk_size = TLS_RECORD_BYTES;
    rc = solaris_carrier_open(carrier, owner, &wire_options, peer, &wire_callbacks, tls, &tls->wire);
    if (rc != SOLARIS_OK) { fail(tls, rc); return rc; }
    solaris_scope_retain(&tls->scope);
    tls->accepted = 1; *out = &tls->stream;
    return SOLARIS_OK;
}

solaris_status_t solaris_tls_open(solaris_executor_t *owner,
    solaris_tls_context_t *trust, const char *identity, uint16_t minimum_version,
    const solaris_stream_factory_t *carrier, const solaris_dialer_options_t *options,
    const solaris_address_t *peer, const solaris_stream_callbacks_t *callbacks,
    void *callback_context, solaris_stream_t **out)
{
    static const uint8_t http1[] = {8u, 'h', 't', 't', 'p', '/', '1', '.', '1'};
    const solaris_tls_open_options_t protocol = {.alpn = http1, .alpn_length = sizeof(http1)};
    return solaris_tls_open_ex(owner, trust, identity, minimum_version, &protocol,
        carrier, options, peer, callbacks, callback_context, out);
}
solaris_status_t solaris_tls_selected_alpn(solaris_stream_t *stream, void *out, size_t capacity, size_t *length)
{
    if (length) *length = 0;
    if (!stream || !length || (capacity && !out)) return SOLARIS_EINVAL;
    if (stream->ops != &operations) return SOLARIS_ENOTSUP;
    if (!solaris_executor_is_owner(stream->owner)) return SOLARIS_ETHREAD;
    tls_stream_t *tls = stream->state;
    if (!tls->handshake_done || (tls->handshake_only.ready && !tls->stats.raw_read)) return SOLARIS_EAGAIN;
    *length = tls->selected_alpn_length;
    if (capacity < *length) return SOLARIS_EMSGSIZE;
    if (*length) memcpy(out, tls->selected_alpn, *length);
    return SOLARIS_OK;
}

const solaris_tls_backend_t solaris_builtin_tls_backend = {.create_context = solaris_tls_context_create_ex,
    .retain_context = solaris_tls_context_retain, .release_context = solaris_tls_context_release,
    .open = solaris_tls_open_ex, .selected_alpn = solaris_tls_selected_alpn,
    .create_cache = solaris_tls_cache_create, .invalidate_cache = solaris_tls_cache_invalidate,
    .destroy_cache = solaris_tls_cache_destroy, .trim_cache = solaris_tls_cache_trim};
