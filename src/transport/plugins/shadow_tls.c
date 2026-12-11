#include "contracts/io/plugin.h"
#include "contracts/module/module.h"
#include "transport/stream/filter.h"
#include "transport/tls/tls.h"
#include <openssl/hmac.h>
#include <openssl/mem.h>
#include <openssl/sha2.h>
#include <openssl/ssl.h>
#include <string.h>

/* ShadowTLS v3 uses TLS records for both the handshake and the data phase.
 * All persistent per-connection state and frame buffering use the owner budget. */
#define HEADER 5u
#define TAG 4u
#define PREFIX (HEADER + TAG)
#define DATA_LIMIT 16384u

typedef struct shadow_config {
    char password[1025], sni[254];
} shadow_config_t;

typedef struct shadow_stream {
    solaris_budget_t *budget;
    unsigned references;
    char password[1025];
    HMAC_CTX handshake, rx, tx;
    uint8_t mask[32];
    int authorized, data_phase, received_data;
} shadow_stream_t;

static int dns_name(const char *sni)
{
    solaris_address_t host;
    if (solaris_address_parse(sni, 443u, &host) != SOLARIS_OK || host.family != SOLARIS_ADDRESS_DOMAIN)
        return 0;
    size_t label = 0u;
    for (const char *c = sni; ; ++c) {
        if (*c == '.' || *c == '\0') {
            if (!label || c[-1] == '-') return 0;
            if (!*c) return 1;
            label = 0u;
        } else {
            if (!((*c >= 'a' && *c <= 'z') || (*c >= 'A' && *c <= 'Z') ||
                  (*c >= '0' && *c <= '9') || (*c == '-' && label))) return 0;
            if (++label > 63u) return 0;
        }
    }
}

static solaris_status_t compile(const solaris_config_view_t *view, const solaris_config_sink_t *sink,
    solaris_budget_t *budget, void **out)
{
    static const char *const fields[] = {"shadow-tls-password", "shadow-tls-sni", "shadow-tls-version", "shadow-tls-strict"};
    solaris_status_t rc = solaris_config_check_fields(view, fields, sizeof(fields) / sizeof(fields[0]), sink);
    if (rc != SOLARIS_OK) return rc;
    shadow_config_t *config = solaris_memory_allocate(budget, sizeof(*config));
    if (!config) return SOLARIS_ENOMEM;
    memset(config, 0, sizeof(*config)); *out = config;
    rc = solaris_config_string(view, "shadow-tls-password", SOLARIS_CONFIG_REQUIRED,
        config->password, sizeof(config->password), sink);
    solaris_status_t status = solaris_config_string(view, "shadow-tls-sni", SOLARIS_CONFIG_REQUIRED,
        config->sni, sizeof(config->sni), sink);
    if (status == SOLARIS_OK && !dns_name(config->sni))
        status = solaris_config_fail(sink, solaris_config_get(view, "shadow-tls-sni"), "shadow-tls-sni",
            SOLARIS_EINVAL, "expected a DNS hostname for TLS SNI and certificate verification");
    rc = solaris_config_first(rc, status);
    uint64_t version = 3u;
    status = solaris_config_uint(view, "shadow-tls-version", 3u, 0u, UINT64_MAX, &version, sink);
    if (status == SOLARIS_OK && version != 3u)
        status = solaris_config_fail(sink, solaris_config_get(view, "shadow-tls-version"), "shadow-tls-version",
            SOLARIS_ENOTSUP, "only ShadowTLS version 3 is supported");
    rc = solaris_config_first(rc, status);
    int strict = 1;
    status = solaris_config_bool(view, "shadow-tls-strict", 1, &strict, sink);
    if (status == SOLARIS_OK && !strict)
        status = solaris_config_fail(sink, solaris_config_get(view, "shadow-tls-strict"), "shadow-tls-strict",
            SOLARIS_ENOTSUP, "ShadowTLS requires strict mode (no fallback)");
    return solaris_config_first(rc, status);
}

static void free_config(void *state)
{
    if (!state) return;
    OPENSSL_cleanse(state, sizeof(shadow_config_t));
    solaris_memory_free(state);
}

static void retain(void *state) { ++((shadow_stream_t *)state)->references; }
static void release(void *state)
{
    shadow_stream_t *shadow = state;
    if (--shadow->references) return;
    HMAC_CTX_cleanse(&shadow->handshake); HMAC_CTX_cleanse(&shadow->rx); HMAC_CTX_cleanse(&shadow->tx);
    OPENSSL_cleanse(shadow, sizeof(*shadow)); solaris_memory_free(shadow);
}

static int init_hmac(shadow_stream_t *shadow, HMAC_CTX *hmac)
{ return HMAC_Init_ex(hmac, shadow->password, strlen(shadow->password), EVP_sha1(), NULL); }

static int client_hello(SSL *ssl, const uint8_t *wire, size_t size,
    SSL_SOLARIS_CLIENT_HELLO_OUTPUT *out, void *state)
{
    (void)ssl;
    const size_t sid = 39u, auth = sid + 28u, end = sid + 32u;
    if (size < end || wire[sid - 1u] != 32u) return 0;
    static const uint8_t zeros[TAG] = {0};
    HMAC_CTX hmac; HMAC_CTX_init(&hmac);
    uint8_t digest[EVP_MAX_MD_SIZE];
    int ok = init_hmac(state, &hmac) && HMAC_Update(&hmac, wire, auth) &&
        HMAC_Update(&hmac, zeros, TAG) && HMAC_Update(&hmac, wire + end, size - end) &&
        HMAC_Final(&hmac, digest, NULL);
    if (ok) memcpy(out->session_id + 28u, digest, TAG);
    HMAC_CTX_cleanse(&hmac); OPENSSL_cleanse(digest, sizeof(digest));
    return ok;
}

static solaris_status_t configure(void *state, SSL *ssl)
{
    return SSL_set_max_proto_version(ssl, TLS1_3_VERSION) && SSL_disable_solaris_resumption(ssl) &&
        SSL_set_solaris_client_hello_callback(ssl, SSL_SOLARIS_HELLO_SESSION_ID, client_hello, state) ?
        SOLARIS_OK : SOLARIS_EIO;
}

static solaris_status_t ready(void *state)
{
    shadow_stream_t *shadow = state;
    if (!shadow->authorized) return SOLARIS_EACCESS;
    shadow->data_phase = 1;
    OPENSSL_cleanse(shadow->password, sizeof(shadow->password));
    OPENSSL_cleanse(shadow->mask, sizeof(shadow->mask));
    return SOLARIS_OK;
}

static int server_hello(shadow_stream_t *shadow, const uint8_t *random)
{
    static const uint8_t client = 'C', server = 'S';
    SHA256_CTX hash;
    shadow->authorized = 0;
    int ok = SHA256_Init(&hash) && SHA256_Update(&hash, shadow->password, strlen(shadow->password)) &&
        SHA256_Update(&hash, random, 32u) && SHA256_Final(shadow->mask, &hash);
    OPENSSL_cleanse(&hash, sizeof(hash));
    return ok && init_hmac(shadow, &shadow->handshake) && HMAC_Update(&shadow->handshake, random, 32u) &&
        init_hmac(shadow, &shadow->rx) && HMAC_Update(&shadow->rx, random, 32u) && HMAC_Update(&shadow->rx, &server, 1u) &&
        init_hmac(shadow, &shadow->tx) && HMAC_Update(&shadow->tx, random, 32u) && HMAC_Update(&shadow->tx, &client, 1u);
}

static int digest_tag(const HMAC_CTX *hmac, uint8_t digest[EVP_MAX_MD_SIZE])
{
    HMAC_CTX copy; HMAC_CTX_init(&copy);
    int ok = HMAC_CTX_copy_ex(&copy, hmac) && HMAC_Final(&copy, digest, NULL);
    HMAC_CTX_cleanse(&copy);
    return ok;
}

static solaris_status_t verify(HMAC_CTX *hmac, const uint8_t *frame, size_t size, int chain)
{
    HMAC_CTX next; HMAC_CTX_init(&next);
    uint8_t digest[EVP_MAX_MD_SIZE];
    solaris_status_t rc = SOLARIS_EIO;
    if (HMAC_CTX_copy_ex(&next, hmac) && HMAC_Update(&next, frame + PREFIX, size - PREFIX) && digest_tag(&next, digest)) {
        if (CRYPTO_memcmp(digest, frame + HEADER, TAG)) rc = SOLARIS_EACCESS;
        else if ((!chain || HMAC_Update(&next, digest, TAG)) && HMAC_CTX_copy_ex(hmac, &next)) rc = SOLARIS_OK;
    }
    HMAC_CTX_cleanse(&next); OPENSSL_cleanse(digest, sizeof(digest));
    return rc;
}

static void write_length(uint8_t *frame, size_t length)
{ frame[3] = (uint8_t)(length >> 8u); frame[4] = (uint8_t)length; }

static solaris_status_t encode(void *state, const solaris_slice_t *slice, solaris_buffer_t **out)
{
    shadow_stream_t *shadow = state;
    const uint8_t *plain = solaris_buffer_data(slice->buffer) + slice->offset;
    if (!shadow->data_phase) return solaris_buffer_copy(shadow->budget, plain, slice->length, out);
    /* The TLS carrier bounds its raw writes to a TLS-sized chunk. */
    if (slice->length > DATA_LIMIT) return SOLARIS_EMSGSIZE;
    solaris_status_t rc = solaris_buffer_allocate(shadow->budget, PREFIX + slice->length, out);
    if (rc != SOLARIS_OK) return rc;
    uint8_t *frame = solaris_buffer_mutable_data(*out);
    frame[0] = SSL3_RT_APPLICATION_DATA; frame[1] = 3u; frame[2] = 3u;
    write_length(frame, TAG + slice->length);
    uint8_t digest[EVP_MAX_MD_SIZE];
    int ok = HMAC_Update(&shadow->tx, plain, slice->length) && digest_tag(&shadow->tx, digest) &&
        HMAC_Update(&shadow->tx, digest, TAG);
    if (ok) {
        memcpy(frame + HEADER, digest, TAG); memcpy(frame + PREFIX, plain, slice->length);
        (void)solaris_buffer_set_length(*out, PREFIX + slice->length); solaris_buffer_publish(*out);
    }
    OPENSSL_cleanse(digest, sizeof(digest));
    return ok ? SOLARIS_OK : SOLARIS_EIO;
}

static solaris_status_t decode(void *state, const uint8_t *wire, size_t size, size_t *consumed, solaris_buffer_t **out)
{
    shadow_stream_t *shadow = state;
    if (size < HEADER) return SOLARIS_EAGAIN;
    size_t length = HEADER + ((size_t)wire[3] << 8u) + wire[4];
    if (size < length) return SOLARIS_EAGAIN;
    *consumed = length;
    if (wire[0] != SSL3_RT_APPLICATION_DATA) {
        if (shadow->data_phase) return SOLARIS_EACCESS;
        if (wire[0] == SSL3_RT_HANDSHAKE && length >= 43u && wire[5] == SSL3_MT_SERVER_HELLO &&
            !server_hello(shadow, wire + 11u)) return SOLARIS_EIO;
        return solaris_buffer_copy(shadow->budget, wire, length, out);
    }
    if (wire[1] != 3u || wire[2] != 3u || length <= PREFIX || !HMAC_CTX_get_md(&shadow->handshake))
        return SOLARIS_EACCESS;
    if (!shadow->received_data) {
        solaris_status_t rc = verify(&shadow->handshake, wire, length, 0);
        if (rc == SOLARIS_OK) {
            if (shadow->data_phase) return SOLARIS_OK; /* authenticated leftover TLS records */
            shadow->authorized = 1;
            rc = solaris_buffer_allocate(shadow->budget, length - TAG, out);
            if (rc != SOLARIS_OK) return rc;
            uint8_t *record = solaris_buffer_mutable_data(*out);
            memcpy(record, wire, HEADER); write_length(record, length - PREFIX);
            for (size_t i = 0u; i < length - PREFIX; ++i)
                record[HEADER + i] = wire[PREFIX + i] ^ shadow->mask[i % sizeof(shadow->mask)];
            return solaris_buffer_set_length(*out, length - TAG);
        }
        if (rc != SOLARIS_EACCESS || !shadow->data_phase) return rc;
    }
    solaris_status_t rc = verify(&shadow->rx, wire, length, 1);
    if (rc != SOLARIS_OK) return rc;
    shadow->received_data = 1;
    return solaris_buffer_copy(shadow->budget, wire + PREFIX, length - PREFIX, out);
}

static solaris_status_t codec_create(const void *parameters, solaris_budget_t *budget, void **out)
{
    (void)budget;
    shadow_stream_t *shadow = *(shadow_stream_t *const *)parameters;
    retain(shadow); *out = shadow;
    return SOLARIS_OK;
}
static solaris_status_t start(void *state, solaris_buffer_t **out)
{ (void)state; *out = NULL; return SOLARIS_OK; }
static solaris_status_t finish(void *state)
{ return ((shadow_stream_t *)state)->data_phase ? SOLARIS_OK : SOLARIS_EACCESS; }
static const solaris_stream_codec_ops_t codec = {
    .receive_limit = HEADER + UINT16_MAX + DATA_LIMIT, .create = codec_create, .start = start,
    .encode = encode, .decode = decode, .finish = finish, .destroy = release
};

typedef struct shadow_carrier {
    shadow_stream_t *state;
    const solaris_stream_factory_t *upstream;
} shadow_carrier_t;

static solaris_status_t open_wire(void *state, solaris_executor_t *owner, const solaris_dialer_options_t *options,
    const solaris_address_t *peer, const solaris_stream_callbacks_t *callbacks, void *context, solaris_stream_t **out)
{
    shadow_carrier_t *carrier = state;
    return solaris_filter_open(owner, carrier->upstream, options, peer, &codec, &carrier->state, callbacks, context, out);
}

static solaris_status_t open_stream(const void *compiled, solaris_tls_context_t *trust,
    const solaris_stream_factory_t *upstream, solaris_executor_t *owner, const solaris_dialer_options_t *options,
    const solaris_address_t *peer, const solaris_stream_callbacks_t *callbacks, void *context, solaris_stream_t **out)
{
    const shadow_config_t *config = compiled;
    *out = NULL;
    solaris_budget_t *budget = solaris_executor_budget(owner);
    shadow_stream_t *shadow = solaris_memory_allocate(budget, sizeof(*shadow));
    if (!shadow) return SOLARIS_ENOMEM;
    memset(shadow, 0, sizeof(*shadow)); shadow->budget = budget; shadow->references = 1u;
    memcpy(shadow->password, config->password, sizeof(shadow->password));
    HMAC_CTX_init(&shadow->handshake); HMAC_CTX_init(&shadow->rx); HMAC_CTX_init(&shadow->tx);
    const solaris_tls_handshake_only_t handshake = {shadow, configure, ready, retain, release};
    const solaris_tls_open_options_t tls_options = {.handshake_only = &handshake};
    shadow_carrier_t carrier = {shadow, upstream};
    const solaris_stream_factory_t factory = {&carrier, open_wire};
    solaris_status_t rc = solaris_tls_open_ex(owner, trust, config->sni, SOLARIS_TLS_1_3,
        &tls_options, &factory, options, peer, callbacks, context, out);
    release(shadow);
    return rc;
}

const solaris_stream_plugin_module_t solaris_stream_plugin_shadow_tls = {
    .name = "shadow-tls", .requirements = SOLARIS_MODULE_REQUIRES_TRUST,
    .compile = compile, .open = open_stream, .free_config = free_config
};
