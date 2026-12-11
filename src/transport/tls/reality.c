#include "transport/tls/security.h"
#include <openssl/aead.h>
#include <openssl/curve25519.h>
#include <openssl/hkdf.h>
#include <openssl/hmac.h>
#include <openssl/mem.h>
#include <openssl/ssl.h>
#include <openssl/x509.h>
#include <string.h>
#include <time.h>

static const char *const fields[] = {"reality-public-key", "reality-short-id", "reality-key-share"};
enum { REALITY_DUAL, REALITY_HYBRID, REALITY_X25519 };
enum { HELLO_RANDOM = 6u, HELLO_SESSION_LENGTH = 38u, HELLO_SESSION = 39u,
       SESSION_LENGTH = 32u, HELLO_LIMIT = 65536u };
typedef struct reality_config {
    uint8_t public_key[32], short_id[8];
    uint8_t key_share;
} reality_config_t;
typedef struct reality_state {
    reality_config_t config;
    solaris_budget_t *budget;
    uint8_t auth_key[32];
    int prepared, authorized;
} reality_state_t;

static int base64url(char c)
{
    if (c >= 'A' && c <= 'Z') return c - 'A';
    if (c >= 'a' && c <= 'z') return c - 'a' + 26;
    if (c >= '0' && c <= '9') return c - '0' + 52;
    if (c == '-') return 62;
    if (c == '_') return 63;
    return -1;
}
static int public_key_decode(const char *text, uint8_t key[32])
{
    if (strlen(text) != 43u) return 0;
    uint32_t acc = 0u;
    unsigned bits = 0u;
    size_t written = 0u;
    for (size_t i = 0u; i < 43u; ++i) {
        int digit = base64url(text[i]);
        if (digit < 0) return 0;
        acc = (acc << 6u) | (uint32_t)digit;
        bits += 6u;
        if (bits >= 8u) { bits -= 8u; key[written++] = (uint8_t)(acc >> bits); }
    }
    if ((acc & 3u) != 0u) return 0; /* canonical unused bits */
    /* A fixed scalar suffices to reject non-contributory X25519 inputs
     * offline. No key generation or entropy source is needed at compile. */
    static const uint8_t probe[32] = {1u};
    uint8_t shared[32];
    int valid = X25519(shared, probe, key);
    OPENSSL_cleanse(shared, sizeof(shared));
    return valid;
}
static int hex(char c)
{
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}
static int short_id_decode(const char *text, uint8_t out[8])
{
    size_t length = strlen(text);
    if (length > 16u || length % 2u) return 0;
    for (size_t i = 0u; i < length; i += 2u) {
        int upper = hex(text[i]), lower = hex(text[i + 1u]);
        if (upper < 0 || lower < 0) return 0;
        out[i / 2u] = (uint8_t)((upper << 4) | lower);
    }
    return 1;
}
static solaris_status_t compile(const solaris_config_view_t *view, const solaris_config_sink_t *sink,
    solaris_budget_t *budget, solaris_buffer_t **out)
{
    reality_config_t config = {0};
    char key[44], short_id[17], key_share[32];
    solaris_status_t rc = solaris_config_string(view, fields[0], SOLARIS_CONFIG_REQUIRED, key, sizeof(key), sink);
    if (rc == SOLARIS_OK && !public_key_decode(key, config.public_key))
        rc = solaris_config_fail(sink, solaris_config_get(view, fields[0]), fields[0], SOLARIS_EINVAL,
            "expected a valid 32-byte X25519 public key in unpadded base64url");
    solaris_status_t status = solaris_config_string(view, fields[1], SOLARIS_CONFIG_EMPTY, short_id, sizeof(short_id), sink);
    if (status == SOLARIS_OK && !short_id_decode(short_id, config.short_id))
        status = solaris_config_fail(sink, solaris_config_get(view, fields[1]), fields[1], SOLARIS_EINVAL,
            "expected 0 to 16 hexadecimal digits in complete byte pairs");
    rc = solaris_config_first(rc, status);
    status = solaris_config_string(view, fields[2], 0u, key_share, sizeof(key_share), sink);
    if (status == SOLARIS_OK) {
        if (!key_share[0] || !strcmp(key_share, "hybrid+x25519")) config.key_share = REALITY_DUAL;
        else if (!strcmp(key_share, "hybrid")) config.key_share = REALITY_HYBRID;
        else if (!strcmp(key_share, "x25519")) config.key_share = REALITY_X25519;
        else status = solaris_config_fail(sink, solaris_config_get(view, fields[2]), fields[2], SOLARIS_EINVAL,
            "expected hybrid+x25519, hybrid, or x25519");
    }
    rc = solaris_config_first(rc, status);
    if (rc != SOLARIS_OK) return rc;
    return solaris_buffer_copy(budget, &config, sizeof(config), out);
}

static int authenticate_hello(SSL *ssl, const uint8_t *wire, size_t size,
    SSL_SOLARIS_CLIENT_HELLO_OUTPUT *out, void *context)
{
    reality_state_t *state = context;
    /* The hook supplies a serialized ClientHello with its handshake header.
     * REALITY authenticates exactly that message with the session ID zeroed. */
    if (size < HELLO_SESSION + SESSION_LENGTH || size > HELLO_LIMIT || wire[HELLO_SESSION_LENGTH] != SESSION_LENGTH)
        return 0;
    time_t stamp = time(NULL);
    uint64_t now = (uint64_t)stamp;
    if (stamp == (time_t)-1 || now > UINT32_MAX) return 0;
    uint8_t *aad = solaris_memory_allocate(state->budget, size);
    if (!aad) return 0;
    memcpy(aad, wire, size);
    memset(aad + HELLO_SESSION, 0, SESSION_LENGTH);
    uint8_t shared[32], plain[16] = {26u, 10u, 31u, 0u};
    for (unsigned i = 0u; i < 4u; ++i) plain[4u + i] = (uint8_t)(now >> (24u - 8u * i));
    memcpy(plain + 8u, state->config.short_id, sizeof(state->config.short_id));
    /* In dual mode the peer authenticates using the non-hybrid share, even
     * when TLS itself negotiates X25519MLKEM768. */
    uint16_t group = state->config.key_share == REALITY_HYBRID ? SSL_GROUP_X25519_MLKEM768 : SSL_GROUP_X25519;
    int ok = SSL_solaris_client_hello_x25519_for_group(ssl, group, state->config.public_key, shared) &&
        HKDF(state->auth_key, sizeof(state->auth_key), EVP_sha256(), shared, sizeof(shared),
            wire + HELLO_RANDOM, 20u, (const uint8_t *)"REALITY", 7u);
    OPENSSL_cleanse(shared, sizeof(shared));
    EVP_AEAD_CTX aead;
    EVP_AEAD_CTX_zero(&aead);
    size_t sealed = 0u;
    ok = ok && EVP_AEAD_CTX_init(&aead, EVP_aead_aes_256_gcm(), state->auth_key, sizeof(state->auth_key), 16u, NULL) &&
        EVP_AEAD_CTX_seal(&aead, out->session_id, &sealed, sizeof(out->session_id), wire + HELLO_RANDOM + 20u, 12u,
            plain, sizeof(plain), aad, size) && sealed == SESSION_LENGTH;
    EVP_AEAD_CTX_cleanup(&aead);
    OPENSSL_cleanse(plain, sizeof(plain));
    solaris_memory_free(aad);
    state->prepared = ok;
    return ok;
}

static enum ssl_verify_result_t verify(SSL *ssl, uint8_t *alert)
{
    reality_state_t *state = SSL_get_app_data(ssl);
    X509 *cert = SSL_get_peer_certificate(ssl);
    int ok = 0;
    if (state->prepared && cert) {
        EVP_PKEY *key = X509_get_pubkey(cert);
        uint8_t public_key[32], mac[64];
        size_t key_size = sizeof(public_key);
        unsigned mac_size = 0u;
        const ASN1_BIT_STRING *signature = NULL;
        X509_get0_signature(&signature, NULL, cert);
        ok = key && EVP_PKEY_id(key) == EVP_PKEY_ED25519 &&
            EVP_PKEY_get_raw_public_key(key, public_key, &key_size) && key_size == sizeof(public_key) &&
            signature && ASN1_STRING_length(signature) == (int)sizeof(mac) &&
            HMAC(EVP_sha512(), state->auth_key, sizeof(state->auth_key), public_key, sizeof(public_key), mac, &mac_size) &&
            mac_size == sizeof(mac) && CRYPTO_memcmp(mac, ASN1_STRING_get0_data(signature), sizeof(mac)) == 0;
        OPENSSL_cleanse(mac, sizeof(mac));
        EVP_PKEY_free(key);
    }
    X509_free(cert);
    OPENSSL_cleanse(state->auth_key, sizeof(state->auth_key));
    state->prepared = 0;
    state->authorized = ok;
    if (!ok) *alert = SSL_AD_BAD_CERTIFICATE;
    return ok ? ssl_verify_ok : ssl_verify_invalid;
}

static solaris_status_t configure(const solaris_buffer_t *config, solaris_budget_t *budget, SSL *ssl, void **out)
{
    if (solaris_buffer_length(config) != sizeof(reality_config_t)) return SOLARIS_EINVAL;
    reality_state_t *state = solaris_memory_allocate(budget, sizeof(*state));
    if (!state) return SOLARIS_ENOMEM;
    memset(state, 0, sizeof(*state));
    memcpy(&state->config, solaris_buffer_data(config), sizeof(state->config));
    state->budget = budget; *out = state;
    static const uint16_t groups[] = {SSL_GROUP_X25519_MLKEM768, SSL_GROUP_X25519};
    const uint16_t *offered = groups + (state->config.key_share == REALITY_X25519 ? 1u : 0u);
    size_t groups_count = state->config.key_share == REALITY_X25519 ? 1u : 2u;
    size_t shares = state->config.key_share == REALITY_DUAL ? 2u : 1u;
    static const uint16_t signatures[] = {SSL_SIGN_ED25519, SSL_SIGN_ECDSA_SECP256R1_SHA256, SSL_SIGN_RSA_PSS_RSAE_SHA256,
        SSL_SIGN_ECDSA_SECP384R1_SHA384, SSL_SIGN_RSA_PSS_RSAE_SHA384, SSL_SIGN_RSA_PSS_RSAE_SHA512};
    if (!SSL_set_min_proto_version(ssl, TLS1_3_VERSION) || !SSL_set_max_proto_version(ssl, TLS1_3_VERSION) ||
        !SSL_disable_solaris_resumption(ssl) || !SSL_set1_group_ids(ssl, offered, groups_count) ||
        !SSL_set1_client_key_shares(ssl, offered, shares) ||
        !SSL_set_verify_algorithm_prefs(ssl, signatures, sizeof(signatures) / sizeof(signatures[0])) ||
        !SSL_set_solaris_client_hello_callback(ssl, SSL_SOLARIS_HELLO_SESSION_ID, authenticate_hello, state) ||
        !SSL_set_app_data(ssl, state)) return SOLARIS_EIO;
    SSL_set_custom_verify(ssl, SSL_VERIFY_PEER, verify);
    return SOLARIS_OK;
}
static int authenticated(const void *state)
{ return ((const reality_state_t *)state)->authorized; }
static void destroy(void *state)
{
    if (state) OPENSSL_cleanse(state, sizeof(reality_state_t));
    solaris_memory_free(state);
}

const solaris_tls_security_module_t solaris_tls_security_reality = {
    .fields = fields, .field_count = sizeof(fields) / sizeof(fields[0]),
    .compile = compile, .auth = {configure, authenticated, destroy}
};
