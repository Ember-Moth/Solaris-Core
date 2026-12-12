/* OpenSSL first: on Windows <uv.h> pulls in <windows.h>/<wincrypt.h>, whose
 * X509_NAME-style macros break BoringSSL headers included after them. */
#include "transport/tls/session_cache.h"
#include "runtime/engine/internal.h"
#include <solaris/config.h>
#include <stdio.h>
#include <time.h>

#define CHECK(x) do { if (!(x)) { fprintf(stderr, "%s:%d: %s\n", __FILE__, __LINE__, #x); ERR_print_errors_fp(stderr); abort(); } } while (0)
#include "support/transport/tls_memory.h"

static int new_session(SSL *ssl, SSL_SESSION *session)
{
    SSL_SESSION **out = SSL_get_app_data(ssl);
    SSL_SESSION_free(*out); *out = session;
    return 1;
}
static SSL_SESSION *new_ticket(SSL_CTX *client, SSL_CTX *server, uint16_t version, const char *ciphers)
{
    CHECK(SSL_CTX_set_strict_cipher_list(client, ciphers) && SSL_CTX_set_strict_cipher_list(server, ciphers));
    tls_test_pair_t *pair = calloc(1u, sizeof(*pair)); CHECK(pair);
    tls_test_pair_init(pair, client, server);
    SSL_SESSION *session = NULL;
    CHECK(SSL_set_app_data(pair->client, &session));
    CHECK(SSL_set_min_proto_version(pair->client, version) && SSL_set_max_proto_version(pair->client, version));
    CHECK(SSL_set_min_proto_version(pair->server, version) && SSL_set_max_proto_version(pair->server, version));
    CHECK(tls_test_handshake(pair)); tls_test_application(pair);
    CHECK(session && SSL_SESSION_is_resumable(session));
    tls_test_pair_free(pair); free(pair);
    return session;
}

static int hit(solaris_tls_session_cache_t *cache, uint64_t generation, const solaris_tls_session_key_t *key,
    const solaris_address_t *peer, SSL_CTX *client)
{
    SSL_SESSION *session = solaris_tls_cache_lookup(cache, generation, key, peer, client);
    int present = session != NULL;
    SSL_SESSION_free(session);
    return present;
}

typedef struct lookup_case {
    solaris_tls_session_cache_t *cache;
    solaris_tls_session_key_t key;
    uint64_t generation;
    SSL_CTX *client;
    int present;
} lookup_case_t;
static void concurrent_lookup(void *context)
{
    lookup_case_t *test = context;
    const solaris_address_t none = {0};
    test->present = hit(test->cache, test->generation, &test->key, &none, test->client);
}

static void test_cache(SSL_CTX *client, SSL_SESSION *reusable, SSL_SESSION *single, SSL_SESSION *rsa)
{
    solaris_budget_t *budget = NULL;
    const size_t limit = 64u * 1024u * 1024u;
    CHECK(solaris_budget_create(limit, NULL, &budget) == SOLARIS_OK);
    solaris_tls_session_cache_t *cache = NULL;
    CHECK(solaris_tls_cache_create(budget, budget, limit, 1u, &cache) == SOLARIS_OK);
    uint64_t gen = solaris_tls_cache_generation(cache, 1u);
    CHECK(gen && !solaris_tls_cache_generation(cache, 2u));
    const size_t empty = solaris_budget_used(budget);
    solaris_tls_session_key_t key = {.trust_id = 1u, .identity = "peer.test", .minimum_version = TLS1_2_VERSION};
    CHECK(solaris_address_parse("peer.test", 443u, &key.endpoint) == SOLARIS_OK);
    const solaris_address_t none = {0};
    solaris_address_t actual, wrong;
    CHECK(solaris_address_parse("127.0.0.1", 443u, &actual) == SOLARIS_OK);
    CHECK(solaris_address_parse("127.0.0.2", 443u, &wrong) == SOLARIS_OK);
    solaris_tls_cache_insert(cache, gen, &key, &none, rsa);
    CHECK(!hit(cache, gen, &key, &actual, client));
    solaris_tls_cache_insert(cache, gen, &key, &actual, rsa);
    CHECK(!hit(cache, gen, &key, &wrong, client));
    CHECK(hit(cache, gen, &key, &actual, client) && hit(cache, gen, &key, &actual, client));

    solaris_tls_cache_insert(cache, gen, &key, &none, reusable);
    solaris_tls_session_key_t other = key;
    other.endpoint.port++;
    CHECK(!hit(cache, gen, &other, &none, client));
    other = key; other.identity[0] = 'P';
    CHECK(!hit(cache, gen, &other, &none, client));
    other = key; other.trust_id++;
    CHECK(!hit(cache, gen, &other, &none, client));
    other = key; other.alpn_hash[0] = 1u;
    CHECK(!hit(cache, gen, &other, &none, client));
    other = key; other.minimum_version = TLS1_3_VERSION;
    CHECK(!hit(cache, gen, &other, &none, client));

    solaris_tls_cache_insert(cache, gen, &key, &none, single);
    solaris_tls_cache_insert(cache, gen, &key, &none, single);
    solaris_tls_cache_insert(cache, gen, &key, &none, single); /* The oldest one drops. */
    lookup_case_t tests[4]; uv_thread_t threads[4];
    for (size_t i = 0; i < 4u; i++) {
        tests[i] = (lookup_case_t){cache, key, gen, client, 0};
        CHECK(uv_thread_create(&threads[i], concurrent_lookup, &tests[i]) == 0);
    }
    int hits = 0;
    for (size_t i = 0; i < 4u; i++) { CHECK(uv_thread_join(&threads[i]) == 0); hits += tests[i].present; }
    CHECK(hits == 2);

    solaris_tls_cache_invalidate(cache, 0u);
    gen = solaris_tls_cache_generation(cache, 1u);
    CHECK(solaris_budget_used(budget) == empty);
    uint64_t now = (uint64_t)time(NULL);
    uint64_t original_time = SSL_SESSION_get_time(reusable);
    uint32_t original_timeout = SSL_SESSION_get_timeout(reusable);
    (void)SSL_SESSION_set_time(reusable, now - 61u); (void)SSL_SESSION_set_timeout(reusable, 60u);
    solaris_tls_cache_insert(cache, gen, &key, &none, reusable);
    CHECK(!hit(cache, gen, &key, &none, client));
    solaris_tls_cache_insert(cache, gen, &key, &none, reusable);
    other = key; other.endpoint.port++;
    for (size_t i = 0; i < 256u; i++) CHECK(!hit(cache, gen, &other, &none, client));
    CHECK(solaris_budget_used(budget) == empty); /* Periodic expiry, without looking up the stale key. */
    (void)SSL_SESSION_set_time(reusable, original_time); (void)SSL_SESSION_set_timeout(reusable, original_timeout);
    for (uint16_t port = 1u; port <= 1024u; port++) {
        key.endpoint.port = port; solaris_tls_cache_insert(cache, gen, &key, &none, reusable);
    }
    key.endpoint.port = 1u;
    CHECK(hit(cache, gen, &key, &none, client)); /* Refresh the oldest. */
    key.endpoint.port = 1025u;
    solaris_tls_cache_insert(cache, gen, &key, &none, reusable);
    key.endpoint.port = 2u; CHECK(!hit(cache, gen, &key, &none, client));
    key.endpoint.port = 1u; CHECK(hit(cache, gen, &key, &none, client));
    solaris_tls_cache_destroy(cache);
    CHECK(solaris_budget_used(budget) == 0u);

    CHECK(solaris_tls_cache_create(budget, budget, 1024u, 1u, &cache) == SOLARIS_OK);
    gen = solaris_tls_cache_generation(cache, 1u);
    solaris_tls_cache_insert(cache, gen, &key, &none, reusable);
    CHECK(!hit(cache, gen, &key, &none, client)); /* A ticket exceeding its byte allowance is a cache miss. */
    solaris_tls_cache_destroy(cache);
    CHECK(solaris_budget_used(budget) == 0u); solaris_budget_release(budget);
}

static void prepared(void *context, solaris_status_t status, solaris_prepared_config_t *config, const solaris_error_t *error)
{
    if (status != SOLARIS_OK) fprintf(stderr, "prepare: %s\n", error->message);
    CHECK(status == SOLARIS_OK && config);
    *(solaris_prepared_config_t **)context = config;
}
static void committed(void *context, solaris_status_t status, const solaris_config_commit_result_t *result,
                      const solaris_error_t *error)
{
    uint64_t revision = result ? result->config_revision : 0;
    (void)context;
    if (status != SOLARIS_OK) fprintf(stderr, "commit: %s\n", error->message);
    CHECK(status == SOLARIS_OK && revision);
}
static void test_publication(SSL_CTX *client, SSL_SESSION *ticket)
{
    const solaris_address_t none = {0};
    solaris_engine_t *engine = NULL;
    CHECK(solaris_engine_create(NULL, NULL, &engine, NULL) == SOLARIS_OK);
    uint64_t operation;
    CHECK(solaris_engine_start(engine, &operation, NULL) == SOLARIS_OK);
    CHECK(solaris_engine_flush(engine, 5000u, NULL) == SOLARIS_OK);
    solaris_tls_session_cache_t *cache = solaris_executor_tls_sessions(solaris_runtime_executor(engine, 0u));
    uint64_t old = solaris_tls_cache_generation(cache, 1u);
    solaris_tls_session_key_t key = {.trust_id = 1u, .identity = "peer.test", .minimum_version = TLS1_2_VERSION};
    CHECK(old && solaris_address_parse("peer.test", 443u, &key.endpoint) == SOLARIS_OK);
    solaris_tls_cache_insert(cache, old, &key, &none, ticket);
    static const char conf[] = "[General]\nconfig-version=1\nmode=global\n";
    solaris_config_t *image = NULL;
    CHECK(solaris_config_compile_bytes(conf, sizeof(conf) - 1u, NULL, &image, NULL, NULL) == SOLARIS_OK);
    for (uint64_t revision = 1u; revision <= 2u; revision++) {
        solaris_network_options_t options; solaris_network_options_init(&options);
        options.revision = options.network_revision = options.resolver_revision = revision;
        options.ipv4_available = 1u;
        solaris_config_prepare_options_t prepare_options; solaris_config_prepare_options_init(&prepare_options);
        CHECK(solaris_network_snapshot_create(&options, &prepare_options.network, NULL) == SOLARIS_OK);
        solaris_prepared_config_t *candidate = NULL;
        CHECK(solaris_engine_prepare_config(engine, image, &prepare_options, prepared, &candidate, &operation, NULL) == SOLARIS_OK);
        solaris_network_snapshot_release(prepare_options.network);
        CHECK(solaris_engine_flush(engine, 5000u, NULL) == SOLARIS_OK);
        CHECK(hit(cache, old, &key, &none, client)); /* prepare doesn't clear tickets */
        CHECK(solaris_engine_commit_config(engine, candidate, committed, NULL, &operation, NULL) == SOLARIS_OK);
        solaris_prepared_config_release(candidate);
        CHECK(solaris_engine_flush(engine, 5000u, NULL) == SOLARIS_OK);
    }
    uint64_t current = solaris_tls_cache_generation(cache, 2u);
    CHECK(current && current != old && !solaris_tls_cache_generation(cache, 1u));
    CHECK(!hit(cache, current, &key, &none, client));
    solaris_tls_cache_insert(cache, old, &key, &none, ticket);
    CHECK(!hit(cache, current, &key, &none, client)); /* stale handshakes cannot fill new cache */
    solaris_config_release(image);
    CHECK(solaris_engine_destroy(engine, NULL) == SOLARIS_OK);
}

int main(int argc, char **argv)
{
    CHECK(argc == 3);
    SSL_CTX *client = SSL_CTX_new(TLS_method()), *server = SSL_CTX_new(TLS_method()); CHECK(client && server);
    CHECK(SSL_CTX_use_certificate_chain_file(server, argv[1]) && SSL_CTX_use_PrivateKey_file(server, argv[2], SSL_FILETYPE_PEM));
    CHECK(SSL_CTX_load_verify_locations(client, argv[1], NULL)); SSL_CTX_set_verify(client, SSL_VERIFY_PEER, NULL);
    SSL_CTX_set_session_cache_mode(client, SSL_SESS_CACHE_CLIENT); SSL_CTX_sess_set_new_cb(client, new_session);
    const char *ecdhe = "ECDHE-RSA-AES128-GCM-SHA256";
    SSL_SESSION *reusable = new_ticket(client, server, TLS1_2_VERSION, ecdhe);
    SSL_SESSION *single = new_ticket(client, server, TLS1_3_VERSION, ecdhe);
    SSL_SESSION *rsa = new_ticket(client, server, TLS1_2_VERSION, "AES128-GCM-SHA256");
    test_cache(client, reusable, single, rsa);
    test_publication(client, reusable);
    SSL_SESSION_free(rsa); SSL_SESSION_free(single); SSL_SESSION_free(reusable);
    SSL_CTX_free(client); SSL_CTX_free(server);
    return 0;
}
