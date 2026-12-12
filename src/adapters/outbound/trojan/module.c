#include "adapters/outbound/trojan/internal.h"
#include "config/outbound/proxy.h"
#include <openssl/crypto.h>
#include <openssl/sha.h>
#include <string.h>

enum { TROJAN_CAPS = SOLARIS_OUTBOUND_STREAM | SOLARIS_OUTBOUND_STREAM_DOMAIN | SOLARIS_OUTBOUND_HALF_CLOSE |
    SOLARIS_OUTBOUND_DATAGRAM | SOLARIS_OUTBOUND_DATAGRAM_DOMAIN | SOLARIS_OUTBOUND_DATAGRAM_MULTI };
typedef struct trojan_config {
    solaris_proxy_config_t proxy;
    uint8_t auth[SOLARIS_TROJAN_AUTH_SIZE];
} trojan_config_t;
typedef struct trojan_outbound {
    solaris_outbound_t outbound;
    solaris_proxy_transport_t transport;
    uint8_t auth[SOLARIS_TROJAN_AUTH_SIZE];
    int retired;
} trojan_outbound_t;

static uint32_t capabilities(void *state) { return ((trojan_outbound_t *)state)->retired ? 0u : TROJAN_CAPS; }
static solaris_status_t open_stream(void *state, const solaris_address_t *destination,
    const solaris_stream_callbacks_t *callbacks, void *context, solaris_stream_t **out)
{
    trojan_outbound_t *trojan = state;
    if (trojan->retired) return SOLARIS_ECLOSED;
    solaris_stream_factory_t factory = {.context = &trojan->transport, .open = solaris_proxy_transport_open};
    solaris_trojan_stream_parameters_t parameters = {trojan->auth, destination};
    return solaris_filter_open(trojan->outbound.owner, &factory, &trojan->transport.dialer, &trojan->transport.server,
        &solaris_trojan_stream_codec, &parameters, callbacks, context, out);
}
static solaris_status_t open_datagram(void *state, uint32_t family,
    const solaris_datagram_callbacks_t *callbacks, void *context, solaris_datagram_t **out)
{
    trojan_outbound_t *trojan = state;
    if (trojan->retired) return SOLARIS_ECLOSED;
    if (family != SOLARIS_ADDRESS_IPV4 && family != SOLARIS_ADDRESS_IPV6 && family != SOLARIS_ADDRESS_DOMAIN)
        return SOLARIS_EINVAL;
    solaris_stream_factory_t factory = {.context = &trojan->transport, .open = solaris_proxy_transport_open};
    return solaris_datagram_stream_open(trojan->outbound.owner, &factory, &trojan->transport.dialer, &trojan->transport.server,
        &solaris_trojan_datagram_codec, trojan->auth, callbacks, context, out);
}
static void retire(void *state)
{
    trojan_outbound_t *trojan = state;
    trojan->retired = 1; solaris_proxy_transport_retire(&trojan->transport);
}
static size_t trim(void *state, uint32_t level)
{ return solaris_proxy_transport_trim(&((trojan_outbound_t *)state)->transport, level); }
static const solaris_outbound_ops_t operations = {capabilities, open_stream, open_datagram, retire, trim};

static solaris_status_t compile(const solaris_config_view_t *view, const solaris_config_sink_t *sink,
    solaris_budget_t *budget, void **out)
{
    static const char *const fields[] = {SOLARIS_PROXY_CONFIG_FIELDS, "tls-server-name", "password",
                                         SOLARIS_PROXY_NETWORK_FIELD};
    trojan_config_t *config = solaris_memory_allocate(budget, sizeof(*config));
    if (config == NULL) return SOLARIS_ENOMEM;
    memset(config, 0, sizeof(*config)); *out = config;
    solaris_proxy_profile_t profile;
    solaris_status_t rc = solaris_proxy_tls_config_check_fields(view, fields, sizeof(fields) / sizeof(fields[0]),
        budget, sink, &profile);
    char password[1025];
    rc = solaris_config_first(rc, solaris_config_string(view, "password", SOLARIS_CONFIG_REQUIRED, password, sizeof(password), sink));
    if (rc == SOLARIS_OK) {
        static const char hex[] = "0123456789abcdef";
        uint8_t digest[SHA224_DIGEST_LENGTH];
        SHA224((const uint8_t *)password, strlen(password), digest);
        for (size_t i = 0u; i < sizeof(digest); ++i) {
            config->auth[2u * i] = (uint8_t)hex[digest[i] >> 4];
            config->auth[2u * i + 1u] = (uint8_t)hex[digest[i] & 0x0fu];
        }
        OPENSSL_cleanse(digest, sizeof(digest));
    }
    OPENSSL_cleanse(password, sizeof(password));
    return solaris_config_first(rc, solaris_proxy_tls_config_compile(view, sink, SOLARIS_PROXY_TLS_ALWAYS,
        &profile, budget, &config->proxy));
}
static uint32_t requirements(const void *config)
{ return solaris_proxy_config_requirements(&((const trojan_config_t *)config)->proxy); }
static void free_config(void *state)
{
    trojan_config_t *config = state;
    if (config == NULL) return;
    solaris_proxy_config_clear(&config->proxy);
    OPENSSL_cleanse(config->auth, sizeof(config->auth)); solaris_memory_free(config);
}
static solaris_status_t create(const void *compiled, const solaris_module_services_t *services,
    void **state, solaris_outbound_t **out, solaris_error_t *error)
{
    (void)error;
    const trojan_config_t *config = compiled;
    trojan_outbound_t *trojan = solaris_memory_allocate(solaris_executor_budget(services->owner), sizeof(*trojan));
    if (trojan == NULL) return SOLARIS_ENOMEM;
    memset(trojan, 0, sizeof(*trojan)); *state = trojan;
    solaris_status_t rc = solaris_proxy_transport_init(&config->proxy, services, &trojan->transport);
    if (rc != SOLARIS_OK) return rc;
    memcpy(trojan->auth, config->auth, sizeof(trojan->auth));
    trojan->outbound = (solaris_outbound_t){&operations, trojan, services->owner};
    *out = &trojan->outbound; return SOLARIS_OK;
}
static void destroy(void *state)
{
    trojan_outbound_t *trojan = state;
    solaris_proxy_transport_clear(&trojan->transport);
    OPENSSL_cleanse(trojan->auth, sizeof(trojan->auth)); solaris_memory_free(trojan);
}
const solaris_outbound_module_t solaris_trojan_module = {
    .name = "trojan", .address = 1, .udp_default = 0, .capabilities = TROJAN_CAPS,
    .compile = compile, .requirements = requirements, .free_config = free_config,
    .create = create, .retire = retire, .destroy = destroy
};
