#include "adapters/outbound/socks5/internal.h"
#include "contracts/module/module.h"
#include <string.h>

enum { SOCKS5_CAPABILITIES = SOLARIS_OUTBOUND_STREAM | SOLARIS_OUTBOUND_STREAM_DOMAIN | SOLARIS_OUTBOUND_HALF_CLOSE |
    SOLARIS_OUTBOUND_DATAGRAM | SOLARIS_OUTBOUND_DATAGRAM_MULTI | SOLARIS_OUTBOUND_DATAGRAM_DOMAIN };
typedef struct socks5_config {
    solaris_address_t server;
    solaris_socks5_credentials_t credentials;
} socks5_config_t;
typedef struct socks5_outbound {
    solaris_outbound_t outbound;
    solaris_address_t server;
    solaris_dialer_options_t dialer;
    solaris_stream_factory_t carrier;
    solaris_datagram_factory_t datagram;
    solaris_socks5_credentials_t credentials;
    int retired;
} socks5_outbound_t;
static uint32_t capabilities(void *state) { return ((socks5_outbound_t *)state)->retired ? 0u : SOCKS5_CAPABILITIES; }
static solaris_status_t open_stream(void *state, const solaris_address_t *target,
    const solaris_stream_callbacks_t *callbacks, void *context, solaris_stream_t **out)
{
    socks5_outbound_t *node = state; if (node->retired) return SOLARIS_ECLOSED;
    return solaris_socks5_stream_open(node->outbound.owner, &node->carrier, &node->dialer, &node->server,
        &node->credentials, 1u, target, NULL, callbacks, context, out);
}
static solaris_status_t open_datagram(void *state, uint32_t family,
    const solaris_datagram_callbacks_t *callbacks, void *context, solaris_datagram_t **out)
{
    socks5_outbound_t *node = state; if (node->retired) return SOLARIS_ECLOSED;
    if (family != SOLARIS_ADDRESS_IPV4 && family != SOLARIS_ADDRESS_IPV6 && family != SOLARIS_ADDRESS_DOMAIN) return SOLARIS_EINVAL;
    return solaris_socks5_udp_open(node->outbound.owner, &node->carrier, &node->datagram, &node->dialer, &node->server,
        &node->credentials, callbacks, context, out);
}
static void retire(void *state) { ((socks5_outbound_t *)state)->retired = 1; }
static const solaris_outbound_ops_t operations = {capabilities, open_stream, open_datagram, retire, NULL};
static solaris_status_t compile(const solaris_config_view_t *view, const solaris_config_sink_t *sink,
                                solaris_budget_t *budget, void **out)
{
    static const char *const fields[] = {"server", "port", "username", "password"};
    solaris_status_t rc = solaris_config_check_fields(view, fields, sizeof(fields) / sizeof(fields[0]), sink);
    socks5_config_t *config = solaris_memory_allocate(budget, sizeof(*config)); if (config == NULL) return SOLARIS_ENOMEM;
    memset(config, 0, sizeof(*config)); *out = config;
    char server[256]; uint64_t port = 0u;
    rc = solaris_config_first(rc, solaris_config_string(view, "server", SOLARIS_CONFIG_REQUIRED, server, sizeof(server), sink));
    if (solaris_config_get(view, "port") == NULL)
        rc = solaris_config_first(rc, solaris_config_fail(sink, view, "port", SOLARIS_EINVAL, "required field is missing"));
    else rc = solaris_config_first(rc, solaris_config_uint(view, "port", 1080u, 1u, 65535u, &port, sink));
    if (rc == SOLARIS_OK && solaris_address_parse(server, (uint16_t)port, &config->server) != SOLARIS_OK)
        rc = solaris_config_fail(sink, solaris_config_get(view, "server"), "server", SOLARIS_EINVAL, "invalid address");
    solaris_status_t user = solaris_config_string(view, "username", 0u, (char *)config->credentials.username,
        sizeof(config->credentials.username), sink);
    solaris_status_t password = solaris_config_string(view, "password", 0u, (char *)config->credentials.password,
        sizeof(config->credentials.password), sink);
    rc = solaris_config_first(solaris_config_first(rc, user), password);
    if (user != SOLARIS_OK || password != SOLARIS_OK) return rc;
    config->credentials.username_length = (uint8_t)strlen((const char *)config->credentials.username);
    config->credentials.password_length = (uint8_t)strlen((const char *)config->credentials.password);
    if ((config->credentials.username_length == 0u) != (config->credentials.password_length == 0u))
        rc = solaris_config_first(rc, solaris_config_fail(sink, view,
            config->credentials.username_length == 0u ? "username" : "password", SOLARIS_EINVAL,
            "username and password must both be provided"));
    return rc;
}
static uint32_t requirements(const void *config) { (void)config; return SOLARIS_MODULE_REQUIRES_DATAGRAM; }
static void free_config(void *state)
{ if (state != NULL) { solaris_socks5_clear(state, sizeof(socks5_config_t)); solaris_memory_free(state); } }
static solaris_status_t create(const void *compiled, const solaris_module_services_t *services,
    void **state, solaris_outbound_t **out, solaris_error_t *error)
{
    (void)error; const socks5_config_t *config = compiled;
    socks5_outbound_t *node = solaris_memory_allocate(solaris_executor_budget(services->owner), sizeof(*node)); if (node == NULL) return SOLARIS_ENOMEM;
    memset(node, 0, sizeof(*node)); *state = node;
    solaris_status_t rc = solaris_dialer_options_normalize(&services->dialer, &node->dialer); if (rc != SOLARIS_OK) return rc;
    node->dialer.lookup_view.role = SOLARIS_DNS_PROXY_SERVER;
    node->server = config->server; node->credentials = config->credentials; node->carrier = services->carrier;
    node->datagram = services->datagram;
    node->outbound = (solaris_outbound_t){&operations, node, services->owner}; *out = &node->outbound; return SOLARIS_OK;
}
static void destroy(void *state) { solaris_socks5_clear(state, sizeof(socks5_outbound_t)); solaris_memory_free(state); }
const solaris_outbound_module_t solaris_socks5_module = {
    .name = "socks5", .address = 1, .udp_default = 0, .capabilities = SOCKS5_CAPABILITIES,
    .compile = compile, .requirements = requirements, .free_config = free_config, .create = create,
    .retire = retire, .destroy = destroy
};
