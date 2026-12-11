#include "config/outbound/proxy.h"
#include "solaris_builtin_modules.h"
#include <string.h>

solaris_status_t solaris_proxy_config_compile(const solaris_config_view_t *view,
    const solaris_config_sink_t *sink, solaris_proxy_tls_mode_t mode, solaris_proxy_config_t *config)
{
    memset(config, 0, sizeof(*config));
    char server[256]; uint64_t port = 0u;
    solaris_status_t status = solaris_config_string(view, "server", SOLARIS_CONFIG_REQUIRED, server, sizeof(server), sink);
    if (solaris_config_get(view, "port") == NULL)
        status = solaris_config_first(status, solaris_config_fail(sink, view, "port", SOLARIS_EINVAL, "required field is missing"));
    else
        status = solaris_config_first(status, solaris_config_uint(view, "port", 1u, 1u, 65535u, &port, sink));
    if (status == SOLARIS_OK && solaris_address_parse(server, (uint16_t)port, &config->server) != SOLARIS_OK)
        status = solaris_config_fail(sink, solaris_config_get(view, "server"), "server", SOLARIS_EINVAL, "invalid address");
    int enabled = mode == SOLARIS_PROXY_TLS_ALWAYS;
    if (mode == SOLARIS_PROXY_TLS_OPTIONAL)
        status = solaris_config_first(status, solaris_config_bool(view, "tls", 0, &enabled, sink));
    char identity[256];
    status = solaris_config_first(status,
        solaris_config_string(view, "tls-server-name", 0u, identity, sizeof(identity), sink));
    const solaris_config_view_t *name = solaris_config_get(view, "tls-server-name");
    if (status != SOLARIS_OK) return status;
    if (name != NULL && !enabled)
        return solaris_config_fail(sink, name, "tls-server-name", SOLARIS_EINVAL, "servername requires TLS");
    if (!enabled) return SOLARIS_OK;
    if (name == NULL) memcpy(identity, server, strlen(server) + 1u);
    solaris_address_t parsed;
    if (strlen(identity) > 253u || solaris_address_parse(identity, 443u, &parsed) != SOLARIS_OK)
        return solaris_config_fail(sink, name != NULL ? name : solaris_config_get(view, "server"),
                                   name != NULL ? "tls-server-name" : "server", SOLARIS_EINVAL,
                                   "invalid certificate identity");
    config->tls = 1;
    memcpy(config->identity, identity, strlen(identity) + 1u);
    return SOLARIS_OK;
}
solaris_status_t solaris_proxy_transport_init(const solaris_proxy_config_t *config,
    const solaris_module_services_t *services, solaris_proxy_transport_t *transport)
{
    memset(transport, 0, sizeof(*transport));
#if SOLARIS_HAS_TLS
    if (config->tls && services->trust == NULL) return SOLARIS_EINVAL;
#else
    if (config->tls) return SOLARIS_ENOTSUP;
#endif
    solaris_status_t rc = solaris_dialer_options_normalize(&services->dialer, &transport->dialer);
    if (rc != SOLARIS_OK) return rc;
    transport->dialer.lookup_view.role = SOLARIS_DNS_PROXY_SERVER;
    transport->server = config->server; transport->carrier = services->carrier;
    memcpy(transport->identity, config->identity, sizeof(transport->identity));
    transport->tls_minimum_version = config->tls_minimum_version == 0u ? SOLARIS_TLS_1_2 : config->tls_minimum_version;
#if SOLARIS_HAS_TLS
    if (config->tls) {
        transport->tls = services->trust;
        solaris_tls_context_retain(transport->tls);
    }
#endif
    return SOLARIS_OK;
}
void solaris_proxy_transport_clear(solaris_proxy_transport_t *transport)
{
#if SOLARIS_HAS_TLS
    solaris_tls_context_release(transport->tls);
#endif
    transport->tls = NULL;
}
solaris_status_t solaris_proxy_transport_open(void *context, solaris_executor_t *owner,
    const solaris_dialer_options_t *options, const solaris_address_t *peer,
    const solaris_stream_callbacks_t *callbacks, void *callback_context, solaris_stream_t **out)
{
    solaris_proxy_transport_t *transport = context;
#if SOLARIS_HAS_TLS
    if (transport->tls != NULL)
        return solaris_tls_open(owner, transport->tls, transport->identity, transport->tls_minimum_version, &transport->carrier,
            options, peer, callbacks, callback_context, out);
#endif
    return solaris_carrier_open(&transport->carrier, owner, options, peer, callbacks, callback_context, out);
}
