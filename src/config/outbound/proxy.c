#include "config/outbound/proxy.h"
#include <string.h>

static int dns_identity(const solaris_address_t *name)
{
    if (name->family != SOLARIS_ADDRESS_DOMAIN) return 0;
    size_t label = 0u;
    for (const char *c = name->host; ; ++c) {
        if (*c == '.' || *c == '\0') {
            if (!label || c[-1] == '-') return 0;
            if (*c == '\0') return 1;
            label = 0u;
        } else {
            if (!((*c >= 'a' && *c <= 'z') || (*c >= '0' && *c <= '9') || (*c == '-' && label))) return 0;
            if (++label > 63u) return 0;
        }
    }
}

static solaris_status_t compile_endpoint(const solaris_config_view_t *view,
    const solaris_config_sink_t *sink, solaris_proxy_tls_mode_t mode, solaris_proxy_config_t *config)
{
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
    if (config->security) {
        const solaris_config_view_t *tls = solaris_config_get(view, "tls");
        if (mode == SOLARIS_PROXY_TLS_OPTIONAL && tls && !enabled)
            return solaris_config_fail(sink, tls, "tls", SOLARIS_EINVAL, "TLS security profile cannot use tls=false");
        if (!name)
            return solaris_config_fail(sink, view, "tls-server-name", SOLARIS_EINVAL, "TLS security profile requires an explicit DNS server name");
        enabled = 1;
    }
    if (name != NULL && !enabled)
        return solaris_config_fail(sink, name, "tls-server-name", SOLARIS_EINVAL, "servername requires TLS");
    if (!enabled) return SOLARIS_OK;
    if (name == NULL) memcpy(identity, server, strlen(server) + 1u);
    solaris_address_t parsed;
    if (strlen(identity) > 253u || solaris_address_parse(identity, 443u, &parsed) != SOLARIS_OK ||
        (config->security && !dns_identity(&parsed)))
        return solaris_config_fail(sink, name != NULL ? name : solaris_config_get(view, "server"),
                                   name != NULL ? "tls-server-name" : "server", SOLARIS_EINVAL,
                                   config->security ? "expected a DNS server name" : "invalid certificate identity");
    config->tls = 1;
    memcpy(config->identity, identity, strlen(identity) + 1u);
    return SOLARIS_OK;
}
solaris_status_t solaris_proxy_config_compile(const solaris_config_view_t *view,
    const solaris_config_sink_t *sink, solaris_proxy_tls_mode_t mode, solaris_proxy_config_t *config)
{
    memset(config, 0, sizeof(*config));
    return compile_endpoint(view, sink, mode, config);
}

static int listed(const char *name, const char *const *fields, size_t count)
{
    for (size_t i = 0; i < count; ++i)
        if (!strcmp(name, fields[i])) return 1;
    return 0;
}
static void append(const char **allowed, size_t *used, const char *const *fields, size_t count)
{
    /* Element copies: MSVC's C compiler reports C4090 for memcpy of these arrays. */
    for (size_t i = 0; i < count; ++i) allowed[(*used)++] = fields[i];
}
solaris_status_t solaris_proxy_tls_config_check_fields(const solaris_config_view_t *view,
    const char *const *fields, size_t count, solaris_budget_t *budget, const solaris_config_sink_t *sink,
    solaris_proxy_profile_t *profile)
{
    *profile = (solaris_proxy_profile_t){0};
    const solaris_tls_security_module_t *security = NULL;
    if (view && view->kind == SOLARIS_CONFIG_MAP && view->value.map.fields) {
        for (size_t i = 0; i < view->value.map.count; ++i) {
            const solaris_config_field_t *field = &view->value.map.fields[i];
            const solaris_tls_security_module_t *module = solaris_tls_security_find(field->name);
            if (!module) continue;
            if (security && security != module)
                return solaris_config_report(sink, field->line, field->column, NULL, SOLARIS_ENOTSUP,
                    "only one TLS security profile is supported per outbound");
            security = module;
        }
    }
    profile->security = security;
    /* The compiler leaves only a registered, non-TCP network in the view. */
    solaris_status_t rc = SOLARIS_OK;
    const solaris_config_view_t *selector = solaris_config_get(view, SOLARIS_PROXY_NETWORK_FIELD);
    const solaris_proxy_network_module_t *network = NULL;
    static const char *const selector_field[] = {SOLARIS_PROXY_NETWORK_FIELD};
    if (selector) {
        char name[17];
        rc = solaris_config_string(view, SOLARIS_PROXY_NETWORK_FIELD, 0u, name, sizeof(name), sink);
        if (rc == SOLARIS_OK && !listed(SOLARIS_PROXY_NETWORK_FIELD, fields, count))
            rc = solaris_config_fail(sink, selector, SOLARIS_PROXY_NETWORK_FIELD, SOLARIS_ENOTSUP,
                "proxy network is unsupported for this protocol");
        else if (rc == SOLARIS_OK && !(network = solaris_proxy_network_find(name)))
            rc = solaris_config_fail(sink, selector, SOLARIS_PROXY_NETWORK_FIELD, SOLARIS_ENOTSUP,
                "carrier is unknown or disabled in this build");
    }
    profile->network = network;
    size_t extra = (security ? security->field_count : 0u) + (network ? network->field_count : 0u) + 1u;
    if (extra > SIZE_MAX / sizeof(*fields) || count > SIZE_MAX / sizeof(*fields) - extra) return SOLARIS_EOVERFLOW;
    const char **allowed = solaris_memory_allocate(budget, (count + extra) * sizeof(*allowed));
    if (!allowed) return SOLARIS_ENOMEM;
    size_t used = 0u;
    append(allowed, &used, fields, count);
    if (security) append(allowed, &used, security->fields, security->field_count);
    if (network) append(allowed, &used, network->fields, network->field_count);
    /* An unsupported selector was already reported at its own position. */
    if (selector && !listed(SOLARIS_PROXY_NETWORK_FIELD, fields, count)) append(allowed, &used, selector_field, 1u);
    rc = solaris_config_first(rc, solaris_config_check_fields(view, allowed, used, sink));
    solaris_memory_free(allowed);
    return rc;
}
solaris_status_t solaris_proxy_tls_config_compile(const solaris_config_view_t *view,
    const solaris_config_sink_t *sink, solaris_proxy_tls_mode_t mode, const solaris_proxy_profile_t *profile,
    solaris_budget_t *budget, solaris_proxy_config_t *config)
{
    memset(config, 0, sizeof(*config));
    const solaris_tls_security_module_t *security = profile->security;
    if (security && mode == SOLARIS_PROXY_TLS_NONE)
        return solaris_config_fail(sink, view, NULL, SOLARIS_ENOTSUP, "outbound does not support TLS security profiles");
    config->security = security;
    solaris_status_t rc = compile_endpoint(view, sink, mode, config);
    if (security)
        rc = solaris_config_first(rc, security->compile(view, sink, budget, &config->auth_config));
    if (profile->network) {
        config->network = profile->network;
        rc = solaris_config_first(rc, profile->network->compile(view, sink, config->tls, security != NULL,
            budget, &config->network_config));
    }
    return rc;
}

uint32_t solaris_proxy_config_requirements(const solaris_proxy_config_t *config)
{ return config->tls && !config->security ? SOLARIS_MODULE_REQUIRES_TRUST : 0u; }
void solaris_proxy_config_clear(solaris_proxy_config_t *config)
{
    solaris_buffer_release(config->auth_config);
    config->auth_config = NULL;
    if (config->network) config->network->free_config(config->network_config);
    config->network = NULL; config->network_config = NULL;
}

solaris_status_t solaris_proxy_transport_init(const solaris_proxy_config_t *config,
    const solaris_module_services_t *services, solaris_proxy_transport_t *transport)
{
    memset(transport, 0, sizeof(*transport));
    if (config->tls && !solaris_tls_backend) return SOLARIS_ENOTSUP;
    if (solaris_proxy_config_requirements(config) && !services->trust) return SOLARIS_EINVAL;
    solaris_status_t rc = solaris_dialer_options_normalize(&services->dialer, &transport->dialer);
    if (rc != SOLARIS_OK) return rc;
    transport->dialer.lookup_view.role = SOLARIS_DNS_PROXY_SERVER;
    transport->server = config->server; transport->carrier = services->carrier;
    memcpy(transport->identity, config->identity, sizeof(transport->identity));
    transport->tls_minimum_version = config->tls_minimum_version == 0u ? SOLARIS_TLS_1_2 : config->tls_minimum_version;
    if (config->tls) {
        if (!config->security) transport->tls = services->trust;
        transport->security = config->security;
        transport->auth_config = config->auth_config;
        solaris_proxy_transport_retain(transport);
    }
    if (config->network) {
        rc = config->network->create(config->network_config, services, transport, &transport->network_state);
        if (rc != SOLARIS_OK) return rc;
        transport->network = config->network;
    }
    return SOLARIS_OK;
}
void solaris_proxy_transport_retain(const solaris_proxy_transport_t *transport)
{
    if (transport->tls) solaris_tls_backend->retain_context(transport->tls);
    solaris_buffer_retain(transport->auth_config);
    if (transport->network) transport->network->retain(transport->network_state);
}
void solaris_proxy_transport_retire(const solaris_proxy_transport_t *transport)
{
    if (transport->network) transport->network->retire(transport->network_state);
}
size_t solaris_proxy_transport_trim(const solaris_proxy_transport_t *transport, uint32_t level)
{
    return transport->network && transport->network->trim ? transport->network->trim(transport->network_state, level) : 0u;
}
void solaris_proxy_transport_clear(solaris_proxy_transport_t *transport)
{
    if (transport->tls) solaris_tls_backend->release_context(transport->tls);
    transport->tls = NULL;
    transport->security = NULL;
    solaris_buffer_release(transport->auth_config);
    transport->auth_config = NULL;
    if (transport->network) transport->network->release(transport->network_state);
    transport->network = NULL; transport->network_state = NULL;
}
solaris_status_t solaris_proxy_transport_open(void *context, solaris_executor_t *owner,
    const solaris_dialer_options_t *options, const solaris_address_t *peer,
    const solaris_stream_callbacks_t *callbacks, void *callback_context, solaris_stream_t **out)
{
    solaris_proxy_transport_t *transport = context;
    if (transport->network)
        return transport->network->open(transport->network_state, options, callbacks, callback_context, out);
    if (transport->tls || transport->security) {
        solaris_tls_open_options_t tls_options = {.alpn = transport->alpn, .alpn_length = transport->alpn_length};
        if (transport->security) {
            tls_options.auth = &transport->security->auth;
            tls_options.auth_config = transport->auth_config;
        }
        return solaris_tls_backend->open(owner, transport->tls, transport->identity, transport->tls_minimum_version,
            &tls_options, &transport->carrier, options, peer, callbacks, callback_context, out);
    }
    return solaris_carrier_open(&transport->carrier, owner, options, peer, callbacks, callback_context, out);
}
