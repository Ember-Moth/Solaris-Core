#include "adapters/inbound/proxy/internal.h"
#include <string.h>

typedef struct proxy_config {
    uint32_t protocol;
    int udp;
} proxy_config_t;

static solaris_status_t compile_proxy(uint32_t protocol, const solaris_config_view_t *view,
                                      const solaris_inbound_compile_context_t *context, solaris_budget_t *budget,
                                      void **out, solaris_inbound_config_info_t *info, const solaris_config_sink_t *diag)
{
    const char *const fields[] = {"authentication", "udp-relay"};
    const int supports_udp = protocol != SOLARIS_INBOUND_HTTP;
    solaris_status_t rc = solaris_config_check_fields(view, fields, supports_udp ? 2u : 1u, diag);
    int udp = 0;
    if (supports_udp)
        rc = solaris_config_first(rc, solaris_config_bool(view, "udp-relay", 1, &udp, diag));
    const solaris_inbound_auth_t *auth = context->default_auth;
    const solaris_config_view_t *ref = solaris_config_get(view, "authentication");
    if (ref) {
        char name[128];
        auth = NULL;
        solaris_status_t status = solaris_config_string(view, "authentication", SOLARIS_CONFIG_EMPTY,
                                                        name, sizeof(name), diag);
        if (status == SOLARIS_OK && *name) {
            for (size_t i = 0; i < context->profile_count; ++i)
                if (context->profiles[i].name && !strcmp(context->profiles[i].name, name)) {
                    auth = &context->profiles[i];
                    break;
                }
            if (!auth)
                status = solaris_config_fail(diag, ref, "authentication", SOLARIS_EINVAL,
                                             "unknown authentication profile");
        }
        rc = solaris_config_first(rc, status);
    }
    if (rc != SOLARIS_OK)
        return rc;
    proxy_config_t *config = solaris_memory_allocate(budget, sizeof(*config));
    if (!config)
        return SOLARIS_ENOMEM;
    *config = (proxy_config_t){protocol, udp};
    *out = config;
    *info = (solaris_inbound_config_info_t){.auth = auth, .udp_relay = udp};
    return SOLARIS_OK;
}

static solaris_status_t accept_stream(void *state, const solaris_address_t *peer, const solaris_address_t *local,
                                      solaris_stream_t *stream, solaris_stream_callbacks_t *callbacks,
                                      void **stream_context, const solaris_inbound_admission_t *admission)
{
    return solaris_proxy_inbound_accept_with_context(state, peer, local, stream, callbacks, stream_context, admission);
}
static void retire(void *state) { (void)solaris_proxy_inbound_retire(state); }
static void close_inbound(void *state) { (void)solaris_proxy_inbound_close(state); }
static const solaris_inbound_ops_t ops = {.accept = accept_stream, .retire = retire, .close = close_inbound};

static solaris_status_t create(const void *opaque, const solaris_inbound_services_t *services,
                                solaris_inbound_instance_t *instance, solaris_error_t *error)
{
    (void)error;
    const proxy_config_t *config = opaque;
    solaris_proxy_inbound_options_t options;
    solaris_proxy_inbound_options_init(&options);
    options.owner = services->owner;
    options.parent_scope = services->scope;
    options.protocol = config->protocol;
    options.listen = services->bound;
    options.inbound_id = services->id;
    options.udp = config->udp;
    options.context = services->context;
    options.authenticate = services->authenticate;
    options.route = services->route;
    options.tracker = services->tracker;
    solaris_proxy_inbound_t *inbound;
    solaris_status_t rc = solaris_proxy_create(&options, &inbound, 1, instance);
    if (rc == SOLARIS_OK)
        *instance = (solaris_inbound_instance_t){&ops, inbound};
    return rc;
}

#define PROXY_MODULE(type, protocol)                                                                                   \
    static solaris_status_t compile_##type(const solaris_config_view_t *view,                                            \
                                           const solaris_inbound_compile_context_t *context, solaris_budget_t *budget, \
                                           void **config, solaris_inbound_config_info_t *info,                          \
                                           const solaris_config_sink_t *diag)                                          \
    {                                                                                                                  \
        return compile_proxy(protocol, view, context, budget, config, info, diag);                                      \
    }                                                                                                                  \
    const solaris_inbound_module_t solaris_inbound_##type = {#type, SOLARIS_INBOUND_STREAM, 1, compile_##type,              \
                                                            solaris_memory_free, create}

PROXY_MODULE(http, SOLARIS_INBOUND_HTTP);
PROXY_MODULE(socks5, SOLARIS_INBOUND_SOCKS5);
PROXY_MODULE(mixed, SOLARIS_INBOUND_MIXED);
