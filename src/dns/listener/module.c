#include "dns/listener/listener.h"
#include "api/common/error.h"

#include <string.h>
#include <uv.h>

typedef struct listener_config {
    const solaris_dns_upstream_t *upstreams;
    size_t upstream_count;
} listener_config_t;

/* Only the client query role is served by this module. Other roles may
 * deliberately query its endpoint. */
static int is_self_endpoint(const solaris_address_t *listener, const solaris_address_t *upstream)
{
    static const uint8_t zero[16] = {0};
    static const uint8_t v6_loopback[16] = {0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1};
    static const uint8_t mapped_prefix[12] = {0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff};
    if (listener->port != upstream->port)
        return 0;
    if (solaris_address_equal(listener, upstream))
        return 1;
    if (listener->family == SOLARIS_ADDRESS_IPV4) {
        const uint8_t *ip = upstream->ip;
        if (upstream->family == SOLARIS_ADDRESS_IPV6 && !memcmp(ip, mapped_prefix, sizeof(mapped_prefix)))
            ip += sizeof(mapped_prefix);
        else if (upstream->family != SOLARIS_ADDRESS_IPV4)
            return 0;
        return !memcmp(listener->ip, ip, 4) || (!memcmp(listener->ip, zero, 4) && ip[0] == 127);
    }
    return listener->family == SOLARIS_ADDRESS_IPV6 && upstream->family == SOLARIS_ADDRESS_IPV6 &&
           !memcmp(listener->ip, zero, sizeof(zero)) && !memcmp(upstream->ip, v6_loopback, sizeof(v6_loopback));
}

static int self_upstream(const listener_config_t *config, const solaris_address_t *bound)
{
    for (size_t i = 0; i < config->upstream_count; ++i)
        if (is_self_endpoint(bound, &config->upstreams[i].address))
            return 1;
    return 0;
}

static solaris_status_t compile(const solaris_config_view_t *view, const solaris_inbound_compile_context_t *context,
                                 solaris_budget_t *budget, void **out, solaris_inbound_config_info_t *info,
                                 const solaris_config_sink_t *diag)
{
    (void)info;
    solaris_status_t rc = solaris_config_check_fields(view, NULL, 0, diag);
    if (rc != SOLARIS_OK)
        return rc;
    if (!context->client_upstream_count)
        return solaris_config_fail(diag, view, NULL, SOLARIS_EINVAL,
                                   "DNS listener requires enabled DNS with a client upstream");
    const listener_config_t input = {context->client_upstreams, context->client_upstream_count};
    if (self_upstream(&input, &context->listen))
        return solaris_config_fail(diag, view, NULL, SOLARIS_EINVAL, "DNS listener would forward to itself");
    listener_config_t *config = solaris_memory_allocate(budget, sizeof(*config));
    if (!config)
        return SOLARIS_ENOMEM;
    *config = input;
    *out = config;
    return SOLARIS_OK;
}

/* Check wildcard self-reference against concrete local interfaces, only at
 * prepare and only if a client upstream shares the actual overridden port. */
static solaris_status_t validate_bound(const listener_config_t *config, const solaris_address_t *bound)
{
    if (self_upstream(config, bound))
        return SOLARIS_EINVAL;
    static const uint8_t zero[16] = {0};
    if (memcmp(bound->ip, zero, bound->family == SOLARIS_ADDRESS_IPV4 ? 4 : 16))
        return SOLARIS_OK;
    size_t candidate = 0;
    while (candidate < config->upstream_count && config->upstreams[candidate].address.port != bound->port)
        ++candidate;
    if (candidate == config->upstream_count)
        return SOLARIS_OK;
    uv_interface_address_t *interfaces = NULL;
    int count = 0;
    int rc = uv_interface_addresses(&interfaces, &count);
    if (rc < 0)
        return rc == UV_ENOMEM ? SOLARIS_ENOMEM : SOLARIS_EIO;
    solaris_status_t status = SOLARIS_OK;
    for (int i = 0; i < count; ++i) {
        solaris_address_t local;
        if (solaris_address_from_sockaddr((const struct sockaddr *)&interfaces[i].address, &local) != SOLARIS_OK ||
            local.family != bound->family)
            continue;
        local.port = bound->port;
        if (self_upstream(config, &local)) {
            status = SOLARIS_EINVAL;
            break;
        }
    }
    uv_free_interface_addresses(interfaces, count);
    return status;
}

static solaris_status_t create(const void *config, const solaris_inbound_services_t *services,
                               solaris_inbound_instance_t *instance, solaris_error_t *error)
{
    solaris_status_t status = validate_bound(config, &services->bound);
    if (status != SOLARIS_OK)
        return solaris_error_set(error, status, 0,
                                 status == SOLARIS_EINVAL ? "DNS client query upstream resolves to its own listener"
                                                          : "failed to validate local DNS listener addresses");
    return solaris_dns_client_listener_create(services->scope, instance);
}

const solaris_inbound_module_t solaris_inbound_dns = {
    "dns", SOLARIS_INBOUND_PAIRED, 1, compile, solaris_memory_free, create
};
