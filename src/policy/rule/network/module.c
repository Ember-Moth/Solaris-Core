#include "contracts/policy/rule.h"
#include <string.h>

static uint32_t net_tcp = SOLARIS_NETWORK_TCP;
static uint32_t net_udp = SOLARIS_NETWORK_UDP;

static int is_space(unsigned char c) { return c == ' ' || c == '\t' || c == '\r' || c == '\n'; }
static solaris_status_t network_compile(const char *value, solaris_rule_builder_t *builder,
                                        void **residual, const solaris_config_sink_t *diag)
{
    (void)builder;
    *residual = NULL;
    size_t len = strlen(value);
    while (len && is_space((unsigned char)*value)) { ++value; --len; }
    while (len && is_space((unsigned char)value[len - 1u])) --len;
    if (len == 3u && (!memcmp(value, "tcp", 3u) || !memcmp(value, "TCP", 3u))) {
        *residual = &net_tcp;
        return SOLARIS_OK;
    }
    if (len == 3u && (!memcmp(value, "udp", 3u) || !memcmp(value, "UDP", 3u))) {
        *residual = &net_udp;
        return SOLARIS_OK;
    }
    return solaris_config_report(diag, 0, 0, NULL, SOLARIS_EINVAL, "NETWORK must be tcp or udp");
}
static int network_match(const void *residual, const solaris_rule_flow_t *flow)
{
    return flow->network == *(const uint32_t *)residual;
}

const solaris_rule_module_t solaris_rule_network_module = {
    .name = "NETWORK", .needs = 0u,
    .compile = network_compile, .match = network_match, .free = NULL
};
