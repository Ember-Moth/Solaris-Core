#include "contracts/policy/rule.h"
#include <string.h>

static int is_space(unsigned char c) { return c == ' ' || c == '\t' || c == '\r' || c == '\n'; }
static void trim(const char **text, size_t *length)
{
    while (*length && is_space((unsigned char)**text)) { ++*text; --*length; }
    while (*length && is_space((unsigned char)(*text)[*length - 1u])) --*length;
}
static int parse_uint(const char *text, size_t length, unsigned limit, unsigned *out)
{
    if (!length) return 0;
    unsigned value = 0;
    for (size_t i = 0; i < length; ++i) {
        if (text[i] < '0' || text[i] > '9') return 0;
        unsigned digit = (unsigned)(text[i] - '0');
        if (value > (limit - digit) / 10u) return 0;
        value = value * 10u + digit;
    }
    *out = value;
    return 1;
}
static solaris_status_t compile_cidr(const char *value, solaris_rule_builder_t *builder,
                                     uint32_t direction, uint32_t required_family,
                                     const solaris_config_sink_t *diag)
{
    size_t len = strlen(value);
    trim(&value, &len);
    const char *slash = memchr(value, '/', len);
    if (!slash || slash == value || (size_t)(slash - value) >= 256u)
        return solaris_config_report(diag, 0, 0, NULL, SOLARIS_EINVAL, "CIDR requires a numeric address and prefix");
    char host[256];
    size_t host_len = (size_t)(slash - value);
    memcpy(host, value, host_len);
    host[host_len] = '\0';
    solaris_address_t addr;
    if (solaris_address_parse(host, 0, &addr) != SOLARIS_OK ||
        (addr.family != SOLARIS_ADDRESS_IPV4 && addr.family != SOLARIS_ADDRESS_IPV6) ||
        (required_family && addr.family != required_family))
        return solaris_config_report(diag, 0, 0, NULL, SOLARIS_EINVAL, "CIDR address family does not match the rule");
    unsigned prefix = 0, bits = addr.family == SOLARIS_ADDRESS_IPV4 ? 32u : 128u;
    if (!parse_uint(slash + 1, len - host_len - 1u, bits, &prefix))
        return solaris_config_report(diag, 0, 0, NULL, SOLARIS_EINVAL, "invalid CIDR prefix length");
    for (unsigned i = 0; i < bits / 8u; ++i) {
        unsigned offset = i * 8u;
        if (offset >= prefix) addr.ip[i] = 0;
        else if (offset + 8u > prefix) addr.ip[i] &= (uint8_t)(255u << (8u - (prefix - offset)));
    }
    solaris_status_t rc = solaris_rule_emit_cidr(builder, direction, &addr, prefix);
    if (rc != SOLARIS_OK)
        return solaris_config_report(diag, 0, 0, NULL, rc,
            rc == SOLARIS_ENOMEM ? "configuration memory budget exhausted" : "invalid CIDR rule");
    return SOLARIS_OK;
}
static solaris_status_t ip_cidr_compile(const char *value, solaris_rule_builder_t *builder,
                                        void **residual, const solaris_config_sink_t *diag)
{
    *residual = NULL;
    return compile_cidr(value, builder, SOLARIS_RULE_CIDR_DST, SOLARIS_ADDRESS_IPV4, diag);
}
static solaris_status_t ip_cidr6_compile(const char *value, solaris_rule_builder_t *builder,
                                         void **residual, const solaris_config_sink_t *diag)
{
    *residual = NULL;
    return compile_cidr(value, builder, SOLARIS_RULE_CIDR_DST, SOLARIS_ADDRESS_IPV6, diag);
}
static solaris_status_t src_ip_cidr_compile(const char *value, solaris_rule_builder_t *builder,
                                            void **residual, const solaris_config_sink_t *diag)
{
    *residual = NULL;
    return compile_cidr(value, builder, SOLARIS_RULE_CIDR_SRC, 0u, diag);
}

const solaris_rule_module_t solaris_rule_ip_cidr_module = {
    .name = "IP-CIDR", .needs = SOLARIS_RULE_NEED_DST_IP,
    .compile = ip_cidr_compile, .match = NULL, .free = NULL
};
const solaris_rule_module_t solaris_rule_ip_cidr6_module = {
    .name = "IP-CIDR6", .needs = SOLARIS_RULE_NEED_DST_IP,
    .compile = ip_cidr6_compile, .match = NULL, .free = NULL
};
const solaris_rule_module_t solaris_rule_src_ip_cidr_module = {
    .name = "SRC-IP-CIDR", .needs = SOLARIS_RULE_NEED_SRC_IP,
    .compile = src_ip_cidr_compile, .match = NULL, .free = NULL
};
