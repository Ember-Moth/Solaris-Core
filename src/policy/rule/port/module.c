#include "contracts/policy/rule.h"
#include <string.h>

typedef struct port_range {
    uint16_t first, last;
} port_range_t;

static int is_space(unsigned char c) { return c == ' ' || c == '\t' || c == '\r' || c == '\n'; }
static void trim(const char **text, size_t *length)
{
    while (*length && is_space((unsigned char)**text)) { ++*text; --*length; }
    while (*length && is_space((unsigned char)(*text)[*length - 1u])) --*length;
}
static int parse_port(const char *text, size_t length, unsigned *out)
{
    if (!length) return 0;
    unsigned value = 0;
    for (size_t i = 0; i < length; ++i) {
        if (text[i] < '0' || text[i] > '9') return 0;
        unsigned digit = (unsigned)(text[i] - '0');
        if (value > (65535u - digit) / 10u) return 0;
        value = value * 10u + digit;
    }
    *out = value;
    return 1;
}
static solaris_status_t port_compile(const char *value, solaris_rule_builder_t *builder,
                                     void **residual, const solaris_config_sink_t *diag)
{
    *residual = NULL;
    size_t len = strlen(value);
    trim(&value, &len);
    const char *dash = memchr(value, '-', len);
    size_t first_len = dash ? (size_t)(dash - value) : len;
    unsigned first = 0, last = 0;
    if (!parse_port(value, first_len, &first))
        return solaris_config_report(diag, 0, 0, NULL, SOLARIS_EINVAL, "invalid port or inclusive port range");
    last = first;
    if (dash && !parse_port(dash + 1, len - first_len - 1u, &last))
        return solaris_config_report(diag, 0, 0, NULL, SOLARIS_EINVAL, "invalid port or inclusive port range");
    if (first > last)
        return solaris_config_report(diag, 0, 0, NULL, SOLARIS_EINVAL, "port range is reversed");
    port_range_t *range = solaris_memory_allocate(solaris_rule_builder_budget(builder), sizeof(*range));
    if (!range)
        return solaris_config_report(diag, 0, 0, NULL, SOLARIS_ENOMEM, "configuration memory budget exhausted");
    range->first = (uint16_t)first;
    range->last = (uint16_t)last;
    *residual = range;
    return SOLARIS_OK;
}
static int src_port_match(const void *residual, const solaris_rule_flow_t *flow)
{
    const port_range_t *r = residual;
    return flow->source.port >= r->first && flow->source.port <= r->last;
}
static int dst_port_match(const void *residual, const solaris_rule_flow_t *flow)
{
    const port_range_t *r = residual;
    return flow->destination.port >= r->first && flow->destination.port <= r->last;
}
static void port_free(void *residual) { solaris_memory_free(residual); }

const solaris_rule_module_t solaris_rule_src_port_module = {
    .name = "SRC-PORT", .needs = SOLARIS_RULE_NEED_PORT,
    .compile = port_compile, .match = src_port_match, .free = port_free
};
const solaris_rule_module_t solaris_rule_dst_port_module = {
    .name = "DST-PORT", .needs = SOLARIS_RULE_NEED_PORT,
    .compile = port_compile, .match = dst_port_match, .free = port_free
};
