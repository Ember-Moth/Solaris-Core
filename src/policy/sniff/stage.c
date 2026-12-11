#include "contracts/policy/sniff.h"
#include "core/domain/domain.h"
#include <string.h>

enum { MODULE_LIMIT = 32, PORT_LIMIT = 16, SKIP_LIMIT = 16 };
typedef struct port_set { size_t count; uint16_t value[PORT_LIMIT]; } port_set_t;
struct solaris_sniff_config {
    uint64_t timeout_ms;
    size_t prefix_limit, skip_count;
    int override;
    char skip[SKIP_LIMIT][256];
    uint32_t suffix;
    port_set_t ports[];
};
static const char *const fields[] = {"sniff", "sniff-timeout-ms", "sniff-prefix-limit", "sniff-override-destination",
    "sniff-skip"};

solaris_status_t solaris_sniff_check_fields(const solaris_config_view_t *view, const char *const *other,
    size_t count, const solaris_config_sink_t *diag)
{
    const char *allowed[MODULE_LIMIT + 32];
    if (count > 32u - sizeof(fields) / sizeof(*fields)) return SOLARIS_EINVAL;
    /* Element copies: MSVC's C compiler reports C4090 when memcpy receives
     * these pointer-to-const-pointer arrays. */
    for (size_t i = 0; i < count; ++i) allowed[i] = other[i];
    for (size_t i = 0; i < sizeof(fields) / sizeof(*fields); ++i) allowed[count + i] = fields[i];
    count += sizeof(fields) / sizeof(*fields);
    for (size_t i = 0; i < MODULE_LIMIT; ++i) {
        const solaris_sniff_module_t *module = solaris_sniff_module_at(i);
        if (!module) break;
        allowed[count++] = module->ports_field;
    }
    return solaris_config_check_fields(view, allowed, count, diag);
}

/* Lists live in one quoted Listener parameter. Trim ASCII space on both
 * sides of each item; reject empty elements and report at the parameter. */
static int next_item(const char **cursor, const char *end, const char **item, size_t *size)
{
    const char *start = *cursor, *split = memchr(start, ',', (size_t)(end - start));
    const char *finish = split ? split : end;
    *cursor = split ? split + 1 : NULL;
    while (start < finish && (*start == ' ' || *start == '\t')) ++start;
    while (finish > start && (finish[-1] == ' ' || finish[-1] == '\t')) --finish;
    *item = start; *size = (size_t)(finish - start);
    return finish > start;
}

static solaris_status_t parse_ports(const solaris_config_view_t *view, const solaris_sniff_module_t *module,
    port_set_t *ports, const solaris_config_sink_t *diag)
{
    const solaris_config_view_t *value = solaris_config_get(view, module->ports_field);
    if (!value) { ports->count = 1; ports->value[0] = module->default_port; return SOLARIS_OK; }
    const char *cursor = value->value.string.data, *end = cursor + value->value.string.length;
    if (value->value.string.length == 1u && *cursor == '*') return SOLARIS_OK;
    do {
        const char *item; size_t length;
        if (!next_item(&cursor, end, &item, &length) || ports->count == PORT_LIMIT || length > 5u) break;
        unsigned n = 0;
        for (size_t i = 0; i < length; ++i) {
            unsigned digit = (unsigned char)item[i] - (unsigned)'0';
            if (digit > 9u) { n = 0; break; }
            n = n * 10u + digit;
        }
        if (!n || n > UINT16_MAX) break;
        for (size_t i = 0; i < ports->count; ++i)
            if (ports->value[i] == (uint16_t)n)
                return solaris_config_fail(diag, value, module->ports_field, SOLARIS_EINVAL, "duplicate sniff port");
        ports->value[ports->count++] = (uint16_t)n;
        if (!cursor) return SOLARIS_OK;
    } while (cursor);
    return solaris_config_fail(diag, value, module->ports_field, SOLARIS_EINVAL, "expected up to 16 ports or *");
}

static solaris_status_t parse_skip(const solaris_config_view_t *view, solaris_sniff_config_t *c,
    const solaris_config_sink_t *diag)
{
    const solaris_config_view_t *value = solaris_config_get(view, "sniff-skip");
    if (!value || !value->value.string.length) return SOLARIS_OK;
    const char *cursor = value->value.string.data, *end = cursor + value->value.string.length;
    do {
        const char *item; size_t length;
        if (!next_item(&cursor, end, &item, &length) || c->skip_count == SKIP_LIMIT) break;
        int suffix = length > 2u && item[0] == '+' && item[1] == '.';
        if (suffix) { item += 2; length -= 2u; }
        char *name = c->skip[c->skip_count];
        if (solaris_domain_normalize(SOLARIS_DOMAIN_EXACT, item, length, name) != SOLARIS_OK) break;
        if (suffix) c->suffix |= UINT32_C(1) << c->skip_count;
        ++c->skip_count;
        if (!cursor) return SOLARIS_OK;
    } while (cursor);
    return solaris_config_fail(diag, value, "sniff-skip", SOLARIS_EINVAL, "expected up to 16 domains or +.suffixes");
}

solaris_status_t solaris_sniff_compile(const solaris_config_view_t *view, solaris_budget_t *budget,
    solaris_sniff_config_t **out, const solaris_config_sink_t *diag)
{
    *out = NULL;
    int enabled = 0, override = 0;
    uint64_t timeout = 0, limit = 0; /* MSVC C4701 cannot follow the rc chain. */
    solaris_status_t rc = solaris_config_bool(view, "sniff", 0, &enabled, diag);
    if (rc == SOLARIS_OK) rc = solaris_config_bool(view, "sniff-override-destination", 0, &override, diag);
    if (rc == SOLARIS_OK) rc = solaris_config_uint(view, "sniff-timeout-ms", 300, 1, 60000, &timeout, diag);
    if (rc == SOLARIS_OK) rc = solaris_config_uint(view, "sniff-prefix-limit", 16384, 1, SOLARIS_SNIFF_PREFIX_MAX, &limit, diag);
    if (rc != SOLARIS_OK) return rc;
    size_t count = 0;
    while (count < MODULE_LIMIT && solaris_sniff_module_at(count)) ++count;
    if (enabled && !count)
        return solaris_config_fail(diag, view, "sniff", SOLARIS_ENOTSUP, "no sniff module in this build");
    int configured = enabled;
    for (size_t i = 1; i < sizeof(fields) / sizeof(*fields); ++i)
        if (solaris_config_get(view, fields[i])) configured = 1;
    for (size_t i = 0; i < count; ++i)
        if (solaris_config_get(view, solaris_sniff_module_at(i)->ports_field)) configured = 1;
    if (!configured) return SOLARIS_OK;
    size_t bytes = sizeof(solaris_sniff_config_t) + count * sizeof(port_set_t);
    solaris_sniff_config_t *compiled = solaris_memory_allocate(budget, bytes);
    if (!compiled) return SOLARIS_ENOMEM;
    memset(compiled, 0, bytes);
    compiled->timeout_ms = timeout; compiled->prefix_limit = (size_t)limit; compiled->override = override;
    rc = parse_skip(view, compiled, diag);
    for (size_t i = 0; i < count && rc == SOLARIS_OK; ++i)
        rc = parse_ports(view, solaris_sniff_module_at(i), &compiled->ports[i], diag);
    if (rc != SOLARIS_OK || !enabled) solaris_memory_free(compiled);
    else *out = compiled;
    return rc;
}

void solaris_sniff_free(solaris_sniff_config_t *config) { solaris_memory_free(config); }
uint64_t solaris_sniff_timeout(const solaris_sniff_config_t *config) { return config->timeout_ms; }
size_t solaris_sniff_prefix_limit(const solaris_sniff_config_t *config) { return config->prefix_limit; }

uint32_t solaris_sniff_candidates(const solaris_route_options_t *route)
{
    const solaris_sniff_config_t *config = route->sniff;
    const solaris_address_t *target = &route->metadata.destination;
    if (!config || (target->family != SOLARIS_ADDRESS_IPV4 && target->family != SOLARIS_ADDRESS_IPV6) ||
        (route->synthetic && route->synthetic(route->context, target))) return 0;
    uint32_t result = 0;
    for (size_t i = 0; i < MODULE_LIMIT; ++i) {
        const solaris_sniff_module_t *module = solaris_sniff_module_at(i);
        if (!module) break;
        if (module->network != route->metadata.network) continue;
        const port_set_t *ports = &config->ports[i];
        int match = !ports->count;
        for (size_t p = 0; p < ports->count && !match; ++p) match = ports->value[p] == target->port;
        if (match) result |= UINT32_C(1) << i;
    }
    return result;
}

solaris_sniff_result_t solaris_sniff_apply(solaris_route_options_t *route, uint32_t *candidates,
    const uint8_t *data, size_t length)
{
    const solaris_sniff_config_t *config = route->sniff;
    for (size_t i = 0; *candidates && i < MODULE_LIMIT; ++i) {
        uint32_t bit = UINT32_C(1) << i;
        if (!(*candidates & bit)) continue;
        const solaris_sniff_module_t *module = solaris_sniff_module_at(i);
        char name[256] = {0};
        solaris_sniff_result_t status = module->parse(data, length, solaris_executor_budget(route->owner), name);
        if (status == SOLARIS_SNIFF_MORE) continue;
        *candidates &= ~bit;
        if (status != SOLARIS_SNIFF_DOMAIN) continue;
        const char *end = memchr(name, 0, sizeof(name));
        char normalized[256];
        solaris_address_t sniffed;
        if (!end || solaris_domain_normalize(SOLARIS_DOMAIN_EXACT, name, (size_t)(end - name), normalized) != SOLARIS_OK ||
            solaris_address_parse(normalized, route->metadata.destination.port, &sniffed) != SOLARIS_OK ||
            sniffed.family != SOLARIS_ADDRESS_DOMAIN) continue;
        for (size_t n = 0; n < config->skip_count; ++n) {
            uint32_t kind = config->suffix & (UINT32_C(1) << n) ? SOLARIS_DOMAIN_SUFFIX : SOLARIS_DOMAIN_EXACT;
            if (solaris_domain_match(kind, config->skip[n], sniffed.host)) return SOLARIS_SNIFF_NO;
        }
        route->metadata.sniffed = sniffed;
        route->sniff_override_destination = config->override;
        return SOLARIS_SNIFF_DOMAIN;
    }
    return *candidates ? SOLARIS_SNIFF_MORE : SOLARIS_SNIFF_NO;
}
