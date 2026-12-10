#include "dns/service/internal.h"
#include "solaris_builtin_modules.h"
#include <string.h>

void solaris_dns_resolver_view_options_init(solaris_dns_resolver_view_options_t *o)
{
    if (!o) return;
    memset(o, 0, sizeof(*o)); o->wire_use_hosts = 1u; o->ipv6_wait_ms = 100u;
    o->query_timeout_ms = 5000u; o->allow_stale = 1u;
}
static size_t bounded(const char *text, size_t limit)
{
    size_t n = 0;
    if (!text) return 0;
    while (n <= limit && text[n]) n++;
    return n > limit ? 0 : n;
}
/* Strings of one upstream, including terminators; 0 on invalid shape. */
static size_t upstream_text(const solaris_dns_upstream_t *u)
{
    int secure = u->transport == SOLARIS_DNS_TRANSPORT_TLS || u->transport == SOLARIS_DNS_TRANSPORT_HTTPS;
    if (!secure) return u->server_name || u->path || u->https_method ? 0 : 1u;
    size_t name = bounded(u->server_name, 253u), path = 0;
    if (!name) return 0;
    if (u->transport == SOLARIS_DNS_TRANSPORT_HTTPS) {
        path = bounded(u->path, 1024u);
        if (!path || u->path[0] != '/' || u->https_method > SOLARIS_DNS_HTTPS_GET) return 0;
        for (size_t i = 0; i < path; i++)
            if (u->path[i] <= 0x20 || u->path[i] >= 0x7f || u->path[i] == '?' || u->path[i] == '#') return 0;
    } else if (u->path || u->https_method) return 0;
    return name + 1u + (path ? path + 1u : 0u);
}
static int valid_servers(const solaris_dns_role_options_t *role, int egress, int trust, size_t *text)
{
    if (role->upstream_count > SOLARIS_DNS_MAX_UPSTREAMS ||
        (role->upstream_count && (!role->upstreams || !role->upstream_set_id))) return 0;
    for (size_t i = 0; i < role->upstream_count; i++) {
        const solaris_dns_upstream_t *u = &role->upstreams[i];
        size_t size = upstream_text(u);
        if (!u->id || !u->address.port || u->address.host[0] || !size ||
            (u->address.family != SOLARIS_ADDRESS_IPV4 && u->address.family != SOLARIS_ADDRESS_IPV6) ||
            (u->transport < SOLARIS_DNS_TRANSPORT_UDP || u->transport > SOLARIS_DNS_TRANSPORT_HTTPS) ||
            ((u->transport == SOLARIS_DNS_TRANSPORT_TLS || u->transport == SOLARIS_DNS_TRANSPORT_HTTPS) && !trust) ||
            (u->egress_id && (u->transport == SOLARIS_DNS_TRANSPORT_UDP || !egress))) return 0;
        for (size_t j = 0; j < i; j++) if (role->upstreams[j].id == u->id) return 0;
        *text += size;
    }
    return 1;
}
static char *copy_text(char **cursor, const char *text)
{
    if (!text) return NULL;
    size_t length = strlen(text) + 1u; char *out = *cursor;
    memcpy(out, text, length); *cursor += length; return out;
}
static void copy_upstreams(solaris_dns_upstream_t *to, const solaris_dns_upstream_t *from, size_t count, char **text)
{
    for (size_t i = 0; i < count; i++) {
        to[i] = from[i];
        to[i].server_name = copy_text(text, from[i].server_name);
        to[i].path = copy_text(text, from[i].path);
    }
}
/* Length of an already normalized EXACT/SUFFIX name, or 0. */
static size_t policy_name(uint32_t kind, const char *name)
{
    char normalized[256];
    if (!name || (kind != SOLARIS_DOMAIN_EXACT && kind != SOLARIS_DOMAIN_SUFFIX) ||
        solaris_domain_normalize(kind, name, strlen(name), normalized) != SOLARIS_OK || strcmp(normalized, name)) return 0;
    return strlen(name);
}
solaris_status_t solaris_dns_resolver_view_create(solaris_budget_t *budget,
    const solaris_dns_resolver_view_options_t *o, solaris_dns_resolver_view_t **out)
{
    if (!out) return SOLARIS_EINVAL;
    *out = NULL;
    if (!budget || !o || !o->resolver_revision || !o->network_revision ||
        o->wire_use_hosts > 1u || o->ipv6 > 1u || o->prefer_ipv6 > 1u || o->allow_stale > 1u || o->allow_system_lookup > 1u ||
        o->ipv6_wait_ms > 60000u || !o->query_timeout_ms || o->query_timeout_ms > 3600000u ||
        o->policy_count > SOLARIS_DNS_MAX_POLICIES || (o->policy_count && !o->policies) ||
        (o->failover_rcodes & ~(SOLARIS_DNS_FAILOVER_SERVFAIL | SOLARIS_DNS_FAILOVER_NOTIMP | SOLARIS_DNS_FAILOVER_REFUSED)) ||
        (!o->egress.retain) != (!o->egress.release) || (o->egress.context && !o->egress.acquire) ||
        (!o->fakeip.retain) != (!o->fakeip.release) || (o->fakeip.context && !o->fakeip.synthesize) ||
        (o->fakeip.synthesize && (!o->fakeip_ttl || o->fakeip_ttl > 3600u)) ||
        o->fakeip_filter_count > SOLARIS_DNS_MAX_FAKEIP_FILTERS || (o->fakeip_filter_count && !o->fakeip_filter))
        return SOLARIS_EINVAL;
    int egress = o->egress.acquire != NULL, trust = o->tls_trust != NULL;
    size_t upstreams = 0, text = 0;
    for (size_t r = 0; r < SOLARIS_DNS_ROLE_COUNT; r++) {
        if (!valid_servers(&o->role[r], egress, trust, &text)) return SOLARIS_EINVAL;
        upstreams += o->role[r].upstream_count;
    }
    for (size_t p = 0; p < o->policy_count; p++) {
        const solaris_dns_policy_rule_t *rule = &o->policies[p];
        size_t length = policy_name(rule->kind, rule->name);
        if (!length ||
            !rule->servers.upstream_count || !rule->servers.policy_id || !valid_servers(&rule->servers, egress, trust, &text))
            return SOLARIS_EINVAL;
        for (size_t q = 0; q < p; q++)
            if (o->policies[q].servers.policy_id == rule->servers.policy_id ||
                o->policies[q].servers.upstream_set_id == rule->servers.upstream_set_id) return SOLARIS_EINVAL;
        upstreams += rule->servers.upstream_count; text += length + 1u;
    }
    for (size_t f = 0; f < o->fakeip_filter_count; f++) {
        size_t length = policy_name(o->fakeip_filter[f].kind, o->fakeip_filter[f].name);
        if (!length) return SOLARIS_EINVAL;
        text += length + 1u;
    }
    size_t head = sizeof(solaris_dns_resolver_view_t);
    head = (head + _Alignof(solaris_dns_upstream_t) - 1u) / _Alignof(solaris_dns_upstream_t) * _Alignof(solaris_dns_upstream_t);
    size_t policies_at = head + upstreams * sizeof(solaris_dns_upstream_t);
    policies_at = (policies_at + _Alignof(solaris_dns_policy_rule_t) - 1u) / _Alignof(solaris_dns_policy_rule_t) *
        _Alignof(solaris_dns_policy_rule_t);
    size_t filters_at = policies_at + o->policy_count * sizeof(solaris_dns_policy_rule_t);
    filters_at = (filters_at + _Alignof(solaris_dns_name_filter_t) - 1u) / _Alignof(solaris_dns_name_filter_t) *
        _Alignof(solaris_dns_name_filter_t);
    size_t text_at = filters_at + o->fakeip_filter_count * sizeof(solaris_dns_name_filter_t);
    uint8_t *block = solaris_memory_allocate(budget, text_at + text);
    if (!block) return SOLARIS_ENOMEM;
    memset(block, 0, text_at + text);
    solaris_dns_resolver_view_t *v = (solaris_dns_resolver_view_t *)block;
    solaris_dns_upstream_t *next = (solaris_dns_upstream_t *)(block + head);
    solaris_dns_policy_rule_t *rules = (solaris_dns_policy_rule_t *)(block + policies_at);
    solaris_dns_name_filter_t *filters = (solaris_dns_name_filter_t *)(block + filters_at);
    char *names = (char *)(block + text_at);
    atomic_init(&v->references, 1u); v->options = *o;
    for (size_t r = 0; r < SOLARIS_DNS_ROLE_COUNT; r++) {
        size_t count = o->role[r].upstream_count;
        copy_upstreams(next, o->role[r].upstreams, count, &names);
        v->options.role[r].upstreams = count ? next : NULL; next += count;
    }
    for (size_t p = 0; p < o->policy_count; p++) {
        rules[p] = o->policies[p];
        size_t count = rules[p].servers.upstream_count, length = strlen(o->policies[p].name);
        copy_upstreams(next, o->policies[p].servers.upstreams, count, &names);
        rules[p].servers.upstreams = next; next += count;
        memcpy(names, o->policies[p].name, length + 1u); rules[p].name = names; names += length + 1u;
    }
    v->options.policies = o->policy_count ? rules : NULL;
    for (size_t f = 0; f < o->fakeip_filter_count; f++) {
        size_t length = strlen(o->fakeip_filter[f].name);
        filters[f].kind = o->fakeip_filter[f].kind;
        memcpy(names, o->fakeip_filter[f].name, length + 1u); filters[f].name = names; names += length + 1u;
    }
    v->options.fakeip_filter = o->fakeip_filter_count ? filters : NULL;
    if (o->hosts) solaris_hosts_retain(o->hosts);
    if (o->egress.retain) o->egress.retain(o->egress.context);
    if (o->fakeip.retain) o->fakeip.retain(o->fakeip.context);
#if SOLARIS_HAS_TLS
    if (o->tls_trust) solaris_tls_context_retain(o->tls_trust);
#endif
    *out = v; return SOLARIS_OK;
}
void solaris_dns_resolver_view_retain(const solaris_dns_resolver_view_t *v)
{ if (v) (void)atomic_fetch_add_explicit(&((solaris_dns_resolver_view_t *)v)->references, 1u, memory_order_relaxed); }
void solaris_dns_resolver_view_release(const solaris_dns_resolver_view_t *v)
{
    if (v && atomic_fetch_sub_explicit(&((solaris_dns_resolver_view_t *)v)->references, 1u, memory_order_acq_rel) == 1u) {
        solaris_hosts_release(v->options.hosts);
        if (v->options.egress.release) v->options.egress.release(v->options.egress.context);
        if (v->options.fakeip.release) v->options.fakeip.release(v->options.fakeip.context);
#if SOLARIS_HAS_TLS
        solaris_tls_context_release(v->options.tls_trust);
#endif
        solaris_memory_free((void *)v);
    }
}
int solaris_dns_name_normalized(const solaris_dns_name_t *name, char out[256])
{
    char text[256]; size_t p = 0, n = 0;
    while (p < name->length && name->bytes[p]) {
        size_t label = name->bytes[p++];
        if (n) { if (n >= 255u) return 0; text[n++] = '.'; }
        if (n + label > 255u || p + label > name->length) return 0;
        for (size_t i = 0; i < label; i++) {
            uint8_t c = name->bytes[p++];
            if (c == '.') return 0; /* A dot inside a label has no text form here. */
            text[n++] = (char)c;
        }
    }
    return n && solaris_domain_normalize(SOLARIS_DOMAIN_EXACT, text, n, out) == SOLARIS_OK;
}
const solaris_dns_role_options_t *solaris_dns_view_servers(const solaris_dns_resolver_view_t *v,
    uint32_t role, const solaris_dns_name_t *name)
{
    const solaris_dns_role_options_t *fallback = &v->options.role[role - 1u];
    char text[256];
    if (!v->options.policy_count || role == SOLARIS_DNS_PROXY_SERVER || role == SOLARIS_DNS_BOOTSTRAP || !name ||
        !solaris_dns_name_normalized(name, text)) return fallback;
    for (size_t i = 0; i < v->options.policy_count; i++)
        if (solaris_domain_match(v->options.policies[i].kind, v->options.policies[i].name, text))
            return &v->options.policies[i].servers;
    return fallback;
}
solaris_status_t solaris_dns_binding_create(solaris_dns_service_t *service,
    const solaris_dns_resolver_view_t *view, solaris_dns_binding_t **out)
{
    if (!out) return SOLARIS_EINVAL;
    *out = NULL;
    if (!service || !view) return SOLARIS_EINVAL;
    solaris_dns_binding_t *b = solaris_memory_allocate(solaris_dns_service_budget(service), sizeof(*b));
    if (!b) return SOLARIS_ENOMEM;
    atomic_init(&b->references, 1u); b->service = service; b->view = view;
    solaris_dns_service_retain(service); solaris_dns_resolver_view_retain(view); *out = b; return SOLARIS_OK;
}
void solaris_dns_binding_retain(solaris_dns_binding_t *b)
{ if (b) (void)atomic_fetch_add_explicit(&b->references, 1u, memory_order_relaxed); }
void solaris_dns_binding_release(solaris_dns_binding_t *b)
{
    if (b && atomic_fetch_sub_explicit(&b->references, 1u, memory_order_acq_rel) == 1u) {
        solaris_dns_resolver_view_release(b->view); solaris_dns_service_release(b->service); solaris_memory_free(b);
    }
}
solaris_dns_lookup_t solaris_dns_binding_lookup(solaris_dns_binding_t *b)
{ return (solaris_dns_lookup_t){b, solaris_dns_lookup_start, solaris_dns_lookup_cancel}; }
