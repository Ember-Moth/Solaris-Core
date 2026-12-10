#include "support/policy/naive.h"
#include "contracts/dns/lookup.h"
#include "core/domain/domain.h"
#include <stdlib.h>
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
    unsigned v = 0;
    for (size_t i = 0; i < length; ++i) {
        if (text[i] < '0' || text[i] > '9') return 0;
        unsigned d = (unsigned)(text[i] - '0');
        if (v > (limit - d) / 10u) return 0;
        v = v * 10u + d;
    }
    *out = v; return 1;
}
static int is_numeric(const solaris_address_t *a)
{ return a->family == SOLARIS_ADDRESS_IPV4 || a->family == SOLARIS_ADDRESS_IPV6; }
static solaris_address_t unmap_addr(const solaris_address_t *a)
{
    solaris_address_t r = *a;
    static const uint8_t pfx[12] = {0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 255, 255};
    if (r.family == SOLARIS_ADDRESS_IPV6 && !memcmp(r.ip, pfx, sizeof(pfx))) {
        uint8_t ip[4]; memcpy(ip, r.ip + 12, 4u);
        memset(r.ip, 0, sizeof(r.ip)); memcpy(r.ip, ip, 4u);
        r.family = SOLARIS_ADDRESS_IPV4; r.scope_id = 0;
    }
    return r;
}
static solaris_status_t compile_matcher(const char *kind, const char *value, int no_resolve,
                                        solaris_naive_matcher_t *out)
{
    memset(out, 0, sizeof(*out));
    static const char *const names[] = {
        "DOMAIN", "DOMAIN-SUFFIX", "DOMAIN-KEYWORD", "IP-CIDR", "IP-CIDR6",
        "SRC-IP-CIDR", "SRC-PORT", "DST-PORT", "NETWORK"
    };
    for (size_t i = 0; i < sizeof(names) / sizeof(*names); ++i)
        if (!strcmp(kind, names[i])) { out->kind = (uint32_t)i + 1u; break; }
    if (!out->kind) return SOLARIS_ENOTSUP;
    int dst_ip = out->kind == SOLARIS_NAIVE_IP_CIDR || out->kind == SOLARIS_NAIVE_IP_CIDR6;
    if (no_resolve && !dst_ip) return SOLARIS_EINVAL;
    out->no_resolve = (uint32_t)no_resolve;
    if (!value) value = "";
    size_t len = strlen(value); trim(&value, &len);
    if (out->kind <= SOLARIS_NAIVE_DOMAIN_KEYWORD) {
        uint32_t dk = out->kind - SOLARIS_NAIVE_DOMAIN + SOLARIS_DOMAIN_EXACT;
        return solaris_domain_normalize(dk, value, len, out->domain);
    }
    if (out->kind <= SOLARIS_NAIVE_SRC_IP_CIDR) {
        const char *slash = memchr(value, '/', len);
        if (!slash || slash == value || (size_t)(slash - value) >= sizeof(out->address.host))
            return SOLARIS_EINVAL;
        char host[256]; size_t hlen = (size_t)(slash - value);
        memcpy(host, value, hlen); host[hlen] = '\0';
        if (solaris_address_parse(host, 0, &out->address) != SOLARIS_OK || !is_numeric(&out->address) ||
            (out->kind == SOLARIS_NAIVE_IP_CIDR && out->address.family != SOLARIS_ADDRESS_IPV4) ||
            (out->kind == SOLARIS_NAIVE_IP_CIDR6 && out->address.family != SOLARIS_ADDRESS_IPV6))
            return SOLARIS_EINVAL;
        unsigned pfx = 0, bits = out->address.family == SOLARIS_ADDRESS_IPV4 ? 32u : 128u;
        if (!parse_uint(slash + 1, len - hlen - 1u, bits, &pfx)) return SOLARIS_EINVAL;
        out->prefix_length = pfx;
        for (unsigned i = 0; i < bits / 8u; ++i) {
            unsigned off = i * 8u;
            if (off >= pfx) out->address.ip[i] = 0;
            else if (off + 8u > pfx) out->address.ip[i] &= (uint8_t)(255u << (8u - (pfx - off)));
        }
        return SOLARIS_OK;
    }
    if (out->kind == SOLARIS_NAIVE_SRC_PORT || out->kind == SOLARIS_NAIVE_DST_PORT) {
        const char *dash = memchr(value, '-', len); unsigned a = 0, b = 0;
        size_t alen = dash ? (size_t)(dash - value) : len;
        if (!parse_uint(value, alen, 65535u, &a)) return SOLARIS_EINVAL;
        b = a;
        if (dash && !parse_uint(dash + 1, len - alen - 1u, 65535u, &b)) return SOLARIS_EINVAL;
        if (a > b) return SOLARIS_EINVAL;
        out->port_first = (uint16_t)a; out->port_last = (uint16_t)b;
        return SOLARIS_OK;
    }
    if (len == 3u && (!memcmp(value, "tcp", 3u) || !memcmp(value, "TCP", 3u))) { out->network = SOLARIS_NETWORK_TCP; return SOLARIS_OK; }
    if (len == 3u && (!memcmp(value, "udp", 3u) || !memcmp(value, "UDP", 3u))) { out->network = SOLARIS_NETWORK_UDP; return SOLARIS_OK; }
    return SOLARIS_EINVAL;
}
static solaris_status_t push_matcher(solaris_naive_rule_t *r, const solaris_naive_matcher_t *m)
{
    if (r->matcher_count == r->matcher_cap) {
        size_t cap = r->matcher_cap ? r->matcher_cap * 2u : 4u;
        solaris_naive_matcher_t *next = realloc(r->matchers, cap * sizeof(*next));
        if (!next) return SOLARIS_ENOMEM;
        r->matchers = next; r->matcher_cap = cap;
    }
    r->matchers[r->matcher_count++] = *m;
    return SOLARIS_OK;
}
static solaris_naive_rule_t *alloc_rule(solaris_naive_table_t *t)
{
    if (t->rule_count == t->rule_cap) {
        size_t cap = t->rule_cap ? t->rule_cap * 2u : 16u;
        solaris_naive_rule_t *next = realloc(t->rules, cap * sizeof(*next));
        if (!next) return NULL;
        t->rules = next; t->rule_cap = cap;
    }
    solaris_naive_rule_t *r = &t->rules[t->rule_count++];
    memset(r, 0, sizeof(*r));
    return r;
}
void solaris_naive_table_init(solaris_naive_table_t *t) { memset(t, 0, sizeof(*t)); }
void solaris_naive_table_free(solaris_naive_table_t *t)
{
    if (!t) return;
    for (size_t i = 0; i < t->rule_count; ++i) free(t->rules[i].matchers);
    free(t->rules);
    memset(t, 0, sizeof(*t));
}
solaris_status_t solaris_naive_table_add(solaris_naive_table_t *t, const char *kind, const char *value,
                                         int no_resolve, uint64_t target_id,
                                         const solaris_rule_resource_t *resources, size_t resource_count)
{
    if (!strcmp(kind, "RULE-SET")) {
        const char *name = value ? value : ""; size_t nlen = strlen(name); trim(&name, &nlen);
        const solaris_rule_resource_t *res = NULL;
        for (size_t i = 0; i < resource_count; ++i)
            if (strlen(resources[i].name) == nlen && !memcmp(resources[i].name, name, nlen)) { res = &resources[i]; break; }
        if (!res) return SOLARIS_EINVAL;
        solaris_naive_rule_t *r = alloc_rule(t);
        if (!r) return SOLARIS_ENOMEM;
        r->target_id = target_id; r->no_resolve = no_resolve;
        const char *p = (const char *)res->data; size_t rem = res->length;
        if (rem >= 3u && !memcmp(p, "\xef\xbb\xbf", 3u)) { p += 3u; rem -= 3u; }
        while (rem) {
            const char *lf = memchr(p, '\n', rem); size_t raw = lf ? (size_t)(lf - p) : rem, n = raw;
            if (n && p[n - 1u] == '\r' && lf) --n;
            const char *s = p; trim(&s, &n);
            for (size_t i = 0; i < n; ++i)
                if ((i == 0 || s[i - 1u] == ' ' || s[i - 1u] == '\t') &&
                    (s[i] == '#' || s[i] == ';' || (s[i] == '/' && i + 1u < n && s[i + 1u] == '/'))) { n = i; break; }
            trim(&s, &n);
            if (n) {
                const char *c1 = memchr(s, ',', n);
                if (!c1) return SOLARIS_EINVAL;
                const char *k = s, *rest = c1 + 1;
                size_t klen = (size_t)(c1 - s), rlen = n - klen - 1u;
                trim(&k, &klen);
                const char *c2 = memchr(rest, ',', rlen), *v = rest;
                size_t vlen = c2 ? (size_t)(c2 - rest) : rlen;
                int lnr = 0;
                if (c2) {
                    const char *m = c2 + 1; size_t mlen = rlen - vlen - 1u; trim(&m, &mlen);
                    if (mlen != 10u || memcmp(m, "no-resolve", 10u)) return SOLARIS_EINVAL;
                    lnr = 1;
                }
                trim(&v, &vlen);
                if (klen >= 64u || vlen >= 512u) return SOLARIS_EINVAL;
                char kb[64], vb[512];
                memcpy(kb, k, klen); kb[klen] = '\0';
                memcpy(vb, v, vlen); vb[vlen] = '\0';
                solaris_naive_matcher_t mat;
                solaris_status_t rc = compile_matcher(kb, vb, lnr, &mat);
                if (rc != SOLARIS_OK) return rc;
                rc = push_matcher(r, &mat);
                if (rc != SOLARIS_OK) return rc;
            }
            size_t step = raw + (lf ? 1u : 0u); p += step; rem -= step;
        }
        return SOLARIS_OK;
    }
    solaris_naive_matcher_t mat;
    solaris_status_t rc = compile_matcher(kind, value, no_resolve, &mat);
    if (rc != SOLARIS_OK) return rc;
    solaris_naive_rule_t *r = alloc_rule(t);
    if (!r) return SOLARIS_ENOMEM;
    r->target_id = target_id; r->no_resolve = no_resolve;
    return push_matcher(r, &mat);
}
solaris_status_t solaris_naive_table_add_final(solaris_naive_table_t *t, uint64_t target_id)
{
    solaris_naive_rule_t *r = alloc_rule(t);
    if (!r) return SOLARIS_ENOMEM;
    r->target_id = target_id; r->is_final = 1;
    return SOLARIS_OK;
}
/* Original linear cidr_match + matches() logic moved directly from legacy job.c. */
static int naive_cidr_match(const solaris_naive_matcher_t *m, const solaris_address_t *address)
{
    solaris_address_t normalized = unmap_addr(address);
    if (normalized.family != m->address.family) return 0;
    unsigned bytes = m->prefix_length / 8u, bits = m->prefix_length % 8u;
    if (bytes && memcmp(normalized.ip, m->address.ip, bytes)) return 0;
    return !bits || !((normalized.ip[bytes] ^ m->address.ip[bytes]) & (255u << (8u - bits)));
}
static int naive_matcher_matches(const solaris_naive_matcher_t *m, const char *domain,
                                 const solaris_flow_metadata_t *meta)
{
    switch (m->kind) {
    case SOLARIS_NAIVE_DOMAIN: case SOLARIS_NAIVE_DOMAIN_SUFFIX: case SOLARIS_NAIVE_DOMAIN_KEYWORD:
        return solaris_domain_match(m->kind - SOLARIS_NAIVE_DOMAIN + SOLARIS_DOMAIN_EXACT, m->domain, domain);
    case SOLARIS_NAIVE_IP_CIDR: case SOLARIS_NAIVE_IP_CIDR6:
        if (is_numeric(&meta->destination)) return naive_cidr_match(m, &meta->destination);
        return meta->resolved_valid && naive_cidr_match(m, &meta->resolved);
    case SOLARIS_NAIVE_SRC_IP_CIDR:
        return is_numeric(&meta->source) && naive_cidr_match(m, &meta->source);
    case SOLARIS_NAIVE_SRC_PORT:
        return meta->source.port >= m->port_first && meta->source.port <= m->port_last;
    case SOLARIS_NAIVE_DST_PORT:
        return meta->destination.port >= m->port_first && meta->destination.port <= m->port_last;
    case SOLARIS_NAIVE_NETWORK:
        return meta->network == m->network;
    default: return 0;
    }
}
static solaris_status_t try_acquire(const solaris_naive_env_t *env, const solaris_flow_metadata_t *meta,
                                    uint64_t target, uint64_t rule_index, int is_final,
                                    solaris_naive_decision_t *out, int *skip_udp)
{
    uint64_t node = 0; uint32_t caps = 0;
    solaris_status_t rc = env->acquire(env->context, target, &node, &caps);
    if (rc != SOLARIS_OK) { out->status = rc; return rc; }
    uint32_t req = meta->network == SOLARIS_NETWORK_TCP ? SOLARIS_OUTBOUND_STREAM : SOLARIS_OUTBOUND_DATAGRAM;
    if (!(caps & req)) {
        if (!is_final && skip_udp && req == SOLARIS_OUTBOUND_DATAGRAM) { *skip_udp = 1; return SOLARIS_ENOTSUP; }
        out->status = SOLARIS_ENOTSUP; return SOLARIS_ENOTSUP;
    }
    out->status = SOLARIS_OK; out->node_id = node; out->rule_index = rule_index;
    out->dial_target = meta->destination;
    if ((caps & SOLARIS_OUTBOUND_LOCAL_RESOLUTION) && meta->resolved_valid &&
        meta->destination.family == SOLARIS_ADDRESS_DOMAIN)
        out->dial_target = meta->resolved;
    return SOLARIS_OK;
}
solaris_naive_decision_t solaris_naive_route(const solaris_naive_table_t *table,
                                             const solaris_flow_metadata_t *input,
                                             solaris_mode_t mode, uint64_t direct_target,
                                             uint64_t global_target, const solaris_naive_env_t *env)
{
    solaris_naive_decision_t out = {.status = SOLARIS_OK, .rule_index = UINT64_MAX};
    solaris_flow_metadata_t meta = *input;
    char domain[256] = {0};
    if (meta.destination.family == SOLARIS_ADDRESS_DOMAIN) {
        if (solaris_domain_normalize(SOLARIS_DOMAIN_EXACT, meta.destination.host,
                                     strlen(meta.destination.host), domain) != SOLARIS_OK) {
            out.status = SOLARIS_EINVAL; return out;
        }
    }
    if (meta.resolved_valid) {
        meta.resolved = unmap_addr(&meta.resolved);
        meta.resolved.port = meta.destination.port;
    }
    if (mode != SOLARIS_MODE_RULE) {
        (void)try_acquire(env, &meta, mode == SOLARIS_MODE_DIRECT ? direct_target : global_target,
                          UINT64_MAX, 1, &out, NULL);
        return out;
    }
    int attempted = meta.resolved_valid || is_numeric(&meta.destination);
    for (size_t i = 0; table && i < table->rule_count; ++i) {
        const solaris_naive_rule_t *r = &table->rules[i];
        int matched = 0;
        if (r->is_final) {
            matched = 1;
        } else {
            int needs_dns = 0;
            for (size_t j = 0; j < r->matcher_count; ++j) {
                const solaris_naive_matcher_t *m = &r->matchers[j];
                if (naive_matcher_matches(m, domain, &meta)) { matched = 1; break; }
                int dst_ip = m->kind == SOLARIS_NAIVE_IP_CIDR || m->kind == SOLARIS_NAIVE_IP_CIDR6;
                if (dst_ip && !r->no_resolve && !m->no_resolve) needs_dns = 1;
            }
            if (!matched && needs_dns && !attempted && meta.destination.family == SOLARIS_ADDRESS_DOMAIN) {
                attempted = 1;
                out.dns_calls++;
                solaris_address_t answers[SOLARIS_RESOLVER_MAX_ADDRESSES];
                size_t count = SOLARIS_RESOLVER_MAX_ADDRESSES;
                solaris_status_t rrc = env->resolve(env->context, &meta.destination, answers, &count);
                if (solaris_dns_lookup_terminal(rrc)) { out.status = rrc; return out; }
                if (rrc == SOLARIS_OK && count <= SOLARIS_RESOLVER_MAX_ADDRESSES) {
                    for (size_t a = 0; a < count; ++a) if (is_numeric(&answers[a])) {
                        meta.resolved = unmap_addr(&answers[a]);
                        meta.resolved.port = meta.destination.port;
                        meta.resolved_valid = 1; break;
                    }
                }
                if (meta.resolved_valid)
                    for (size_t j = 0; j < r->matcher_count; ++j)
                        if (naive_matcher_matches(&r->matchers[j], domain, &meta)) { matched = 1; break; }
            }
        }
        if (matched) {
            int skip = 0;
            solaris_status_t rc = try_acquire(env, &meta, r->target_id, i, r->is_final, &out, &skip);
            if (rc == SOLARIS_OK || !skip) return out;
        }
    }
    (void)try_acquire(env, &meta, direct_target, UINT64_MAX, 1, &out, NULL);
    return out;
}
