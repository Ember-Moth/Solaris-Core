#include "policy/route/internal.h"
#include <string.h>

#define FNV_OFFSET UINT64_C(14695981039346656037)
#define FNV_PRIME  UINT64_C(1099511628211)
#define SUFFIX_MIX UINT64_C(0x9e3779b97f4a7c15)

struct solaris_rule_builder {
    solaris_budget_t *budget;
    solaris_route_table_t *table;
    const solaris_rule_resource_t *resources;
    size_t resource_count, resource_limit_bytes;
    uint32_t line_limit_bytes, entry_limit;
    uint32_t current_rule;
    int current_no_resolve, current_resolves, current_sub_dst_ip, used_subrule, in_subrule;
};

static uint64_t fold_bytes(uint64_t h, const void *data, size_t n)
{
    const uint8_t *p = data;
    for (size_t i = 0; i < n; ++i) { h ^= p[i]; h *= FNV_PRIME; }
    return h;
}
static uint64_t fold_u64(uint64_t h, uint64_t v) { return fold_bytes(h, &v, sizeof(v)); }
/* size_t parameters keep GCC -Wtype-limits quiet when a 32-bit count meets a constant bound. */
static int size_overflows(size_t count, size_t elem) { return elem && count > SIZE_MAX / elem; }
static void *grow_array(solaris_budget_t *budget, void *old, size_t *cap, size_t elem, size_t need, size_t init)
{
    if (need <= *cap) return old;
    size_t next_cap = *cap ? *cap : init;
    while (next_cap < need) {
        if (next_cap > SIZE_MAX / 2u) return NULL;
        next_cap *= 2u;
    }
    if (next_cap > SIZE_MAX / elem) return NULL;
    void *next = solaris_memory_allocate(budget, next_cap * elem);
    if (!next) return NULL;
    if (old && *cap) memcpy(next, old, *cap * elem);
    solaris_memory_free(old);
    *cap = next_cap;
    return next;
}
static uint32_t pick_rule(uint32_t first_plus1, uint32_t dup_head, const solaris_rule_dup_t *dups,
                          uint32_t floor, uint32_t limit)
{
    if (!first_plus1) return limit;
    uint32_t first = first_plus1 - 1u;
    if (first >= floor) return first < limit ? first : limit;
    uint32_t best = limit;
    for (uint32_t id = dup_head; id; id = dups[id - 1u].next) {
        uint32_t r = dups[id - 1u].rule;
        if (r < floor) break;
        if (r < best) best = r;
    }
    return best;
}
static solaris_status_t dup_record(solaris_budget_t *budget, uint32_t *first_plus1, uint32_t *dup_head,
                                   solaris_rule_dup_t **dups, size_t *dup_count, size_t *dup_cap, uint32_t rule)
{
    if (!*first_plus1) { *first_plus1 = rule + 1u; return SOLARIS_OK; }
    uint32_t last = *dup_head ? (*dups)[*dup_head - 1u].rule : (*first_plus1 - 1u);
    if (rule == last) return SOLARIS_OK;
    if (*dup_count >= UINT32_MAX - 1u) return SOLARIS_EOVERFLOW;
    solaris_rule_dup_t *next = grow_array(budget, *dups, dup_cap, sizeof(*next), *dup_count + 1u, 16u);
    if (!next) return SOLARIS_ENOMEM;
    *dups = next;
    uint32_t id = (uint32_t)(*dup_count)++;
    (*dups)[id] = (solaris_rule_dup_t){.rule = rule, .next = *dup_head};
    *dup_head = id + 1u;
    return SOLARIS_OK;
}
/* ---------- open-addressing domain table (exact + suffix, load <= 0.75) ---------- */
static uint64_t domain_hash(const char *text, size_t len)
{
    uint64_t h = FNV_OFFSET;
    for (size_t i = len; i-- > 0;) h = (h ^ (unsigned char)text[i]) * FNV_PRIME;
    return h;
}
static solaris_status_t domain_rehash(solaris_budget_t *budget, solaris_domain_index_t *d, uint32_t cap)
{
    if (size_overflows(cap, sizeof(*d->slots))) return SOLARIS_EOVERFLOW;
    solaris_domain_slot_t *next = solaris_memory_allocate(budget, (size_t)cap * sizeof(*next));
    if (!next) return SOLARIS_ENOMEM;
    memset(next, 0, (size_t)cap * sizeof(*next));
    uint32_t mask = cap - 1u;
    for (uint32_t i = 0; i < d->capacity; ++i) {
        if (!d->slots[i].rule_plus1) continue;
        uint32_t pos = (uint32_t)d->slots[i].hash & mask;
        while (next[pos].rule_plus1) pos = (pos + 1u) & mask;
        next[pos] = d->slots[i];
    }
    solaris_memory_free(d->slots);
    d->slots = next; d->capacity = cap; d->mask = mask;
    return SOLARIS_OK;
}
static solaris_status_t domain_insert(solaris_budget_t *budget, solaris_domain_index_t *d,
                                      const char *text, size_t len, uint8_t suffix, uint32_t rule)
{
    if (!d->slots) {
        solaris_status_t rc = domain_rehash(budget, d, 16u);
        if (rc != SOLARIS_OK) return rc;
    } else if ((uint64_t)(d->count + 1u) * 4u > (uint64_t)d->capacity * 3u) {
        if (d->capacity >= (1u << 30)) return SOLARIS_EOVERFLOW;
        solaris_status_t rc = domain_rehash(budget, d, d->capacity * 2u);
        if (rc != SOLARIS_OK) return rc;
    }
    uint64_t h = domain_hash(text, len) ^ (suffix ? SUFFIX_MIX : 0u);
    uint32_t pos = (uint32_t)h & d->mask;
    for (;;) {
        solaris_domain_slot_t *s = &d->slots[pos];
        if (!s->rule_plus1) {
            if (len > UINT32_MAX - d->str_len) return SOLARIS_EOVERFLOW;
            char *buf = grow_array(budget, d->strings, &d->str_cap, 1u, d->str_len + len, 256u);
            if (!buf) return SOLARIS_ENOMEM;
            d->strings = buf;
            uint32_t offset = (uint32_t)d->str_len;
            memcpy(d->strings + offset, text, len);
            d->str_len += len;
            *s = (solaris_domain_slot_t){.hash = h, .offset = offset, .rule_plus1 = rule + 1u,
                                         .dup = 0u, .length = (uint16_t)len, .suffix = suffix};
            ++d->count;
            return SOLARIS_OK;
        }
        if (s->hash == h && s->suffix == suffix && s->length == len &&
            !memcmp(d->strings + s->offset, text, len))
            return dup_record(budget, &s->rule_plus1, &s->dup, &d->dups, &d->dup_count, &d->dup_cap, rule);
        pos = (pos + 1u) & d->mask;
    }
}
static uint32_t domain_probe(const solaris_domain_index_t *d, const char *key, size_t len,
                             uint8_t suffix, uint64_t hash, uint32_t floor, uint32_t limit)
{
    if (suffix) hash ^= SUFFIX_MIX;
    uint32_t pos = (uint32_t)hash & d->mask;
    for (;;) {
        const solaris_domain_slot_t *s = &d->slots[pos];
        if (!s->rule_plus1) return limit;
        if (s->hash == hash && s->suffix == suffix && s->length == len &&
            !memcmp(d->strings + s->offset, key, len))
            return pick_rule(s->rule_plus1, s->dup, d->dups, floor, limit);
        pos = (pos + 1u) & d->mask;
    }
}
uint32_t solaris_route_domain_lookup(const solaris_route_table_t *table, const char *domain,
                                     uint32_t floor, uint32_t limit)
{
    const solaris_domain_index_t *d = &table->domains;
    if (!d->slots || !domain || !domain[0]) return limit;
    size_t len = strlen(domain);
    uint32_t best = limit;
    uint64_t h = FNV_OFFSET;
    for (size_t i = len; i-- > 0;) {
        h = (h ^ (unsigned char)domain[i]) * FNV_PRIME;
        if (i == 0 || domain[i - 1u] == '.') {
            best = domain_probe(d, domain + i, len - i, 1u, h, floor, best);
            if (i == 0) best = domain_probe(d, domain, len, 0u, h, floor, best);
            if (best == floor) return best;
        }
    }
    return best;
}
/* ---------- flat-array bitwise prefix trie (IPv4 root=0, IPv6 root=1) ---------- */
static solaris_status_t cidr_insert(solaris_budget_t *budget, solaris_cidr_trie_t *t,
                                    const solaris_address_t *prefix, uint32_t bits, uint32_t rule)
{
    if (!t->nodes) {
        solaris_cidr_node_t *init = grow_array(budget, t->nodes, &t->capacity, sizeof(*init), 64u, 64u);
        if (!init) return SOLARIS_ENOMEM;
        t->nodes = init;
        memset(t->nodes, 0, 2u * sizeof(*t->nodes));
        t->count = 2u;
    }
    uint32_t cur = prefix->family == SOLARIS_ADDRESS_IPV4 ? 0u : 1u;
    for (uint32_t bit = 0; bit < bits; ++bit) {
        uint8_t b = (prefix->ip[bit >> 3] >> (7u - (bit & 7u))) & 1u;
        uint32_t child = t->nodes[cur].next[b];
        if (!child) {
            if (t->count >= UINT32_MAX - 1u) return SOLARIS_EOVERFLOW;
            solaris_cidr_node_t *next = grow_array(budget, t->nodes, &t->capacity, sizeof(*next), t->count + 1u, 64u);
            if (!next) return SOLARIS_ENOMEM;
            t->nodes = next;
            uint32_t idx = (uint32_t)t->count++;
            memset(&t->nodes[idx], 0, sizeof(t->nodes[idx]));
            child = idx + 1u;
            t->nodes[cur].next[b] = child;
        }
        cur = child - 1u;
    }
    return dup_record(budget, &t->nodes[cur].rule_plus1, &t->nodes[cur].dup,
                      &t->dups, &t->dup_count, &t->dup_cap, rule);
}
uint32_t solaris_route_cidr_lookup(const solaris_cidr_trie_t *t, const solaris_address_t *address,
                                   uint32_t floor, uint32_t limit)
{
    if (!t->nodes || (address->family != SOLARIS_ADDRESS_IPV4 && address->family != SOLARIS_ADDRESS_IPV6))
        return limit;
    uint32_t cur = address->family == SOLARIS_ADDRESS_IPV4 ? 0u : 1u;
    uint32_t bits = address->family == SOLARIS_ADDRESS_IPV4 ? 32u : 128u;
    uint32_t best = pick_rule(t->nodes[cur].rule_plus1, t->nodes[cur].dup, t->dups, floor, limit);
    for (uint32_t bit = 0; bit < bits && best > floor; ++bit) {
        uint8_t b = (address->ip[bit >> 3] >> (7u - (bit & 7u))) & 1u;
        uint32_t child = t->nodes[cur].next[b];
        if (!child) break;
        cur = child - 1u;
        best = pick_rule(t->nodes[cur].rule_plus1, t->nodes[cur].dup, t->dups, floor, best);
    }
    return best;
}
/* ---------- sorted residual list with pruning & resolve scan ---------- */
uint32_t solaris_route_residual_lookup(const solaris_route_table_t *table, const solaris_rule_flow_t *flow,
                                       uint32_t floor, uint32_t limit, int allow_dst_ip, uint32_t dst_min)
{
    size_t lo = 0, hi = table->residual_count;
    while (lo < hi) {
        size_t mid = lo + (hi - lo) / 2u;
        if (table->residuals[mid].rule_index < floor) lo = mid + 1u;
        else hi = mid;
    }
    for (size_t i = lo; i < table->residual_count; ++i) {
        const solaris_rule_residual_t *r = &table->residuals[i];
        if (r->rule_index >= limit) break;
        if (r->needs_dst_ip && (!allow_dst_ip || r->rule_index < dst_min)) continue;
        if (r->module->match(r->state, flow)) return r->rule_index;
    }
    return limit;
}
uint32_t solaris_route_next_resolve(const solaris_route_table_t *table, uint32_t floor, uint32_t limit)
{
    if (floor <= table->earliest_resolve)
        return table->earliest_resolve < limit ? table->earliest_resolve : limit;
    size_t end = limit < table->rule_count ? limit : table->rule_count;
    for (size_t i = floor; i < end; ++i)
        if (table->rules[i].flags & SOLARIS_RULE_SLOT_RESOLVES) return (uint32_t)i;
    return limit;
}
/* ---------- builder API & table lifecycle ---------- */
solaris_status_t solaris_rule_builder_create(const solaris_route_builder_options_t *options,
                                             solaris_rule_builder_t **out)
{
    if (!out) return SOLARIS_EINVAL;
    *out = NULL;
    if (!options || !options->budget) return SOLARIS_EINVAL;
    solaris_rule_builder_t *b = solaris_memory_allocate(options->budget, sizeof(*b));
    if (!b) return SOLARIS_ENOMEM;
    memset(b, 0, sizeof(*b));
    b->table = solaris_memory_allocate(options->budget, sizeof(*b->table));
    if (!b->table) { solaris_memory_free(b); return SOLARIS_ENOMEM; }
    memset(b->table, 0, sizeof(*b->table));
    b->budget = options->budget;
    b->resources = options->resources;
    b->resource_count = options->resource_count;
    b->resource_limit_bytes = options->resource_limit_bytes ? options->resource_limit_bytes : 4194304u;
    b->line_limit_bytes = options->line_limit_bytes ? options->line_limit_bytes : 65536u;
    b->entry_limit = options->entry_limit ? options->entry_limit : 16384u;
    b->table->earliest_resolve = UINT32_MAX;
    b->table->final_index = UINT32_MAX;
    b->table->fingerprint = FNV_OFFSET;
    *out = b;
    return SOLARIS_OK;
}
solaris_budget_t *solaris_rule_builder_budget(const solaris_rule_builder_t *b) { return b ? b->budget : NULL; }
int solaris_rule_builder_in_subrule(const solaris_rule_builder_t *b) { return b ? b->in_subrule : 0; }
const solaris_rule_resource_t *solaris_rule_builder_resource(const solaris_rule_builder_t *b, const char *name)
{
    if (!b || !name || !b->resources) return NULL;
    for (size_t i = 0; i < b->resource_count; ++i)
        if (b->resources[i].name && !strcmp(b->resources[i].name, name)) return &b->resources[i];
    return NULL;
}
void solaris_rule_builder_limits(const solaris_rule_builder_t *b, size_t *res, uint32_t *line, uint32_t *entries)
{
    if (!b) return;
    if (res) *res = b->resource_limit_bytes;
    if (line) *line = b->line_limit_bytes;
    if (entries) *entries = b->entry_limit;
}
solaris_status_t solaris_rule_emit_domain(solaris_rule_builder_t *b, const char *text, uint32_t kind)
{
    if (!b || !text || (kind != SOLARIS_DOMAIN_EXACT && kind != SOLARIS_DOMAIN_SUFFIX)) return SOLARIS_EINVAL;
    size_t len = strlen(text);
    if (!len || len > 255u) return SOLARIS_EINVAL;
    solaris_status_t rc = domain_insert(b->budget, &b->table->domains, text, len,
                                        kind == SOLARIS_DOMAIN_SUFFIX ? 1u : 0u, b->current_rule);
    if (rc == SOLARIS_OK) {
        b->table->fingerprint = fold_u64(b->table->fingerprint, kind);
        b->table->fingerprint = fold_bytes(b->table->fingerprint, text, len);
    }
    return rc;
}
solaris_status_t solaris_rule_emit_cidr(solaris_rule_builder_t *b, uint32_t direction,
                                        const solaris_address_t *prefix, uint32_t prefix_length)
{
    if (!b || !prefix || (direction != SOLARIS_RULE_CIDR_DST && direction != SOLARIS_RULE_CIDR_SRC))
        return SOLARIS_EINVAL;
    uint32_t max_bits = prefix->family == SOLARIS_ADDRESS_IPV4 ? 32u :
                        prefix->family == SOLARIS_ADDRESS_IPV6 ? 128u : 0u;
    if (!max_bits || prefix_length > max_bits) return SOLARIS_EINVAL;
    solaris_cidr_trie_t *trie = direction == SOLARIS_RULE_CIDR_DST ? &b->table->dst_cidr : &b->table->src_cidr;
    solaris_status_t rc = cidr_insert(b->budget, trie, prefix, prefix_length, b->current_rule);
    if (rc == SOLARIS_OK) {
        if (direction == SOLARIS_RULE_CIDR_DST && !b->current_no_resolve) b->current_resolves = 1;
        b->table->fingerprint = fold_u64(b->table->fingerprint, ((uint64_t)direction << 16) | prefix_length);
        b->table->fingerprint = fold_bytes(b->table->fingerprint, prefix->ip, max_bits / 8u);
    }
    return rc;
}
solaris_status_t solaris_rule_builder_compile_subrule(solaris_rule_builder_t *b,
                                                      const solaris_rule_module_t *mod, const char *value,
                                                      int line_no_resolve, void **residual,
                                                      const solaris_config_sink_t *diag)
{
    if (!b || !mod || !residual) return SOLARIS_EINVAL;
    *residual = NULL;
    int saved_sub = b->in_subrule, saved_nr = b->current_no_resolve;
    b->in_subrule = 1;
    b->used_subrule = 1;
    b->current_no_resolve = saved_nr || line_no_resolve;
    solaris_status_t rc = mod->compile(value ? value : "", b, residual, diag);
    if (rc == SOLARIS_OK && *residual && (mod->needs & SOLARIS_RULE_NEED_DST_IP)) {
        b->current_sub_dst_ip = 1;
        if (!b->current_no_resolve) b->current_resolves = 1;
    }
    if (rc == SOLARIS_OK) {
        b->table->fingerprint = fold_bytes(b->table->fingerprint, mod->name, strlen(mod->name));
        if (value) b->table->fingerprint = fold_bytes(b->table->fingerprint, value, strlen(value));
        b->table->fingerprint = fold_u64(b->table->fingerprint, (uint64_t)b->current_no_resolve);
    }
    b->in_subrule = saved_sub;
    b->current_no_resolve = saved_nr;
    return rc;
}
static solaris_status_t append_slot(solaris_rule_builder_t *b, uint64_t target_id, uint32_t flags)
{
    solaris_route_table_t *t = b->table;
    if (t->rule_count >= UINT32_MAX - 1u) return SOLARIS_EOVERFLOW;
    solaris_route_rule_slot_t *next = grow_array(b->budget, t->rules, &t->rule_cap, sizeof(*next), t->rule_count + 1u, 16u);
    if (!next) return SOLARIS_ENOMEM;
    t->rules = next;
    uint32_t idx = (uint32_t)t->rule_count++;
    t->rules[idx] = (solaris_route_rule_slot_t){.target_id = target_id, .flags = flags};
    if ((flags & SOLARIS_RULE_SLOT_RESOLVES) && t->earliest_resolve == UINT32_MAX) t->earliest_resolve = idx;
    if ((flags & SOLARIS_RULE_SLOT_FINAL) && t->final_index == UINT32_MAX) t->final_index = idx;
    t->fingerprint = fold_u64(t->fingerprint, target_id ^ ((uint64_t)flags << 56));
    return SOLARIS_OK;
}
solaris_status_t solaris_rule_builder_add(solaris_rule_builder_t *b, const char *kind, const char *value,
                                          int no_resolve, uint64_t target_id, const solaris_config_sink_t *diag)
{
    if (!b || !kind || !target_id || (no_resolve != 0 && no_resolve != 1))
        return solaris_config_report(diag, 0, 0, NULL, SOLARIS_EINVAL, "invalid route rule arguments");
    if (b->table->rule_count >= UINT32_MAX - 1u)
        return solaris_config_report(diag, 0, 0, NULL, SOLARIS_EOVERFLOW, "route rule limit exceeded");
    const solaris_rule_module_t *mod = solaris_rule_module_find(kind, strlen(kind));
    if (!mod)
        return solaris_config_report(diag, 0, 0, NULL, SOLARIS_ENOTSUP, "unknown or disabled rule kind");
    if (no_resolve && !(mod->needs & SOLARIS_RULE_NEED_DST_IP))
        return solaris_config_report(diag, 0, 0, NULL, SOLARIS_EINVAL, "no-resolve requires a destination-IP rule");
    b->current_rule = (uint32_t)b->table->rule_count;
    b->current_no_resolve = no_resolve;
    b->current_resolves = 0;
    b->current_sub_dst_ip = 0;
    b->used_subrule = 0;
    void *residual = NULL;
    solaris_status_t rc = mod->compile(value ? value : "", b, &residual, diag);
    if (rc != SOLARIS_OK) {
        if (residual && mod->free) mod->free(residual);
        return rc;
    }
    int needs_dst_ip = residual != NULL && (b->used_subrule ? b->current_sub_dst_ip : ((mod->needs & SOLARIS_RULE_NEED_DST_IP) != 0));
    if (needs_dst_ip && !no_resolve) b->current_resolves = 1;
    if (residual) {
        solaris_rule_residual_t *next = grow_array(b->budget, b->table->residuals, &b->table->residual_cap,
                                                   sizeof(*next), b->table->residual_count + 1u, 8u);
        if (!next) {
            if (mod->free) mod->free(residual);
            return solaris_config_report(diag, 0, 0, NULL, SOLARIS_ENOMEM, "configuration memory budget exhausted");
        }
        b->table->residuals = next;
    }
    uint32_t flags = b->current_resolves ? SOLARIS_RULE_SLOT_RESOLVES : 0u;
    rc = append_slot(b, target_id, flags);
    if (rc != SOLARIS_OK) {
        if (residual && mod->free) mod->free(residual);
        return solaris_config_report(diag, 0, 0, NULL, rc, "configuration memory budget exhausted");
    }
    if (residual)
        b->table->residuals[b->table->residual_count++] = (solaris_rule_residual_t){
            .module = mod, .state = residual, .rule_index = b->current_rule, .needs_dst_ip = (uint32_t)needs_dst_ip};
    b->table->fingerprint = fold_bytes(b->table->fingerprint, mod->name, strlen(mod->name));
    if (value) b->table->fingerprint = fold_bytes(b->table->fingerprint, value, strlen(value));
    b->table->fingerprint = fold_u64(b->table->fingerprint, (uint64_t)no_resolve);
    return SOLARIS_OK;
}
solaris_status_t solaris_rule_builder_add_final(solaris_rule_builder_t *b, uint64_t target_id)
{
    if (!b || !target_id) return SOLARIS_EINVAL;
    return append_slot(b, target_id, SOLARIS_RULE_SLOT_FINAL);
}
solaris_status_t solaris_rule_builder_finish(solaris_rule_builder_t **builder, solaris_route_table_t **out)
{
    if (!out) return SOLARIS_EINVAL;
    *out = NULL;
    if (!builder || !*builder) return SOLARIS_EINVAL;
    solaris_rule_builder_t *b = *builder;
    *builder = NULL;
    solaris_route_table_t *t = b->table;
    b->table = NULL;
    if (t->earliest_resolve == UINT32_MAX) t->earliest_resolve = (uint32_t)t->rule_count;
    if (t->final_index == UINT32_MAX) t->final_index = (uint32_t)t->rule_count;
    solaris_memory_free(b);
    *out = t;
    return SOLARIS_OK;
}
void solaris_rule_builder_destroy(solaris_rule_builder_t *b)
{
    if (!b) return;
    solaris_route_table_destroy(b->table);
    solaris_memory_free(b);
}
void solaris_route_table_destroy(solaris_route_table_t *t)
{
    if (!t) return;
    for (size_t i = 0; i < t->residual_count; ++i)
        if (t->residuals[i].module && t->residuals[i].module->free)
            t->residuals[i].module->free(t->residuals[i].state);
    solaris_memory_free(t->residuals);
    solaris_memory_free(t->domains.slots);
    solaris_memory_free(t->domains.strings);
    solaris_memory_free(t->domains.dups);
    solaris_memory_free(t->dst_cidr.nodes);
    solaris_memory_free(t->dst_cidr.dups);
    solaris_memory_free(t->src_cidr.nodes);
    solaris_memory_free(t->src_cidr.dups);
    solaris_memory_free(t->rules);
    solaris_memory_free(t);
}
size_t solaris_route_table_rule_count(const solaris_route_table_t *t) { return t ? t->rule_count : 0u; }
uint64_t solaris_route_table_rule_target(const solaris_route_table_t *t, size_t i)
{ return t && i < t->rule_count ? t->rules[i].target_id : 0u; }
uint64_t solaris_route_table_fingerprint(const solaris_route_table_t *t) { return t ? t->fingerprint : 0u; }
