#include "contracts/policy/rule.h"
#include <string.h>

typedef struct { const solaris_rule_module_t *module; void *state; } ruleset_item_t;
typedef struct { ruleset_item_t *items; size_t count, capacity; } ruleset_residual_t;
typedef struct {
    const solaris_config_sink_t *parent;
    const char *resource;
    uint32_t line, column;
    int reported;
} res_diag_t;

static void res_report(void *ctx, uint32_t line, uint32_t column, const char *field,
                       solaris_status_t status, const char *message)
{
    res_diag_t *d = ctx; (void)field; d->reported = 1;
    solaris_config_report(d->parent, line ? line : d->line, line ? column : d->column, d->resource, status, message);
}
static int is_hspace(char c) { return c == ' ' || c == '\t'; }
static void trim_span(const char **p, size_t *n, uint32_t *col)
{
    while (*n && is_hspace(**p)) { ++*p; --*n; if (col) ++*col; }
    while (*n && is_hspace((*p)[*n - 1u])) --*n;
}
static int valid_utf8(const char *s, size_t n, size_t *bad_at)
{
    for (size_t i = 0; i < n;) {
        unsigned ch = (unsigned char)s[i];
        if (ch < 128u) {
            if ((ch < 32u && ch != '\t') || ch == 127u) { *bad_at = i; return 0; }
            ++i; continue;
        }
        size_t cnt = ch >= 0xc2u && ch <= 0xdfu ? 2u : ch >= 0xe0u && ch <= 0xefu ? 3u :
                     ch >= 0xf0u && ch <= 0xf4u ? 4u : 0u;
        unsigned cp = cnt ? ch & ((1u << (7u - (unsigned)cnt)) - 1u) : 0u;
        int ok = cnt && cnt <= n - i;
        for (size_t j = 1u; ok && j < cnt; ++j) {
            unsigned b = (unsigned char)s[i + j];
            ok = (b & 0xc0u) == 0x80u; cp = (cp << 6u) | (b & 63u);
        }
        ok = ok && cp >= (cnt == 2u ? 0x80u : cnt == 3u ? 0x800u : 0x10000u) &&
             cp <= 0x10ffffu && !(cp >= 0xd800u && cp <= 0xdfffu) && cp != 0xfeffu;
        if (!ok) { *bad_at = i; return 0; }
        i += cnt;
    }
    return 1;
}
static void ruleset_free(void *residual)
{
    ruleset_residual_t *set = residual;
    if (!set) return;
    for (size_t i = 0; i < set->count; ++i)
        if (set->items[i].module->free) set->items[i].module->free(set->items[i].state);
    solaris_memory_free(set->items); solaris_memory_free(set);
}
static int ruleset_match(const void *residual, const solaris_rule_flow_t *flow)
{
    const ruleset_residual_t *set = residual;
    for (size_t i = 0; i < set->count; ++i) {
        if ((set->items[i].module->needs & SOLARIS_RULE_NEED_DST_IP) && !flow->destination_ip_valid) continue;
        if (set->items[i].module->match(set->items[i].state, flow)) return 1;
    }
    return 0;
}
static solaris_status_t append_item(solaris_budget_t *budget, ruleset_residual_t **setp,
                                    const solaris_rule_module_t *mod, void *state)
{
    if (!*setp) {
        if (!(*setp = solaris_memory_allocate(budget, sizeof(**setp)))) return SOLARIS_ENOMEM;
        memset(*setp, 0, sizeof(**setp));
    }
    ruleset_residual_t *set = *setp;
    if (set->count == set->capacity) {
        size_t cap = set->capacity ? set->capacity * 2u : 8u;
        if (cap > SIZE_MAX / sizeof(*set->items)) return SOLARIS_EOVERFLOW;
        ruleset_item_t *next = solaris_memory_allocate(budget, cap * sizeof(*next));
        if (!next) return SOLARIS_ENOMEM;
        if (set->items && set->count) memcpy(next, set->items, set->count * sizeof(*next));
        solaris_memory_free(set->items); set->items = next; set->capacity = cap;
    }
    set->items[set->count++] = (ruleset_item_t){mod, state};
    return SOLARIS_OK;
}
static solaris_status_t compile_line(solaris_rule_builder_t *b, const char *res_name, const char *line,
                                     size_t len, uint32_t line_no, uint32_t col,
                                     ruleset_residual_t **setp, const solaris_config_sink_t *diag)
{
    const char *c1 = memchr(line, ',', len);
    if (!c1) return solaris_config_report(diag, line_no, col, res_name, SOLARIS_EINVAL, "invalid rule-set line syntax");
    const char *kind = line, *rest = c1 + 1;
    size_t kind_len = (size_t)(c1 - line), rest_len = len - kind_len - 1u;
    uint32_t kind_col = col, val_col = col + (uint32_t)kind_len + 1u, nr_col = val_col;
    trim_span(&kind, &kind_len, &kind_col);
    const char *c2 = memchr(rest, ',', rest_len), *val = rest;
    size_t val_len = c2 ? (size_t)(c2 - rest) : rest_len;
    int line_nr = 0;
    if (c2) {
        const char *m = c2 + 1; size_t mlen = rest_len - val_len - 1u; nr_col = val_col + (uint32_t)val_len + 1u;
        if (memchr(m, ',', mlen)) return solaris_config_report(diag, line_no, nr_col, res_name, SOLARIS_EINVAL, "invalid rule-set field count");
        trim_span(&m, &mlen, &nr_col);
        if (mlen != 10u || memcmp(m, "no-resolve", 10u))
            return solaris_config_report(diag, line_no, nr_col, res_name, SOLARIS_EINVAL, "invalid rule-set modifier");
        line_nr = 1;
    }
    trim_span(&val, &val_len, &val_col);
    if (!kind_len) return solaris_config_report(diag, line_no, kind_col, res_name, SOLARIS_EINVAL, "empty rule kind");
    if (kind_len == 5u && !memcmp(kind, "FINAL", 5u))
        return solaris_config_report(diag, line_no, kind_col, res_name, SOLARIS_EINVAL, "FINAL is not allowed in a rule-set");
    const solaris_rule_module_t *mod = solaris_rule_module_find(kind, kind_len);
    if (!mod) return solaris_config_report(diag, line_no, kind_col, res_name, SOLARIS_ENOTSUP, "unknown or disabled rule kind");
    if (line_nr && !(mod->needs & SOLARIS_RULE_NEED_DST_IP))
        return solaris_config_report(diag, line_no, nr_col, res_name, SOLARIS_EINVAL, "no-resolve requires a destination-IP rule");
    char stack_buf[512], *val_buf = stack_buf;
    if (val_len >= sizeof(stack_buf) && !(val_buf = solaris_memory_allocate(solaris_rule_builder_budget(b), val_len + 1u)))
        return solaris_config_report(diag, line_no, val_col, res_name, SOLARIS_ENOMEM, "configuration memory budget exhausted");
    if (val_len) memcpy(val_buf, val, val_len);
    val_buf[val_len] = '\0';
    res_diag_t rd = {diag, res_name, line_no, val_col, 0};
    solaris_config_sink_t sub_diag = {&rd, res_report};
    void *sub = NULL;
    solaris_status_t rc = solaris_rule_builder_compile_subrule(b, mod, val_buf, line_nr, &sub, &sub_diag);
    if (val_buf != stack_buf) solaris_memory_free(val_buf);
    if (rc != SOLARIS_OK) {
        if (sub && mod->free) mod->free(sub);
        if (!rd.reported) solaris_config_report(diag, line_no, val_col, res_name, rc, "invalid rule-set entry");
        return rc;
    }
    if (sub && (rc = append_item(solaris_rule_builder_budget(b), setp, mod, sub)) != SOLARIS_OK) {
        if (mod->free) mod->free(sub);
        return solaris_config_report(diag, line_no, val_col, res_name, rc, "configuration memory budget exhausted");
    }
    return SOLARIS_OK;
}
static solaris_status_t ruleset_compile(const char *value, solaris_rule_builder_t *b,
                                        void **residual, const solaris_config_sink_t *diag)
{
    *residual = NULL;
    if (solaris_rule_builder_in_subrule(b))
        return solaris_config_report(diag, 0, 0, NULL, SOLARIS_EINVAL, "nested RULE-SET is not allowed");
    size_t name_len = strlen(value); trim_span(&value, &name_len, NULL);
    if (!name_len || name_len > 127u)
        return solaris_config_report(diag, 0, 0, NULL, SOLARIS_EINVAL, "invalid rule-set resource name");
    char name[128]; memcpy(name, value, name_len); name[name_len] = '\0';
    const solaris_rule_resource_t *res = solaris_rule_builder_resource(b, name);
    if (!res) return solaris_config_report(diag, 0, 0, NULL, SOLARIS_EINVAL, "unknown rule-set resource");
    size_t res_limit = 0; uint32_t line_limit = 0, entry_limit = 0, line_no = 1u, entries = 0u;
    solaris_rule_builder_limits(b, &res_limit, &line_limit, &entry_limit);
    if (res->length > res_limit)
        return solaris_config_report(diag, 1u, 1u, res->name, SOLARIS_EOVERFLOW, "rule-set resource limit exceeded");
    const char *p = (const char *)res->data; size_t rem = res->length;
    if (rem >= 3u && !memcmp(p, "\xef\xbb\xbf", 3u)) { p += 3u; rem -= 3u; }
    ruleset_residual_t *set = NULL; solaris_status_t status = SOLARIS_OK;
    while (rem) {
        const char *lf = memchr(p, '\n', rem); size_t raw = lf ? (size_t)(lf - p) : rem, n = raw, bad = 0;
        if (n && p[n - 1u] == '\r' && lf) --n;
        if (n > line_limit) { status = solaris_config_first(status, solaris_config_report(diag, line_no, 1u, res->name, SOLARIS_EOVERFLOW, "rule-set line limit exceeded")); break; }
        if (!valid_utf8(p, n, &bad)) { status = solaris_config_first(status, solaris_config_report(diag, line_no, (uint32_t)bad + 1u, res->name, SOLARIS_EINVAL, "invalid UTF-8 or control byte in rule-set")); break; }
        const char *s = p; uint32_t col = 1u; trim_span(&s, &n, &col);
        if (n >= 2u && s[0] == '#' && s[1] == '!') { status = solaris_config_first(status, solaris_config_report(diag, line_no, col, res->name, SOLARIS_ENOTSUP, "directives are not supported in rule-set")); break; }
        for (size_t i = 0; i < n; ++i)
            if ((i == 0 || is_hspace(s[i - 1u])) && (s[i] == '#' || s[i] == ';' || (s[i] == '/' && i + 1u < n && s[i + 1u] == '/'))) { n = i; break; }
        trim_span(&s, &n, &col);
        if (n) {
            if (++entries > entry_limit) { status = solaris_config_first(status, solaris_config_report(diag, line_no, col, res->name, SOLARIS_EOVERFLOW, "rule-set entry limit exceeded")); break; }
            solaris_status_t rc = compile_line(b, res->name, s, n, line_no, col, &set, diag);
            status = solaris_config_first(status, rc);
            if (rc == SOLARIS_ENOMEM || rc == SOLARIS_EOVERFLOW) break;
        }
        size_t step = raw + (lf ? 1u : 0u); p += step; rem -= step; ++line_no;
    }
    if (status != SOLARIS_OK) { ruleset_free(set); return status; }
    *residual = set; return SOLARIS_OK;
}

const solaris_rule_module_t solaris_rule_set_module = {
    .name = "RULE-SET",
    .needs = SOLARIS_RULE_NEED_DOMAIN | SOLARIS_RULE_NEED_DST_IP | SOLARIS_RULE_NEED_SRC_IP | SOLARIS_RULE_NEED_PORT,
    .compile = ruleset_compile, .match = ruleset_match, .free = ruleset_free
};
