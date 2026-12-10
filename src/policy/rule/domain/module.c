#include "contracts/policy/rule.h"
#include <string.h>

static int is_space(unsigned char c) { return c == ' ' || c == '\t' || c == '\r' || c == '\n'; }
static void trim(const char **text, size_t *length)
{
    while (*length && is_space((unsigned char)**text)) { ++*text; --*length; }
    while (*length && is_space((unsigned char)(*text)[*length - 1u])) --*length;
}
static solaris_status_t compile_indexed(const char *value, solaris_rule_builder_t *builder,
                                        uint32_t kind, const solaris_config_sink_t *diag)
{
    size_t len = strlen(value);
    trim(&value, &len);
    char normalized[256];
    if (solaris_domain_normalize(kind, value, len, normalized) != SOLARIS_OK)
        return solaris_config_report(diag, 0, 0, NULL, SOLARIS_EINVAL, "invalid ASCII domain matcher");
    solaris_status_t rc = solaris_rule_emit_domain(builder, normalized, kind);
    if (rc != SOLARIS_OK)
        return solaris_config_report(diag, 0, 0, NULL, rc,
            rc == SOLARIS_ENOMEM ? "configuration memory budget exhausted" : "invalid domain rule");
    return SOLARIS_OK;
}
static solaris_status_t exact_compile(const char *value, solaris_rule_builder_t *builder,
                                      void **residual, const solaris_config_sink_t *diag)
{
    *residual = NULL;
    return compile_indexed(value, builder, SOLARIS_DOMAIN_EXACT, diag);
}
static solaris_status_t suffix_compile(const char *value, solaris_rule_builder_t *builder,
                                       void **residual, const solaris_config_sink_t *diag)
{
    *residual = NULL;
    return compile_indexed(value, builder, SOLARIS_DOMAIN_SUFFIX, diag);
}
static solaris_status_t keyword_compile(const char *value, solaris_rule_builder_t *builder,
                                        void **residual, const solaris_config_sink_t *diag)
{
    *residual = NULL;
    size_t len = strlen(value);
    trim(&value, &len);
    char normalized[256];
    if (solaris_domain_normalize(SOLARIS_DOMAIN_KEYWORD, value, len, normalized) != SOLARIS_OK)
        return solaris_config_report(diag, 0, 0, NULL, SOLARIS_EINVAL, "invalid ASCII domain matcher");
    size_t n = strlen(normalized) + 1u;
    char *copy = solaris_memory_allocate(solaris_rule_builder_budget(builder), n);
    if (!copy)
        return solaris_config_report(diag, 0, 0, NULL, SOLARIS_ENOMEM, "configuration memory budget exhausted");
    memcpy(copy, normalized, n);
    *residual = copy;
    return SOLARIS_OK;
}
static int keyword_match(const void *residual, const solaris_rule_flow_t *flow)
{
    return solaris_domain_match(SOLARIS_DOMAIN_KEYWORD, (const char *)residual, flow->domain);
}
static void keyword_free(void *residual) { solaris_memory_free(residual); }

const solaris_rule_module_t solaris_rule_domain_module = {
    .name = "DOMAIN", .needs = SOLARIS_RULE_NEED_DOMAIN,
    .compile = exact_compile, .match = NULL, .free = NULL
};
const solaris_rule_module_t solaris_rule_domain_suffix_module = {
    .name = "DOMAIN-SUFFIX", .needs = SOLARIS_RULE_NEED_DOMAIN,
    .compile = suffix_compile, .match = NULL, .free = NULL
};
const solaris_rule_module_t solaris_rule_domain_keyword_module = {
    .name = "DOMAIN-KEYWORD", .needs = SOLARIS_RULE_NEED_DOMAIN,
    .compile = keyword_compile, .match = keyword_match, .free = keyword_free
};
