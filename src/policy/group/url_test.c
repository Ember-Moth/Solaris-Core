#include "policy/group/health_config.h"

typedef struct url_test_options {
    solaris_group_options_t base;
    uint64_t tolerance_ns;
} url_test_options_t;

static solaris_status_t compile(const solaris_config_view_t *view, solaris_budget_t *budget,
                                solaris_group_options_t **out, const solaris_config_sink_t *diag)
{
    *out = NULL;
    url_test_options_t parsed = {0};
    const char *const fields[] = {"url", "interval", "timeout", "tolerance"};
    solaris_status_t rc = solaris_config_check_fields(view, fields, sizeof(fields) / sizeof(*fields), diag);
    rc = solaris_config_first(rc, solaris_group_health_compile(view, budget, &parsed.base, diag));
    uint64_t tolerance;
    rc = solaris_config_first(rc, solaris_config_uint(view, "tolerance", 50, 0, 60000, &tolerance, diag));
    parsed.tolerance_ns = tolerance * UINT64_C(1000000);
    if (rc == SOLARIS_OK) {
        url_test_options_t *options = solaris_memory_allocate(budget, sizeof(parsed));
        if (!options)
            return SOLARIS_ENOMEM;
        *options = parsed;
        *out = &options->base;
    }
    return rc;
}
static size_t choose(const solaris_group_options_t *config, const solaris_group_input_t *input)
{
    const url_test_options_t *options = (const url_test_options_t *)config;
    size_t current = input->current < input->count ? input->current : 0;
    if (!input->health)
        return current;
    size_t best = SIZE_MAX, unknown = SIZE_MAX;
    for (size_t i = 0; i < input->count; ++i) {
        if (input->health[i].state == SOLARIS_HEALTH_UNKNOWN && unknown == SIZE_MAX)
            unknown = i;
        if (input->health[i].state == SOLARIS_HEALTH_PASS &&
            (best == SIZE_MAX || input->health[i].latency_ns < input->health[best].latency_ns))
            best = i;
    }
    if (best == SIZE_MAX)
        return unknown != SIZE_MAX && input->health[current].state == SOLARIS_HEALTH_FAIL ? unknown : current;
    uint64_t latency = input->health[current].latency_ns, fastest = input->health[best].latency_ns;
    if (input->health[current].state == SOLARIS_HEALTH_PASS &&
        (latency <= fastest || latency - fastest <= options->tolerance_ns))
        return current;
    return best;
}
static void free_config(solaris_group_options_t *config) { solaris_memory_free(config); }
const solaris_group_module_t solaris_group_url_test = {"url-test", SOLARIS_GROUP_HEALTH, compile, choose, free_config};
