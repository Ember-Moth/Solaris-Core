#include "policy/group/health_config.h"

static solaris_status_t compile(const solaris_config_view_t *view, solaris_budget_t *budget,
                                solaris_group_options_t **out, const solaris_config_sink_t *diag)
{
    *out = NULL;
    solaris_group_options_t parsed = {0};
    const char *const fields[] = {"url", "interval", "timeout"};
    solaris_status_t rc = solaris_config_check_fields(view, fields, sizeof(fields) / sizeof(*fields), diag);
    rc = solaris_config_first(rc, solaris_group_health_compile(view, budget, &parsed, diag));
    if (rc == SOLARIS_OK) {
        *out = solaris_memory_allocate(budget, sizeof(parsed));
        if (!*out)
            return SOLARIS_ENOMEM;
        **out = parsed;
    }
    return rc;
}
static size_t choose(const solaris_group_options_t *config, const solaris_group_input_t *input)
{
    (void)config;
    if (input->health)
        for (size_t i = 0; i < input->count; ++i)
            if (input->health[i].state != SOLARIS_HEALTH_FAIL)
                return i;
    return 0;
}
static void free_config(solaris_group_options_t *config) { solaris_memory_free(config); }
const solaris_group_module_t solaris_group_fallback = {"fallback", SOLARIS_GROUP_HEALTH, compile, choose, free_config};
