#include "contracts/policy/group.h"

static solaris_status_t compile(const solaris_config_view_t *view, solaris_budget_t *budget,
                                solaris_group_options_t **out, const solaris_config_sink_t *diag)
{
    (void)budget;
    *out = NULL;
    return solaris_config_check_fields(view, NULL, 0, diag);
}
static size_t choose(const solaris_group_options_t *config, const solaris_group_input_t *input)
{
    (void)config;
    return input->current < input->count ? input->current : 0;
}
const solaris_group_module_t solaris_group_select = {"select", SOLARIS_GROUP_MANUAL, compile, choose, NULL};
