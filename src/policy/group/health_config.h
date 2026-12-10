#ifndef SOLARIS_GROUP_HEALTH_CONFIG_H
#define SOLARIS_GROUP_HEALTH_CONFIG_H
#include "contracts/policy/group.h"

/* Shared fields; each module declares its entire accepted field list. */
solaris_status_t solaris_group_health_compile(const solaris_config_view_t *view, solaris_budget_t *budget,
                                              solaris_group_options_t *options, const solaris_config_sink_t *diag);
#endif
