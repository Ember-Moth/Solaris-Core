#ifndef SOLARIS_GROUP_MODULE_H
#define SOLARIS_GROUP_MODULE_H
#include "contracts/io/address.h"
#include "contracts/io/buffer.h"
#include "contracts/module/config.h"
#include <solaris/control.h>

enum { SOLARIS_GROUP_MANUAL = 1u, SOLARIS_GROUP_HEALTH = 2u, SOLARIS_GROUP_FLOW = 4u };
/* A module can embed this as the first member of a larger compiled record.
 * Health fields are required for HEALTH modules, strategy for FLOW modules. */
typedef struct solaris_group_options {
    const char *strategy;
    uint64_t interval_ms, timeout_ms;
    int tls;
    char url[2049];
} solaris_group_options_t;

typedef struct solaris_group_input {
    const uint64_t *members;
    size_t count, current; /* SIZE_MAX if no selection yet. */
    const solaris_group_health_t *health; /* NULL: all UNKNOWN. */
    const uint8_t *alive; /* FLOW: NULL means all usable. */
    const solaris_address_t *source, *destination;
    uint64_t sequence;
} solaris_group_input_t;

typedef struct solaris_group_module {
    const char *name;
    uint32_t needs;
    solaris_status_t (*compile)(const solaris_config_view_t *view, solaris_budget_t *budget,
                                solaris_group_options_t **out, const solaris_config_sink_t *diag);
    /* Pure; returns a member index. Nonempty input is guaranteed. */
    size_t (*choose)(const solaris_group_options_t *config, const solaris_group_input_t *input);
    void (*free_config)(solaris_group_options_t *config);
} solaris_group_module_t;
const solaris_group_module_t *solaris_group_module_find(const char *name);
/* Optional module supplying the implicit manual GLOBAL group. */
const solaris_group_module_t *solaris_group_module_manual(void);
#endif
