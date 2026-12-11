#ifndef SOLARIS_DNS_MODULE_H
#define SOLARIS_DNS_MODULE_H
#include "contracts/dns/hosts.h"
#include "contracts/inbound/module.h"
#include "contracts/policy/route.h"

typedef struct solaris_config_manager solaris_config_manager_t;
/* SDK and admission ports of the optional DNS service. */
typedef struct solaris_dns_runtime {
    solaris_status_t (*client_listener)(solaris_scope_t *parent, solaris_inbound_instance_t *instance);
    void (*restore_routes)(solaris_config_manager_t *manager, solaris_route_options_t *route);
    solaris_status_t (*export_checkpoint)(solaris_engine_t *engine, uint64_t seal_id,
        solaris_fakeip_export_callback_t callback, void *context, uint64_t *operation_id, solaris_error_t *error);
    solaris_status_t (*validate_system_hosts)(solaris_budget_t *budget, const solaris_hosts_entry_t *entries,
        size_t count, solaris_error_t *error);
} solaris_dns_runtime_t;
extern const solaris_dns_runtime_t *const solaris_dns_runtime;
#endif
