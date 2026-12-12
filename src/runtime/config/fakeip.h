#ifndef SOLARIS_CONFIG_FAKEIP_H
#define SOLARIS_CONFIG_FAKEIP_H
#include "runtime/config/manager_internal.h"

solaris_status_t solaris_config_fakeip_prepare(solaris_config_bundle_t *bundle, solaris_executor_t *owner,
                                               solaris_error_t *error);
void solaris_config_fakeip_publish(solaris_config_bundle_t *bundle);
void solaris_config_fakeip_discard(solaris_config_bundle_t *bundle);
void solaris_config_fakeip_stop_owner(solaris_config_manager_t *manager, solaris_executor_t *owner);
void solaris_config_fakeip_destroy(solaris_config_manager_t *manager);
void solaris_config_fakeip_wire_dns(solaris_config_manager_t *manager, const solaris_config_dns_t *config,
                                    solaris_dns_resolver_view_options_t *options);
void solaris_config_fakeip_wire_route(solaris_config_manager_t *manager, solaris_route_options_t *out);
/* Memory trim on owner: reclaims mappings past their TTL and quarantine. */
void solaris_config_fakeip_trim(solaris_config_manager_t *manager, solaris_executor_t *owner,
                                solaris_trim_counts_t *counts);
#endif
