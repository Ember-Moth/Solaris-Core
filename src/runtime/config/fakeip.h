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
/* Built-in checkpoint file (fakeip_file.c). read: prepare background work.
 * changed/stop: pool owner, after a new mapping and when the pool stops.
 * idle: control owner with the manager mutex held. destroy: after drain. */
void solaris_config_fakeip_file_read(solaris_config_request_t *request);
void solaris_config_fakeip_file_release(solaris_config_request_t *request);
solaris_status_t solaris_config_fakeip_file_manifest(const solaris_buffer_t *bytes,
                                                     solaris_fakeip_checkpoint_manifest_t *out);
void solaris_config_fakeip_file_log(solaris_config_manager_t *manager, solaris_status_t status, uint64_t operation_id);
void solaris_config_fakeip_file_changed(solaris_config_manager_t *manager);
void solaris_config_fakeip_file_stop(solaris_config_manager_t *manager);
int solaris_config_fakeip_file_idle(solaris_config_manager_t *manager);
void solaris_config_fakeip_file_destroy(solaris_config_manager_t *manager);
/* Memory trim on owner: reclaims mappings past their TTL and quarantine. */
void solaris_config_fakeip_trim(solaris_config_manager_t *manager, solaris_executor_t *owner,
                                solaris_trim_counts_t *counts);
#endif
