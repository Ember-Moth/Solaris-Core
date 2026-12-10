#ifndef SOLARIS_CONFIG_HEALTH_H
#define SOLARIS_CONFIG_HEALTH_H
#include "runtime/config/manager.h"
#include "runtime/config/control.h"
#include "observe/probe/http.h"
#include "runtime/operation/request.h"

typedef struct solaris_config_bundle solaris_config_bundle_t;
typedef struct solaris_health_plan solaris_health_plan_t;
typedef struct solaris_health_probe_backend {
    void *context;
    solaris_status_t (*start)(void *context, solaris_executor_t *owner, solaris_dial_plan_t *plan,
                              const solaris_http_probe_options_t *options, solaris_http_probe_fn done,
                              void *user, solaris_http_probe_t **out);
    void (*cancel)(void *context, solaris_http_probe_t *probe);
} solaris_health_probe_backend_t;

typedef struct solaris_health_request {
    struct solaris_health_request *next;
    solaris_health_plan_t *plan;
    solaris_runtime_operation_t *operation;
    solaris_health_check_result_t result;
    solaris_health_check_callback_t callback;
    void *context;
    uint8_t *pending;
    size_t remaining;
    solaris_status_t status;
} solaris_health_request_t;
solaris_status_t solaris_config_health_request(solaris_config_manager_t *manager, solaris_health_request_t *request);
void solaris_config_health_cancel(solaris_health_request_t *request);

/* All service state belongs to the control owner; only probe I/O runs on
 * worker 0. A prepared plan remains dormant until commit succeeds. */
solaris_status_t solaris_config_health_prepare(solaris_config_bundle_t *bundle, solaris_config_t *image);
void solaris_config_health_plan_destroy(solaris_health_plan_t *plan);
/* Reuse compatible measurements at the commit fence without allocating. */
void solaris_config_health_rebase(solaris_config_bundle_t *bundle, const solaris_config_bundle_t *old);
void solaris_config_health_activate(solaris_config_manager_t *manager, solaris_config_bundle_t *bundle);
void solaris_config_health_stop(solaris_config_manager_t *manager, int destroy);
solaris_status_t solaris_config_health_compute(solaris_config_bundle_t *bundle, solaris_control_view_t *next,
                                               solaris_health_snapshot_t **out, int *changed);
#endif
