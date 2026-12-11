#ifndef SOLARIS_CONFIG_HEALTH_H
#define SOLARIS_CONFIG_HEALTH_H
#include "runtime/config/manager.h"
#include "observe/probe/http.h"

typedef struct solaris_health_probe_backend {
    void *context;
    solaris_status_t (*start)(void *context, solaris_executor_t *owner, solaris_dial_plan_t *plan,
                              const solaris_http_probe_options_t *options, solaris_http_probe_fn done,
                              void *user, solaris_http_probe_t **out);
    void (*cancel)(void *context, solaris_http_probe_t *probe);
} solaris_health_probe_backend_t;
/* Internal test injection before the engine starts. */
solaris_status_t solaris_config_health_set_backend(solaris_config_manager_t *manager,
                                                     solaris_health_probe_backend_t backend);
#endif
