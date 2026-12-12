#ifndef SOLARIS_CONFIG_SERVICE_H
#define SOLARIS_CONFIG_SERVICE_H
#include <solaris/error.h>
#include <stddef.h>
#include <stdint.h>

typedef struct solaris_config_manager solaris_config_manager_t;
typedef struct solaris_config_bundle solaris_config_bundle_t;
typedef struct solaris_config_request solaris_config_request_t;

typedef enum solaris_service_prepare {
    SOLARIS_SERVICE_PREPARE_WORK,   /* Background; no owner state or bundle. */
    SOLARIS_SERVICE_PREPARE_BUNDLE, /* Control owner; private candidate. */
    SOLARIS_SERVICE_PREPARE_OWNERS,     /* Control owner; final gate before posting owners. */
    SOLARIS_SERVICE_PREPARE_OWNER_ZERO /* Worker 0, before opening listeners. */
} solaris_service_prepare_t;
typedef enum solaris_service_commit {
    SOLARIS_SERVICE_BEFORE_PUBLISH, /* Under the fence; modify only the candidate. */
    SOLARIS_SERVICE_PUBLISHED,      /* Under the fence, after successful publication. */
    SOLARIS_SERVICE_ACTIVATE        /* After the fence; may start I/O and cancel old work. */
} solaris_service_commit_t;
typedef enum solaris_service_stop {
    SOLARIS_SERVICE_STOP,
    SOLARIS_SERVICE_CLOSE,
    SOLARIS_SERVICE_DRAINED, /* Poll only; manager mutex held. */
    SOLARIS_SERVICE_DESTROY
} solaris_service_stop_t;
typedef enum solaris_service_release {
    SOLARIS_SERVICE_DETACH_BUNDLE, /* Under policy_mutex after observing the final bundle reference. */
    SOLARIS_SERVICE_RELEASE_BUNDLE,
    SOLARIS_SERVICE_RELEASE_REQUEST,
    SOLARIS_SERVICE_RELEASE_OWNER_ZERO /* Worker 0 scope has drained. */
} solaris_service_release_t;

struct solaris_executor;
/* What one memory trim released on one owner. */
typedef struct solaris_trim_counts {
    size_t entries, connections;
} solaris_trim_counts_t;

/* Optional control-owner services using the existing config transaction.
 * One final prepare gate may set bundle->prepare_pending and resume owners
 * asynchronously on the control owner. Other phases run synchronously on
 * the calling thread. Only DRAINED uses the stop hook's return value. */
typedef struct solaris_engine_service {
    const char *name;
    solaris_status_t (*prepare)(solaris_service_prepare_t phase, solaris_config_request_t *request,
                                solaris_config_bundle_t *bundle);
    void (*commit)(solaris_service_commit_t phase, solaris_config_request_t *request);
    int (*stop)(solaris_service_stop_t phase, solaris_config_manager_t *manager);
    void (*release)(solaris_service_release_t phase, solaris_config_request_t *request,
                    solaris_config_bundle_t *bundle);
    /* Memory pressure (level is SOLARIS_MEMORY_*). Runs on each I/O owner of
     * the active configuration, between that owner's other work, so it may
     * touch the service's state confined to that owner. It must leave
     * in-flight work intact and adds what it released to counts. */
    void (*trim)(solaris_config_manager_t *manager, struct solaris_executor *owner, uint32_t level,
                 solaris_trim_counts_t *counts);
} solaris_engine_service_t;
const solaris_engine_service_t *solaris_engine_service_at(size_t index);
#endif
