#include "runtime/config/manager_internal.h"
#include "api/common/error.h"
#include <stdlib.h>

/* One memory trim: engine-wide caches on the control owner, then one pass on
 * each I/O owner of the active configuration, between that owner's other
 * work. The leased bundle keeps every owner's worker allocated until its pass
 * has run; the last pass to finish completes the operation. */
typedef struct trim_request trim_request_t;
typedef struct trim_owner {
    trim_request_t *request;
    solaris_config_owner_t *owner;
    solaris_deferred_t node;
} trim_owner_t;
struct trim_request {
    solaris_runtime_operation_t *operation;
    solaris_memory_trim_callback_t callback;
    void *context;
    solaris_memory_level_t level;
    solaris_snapshot_ref_t active;
    atomic_size_t pending;
    atomic_uint_fast64_t entries, connections;
    size_t owner_count;
    trim_owner_t owners[];
};

static void trim_finish(trim_request_t *request)
{
    /* Drop the lease first: dispose may run as soon as completion is posted. */
    solaris_snapshot_ref_release(&request->active);
    solaris_runtime_operation_complete(request->operation, SOLARIS_OK, 0);
}
static void trim_done_one(trim_request_t *request)
{
    if (atomic_fetch_sub_explicit(&request->pending, 1, memory_order_acq_rel) == 1)
        trim_finish(request);
}
static void trim_owner(void *context)
{
    trim_owner_t *slot = context;
    trim_request_t *request = slot->request;
    solaris_config_owner_t *owner = slot->owner;
    solaris_trim_counts_t counts = {0};
    /* The liveness test of owner_action: a forced stop may have retired it. */
    if (owner->initialized && !owner->scope.cancelled && !owner->scope.finishing && owner->worker)
        counts.connections += solaris_config_worker_trim(owner->worker, request->level);
    /* Engine services outlive bundles and check their own state. */
    const solaris_engine_service_t *service;
    for (size_t i = 0; (service = solaris_engine_service_at(i)); ++i)
        if (service->trim)
            service->trim(owner->bundle->manager, owner->owner, request->level, &counts);
    atomic_fetch_add_explicit(&request->entries, counts.entries, memory_order_relaxed);
    atomic_fetch_add_explicit(&request->connections, counts.connections, memory_order_relaxed);
    trim_done_one(request);
}
static solaris_status_t trim_start(void *context, solaris_engine_t *engine, solaris_runtime_operation_t *operation)
{
    trim_request_t *request = context;
    request->operation = operation;
    if (solaris_runtime_operation_cancelled(operation))
        return SOLARIS_ECANCELLED;
    atomic_fetch_add_explicit(&request->entries, solaris_runtime_trim_sessions(engine, request->level),
                              memory_order_relaxed);
    solaris_config_manager_t *manager = solaris_config_manager_find(engine);
    solaris_config_bundle_t *bundle = NULL;
    if (manager && solaris_publication_acquire(manager->publication, &request->active) == SOLARIS_OK)
        bundle = request->active.context;
    size_t count = bundle ? bundle->owner_count : 0;
    if (count > request->owner_count)
        count = request->owner_count;
    /* One extra count for this start, so no pass completes the operation
     * before every pass has been posted. */
    atomic_store_explicit(&request->pending, count + 1, memory_order_relaxed);
    for (size_t i = 0; i < count; ++i) {
        trim_owner_t *slot = &request->owners[i];
        slot->request = request;
        slot->owner = &bundle->owners[i];
        slot->node = (solaris_deferred_t){.run = trim_owner, .context = slot};
        if (solaris_executor_defer(slot->owner->owner, &slot->node) != SOLARIS_OK)
            trim_done_one(request); /* Closing owner: nothing left to trim there. */
    }
    trim_done_one(request);
    return SOLARIS_OK;
}
static void trim_complete(void *context, solaris_status_t status, uint64_t revision)
{
    trim_request_t *request = context;
    (void)revision;
    if (!request->callback)
        return;
    solaris_error_t error;
    (void)solaris_error_set(&error, status, 0, NULL);
    const solaris_memory_trim_result_t result = {
        .level = request->level,
        .cache_entries = atomic_load_explicit(&request->entries, memory_order_relaxed),
        .idle_connections = atomic_load_explicit(&request->connections, memory_order_relaxed)};
    request->callback(request->context, status, status == SOLARIS_OK ? &result : NULL,
                      status == SOLARIS_OK ? NULL : &error);
}
static void trim_dispose(void *context)
{
    trim_request_t *request = context;
    solaris_snapshot_ref_release(&request->active);
    free(request);
}

solaris_status_t solaris_config_trim_memory(solaris_engine_t *engine, solaris_memory_level_t level,
                                            solaris_memory_trim_callback_t callback, void *context,
                                            uint64_t *operation_id, solaris_error_t *error)
{
    if (operation_id)
        *operation_id = 0;
    if (!engine || !operation_id || (level != SOLARIS_MEMORY_MODERATE && level != SOLARIS_MEMORY_CRITICAL))
        return solaris_error_set(error, SOLARIS_EINVAL, 0, NULL);
    size_t workers = solaris_runtime_worker_count(engine);
    size_t size = sizeof(trim_request_t) + workers * sizeof(trim_owner_t);
    /* Not from the I/O quota: memory pressure may have exhausted it. */
    trim_request_t *request = calloc(1, size);
    if (!request)
        return solaris_error_set(error, SOLARIS_ENOMEM, 0, NULL);
    request->callback = callback;
    request->context = context;
    request->level = level;
    request->owner_count = workers;
    atomic_init(&request->pending, 0);
    atomic_init(&request->entries, 0);
    atomic_init(&request->connections, 0);
    const solaris_runtime_request_t descriptor = {.operation = SOLARIS_OPERATION_TRIM_MEMORY,
                                                  .context = request,
                                                  .start = trim_start,
                                                  .complete = trim_complete,
                                                  .dispose = trim_dispose};
    solaris_status_t rc = solaris_runtime_request_submit(engine, &descriptor, operation_id, error);
    if (rc != SOLARIS_OK)
        trim_dispose(request);
    return rc;
}
