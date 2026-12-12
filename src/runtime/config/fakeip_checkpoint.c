#include "runtime/config/manager_internal.h"
#include "api/common/error.h"
#include "api/engine/fakeip.h"

typedef struct export_request {
    solaris_fakeip_export_callback_t callback;
    void *context;
    uint64_t seal_id;
    solaris_fakeip_store_t *store;
    solaris_fakeip_checkpoint_t *output;
    solaris_error_t error;
} export_request_t;

static solaris_status_t commit_seal(void *context, uint64_t *revision)
{
    export_request_t *request = context;
    solaris_fakeip_commit_seal(request->store, request->seal_id);
    *revision = 0;
    return SOLARIS_OK;
}

static solaris_status_t start_export(void *context, solaris_engine_t *engine, solaris_runtime_operation_t *operation)
{
    export_request_t *request = context;
    solaris_engine_info_t state;
    solaris_status_t rc = solaris_runtime_info(engine, &state, &request->error);
    if (rc != SOLARIS_OK) return rc;
    if (state.state == SOLARIS_ENGINE_IDLE)
        return solaris_error_set(&request->error, SOLARIS_ECLOSED, 0, "no committed Fake-IP pool");
    if (state.state != SOLARIS_ENGINE_STOPPED)
        return solaris_error_set(&request->error, SOLARIS_EBUSY, 0, "stop the engine before exporting Fake-IP state");
    solaris_config_manager_t *manager = solaris_config_manager_find(engine);
    if (!manager || !atomic_load_explicit(&manager->fakeip_published, memory_order_acquire))
        return solaris_error_set(&request->error, SOLARIS_ECLOSED, 0, "no committed Fake-IP pool");
    /* FIFO control commands serialize this bounded memory operation with
     * restart/destroy. STOPPED guarantees all pool users and pins drained. */
    solaris_fakeip_checkpoint_t *checkpoint = solaris_memory_allocate(manager->budget, sizeof(*checkpoint));
    if (!checkpoint) return SOLARIS_ENOMEM;
    *checkpoint = (solaris_fakeip_checkpoint_t){0};
    request->output = checkpoint;
    request->store = manager->fakeip_store;
    rc = solaris_fakeip_seal(request->store, request->seal_id, &checkpoint->bytes, &checkpoint->manifest);
    if (rc != SOLARIS_OK)
        return solaris_error_set(&request->error, rc, 0, rc == SOLARIS_EACCESS ?
            "Fake-IP seal ID must exceed the previous seal" : "Fake-IP pool could not be sealed");
    return solaris_runtime_operation_finish(operation, commit_seal, request);
}

static void export_done(void *context, solaris_status_t status, uint64_t revision)
{
    export_request_t *request = context;
    (void)revision;
    if (request->error.code != status) solaris_error_set(&request->error, status, 0, NULL);
    if (!request->callback) return; /* dispose releases an unclaimed checkpoint */
    /* Hand over only a successful checkpoint; dispose releases a failed one. */
    solaris_fakeip_checkpoint_t *checkpoint = status == SOLARIS_OK ? request->output : NULL;
    if (checkpoint) request->output = NULL;
    request->callback(request->context, status, checkpoint, status == SOLARIS_OK ? NULL : &request->error);
}

static void dispose_export(void *context)
{
    export_request_t *request = context;
    solaris_fakeip_checkpoint_release(request->output);
    solaris_memory_free(request);
}

solaris_status_t solaris_config_fakeip_export(solaris_engine_t *engine, uint64_t seal_id,
    solaris_fakeip_export_callback_t callback, void *context, uint64_t *operation_id, solaris_error_t *error)
{
    export_request_t *request = solaris_memory_allocate(solaris_runtime_budget(engine), sizeof(*request));
    if (!request) return solaris_error_set(error, SOLARIS_ENOMEM, 0, NULL);
    *request = (export_request_t){.callback = callback, .context = context, .seal_id = seal_id};
    const solaris_runtime_request_t descriptor = {.operation = SOLARIS_OPERATION_FAKEIP_EXPORT, .context = request,
        .start = start_export, .complete = export_done, .dispose = dispose_export};
    solaris_status_t rc = solaris_runtime_request_submit(engine, &descriptor, operation_id, error);
    if (rc != SOLARIS_OK) dispose_export(request);
    return rc;
}
