#include "api/engine/fakeip.h"
#include "api/common/error.h"
#include "contracts/dns/module.h"

const void *solaris_fakeip_checkpoint_bytes(const solaris_fakeip_checkpoint_t *checkpoint,
    size_t *length, solaris_fakeip_checkpoint_manifest_t *manifest)
{
    if (length) *length = checkpoint ? solaris_buffer_length(checkpoint->bytes) : 0;
    if (manifest) *manifest = checkpoint ? checkpoint->manifest : (solaris_fakeip_checkpoint_manifest_t){0};
    return checkpoint ? solaris_buffer_data(checkpoint->bytes) : NULL;
}

void solaris_fakeip_checkpoint_release(solaris_fakeip_checkpoint_t *checkpoint)
{
    if (!checkpoint) return;
    solaris_buffer_release(checkpoint->bytes);
    solaris_memory_free(checkpoint);
}

solaris_status_t solaris_engine_export_fakeip_checkpoint(solaris_engine_t *engine, uint64_t seal_id,
    solaris_fakeip_export_callback_t callback, void *context, uint64_t *operation_id, solaris_error_t *error)
{
    if (operation_id) *operation_id = 0;
    if (!engine || !seal_id || !callback || !operation_id) return solaris_error_set(error, SOLARIS_EINVAL, 0, NULL);
    if (!solaris_dns_runtime)
        return solaris_error_set(error, SOLARIS_ENOTSUP, 0, "DNS and Fake-IP are disabled in this build");
    return solaris_dns_runtime->export_checkpoint(engine, seal_id, callback, context, operation_id, error);
}
