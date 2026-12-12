#include "api/observe/probe.h"
#include "api/common/error.h"
#include <string.h>

void solaris_probe_options_init(solaris_probe_options_t *options)
{
    if (options) {
        memset(options, 0, sizeof(*options));
        options->timeout_ms = 5000;
    }
}

solaris_status_t solaris_engine_probe(solaris_engine_t *engine, const solaris_probe_options_t *options,
                                      solaris_probe_callback_t callback, void *context, uint64_t *operation_id,
                                      solaris_error_t *error)
{
    if (operation_id)
        *operation_id = 0;
    if (!engine || !options || !options->url || !options->target_id || !operation_id ||
        options->timeout_ms > UINT64_MAX / UINT64_C(1000000) ||
        options->trust_length > SOLARIS_TRUST_PEM_MAX_BYTES || (options->trust_length && !options->trust_pem) ||
        (options->trust_flags & ~(uint32_t)SOLARIS_TRUST_PEM_ONLY))
        return solaris_error_set(error, SOLARIS_EINVAL, 0, "invalid probe inputs");
    if (!solaris_probe_submit)
        return solaris_error_set(error, SOLARIS_ENOTSUP, 0, "SDK probe module is disabled in this build");
    return solaris_probe_submit(engine, options, callback, context, operation_id, error);
}
