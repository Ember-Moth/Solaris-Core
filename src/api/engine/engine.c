#include <solaris/engine.h>
#include "api/common/error.h"
#include "runtime/config/manager.h"
#include "runtime/engine/internal.h"

#include <string.h>

void solaris_engine_options_init(solaris_engine_options_t *options)
{
    if (options != NULL) {
        memset(options, 0, sizeof(*options));
        options->io_workers = 1u;
        options->command_capacity = SOLARIS_DEFAULT_COMMAND_CAPACITY;
        options->io_queue_capacity = SOLARIS_DEFAULT_IO_QUEUE_CAPACITY;
        options->io_resource_limit = SOLARIS_DEFAULT_IO_RESOURCE_LIMIT;
        options->buffer_limit_bytes = SOLARIS_DEFAULT_BUFFER_LIMIT_BYTES;
    }
}

solaris_status_t solaris_engine_create(const solaris_engine_options_t *options,
                                       const solaris_host_t *host,
                                       solaris_engine_t **out_engine,
                                       solaris_error_t *error)
{
    return solaris_runtime_create(options, host, NULL, out_engine, error);
}

solaris_status_t solaris_engine_start(solaris_engine_t *engine,
                                      uint64_t *operation_id,
                                      solaris_error_t *error)
{
    return solaris_runtime_submit(engine, SOLARIS_OPERATION_START,
                                  operation_id, error);
}

solaris_status_t solaris_engine_stop(solaris_engine_t *engine,
                                     uint64_t *operation_id,
                                     solaris_error_t *error)
{
    return solaris_runtime_submit(engine, SOLARIS_OPERATION_STOP,
                                  operation_id, error);
}

solaris_status_t solaris_engine_cancel(solaris_engine_t *engine, uint64_t operation_id, solaris_error_t *error)
{
    return solaris_runtime_cancel(engine, operation_id, error);
}

solaris_status_t solaris_engine_get_info(solaris_engine_t *engine,
                                         solaris_engine_info_t *out,
                                         solaris_error_t *error)
{
    return solaris_runtime_info(engine, out, error);
}

solaris_status_t solaris_engine_flush(solaris_engine_t *engine,
                                      uint64_t timeout_ms,
                                      solaris_error_t *error)
{
    return solaris_runtime_flush(engine, timeout_ms, error);
}

solaris_status_t solaris_engine_destroy(solaris_engine_t *engine,
                                        solaris_error_t *error)
{
    return solaris_runtime_destroy(engine, error);
}

solaris_status_t solaris_engine_trim_memory(solaris_engine_t *engine, solaris_memory_level_t level,
                                            solaris_memory_trim_callback_t callback, void *context,
                                            uint64_t *operation_id, solaris_error_t *error)
{
    return solaris_config_trim_memory(engine, level, callback, context, operation_id, error);
}
