#ifndef SOLARIS_SDK_FAKEIP_INTERNAL_H
#define SOLARIS_SDK_FAKEIP_INTERNAL_H
#include <solaris/config.h>
#include "contracts/io/buffer.h"

struct solaris_fakeip_checkpoint {
    solaris_buffer_t *bytes;
    solaris_fakeip_checkpoint_manifest_t manifest;
};
solaris_status_t solaris_config_fakeip_export(solaris_engine_t *engine, uint64_t seal_id,
    solaris_fakeip_export_callback_t callback, void *context, uint64_t *operation_id, solaris_error_t *error);
#endif
