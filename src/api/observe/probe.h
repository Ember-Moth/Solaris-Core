#ifndef SOLARIS_SDK_PROBE_INTERNAL_H
#define SOLARIS_SDK_PROBE_INTERNAL_H
#include <solaris/probe.h>

typedef solaris_status_t solaris_probe_submit_t(solaris_engine_t *engine, const solaris_probe_options_t *options,
    solaris_probe_callback_t callback, void *context, uint64_t *operation_id, solaris_error_t *error);
extern solaris_probe_submit_t *const solaris_probe_submit;
#endif
