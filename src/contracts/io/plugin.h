#ifndef SOLARIS_STREAM_PLUGIN_H
#define SOLARIS_STREAM_PLUGIN_H

#include "contracts/io/carrier.h"
#include "contracts/module/config.h"

struct solaris_tls_context;

/* name reserves the <name>-... field namespace in a participating outbound.
 * compile sees only those fields (full names) and runs offline. free_config
 * receives NULL or partial results too. requirements uses the outbound
 * SOLARIS_MODULE_REQUIRES_* bits. */
typedef struct solaris_stream_plugin_module {
    const char *name;
    uint32_t requirements;
    solaris_status_t (*compile)(const solaris_config_view_t *view, const solaris_config_sink_t *sink,
        solaris_budget_t *budget, void **out);
    /* Owner-only carrier open. Compiled config, upstream and trust are
     * borrowed for this call; retain/copy anything used asynchronously. */
    solaris_status_t (*open)(const void *config, struct solaris_tls_context *trust,
        const solaris_stream_factory_t *upstream, solaris_executor_t *owner,
        const solaris_dialer_options_t *options, const solaris_address_t *peer,
        const solaris_stream_callbacks_t *callbacks, void *context, solaris_stream_t **out);
    void (*free_config)(void *config);
} solaris_stream_plugin_module_t;

typedef struct solaris_stream_plugin_config {
    const solaris_stream_plugin_module_t *module;
    void *payload;
} solaris_stream_plugin_config_t;

const solaris_stream_plugin_module_t *solaris_stream_plugin_find(const char *field);
/* Validate outbound field names and optionally compile one plugin namespace.
 * The outbound still parses its own fields. On failure the caller releases the
 * partial payload when freeing its own compiled configuration. */
solaris_status_t solaris_stream_plugin_compile(const solaris_config_view_t *view,
    const char *const *fields, size_t count, solaris_budget_t *budget,
    solaris_stream_plugin_config_t *out, const solaris_config_sink_t *sink);

#endif
