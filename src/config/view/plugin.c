#include "contracts/io/plugin.h"
#include <string.h>

static int owns(const char *name, const char *const *fields, size_t count)
{
    for (size_t i = 0; name && i < count; ++i)
        if (!strcmp(name, fields[i])) return 1;
    return 0;
}

solaris_status_t solaris_stream_plugin_compile(const solaris_config_view_t *view,
    const char *const *fields, size_t count, solaris_budget_t *budget,
    solaris_stream_plugin_config_t *out, const solaris_config_sink_t *sink)
{
    *out = (solaris_stream_plugin_config_t){0};
    if (!view || view->kind != SOLARIS_CONFIG_MAP || !view->value.map.fields)
        return solaris_config_check_fields(view, fields, count, sink);
    size_t total = view->value.map.count, local = 0u;
    const solaris_stream_plugin_module_t *plugin = NULL;
    solaris_status_t rc = SOLARIS_OK;
    for (size_t i = 0; i < total; ++i) {
        const solaris_config_field_t *field = &view->value.map.fields[i];
        if (!field->name || !*field->name || owns(field->name, fields, count)) { ++local; continue; }
        const solaris_stream_plugin_module_t *match = solaris_stream_plugin_find(field->name);
        if (!match)
            rc = solaris_config_first(rc, solaris_config_report(sink, field->line, field->column,
                "unknown-field", SOLARIS_ENOTSUP, "unknown outbound field or stream plugin not enabled in this build"));
        else if (plugin && plugin != match)
            rc = solaris_config_first(rc, solaris_config_report(sink, field->line, field->column,
                NULL, SOLARIS_ENOTSUP, "only one stream plugin is supported per outbound"));
        else plugin = match;
    }
    if (rc != SOLARIS_OK) return rc;
    if (!plugin) return solaris_config_check_fields(view, fields, count, sink);
    if (total > SIZE_MAX / sizeof(solaris_config_field_t)) return SOLARIS_EOVERFLOW;
    solaris_config_field_t *split = solaris_memory_allocate(budget, total * sizeof(*split));
    if (!split) return SOLARIS_ENOMEM;
    size_t base = 0u, next = local;
    for (size_t i = 0; i < total; ++i) {
        const solaris_config_field_t *field = &view->value.map.fields[i];
        split[!field->name || !*field->name || owns(field->name, fields, count) ? base++ : next++] = *field;
    }
    solaris_config_view_t base_view = *view, plugin_view = *view;
    base_view.value.map.fields = split; base_view.value.map.count = local;
    plugin_view.value.map.fields = split + local; plugin_view.value.map.count = total - local;
    rc = solaris_config_check_fields(&base_view, fields, count, sink);
    out->module = plugin;
    rc = solaris_config_first(rc, plugin->compile(&plugin_view, sink, budget, &out->payload));
    solaris_memory_free(split);
    return rc;
}
