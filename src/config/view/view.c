#include "contracts/module/config.h"
#include <string.h>

solaris_status_t solaris_config_report(const solaris_config_sink_t *sink, uint32_t line,
                                       uint32_t column, const char *field,
                                       solaris_status_t status, const char *message)
{
    if (sink != NULL && sink->report != NULL) sink->report(sink->context, line, column, field, status, message);
    return status;
}

solaris_status_t solaris_config_fail(const solaris_config_sink_t *sink, const solaris_config_view_t *at,
                                     const char *field, solaris_status_t status, const char *message)
{
    return solaris_config_report(sink, at == NULL ? 0u : at->line, at == NULL ? 0u : at->column,
                                 field, status, message);
}

solaris_status_t solaris_config_check_fields(const solaris_config_view_t *view,
                                             const char *const *allowed, size_t count,
                                             const solaris_config_sink_t *sink)
{
    if (view == NULL || view->kind != SOLARIS_CONFIG_MAP ||
        (view->value.map.count != 0u && view->value.map.fields == NULL) ||
        (count != 0u && allowed == NULL))
        return solaris_config_fail(sink, view, NULL, SOLARIS_EINVAL, "expected a map");
    solaris_status_t status = SOLARIS_OK;
    for (size_t i = 0; i < view->value.map.count; ++i) {
        const solaris_config_field_t *field = &view->value.map.fields[i];
        if (field->name == NULL || field->name[0] == '\0') {
            status = solaris_config_first(status, solaris_config_report(sink, field->line, field->column,
                NULL, SOLARIS_EINVAL, "empty field name"));
            continue;
        }
        int duplicate = 0;
        for (size_t j = 0; j < i && !duplicate; ++j)
            duplicate = view->value.map.fields[j].name != NULL &&
                        strcmp(field->name, view->value.map.fields[j].name) == 0;
        if (duplicate) {
            status = solaris_config_first(status, solaris_config_report(sink, field->line, field->column,
                field->name, SOLARIS_EINVAL, "duplicate field"));
            continue;
        }
        size_t j = 0;
        for (; j < count; ++j) if (allowed[j] != NULL && strcmp(field->name, allowed[j]) == 0) break;
        if (j == count)
            status = solaris_config_first(status, solaris_config_report(sink, field->line, field->column,
                "unknown-field", SOLARIS_ENOTSUP, "unknown or unsupported field"));
    }
    return status;
}

const solaris_config_view_t *solaris_config_get(const solaris_config_view_t *map, const char *name)
{
    if (map == NULL || name == NULL || map->kind != SOLARIS_CONFIG_MAP || map->value.map.fields == NULL)
        return NULL;
    for (size_t i = 0; i < map->value.map.count; ++i)
        if (map->value.map.fields[i].name != NULL && strcmp(map->value.map.fields[i].name, name) == 0)
            return &map->value.map.fields[i].value;
    return NULL;
}

static const solaris_config_view_t *text_value(const solaris_config_view_t *map, const char *name,
                                               const solaris_config_sink_t *sink, solaris_status_t *status)
{
    const solaris_config_view_t *value = solaris_config_get(map, name);
    if (value == NULL) { *status = SOLARIS_OK; return NULL; }
    if (value->kind != SOLARIS_CONFIG_STRING || (value->value.string.length != 0u && value->value.string.data == NULL) ||
        (value->value.string.length != 0u && memchr(value->value.string.data, '\0', value->value.string.length) != NULL)) {
        *status = solaris_config_fail(sink, value, name, SOLARIS_EINVAL, "expected text without NUL");
        return NULL;
    }
    *status = SOLARIS_OK;
    return value;
}

solaris_status_t solaris_config_uint(const solaris_config_view_t *map, const char *name,
                                     uint64_t fallback, uint64_t minimum, uint64_t maximum,
                                     uint64_t *out, const solaris_config_sink_t *sink)
{
    if (out == NULL) return SOLARIS_EINVAL;
    *out = fallback;
    if (minimum > maximum || fallback < minimum || fallback > maximum)
        return solaris_config_fail(sink, map, name, SOLARIS_EINVAL, "invalid numeric helper bounds");
    solaris_status_t status;
    const solaris_config_view_t *value = text_value(map, name, sink, &status);
    if (value == NULL) return status;
    uint64_t result = 0u;
    const unsigned char *text = (const unsigned char *)value->value.string.data;
    size_t length = value->value.string.length;
    int valid = length != 0u;
    for (size_t i = 0; valid && i < length; ++i) {
        unsigned digit = (unsigned)text[i] - (unsigned)'0';
        valid = digit <= 9u && result <= (UINT64_MAX - digit) / 10u;
        if (valid) result = result * 10u + digit;
    }
    if (!valid || result < minimum || result > maximum)
        return solaris_config_fail(sink, value, name, SOLARIS_EINVAL, "expected a decimal integer in range");
    *out = result;
    return SOLARIS_OK;
}

solaris_status_t solaris_config_bool(const solaris_config_view_t *map, const char *name,
                                     int fallback, int *out, const solaris_config_sink_t *sink)
{
    if (out == NULL) return SOLARIS_EINVAL;
    *out = fallback != 0;
    solaris_status_t status;
    const solaris_config_view_t *value = text_value(map, name, sink, &status);
    if (value == NULL) return status;
    if (value->value.string.length == 4u && memcmp(value->value.string.data, "true", 4u) == 0) *out = 1;
    else if (value->value.string.length == 5u && memcmp(value->value.string.data, "false", 5u) == 0) *out = 0;
    else return solaris_config_fail(sink, value, name, SOLARIS_EINVAL, "expected true or false");
    return SOLARIS_OK;
}

solaris_status_t solaris_config_string(const solaris_config_view_t *map, const char *name,
                                       unsigned flags, char *out, size_t capacity,
                                       const solaris_config_sink_t *sink)
{
    if (out == NULL || capacity == 0u) return SOLARIS_EINVAL;
    out[0] = '\0';
    solaris_status_t status;
    const solaris_config_view_t *value = text_value(map, name, sink, &status);
    if (value == NULL)
        return status != SOLARIS_OK || (flags & SOLARIS_CONFIG_REQUIRED) == 0u ? status :
            solaris_config_fail(sink, map, name, SOLARIS_EINVAL, "required field is missing");
    if ((value->value.string.length == 0u && (flags & SOLARIS_CONFIG_EMPTY) == 0u) ||
        value->value.string.length >= capacity)
        return solaris_config_fail(sink, value, name, SOLARIS_EINVAL, "expected bounded text");
    if (value->value.string.length != 0u) memcpy(out, value->value.string.data, value->value.string.length);
    out[value->value.string.length] = '\0';
    return SOLARIS_OK;
}
