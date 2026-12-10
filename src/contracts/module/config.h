#ifndef SOLARIS_CONFIG_VIEW_H
#define SOLARIS_CONFIG_VIEW_H

#include <stddef.h>
#include <stdint.h>
#include <solaris/error.h>

/* Borrowed, immutable offline-compile input. A view is a map of named string
 * values, each carrying its source position; typing (decimal integers,
 * booleans, bounded text) is the module's job, through the helpers below.
 * No parser types escape into modules, and compiled configurations must copy
 * every value they keep. */
typedef struct solaris_config_view solaris_config_view_t;
typedef struct solaris_config_field solaris_config_field_t;
typedef struct solaris_module_config solaris_module_config_t;
typedef enum solaris_config_kind { SOLARIS_CONFIG_MAP, SOLARIS_CONFIG_STRING } solaris_config_kind_t;

struct solaris_config_view {
    solaris_config_kind_t kind;
    uint32_t line, column;
    union {
        struct { const char *data; size_t length; } string;
        struct { const solaris_config_field_t *fields; size_t count; } map;
    } value;
};
struct solaris_config_field {
    const char *name;
    /* Position of the name; value carries its own. Zero means unknown. */
    uint32_t line, column;
    solaris_config_view_t value;
};

/* Diagnostic receiver for module compile. A module may report several errors
 * and must then return a non-OK status (the first one reported is the
 * conventional choice). Messages and field names are static text: never echo
 * a configuration value, a credential or an unknown field name. field is the
 * schema name of the offending field or NULL for the record as a whole; the
 * position is that of the offending token. Reporting never fails. */
typedef struct solaris_config_sink {
    void *context;
    void (*report)(void *context, uint32_t line, uint32_t column, const char *field,
                   solaris_status_t status, const char *message);
} solaris_config_sink_t;

/* Reports through a possibly NULL sink and returns status for tail calls. */
solaris_status_t solaris_config_report(const solaris_config_sink_t *sink, uint32_t line,
                                       uint32_t column, const char *field,
                                       solaris_status_t status, const char *message);
/* Convenience: report at a view's own position. */
solaris_status_t solaris_config_fail(const solaris_config_sink_t *sink, const solaris_config_view_t *at,
                                     const char *field, solaris_status_t status, const char *message);
/* Keeps the first non-OK status, so a module can keep validating after an error. */
static inline solaris_status_t solaris_config_first(solaris_status_t current, solaris_status_t next)
{ return current != SOLARIS_OK ? current : next; }

/* Rejects duplicate and unknown fields (ENOTSUP for unknown names) before a
 * module consumes the view. Reports every offending field. */
solaris_status_t solaris_config_check_fields(const solaris_config_view_t *view,
                                             const char *const *allowed, size_t count,
                                             const solaris_config_sink_t *sink);
const solaris_config_view_t *solaris_config_get(const solaris_config_view_t *map, const char *name);

/* Absent field: fallback (`out` is always written, even on failure). Present:
 * decimal digits only, no sign, separator or unit; leading zeros are decimal. */
solaris_status_t solaris_config_uint(const solaris_config_view_t *map, const char *name,
                                     uint64_t fallback, uint64_t minimum, uint64_t maximum,
                                     uint64_t *out, const solaris_config_sink_t *sink);
/* Absent field: fallback. Present: exactly "true" or "false". */
solaris_status_t solaris_config_bool(const solaris_config_view_t *map, const char *name,
                                     int fallback, int *out, const solaris_config_sink_t *sink);
/* Bounded text copied NUL-terminated. Absent: empty `out`, OK unless REQUIRED.
 * Empty values are rejected unless EMPTY is given. */
enum { SOLARIS_CONFIG_REQUIRED = 1u, SOLARIS_CONFIG_EMPTY = 2u };
solaris_status_t solaris_config_string(const solaris_config_view_t *map, const char *name,
                                       unsigned flags, char *out, size_t capacity,
                                       const solaris_config_sink_t *sink);

#endif
