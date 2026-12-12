#ifndef SOLARIS_CONFIG_INTERNAL_H
#define SOLARIS_CONFIG_INTERNAL_H
#include "contracts/config/dns.h"
#include "contracts/config/image.h"
#include "contracts/io/buffer.h"
#include "contracts/module/module.h"
#include "runtime/memory/alignment.h"
#include <stdatomic.h>
#include <stdio.h>

typedef union cfg_allocation cfg_allocation_t;
union cfg_allocation {
    solaris_max_align_t align;
    struct {
        cfg_allocation_t *next;
        size_t size;
    } h;
};
typedef struct cfg_arena {
    solaris_budget_t *budget;
    cfg_allocation_t *head;
} cfg_arena_t;
typedef struct cfg_node cfg_node_t;
enum { CFG_SCALAR, CFG_MAP, CFG_SEQUENCE };
struct cfg_node {
    unsigned kind;
    uint32_t line, column, related_line, related_column;
    const char *scalar;
    size_t length, count;
    cfg_node_t *children, *tail, *next;
};
struct solaris_config {
    atomic_size_t references;
    cfg_arena_t arena;
    solaris_config_info_t snapshot;
    solaris_config_node_t *nodes;
    solaris_config_group_t *groups;
    size_t *group_order;
    solaris_route_table_t *route_table;
    solaris_config_listener_t *listeners;
    solaris_config_dns_t *dns;
    struct solaris_config_chain *chain; /* image arena; NULL without chained nodes */
    uint64_t direct_target, global_target;
    int global_bypass;
    const char *base_directory, *source_name;
};
struct solaris_diagnostics {
    atomic_size_t references;
    size_t count, capacity;
    solaris_config_diagnostic_t entries[];
};
typedef struct cfg_context {
    solaris_config_options_t options;
    solaris_budget_t *budget;
    cfg_arena_t ast;
    solaris_registry_t *registry;
    solaris_config_t *image;
    solaris_diagnostics_t *diagnostics;
    void *chain; /* proxy_chain module scratch (AST arena) */
    solaris_status_t status;
    uint32_t nodes, entries;
    size_t builtin_nodes; /* DIRECT/REJECT lead image->nodes. */
    unsigned errors;
} cfg_context_t;
void *cfg_alloc(cfg_arena_t *arena, size_t size);
char *cfg_string(cfg_arena_t *arena, const char *text, size_t size);
void cfg_arena_clear(cfg_arena_t *arena);
void cfg_diagnostic(cfg_context_t *c, const cfg_node_t *node, const char *path, uint32_t severity, uint32_t stage,
                    solaris_status_t status, const char *message);
void cfg_fail(cfg_context_t *c, const cfg_node_t *node, const char *path, solaris_status_t status, const char *message);
/* Maps a compile sink (module, or any future registered component) onto image
 * diagnostics: path is the record path, extended by the reported field name; a
 * zero position falls back to the record's. reported counts the diagnostics. */
typedef struct cfg_sink {
    cfg_context_t *c;
    const char *path;
    uint32_t line, column;
    unsigned reported;
} cfg_sink_t;
solaris_config_sink_t cfg_sink(cfg_context_t *c, cfg_sink_t *state, const char *path, uint32_t line, uint32_t column);
cfg_node_t *cfg_conf_parse(cfg_context_t *c, const void *bytes, size_t length);
void cfg_image_compile(cfg_context_t *c, cfg_node_t *root);
typedef struct solaris_dns_config_module {
    void (*compile)(cfg_context_t *c, cfg_node_t *root);
    void (*validate)(cfg_context_t *c, cfg_node_t *root);
    void (*release)(solaris_config_dns_t *dns);
} solaris_dns_config_module_t;
extern const solaris_dns_config_module_t *const solaris_dns_config_module;
/* Proxy chaining (proxy_chain module; NULL when pruned). reference runs from
 * node compile for a [Proxy] record that compiled and names an underlying
 * proxy (value) at record index `record`; compile runs once after groups and
 * before rules and DNS, resolving, validating and laying out every chain. */
typedef struct solaris_chain_config {
    void (*reference)(cfg_context_t *c, size_t node, size_t record, cfg_node_t *value, cfg_node_t *port);
    void (*compile)(cfg_context_t *c);
} solaris_chain_config_t;
extern const solaris_chain_config_t *const solaris_chain_config;
uint64_t cfg_target(cfg_context_t *c, const char *name);
/* Only for unresolved references; non-built-in names return NULL. */
const char *cfg_trimmed_outbound(const char *name);
cfg_node_t *cfg_field(cfg_node_t *map, const char *name);
int cfg_is_null(const cfg_node_t *node);
const char *cfg_text(cfg_context_t *c, cfg_node_t *map, const char *key, const char *path, int required, size_t limit,
                     int allow_empty);
const char *cfg_string_value(cfg_context_t *c, cfg_node_t *node, const char *path, size_t limit, int allow_empty);
int cfg_bool(cfg_context_t *c, cfg_node_t *map, const char *key, const char *path, int fallback);
uint64_t cfg_uint(cfg_context_t *c, cfg_node_t *map, const char *key, const char *path, uint64_t fallback, uint64_t low,
                  uint64_t high, int required);
void cfg_fields(cfg_context_t *c, cfg_node_t *map, const char *path, const char *const *names, size_t count);
solaris_status_t solaris_config_compile_bytes_services(const void *bytes, size_t length,
                                                       const solaris_config_options_t *options,
                                                       const solaris_runtime_services_t *services,
                                                       solaris_config_t **out_config,
                                                       solaris_diagnostics_t **out_diagnostics, solaris_error_t *error);
#endif
