#include "config/image/internal.h"
#include "contracts/io/address.h"
#include "contracts/io/network.h"
#include "solaris_builtin_modules.h"
#include <errno.h>
#include <limits.h>
#include <stdlib.h>
#include <string.h>

static cfg_node_t *get(cfg_node_t *map, const char *name) {
    if (!map || map->kind != CFG_MAP)
        return NULL;
    for (cfg_node_t *key = map->children; key && key->next; key = key->next->next)
        if (!strcmp(key->scalar, name))
            return key->next;
    return NULL;
}
static int null_value(const cfg_node_t *n) { return n == NULL; }
static void path_field(char out[256], const char *base, const char *field) {
    /* Diagnostic paths truncate on purpose. A bounded copy, because fortified
     * optimized GCC builds report snprintf truncation as an error. */
    const char *parts[3] = {base, *base ? "." : "", field};
    size_t used = 0;
    for (size_t i = 0; i < 3; ++i)
        for (const char *c = parts[i]; *c && used < 255; ++c)
            out[used++] = *c;
    out[used] = '\0';
}
static int boolean_value(const cfg_node_t *n, int *out) {
    if (!n || n->kind != CFG_SCALAR || !n->scalar)
        return 0;
    if (!strcmp(n->scalar, "true")) {
        *out = 1;
        return 1;
    }
    if (!strcmp(n->scalar, "false")) {
        *out = 0;
        return 1;
    }
    return 0;
}
static int integer_value(const cfg_node_t *n, int64_t *out) {
    if (!n || n->kind != CFG_SCALAR || !n->scalar || !n->length)
        return 0;
    uint64_t value = 0;
    for (size_t i = 0; i < n->length; ++i) {
        unsigned ch = (unsigned char)n->scalar[i];
        if (ch < '0' || ch > '9' || value > ((uint64_t)INT64_MAX - (ch - '0')) / 10u)
            return 0;
        value = value * 10u + ch - '0';
    }
    *out = (int64_t)value;
    return 1;
}
static const char *string_value(cfg_context_t *c, cfg_node_t *n, const char *path, size_t limit, int allow_empty) {
    if (!n || n->kind != CFG_SCALAR || !n->scalar || n->length > limit || (!allow_empty && !n->length)) {
        cfg_fail(c, n, path, SOLARIS_EINVAL, "expected a bounded string");
        return NULL;
    }
    char *copy = cfg_string(&c->image->arena, n->scalar, n->length);
    if (!copy)
        cfg_fail(c, n, path, SOLARIS_ENOMEM, "configuration memory budget exhausted");
    return copy;
}
static const char *text_field(cfg_context_t *c, cfg_node_t *map, const char *key, const char *path, int required,
                              size_t limit, int empty) {
    cfg_node_t *n = get(map, key);
    if (!n || null_value(n)) {
        if (required) {
            char full[256];
            path_field(full, path, key);
            cfg_fail(c, n ? n : map, full, SOLARIS_EINVAL, "required field is missing");
        }
        return NULL;
    }
    char full[256];
    path_field(full, path, key);
    return string_value(c, n, full, limit, empty);
}
static int bool_field(cfg_context_t *c, cfg_node_t *map, const char *key, const char *path, int fallback) {
    cfg_node_t *n = get(map, key);
    if (!n || null_value(n))
        return fallback;
    int result;
    if (boolean_value(n, &result))
        return result;
    char full[256];
    path_field(full, path, key);
    cfg_fail(c, n, full, SOLARIS_EINVAL, "expected a boolean");
    return fallback;
}
static uint64_t uint_field(cfg_context_t *c, cfg_node_t *map, const char *key, const char *path, uint64_t fallback,
                           uint64_t low, uint64_t high, int required) {
    cfg_node_t *n = get(map, key);
    char full[256];
    path_field(full, path, key);
    if (!n || null_value(n)) {
        if (required)
            cfg_fail(c, n ? n : map, full, SOLARIS_EINVAL, "required integer is missing");
        return fallback;
    }
    int64_t value;
    if (!integer_value(n, &value) || (uint64_t)value < low || (uint64_t)value > high) {
        cfg_fail(c, n, full, SOLARIS_EINVAL, "integer is outside the supported range");
        return fallback;
    }
    return (uint64_t)value;
}
static int name_in(const char *name, const char *const *names, size_t count) {
    for (size_t i = 0; i < count; ++i)
        if (!strcmp(name, names[i]))
            return 1;
    return 0;
}
static void fields_check(cfg_context_t *c, cfg_node_t *map, const char *path, const char *const *names, size_t count) {
    if (!map || map->kind != CFG_MAP) {
        cfg_fail(c, map, path, SOLARIS_EINVAL, "expected a map");
        return;
    }
    for (cfg_node_t *key = map->children; key && key->next; key = key->next->next)
        if (!name_in(key->scalar, names, count)) {
            char full[256];
            path_field(full, path, "unknown-field");
            cfg_fail(c, key, full, SOLARIS_ENOTSUP, "unknown or unsupported field");
        }
}
static uint64_t identity(const char *text) {
    uint64_t value = UINT64_C(14695981039346656037);
    for (const unsigned char *p = (const unsigned char *)text; *p; ++p) {
        value ^= *p;
        value *= UINT64_C(1099511628211);
    }
    return value ? value : 1;
}
static int reserved(const char *name) {
    const char *names[] = {"DIRECT", "REJECT", "GLOBAL"};
    return name_in(name, names, sizeof(names) / sizeof(*names));
}
static int register_name(cfg_context_t *c, cfg_node_t *n, const char *path, const char *name, uint64_t id) {
    solaris_config_t *image = c->image;
    for (size_t i = 0; i < image->snapshot.node_count; ++i)
        if (image->nodes[i].id == id) {
            cfg_fail(c, n, path, SOLARIS_EINVAL, "duplicate name or stable identity collision");
            return 0;
        }
    for (size_t i = 0; i < image->snapshot.group_count; ++i)
        if (image->groups[i].id == id) {
            cfg_fail(c, n, path, SOLARIS_EINVAL, "duplicate name or stable identity collision");
            return 0;
        }
    if (reserved(name)) {
        cfg_fail(c, n, path, SOLARIS_EINVAL, "reserved node or group name");
        return 0;
    }
    return 1;
}
uint64_t cfg_target(cfg_context_t *c, const char *name) {
    for (size_t i = 0; i < c->image->snapshot.node_count; ++i)
        if (!strcmp(c->image->nodes[i].name, name))
            return c->image->nodes[i].id;
    for (size_t i = 0; i < c->image->snapshot.group_count; ++i)
        if (!strcmp(c->image->groups[i].name, name))
            return c->image->groups[i].id;
    return 0;
}
const char *cfg_trimmed_outbound(const char *name) {
    if (!strcmp(name, "DIRECT"))
        return "built-in DIRECT outbound is disabled in this build";
    if (!strcmp(name, "REJECT"))
        return "built-in REJECT outbound is disabled in this build";
    return NULL;
}
static void target_fail(cfg_context_t *c, cfg_node_t *node, const char *path, const char *unknown) {
    const char *message = cfg_trimmed_outbound(node->scalar);
    cfg_fail(c, node, path, message ? SOLARIS_ENOTSUP : SOLARIS_EINVAL, message ? message : unknown);
}
/* Compiles one record through its module; the module owns every field, name,
 * default and range. Returns the compiled configuration or NULL after
 * reporting. */
static solaris_module_config_t *module_compile(cfg_context_t *c, const solaris_outbound_module_t *module,
                                               const solaris_config_view_t *view, const char *path, uint32_t line,
                                               uint32_t column) {
    cfg_sink_t state;
    solaris_config_sink_t sink = cfg_sink(c, &state, path, line, column);
    solaris_module_config_t *config = NULL;
    solaris_status_t rc = solaris_registry_compile(c->registry, module->name, view, &sink, &config, NULL);
    if (rc != SOLARIS_OK && !state.reported) {
        cfg_node_t at = {.line = line, .column = column};
        cfg_fail(c, &at, path, rc, rc == SOLARIS_ENOMEM ? "configuration memory budget exhausted" : "invalid node");
    }
    if (rc != SOLARIS_OK) {
        solaris_module_config_release(config);
        return NULL;
    }
    return config;
}
static solaris_config_node_t *node_add(cfg_context_t *c, uint64_t id, const char *name, const char *type, int udp,
                                       solaris_module_config_t *config, uint32_t line, uint32_t column) {
    solaris_config_node_t *out = &c->image->nodes[c->image->snapshot.node_count++];
    *out = (solaris_config_node_t){.id = id,
                                   .name = name,
                                   .type = type,
                                   .udp_enabled = (uint32_t)udp,
                                   .module = config,
                                   .requirements = solaris_module_config_requirements(config),
                                   .line = line,
                                   .column = column};
    return out;
}
/* A borrowed view of the positional/parameter fields not consumed by the core. */
static int module_view(cfg_context_t *c, cfg_node_t *map, const char *path, const char *const *common,
                       size_t common_count, solaris_config_view_t *view) {
    size_t count = 0;
    for (cfg_node_t *key = map->children; key; key = key->next->next)
        count += !name_in(key->scalar, common, common_count);
    solaris_config_field_t *fields = count ? cfg_alloc(&c->ast, count * sizeof(*fields)) : NULL;
    if (count && !fields) {
        cfg_fail(c, map, path, SOLARIS_ENOMEM, "configuration memory budget exhausted");
        return 0;
    }
    *view = (solaris_config_view_t){.kind = SOLARIS_CONFIG_MAP, .line = map->line, .column = map->column};
    view->value.map.fields = fields;
    for (cfg_node_t *key = map->children; key; key = key->next->next) {
        cfg_node_t *value = key->next;
        if (name_in(key->scalar, common, common_count))
            continue;
        fields[view->value.map.count++] = (solaris_config_field_t){
            .name = key->scalar,
            .line = key->line,
            .column = key->column,
            .value = {.kind = SOLARIS_CONFIG_STRING,
                      .line = value->line,
                      .column = value->column,
                      .value.string = {value->scalar, value->length}}};
    }
    return 1;
}
static void node_compile(cfg_context_t *c, cfg_node_t *map, size_t index) {
    char path[256];
    (void)snprintf(path, sizeof(path), "Proxy[%zu]", index);
    if (!map || map->kind != CFG_MAP) {
        cfg_fail(c, map, path, SOLARIS_EINVAL, "expected a proxy map");
        return;
    }
    const char *name = text_field(c, map, "name", path, 1, 127, 0);
    const char *type = text_field(c, map, "type", path, 1, 31, 0);
    if (!name || !type)
        return;
    const solaris_outbound_module_t *module = solaris_registry_find(c->registry, type);
    if (!module) {
        cfg_fail(c, get(map, "type"), path, SOLARIS_ENOTSUP, "unknown or disabled in this build");
        return;
    }
    uint64_t id = identity(name);
    if (!register_name(c, get(map, "name"), path, name, id))
        return;
    const unsigned errors = c->errors;
    cfg_node_t *server = get(map, "server"), *port = get(map, "port");
    if (module->address && (!server || !port))
        cfg_fail(c, map, path, SOLARIS_EINVAL, "protocol requires address and port");
    else if (!module->address && (server || port))
        cfg_fail(c, server ? server : port, path, SOLARIS_EINVAL, "protocol takes no address or port");
    /* A registered proxy network stays in the module view: the outbound and
     * the network module own that schema. TCP is the core's default carrier. */
    cfg_node_t *network = get(map, "network");
    size_t consumed = 4;
    if (network) {
        char full[256];
        path_field(full, path, "network");
        const char *carrier = text_field(c, map, "network", path, 0, 16, 1);
        if (!module->address)
            cfg_fail(c, network, full, SOLARIS_ENOTSUP, "field is unsupported for this protocol");
        else if (carrier && *carrier && strcmp(carrier, "tcp")) {
            if (solaris_proxy_network_find(carrier))
                consumed = 3;
            else
                cfg_fail(c, network, full, SOLARIS_ENOTSUP, "carrier is unknown or disabled in this build");
        }
    }
    int udp = bool_field(c, map, "udp-relay", path, module->udp_default);
    /* underlying-proxy belongs to the core (proxy_chain module), not the
     * protocol: it never reaches the module view. */
    cfg_node_t *underlying = get(map, "underlying-proxy");
    if (underlying) {
        char full[256];
        path_field(full, path, "underlying-proxy");
        if (!solaris_chain_config)
            cfg_fail(c, underlying, full, SOLARIS_ENOTSUP, "unknown or disabled in this build");
        else if (!module->address)
            cfg_fail(c, underlying, full, SOLARIS_EINVAL, "local outbounds have no server to reach through a proxy");
        else if (underlying->kind != CFG_SCALAR || !underlying->length || underlying->length > 127)
            cfg_fail(c, underlying, full, SOLARIS_EINVAL, "expected a node or group name");
    }
    const char *const common[] = {"name", "type", "udp-relay", "underlying-proxy", "network"};
    const char *const *consumed_names = common;
    if (!underlying) {
        static const char *const plain[] = {"name", "type", "udp-relay", "network"};
        consumed_names = plain;
    }
    solaris_config_view_t view;
    if (!module_view(c, map, path, consumed_names, consumed + (underlying != NULL), &view))
        return;
    /* The node is registered even when invalid, so references to it do not
     * cascade into further diagnostics; such an image is never published. */
    solaris_config_node_t *node = node_add(c, id, name, module->name, udp, NULL, map->line, map->column);
    if (c->errors != errors)
        return;
    node->module = module_compile(c, module, &view, path, map->line, map->column);
    node->requirements = solaris_module_config_requirements(node->module);
    if (node->module && module->address) {
        node->server = cfg_string(&c->image->arena, server->scalar, server->length);
        if (!node->server)
            cfg_fail(c, server, path, SOLARIS_ENOMEM, "configuration memory budget exhausted");
        solaris_address_t address;
        node->server_lookup = node->server && (solaris_address_parse(node->server, 1, &address) != SOLARIS_OK ||
                                               address.family == SOLARIS_ADDRESS_DOMAIN);
        if (node->server && underlying)
            solaris_chain_config->reference(c, c->image->snapshot.node_count - 1, index, underlying, port);
    }
}
/* A leaf with a named server resolves it through the PROXY_SERVER role;
 * numeric servers and local nodes need no lookup. A chained node never
 * resolves its own server: its first hop's needs apply (server_lookup). */
int solaris_config_dns_egress_lookup(const solaris_config_t *image, uint64_t id) {
    if (!image || !id)
        return 0;
    for (size_t i = 0; i < image->snapshot.group_count; ++i)
        if (image->groups[i].id == id)
            return image->groups[i].server_lookup;
    for (size_t i = 0; i < image->snapshot.node_count; ++i)
        if (image->nodes[i].id == id)
            return image->nodes[i].server_lookup;
    return 0;
}
/* Explicit DFS frames keep compile stack use independent of DAG depth. */
static void group_order(cfg_context_t *c, cfg_node_t **records) {
    solaris_config_t *image = c->image;
    size_t count = image->snapshot.group_count;
    if (!count)
        return;
    typedef struct group_frame { size_t index, next; } group_frame_t;
    group_frame_t *stack = cfg_alloc(&c->ast, count * sizeof(*stack));
    uint8_t *state = cfg_alloc(&c->ast, count);
    image->group_order = cfg_alloc(&image->arena, count * sizeof(*image->group_order));
    if (!stack || !state || !image->group_order) {
        cfg_fail(c, NULL, "Proxy Group", SOLARIS_ENOMEM, "configuration memory budget exhausted");
        return;
    }
    size_t finished = 0;
    for (size_t root = 0; root < count; ++root) {
        if (state[root])
            continue;
        size_t depth = 1;
        stack[0] = (group_frame_t){root, 0};
        state[root] = 1;
        while (depth) {
            group_frame_t *top = &stack[depth - 1];
            solaris_config_group_t *group = &image->groups[top->index];
            if (top->next == group->member_count) {
                image->group_order[finished++] = top->index;
                state[top->index] = 2;
                --depth;
                continue;
            }
            size_t member = top->next;
            size_t child = group->member_groups[member];
            if (child == SIZE_MAX) {
                group->server_lookup |= solaris_config_dns_egress_lookup(image, group->members[member]);
            } else if (state[child] == 1) {
                cfg_fail(c, records[top->index], "Proxy Group", SOLARIS_EINVAL, "cyclic group reference");
                return;
            } else if (!state[child]) {
                state[child] = 1;
                stack[depth++] = (group_frame_t){child, 0};
                continue;
            } else {
                group->server_lookup |= image->groups[child].server_lookup;
            }
            ++top->next;
        }
    }
}
static void groups_compile(cfg_context_t *c, cfg_node_t *groups, cfg_node_t *mode) {
    solaris_config_t *image = c->image;
    size_t count = groups ? groups->count : 0;
    image->groups = cfg_alloc(&image->arena, (count + 1) * sizeof(*image->groups));
    cfg_node_t **records = cfg_alloc(&c->ast, (count + 1) * sizeof(*records));
    if (!image->groups || !records) {
        cfg_fail(c, groups, "Proxy Group", SOLARIS_ENOMEM, "configuration memory budget exhausted");
        return;
    }
    /* Register every name before resolving edges, including forward references. */
    size_t index = 0;
    for (cfg_node_t *map = groups ? groups->children : NULL; map; map = map->next, ++index) {
        char path[256];
        (void)snprintf(path, sizeof(path), "Proxy Group[%zu]", index);
        const char *name = text_field(c, map, "name", path, 1, 127, 0);
        const char *type = text_field(c, map, "type", path, 1, 31, 0);
        if (!name || !type || !register_name(c, get(map, "name"), path, name, identity(name)))
            continue;
        const solaris_group_module_t *module = solaris_group_module_find(type);
        if (!module)
            cfg_fail(c, get(map, "type"), path, SOLARIS_ENOTSUP, "unknown or disabled in this build");
        records[image->snapshot.group_count] = map;
        image->groups[image->snapshot.group_count++] =
            (solaris_config_group_t){.id = identity(name), .name = name, .module = module};
    }
    const solaris_group_module_t *manual = solaris_group_module_manual();
    const size_t configured = image->snapshot.group_count;
    if (manual && image->snapshot.node_count) {
        uint64_t id = identity("GLOBAL");
        for (size_t i = 0; i < image->snapshot.node_count; ++i)
            if (image->nodes[i].id == id)
                cfg_fail(c, NULL, "GLOBAL", SOLARIS_EINVAL, "stable identity collision");
        for (size_t i = 0; i < image->snapshot.group_count; ++i)
            if (image->groups[i].id == id)
                cfg_fail(c, NULL, "GLOBAL", SOLARIS_EINVAL, "stable identity collision");
        image->groups[image->snapshot.group_count++] =
            (solaris_config_group_t){.id = id, .name = "GLOBAL", .module = manual};
        image->global_target = id;
    } else if (image->snapshot.mode == SOLARIS_MODE_GLOBAL) {
        cfg_fail(c, mode, "General.mode", manual ? SOLARIS_EINVAL : SOLARIS_ENOTSUP,
                 manual ? "global mode requires at least one outbound node" : "global mode is disabled in this build");
    }
    for (size_t i = 0; i < image->snapshot.group_count; ++i) {
        solaris_config_group_t *group = &image->groups[i];
        cfg_node_t *map = records[i], *members = get(map, "members");
        char path[256];
        if (map)
            (void)snprintf(path, sizeof(path), "Proxy Group[%zu]", i);
        else
            (void)snprintf(path, sizeof(path), "GLOBAL");
        size_t length = map ? (members ? members->count : 0) : configured + image->snapshot.node_count;
        if (!length) {
            cfg_fail(c, map, path, SOLARIS_EINVAL, "group requires at least one member");
            continue;
        }
        uint64_t *ids = cfg_alloc(&image->arena, length * sizeof(*ids));
        size_t *edges = cfg_alloc(&image->arena, length * sizeof(*edges));
        if (!ids || !edges) {
            cfg_fail(c, map, path, SOLARIS_ENOMEM, "configuration memory budget exhausted");
            return;
        }
        cfg_node_t *member = members ? members->children : NULL;
        for (size_t j = 0; j < length; ++j) {
            edges[j] = SIZE_MAX;
            if (!map) {
                /* GLOBAL: the configured groups, then the configured proxies,
                 * then the built-in DIRECT and REJECT, each in their order. */
                size_t proxies = image->snapshot.node_count - c->builtin_nodes, n = j - configured;
                if (j < configured)
                    edges[j] = j;
                ids[j] = j < configured  ? image->groups[j].id
                         : n < proxies   ? image->nodes[c->builtin_nodes + n].id
                                         : image->nodes[n - proxies].id;
                continue;
            }
            char full[256];
            (void)snprintf(full, sizeof(full), "Proxy Group[%zu].members[%zu]", i, j);
            const char *ref = member->scalar;
            ids[j] = member->length && member->length <= 127 ? cfg_target(c, ref) : 0;
            if (!ids[j])
                target_fail(c, member, full, "unknown or invalid group member");
            else if (ids[j] == image->global_target)
                cfg_fail(c, member, full, SOLARIS_EINVAL, "GLOBAL contains every group and cannot be a member");
            else {
                for (size_t k = 0; k < j; ++k)
                    if (ids[k] == ids[j])
                        cfg_fail(c, member, full, SOLARIS_EINVAL, "duplicate group member");
                for (size_t k = 0; k < image->snapshot.group_count; ++k)
                    if (image->groups[k].id == ids[j]) {
                        edges[j] = k;
                        break;
                    }
            }
            member = member->next;
        }
        group->members = ids;
        group->member_groups = edges;
        group->member_count = length;
        if (!group->module)
            continue;
        const char *const common[] = {"name", "type", "members"};
        solaris_config_view_t view = {.kind = SOLARIS_CONFIG_MAP};
        if (map && !module_view(c, map, path, common, sizeof(common) / sizeof(*common), &view))
            return;
        cfg_sink_t state;
        solaris_config_sink_t sink = cfg_sink(c, &state, path, view.line, view.column);
        solaris_status_t rc = group->module->compile(&view, c->budget, &group->config, &sink);
        if (rc != SOLARIS_OK) {
            if (!state.reported)
                cfg_fail(c, map, path, rc, "group configuration compilation failed");
        } else if (!(group->module->needs & SOLARIS_GROUP_FLOW)) {
            solaris_group_input_t input = {.members = ids, .count = length, .current = SIZE_MAX};
            group->selected_id = ids[group->module->choose(group->config, &input)];
        }
    }
    if (!c->errors)
        group_order(c, records);
}
static void rules_compile(cfg_context_t *c, cfg_node_t *rules, cfg_node_t *general) {
    if (!rules || !rules->count) {
        if (c->image->snapshot.mode == SOLARIS_MODE_RULE)
            cfg_fail(c, rules ? rules : general, "Rule.FINAL", SOLARIS_EINVAL, "rule mode requires a final FINAL rule");
        return;
    }
    solaris_rule_resource_t *resources = NULL;
    if (c->options.resource_count) {
        resources = cfg_alloc(&c->ast, c->options.resource_count * sizeof(*resources));
        if (!resources) {
            cfg_fail(c, rules, "Rule", SOLARIS_ENOMEM, "configuration memory budget exhausted");
            return;
        }
        for (size_t i = 0; i < c->options.resource_count; ++i)
            resources[i] = (solaris_rule_resource_t){.name = c->options.resources[i].name,
                                                     .data = c->options.resources[i].data,
                                                     .length = c->options.resources[i].length};
    }
    solaris_route_builder_options_t builder_opts = {
        .budget = c->budget,
        .resources = resources,
        .resource_count = c->options.resource_count,
        .resource_limit_bytes = c->options.resource_limit_bytes,
        .line_limit_bytes = c->options.line_limit_bytes,
        .entry_limit = c->options.entry_limit,
    };
    solaris_rule_builder_t *builder = NULL;
    solaris_status_t brc = solaris_rule_builder_create(&builder_opts, &builder);
    if (brc != SOLARIS_OK) {
        cfg_fail(c, rules, "Rule", brc, "configuration memory budget exhausted");
        return;
    }
    size_t index = 0;
    int final = 0;
    for (cfg_node_t *item = rules->children; item; item = item->next, ++index) {
        char path[256];
        (void)snprintf(path, sizeof(path), "Rule[%zu]", index);
        cfg_node_t *parts[4] = {0};
        size_t n = 0;
        for (cfg_node_t *part = item->children; part; part = part->next) {
            if (n < 4)
                parts[n] = part;
            ++n;
        }
        int is_final = n && !strcmp(parts[0]->scalar, "FINAL"), no_resolve = 0;
        size_t expected = is_final ? 2 : 3;
        if (!is_final && n == expected + 1 && !strcmp(parts[n - 1]->scalar, "no-resolve"))
            no_resolve = 1;
        else if (n != expected) {
            cfg_fail(c, item, path, SOLARIS_EINVAL, "invalid rule field count or modifier");
            continue;
        }
        if (is_final) {
            if (final || item->next)
                cfg_fail(c, item, path, SOLARIS_EINVAL, "FINAL must occur once at the end");
            final = 1;
        }
        cfg_node_t *ref = parts[is_final ? 1 : 2];
        uint64_t id = cfg_target(c, ref->scalar);
        if (!id) {
            char full[256];
            path_field(full, path, "target");
            target_fail(c, ref, full, "unknown rule target");
            continue;
        }
        if (is_final) {
            solaris_status_t rc = solaris_rule_builder_add_final(builder, id);
            if (rc != SOLARIS_OK)
                cfg_fail(c, item, path, rc, "configuration memory budget exhausted");
            continue;
        }
        cfg_sink_t sink_state;
        solaris_config_sink_t sink = cfg_sink(c, &sink_state, path, item->line, item->column);
        solaris_status_t rc = solaris_rule_builder_add(builder, parts[0]->scalar, parts[1]->scalar, no_resolve, id, &sink);
        if (rc != SOLARIS_OK && !sink_state.reported)
            cfg_fail(c, item, path, rc, "invalid or unsupported routing rule");
    }
    if (!final)
        cfg_fail(c, rules, "Rule.FINAL", SOLARIS_EINVAL, "rules require a final FINAL rule");
    if (!c->errors) {
        solaris_status_t rc = solaris_rule_builder_finish(&builder, &c->image->route_table);
        if (rc != SOLARIS_OK)
            cfg_fail(c, rules, "Rule", rc, "configuration memory budget exhausted");
        else
            c->image->snapshot.rule_count = solaris_route_table_rule_count(c->image->route_table);
    } else
        solaris_rule_builder_destroy(builder);
}
static solaris_inbound_auth_t *auth_compile(cfg_context_t *c, cfg_node_t *map, size_t *count) {
    *count = map ? map->count / 2 : 0;
    if (!*count)
        return NULL;
    solaris_inbound_auth_t *profiles = cfg_alloc(&c->image->arena, *count * sizeof(*profiles));
    if (!profiles) {
        cfg_fail(c, map, "Authentication", SOLARIS_ENOMEM, "configuration memory budget exhausted");
        return NULL;
    }
    size_t index = 0;
    for (cfg_node_t *key = map->children; key; key = key->next->next, ++index) {
        solaris_inbound_auth_t *profile = &profiles[index];
        profile->name = string_value(c, key, "Authentication.name", 127, 0);
        cfg_node_t *users = key->next;
        solaris_inbound_user_t *items = cfg_alloc(&c->image->arena, users->count / 2 * sizeof(*items));
        if (!items) {
            cfg_fail(c, key, "Authentication", SOLARIS_ENOMEM, "configuration memory budget exhausted");
            return profiles;
        }
        profile->users = items;
        for (cfg_node_t *user = users->children; user; user = user->next->next) {
            const char *name = string_value(c, user, "Authentication.username", 255, 0);
            const char *password = string_value(c, user->next, "Authentication.password", 255, 0);
            items[profile->count++] = (solaris_inbound_user_t){name, password};
        }
    }
    return profiles;
}
static const solaris_inbound_auth_t *auth_default(cfg_context_t *c, cfg_node_t *ref,
                                                  const solaris_inbound_auth_t *profiles, size_t count) {
    if (!ref)
        return NULL;
    const char *name = string_value(c, ref, "General.authentication", 127, 1);
    if (!name || !*name)
        return NULL;
    for (size_t i = 0; profiles && i < count; ++i)
        if (profiles[i].name && !strcmp(profiles[i].name, name))
            return &profiles[i];
    cfg_fail(c, ref, "General.authentication", SOLARIS_EINVAL, "unknown authentication profile");
    return NULL;
}
static int wildcard_listener(const solaris_address_t *address) {
    static const uint8_t zero[16] = {0};
    return !memcmp(address->ip, zero, address->family == SOLARIS_ADDRESS_IPV4 ? 4 : 16);
}
static void listener_compile(cfg_context_t *c, cfg_node_t *map, size_t index,
                             solaris_inbound_compile_context_t *context) {
    char path[256];
    (void)snprintf(path, sizeof(path), "Listener[%zu]", index);
    const char *name = text_field(c, map, "name", path, 1, 127, 0);
    const char *type = text_field(c, map, "type", path, 1, 31, 0);
    if (!name || !type)
        return;
    const solaris_inbound_module_t *module = solaris_inbound_module_find(type);
    if (!module) {
        cfg_fail(c, get(map, "type"), path, SOLARIS_ENOTSUP, "unknown or disabled in this build");
        return;
    }
    solaris_address_t *address = &context->listen;
    memset(address, 0, sizeof(*address));
    if (module->address) {
        const char *host = text_field(c, map, "listen", path, 1, 255, 0);
        uint64_t port = uint_field(c, map, "port", path, 0, 1, 65535, 1);
        if (!host || !port)
            return;
        if (strchr(host, '%') || solaris_address_parse(host, (uint16_t)port, address) != SOLARIS_OK ||
            address->family == SOLARIS_ADDRESS_DOMAIN) {
            cfg_fail(c, get(map, "listen"), path, SOLARIS_EINVAL, "listener address must be numeric and unscoped");
            return;
        }
    } else if (get(map, "listen") || get(map, "port")) {
        cfg_node_t *positional = get(map, "listen");
        cfg_fail(c, positional ? positional : get(map, "port"), path, SOLARIS_EINVAL,
                 "listener module does not accept address or port");
        return;
    }
    uint64_t id = identity(name);
    for (size_t i = 0; i < c->image->snapshot.listener_count; ++i) {
        const solaris_config_listener_t *old = &c->image->listeners[i];
        if (old->id == id) {
            cfg_fail(c, map, path, SOLARIS_EINVAL, "duplicate listener name or identity collision");
            return;
        }
        if (!old->module->transports || !module->transports)
            continue;
        if (solaris_address_equal(&old->listen, address)) {
            cfg_fail(c, map, path, SOLARIS_EINVAL, "duplicate listener endpoint");
            return;
        }
        if (old->listen.family == address->family && old->listen.port == address->port &&
            (wildcard_listener(&old->listen) || wildcard_listener(address))) {
            cfg_fail(c, map, path, SOLARIS_EINVAL, "listener overlaps another listener's wildcard binding");
            return;
        }
    }
    const char *const common[] = {"name", "type", "listen", "port"};
    solaris_config_view_t view;
    if (!module_view(c, map, path, common, sizeof(common) / sizeof(*common), &view))
        return;
    cfg_sink_t state;
    solaris_config_sink_t sink = cfg_sink(c, &state, path, map->line, map->column);
    solaris_config_listener_t result = {.id = id, .name = name, .listen = *address, .module = module};
    solaris_status_t rc = module->compile(&view, context, c->budget, &result.config, &result.info, &sink);
    if (rc != SOLARIS_OK) {
        if (!state.reported)
            cfg_fail(c, map, path, rc, rc == SOLARIS_ENOMEM ? "configuration memory budget exhausted"
                                                         : "invalid listener");
        module->free_config(result.config);
        return;
    }
    c->image->listeners[c->image->snapshot.listener_count++] = result;
}
static void listeners_compile(cfg_context_t *c, cfg_node_t *root, cfg_node_t *general) {
    solaris_inbound_compile_context_t context = {0};
    context.profiles = auth_compile(c, get(root, "Authentication"), &context.profile_count);
    context.default_auth = auth_default(c, get(general, "authentication"), context.profiles, context.profile_count);
    if (!context.profiles)
        context.profile_count = 0;
    cfg_node_t *listeners = get(root, "Listener");
    if (!listeners || !listeners->count)
        return;
    c->image->listeners = cfg_alloc(&c->image->arena, listeners->count * sizeof(*c->image->listeners));
    if (!c->image->listeners) {
        cfg_fail(c, listeners, "Listener", SOLARIS_ENOMEM, "configuration memory budget exhausted");
        return;
    }
    const solaris_config_dns_t *dns = c->image->dns;
    if (dns && dns->enabled) {
        const size_t role = SOLARIS_DNS_CLIENT_QUERY - 1;
        context.client_upstreams = dns->upstreams[role];
        context.client_upstream_count = dns->upstream_count[role];
    }
    size_t index = 0;
    for (cfg_node_t *map = listeners->children; map; map = map->next)
        listener_compile(c, map, index++, &context);
}
void cfg_image_compile(cfg_context_t *c, cfg_node_t *root) {
    if (!root || root->kind != CFG_MAP) {
        cfg_fail(c, root, "$", SOLARIS_EINVAL, "configuration root must be a map");
        return;
    }
    cfg_node_t *general = get(root, "General");
    if (!general) {
        cfg_fail(c, root, "General", SOLARIS_EINVAL, "[General] with config-version = 1 is required");
        return;
    }
    const char *allowed[] = {"config-version", "mode", "authentication", "global-bypass-private"};
    fields_check(c, general, "General", allowed, sizeof(allowed) / sizeof(*allowed));
    cfg_node_t *version = get(general, "config-version");
    if (!version || strcmp(version->scalar, "1")) {
        cfg_fail(c, version ? version : general, "General.config-version", SOLARIS_EINVAL,
                 "config-version must be exactly 1");
        return;
    }
    const char *mode = text_field(c, general, "mode", "General", 0, 16, 0);
    c->image->snapshot.mode = SOLARIS_MODE_RULE;
    if (mode) {
        if (!strcmp(mode, "rule"))
            c->image->snapshot.mode = SOLARIS_MODE_RULE;
        else if (!strcmp(mode, "global"))
            c->image->snapshot.mode = SOLARIS_MODE_GLOBAL;
        else if (!strcmp(mode, "direct"))
            c->image->snapshot.mode = SOLARIS_MODE_DIRECT;
        else
            cfg_fail(c, get(general, "mode"), "General.mode", SOLARIS_EINVAL, "unsupported routing mode");
    }
    c->image->global_bypass = bool_field(c, general, "global-bypass-private", "General", 1);
    solaris_status_t rc = solaris_builtin_registry_create(c->budget, &c->registry, NULL);
    if (rc != SOLARIS_OK) {
        cfg_fail(c, root, "Proxy", rc, "module registry could not be created");
        return;
    }
    size_t builtin = 0;
    for (size_t i = 0; i < solaris_registry_count(c->registry); ++i)
        builtin += solaris_registry_at(c->registry, i)->builtin != NULL;
    cfg_node_t *proxies = get(root, "Proxy");
    size_t count = proxies && proxies->kind == CFG_SEQUENCE ? proxies->count : 0;
    c->image->nodes = cfg_alloc(&c->image->arena, (count + builtin) * sizeof(*c->image->nodes));
    if (!c->image->nodes) {
        cfg_fail(c, proxies, "Proxy", SOLARIS_ENOMEM, "configuration memory budget exhausted");
        return;
    }
    /* Reserved nodes (DIRECT, REJECT) come from descriptors that name one, in
     * descriptor order, compiled from an empty view like any other node. */
    for (size_t i = 0; i < solaris_registry_count(c->registry); ++i) {
        const solaris_outbound_module_t *module = solaris_registry_at(c->registry, i);
        if (!module->builtin)
            continue;
        solaris_config_view_t empty = {.kind = SOLARIS_CONFIG_MAP};
        solaris_module_config_t *config = module_compile(c, module, &empty, "Proxy", 0, 0);
        if (!config)
            return;
        node_add(c, identity(module->builtin), module->builtin, module->name, module->udp_default, config, 0, 0);
        c->builtin_nodes++;
    }
    c->image->direct_target = cfg_target(c, "DIRECT");
    if (c->image->snapshot.mode == SOLARIS_MODE_DIRECT && !c->image->direct_target)
        cfg_fail(c, get(general, "mode"), "General.mode", SOLARIS_ENOTSUP, cfg_trimmed_outbound("DIRECT"));
    if (proxies && !null_value(proxies)) {
        if (proxies->kind != CFG_SEQUENCE)
            cfg_fail(c, proxies, "Proxy", SOLARIS_EINVAL, "expected a sequence");
        else {
            size_t i = 0;
            for (cfg_node_t *item = proxies->children; item; item = item->next)
                node_compile(c, item, i++);
        }
    }
    groups_compile(c, get(root, "Proxy Group"), get(general, "mode"));
    if (solaris_chain_config && !c->errors)
        solaris_chain_config->compile(c);
    rules_compile(c, get(root, "Rule"), general);
    if (solaris_dns_config_module)
        solaris_dns_config_module->compile(c, root);
    else {
        const char *const dns_sections[] = {"DNS", "DNS Policy", "Host"};
        for (size_t i = 0; i < sizeof(dns_sections) / sizeof(*dns_sections); ++i) {
            cfg_node_t *section = get(root, dns_sections[i]);
            if (section)
                cfg_fail(c, section, dns_sections[i], SOLARIS_ENOTSUP, "DNS service is disabled in this build");
        }
    }
    listeners_compile(c, root, general);
    if (solaris_dns_config_module)
        solaris_dns_config_module->validate(c, root);
    uint64_t fingerprint = UINT64_C(14695981039346656037);
    for (size_t i = 0; i < c->image->snapshot.node_count; ++i) {
        fingerprint ^= c->image->nodes[i].id;
        fingerprint *= UINT64_C(1099511628211);
        fingerprint ^= identity(c->image->nodes[i].type);
        fingerprint ^= c->image->nodes[i].udp_enabled;
        fingerprint *= UINT64_C(1099511628211);
        fingerprint ^= c->image->nodes[i].underlying_id;
    }
    for (size_t i = 0; i < c->image->snapshot.group_count; ++i) {
        fingerprint ^= c->image->groups[i].id;
        fingerprint *= UINT64_C(1099511628211);
    }
    if (c->image->route_table) {
        fingerprint ^= solaris_route_table_fingerprint(c->image->route_table);
        fingerprint *= UINT64_C(1099511628211);
    }
    for (size_t i = 0; i < c->image->snapshot.listener_count; ++i) {
        fingerprint ^= c->image->listeners[i].id;
        fingerprint *= UINT64_C(1099511628211);
        fingerprint ^= c->image->listeners[i].listen.port;
    }
    fingerprint ^= (uint64_t)c->image->global_bypass << 8;
    c->image->snapshot.fingerprint = fingerprint ^ c->image->snapshot.mode;
}

/* Narrow shared field conversion for additional offline image components. */
cfg_node_t *cfg_field(cfg_node_t *map, const char *name) { return get(map, name); }
int cfg_is_null(const cfg_node_t *node) { return null_value(node); }
const char *cfg_text(cfg_context_t *c, cfg_node_t *map, const char *key, const char *path, int required, size_t limit,
                     int empty) {
    return text_field(c, map, key, path, required, limit, empty);
}
const char *cfg_string_value(cfg_context_t *c, cfg_node_t *node, const char *path, size_t limit, int empty) {
    return string_value(c, node, path, limit, empty);
}
int cfg_bool(cfg_context_t *c, cfg_node_t *map, const char *key, const char *path, int fallback) {
    return bool_field(c, map, key, path, fallback);
}
uint64_t cfg_uint(cfg_context_t *c, cfg_node_t *map, const char *key, const char *path, uint64_t fallback, uint64_t low,
                  uint64_t high, int required) {
    return uint_field(c, map, key, path, fallback, low, high, required);
}
void cfg_fields(cfg_context_t *c, cfg_node_t *map, const char *path, const char *const *names, size_t count) {
    fields_check(c, map, path, names, count);
}
