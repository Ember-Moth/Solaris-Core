#ifndef SOLARIS_CONFIG_IMAGE_H
#define SOLARIS_CONFIG_IMAGE_H
#include <solaris/config.h>
#include "contracts/module/config.h"
#include "contracts/policy/route.h"

typedef struct solaris_config_node {
    uint64_t id;
    const char *name, *type;
    uint32_t udp_enabled;
    /* The node's compiled module configuration, produced once at offline
     * compile by the module named in type and owned by the image: immutable,
     * shared by every prepare of this image, zeroized by the module when the
     * image is released. type is the public [Proxy] protocol word. */
    solaris_module_config_t *module;
    /* SOLARIS_MODULE_REQUIRES_* bits copied from the compiled configuration;
     * prepare checks them against host input (the TLS trust bundle) without
     * ever recompiling the node. */
    uint32_t requirements;
    /* The configured server text (numeric address or name) of a module that
     * takes an address positional; NULL for local modules. Owned by the image
     * and used only by protocol-neutral checks such as DNS dependency cycles. */
    const char *server;
    uint32_t line, column;
} solaris_config_node_t;
typedef struct solaris_config_group {
    uint64_t id;
    const char *name;
    const uint64_t *members;
    size_t member_count;
    uint64_t selected_id;
} solaris_config_group_t;
typedef struct solaris_config_auth { const char *username, *password; } solaris_config_auth_t;
typedef struct solaris_config_listener {
    uint64_t id;
    const char *name;
    /* SOLARIS_LISTENER_*; DNS uses both TCP and UDP on the same endpoint. */
    uint32_t protocol, udp;
    solaris_address_t listen;
    const solaris_config_auth_t *auth;
    size_t auth_count;
} solaris_config_listener_t;
/* Borrowed accessors require the caller to hold a config reference. IDs are
 * stable name-derived identities (collisions rejected), always qualified by
 * runtime config revision in public control and observation operations. */
const solaris_config_node_t *solaris_config_nodes(const solaris_config_t *config, size_t *count);
const solaris_config_group_t *solaris_config_groups(const solaris_config_t *config, size_t *count);
const solaris_route_rule_t *solaris_config_rules(const solaris_config_t *config, size_t *count);
const solaris_config_listener_t *solaris_config_listeners(const solaris_config_t *config, size_t *count);
uint64_t solaris_config_direct_target(const solaris_config_t *config);
uint64_t solaris_config_global_target(const solaris_config_t *config);
const char *solaris_config_base_directory(const solaris_config_t *config);
const char *solaris_config_source_name(const solaris_config_t *config);
#endif
