#ifndef SOLARIS_CONFIG_IMAGE_H
#define SOLARIS_CONFIG_IMAGE_H
#include <solaris/config.h>
#include "contracts/module/config.h"
#include "contracts/inbound/module.h"
#include "contracts/policy/group.h"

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
    /* The node or group this node dials its server through (proxy_chain
     * module, `underlying-proxy`); zero dials physically. */
    uint64_t underlying_id;
    /* Dialing this node needs a proxy-server name lookup: its own server name
     * when it dials physically, otherwise that of its underlying hops. */
    int server_lookup;
    uint32_t line, column;
} solaris_config_node_t;
typedef struct solaris_config_group {
    uint64_t id;
    const char *name;
    const uint64_t *members;
    const size_t *member_groups; /* SIZE_MAX denotes a leaf. */
    size_t member_count;
    uint64_t selected_id; /* Initial choice; zero for FLOW groups. */
    const solaris_group_module_t *module;
    solaris_group_options_t *config;
    int server_lookup; /* Some reachable leaf requires proxy-server DNS. */
} solaris_config_group_t;
typedef struct solaris_config_listener {
    uint64_t id;
    const char *name;
    solaris_address_t listen;
    const solaris_inbound_module_t *module;
    void *config; /* Owned by the image; immutable after compile. */
    solaris_inbound_config_info_t info;
} solaris_config_listener_t;
/* Borrowed accessors require the caller to hold a config reference. IDs are
 * stable name-derived identities (collisions rejected), always qualified by
 * runtime config revision in public control and observation operations. */
const solaris_config_node_t *solaris_config_nodes(const solaris_config_t *config, size_t *count);
const solaris_config_group_t *solaris_config_groups(const solaris_config_t *config, size_t *count);
const size_t *solaris_config_group_order(const solaris_config_t *config); /* Child first. */
const solaris_route_table_t *solaris_config_route_table(const solaris_config_t *config);
const solaris_config_listener_t *solaris_config_listeners(const solaris_config_t *config, size_t *count);
uint64_t solaris_config_direct_target(const solaris_config_t *config);
/* Outbound instance layout of a configuration with chained nodes; NULL when
 * no node names an underlying proxy (one instance per node). */
const struct solaris_config_chain *solaris_config_chain(const solaris_config_t *config);
uint64_t solaris_config_global_target(const solaris_config_t *config);
/* [General] global-bypass-private: in global mode, private and special
 * destinations go to the direct target instead of GLOBAL. */
int solaris_config_global_bypass(const solaris_config_t *config);
const char *solaris_config_base_directory(const solaris_config_t *config);
const char *solaris_config_source_name(const solaris_config_t *config);
#endif
