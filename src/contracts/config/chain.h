#ifndef SOLARIS_CONFIG_CHAIN_H
#define SOLARIS_CONFIG_CHAIN_H
#include "contracts/config/image.h"
#include "contracts/module/module.h"
#include "contracts/policy/route.h"
#include <solaris/observe.h>

/* Proxy chaining (the proxy_chain module). A chained node is instantiated
 * once per path its underlying hops can take: an underlying group fans out to
 * its leaves, each of which may be chained again. Every path is a separate
 * outbound instance (its own pools and sessions), so a new selection moves new
 * flows to another instance and never redirects a live one. */
enum {
    SOLARIS_CHAIN_HOP_LIMIT = SOLARIS_CONNECTION_HOP_LIMIT,
    /* Instances of chained nodes per configuration, summed over all paths. */
    SOLARIS_CHAIN_INSTANCE_LIMIT = 1024
};

/* One outbound instance of image node `node`. via is the slot whose outbound
 * carries this one, SIZE_MAX for an unchained node; physical means the hop is
 * a local outbound (DIRECT), so the instance dials its server itself. hop_ids
 * lists the hop nodes, first dialed first. A slot's via precedes it. */
typedef struct solaris_config_chain_slot {
    size_t node, via;
    int physical;
    uint32_t hop_count;
    uint64_t hop_ids[SOLARIS_CHAIN_HOP_LIMIT];
} solaris_config_chain_slot_t;
/* A node's contiguous slots and its server, the flow destination when an
 * underlying FLOW group (load-balance) chooses a hop. */
typedef struct solaris_config_chain_node {
    size_t first, count;
    solaris_address_t server;
} solaris_config_chain_node_t;
typedef struct solaris_config_chain {
    size_t slot_count;
    const solaris_config_chain_slot_t *slots;
    const solaris_config_chain_node_t *nodes; /* one per image node */
} solaris_config_chain_t;

/* Resolves a node or group id to the selected leaf node id (zero: none) with
 * the caller's control view; flow carries the hop's own destination. */
typedef struct solaris_chain_resolver {
    uint64_t (*resolve)(void *context, uint64_t target, const solaris_flow_metadata_t *flow);
    void *context;
    const solaris_address_t *source; /* optional, for sticky hashing */
} solaris_chain_resolver_t;

/* Runtime half, NULL when the module is pruned (no image then has a layout).
 * select returns the slot of image node `node` for the current selection, or
 * SIZE_MAX when an underlying group has no usable member. bind makes a
 * slot's carrier and datagram factories dial through `hop`, which outlives
 * every channel of that slot. */
typedef struct solaris_chain_runtime {
    size_t (*select)(const solaris_config_t *image, size_t node, const solaris_chain_resolver_t *resolver);
    void (*bind)(solaris_outbound_t *hop, solaris_module_services_t *services);
} solaris_chain_runtime_t;
extern const solaris_chain_runtime_t *const solaris_chain_runtime;

#endif
