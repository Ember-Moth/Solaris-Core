#include "contracts/config/chain.h"
#include "contracts/io/carrier.h"

/* Runtime half of the proxy_chain module: picks the instance of a chained
 * node for the current selection and dials its server through the hop. */
static size_t select_slot(const solaris_config_t *image, const solaris_config_chain_t *chain, size_t node,
                          const solaris_chain_resolver_t *resolver, unsigned depth)
{
    size_t count;
    const solaris_config_node_t *nodes = solaris_config_nodes(image, &count);
    const solaris_config_chain_node_t *layout = &chain->nodes[node];
    uint64_t leaf = nodes[node].underlying_id;
    if (!leaf)
        return layout->first;
    if (depth >= SOLARIS_CHAIN_HOP_LIMIT)
        return SIZE_MAX;
    if (resolver && resolver->resolve) {
        /* A FLOW group hashes the hop by the server this node dials. */
        solaris_flow_metadata_t flow = {.destination = layout->server};
        if (resolver->source)
            flow.source = *resolver->source;
        leaf = resolver->resolve(resolver->context, leaf, &flow);
    }
    size_t index = 0;
    while (index < count && nodes[index].id != leaf)
        ++index;
    size_t via = index < count ? select_slot(image, chain, index, resolver, depth + 1) : SIZE_MAX;
    for (size_t slot = layout->first; via != SIZE_MAX && slot < layout->first + layout->count; ++slot)
        if (chain->slots[slot].via == via)
            return slot;
    return SIZE_MAX;
}
static size_t select_instance(const solaris_config_t *image, size_t node, const solaris_chain_resolver_t *resolver)
{
    const solaris_config_chain_t *chain = solaris_config_chain(image);
    return chain ? select_slot(image, chain, node, resolver, 0) : node;
}

/* The hop is a guarded outbound: retirement reports no capabilities, and a
 * hop without udp-relay reports no datagram bits. */
static solaris_status_t hop_check(solaris_outbound_t *hop, uint32_t need, uint32_t *caps)
{
    solaris_status_t rc = solaris_outbound_capabilities(hop, caps);
    if (rc != SOLARIS_OK)
        return rc;
    if (!*caps)
        return SOLARIS_ECLOSED;
    return (*caps & need) == need ? SOLARIS_OK : SOLARIS_ENOTSUP;
}
static solaris_status_t open_stream(void *context, solaris_executor_t *owner, const solaris_dialer_options_t *options,
                                    const solaris_address_t *peer, const solaris_stream_callbacks_t *callbacks,
                                    void *callback_context, solaris_stream_t **out)
{
    solaris_outbound_t *hop = context;
    uint32_t caps;
    *out = NULL;
    /* The server name goes to the hop unresolved: no local lookup. */
    solaris_status_t rc = hop_check(hop, SOLARIS_OUTBOUND_STREAM |
        (peer->family == SOLARIS_ADDRESS_DOMAIN ? (uint32_t)SOLARIS_OUTBOUND_STREAM_DOMAIN : 0u), &caps);
    return rc != SOLARIS_OK ? rc
                            : solaris_outbound_stream_carrier(hop, owner, options, peer, callbacks, callback_context, out);
}
static solaris_status_t open_datagram(void *context, solaris_executor_t *owner, const solaris_dialer_options_t *options,
                                      uint32_t family, const solaris_datagram_callbacks_t *callbacks,
                                      void *callback_context, solaris_datagram_t **out)
{
    solaris_outbound_t *hop = context;
    uint32_t caps;
    *out = NULL;
    solaris_status_t rc = hop_check(hop, SOLARIS_OUTBOUND_DATAGRAM |
        (family == SOLARIS_ADDRESS_DOMAIN ? (uint32_t)SOLARIS_OUTBOUND_DATAGRAM_DOMAIN : 0u), &caps);
    return rc != SOLARIS_OK ? rc
                            : solaris_outbound_datagram_carrier(hop, owner, options, family, callbacks, callback_context,
                                                                out);
}
static void bind(solaris_outbound_t *hop, solaris_module_services_t *services)
{
    services->carrier = (solaris_stream_factory_t){.context = hop, .open = open_stream};
    services->datagram = (solaris_datagram_factory_t){.context = hop, .open = open_datagram};
}

const solaris_chain_runtime_t solaris_builtin_chain_runtime = {.select = select_instance, .bind = bind};
