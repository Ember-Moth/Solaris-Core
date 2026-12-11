#include "adapters/inbound/tun/tcp_bridge.h"
#include "transport/stream/bridge.h"
#include <assert.h>

typedef struct split_flow {
    solaris_executor_t *stack_owner;
    solaris_stream_bridge_t *bridge;
    solaris_route_options_t route;
    solaris_tcp_relay_options_t options;
    solaris_deferred_t ack;
    solaris_status_t stack_status, flow_status;
    int stack_done, flow_done, accepted;
} split_flow_t;

/* Completion bookkeeping and the TUN reference live on the stack owner.
 * The flow owner writes only flow_status, before giving the reserved ACK away. */
static void complete(split_flow_t *split)
{
    if (!split->stack_done || !split->flow_done) return;
    solaris_status_t status = split->flow_status;
    if (status == SOLARIS_OK || status == SOLARIS_ECANCELLED)
        status = split->stack_status == SOLARIS_OK ? status : split->stack_status;
    if (split->accepted) split->options.on_close(split->options.context, status);
    solaris_memory_free(split);
}

static void ack_flow(void *context)
{
    split_flow_t *split = context;
    split->flow_done = 1;
    complete(split);
}

static void flow_done(void *context, solaris_status_t status)
{
    split_flow_t *split = context;
    split->flow_status = status;
    solaris_status_t rc = solaris_executor_defer(split->stack_owner, &split->ack);
    assert(rc == SOLARIS_OK); (void)rc;
}

static void stack_done(void *context, solaris_status_t status)
{
    split_flow_t *split = context;
    split->stack_status = status;
    split->stack_done = 1;
    complete(split);
}

static void attach_flow(void *context, solaris_status_t status)
{
    split_flow_t *split = context;
    if (status == SOLARIS_OK) {
        solaris_stream_callbacks_t callbacks;
        void *user;
        solaris_tcp_relay_t *relay;
        solaris_tcp_relay_options_t options = split->options;
        options.owner = split->route.owner;
        options.route = &split->route;
        options.context = split;
        options.on_close = flow_done;
        options.bridge_want_writable = solaris_stream_bridge_want_writable;
        options.bridge_drained = solaris_stream_bridge_drained;
        status = solaris_tcp_relay_prepare(&options, NULL, &callbacks, &user, &relay);
        if (status == SOLARIS_OK) {
            solaris_stream_t *stream;
            status = solaris_stream_bridge_attach(split->bridge, 1u, options.owner, &callbacks, user, &stream);
            if (status != SOLARIS_OK) callbacks.on_close(user, NULL, status);
            /* Relay on_close, not this attach task, owns the ACK now. */
            if (split->route.release) split->route.release(split->route.context);
            solaris_stream_bridge_release(split->bridge);
            return;
        }
    }
    if (split->route.release) split->route.release(split->route.context);
    solaris_stream_bridge_release(split->bridge);
    flow_done(split, status);
}

solaris_status_t solaris_tun_tcp_bridge_prepare(const solaris_tcp_relay_options_t *options,
    const solaris_route_options_t *route, solaris_stream_callbacks_t *callbacks,
    void **stream_context, solaris_tcp_relay_t **out)
{
    *out = NULL;
    solaris_budget_t *budget = solaris_executor_budget(options->owner);
    split_flow_t *split = solaris_memory_allocate(budget, sizeof(*split));
    if (!split) return SOLARIS_ENOMEM;
    *split = (split_flow_t){.stack_owner = options->owner, .route = *route, .options = *options,
        .ack = {.run = ack_flow, .context = split}};
    /* The real source can emit at most one 64 KiB chunk before pausing.
     * The relay holds one such read while its write drains. */
    const solaris_stream_bridge_options_t bounds = {.budget = budget, .byte_limit = options->pending_byte_limit,
        .request_limit = 2u, .max_chunk_size = 65536u};
    solaris_status_t rc = solaris_stream_bridge_create(&bounds, &split->bridge);
    if (rc != SOLARIS_OK) { solaris_memory_free(split); return rc; }
    solaris_tcp_relay_options_t splice_options = {.owner = options->owner,
        .pending_byte_limit = options->pending_byte_limit, .context = split, .on_close = stack_done,
        .bridge_want_writable = solaris_stream_bridge_want_writable, .bridge_drained = solaris_stream_bridge_drained};
    solaris_stream_callbacks_t splice_callbacks[2];
    void *contexts[2];
    solaris_tcp_relay_t *splice;
    rc = solaris_tcp_relay_prepare_splice(&splice_options, splice_callbacks, contexts, &splice);
    if (rc != SOLARIS_OK) {
        solaris_stream_bridge_release(split->bridge);
        solaris_memory_free(split);
        return rc;
    }
    solaris_stream_t *stream;
    rc = solaris_stream_bridge_attach(split->bridge, 0u, options->owner, &splice_callbacks[1], contexts[1], &stream);
    if (rc != SOLARIS_OK) splice_callbacks[1].on_close(contexts[1], NULL, rc);
    else {
        if (route->retain) route->retain(route->context);
        rc = solaris_executor_post(route->owner, attach_flow, split);
        if (rc != SOLARIS_OK && route->release) route->release(route->context);
    }
    if (rc != SOLARIS_OK) {
        solaris_stream_bridge_release(split->bridge);
        split->flow_done = 1;
        splice_callbacks[0].on_close(contexts[0], NULL, rc);
        return rc;
    }
    split->accepted = 1;
    *callbacks = splice_callbacks[0]; *stream_context = contexts[0]; *out = splice;
    return SOLARIS_OK;
}
