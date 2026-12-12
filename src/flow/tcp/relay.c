#include "contracts/flow/tcp.h"
#include "contracts/policy/sniff.h"
#include "observe/connections/tracker.h"
#include <assert.h>
#include <string.h>

typedef struct relay_side {
    struct solaris_tcp_relay *relay;
    struct relay_side *peer;
    solaris_stream_t *stream;
    const solaris_buffer_t *pending, *next;
    size_t offset, next_offset, inflight;
    int opened, reading, eof, shutdown_pending, shutdown_done;
} relay_side_t;
typedef struct relay_sniff {
    solaris_route_options_t route;
    solaris_buffer_t *prefix;
    uint32_t candidates;
} relay_sniff_t;
struct solaris_tcp_relay {
    solaris_scope_t scope;
    solaris_tcp_relay_options_t options;
    solaris_dial_plan_t plan;
    solaris_route_job_t *route;
    solaris_deadline_t *sniff_deadline;
    relay_sniff_t *sniff;
    solaris_route_lease_t restore_lease;
    solaris_tracked_flow_t *flow;
    relay_side_t side[2];
    relay_side_t *bridge_side;
    solaris_status_t status;
    int accepted, connect_delivered, failing, splice;
};
static void pump(relay_side_t *side);
static solaris_status_t start_route(solaris_tcp_relay_t *relay, const solaris_route_options_t *route);
static void free_sniff(relay_sniff_t *sniff)
{
    if (!sniff) return;
    if (sniff->route.release) sniff->route.release(sniff->route.context);
    solaris_buffer_release(sniff->prefix);
    solaris_memory_free(sniff);
}
static void fail(solaris_tcp_relay_t *relay, solaris_status_t status)
{
    if (!relay->scope.cancelled && !relay->failing) {
        relay->failing = 1;
        relay->status = status;
        if (!relay->connect_delivered) {
            relay->connect_delivered = 1;
            if (relay->options.on_connect)
                relay->options.on_connect(relay->options.context, status == SOLARIS_OK ? SOLARIS_ECLOSED : status);
        }
        solaris_scope_cancel(&relay->scope);
    }
}
static void cancel(void *context)
{
    solaris_tcp_relay_t *relay = context;
    if (relay->route) solaris_route_cancel(relay->route);
    if (relay->sniff_deadline) solaris_deadline_cancel(relay->sniff_deadline);
    free_sniff(relay->sniff); relay->sniff = NULL;
    if (relay->accepted && !relay->connect_delivered) {
        relay->connect_delivered = 1;
        if (relay->options.on_connect)
            relay->options.on_connect(relay->options.context, SOLARIS_ECANCELLED);
    }
    for (size_t i = 0; i < 2; ++i) {
        relay_side_t *side = &relay->side[i];
        if (side->stream) (void)solaris_stream_close(side->stream);
        solaris_buffer_release(side->pending); side->pending = NULL;
        solaris_buffer_release(side->next); side->next = NULL;
    }
}
static void finished(void *context)
{
    solaris_tcp_relay_t *relay = context;
    (void)solaris_dial_plan_release(&relay->plan);
    solaris_route_lease_release(&relay->restore_lease);
    solaris_tracker_finish(relay->flow, relay->status);
    if (relay->accepted) relay->options.on_close(relay->options.context, relay->status);
    solaris_memory_free(relay);
}
static void wrote(void *context, solaris_status_t status)
{
    relay_side_t *side = context;
    solaris_tcp_relay_t *relay = side->relay;
    assert(side->inflight > 0u);
    side->inflight--;
    if (status != SOLARIS_OK) fail(relay, status);
    pump(side);
    solaris_scope_release(&relay->scope);
}
static void shut(void *context, solaris_status_t status)
{
    relay_side_t *side = context;
    side->shutdown_pending = 0; side->shutdown_done = 1;
    if (status != SOLARIS_OK) fail(side->relay, status);
    else {
        solaris_tcp_relay_t *relay = side->relay;
        if (!relay->scope.cancelled && relay->side[0].eof && relay->side[1].eof &&
            relay->side[0].shutdown_done && relay->side[1].shutdown_done &&
            !relay->side[0].pending && !relay->side[1].pending) {
            if (relay->bridge_side) relay->options.bridge_drained(relay->bridge_side->stream);
            else fail(relay, SOLARIS_OK);
        }
    }
    solaris_scope_release(&side->relay->scope);
}
static solaris_status_t set_reading(relay_side_t *side, int enabled)
{
    if (side->reading == enabled) return SOLARIS_OK;
    solaris_status_t rc = solaris_stream_set_reading(side->stream, enabled);
    if (rc == SOLARIS_OK) side->reading = enabled;
    return rc;
}

static void pump(relay_side_t *side)
{
    solaris_tcp_relay_t *relay = side->relay;
    relay_side_t *peer = side->peer;
    if (relay->scope.cancelled || !peer->opened || !peer->stream ||
        (relay->bridge_side && side->inflight)) return;
    while (side->pending) {
        solaris_io_snapshot_t stats;
        solaris_status_t rc = solaris_stream_get_snapshot(peer->stream, &stats);
        if (rc != SOLARIS_OK) { fail(relay, rc); return; }
        size_t length = solaris_buffer_length(side->pending) - side->offset;
        int split = stats.max_message_bytes && length > stats.max_message_bytes;
        if (split) length = stats.max_message_bytes;
        if ((split || relay->bridge_side) && (rc = set_reading(side, 0)) != SOLARIS_OK) {
            fail(relay, rc); return;
        }
        /* The destination owns accepted buffers and accounts their bytes.
         * Keep at most one additional read buffer when it runs out of room. */
        if (side->inflight && stats.pending_bytes > relay->options.pending_byte_limit - length)
            rc = SOLARIS_EAGAIN;
        else {
            solaris_slice_t slice = { side->pending, side->offset, length };
            rc = solaris_stream_write(peer->stream, &slice, wrote, side);
        }
        if (rc != SOLARIS_OK) {
            if (rc == SOLARIS_EAGAIN) rc = set_reading(side, 0);
            if (rc != SOLARIS_OK) fail(relay, rc);
            return;
        }
        side->inflight++;
        solaris_scope_retain(&relay->scope);
        side->offset += length;
        if (split) return;
        solaris_buffer_release(side->pending);
        side->pending = side->next; side->offset = side->next_offset;
        side->next = NULL; side->next_offset = 0;
        if (relay->bridge_side) return;
    }
    if (side->eof) {
        if (!side->inflight && !side->shutdown_pending && !side->shutdown_done) {
            solaris_status_t rc = solaris_stream_shutdown_write(peer->stream, shut, side);
            if (rc == SOLARIS_OK) { side->shutdown_pending = 1; solaris_scope_retain(&relay->scope); }
            else if (rc != SOLARIS_EAGAIN) fail(relay, rc);
        }
    } else if (side->stream && side->opened) {
        if (peer == relay->bridge_side && !relay->options.bridge_want_writable(peer->stream)) return;
        solaris_status_t rc = set_reading(side, 1);
        if (rc != SOLARIS_OK) fail(relay, rc);
    }
}
static void end_sniff(solaris_tcp_relay_t *relay)
{
    relay_sniff_t *sniff = relay->sniff;
    relay->sniff = NULL;
    if (relay->sniff_deadline) solaris_deadline_cancel(relay->sniff_deadline);
    relay_side_t *side = &relay->side[0];
    solaris_status_t rc = set_reading(side, 0);
    if (rc == SOLARIS_OK && sniff->prefix && solaris_buffer_length(sniff->prefix)) {
        solaris_buffer_publish(sniff->prefix);
        side->pending = sniff->prefix;
        sniff->prefix = NULL;
    }
    if (rc == SOLARIS_OK) rc = start_route(relay, &sniff->route);
    free_sniff(sniff);
    if (rc != SOLARIS_OK) fail(relay, rc);
}
static void sniff_timeout(void *context, solaris_status_t status)
{
    solaris_tcp_relay_t *relay = context;
    relay->sniff_deadline = NULL;
    if (status == SOLARIS_OK && relay->sniff) end_sniff(relay);
    solaris_scope_release(&relay->scope);
}
static void begin_sniff(solaris_tcp_relay_t *relay)
{
    relay_sniff_t *sniff = relay->sniff;
    size_t capacity = sniff->route.sniff->prefix_limit;
    if (capacity > relay->options.pending_byte_limit) capacity = relay->options.pending_byte_limit;
    solaris_status_t rc = solaris_buffer_allocate(solaris_executor_budget(relay->scope.owner), capacity, &sniff->prefix);
    if (rc == SOLARIS_OK)
        rc = solaris_deadline_start(relay->scope.owner, sniff->route.sniff->timeout_ms, sniff_timeout,
                                    relay, &relay->sniff_deadline);
    if (rc != SOLARIS_OK) { end_sniff(relay); return; }
    solaris_scope_retain(&relay->scope);
    rc = set_reading(&relay->side[0], 1);
    if (rc != SOLARIS_OK) fail(relay, rc);
}
static void sniff_received(relay_side_t *side, const solaris_buffer_t *buffer)
{
    relay_sniff_t *sniff = side->relay->sniff;
    size_t size = solaris_buffer_length(buffer), used = solaris_buffer_length(sniff->prefix);
    size_t room = solaris_buffer_capacity(sniff->prefix) - used;
    size_t copy = size < room ? size : room;
    uint8_t *data = solaris_buffer_mutable_data(sniff->prefix);
    memcpy(data + used, solaris_buffer_data(buffer), copy);
    solaris_status_t rc = solaris_buffer_set_length(sniff->prefix, used + copy);
    assert(rc == SOLARIS_OK); (void)rc;
    solaris_sniff_result_t result = sniff->route.sniff->apply(&sniff->route, &sniff->candidates, data, used + copy);
    if (result == SOLARIS_SNIFF_MORE && copy < room) return;
    if (copy < size) {
        side->next = buffer; side->next_offset = copy;
        solaris_buffer_retain(buffer);
    }
    end_sniff(side->relay);
}
static void opened(void *context, solaris_stream_t *stream, solaris_status_t status);
static void received(void *context, solaris_stream_t *stream, const solaris_buffer_t *buffer)
{
    relay_side_t *side = context; (void)stream;
    if (side->relay->scope.cancelled) return;
    if (side->pending || solaris_buffer_length(buffer) > side->relay->options.pending_byte_limit) {
        fail(side->relay, SOLARIS_EOVERFLOW); return;
    }
    if (!solaris_buffer_length(buffer)) return;
    if (side == &side->relay->side[0] && side->relay->sniff) { sniff_received(side, buffer); return; }
    side->pending = buffer; side->offset = 0; solaris_buffer_retain(buffer);
    pump(side);
}
static void stream_eof(void *context, solaris_stream_t *stream)
{
    relay_side_t *side = context; (void)stream;
    side->eof = 1;
    side->reading = 0;
    if (side == &side->relay->side[0] && side->relay->sniff) end_sniff(side->relay);
    pump(side);
}
static void writable(void *context, solaris_stream_t *stream)
{
    relay_side_t *side = context; (void)stream;
    pump(side->peer);
}
static void closed(void *context, solaris_stream_t *stream, solaris_status_t status)
{
    relay_side_t *side = context; (void)stream;
    side->stream = NULL;
    /* A real socket may close itself after both wire half-closes even when
     * its peer's shutdown is still in the bridge or a stack write queue. */
    if (status != SOLARIS_OK || !side->eof || !side->peer->shutdown_done || side == side->relay->bridge_side)
        fail(side->relay, status);
    solaris_scope_release(&side->relay->scope);
}
static const solaris_stream_callbacks_t callbacks = { opened, received, stream_eof, writable, closed };
static void open_outbound(solaris_tcp_relay_t *relay)
{
    if (!relay->side[0].opened || !relay->plan.outbound) return;
    if (solaris_tracker_flow_closing(relay->flow)) { fail(relay, SOLARIS_ECANCELLED); return; }
    solaris_status_t rc = solaris_outbound_open_stream(relay->plan.outbound, &relay->options.destination,
        &callbacks, &relay->side[1], &relay->side[1].stream);
    if (rc != SOLARIS_OK) { fail(relay, rc); return; }
    solaris_scope_retain(&relay->scope);
}
static void routed(void *context, solaris_status_t status, solaris_route_result_t *result)
{
    solaris_tcp_relay_t *relay = context;
    relay->route = NULL;
    if (!relay->scope.cancelled) {
        if (status == SOLARIS_OK && relay->flow)
            status = solaris_tracker_attach_plan(relay->flow, &result->plan, result, &relay->plan);
        else if (status == SOLARIS_OK) status = solaris_route_result_take_plan(result, &relay->plan);
        if (status == SOLARIS_OK) {
            solaris_route_result_take_lease(result, &relay->restore_lease);
            relay->options.destination = result->dial_target;
            open_outbound(relay);
        } else fail(relay, status);
    }
    solaris_scope_release(&relay->scope);
}
static solaris_status_t start_route(solaris_tcp_relay_t *relay, const solaris_route_options_t *route)
{
    solaris_route_options_t options = *route;
    options.done = routed; options.user = relay;
    solaris_status_t rc = solaris_route_start(&options, &relay->route);
    if (rc == SOLARIS_OK) solaris_scope_retain(&relay->scope);
    return rc;
}
static void opened(void *context, solaris_stream_t *stream, solaris_status_t status)
{
    relay_side_t *side = context;
    solaris_tcp_relay_t *relay = side->relay;
    side->stream = stream; side->opened = status == SOLARIS_OK;
    if (relay->scope.cancelled) { (void)solaris_stream_close(stream); return; }
    if (status != SOLARIS_OK) { fail(relay, status); return; }
    solaris_status_t paused = solaris_stream_set_reading(stream, 0);
    if (paused != SOLARIS_OK) { fail(relay, paused); return; }
    if (relay->splice) {
        pump(side); pump(side->peer);
    } else if (side == &relay->side[0]) {
        if (relay->sniff) begin_sniff(relay);
        else open_outbound(relay);
    } else {
        if (solaris_tracker_flow_closing(relay->flow)) { fail(relay, SOLARIS_ECANCELLED); return; }
        solaris_tracker_flow_open(relay->flow);
        relay->connect_delivered = 1;
        if (relay->options.on_connect) relay->options.on_connect(relay->options.context, SOLARIS_OK);
        pump(side); pump(side->peer);
    }
}
static void observed_close(void *context)
{
    solaris_tcp_relay_close(context);
}
static solaris_status_t prepare(const solaris_tcp_relay_options_t *options,
    solaris_dial_plan_t *plan, solaris_stream_callbacks_t *inbound_callbacks, void **context,
    solaris_tcp_relay_t **out, int splice)
{
    if (!out) return SOLARIS_EINVAL;
    *out = NULL;
    if (!options || !options->owner || !options->on_close || !options->pending_byte_limit ||
        !inbound_callbacks || !context ||
        ((options->bridge_want_writable == NULL) != (options->bridge_drained == NULL)) ||
        (splice ? options->route != NULL || plan != NULL || !options->bridge_drained :
        (options->route ? plan != NULL : (!plan || !plan->outbound || !options->destination.port || options->tracker))))
        return SOLARIS_EINVAL;
    if (!solaris_executor_is_owner(options->owner) ||
        (!splice && (options->route ? options->route->owner != options->owner : plan->outbound->owner != options->owner)))
        return SOLARIS_ETHREAD;
    solaris_tcp_relay_t *relay = solaris_memory_allocate(solaris_executor_budget(options->owner), sizeof(*relay));
    if (!relay) return SOLARIS_ENOMEM;
    memset(relay, 0, sizeof(*relay)); relay->options = *options;
    solaris_status_t rc = solaris_scope_init(&relay->scope, options->owner, cancel, finished, relay);
    if (rc != SOLARIS_OK) { solaris_memory_free(relay); return rc; }
    relay->options.route = NULL;
    relay->splice = splice;
    if (options->bridge_drained) relay->bridge_side = &relay->side[splice ? 1 : 0];
    relay->status = SOLARIS_ECANCELLED;
    if (options->route) {
        solaris_route_options_t route = *options->route;
        if (options->tracker) {
            const solaris_flow_metadata_t *m = &route.metadata;
            const solaris_observe_options_t observe = {.kind = SOLARIS_FLOW_STREAM, .purpose = SOLARIS_FLOW_USER,
                .target = m->destination, .source = m->source, .network = SOLARIS_NETWORK_TCP,
                .config_revision = m->config_revision, .selection_revision = m->selection_revision,
                .inbound_id = m->inbound_id, .rule_index = UINT64_MAX};
            rc = solaris_tracker_admit(options->tracker, options->owner, &observe, observed_close, relay,
                                        &relay->flow, &route.metadata.connection_id);
        }
        if (rc == SOLARIS_OK && ((route.retain == NULL) == (route.release == NULL))) {
            uint32_t candidates = solaris_sniff_candidates(&route);
            if (candidates) {
                relay->sniff = solaris_memory_allocate(solaris_executor_budget(options->owner), sizeof(*relay->sniff));
                if (relay->sniff) {
                    *relay->sniff = (relay_sniff_t){.route = route, .candidates = candidates};
                    if (route.retain) route.retain(route.context);
                }
            }
        }
        if (rc == SOLARIS_OK && !relay->sniff) rc = start_route(relay, &route);
        if (rc != SOLARIS_OK) { relay->status = rc; solaris_scope_cancel(&relay->scope); return rc; }
    } else if (!splice) {
        relay->plan = *plan; memset(plan, 0, sizeof(*plan));
    }
    relay->accepted = 1;
    relay->side[0].relay = relay; relay->side[1].relay = relay;
    relay->side[0].peer = &relay->side[1]; relay->side[1].peer = &relay->side[0];
    solaris_scope_retain(&relay->scope); /* promised inbound lifecycle */
    *inbound_callbacks = callbacks; *context = &relay->side[0]; *out = relay;
    if (splice) {
        solaris_scope_retain(&relay->scope);
        inbound_callbacks[1] = callbacks;
        context[1] = &relay->side[1];
    }
    return SOLARIS_OK;
}
solaris_status_t solaris_tcp_relay_prepare(const solaris_tcp_relay_options_t *options,
    solaris_dial_plan_t *plan, solaris_stream_callbacks_t *inbound_callbacks, void **context,
    solaris_tcp_relay_t **out)
{
    return prepare(options, plan, inbound_callbacks, context, out, 0);
}
solaris_status_t solaris_tcp_relay_prepare_splice(const solaris_tcp_relay_options_t *options,
    solaris_stream_callbacks_t endpoints[2], void *contexts[2], solaris_tcp_relay_t **out)
{
    return prepare(options, NULL, endpoints, contexts, out, 1);
}
void solaris_tcp_relay_close(solaris_tcp_relay_t *relay)
{ if (relay && solaris_executor_is_owner(relay->scope.owner)) fail(relay, SOLARIS_ECANCELLED); }
