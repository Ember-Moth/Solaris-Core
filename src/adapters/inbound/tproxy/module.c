#include "adapters/inbound/tproxy/internal.h"
#include "api/common/error.h"

#ifdef SOLARIS_TPROXY_SUPPORTED
#include "contracts/flow/tcp.h"
#include "contracts/flow/udp.h"
#include "contracts/policy/sniff.h"
#include <assert.h>

enum { FLOW_LIMIT = 512, MAPPING_LIMIT = 64, REPLY_SOCKET_LIMIT = 256,
       PENDING_BYTES = 262144, PENDING_PACKETS = 64, IDLE_MS = 60000, OPEN_MS = 10000 };

typedef struct tproxy_config {
    int udp_relay;
    solaris_sniff_config_t *sniff;
} tproxy_config_t;
typedef struct tproxy_inbound tproxy_inbound_t;
typedef struct tcp_flow {
    struct tcp_flow *next;
    tproxy_inbound_t *inbound;
    solaris_tcp_relay_t *relay;
} tcp_flow_t;
struct tproxy_inbound {
    solaris_scope_t scope, *parent;
    solaris_inbound_instance_t *instance;
    solaris_status_t (*route)(void *, solaris_executor_t *, const solaris_inbound_request_t *, solaris_route_options_t *);
    solaris_tracker_t *tracker;
    solaris_udp_dispatcher_t *udp;
    solaris_udp_reply_endpoint_t reply;
    solaris_tproxy_cache_t sockets;
    tcp_flow_t *tcp;
    size_t tcp_count;
    uint64_t id;
    uint16_t port;
    int retired;
};

static solaris_status_t route(tproxy_inbound_t *in, const solaris_inbound_admission_t *admission,
    uint32_t protocol, const solaris_address_t *source, const solaris_address_t *destination,
    solaris_route_options_t *out)
{
    const solaris_inbound_request_t request = {.protocol = protocol, .network = protocol,
        .inbound_id = in->id, .source = *source, .destination = *destination};
    solaris_status_t rc = in->route(admission->context, in->scope.owner, &request, out);
    if (rc == SOLARIS_OK) {
        out->metadata.source = *source;
        out->metadata.destination = *destination;
        out->metadata.inbound_id = in->id;
        out->metadata.network = protocol;
        out->timeout_ms = OPEN_MS;
    }
    return rc;
}

static void tcp_closed(void *context, solaris_status_t status)
{
    tcp_flow_t *flow = context;
    (void)status;
    tproxy_inbound_t *in = flow->inbound;
    tcp_flow_t **link = &in->tcp;
    while (*link != flow) link = &(*link)->next;
    *link = flow->next;
    in->tcp_count--;
    solaris_memory_free(flow);
    solaris_scope_release(&in->scope);
}

static solaris_status_t accept_stream(void *context, const solaris_address_t *source, const solaris_address_t *local,
    solaris_stream_t *stream, solaris_stream_callbacks_t *callbacks, void **stream_context,
    const solaris_inbound_admission_t *admission)
{
    tproxy_inbound_t *in = context;
    (void)stream;
    if (in->retired || in->scope.cancelled) return SOLARIS_ECLOSED;
    /* The listener port is reserved. A direct connection to the listener
     * isn't a proxied connection and routing it could connect back to us. */
    if (!local->port || local->port == in->port) return SOLARIS_EACCESS;
    if (in->tcp_count == FLOW_LIMIT) return SOLARIS_EAGAIN;
    tcp_flow_t *flow = solaris_memory_allocate(solaris_executor_budget(in->scope.owner), sizeof(*flow));
    if (!flow) return SOLARIS_ENOMEM;
    flow->inbound = in;
    solaris_route_options_t selected = {0};
    solaris_status_t rc = route(in, admission, SOLARIS_INBOUND_TCP, source, local, &selected);
    if (rc == SOLARIS_OK) {
        const solaris_tcp_relay_options_t options = {.owner = in->scope.owner, .route = &selected,
            .tracker = in->tracker, .pending_byte_limit = PENDING_BYTES, .context = flow, .on_close = tcp_closed};
        rc = solaris_tcp_relay_prepare(&options, NULL, callbacks, stream_context, &flow->relay);
    }
    if (selected.release) selected.release(selected.context);
    if (rc != SOLARIS_OK) { solaris_memory_free(flow); return rc; }
    flow->next = in->tcp;
    in->tcp = flow;
    in->tcp_count++;
    solaris_scope_retain(&in->scope);
    return SOLARIS_OK;
}

static solaris_status_t udp_reply(void *context, uint64_t generation, const solaris_udp_key_t *key,
    const solaris_address_t *local, const solaris_buffer_t *payload, solaris_io_done_fn done, void *user)
{
    tproxy_inbound_t *in = context;
    if (in->scope.cancelled || generation != key->inbound_generation) return SOLARIS_ECLOSED;
    if (local->family != key->source.family) return SOLARIS_EINVAL;
    int fd = -1;
    solaris_status_t rc = solaris_tproxy_cache_get(&in->sockets, &key->source, local, &fd);
    if (rc == SOLARIS_OK) rc = solaris_tproxy_send_reply(fd, &key->source, payload);
    if (rc == SOLARIS_OK) done(user, rc);
    return rc;
}

static void udp_closed(void *context, const solaris_udp_key_t *key, const solaris_udp_snapshot_t *stats,
    solaris_status_t status)
{
    tproxy_inbound_t *in = context;
    (void)stats;
    (void)status;
    solaris_tproxy_cache_remove(&in->sockets, &key->source);
}

static void udp_drained(void *context)
{
    solaris_scope_release(&((tproxy_inbound_t *)context)->scope);
}

static void udp_sent(void *context, solaris_status_t status)
{
    (void)context;
    (void)status;
}

static solaris_status_t packet(void *context, const solaris_inbound_sender_t *sender, const solaris_address_t *peer,
    const solaris_buffer_t *buffer, const solaris_inbound_admission_t *admission)
{
    tproxy_inbound_t *in = context;
    if (!in->udp || in->retired || in->scope.cancelled) return SOLARIS_ECLOSED;
    const solaris_address_t *local = &sender->local;
    if (!local->port || local->port == in->port || local->family != peer->family) return SOLARIS_EACCESS;
    const solaris_udp_key_t key = {.inbound_id = in->id, .inbound_generation = in->reply.generation, .source = *peer};
    const solaris_slice_t payload = {buffer, 0, solaris_buffer_length(buffer)};
    solaris_route_options_t selected = {0};
    solaris_status_t rc = route(in, admission, SOLARIS_INBOUND_UDP, peer, local, &selected);
    if (rc == SOLARIS_OK)
        rc = solaris_udp_submit_routed(in->udp, &key, local, &payload, &in->reply, udp_sent, NULL, NULL, &selected);
    if (selected.release) selected.release(selected.context);
    return rc;
}

static void cancel(void *context)
{
    tproxy_inbound_t *in = context;
    if (in->udp) (void)solaris_udp_dispatcher_close(in->udp);
    for (tcp_flow_t *flow = in->tcp; flow; flow = flow->next) solaris_tcp_relay_close(flow->relay);
}
static void finished(void *context)
{
    tproxy_inbound_t *in = context;
    assert(!in->tcp);
    if (in->udp) {
        solaris_status_t rc = solaris_udp_dispatcher_destroy(in->udp);
        assert(rc == SOLARIS_OK); (void)rc;
    }
    solaris_tproxy_cache_remove(&in->sockets, NULL);
    if (in->instance) in->instance->state = NULL;
    solaris_scope_release(in->parent);
    solaris_memory_free(in);
}
static void retire(void *context) { ((tproxy_inbound_t *)context)->retired = 1; }
static void close_inbound(void *context) { solaris_scope_cancel(&((tproxy_inbound_t *)context)->scope); }

static solaris_status_t create(const void *opaque, const solaris_inbound_services_t *services,
    solaris_inbound_instance_t *instance, solaris_error_t *error)
{
    (void)error;
    static const solaris_inbound_ops_t ops = {.accept = accept_stream, .packet = packet, .retire = retire,
                                             .close = close_inbound};
    const tproxy_config_t *config = opaque;
    solaris_executor_t *owner = services->owner;
    solaris_budget_t *budget = solaris_executor_budget(owner);
    tproxy_inbound_t *in = solaris_memory_allocate(budget, sizeof(*in));
    if (!in) return SOLARIS_ENOMEM;
    *in = (tproxy_inbound_t){.parent = services->scope, .id = services->id, .port = services->bound.port,
        .tracker = services->tracker, .route = services->route,
        .sockets = {.budget = budget, .limit = REPLY_SOCKET_LIMIT, .open = solaris_tproxy_open_reply,
                    .close = solaris_tproxy_close_reply}};
    solaris_status_t rc = solaris_scope_init(&in->scope, owner, cancel, finished, in);
    if (rc != SOLARIS_OK) { solaris_memory_free(in); return rc; }
    solaris_scope_retain(in->parent);
    if (config->udp_relay) {
        const solaris_udp_dispatcher_options_t options = {.workers = &owner, .worker_count = 1, .budget = budget,
            .tracker = in->tracker, .association_limit = FLOW_LIMIT, .mapping_limit = MAPPING_LIMIT,
            .pending_byte_limit = PENDING_BYTES, .pending_packet_limit = PENDING_PACKETS,
            .idle_timeout_ms = IDLE_MS, .open_timeout_ms = OPEN_MS, .context = in,
            .on_close = udp_closed, .on_drained = udp_drained, .original_peer_only = 1};
        rc = solaris_udp_dispatcher_create(&options, &in->udp);
        if (rc != SOLARIS_OK) { close_inbound(in); return rc; }
        solaris_scope_retain(&in->scope);
        in->reply = (solaris_udp_reply_endpoint_t){.context = in, .generation = solaris_executor_generation(owner),
                                                  .send = udp_reply};
    }
    in->instance = instance;
    *instance = (solaris_inbound_instance_t){&ops, in};
    return SOLARIS_OK;
}

static solaris_status_t compile(const solaris_config_view_t *view, const solaris_inbound_compile_context_t *context,
    solaris_budget_t *budget, void **out, solaris_inbound_config_info_t *info, const solaris_config_sink_t *diag)
{
    (void)context;
    static const char *const fields[] = {"udp-relay"};
    const solaris_sniff_stage_t *sniff = solaris_sniff_stage;
    solaris_status_t rc = sniff ? sniff->check_fields(view, fields, 1, diag) :
        solaris_config_check_fields(view, fields, 1, diag);
    tproxy_config_t config = {0};
    if (rc == SOLARIS_OK) rc = solaris_config_bool(view, "udp-relay", 0, &config.udp_relay, diag);
    if (rc != SOLARIS_OK) return rc;
    tproxy_config_t *owned = solaris_memory_allocate(budget, sizeof(*owned));
    if (!owned) return SOLARIS_ENOMEM;
    if (sniff) rc = sniff->compile(view, budget, &config.sniff, diag);
    if (rc != SOLARIS_OK) { solaris_memory_free(owned); return rc; }
    *owned = config;
    info->sniff = config.sniff;
    info->udp_relay = config.udp_relay;
    info->transports = config.udp_relay ? SOLARIS_INBOUND_PAIRED : SOLARIS_INBOUND_STREAM;
    info->socket_profile = &solaris_tproxy_socket_profile;
    *out = owned;
    return SOLARIS_OK;
}

static void free_config(void *context)
{
    tproxy_config_t *config = context;
    if (!config) return;
    solaris_memory_free(config->sniff);
    solaris_memory_free(config);
}
#else
static const char unsupported[] = "TPROXY is not supported on this platform";
static solaris_status_t compile(const solaris_config_view_t *view, const solaris_inbound_compile_context_t *context,
    solaris_budget_t *budget, void **out, solaris_inbound_config_info_t *info, const solaris_config_sink_t *diag)
{
    (void)context; (void)budget; (void)out; (void)info;
    return solaris_config_fail(diag, view, NULL, SOLARIS_ENOTSUP, unsupported);
}
static solaris_status_t create(const void *config, const solaris_inbound_services_t *services,
    solaris_inbound_instance_t *instance, solaris_error_t *error)
{
    (void)config; (void)services; (void)instance;
    return solaris_error_set(error, SOLARIS_ENOTSUP, 0, unsupported);
}
static void free_config(void *config) { (void)config; }
#endif

const solaris_inbound_module_t solaris_inbound_tproxy = {
    .name = "tproxy", .transports = SOLARIS_INBOUND_STREAM, .address = 1,
    .compile = compile, .free_config = free_config, .create = create
};
