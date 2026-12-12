#include "contracts/inbound/tun.h"
#include "adapters/inbound/tun/tcp_bridge.h"
#include "solaris/engine.h"
#include "contracts/flow/udp.h"
#include "codec/ip/packet.h"
#include "contracts/dns/module.h"
#include <assert.h>
#include <string.h>
#include <uv.h>

typedef struct tcp_entry {
    struct tcp_entry *next;
    struct solaris_tun *tun;
    solaris_tcp_relay_t *relay;
} tcp_entry_t;
struct solaris_tun {
    solaris_scope_t scope;
    solaris_tun_options_t options;
    solaris_executor_t *workers[SOLARIS_MAX_IO_WORKERS];
    solaris_tun_stack_t *stack;
    solaris_tun_device_t *device;
    solaris_udp_dispatcher_t *udp;
    solaris_udp_reply_endpoint_t reply;
    solaris_deferred_t udp_drained;
    uv_mutex_t reply_mutex;
    size_t reply_packets, reply_bytes; /* Protected by reply_mutex, including during stop. */
    size_t ingress_packets, ingress_bytes; /* Stack owner only. */
    solaris_inbound_instance_t dns;
    tcp_entry_t *tcp;
    solaris_tun_snapshot_t stats;
    solaris_status_t status;
    uint32_t fragment_id;
    int accepted, input_active, emitting;
    solaris_address_t dns_targets[];
};
static void close_with_status(solaris_tun_t *tun, solaris_status_t status)
{
    if (tun->scope.cancelled) return;
    tun->status = status;
    solaris_scope_cancel(&tun->scope);
}
static void cancel(void *context)
{
    solaris_tun_t *tun = context;
    tun->stats.closing = 1;
    if (tun->dns.state) tun->dns.ops->close(tun->dns.state);
    if (tun->device) solaris_tun_device_close(tun->device);
    if (tun->stack) tun->stack->ops->close(tun->stack->state);
    if (tun->udp) (void)solaris_udp_dispatcher_close(tun->udp);
    for (tcp_entry_t *entry = tun->tcp; entry; entry = entry->next) solaris_tcp_relay_close(entry->relay);
}
static void finished(void *context)
{
    solaris_tun_t *tun = context;
    assert(!tun->device && !tun->stack && !tun->tcp && !tun->dns.state);
    if (tun->udp) {
        solaris_status_t rc = solaris_udp_dispatcher_destroy(tun->udp);
        assert(rc == SOLARIS_OK); (void)rc;
    }
    assert(!tun->reply_packets && !tun->ingress_packets);
    uv_mutex_destroy(&tun->reply_mutex);
    if (tun->accepted) tun->options.on_close(tun->options.context, &tun->stats, tun->status);
    if (tun->options.parent) solaris_scope_release(tun->options.parent);
    solaris_memory_free(tun);
}
static solaris_status_t emit(void *context, const solaris_buffer_t *packet)
{
    solaris_tun_t *tun = context;
    size_t length = solaris_buffer_length(packet);
    if (tun->scope.cancelled) return SOLARIS_ECLOSED;
    if (length > tun->options.mtu) return SOLARIS_EMSGSIZE;
    if (!tun->device && !tun->options.emit) return SOLARIS_EAGAIN;
    tun->emitting++;
    solaris_status_t rc = tun->device ? solaris_tun_device_write(tun->device, packet) :
        tun->options.emit(tun->options.context, packet);
    tun->emitting--;
    if (rc == SOLARIS_OK) { tun->stats.packets_out++; tun->stats.bytes_out += length; }
    else if (rc == SOLARIS_EAGAIN || rc == SOLARIS_ENOMEM) tun->stats.congested++;
    return rc;
}
static void tcp_closed(void *context, solaris_status_t status)
{
    tcp_entry_t *entry = context;
    solaris_tun_t *tun = entry->tun;
    tcp_entry_t **cursor = &tun->tcp;
    while (*cursor && *cursor != entry) cursor = &(*cursor)->next;
    assert(*cursor == entry); *cursor = entry->next;
    tun->stats.active_tcp--;
    if (status != SOLARIS_OK && status != SOLARIS_ECANCELLED) tun->stats.tcp_failed++;
    solaris_memory_free(entry);
    solaris_scope_release(&tun->scope);
}
static solaris_status_t capture(void *context, solaris_inbound_admission_t *out)
{
    solaris_tun_t *tun = context;
    return tun->scope.cancelled ? SOLARIS_ECLOSED : tun->options.capture(tun->options.context, out);
}
static solaris_status_t route_options(solaris_tun_t *tun, const solaris_inbound_admission_t *admission,
    solaris_executor_t *owner, uint32_t protocol, const solaris_address_t *source, const solaris_address_t *destination,
    solaris_route_options_t *out)
{
    const solaris_inbound_request_t request = {.protocol = protocol, .network = protocol,
        .inbound_id = tun->options.inbound_id, .source = *source, .destination = *destination};
    solaris_status_t rc = tun->options.route(admission->context, owner, &request, out);
    if (rc == SOLARIS_OK) {
        out->metadata.source = *source;
        out->metadata.destination = *destination;
        out->metadata.inbound_id = request.inbound_id;
        out->metadata.network = protocol;
        out->timeout_ms = tun->options.open_timeout_ms;
    }
    return rc;
}
static int dns_target(const solaris_tun_t *tun, const solaris_address_t *destination)
{
    for (size_t i = 0; i < tun->options.dns_target_count; ++i)
        if (solaris_address_equal(&tun->dns_targets[i], destination)) return 1;
    return 0;
}
static uint64_t hash_endpoint(uint64_t seed, const solaris_address_t *address)
{
    const uint64_t prime = UINT64_C(1099511628211);
    seed = (seed ^ address->family) * prime;
    for (size_t i = 0; i < (address->family == SOLARIS_ADDRESS_IPV4 ? 4u : 16u); ++i)
        seed = (seed ^ address->ip[i]) * prime;
    return (seed ^ address->port) * prime;
}
static solaris_status_t accept_tcp(void *context, const solaris_address_t *source,
    const solaris_address_t *destination, solaris_stream_t *stream, solaris_stream_callbacks_t *callbacks,
    void **stream_context, const solaris_inbound_admission_t *admission)
{
    solaris_tun_t *tun = context;
    if (tun->scope.cancelled) return SOLARIS_ECLOSED;
    if (dns_target(tun, destination))
        return tun->dns.ops->accept(tun->dns.state, source, destination, stream, callbacks, stream_context, admission);
    if (tun->stats.active_tcp >= tun->options.tcp_flow_limit) return SOLARIS_EAGAIN;
    tcp_entry_t *entry = solaris_memory_allocate(solaris_executor_budget(tun->scope.owner), sizeof(*entry));
    if (!entry) return SOLARIS_ENOMEM;
    memset(entry, 0, sizeof(*entry)); entry->tun = tun;
    uint64_t hash = hash_endpoint(hash_endpoint(tun->options.generation ^ tun->options.inbound_id, source),
                                  destination);
    solaris_executor_t *owner = tun->workers[hash % tun->options.worker_count];
    solaris_route_options_t route = {0};
    solaris_status_t rc = route_options(tun, admission, owner, SOLARIS_IP_TCP, source, destination, &route);
    if (rc == SOLARIS_OK) {
        const solaris_tcp_relay_options_t options = {.owner = tun->scope.owner, .route = &route,
            .tracker = tun->options.tracker, .pending_byte_limit = tun->options.pending_byte_limit,
            .context = entry, .on_close = tcp_closed};
        if (owner == tun->scope.owner)
            rc = solaris_tcp_relay_prepare(&options, NULL, callbacks, stream_context, &entry->relay);
        else rc = solaris_tun_tcp_bridge_prepare(&options, &route, callbacks, stream_context, &entry->relay);
        if (route.release) route.release(route.context);
    }
    if (rc != SOLARIS_OK) { solaris_memory_free(entry); return rc; }
    entry->next = tun->tcp; tun->tcp = entry; tun->stats.active_tcp++;
    solaris_scope_retain(&tun->scope);
    return SOLARIS_OK;
}
static void put16(uint8_t *p, uint16_t n) { p[0] = (uint8_t)(n >> 8u); p[1] = (uint8_t)n; }
static void put32(uint8_t *p, uint32_t n)
{ p[0] = (uint8_t)(n >> 24u); p[1] = (uint8_t)(n >> 16u); p[2] = (uint8_t)(n >> 8u); p[3] = (uint8_t)n; }
/* UDP replies originate here, so they may be fragmented to the host's MTU.
 * Partial emission is a dropped datagram, never a replay or an oversized TUN
 * write. Input fragmentation is rejected explicitly by the parser. */
static solaris_status_t emit_udp(solaris_tun_t *tun, const solaris_buffer_t *buffer)
{
    size_t length = solaris_buffer_length(buffer);
    const uint8_t *packet = solaris_buffer_data(buffer);
    if (length <= tun->options.mtu) return emit(tun, buffer);
    int v4 = (packet[0] >> 4u) == 4u;
    size_t header = v4 ? 20u : 40u, fragment_header = v4 ? 20u : 48u;
    size_t chunk = ((tun->options.mtu - fragment_header) / 8u) * 8u;
    uint32_t id = ++tun->fragment_id;
    for (size_t offset = 0; offset < length - header;) {
        size_t n = length - header - offset;
        if (n > chunk) n = chunk;
        int more = offset + n < length - header;
        solaris_buffer_t *fragment;
        solaris_status_t rc = solaris_buffer_allocate(solaris_executor_budget(tun->scope.owner), n + fragment_header, &fragment);
        if (rc != SOLARIS_OK) return rc;
        uint8_t *p = solaris_buffer_mutable_data(fragment);
        memcpy(p, packet, header);
        if (v4) {
            put16(p + 2, (uint16_t)(n + fragment_header)); put16(p + 4, (uint16_t)id);
            put16(p + 6, (uint16_t)((offset / 8u) | (more ? 0x2000u : 0u)));
            p[10] = p[11] = 0; put16(p + 10, solaris_ip_checksum(p, header));
        } else {
            p[6] = 44; put16(p + 4, (uint16_t)(n + 8u)); p[40] = SOLARIS_IP_UDP; p[41] = 0;
            put16(p + 42, (uint16_t)(offset | (more ? 1u : 0u))); put32(p + 44, id);
        }
        memcpy(p + fragment_header, packet + header + offset, n);
        (void)solaris_buffer_set_length(fragment, n + fragment_header);
        rc = emit(tun, fragment);
        solaris_buffer_release(fragment);
        if (rc != SOLARIS_OK) return rc;
        offset += n;
    }
    return SOLARIS_OK;
}
static solaris_status_t reply_packet(solaris_tun_t *tun, const solaris_address_t *source,
    const solaris_address_t *peer, const solaris_slice_t *payload)
{
    if (tun->scope.cancelled) return SOLARIS_ECLOSED;
    solaris_buffer_t *packet;
    solaris_status_t rc = solaris_ip_udp(solaris_executor_budget(tun->scope.owner), source, peer,
        solaris_buffer_data(payload->buffer) + payload->offset, payload->length, &packet);
    if (rc != SOLARIS_OK) return rc;
    rc = emit_udp(tun, packet); solaris_buffer_release(packet); return rc;
}
typedef struct udp_reply_task {
    solaris_tun_t *tun;
    solaris_executor_t *flow_owner;
    solaris_udp_key_t key;
    solaris_address_t peer;
    solaris_slice_t payload;
    solaris_deferred_t ack;
    solaris_io_done_fn done;
    void *context;
    solaris_status_t status;
} udp_reply_task_t;

static void release_reply_task(udp_reply_task_t *task)
{
    solaris_tun_t *tun = task->tun;
    uv_mutex_lock(&tun->reply_mutex);
    tun->reply_packets--;
    tun->reply_bytes -= task->payload.length;
    uv_mutex_unlock(&tun->reply_mutex);
    solaris_buffer_release(task->payload.buffer);
    solaris_memory_free(task);
}
static void reply_ack(void *context)
{
    udp_reply_task_t *task = context;
    solaris_io_done_fn done = task->done;
    void *user = task->context;
    solaris_status_t status = task->status;
    release_reply_task(task);
    done(user, status);
}
static void reply_on_stack(void *context, solaris_status_t status)
{
    udp_reply_task_t *task = context;
    task->status = status == SOLARIS_OK ?
        reply_packet(task->tun, &task->peer, &task->key.source, &task->payload) : status;
    solaris_status_t rc = solaris_executor_defer(task->flow_owner, &task->ack);
    assert(rc == SOLARIS_OK); (void)rc;
}
static solaris_status_t udp_reply(void *context, uint64_t generation, const solaris_udp_key_t *key,
    const solaris_address_t *peer, const solaris_buffer_t *payload, solaris_io_done_fn done, void *user)
{
    solaris_tun_t *tun = context;
    if (generation != tun->options.generation || key->inbound_generation != generation) return SOLARIS_ECLOSED;
    const solaris_slice_t slice = {payload, 0, solaris_buffer_length(payload)};
    solaris_executor_t *owner = solaris_executor_current();
    if (owner == tun->options.owner) {
        solaris_status_t rc = reply_packet(tun, peer, &key->source, &slice);
        if (rc == SOLARIS_OK) done(user, rc);
        return rc;
    }
    uv_mutex_lock(&tun->reply_mutex);
    int full = tun->reply_packets >= tun->options.pending_packet_limit ||
        slice.length > tun->options.pending_byte_limit - tun->reply_bytes;
    if (!full) { tun->reply_packets++; tun->reply_bytes += slice.length; }
    uv_mutex_unlock(&tun->reply_mutex);
    if (full) return SOLARIS_EAGAIN;
    udp_reply_task_t *task = solaris_memory_allocate(solaris_executor_budget(owner), sizeof(*task));
    if (!task) {
        uv_mutex_lock(&tun->reply_mutex);
        tun->reply_packets--; tun->reply_bytes -= slice.length;
        uv_mutex_unlock(&tun->reply_mutex);
        return SOLARIS_ENOMEM;
    }
    *task = (udp_reply_task_t){.tun = tun, .flow_owner = owner, .key = *key, .peer = *peer, .payload = slice,
        .ack = {.run = reply_ack, .context = task}, .done = done, .context = user};
    solaris_buffer_retain(payload);
    /* The association's outstanding completion pins its Fake-IP lease and
     * the dispatcher. The dispatcher pins the stack owner through the ACK. */
    solaris_status_t rc = solaris_executor_post(tun->options.owner, reply_on_stack, task);
    if (rc != SOLARIS_OK) release_reply_task(task);
    return rc;
}
typedef struct dns_write {
    solaris_deferred_t deferred;
    solaris_io_done_fn done;
    void *context;
} dns_write_t;
static void dns_write_done(void *context)
{
    dns_write_t *write = context;
    write->done(write->context, SOLARIS_OK);
    solaris_memory_free(write);
}
static solaris_status_t dns_send(void *context, const solaris_address_t *local, const solaris_address_t *peer,
    const solaris_slice_t *payload, solaris_io_done_fn done, void *user)
{
    solaris_tun_t *tun = context;
    dns_write_t *write = solaris_memory_allocate(solaris_executor_budget(tun->scope.owner), sizeof(*write));
    if (!write) return SOLARIS_ENOMEM;
    solaris_status_t rc = reply_packet(tun, local, peer, payload);
    if (rc != SOLARIS_OK) { solaris_memory_free(write); return rc; }
    *write = (dns_write_t){.deferred = {.run = dns_write_done, .context = write}, .done = done, .context = user};
    rc = solaris_executor_defer(tun->scope.owner, &write->deferred);
    assert(rc == SOLARIS_OK); (void)rc;
    return SOLARIS_OK;
}
static void udp_sent(void *context, solaris_status_t status)
{
    solaris_tun_t *tun = context;
    if (status != SOLARIS_OK) tun->stats.udp_failed++;
}
typedef struct udp_input_task {
    solaris_tun_t *tun;
    solaris_udp_key_t key;
    solaris_address_t destination;
    solaris_slice_t payload;
    solaris_route_options_t route;
    solaris_deferred_t ack;
    solaris_status_t status;
} udp_input_task_t;

static void input_ack(void *context)
{
    udp_input_task_t *task = context;
    solaris_tun_t *tun = task->tun;
    udp_sent(tun, task->status);
    tun->ingress_packets--;
    tun->ingress_bytes -= task->payload.length;
    solaris_buffer_release(task->payload.buffer);
    solaris_memory_free(task);
    solaris_scope_release(&tun->scope);
}
static void input_sent(void *context, solaris_status_t status)
{
    udp_input_task_t *task = context;
    task->status = status;
    solaris_status_t rc = solaris_executor_defer(task->tun->options.owner, &task->ack);
    assert(rc == SOLARIS_OK); (void)rc;
}
static void input_on_flow(void *context, solaris_status_t status)
{
    udp_input_task_t *task = context;
    solaris_tun_t *tun = task->tun;
    if (status == SOLARIS_OK && task->key.inbound_generation != tun->options.generation) status = SOLARIS_ECLOSED;
    if (status == SOLARIS_OK)
        status = solaris_udp_submit_routed(tun->udp, &task->key, &task->destination, &task->payload, &tun->reply,
                                           input_sent, task, NULL, &task->route);
    if (task->route.release) task->route.release(task->route.context);
    if (status != SOLARIS_OK) input_sent(task, status);
}
static solaris_status_t submit_udp(solaris_tun_t *tun, const solaris_udp_key_t *key, const solaris_address_t *destination,
    const solaris_slice_t *slice, const solaris_inbound_admission_t *admission)
{
    solaris_executor_t *owner = solaris_udp_dispatcher_owner(tun->udp, key);
    if (!owner) return SOLARIS_ECLOSED;
    const int remote = owner != tun->scope.owner;
    if (remote && (tun->ingress_packets >= tun->options.pending_packet_limit ||
        slice->length > tun->options.pending_byte_limit - tun->ingress_bytes)) return SOLARIS_EAGAIN;
    solaris_route_options_t route = {0};
    solaris_status_t rc = route_options(tun, admission, owner, SOLARIS_IP_UDP, &key->source, destination, &route);
    if (rc != SOLARIS_OK) return rc;
    if (!remote) {
        rc = solaris_udp_submit_routed(tun->udp, key, destination, slice, &tun->reply, udp_sent, tun, NULL, &route);
    } else {
        udp_input_task_t *task = solaris_memory_allocate(solaris_executor_budget(tun->scope.owner), sizeof(*task));
        if (!task) rc = SOLARIS_ENOMEM;
        else {
            *task = (udp_input_task_t){.tun = tun, .key = *key, .destination = *destination, .payload = *slice,
                .route = route, .ack = {.run = input_ack, .context = task}};
            solaris_buffer_retain(slice->buffer);
            solaris_scope_retain(&tun->scope);
            tun->ingress_packets++; tun->ingress_bytes += slice->length;
            rc = solaris_executor_post(owner, input_on_flow, task);
            if (rc == SOLARIS_OK) return SOLARIS_OK;
            tun->ingress_packets--; tun->ingress_bytes -= slice->length;
            solaris_scope_release(&tun->scope);
            solaris_buffer_release(slice->buffer);
            solaris_memory_free(task);
        }
    }
    if (route.release) route.release(route.context);
    return rc;
}
static void udp_drained_on_stack(void *context)
{
    solaris_scope_release(&((solaris_tun_t *)context)->scope);
}
static void udp_drained(void *context)
{
    solaris_tun_t *tun = context;
    solaris_status_t rc = solaris_executor_defer(tun->options.owner, &tun->udp_drained);
    assert(rc == SOLARIS_OK); (void)rc;
}
static void stack_closed(void *context, solaris_status_t status)
{
    solaris_tun_t *tun = context;
    tun->stack = NULL;
    if (!tun->scope.cancelled) close_with_status(tun, status);
    solaris_scope_release(&tun->scope);
}
static void device_closed(void *context, solaris_status_t status)
{
    solaris_tun_t *tun = context;
    tun->device = NULL;
    if (!tun->scope.cancelled) close_with_status(tun, status);
    solaris_scope_release(&tun->scope);
}
static void device_packet(void *context, const uint8_t *packet, size_t length)
{ (void)solaris_tun_input(context, packet, length); }
static void device_writable(void *context)
{
    solaris_tun_t *tun = context;
    if (!tun->scope.cancelled && tun->stack && tun->stack->ops->output_writable)
        tun->stack->ops->output_writable(tun->stack->state);
}
void solaris_tun_options_init(solaris_tun_options_t *options)
{
    if (!options) return;
    memset(options, 0, sizeof(*options));
    options->stack = SOLARIS_TUN_STACK_LWIP;
    options->mtu = SOLARIS_TUN_DEFAULT_MTU; options->tcp_flow_limit = 512; options->udp_association_limit = 512;
    options->udp_mapping_limit = 64; options->pending_byte_limit = 262144; options->pending_packet_limit = 64;
    options->idle_timeout_ms = 60000; options->open_timeout_ms = 10000;
}
solaris_status_t solaris_tun_create(const solaris_tun_options_t *options, solaris_tun_t **out)
{
    if (!out) return SOLARIS_EINVAL;
    *out = NULL;
    if (!options || !options->owner || !options->capture || !options->route || !options->on_close ||
        (!options->device.kind && !options->emit) ||
        (options->stack != SOLARIS_TUN_STACK_LWIP && options->stack != SOLARIS_TUN_STACK_SYSTEM) ||
        options->mtu < 576u || options->mtu > 65535u ||
        (options->address6.family && options->mtu < 1280u) ||
        !options->tcp_flow_limit || options->tcp_flow_limit > 65535u ||
        !options->udp_association_limit || options->udp_association_limit > 65535u ||
        !options->udp_mapping_limit || !options->pending_packet_limit ||
        options->pending_byte_limit < 65536u || options->pending_byte_limit > 16777216u ||
        !options->idle_timeout_ms || options->idle_timeout_ms > 86400000u ||
        options->dns_target_count > SOLARIS_TUN_DNS_MAX_TARGETS ||
        (options->dns_target_count && !options->dns_targets) ||
        !options->open_timeout_ms || options->open_timeout_ms > 3600000u) return SOLARIS_EINVAL;
    if (!solaris_executor_is_owner(options->owner)) return SOLARIS_ETHREAD;
    if (options->worker_count > SOLARIS_MAX_IO_WORKERS || (options->worker_count && !options->workers))
        return SOLARIS_EINVAL;
    int owner_found = !options->worker_count;
    for (size_t i = 0; i < options->worker_count; ++i) {
        if (!options->workers[i]) return SOLARIS_ECLOSED;
        if (options->workers[i] == options->owner) owner_found = 1;
    }
    if (!owner_found) return SOLARIS_EINVAL;
    if (options->parent && (options->parent->owner != options->owner || options->parent->cancelled ||
        options->parent->finishing)) return SOLARIS_EINVAL;
    /* System listeners bind the host's configured interface addresses. A new
     * native device cannot be configured inside this one-stage constructor.
     * Open/configure it first, then use host packet I/O or a preconfigured fd. */
    if (options->stack == SOLARIS_TUN_STACK_SYSTEM && options->device.kind &&
        options->device.kind != SOLARIS_TUN_DEVICE_FD) return SOLARIS_ENOTSUP;
    const solaris_tun_backend_t *backend = solaris_tun_backend_find(options->stack);
    if (!backend || (options->dns_target_count && !solaris_dns_runtime)) return SOLARIS_ENOTSUP;
    size_t dns_bytes = options->dns_target_count * sizeof(*options->dns_targets);
    solaris_tun_t *tun = solaris_memory_allocate(solaris_executor_budget(options->owner), sizeof(*tun) + dns_bytes);
    if (!tun) return SOLARIS_ENOMEM;
    memset(tun, 0, sizeof(*tun)); tun->options = *options; tun->status = SOLARIS_ECANCELLED;
    if (options->worker_count) memcpy(tun->workers, options->workers, options->worker_count * sizeof(*tun->workers));
    else { tun->workers[0] = options->owner; tun->options.worker_count = 1; }
    tun->options.workers = tun->workers;
    if (dns_bytes) memcpy(tun->dns_targets, options->dns_targets, dns_bytes);
    tun->options.dns_targets = NULL;
    if (!tun->options.generation) tun->options.generation = solaris_executor_generation(options->owner);
    tun->reply = (solaris_udp_reply_endpoint_t){.context = tun, .generation = tun->options.generation, .send = udp_reply};
    if (uv_mutex_init(&tun->reply_mutex) != 0) { solaris_memory_free(tun); return SOLARIS_ENOMEM; }
    solaris_status_t rc = solaris_scope_init(&tun->scope, options->owner, cancel, finished, tun);
    if (rc != SOLARIS_OK) { uv_mutex_destroy(&tun->reply_mutex); solaris_memory_free(tun); return rc; }
    if (options->parent) solaris_scope_retain(options->parent);
    if (dns_bytes) {
        rc = solaris_dns_runtime->client_listener(&tun->scope, &tun->dns);
        if (rc != SOLARIS_OK) goto fail;
    }
    solaris_udp_dispatcher_options_t udp; memset(&udp, 0, sizeof(udp));
    udp.workers = tun->workers; udp.worker_count = tun->options.worker_count; udp.budget = solaris_executor_budget(options->owner);
    udp.tracker = options->tracker;
    udp.association_limit = options->udp_association_limit; udp.mapping_limit = options->udp_mapping_limit;
    udp.pending_byte_limit = options->pending_byte_limit; udp.pending_packet_limit = options->pending_packet_limit;
    udp.idle_timeout_ms = options->idle_timeout_ms; udp.open_timeout_ms = options->open_timeout_ms;
    udp.context = tun;
    udp.on_drained = udp_drained;
    rc = solaris_udp_dispatcher_create(&udp, &tun->udp);
    if (rc != SOLARIS_OK) goto fail;
    tun->udp_drained = (solaris_deferred_t){.run = udp_drained_on_stack, .context = tun};
    solaris_scope_retain(&tun->scope); /* dispatcher drain, after all reply ACKs */
    solaris_tun_stack_options_t stack; memset(&stack, 0, sizeof(stack));
    stack.owner = options->owner; stack.parent = &tun->scope;
    stack.context = tun; stack.emit = emit; stack.accept = accept_tcp;
    stack.capture = capture;
    stack.on_close = stack_closed; stack.address4 = options->address4; stack.peer4 = options->peer4;
    stack.address6 = options->address6; stack.peer6 = options->peer6; stack.mtu = options->mtu;
    stack.flow_limit = options->tcp_flow_limit; stack.pending_byte_limit = options->pending_byte_limit;
    stack.idle_timeout_ms = options->idle_timeout_ms; stack.include_all_networks = options->include_all_networks;
    stack.interface_index = options->interface_index;
    solaris_scope_retain(&tun->scope);
    rc = backend->create(&stack, &tun->stack);
    if (rc != SOLARIS_OK) { solaris_scope_release(&tun->scope); goto fail; }
    if (options->device.kind) {
        solaris_tun_device_options_t device = options->device;
        device.owner = options->owner; device.parent = &tun->scope;
        device.context = tun; device.mtu = options->mtu;
        device.queue_packet_limit = options->pending_packet_limit; device.queue_byte_limit = options->pending_byte_limit;
        device.on_packet = device_packet; device.on_writable = device_writable; device.on_close = device_closed;
        solaris_scope_retain(&tun->scope);
        rc = solaris_tun_device_open(&device, &tun->device);
        if (rc != SOLARIS_OK) { solaris_scope_release(&tun->scope); goto fail; }
    }
    tun->accepted = 1; *out = tun; return SOLARIS_OK;
fail:
    close_with_status(tun, rc); return rc;
}
static solaris_status_t input_packet(solaris_tun_t *tun, const uint8_t *packet, size_t length)
{
    uint64_t congested = tun->stats.congested;
    tun->stats.packets_in++; tun->stats.bytes_in += length;
    if (length > tun->options.mtu) { tun->stats.unsupported++; return SOLARIS_EMSGSIZE; }
    solaris_ip_packet_t ip;
    solaris_status_t rc = solaris_ip_parse(packet, length, 1, &ip);
    if (rc != SOLARIS_OK) {
        if (rc == SOLARIS_ENOTSUP) tun->stats.unsupported++; else tun->stats.malformed++;
        return rc;
    }
    if ((ip.source.family == SOLARIS_ADDRESS_IPV4 && !tun->options.address4.family) ||
        (ip.source.family == SOLARIS_ADDRESS_IPV6 && !tun->options.address6.family)) {
        tun->stats.unsupported++;
        return SOLARIS_ENOTSUP;
    }
    if (ip.protocol == SOLARIS_IP_TCP) rc = tun->stack->ops->input(tun->stack->state, packet, length, &ip);
    else if (ip.protocol == SOLARIS_IP_UDP) {
        solaris_buffer_t *payload;
        rc = solaris_buffer_copy(solaris_executor_budget(tun->scope.owner), packet + ip.payload_offset,
            ip.payload_length, &payload);
        if (rc == SOLARIS_OK) {
            solaris_udp_key_t key; memset(&key, 0, sizeof(key));
            key.inbound_id = tun->options.inbound_id; key.inbound_generation = tun->options.generation;
            key.source = ip.source;
            solaris_slice_t slice = { payload, 0, ip.payload_length };
            solaris_inbound_admission_t admission = {0};
            rc = capture(tun, &admission);
            if (rc == SOLARIS_OK) {
                if (dns_target(tun, &ip.destination)) {
                    const solaris_inbound_sender_t sender = {.context = tun, .send = dns_send, .local = ip.destination};
                    rc = tun->dns.ops->packet(tun->dns.state, &sender, &ip.source, payload, &admission);
                } else rc = submit_udp(tun, &key, &ip.destination, &slice, &admission);
                if (admission.release) admission.release(admission.context);
            }
            solaris_buffer_release(payload);
        }
    } else {
        /* Only the interface itself answers echo. A proxy must not fabricate
         * reachability for arbitrary remote destinations. */
        const solaris_address_t *local = ip.source.family == SOLARIS_ADDRESS_IPV4 ? &tun->options.address4 : &tun->options.address6;
        int echo = packet[ip.transport_offset] == (ip.protocol == SOLARIS_IP_ICMP ? 8u : 128u) &&
            packet[ip.transport_offset + 1] == 0 && memcmp(local->ip, ip.destination.ip, ip.source.family == 4u ? 4u : 16u) == 0;
        rc = SOLARIS_ENOTSUP;
        if (echo) {
            solaris_buffer_t *reply;
            rc = solaris_buffer_allocate(solaris_executor_budget(tun->scope.owner), length, &reply);
            if (rc == SOLARIS_OK) {
                uint8_t *p = solaris_buffer_mutable_data(reply); memcpy(p, packet, length);
                p[ip.transport_offset] = ip.protocol == SOLARIS_IP_ICMP ? 0u : 129u;
                rc = solaris_ip_rewrite(p, length, &ip.destination, &ip.source);
                if (rc == SOLARIS_OK) {
                    (void)solaris_buffer_set_length(reply, length);
                    rc = emit(tun, reply);
                }
                solaris_buffer_release(reply);
            }
        }
    }
    if ((rc == SOLARIS_EAGAIN || rc == SOLARIS_ENOMEM) && tun->stats.congested == congested)
        tun->stats.congested++;
    else if (rc == SOLARIS_ENOTSUP) tun->stats.unsupported++;
    return rc;
}
solaris_status_t solaris_tun_input(solaris_tun_t *tun, const uint8_t *packet, size_t length)
{
    if (!tun || !packet) return SOLARIS_EINVAL;
    if (!solaris_executor_is_owner(tun->scope.owner)) return SOLARIS_ETHREAD;
    if (tun->scope.cancelled) return SOLARIS_ECLOSED;
    if (tun->input_active || tun->emitting) return SOLARIS_EBUSY;
    if (tun->options.active && !tun->options.active(tun->options.context)) return SOLARIS_ECLOSED;
    tun->input_active = 1;
    solaris_status_t rc = input_packet(tun, packet, length);
    tun->input_active = 0;
    return rc;
}
solaris_status_t solaris_tun_snapshot(solaris_tun_t *tun, solaris_tun_snapshot_t *out)
{
    if (!tun || !out) return SOLARIS_EINVAL;
    if (!solaris_executor_is_owner(tun->scope.owner)) return SOLARIS_ETHREAD;
    *out = tun->stats; return SOLARIS_OK;
}
solaris_status_t solaris_tun_close(solaris_tun_t *tun)
{
    if (!tun) return SOLARIS_EINVAL;
    if (!solaris_executor_is_owner(tun->scope.owner)) return SOLARIS_ETHREAD;
    close_with_status(tun, SOLARIS_OK); return SOLARIS_OK;
}
const char *solaris_tun_name(const solaris_tun_t *tun)
{
    if (!tun || !solaris_executor_is_owner(tun->scope.owner) || !tun->device) return NULL;
    return solaris_tun_device_name(tun->device);
}
