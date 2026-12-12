#include "support/runtime/env.h"
#include "support/runtime/files.h"
#include "contracts/module/module.h"
#include "contracts/flow/udp.h"
#include "support/runtime/event.h"
#include "support/outbound/view.h"
#include "transport/tls/tls.h"
#include "solaris_builtin_modules.h"
#include "observe/connections/tracker.h"
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define CHECK(x) do { if (!(x)) { fprintf(stderr, "%s:%d: %s\n", __FILE__, __LINE__, #x); abort(); } } while (0)
enum { PACKETS = 7 };
typedef struct fixture fixture_t;
typedef struct slot {
    fixture_t *fixture;
    solaris_executor_t *owner;
    solaris_udp_key_t key;
    solaris_udp_reply_endpoint_t endpoint;
    solaris_test_event_t gate, entered, sent, received, closed;
    solaris_address_t targets[PACKETS];
    solaris_address_t sources[PACKETS];
    size_t lengths[PACKETS];
    unsigned seen[PACKETS], selections, completions, replies, closes;
    atomic_uint references;
    uint64_t id;
    uint64_t connection_id;
    solaris_udp_snapshot_t final;
    solaris_status_t close_status;
    solaris_traffic_counter_t *traffic;
    solaris_deferred_t restore_node;
    solaris_restore_fn restore_done;
    void *restore_user;
    unsigned restore_index, restoring, pins, packet;
    int restore_cancelled;
} slot_t;
struct fixture {
    solaris_budget_t *budget;
    solaris_replay_store_t *replay;
    solaris_module_config_t *config;
    solaris_tls_context_t *trust;
    solaris_udp_dispatcher_t *dispatcher;
    solaris_tracker_t *tracker;
    solaris_executor_t *workers[2];
    slot_t slots[2];
    int failure, trace, fake;
};
static uint8_t pattern(unsigned index, size_t n) { return n == 0u ? (uint8_t)index : (uint8_t)(index + 19u * n); }
static void retain(void *context) { atomic_fetch_add(&((slot_t *)context)->references, 1u); }
static void release(void *context) { CHECK(atomic_fetch_sub(&((slot_t *)context)->references, 1u) > 1u); }
static solaris_status_t reply(void *context, uint64_t generation, const solaris_udp_key_t *key,
    const solaris_address_t *source, const solaris_buffer_t *payload, solaris_io_done_fn done, void *user)
{
    slot_t *slot = context; CHECK(generation == 9u && key->client_id == slot->key.client_id && solaris_executor_is_owner(slot->owner));
    size_t size = solaris_buffer_length(payload); unsigned index = size == 0u ? 5u : solaris_buffer_data(payload)[0];
    if (slot->fixture->trace) fprintf(stderr, "association %llu reply %u bytes=%zu\n", (unsigned long long)key->client_id, index, size);
    CHECK(index < PACKETS && slot->seen[index]++ == 0u && size == slot->lengths[index]);
    if (!solaris_address_equal(source, &slot->sources[index])) {
        fprintf(stderr, "reply %u source %u %s:%u, expected family %u port %u\n", index, (unsigned)source->family,
                source->host, (unsigned)source->port, (unsigned)slot->sources[index].family,
                (unsigned)slot->sources[index].port);
        CHECK(0);
    }
    for (size_t n = 0u; n < size; ++n) CHECK(solaris_buffer_data(payload)[n] == pattern(index, n));
    slot->replies++; done(user, SOLARIS_OK); solaris_test_event_signal(&slot->received); return SOLARIS_OK;
}
static void sent(void *context, solaris_status_t status)
{
    slot_t *slot = context; CHECK(solaris_executor_is_owner(slot->owner));
    if (slot->fixture->failure) CHECK(status == SOLARIS_OK || status == SOLARIS_EIO || status == SOLARIS_ECLOSED || status == SOLARIS_ECANCELLED);
    else CHECK(status == (slot->fixture->fake && slot->packet == 3u ? SOLARIS_EAGAIN : SOLARIS_OK));
    slot->completions++; solaris_test_event_signal(&slot->sent);
    if (slot->fixture->trace) fprintf(stderr, "association %llu send completion %u status=%d\n", (unsigned long long)slot->key.client_id, slot->completions, status);
}
static void release_plan(void *context)
{ CHECK(solaris_module_retire(context) == SOLARIS_OK && solaris_module_release(context) == SOLARIS_OK); }
static solaris_status_t select_plan(void *context, solaris_executor_t *owner,
    const solaris_udp_key_t *key, const solaris_address_t *target, solaris_udp_plan_t *out)
{
    fixture_t *f = context; CHECK(key->client_id < 2u);
    slot_t *slot = &f->slots[key->client_id]; CHECK(slot->owner == owner && ++slot->selections == 1u);
    solaris_module_services_t services = {.owner = owner, .replay = f->replay, .trust = f->trust,
        .dialer = {.traffic = slot->traffic, .pending_byte_limit = 65535u, .pending_request_limit = 1u}};
    solaris_module_instance_t *instance;
    CHECK(solaris_module_create(f->config, &services, NULL, NULL, &instance, NULL) == SOLARIS_OK);
    CHECK(solaris_module_retain(instance) == SOLARIS_OK);
    solaris_dial_plan_t source = {.outbound = solaris_module_outbound(instance), .context = instance, .release = release_plan, .node_id = 7u};
    solaris_observe_options_t options = {.kind = SOLARIS_FLOW_DATAGRAM, .target = *target};
    CHECK(solaris_observe_plan(f->tracker, &source, &options, out, &slot->connection_id) == SOLARIS_OK); return SOLARIS_OK;
}
static void closed(void *context, const solaris_udp_key_t *key,
    const solaris_udp_snapshot_t *snapshot, solaris_status_t status)
{
    slot_t *slot = &((fixture_t *)context)->slots[key->client_id];
    CHECK(solaris_executor_is_owner(slot->owner) && ++slot->closes == 1u);
    slot->final = *snapshot; slot->close_status = status; solaris_test_event_signal(&slot->closed);
    if (slot->fixture->trace) fprintf(stderr, "association %llu closed status=%d sent=%llu received=%llu\n",
        (unsigned long long)key->client_id, status, (unsigned long long)snapshot->sent, (unsigned long long)snapshot->received);
}
static void gate(void *context, solaris_status_t status)
{
    slot_t *slot = context; CHECK(status == SOLARIS_OK);
    solaris_test_event_signal(&slot->entered); solaris_test_event_wait(&slot->gate);
}
static void fence(void *context, solaris_status_t status)
{ CHECK(status == SOLARIS_OK); solaris_test_event_signal(context); }
/* Runs on the slot's owner, so counters are read without racing replies. */
static void report(void *context, solaris_status_t status)
{
    slot_t *slot = context; fixture_t *f = slot->fixture; (void)status;
    char seen[PACKETS + 1];
    for (unsigned n = 0u; n < PACKETS; ++n) seen[n] = slot->seen[n] ? '1' : '0';
    seen[PACKETS] = '\0';
    fprintf(stderr, "association %llu: completions=%u replies=%u seen=%s\n",
        (unsigned long long)slot->key.client_id, slot->completions, slot->replies, seen);
    solaris_udp_snapshot_t udp;
    if (solaris_udp_association_snapshot(f->dispatcher, &slot->key, &udp) == SOLARIS_OK)
        fprintf(stderr, "  udp accepted=%llu sent=%llu failed=%llu received=%llu reply_dropped=%llu mappings=%zu lanes=%zu pending=%zu\n",
            (unsigned long long)udp.accepted, (unsigned long long)udp.sent, (unsigned long long)udp.failed,
            (unsigned long long)udp.received, (unsigned long long)udp.reply_dropped, udp.mappings, udp.active_lanes,
            udp.pending_packets);
    solaris_connection_snapshot_t connection;
    if (solaris_tracker_snapshot(f->tracker, slot->connection_id, &connection) == SOLARIS_OK)
        fprintf(stderr, "  connection channels=%zu written=%llu read=%llu\n", connection.active_channels,
            (unsigned long long)connection.packets_written, (unsigned long long)connection.packets_read);
    solaris_test_event_signal(&slot->entered);
}
/* A lost datagram must fail with the state of both associations, not hang. */
static void await_event(fixture_t *f, solaris_test_event_t *event, unsigned waiting, const char *what)
{
    if (solaris_test_event_wait_for(event, 5000u)) return;
    fprintf(stderr, "association %u: no %s within 5 s\n", waiting, what);
    for (unsigned i = 0u; i < 2u; ++i)
        if (solaris_executor_post(f->slots[i].owner, report, &f->slots[i]) == SOLARIS_OK)
            (void)solaris_test_event_wait_for(&f->slots[i].entered, 1000u);
    abort();
}
static void submit(slot_t *slot, unsigned first, unsigned count)
{
    solaris_datagram_message_t messages[4]; solaris_buffer_t *buffers[4]; CHECK(count <= 4u);
    for (unsigned i = 0u; i < count; ++i) {
        unsigned index = first + i; size_t length = slot->lengths[index];
        CHECK(solaris_buffer_allocate(slot->fixture->budget, length, &buffers[i]) == SOLARIS_OK);
        for (size_t n = 0u; n < length; ++n) solaris_buffer_mutable_data(buffers[i])[n] = pattern(index, n);
        CHECK(solaris_buffer_set_length(buffers[i], length) == SOLARIS_OK);
        messages[i] = (solaris_datagram_message_t){slot->targets[index], {buffers[i], 0u, length}, sent, slot};
    }
    size_t accepted;
    CHECK(solaris_udp_submit_batch(slot->fixture->dispatcher, &slot->key, messages, count, &slot->endpoint, &accepted) ==
        (count == 4u ? SOLARIS_EAGAIN : SOLARIS_OK));
    CHECK(accepted == (count == 4u ? 3u : count));
    for (unsigned i = 0u; i < count; ++i) solaris_buffer_release(buffers[i]);
}
static int synthetic(void *context, const solaris_address_t *address)
{
    slot_t *slot = context;
    return solaris_address_equal(address, &slot->targets[0]) ||
        solaris_address_equal(address, &slot->targets[1]) || solaris_address_equal(address, &slot->targets[3]);
}
static void unpin(void *context)
{
    slot_t *slot = context;
    CHECK(solaris_executor_is_owner(slot->owner) && slot->pins);
    slot->pins--;
}
static void restored(void *context)
{
    slot_t *slot = context;
    const char *const names[] = {"u07-a.test", "u07-b.test", "u07-c.test"};
    slot->restoring = 0;
    if (slot->restore_cancelled) slot->restore_done(slot->restore_user, SOLARIS_ECANCELLED, NULL, (solaris_route_lease_t){0});
    else {
        slot->pins++;
        slot->restore_done(slot->restore_user, SOLARIS_OK, names[slot->restore_index], (solaris_route_lease_t){slot, unpin});
    }
}
static solaris_status_t restore(void *context, solaris_executor_t *owner, const solaris_address_t *address,
    solaris_restore_fn done, void *user, void **request)
{
    slot_t *slot = context;
    CHECK(owner == slot->owner && !slot->restoring && synthetic(slot, address));
    slot->restore_done = done; slot->restore_user = user; slot->restoring = 1; slot->restore_cancelled = 0;
    slot->restore_index = solaris_address_equal(address, &slot->targets[0]) ? 0u :
        solaris_address_equal(address, &slot->targets[1]) ? 1u : 2u;
    *request = slot;
    return solaris_executor_defer(owner, &slot->restore_node);
}
static void cancel_restore(void *context, void *request)
{
    slot_t *slot = context;
    CHECK(request == slot && slot->restoring);
    slot->restore_cancelled = 1;
}
static solaris_status_t route_acquire(void *context, solaris_executor_t *owner, uint64_t target,
    const solaris_flow_metadata_t *flow, solaris_dial_plan_t *out, uint32_t *caps)
{
    slot_t *slot = context;
    CHECK(target == 7);
    solaris_status_t rc = select_plan(slot->fixture, owner, &slot->key, &flow->destination, out);
    return rc == SOLARIS_OK ? solaris_outbound_capabilities(out->outbound, caps) : rc;
}
static void fake_submit(void *context, solaris_status_t status)
{
    slot_t *slot = context;
    CHECK(status == SOLARIS_OK);
    unsigned n = slot->packet;
    uint8_t data[] = {(uint8_t)n, pattern(n, 1)};
    slot->lengths[n] = sizeof(data);
    solaris_buffer_t *buffer;
    CHECK(solaris_buffer_copy(slot->fixture->budget, data, sizeof(data), &buffer) == SOLARIS_OK);
    const solaris_slice_t slice = {buffer, 0, sizeof(data)};
    const solaris_route_options_t route = {.owner = slot->owner, .context = slot, .mode = SOLARIS_MODE_DIRECT,
        .acquire = route_acquire, .direct_target = 7, .timeout_ms = 3000,
        .synthetic = synthetic, .restore = restore, .cancel_restore = cancel_restore};
    CHECK(solaris_udp_submit_routed(slot->fixture->dispatcher, &slot->key, &slot->targets[n], &slice, &slot->endpoint,
        sent, slot, &slot->id, &route) == SOLARIS_OK);
    solaris_buffer_release(buffer);
}
static void fakeip_case(fixture_t *f, uint16_t port, uint16_t alternate_port)
{
    slot_t *slot = &f->slots[0];
    slot->restore_node = (solaris_deferred_t){.run = restored, .context = slot};
    CHECK(solaris_address_parse("198.18.1.1", port, &slot->targets[0]) == SOLARIS_OK);
    CHECK(solaris_address_parse("fd98::1", port, &slot->targets[1]) == SOLARIS_OK);
    slot->targets[2] = slot->targets[0];
    CHECK(solaris_address_parse("198.18.1.2", port, &slot->targets[3]) == SOLARIS_OK);
    slot->targets[4] = slot->targets[1];
    memcpy(slot->sources, slot->targets, sizeof(slot->sources));
    slot->sources[4].port = alternate_port;
    const solaris_udp_dispatcher_options_t options = {.workers = f->workers, .worker_count = 1, .budget = f->budget,
        .association_limit = 1, .mapping_limit = 2, .context = f, .on_close = closed};
    CHECK(solaris_udp_dispatcher_create(&options, &f->dispatcher) == SOLARIS_OK);
    solaris_test_event_signal(&f->slots[1].gate);
    solaris_test_event_signal(&slot->gate);
    for (unsigned i = 0; i < 5u; ++i) {
        slot->packet = i;
        CHECK(solaris_executor_post(slot->owner, fake_submit, slot) == SOLARIS_OK);
        solaris_test_event_wait(&slot->sent);
        if (i != 3u) solaris_test_event_wait(&slot->received);
    }
    CHECK(solaris_udp_association_close(f->dispatcher, &slot->key, slot->id) == SOLARIS_OK);
    solaris_test_event_wait(&slot->closed);
    CHECK(solaris_udp_dispatcher_close(f->dispatcher) == SOLARIS_OK);
    for (unsigned i = 0; i < 2u; ++i) {
        CHECK(solaris_executor_quiesce(f->workers[i]) == SOLARIS_OK);
        CHECK(solaris_executor_destroy(f->workers[i]) == SOLARIS_OK);
        slot_t *s = &f->slots[i];
        CHECK(atomic_load(&s->references) == 1u && !s->pins);
        solaris_traffic_counter_release(s->traffic);
        solaris_test_event_destroy(&s->gate); solaris_test_event_destroy(&s->entered);
        solaris_test_event_destroy(&s->sent); solaris_test_event_destroy(&s->received); solaris_test_event_destroy(&s->closed);
    }
    CHECK(slot->selections == 1 && slot->replies == 4 && slot->completions == 5 && slot->final.mappings == 2 &&
        slot->final.sent == 4 && slot->final.failed == 1 && slot->final.received == 4);
    CHECK(solaris_udp_dispatcher_destroy(f->dispatcher) == SOLARIS_OK);
    CHECK(solaris_tracker_destroy(f->tracker) == SOLARIS_OK);
    solaris_module_config_release(f->config);
    solaris_replay_release(f->replay);
#if SOLARIS_HAS_TLS
    solaris_tls_context_release(f->trust);
#endif
    CHECK(solaris_budget_used(f->budget) == 0);
    solaris_budget_release(f->budget);
}
int main(int argc, char **argv)
{
    CHECK(argc >= 11 && argc <= 14); CHECK(atoi(argv[8]) == 6 || atoi(argv[8]) == 3 || atoi(argv[8]) == 7);
    int uot = strcmp(argv[10], "native") != 0;
    int empty = !solaris_test_env_set("SOLARIS_TEST_SKIP_EMPTY") && strcmp(argv[10], "xudp-sing") != 0 && strcmp(argv[10], "xudp-xray") != 0;
    fixture_t f = {.failure = atoi(argv[8]) == 3, .fake = atoi(argv[8]) == 7, .trace = solaris_test_env_set("SOLARIS_TEST_TRACE")};
    CHECK(solaris_budget_create(16u * 1024u * 1024u, NULL, &f.budget) == SOLARIS_OK);
    CHECK(solaris_tracker_create(f.budget, 8u, 8u, &f.tracker) == SOLARIS_OK);
    CHECK(solaris_replay_create(f.budget, 1024u, 0u, NULL, NULL, &f.replay) == SOLARIS_OK);
    solaris_registry_t *registry; CHECK(solaris_builtin_registry_create(f.budget, &registry, NULL) == SOLARIS_OK);
    solaris_test_view_t view; solaris_test_view_init(&view);
    solaris_test_view_text(&view, "server", argv[9]); solaris_test_view_text(&view, "port", argv[2]);
    if (strcmp(argv[1], "socks5") == 0) {
        if (strcmp(argv[3], "-") != 0 || strcmp(argv[4], "-") != 0) {
            solaris_test_view_text(&view, "username", argv[4]); solaris_test_view_text(&view, "password", argv[3]);
        }
    } else solaris_test_view_text(&view, strcmp(argv[1], "vless") == 0 ? "uuid" : "password", argv[3]);
    if (strcmp(argv[1], "socks5") != 0 && strcmp(argv[4], "-") != 0) {
        solaris_test_view_text(&view, "encrypt-method", argv[4]);
        solaris_test_view_text(&view, "udp-over-tcp", uot ? "true" : "false");
        if (uot) solaris_test_view_text(&view, "udp-over-tcp-version", "2");
    }
    char pem[16384];
    solaris_tls_context_t *trust = NULL;
    if (argc >= 12 && strcmp(argv[11], "-") != 0) {
        FILE *file = solaris_test_fopen(argv[11], "rb"); CHECK(file != NULL);
        size_t size = fread(pem, 1u, sizeof(pem) - 1u, file); fclose(file); CHECK(size > 0u); pem[size] = '\0';
        if (strcmp(argv[1], "vless") == 0) solaris_test_view_text(&view, "tls", "true");
        solaris_test_view_text(&view, "tls-server-name", "localhost");
#if SOLARIS_HAS_TLS
        CHECK(solaris_tls_context_create(f.budget, pem, size, &trust) == SOLARIS_OK);
#else
        CHECK(0);
#endif
    }
    if (argc >= 13) solaris_test_view_text(&view, "encryption", argv[12]);
    if (argc == 14) solaris_test_view_text(&view, "flow", argv[13]);
    f.trust = trust;
    CHECK(solaris_registry_compile(registry, argv[1], &view.view, NULL, &f.config, NULL) == SOLARIS_OK); solaris_registry_destroy(registry);
    for (unsigned i = 0u; i < 2u; ++i) {
        slot_t *slot = &f.slots[i]; slot->fixture = &f;
        CHECK(solaris_traffic_counter_create(f.budget, &slot->traffic) == SOLARIS_OK);
        solaris_executor_options_t options = {.id = i, .queue_capacity = 16u, .resource_limit = 256u, .budget = f.budget};
        CHECK(solaris_executor_create(&options, &f.workers[i]) == SOLARIS_OK && solaris_executor_activate(f.workers[i], 1u) == SOLARIS_OK);
        slot->owner = f.workers[i]; slot->key.inbound_id = 1u; slot->key.inbound_generation = 1u; slot->key.client_id = i;
        CHECK(solaris_address_parse("10.0.0.2", 12345u, &slot->key.source) == SOLARIS_OK);
        slot->endpoint = (solaris_udp_reply_endpoint_t){slot, 9u, retain, release, reply}; atomic_init(&slot->references, 1u);
        CHECK(solaris_test_event_init(&slot->gate, 0u) == 0 && solaris_test_event_init(&slot->entered, 0u) == 0 &&
            solaris_test_event_init(&slot->sent, 0u) == 0 && solaris_test_event_init(&slot->received, 0u) == 0 &&
            solaris_test_event_init(&slot->closed, 0u) == 0);
        for (unsigned n = 0u; n < PACKETS; ++n) {
            CHECK(solaris_address_parse(n == 3u ? "::1" : n == 4u ? "localhost" : "127.0.0.1",
                (uint16_t)atoi(argv[n == 3u ? 7 : n == 1u ? 6 : 5]), &slot->targets[n]) == SOLARIS_OK);
            slot->sources[n] = slot->targets[n];
            if (n == 4u && solaris_test_env_set("SOLARIS_TEST_NUMERIC_REPLIES"))
                CHECK(solaris_address_parse("127.0.0.1", slot->targets[n].port, &slot->sources[n]) == SOLARIS_OK);
            slot->lengths[n] = n == 5u && empty ? 0u : n == 6u ? 6000u : 1024u + n;
        }
        CHECK(solaris_executor_post(slot->owner, gate, slot) == SOLARIS_OK); solaris_test_event_wait(&slot->entered);
    }
    if (f.fake) { fakeip_case(&f, (uint16_t)atoi(argv[5]), (uint16_t)atoi(argv[6])); return 0; }
    solaris_udp_dispatcher_options_t options = {.workers = f.workers, .worker_count = 2u, .budget = f.budget,
        .association_limit = 4u, .mapping_limit = 4u, .pending_packet_limit = 3u, .pending_byte_limit = 65535u,
        .context = &f, .select = select_plan, .on_close = closed};
    CHECK(solaris_udp_dispatcher_create(&options, &f.dispatcher) == SOLARIS_OK);
    for (unsigned i = 0u; i < 2u; ++i) {
        CHECK(solaris_udp_dispatcher_set_workers(f.dispatcher, &f.workers[i], 1u) == SOLARIS_OK);
        submit(&f.slots[i], 0u, 4u);
    }
    CHECK(solaris_udp_dispatcher_set_workers(f.dispatcher, f.workers, 2u) == SOLARIS_OK);
    for (unsigned i = 0u; i < 2u; ++i) solaris_test_event_signal(&f.slots[i].gate);
    for (unsigned i = 0u; i < 2u; ++i) for (unsigned n = 0u; n < 3u; ++n) {
        await_event(&f, &f.slots[i].sent, i, "send completion");
        if (!f.failure) await_event(&f, &f.slots[i].received, i, "reply");
    }
    solaris_module_config_release(f.config); f.config = NULL;
    if (f.failure) {
        for (unsigned i = 0u; i < 2u; ++i) solaris_test_event_wait(&f.slots[i].closed);
    } else {
    /* Worker selection changes do not move either existing association. */
    CHECK(solaris_udp_dispatcher_set_workers(f.dispatcher, &f.workers[0], 1u) == SOLARIS_OK);
    for (unsigned n = 3u; n < PACKETS; ++n) {
        for (unsigned i = 0u; i < 2u; ++i) submit(&f.slots[i], n, 1u);
        for (unsigned i = 0u; i < 2u; ++i) {
            await_event(&f, &f.slots[i].sent, i, "send completion"); await_event(&f, &f.slots[i].received, i, "reply");
        }
    }
    for (unsigned i = 0u; i < 2u; ++i) {
        slot_t *slot = &f.slots[i]; solaris_udp_snapshot_t snapshot;
        CHECK(solaris_executor_post(slot->owner, fence, &slot->entered) == SOLARIS_OK);
        solaris_test_event_wait(&slot->entered);
        CHECK(solaris_udp_association_snapshot(f.dispatcher, &slot->key, &snapshot) == SOLARIS_OK);
        CHECK(snapshot.worker_id == i && snapshot.accepted == PACKETS && snapshot.sent == PACKETS && snapshot.received == PACKETS);
        CHECK(snapshot.queue_rejections == 1u && snapshot.mappings == 4u && snapshot.active_lanes == 3u && snapshot.pending_packets == 0u);
        CHECK(snapshot.mapping_mode == SOLARIS_UDP_ASSOCIATION_LANES);
        if (uot) CHECK(snapshot.ipv4_local_port == 0u && snapshot.ipv6_local_port == 0u);
        slot->id = snapshot.id;
        solaris_connection_snapshot_t connection;
        CHECK(solaris_tracker_snapshot(f.tracker, slot->connection_id, &connection) == SOLARIS_OK);
        CHECK(connection.node_id == 7u && connection.worker_id == i && connection.active_channels == 3u &&
            connection.packets_written == PACKETS && connection.packets_read == PACKETS);
    }
    CHECK(solaris_tracker_close_connection(f.tracker, f.slots[0].connection_id) == SOLARIS_OK);
    solaris_test_event_wait(&f.slots[0].closed);
    CHECK(solaris_executor_begin_quiesce(f.workers[1]) == SOLARIS_OK); solaris_test_event_wait(&f.slots[1].closed);
    }
    CHECK(solaris_udp_dispatcher_close(f.dispatcher) == SOLARIS_OK);
    for (unsigned i = 0u; i < 2u; ++i) CHECK(solaris_executor_quiesce(f.workers[i]) == SOLARIS_OK);
    CHECK(solaris_udp_dispatcher_destroy(f.dispatcher) == SOLARIS_OK);
    for (unsigned i = 0u; i < 2u; ++i) {
        slot_t *slot = &f.slots[i]; CHECK(solaris_executor_destroy(f.workers[i]) == SOLARIS_OK);
        CHECK(slot->selections == 1u && slot->completions == (f.failure ? 3u : PACKETS) &&
            slot->replies == (f.failure ? 0u : PACKETS) && slot->closes == 1u);
        if (f.failure) CHECK(slot->close_status == SOLARIS_EIO || slot->close_status == SOLARIS_ECLOSED);
        else CHECK(slot->close_status == SOLARIS_ECANCELLED);
        CHECK(slot->final.accepted == slot->final.sent + slot->final.failed);
        CHECK(slot->final.pending_bytes == 0u && slot->final.pending_packets == 0u && slot->final.active_lanes == 0u);
        CHECK(atomic_load(&slot->references) == 1u);
        solaris_connection_snapshot_t connection;
        CHECK(solaris_tracker_snapshot(f.tracker, slot->connection_id, &connection) == SOLARIS_OK && connection.state == SOLARIS_CONNECTION_CLOSED);
        CHECK(connection.active_channels == 0u && connection.pending_requests == 0u && connection.pending_bytes == 0u);
        CHECK(solaris_tracker_close_connection(f.tracker, slot->connection_id) == SOLARIS_ECLOSED);
        solaris_traffic_snapshot_t wire; CHECK(solaris_traffic_counter_snapshot(slot->traffic, &wire) == SOLARIS_OK && !wire.saturated);
        if (!f.failure) {
            uint64_t bytes = 0u; for (size_t n = 0u; n < PACKETS; ++n) bytes += slot->lengths[n];
            if (uot) CHECK(wire.stream_read >= bytes && wire.stream_written >= bytes && wire.packets_read == 0u && wire.packets_written == 0u);
            else CHECK(wire.datagram_read >= bytes && wire.datagram_written >= bytes && wire.packets_read == PACKETS && wire.packets_written == PACKETS);
        }
        solaris_traffic_counter_release(slot->traffic);
        solaris_test_event_destroy(&slot->gate); solaris_test_event_destroy(&slot->entered);
        solaris_test_event_destroy(&slot->sent); solaris_test_event_destroy(&slot->received); solaris_test_event_destroy(&slot->closed);
    }
    solaris_replay_release(f.replay);
#if SOLARIS_HAS_TLS
    solaris_tls_context_release(f.trust);
#endif
    solaris_tracker_totals_t totals; CHECK(solaris_tracker_totals(f.tracker, SOLARIS_FLOW_USER, &totals) == SOLARIS_OK && totals.created == 2u && totals.closed == 2u && totals.active == 0u);
    if (!f.failure) CHECK(totals.packets_read == 2u * PACKETS && totals.packets_written == 2u * PACKETS && totals.bytes_read == totals.bytes_written);
    CHECK(solaris_tracker_destroy(f.tracker) == SOLARIS_OK);
    CHECK(solaris_budget_used(f.budget) == 0u); solaris_budget_release(f.budget);
    puts("Proxy association: shared path, two pinned workers, three lanes, bounded batch, replies and stop passed"); return 0;
}
