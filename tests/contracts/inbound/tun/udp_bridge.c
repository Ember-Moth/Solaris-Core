#include "contracts/inbound/tun.h"
#include "contracts/flow/udp.h"
#include "codec/ip/packet.h"
#include "support/runtime/event.h"
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define CHECK(x) do { if (!(x)) { fprintf(stderr, "%s:%d: %s\n", __FILE__, __LINE__, #x); abort(); } } while (0)
typedef struct fixture {
    solaris_budget_t *budget;
    solaris_executor_t *workers[2];
    solaris_tun_t *tun;
    solaris_address_t source, target;
    solaris_outbound_t outbound;
    solaris_datagram_t channel;
    solaris_datagram_callbacks_t callbacks;
    void *user;
    solaris_io_done_fn done;
    void *send_user;
    solaris_deferred_t open, send, close;
    solaris_test_event_t ready, sent, replied, emitted, closed, queue_input, entered[2], resume[2];
    atomic_int released;
    unsigned packets_out;
    uint64_t generation;
} fixture_t;

typedef struct park_task { fixture_t *f; unsigned side; } park_task_t;
static void park(void *context, solaris_status_t status)
{
    park_task_t *task = context;
    CHECK(status == SOLARIS_OK);
    solaris_test_event_signal(&task->f->entered[task->side]);
    solaris_test_event_wait(&task->f->resume[task->side]);
}
static void invoke(fixture_t *f, unsigned side, solaris_task_fn run)
{
    CHECK(solaris_executor_post(f->workers[side], run, f) == SOLARIS_OK);
}
static void finish_send(void *context)
{
    fixture_t *f = context;
    f->done(f->send_user, SOLARIS_OK);
    solaris_test_event_signal(&f->sent);
}
static solaris_status_t send_packet(void *context, const solaris_address_t *address, const solaris_slice_t *slice,
    solaris_io_done_fn done, void *user)
{
    fixture_t *f = context;
    CHECK(solaris_executor_current() == f->workers[1] && solaris_address_equal(address, &f->target));
    CHECK(slice->length == 1);
    f->done = done; f->send_user = user;
    return solaris_executor_defer(f->workers[1], &f->send);
}
static solaris_status_t read_packet(void *context, int value) { (void)context; (void)value; return SOLARIS_OK; }
static void finish_close(void *context)
{
    fixture_t *f = context;
    f->callbacks.on_close(f->user, &f->channel, SOLARIS_ECANCELLED);
}
static solaris_status_t close_channel(void *context)
{
    fixture_t *f = context;
    return solaris_executor_defer(f->workers[1], &f->close);
}
static solaris_status_t snapshot(void *context, solaris_io_snapshot_t *out)
{ (void)context; memset(out, 0, sizeof(*out)); out->max_message_bytes = 65507; return SOLARIS_OK; }
static solaris_status_t local_address(void *context, solaris_address_t *out)
{ (void)context; (void)out; return SOLARIS_ENOTSUP; }
static const solaris_datagram_ops_t datagram = {send_packet, read_packet, close_channel, snapshot, local_address};
static void finish_open(void *context)
{
    fixture_t *f = context;
    f->callbacks.on_open(f->user, &f->channel, SOLARIS_OK);
}
static uint32_t caps(void *context) { (void)context; return SOLARIS_OUTBOUND_DATAGRAM | SOLARIS_OUTBOUND_DATAGRAM_MULTI; }
static solaris_status_t open_channel(void *context, uint32_t family, const solaris_datagram_callbacks_t *callbacks,
    void *user, solaris_datagram_t **out)
{
    fixture_t *f = context;
    CHECK(solaris_executor_current() == f->workers[1] && family == SOLARIS_ADDRESS_IPV4);
    f->callbacks = *callbacks; f->user = user;
    *out = &f->channel;
    return solaris_executor_defer(f->workers[1], &f->open);
}
static void retire(void *context) { (void)context; }
static const solaris_outbound_ops_t outbound = {caps, NULL, open_channel, retire, NULL};
static void release_plan(void *context)
{
    fixture_t *f = context;
    CHECK(solaris_executor_current() == f->workers[1] && !atomic_exchange(&f->released, 1));
}
static solaris_status_t acquire(void *context, solaris_executor_t *owner, uint64_t target,
    const solaris_flow_metadata_t *flow, solaris_dial_plan_t *out, uint32_t *capabilities)
{
    fixture_t *f = context;
    CHECK(owner == f->workers[1] && target == 1 && solaris_address_equal(&flow->source, &f->source));
    *out = (solaris_dial_plan_t){.outbound = &f->outbound, .context = f, .release = release_plan, .node_id = 1};
    *capabilities = caps(f);
    return SOLARIS_OK;
}
static solaris_status_t capture(void *context, solaris_inbound_admission_t *out)
{ *out = (solaris_inbound_admission_t){.context = context}; return SOLARIS_OK; }
static solaris_status_t route(void *context, solaris_executor_t *owner, const solaris_inbound_request_t *request,
    solaris_route_options_t *out)
{
    fixture_t *f = context;
    CHECK(owner == f->workers[1] && request->protocol == SOLARIS_INBOUND_UDP);
    *out = (solaris_route_options_t){.owner = owner, .context = f, .acquire = acquire,
        .mode = SOLARIS_MODE_DIRECT, .direct_target = 1};
    return SOLARIS_OK;
}
static solaris_status_t emit(void *context, const solaris_buffer_t *packet)
{
    fixture_t *f = context;
    const uint8_t *data = solaris_buffer_data(packet); size_t size = solaris_buffer_length(packet);
    CHECK(solaris_executor_current() == f->workers[0]);
    solaris_ip_packet_t ip;
    CHECK(solaris_ip_parse(data, size, 1, &ip) == SOLARIS_OK && ip.payload_length == 1 && data[ip.payload_offset] == 'a');
    CHECK(solaris_address_equal(&ip.source, &f->target) && solaris_address_equal(&ip.destination, &f->source));
    f->packets_out++;
    solaris_test_event_signal(&f->emitted);
    return SOLARIS_OK;
}
static void closed(void *context, const solaris_tun_snapshot_t *stats, solaris_status_t status)
{
    fixture_t *f = context;
    CHECK(solaris_executor_current() == f->workers[0] && status == SOLARIS_ECANCELLED);
    CHECK(atomic_load(&f->released) && stats->packets_in == 3 && stats->packets_out == 1 && stats->congested == 1);
    CHECK(stats->udp_failed == 1); /* Accepted during STOP setup; completed exactly once via ACK. */
    solaris_test_event_signal(&f->closed);
}
static void init(void *context, solaris_status_t status)
{
    fixture_t *f = context;
    CHECK(status == SOLARIS_OK);
    const solaris_udp_dispatcher_options_t find = {.workers = f->workers, .worker_count = 2, .budget = f->budget};
    solaris_udp_dispatcher_t *dispatcher;
    CHECK(solaris_udp_dispatcher_create(&find, &dispatcher) == SOLARIS_OK);
    solaris_udp_key_t key = {.inbound_id = 1, .inbound_generation = f->generation, .source = f->source};
    if (solaris_udp_dispatcher_owner(dispatcher, &key) != f->workers[1]) ++key.source.port;
    CHECK(solaris_udp_dispatcher_owner(dispatcher, &key) == f->workers[1]);
    f->source = key.source;
    CHECK(solaris_udp_dispatcher_destroy(dispatcher) == SOLARIS_OK);
    solaris_tun_options_t options;
    solaris_tun_options_init(&options);
    options.owner = f->workers[0]; options.workers = f->workers; options.worker_count = 2;
    options.generation = f->generation; options.inbound_id = 1; options.pending_packet_limit = 1;
    options.context = f; options.capture = capture; options.route = route; options.emit = emit; options.on_close = closed;
    CHECK(solaris_address_parse("198.19.0.1", 0, &options.address4) == SOLARIS_OK);
    CHECK(solaris_tun_create(&options, &f->tun) == SOLARIS_OK);
    solaris_test_event_signal(&f->ready);
}
static void submit(fixture_t *f, int fill)
{
    solaris_buffer_t *wire;
    CHECK(solaris_ip_udp(f->budget, &f->source, &f->target, (const uint8_t *)"a", 1, &wire) == SOLARIS_OK);
    const uint8_t *data = solaris_buffer_data(wire);
    size_t size = solaris_buffer_length(wire);
    CHECK(solaris_tun_input(f->tun, data, size) == SOLARIS_OK);
    if (fill) CHECK(solaris_tun_input(f->tun, data, size) == SOLARIS_EAGAIN);
    solaris_buffer_release(wire);
}
static void input(void *context, solaris_status_t status)
{
    fixture_t *f = context;
    CHECK(status == SOLARIS_OK);
    submit(f, 1);
    solaris_test_event_signal(&f->ready);
}
static void input_and_park(void *context, solaris_status_t status)
{
    fixture_t *f = context;
    CHECK(status == SOLARIS_OK);
    solaris_test_event_signal(&f->entered[0]);
    solaris_test_event_wait(&f->queue_input);
    submit(f, 0);
    solaris_test_event_signal(&f->ready);
    solaris_test_event_wait(&f->resume[0]);
}
static void reply(void *context, solaris_status_t status)
{
    fixture_t *f = context;
    CHECK(status == SOLARIS_OK && solaris_executor_current() == f->workers[1]);
    for (unsigned i = 0; i < 2; ++i) {
        solaris_buffer_t *payload;
        CHECK(solaris_buffer_copy(f->budget, "a", 1, &payload) == SOLARIS_OK);
        f->callbacks.on_packet(f->user, &f->channel, &f->target, payload);
        solaris_buffer_release(payload);
    }
    solaris_test_event_signal(&f->replied);
}
int main(void)
{
    fixture_t f = {.generation = 1};
    atomic_init(&f.released, 0);
    CHECK(solaris_budget_create(4u << 20u, NULL, &f.budget) == SOLARIS_OK);
    CHECK(solaris_address_parse("10.0.0.2", 42000, &f.source) == SOLARIS_OK);
    CHECK(solaris_address_parse("127.0.0.1", 53, &f.target) == SOLARIS_OK);
    solaris_test_event_t *events[] = {&f.ready, &f.sent, &f.replied, &f.emitted, &f.closed,
        &f.queue_input, &f.entered[0], &f.entered[1], &f.resume[0], &f.resume[1]};
    for (size_t i = 0; i < sizeof(events) / sizeof(*events); ++i) CHECK(!solaris_test_event_init(events[i], 0));
    park_task_t gates[] = {{&f, 0}, {&f, 1}};
    for (uint32_t i = 0; i < 2; ++i) {
        const solaris_executor_options_t options = {.id = i, .budget = f.budget, .owner_context = &f,
            .queue_capacity = 8, .resource_limit = 512};
        CHECK(solaris_executor_create(&options, &f.workers[i]) == SOLARIS_OK);
        CHECK(solaris_executor_activate(f.workers[i], 1) == SOLARIS_OK);
    }
    f.outbound = (solaris_outbound_t){&outbound, &f, f.workers[1]};
    f.channel = (solaris_datagram_t){&datagram, &f, f.workers[1]};
    f.open = (solaris_deferred_t){.run = finish_open, .context = &f};
    f.send = (solaris_deferred_t){.run = finish_send, .context = &f};
    f.close = (solaris_deferred_t){.run = finish_close, .context = &f};
    invoke(&f, 0, init); solaris_test_event_wait(&f.ready);
    CHECK(solaris_executor_post(f.workers[1], park, &gates[1]) == SOLARIS_OK);
    solaris_test_event_wait(&f.entered[1]);
    invoke(&f, 0, input); solaris_test_event_wait(&f.ready);
    solaris_test_event_signal(&f.resume[1]); solaris_test_event_wait(&f.sent);
    /* Fill the reverse queue while the stack owner is parked. One reply is
     * accepted, one dropped, even though the executor mailbox has space. */
    CHECK(solaris_executor_post(f.workers[0], park, &gates[0]) == SOLARIS_OK);
    solaris_test_event_wait(&f.entered[0]);
    invoke(&f, 1, reply); solaris_test_event_wait(&f.replied);
    solaris_test_event_signal(&f.resume[0]); solaris_test_event_wait(&f.emitted);
    /* This time park with a queued reply and an accepted ingress in flight. */
    invoke(&f, 0, input_and_park); solaris_test_event_wait(&f.entered[0]);
    invoke(&f, 1, reply); solaris_test_event_wait(&f.replied);
    CHECK(solaris_executor_post(f.workers[1], park, &gates[1]) == SOLARIS_OK);
    solaris_test_event_wait(&f.entered[1]);
    solaris_test_event_signal(&f.queue_input); solaris_test_event_wait(&f.ready);
    for (unsigned i = 0; i < 2; ++i) CHECK(solaris_executor_begin_quiesce(f.workers[i]) == SOLARIS_OK);
    for (unsigned i = 0; i < 2; ++i) CHECK(!solaris_executor_is_quiescent(f.workers[i]));
    /* Drop queued emission from the stopped generation, but let its ACK wake
     * the flow owner before releasing the last association/attachment pin. */
    solaris_test_event_signal(&f.resume[0]); solaris_test_event_signal(&f.resume[1]);
    solaris_test_event_wait(&f.closed);
    for (unsigned i = 0; i < 2; ++i) {
        CHECK(solaris_executor_wait_quiescent(f.workers[i]) == SOLARIS_OK);
        CHECK(solaris_executor_activate(f.workers[i], 2) == SOLARIS_OK);
        CHECK(solaris_executor_quiesce(f.workers[i]) == SOLARIS_OK);
        CHECK(solaris_executor_destroy(f.workers[i]) == SOLARIS_OK);
    }
    CHECK(solaris_budget_used(f.budget) == 0 && f.packets_out == 1);
    solaris_budget_release(f.budget);
    for (size_t i = 0; i < sizeof(events) / sizeof(*events); ++i) solaris_test_event_destroy(events[i]);
    return 0;
}
