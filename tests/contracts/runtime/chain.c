/* Proxy chain runtime plumbing: one instance per path, plans pinned to their
 * path, the server name handed to the hop (never resolved locally), the host
 * socket policy only on the first hop's socket, and the carrier fence. */
#include "runtime/config/worker.h"
#include "contracts/config/chain.h"
#include "contracts/io/carrier.h"
#include "support/runtime/event.h"
#include "solaris_builtin_modules.h"
#include <arpa/inet.h>
#include <netinet/in.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>
#define CHECK(x)                                                                                                       \
    do {                                                                                                               \
        if (!(x)) {                                                                                                    \
            fprintf(stderr, "%s:%d: %s\n", __FILE__, __LINE__, #x);                                                    \
            abort();                                                                                                   \
        }                                                                                                              \
    } while (0)

/* A SOCKS5 server that records each CONNECT target and refuses it. */
typedef struct socks_peer {
    int fd;
    uint16_t port;
    unsigned expected;
    char targets[4][256];
    uint8_t types[4];
    uint16_t ports[4];
    uv_thread_t thread;
} socks_peer_t;
static int exact(int fd, uint8_t *buffer, size_t length)
{
    for (size_t done = 0; done < length;) {
        ssize_t n = recv(fd, buffer + done, length - done, 0);
        if (n <= 0)
            return 0;
        done += (size_t)n;
    }
    return 1;
}
static void serve(void *context)
{
    socks_peer_t *p = context;
    for (unsigned i = 0; i < p->expected; ++i) {
        int c = accept(p->fd, NULL, NULL);
        CHECK(c >= 0);
        uint8_t b[600];
        CHECK(exact(c, b, 2) && b[0] == 5 && exact(c, b + 2, b[1]));
        CHECK(send(c, "\x05\x00", 2, 0) == 2);
        CHECK(exact(c, b, 4) && b[0] == 5 && b[1] == 1);
        p->types[i] = b[3];
        size_t length = b[3] == 3 ? 0 : b[3] == 1 ? 4 : 16;
        if (b[3] == 3) {
            CHECK(exact(c, b + 4, 1));
            length = b[4];
            CHECK(exact(c, b + 5, length));
            memcpy(p->targets[i], b + 5, length);
        } else
            CHECK(exact(c, b + 4, length));
        uint8_t port[2];
        CHECK(exact(c, port, 2));
        p->ports[i] = (uint16_t)(port[0] << 8 | port[1]);
        CHECK(send(c, "\x05\x05\x00\x01\x00\x00\x00\x00\x00\x00", 10, 0) == 10); /* refused */
        close(c);
    }
}
static void peer_start(socks_peer_t *p, unsigned expected)
{
    memset(p, 0, sizeof(*p));
    p->expected = expected;
    p->fd = socket(AF_INET, SOCK_STREAM, 0);
    struct sockaddr_in a = {.sin_family = AF_INET, .sin_addr.s_addr = htonl(0x7f000001u)};
    socklen_t size = sizeof(a);
    CHECK(p->fd >= 0 && !bind(p->fd, (struct sockaddr *)&a, sizeof(a)) && !listen(p->fd, 8));
    CHECK(!getsockname(p->fd, (struct sockaddr *)&a, &size));
    p->port = ntohs(a.sin_port);
    CHECK(!uv_thread_create(&p->thread, serve, p));
}

typedef struct fixture {
    solaris_executor_t *owner;
    solaris_config_module_set_t *set;
    solaris_replay_store_t *replay;
    solaris_config_worker_t *worker;
    solaris_scope_t parent;
    solaris_test_event_t step, done, closed;
    uint64_t selected;
    unsigned lookups, sockets;
    solaris_status_t status;
    solaris_stream_t *stream;
} fixture_t;

static uint64_t id_of(fixture_t *f, const char *name)
{
    size_t count;
    const solaris_config_node_t *nodes = solaris_config_nodes(solaris_config_module_set_image(f->set), &count);
    for (size_t i = 0; i < count; ++i)
        if (!strcmp(nodes[i].name, name))
            return nodes[i].id;
    CHECK(!"node");
    return 0;
}
static uint64_t pick(void *context, uint64_t target, const solaris_flow_metadata_t *flow)
{
    fixture_t *f = context;
    size_t count;
    const solaris_config_group_t *groups = solaris_config_groups(solaris_config_module_set_image(f->set), &count);
    for (size_t i = 0; i < count; ++i)
        if (groups[i].id == target) {
            /* The flow destination is the server of the node dialing through Hop. */
            CHECK(flow && flow->destination.port == 3 && !strcmp(flow->destination.host, "exit.example"));
            return !strcmp(groups[i].name, "Hop") ? f->selected : 0;
        }
    return target;
}
static solaris_status_t lookup(void *context, solaris_executor_t *owner, const solaris_dns_lookup_view_t *view,
                               const solaris_address_t *target, uint64_t deadline, solaris_resolve_fn callback,
                               void *user, void **request)
{
    fixture_t *f = context;
    (void)owner; (void)view; (void)target; (void)deadline; (void)callback; (void)user;
    *request = NULL;
    f->lookups++;
    return SOLARIS_EACCESS;
}
static void no_cancel(void *context, void *request) { (void)context; (void)request; }
static solaris_status_t policy(void *context, uintptr_t socket, uint32_t family, uint32_t kind)
{
    fixture_t *f = context;
    (void)socket; (void)family;
    if (kind == SOLARIS_SOCKET_TCP)
        f->sockets++;
    return SOLARIS_OK;
}
static void parent_done(void *context) { solaris_test_event_signal(&((fixture_t *)context)->done); }
static void worker_closed(void *context) { ((fixture_t *)context)->worker = NULL; }

static void stream_open(void *context, solaris_stream_t *stream, solaris_status_t status)
{ (void)context; (void)stream; CHECK(status != SOLARIS_OK); }
static void stream_data(void *context, solaris_stream_t *stream, const solaris_buffer_t *buffer)
{ (void)context; (void)stream; (void)buffer; CHECK(0); }
static void stream_close(void *context, solaris_stream_t *stream, solaris_status_t status)
{
    fixture_t *f = context;
    (void)stream;
    f->status = status;
    solaris_test_event_signal(&f->closed);
}
static const solaris_stream_callbacks_t refused = {stream_open, stream_data, NULL, NULL, stream_close};

static void create(void *context, solaris_status_t status)
{
    fixture_t *f = context;
    CHECK(status == SOLARIS_OK);
    CHECK(solaris_scope_init(&f->parent, f->owner, NULL, parent_done, f) == SOLARIS_OK);
    solaris_config_worker_options_t o = {.owner = f->owner, .set = f->set, .parent_scope = &f->parent,
                                         .on_close = worker_closed, .context = f};
    solaris_dialer_options_init(&o.services.dialer);
    o.services.dialer.prepare_socket = policy;
    o.services.dialer.policy_context = f;
    o.services.dialer.lookup = (solaris_dns_lookup_t){.context = f, .start = lookup, .cancel = no_cancel};
    o.services.dialer.require_lookup = 1;
    o.services.replay = f->replay;
    CHECK(solaris_config_worker_create(&o, &f->worker, NULL) == SOLARIS_OK);
    solaris_test_event_signal(&f->step);
}
static solaris_status_t acquire(fixture_t *f, const char *name, solaris_dial_plan_t *plan, uint32_t *caps, int resolve)
{
    solaris_chain_resolver_t resolver = {pick, f, NULL};
    return solaris_config_worker_acquire(f->worker, id_of(f, name), 9, resolve ? &resolver : NULL, plan, caps);
}
static void paths(void *context, solaris_status_t status)
{
    fixture_t *f = context;
    CHECK(status == SOLARIS_OK);
    solaris_dial_plan_t a, viaA, viaC, viaDirect, far, unresolved;
    uint32_t caps;
    CHECK(acquire(f, "A", &a, &caps, 1) == SOLARIS_OK && !a.hop_count && !a.hop_ids);
    f->selected = id_of(f, "A");
    CHECK(acquire(f, "B", &viaA, &caps, 1) == SOLARIS_OK && viaA.node_id == id_of(f, "B"));
    CHECK(viaA.hop_count == 1 && viaA.hop_ids[0] == id_of(f, "A") && (caps & SOLARIS_OUTBOUND_DATAGRAM));
    CHECK(acquire(f, "Far", &far, &caps, 1) == SOLARIS_OK && far.hop_count == 2 && far.hop_ids[0] == id_of(f, "A") &&
          far.hop_ids[1] == id_of(f, "B"));
    /* A new selection reaches another instance; the held plan keeps its path. */
    f->selected = id_of(f, "C");
    CHECK(acquire(f, "B", &viaC, &caps, 1) == SOLARIS_OK && viaC.outbound != viaA.outbound);
    CHECK(viaC.hop_count == 1 && viaC.hop_ids[0] == id_of(f, "C") && viaA.hop_ids[0] == id_of(f, "A"));
    f->selected = id_of(f, "DIRECT");
    CHECK(acquire(f, "B", &viaDirect, &caps, 1) == SOLARIS_OK && viaDirect.hop_ids[0] == id_of(f, "DIRECT"));
    /* A group hop needs the caller's selection. */
    CHECK(acquire(f, "B", &unresolved, &caps, 0) == SOLARIS_EINVAL && !unresolved.outbound);
    /* Through A: one TCP socket (A's, under the host policy) and no lookup;
     * the SOCKS5 hop receives B's server as a name. */
    static const solaris_address_t target = {.family = SOLARIS_ADDRESS_DOMAIN, .host = "target.example", .port = 443};
    CHECK(solaris_outbound_open_stream(viaA.outbound, &target, &refused, f, &f->stream) == SOLARIS_OK);
    CHECK(solaris_outbound_open_stream(far.outbound, &target, &refused, f, &f->stream) == SOLARIS_OK);
    /* Positive control: through DIRECT, B dials and resolves its server
     * itself (the lookup refuses synchronously). */
    CHECK(solaris_outbound_open_stream(viaDirect.outbound, &target, &refused, f, &f->stream) == SOLARIS_EACCESS);
    for (solaris_dial_plan_t *p = &a; p; p = p == &a ? &viaA : p == &viaA ? &viaC : p == &viaC ? &viaDirect : p == &viaDirect ? &far : NULL)
        CHECK(solaris_dial_plan_release(p) == SOLARIS_OK);
    solaris_test_event_signal(&f->step);
}
static void retire(void *context, solaris_status_t status)
{
    fixture_t *f = context;
    CHECK(status == SOLARIS_OK);
    CHECK(solaris_config_worker_retire(f->worker) == SOLARIS_OK);
    solaris_scope_cancel(&f->parent);
}
static void invoke(fixture_t *f, solaris_task_fn fn, solaris_test_event_t *event)
{
    CHECK(solaris_executor_post(f->owner, fn, f) == SOLARIS_OK);
    solaris_test_event_wait(event);
}
static void worker_paths(solaris_budget_t *budget, solaris_executor_t *owner, solaris_replay_store_t *replay)
{
    socks_peer_t peer;
    peer_start(&peer, 2);
    char text[1024];
    (void)snprintf(text, sizeof(text),
                   "[General]\nconfig-version = 1\nmode = rule\n[Proxy]\n"
                   "A = socks5, 127.0.0.1, %u, udp-relay=true\nC = socks5, 127.0.0.1, %u, udp-relay=true\n"
                   "B = socks5, exit.example, 3, udp-relay=true, underlying-proxy=Hop\n"
                   "Far = socks5, far.example, 4, underlying-proxy=B\n"
                   "[Proxy Group]\nHop = select, A, C, DIRECT\nUses = select, Far\n[Rule]\nFINAL,DIRECT\n",
                   peer.port, peer.port);
    solaris_config_t *image = NULL;
    solaris_diagnostics_t *d = NULL;
    CHECK(solaris_config_compile_bytes(text, strlen(text), NULL, &image, &d, NULL) == SOLARIS_OK);
    solaris_diagnostics_release(d);
    const solaris_config_chain_t *chain = solaris_config_chain(image);
    size_t count;
    (void)solaris_config_nodes(image, &count);
    /* B: one instance per Hop leaf (A, C, DIRECT); Far: one per B instance. */
    CHECK(chain && chain->slot_count == count + 2 + 2);
    fixture_t f = {.owner = owner, .replay = replay};
    CHECK(solaris_config_module_set_create(budget, image, NULL, 0, 0, &f.set, NULL) == SOLARIS_OK);
    solaris_config_release(image);
    CHECK(!solaris_test_event_init(&f.step, 0) && !solaris_test_event_init(&f.done, 0) &&
          !solaris_test_event_init(&f.closed, 0));
    invoke(&f, create, &f.step);
    invoke(&f, paths, &f.step);
    for (int i = 0; i < 2; ++i)
        solaris_test_event_wait(&f.closed);
    uv_thread_join(&peer.thread);
    close(peer.fd);
    /* Only B (through DIRECT) looked its server up; only A's sockets reached
     * the host policy; each SOCKS5 CONNECT to the first hop carried B's
     * server name, also for the three-node Far path. */
    CHECK(f.lookups == 1 && f.sockets == 2);
    for (int i = 0; i < 2; ++i)
        CHECK(peer.types[i] == 3 && !strcmp(peer.targets[i], "exit.example") && peer.ports[i] == 3);
    invoke(&f, retire, &f.done);
    CHECK(!f.worker);
    solaris_config_module_set_release(f.set);
    solaris_test_event_destroy(&f.step);
    solaris_test_event_destroy(&f.done);
    solaris_test_event_destroy(&f.closed);
}

/* The carrier fence and hop checks against a scripted outbound. */
typedef struct fake {
    solaris_outbound_t outbound;
    solaris_executor_t *owner;
    solaris_scope_t parent;
    solaris_test_event_t step, done;
    uint32_t caps;
    unsigned opens, events, closes;
    int reject, parent_finished;
    solaris_stream_callbacks_t stream_callbacks;
    solaris_datagram_callbacks_t datagram_callbacks;
    void *stream_context, *datagram_context;
    solaris_stream_t stream;
    solaris_datagram_t datagram;
} fake_t;
static uint32_t fake_caps(void *state) { return ((fake_t *)state)->caps; }
static solaris_status_t fake_stream(void *state, const solaris_address_t *destination,
                                    const solaris_stream_callbacks_t *callbacks, void *context, solaris_stream_t **out)
{
    fake_t *f = state;
    f->opens++;
    CHECK(destination->family == SOLARIS_ADDRESS_DOMAIN && !strcmp(destination->host, "next.example"));
    if (f->reject)
        return SOLARIS_EIO;
    f->stream_callbacks = *callbacks;
    f->stream_context = context;
    *out = &f->stream;
    return SOLARIS_OK;
}
static solaris_status_t fake_datagram(void *state, uint32_t family, const solaris_datagram_callbacks_t *callbacks,
                                      void *context, solaris_datagram_t **out)
{
    fake_t *f = state;
    f->opens++;
    CHECK(family == SOLARIS_ADDRESS_DOMAIN);
    if (f->reject)
        return SOLARIS_EIO;
    f->datagram_callbacks = *callbacks;
    f->datagram_context = context;
    *out = &f->datagram;
    return SOLARIS_OK;
}
static void fake_retire(void *state) { (void)state; }
static const solaris_outbound_ops_t fake_ops = {fake_caps, fake_stream, fake_datagram, fake_retire, NULL};
static void user_open(void *context, solaris_stream_t *stream, solaris_status_t status)
{ fake_t *f = context; CHECK(stream == &f->stream && status == SOLARIS_OK); f->events++; }
static void user_data(void *context, solaris_stream_t *stream, const solaris_buffer_t *buffer)
{ (void)stream; (void)buffer; ((fake_t *)context)->events++; }
static void user_close(void *context, solaris_stream_t *stream, solaris_status_t status)
{ fake_t *f = context; CHECK(stream == &f->stream && status == SOLARIS_EIO); f->closes++; }
static const solaris_stream_callbacks_t user_stream = {user_open, user_data, NULL, NULL, user_close};
static void user_dopen(void *context, solaris_datagram_t *datagram, solaris_status_t status)
{ fake_t *f = context; CHECK(datagram == &f->datagram && status == SOLARIS_OK); f->events++; }
static void user_packet(void *context, solaris_datagram_t *datagram, const solaris_address_t *source,
                        const solaris_buffer_t *buffer)
{ (void)datagram; (void)source; (void)buffer; ((fake_t *)context)->events++; }
static void user_dclose(void *context, solaris_datagram_t *datagram, solaris_status_t status)
{ (void)datagram; (void)status; ((fake_t *)context)->closes++; }
static const solaris_datagram_callbacks_t user_datagram = {user_dopen, user_packet, NULL, user_dclose};
static void fake_parent_done(void *context)
{
    fake_t *f = context;
    f->parent_finished = 1;
    solaris_test_event_signal(&f->done);
}
static void fence(void *context, solaris_status_t status)
{
    fake_t *f = context;
    CHECK(status == SOLARIS_OK);
    f->outbound = (solaris_outbound_t){&fake_ops, f, f->owner};
    solaris_module_services_t services = {0};
    solaris_chain_runtime->bind(&f->outbound, &services);
    CHECK(solaris_scope_init(&f->parent, f->owner, NULL, fake_parent_done, f) == SOLARIS_OK);
    solaris_dialer_options_t options;
    solaris_dialer_options_init(&options);
    options.parent_scope = &f->parent;
    static const solaris_address_t next = {.family = SOLARIS_ADDRESS_DOMAIN, .host = "next.example", .port = 8443};
    solaris_stream_t *stream = (void *)1;
    solaris_datagram_t *datagram = (void *)1;
    /* Retired hop: ECLOSED; a hop that cannot reach names: ENOTSUP. Neither
     * touches the hop. */
    f->caps = 0;
    CHECK(services.carrier.open(services.carrier.context, f->owner, &options, &next, &user_stream, f, &stream) ==
              SOLARIS_ECLOSED && !stream);
    f->caps = SOLARIS_OUTBOUND_STREAM | SOLARIS_OUTBOUND_DATAGRAM;
    CHECK(services.carrier.open(services.carrier.context, f->owner, &options, &next, &user_stream, f, &stream) ==
              SOLARIS_ENOTSUP);
    CHECK(services.datagram.open(services.datagram.context, f->owner, &options, SOLARIS_ADDRESS_DOMAIN,
                                 &user_datagram, f, &datagram) == SOLARIS_ENOTSUP && !datagram && !f->opens);
    f->caps = SOLARIS_OUTBOUND_STREAM | SOLARIS_OUTBOUND_STREAM_DOMAIN | SOLARIS_OUTBOUND_DATAGRAM |
              SOLARIS_OUTBOUND_DATAGRAM_DOMAIN;
    /* A rejected open releases the fence at once. */
    f->reject = 1;
    CHECK(services.carrier.open(services.carrier.context, f->owner, &options, &next, &user_stream, f, &stream) ==
              SOLARIS_EIO && !stream && f->opens == 1);
    f->reject = 0;
    CHECK(services.carrier.open(services.carrier.context, f->owner, &options, &next, &user_stream, f, &stream) ==
              SOLARIS_OK && stream == &f->stream);
    CHECK(services.datagram.open(services.datagram.context, f->owner, &options, SOLARIS_ADDRESS_DOMAIN,
                                 &user_datagram, f, &datagram) == SOLARIS_OK && datagram == &f->datagram);
    /* The caller's parent cannot finish while either channel is open. */
    solaris_scope_cancel(&f->parent);
    f->stream_callbacks.on_open(f->stream_context, &f->stream, SOLARIS_OK);
    f->stream_callbacks.on_data(f->stream_context, &f->stream, NULL);
    CHECK(f->events == 2 && !f->parent_finished);
    f->stream_callbacks.on_close(f->stream_context, &f->stream, SOLARIS_EIO);
    CHECK(f->closes == 1 && !f->parent_finished);
    solaris_test_event_signal(&f->step);
    f->datagram_callbacks.on_open(f->datagram_context, &f->datagram, SOLARIS_OK);
    f->datagram_callbacks.on_packet(f->datagram_context, &f->datagram, &next, NULL);
    f->datagram_callbacks.on_close(f->datagram_context, &f->datagram, SOLARIS_OK);
    CHECK(f->events == 4 && f->closes == 2);
    /* A closing parent refuses before the hop is asked. */
    CHECK(services.carrier.open(services.carrier.context, f->owner, &options, &next, &user_stream, f, &stream) ==
              SOLARIS_ECLOSED && f->opens == 3);
}
static void carrier_fence(solaris_executor_t *owner)
{
    fake_t f = {.owner = owner};
    CHECK(!solaris_test_event_init(&f.step, 0) && !solaris_test_event_init(&f.done, 0));
    CHECK(solaris_executor_post(owner, fence, &f) == SOLARIS_OK);
    solaris_test_event_wait(&f.step);
    solaris_test_event_wait(&f.done);
    CHECK(f.parent_finished && f.closes == 2);
    solaris_test_event_destroy(&f.step);
    solaris_test_event_destroy(&f.done);
}

int main(void)
{
    solaris_runtime_services_t services;
    solaris_runtime_services_init(&services);
    solaris_budget_t *budget;
    CHECK(solaris_budget_create(16 * 1024 * 1024, &services, &budget) == SOLARIS_OK);
    solaris_executor_options_t options = {
        .id = 0, .queue_capacity = 128, .resource_limit = 512, .budget = budget, .services = &services};
    solaris_executor_t *owner;
    CHECK(solaris_executor_create(&options, &owner) == SOLARIS_OK && solaris_executor_activate(owner, 1) == SOLARIS_OK);
    solaris_replay_store_t *replay;
    CHECK(solaris_replay_create(budget, 128, 0, NULL, NULL, &replay) == SOLARIS_OK);
    carrier_fence(owner);
    worker_paths(budget, owner, replay);
    CHECK(solaris_executor_quiesce(owner) == SOLARIS_OK && solaris_executor_destroy(owner) == SOLARIS_OK);
    solaris_replay_release(replay);
    CHECK(solaris_budget_used(budget) == 0);
    solaris_budget_release(budget);
    puts("proxy chain runtime contract passed");
    return 0;
}
