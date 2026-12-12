/* A running DNS service follows each committed host network: queries move to
 * the new snapshot's servers and socket policy, the cache and in-flight work
 * of the previous network are dropped, and an unchanged network revision
 * keeps the cache. Two in-process UDP upstreams answer A queries with
 * 10.0.0.<octet>; one can hold a query until released. */
#include "runtime/config/manager_internal.h"
#include "contracts/dns/service.h"
#include "support/runtime/event.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define CHECK(x) do { if (!(x)) { fprintf(stderr, "%s:%d: %s\n", __FILE__, __LINE__, #x); abort(); } } while (0)

typedef struct upstream {
    uv_thread_t thread;
    uv_loop_t loop;
    uv_udp_t socket;
    uv_async_t wake;
    uint16_t port;
    uint8_t octet;
    atomic_uint queries;
    atomic_int hold, release, stop; /* hold: keep the next query unanswered until release */
    char input[2048];
    uint8_t held[2048];
    size_t held_length;
    struct sockaddr_storage held_peer;
    solaris_test_event_t ready, held_event, sent;
} upstream_t;

static void upstream_reply(upstream_t *u, const uint8_t *query, size_t length, const struct sockaddr *peer)
{
    uint8_t out[2100];
    size_t end = 12;
    while (end < length && query[end])
        end += query[end] + 1u;
    end += 5u; /* root label, QTYPE, QCLASS; any OPT is dropped */
    CHECK(end <= length);
    memcpy(out, query, end);
    out[2] = (uint8_t)(0x80u | (query[2] & 0x01u));
    out[3] = 0x80u;
    out[6] = 0;
    out[7] = 1;
    memset(out + 8, 0, 4);
    const uint8_t record[16] = {0xc0, 0x0c, 0, 1, 0, 1, 0, 0, 0x01, 0x2c, 0, 4, 10, 0, 0, u->octet};
    memcpy(out + end, record, sizeof(record));
    uv_buf_t buffer = uv_buf_init((char *)out, (unsigned)(end + sizeof(record)));
    CHECK(uv_udp_try_send(&u->socket, &buffer, 1, peer) == (int)(end + sizeof(record)));
}
static void upstream_allocate(uv_handle_t *handle, size_t suggested, uv_buf_t *buffer)
{
    (void)suggested;
    upstream_t *u = handle->data;
    *buffer = uv_buf_init(u->input, sizeof(u->input));
}
static void upstream_read(uv_udp_t *handle, ssize_t length, const uv_buf_t *buffer, const struct sockaddr *peer,
                          unsigned flags)
{
    (void)flags;
    upstream_t *u = handle->data;
    if (length <= 12 || !peer)
        return;
    atomic_fetch_add(&u->queries, 1u);
    if (atomic_exchange(&u->hold, 0)) {
        memcpy(u->held, buffer->base, (size_t)length);
        u->held_length = (size_t)length;
        memcpy(&u->held_peer, peer, sizeof(struct sockaddr_in));
        solaris_test_event_signal(&u->held_event);
        return;
    }
    upstream_reply(u, (const uint8_t *)buffer->base, (size_t)length, peer);
}
static void upstream_wake(uv_async_t *async)
{
    upstream_t *u = async->data;
    if (atomic_exchange(&u->release, 0)) {
        CHECK(u->held_length);
        upstream_reply(u, u->held, u->held_length, (const struct sockaddr *)&u->held_peer);
        u->held_length = 0;
        solaris_test_event_signal(&u->sent);
    }
    if (atomic_load(&u->stop)) {
        uv_close((uv_handle_t *)&u->socket, NULL);
        uv_close((uv_handle_t *)&u->wake, NULL);
    }
}
static void upstream_run(void *context)
{
    upstream_t *u = context;
    struct sockaddr_in address;
    CHECK(!uv_loop_init(&u->loop) && !uv_udp_init(&u->loop, &u->socket) && !uv_async_init(&u->loop, &u->wake, upstream_wake));
    u->socket.data = u->wake.data = u;
    CHECK(!uv_ip4_addr("127.0.0.1", 0, &address) && !uv_udp_bind(&u->socket, (const struct sockaddr *)&address, 0));
    int size = sizeof(address);
    CHECK(!uv_udp_getsockname(&u->socket, (struct sockaddr *)&address, &size));
    u->port = ntohs(address.sin_port);
    CHECK(!uv_udp_recv_start(&u->socket, upstream_allocate, upstream_read));
    solaris_test_event_signal(&u->ready);
    CHECK(!uv_run(&u->loop, UV_RUN_DEFAULT) && !uv_loop_close(&u->loop));
}
static void upstream_start(upstream_t *u, uint8_t octet)
{
    u->octet = octet;
    atomic_init(&u->queries, 0u);
    atomic_init(&u->hold, 0);
    atomic_init(&u->release, 0);
    atomic_init(&u->stop, 0);
    CHECK(!solaris_test_event_init(&u->ready, 0) && !solaris_test_event_init(&u->held_event, 0) &&
          !solaris_test_event_init(&u->sent, 0));
    CHECK(!uv_thread_create(&u->thread, upstream_run, u));
    solaris_test_event_wait(&u->ready);
}
static void upstream_release(upstream_t *u)
{
    atomic_store(&u->release, 1);
    CHECK(!uv_async_send(&u->wake));
    solaris_test_event_wait(&u->sent);
}
static void upstream_stop(upstream_t *u)
{
    atomic_store(&u->stop, 1);
    CHECK(!uv_async_send(&u->wake) && !uv_thread_join(&u->thread));
    solaris_test_event_destroy(&u->ready);
    solaris_test_event_destroy(&u->held_event);
    solaris_test_event_destroy(&u->sent);
}

/* Host socket policy: counts preparations and references. */
typedef struct host_policy {
    atomic_uint starts;
    atomic_int references;
} host_policy_t;
static void policy_retain(void *context) { atomic_fetch_add(&((host_policy_t *)context)->references, 1); }
static void policy_release(void *context) { CHECK(atomic_fetch_sub(&((host_policy_t *)context)->references, 1) > 0); }
static solaris_status_t policy_start(void *context, solaris_socket_token_t *token, uintptr_t handle, uint32_t family,
                                     uint32_t kind)
{
    (void)handle;
    CHECK(family == SOLARIS_SOCKET_FAMILY_IPV4 && kind == SOLARIS_SOCKET_POLICY_UDP);
    atomic_fetch_add(&((host_policy_t *)context)->starts, 1u);
    CHECK(solaris_socket_policy_complete(token, SOLARIS_OK) == SOLARIS_OK);
    return SOLARIS_OK;
}
static void policy_cancel(void *context, solaris_socket_token_t *token)
{
    (void)context;
    (void)token;
}

static solaris_network_snapshot_t *network(uint64_t revision, uint64_t network_revision, const upstream_t *server,
                                           host_policy_t *policy)
{
    solaris_network_options_t options;
    solaris_network_options_init(&options);
    options.revision = options.resolver_revision = revision;
    options.network_revision = network_revision;
    options.ipv4_available = 1;
    solaris_network_server_input_t dns = {.address = "127.0.0.1", .port = server->port};
    options.dns_servers = &dns;
    options.dns_server_count = 1;
    if (policy)
        options.socket_policy =
            (solaris_socket_policy_t){policy, policy_retain, policy_release, policy_start, policy_cancel};
    solaris_network_snapshot_t *snapshot = NULL;
    CHECK(solaris_network_snapshot_create(&options, &snapshot, NULL) == SOLARIS_OK);
    return snapshot;
}

typedef struct fixture {
    solaris_engine_t *engine;
    solaris_config_t *image;
    solaris_prepared_config_t *prepared;
    uint64_t revision;
} fixture_t;
static void flush(fixture_t *f) { CHECK(solaris_engine_flush(f->engine, 5000, NULL) == SOLARIS_OK); }
static void prepared(void *context, solaris_status_t status, solaris_prepared_config_t *config,
                     const solaris_error_t *error)
{
    fixture_t *f = context;
    if (status != SOLARIS_OK)
        fprintf(stderr, "prepare failed: %s\n", error->message);
    CHECK(status == SOLARIS_OK && config);
    f->prepared = config;
}
static void committed(void *context, solaris_status_t status, const solaris_config_commit_result_t *result,
                      const solaris_error_t *error)
{
    uint64_t revision = result ? result->config_revision : 0;
    (void)error;
    fixture_t *f = context;
    CHECK(status == SOLARIS_OK && revision > f->revision);
    f->revision = revision;
}
static void prepare(fixture_t *f, solaris_network_snapshot_t *snapshot)
{
    solaris_config_prepare_options_t options;
    solaris_config_prepare_options_init(&options);
    options.network = snapshot;
    uint64_t operation;
    CHECK(solaris_engine_prepare_config(f->engine, f->image, &options, prepared, f, &operation, NULL) == SOLARIS_OK);
    solaris_network_snapshot_release(snapshot);
    flush(f);
    CHECK(f->prepared);
}
static solaris_config_admission_t *commit(fixture_t *f)
{
    uint64_t operation;
    CHECK(solaris_engine_commit_config(f->engine, f->prepared, committed, f, &operation, NULL) == SOLARIS_OK);
    solaris_prepared_config_release(f->prepared);
    f->prepared = NULL;
    flush(f);
    solaris_config_admission_t *admission = NULL;
    CHECK(solaris_config_admission_acquire(f->engine, f->revision, &admission) == SOLARIS_OK);
    CHECK(admission->bundle->dns_binding);
    return admission;
}

/* One wire query through a captured configuration's binding, from worker 1. */
typedef struct query {
    solaris_config_admission_t *admission;
    solaris_executor_t *owner;
    const char *name;
    solaris_status_t status;
    uint32_t source;
    uint8_t octet;
    solaris_test_event_t done;
} query_t;
static void answered(void *context, solaris_dns_request_t *request, const solaris_dns_service_result_t *result)
{
    (void)request;
    query_t *q = context;
    q->status = result->status;
    q->source = result->source;
    if (result->status == SOLARIS_OK) {
        const solaris_dns_record_t *record = solaris_dns_wire_record(result->response, 0);
        CHECK(record && record->type == SOLARIS_DNS_A);
        q->octet = record->value.address[3];
    }
    solaris_test_event_signal(&q->done);
}
static void query_run(void *context, solaris_status_t status)
{
    query_t *q = context;
    CHECK(status == SOLARIS_OK);
    solaris_budget_t *budget = solaris_executor_budget(q->owner);
    solaris_dns_question_t question = {.type = SOLARIS_DNS_A, .class_code = SOLARIS_DNS_IN};
    CHECK(solaris_dns_name_from_text(q->name, &question.name) == SOLARIS_OK);
    solaris_buffer_t *buffer = NULL;
    CHECK(solaris_dns_wire_make_query(budget, 0x5151, SOLARIS_DNS_RD, &question, NULL, &buffer) == SOLARIS_OK);
    solaris_dns_wire_limits_t limits;
    solaris_dns_wire_limits_init(&limits);
    solaris_dns_wire_t *wire = NULL;
    CHECK(solaris_dns_wire_parse(budget, solaris_buffer_data(buffer), solaris_buffer_length(buffer), &limits, &wire,
                                 NULL) == SOLARIS_OK);
    solaris_buffer_release(buffer);
    const solaris_config_bundle_t *bundle = q->admission->bundle;
    solaris_dns_query_options_t options = {.owner = q->owner,
                                           .view = bundle->dns_lookup_view,
                                           .deadline_ns = solaris_executor_now_ns(q->owner) + UINT64_C(5000000000)};
    solaris_dns_request_t *request = NULL;
    q->status = solaris_dns_service_query(bundle->dns_binding, &options, wire, answered, q, &request);
    solaris_dns_wire_release(wire);
    if (q->status != SOLARIS_OK)
        solaris_test_event_signal(&q->done); /* Rejected: no callback. */
}
static void query_start(fixture_t *f, query_t *q, solaris_config_admission_t *admission, const char *name)
{
    *q = (query_t){.admission = admission, .owner = solaris_runtime_executor(f->engine, 1), .name = name};
    CHECK(!solaris_test_event_init(&q->done, 0));
    CHECK(solaris_executor_post(q->owner, query_run, q) == SOLARIS_OK);
}
static void query_wait(query_t *q)
{
    solaris_test_event_wait(&q->done);
    solaris_test_event_destroy(&q->done);
}
static void ask(fixture_t *f, solaris_config_admission_t *admission, const char *name, solaris_status_t status,
                uint32_t source, uint8_t octet)
{
    query_t q;
    query_start(f, &q, admission, name);
    query_wait(&q);
    if (q.status != status || (status == SOLARIS_OK && (q.source != source || q.octet != octet)))
        fprintf(stderr, "%s: status %d source %u octet %u\n", name, (int)q.status, q.source, q.octet);
    CHECK(q.status == status);
    if (status == SOLARIS_OK)
        CHECK(q.source == source && q.octet == octet);
}

/* Holds worker 0, the DNS service owner, so a reply can wait in its socket
 * while the network switch is declared. */
typedef struct gate {
    solaris_test_event_t closed, open;
} gate_t;
static void gate_run(void *context, solaris_status_t status)
{
    gate_t *g = context;
    CHECK(status == SOLARIS_OK);
    solaris_test_event_signal(&g->closed);
    solaris_test_event_wait(&g->open);
}
static void gate_close(fixture_t *f, gate_t *g)
{
    CHECK(!solaris_test_event_init(&g->closed, 0) && !solaris_test_event_init(&g->open, 0));
    CHECK(solaris_executor_post(solaris_runtime_executor(f->engine, 0), gate_run, g) == SOLARIS_OK);
    solaris_test_event_wait(&g->closed);
}
static void gate_open(gate_t *g)
{
    solaris_test_event_signal(&g->open);
}
/* Starts a query that s1 holds, then queues s1's reply behind the gate. */
static void hold_and_reply(fixture_t *f, upstream_t *s1, query_t *q, solaris_config_admission_t *admission,
                           const char *name, gate_t *g)
{
    unsigned before = atomic_load(&s1->queries);
    atomic_store(&s1->hold, 1);
    query_start(f, q, admission, name);
    solaris_test_event_wait(&s1->held_event);
    CHECK(atomic_load(&s1->queries) == before + 1u);
    gate_close(f, g);
    upstream_release(s1);
    uv_sleep(20);
}

int main(void)
{
    solaris_platform_info_t capabilities;
    CHECK(solaris_platform_get_info(&capabilities) == SOLARIS_OK);
    int policies = capabilities.async_socket_policy_status == SOLARIS_OK;
    upstream_t s1, s2;
    upstream_start(&s1, 1);
    upstream_start(&s2, 2);
    host_policy_t p1, p2;
    atomic_init(&p1.starts, 0u);
    atomic_init(&p1.references, 0);
    atomic_init(&p2.starts, 0u);
    atomic_init(&p2.references, 0);

    fixture_t f = {0};
    solaris_engine_options_t options;
    solaris_engine_options_init(&options);
    options.io_workers = 2;
    solaris_host_t host = {.network = network(1, 41, &s1, policies ? &p1 : NULL)};
    CHECK(solaris_engine_create(&options, &host, &f.engine, NULL) == SOLARIS_OK);
    solaris_network_snapshot_release(host.network);
    uint64_t operation;
    CHECK(solaris_engine_start(f.engine, &operation, NULL) == SOLARIS_OK);
    flush(&f);
    const char config[] = "[General]\nconfig-version=1\nmode=direct\n[DNS]\nenabled=false\nuse-system-hosts=false\n";
    CHECK(solaris_config_compile_bytes(config, sizeof(config) - 1u, NULL, &f.image, NULL, NULL) == SOLARIS_OK);
    solaris_config_manager_t *manager = NULL;
    CHECK(solaris_config_manager_ensure(f.engine, &manager) == SOLARIS_OK);

    /* Network 41 (host snapshot): the system server answers, then the cache. */
    prepare(&f, NULL);
    solaris_config_admission_t *a1 = commit(&f);
    ask(&f, a1, "cached.test", SOLARIS_OK, SOLARIS_DNS_SOURCE_UPSTREAM, 1);
    ask(&f, a1, "cached.test", SOLARIS_OK, SOLARIS_DNS_SOURCE_CACHE, 1);
    CHECK(atomic_load(&s1.queries) == 1u && (!policies || atomic_load(&p1.starts) == 1u));

    /* A new snapshot of the same physical network keeps the cache: the
     * superseded binding still hits its entry. */
    prepare(&f, network(2, 41, &s1, policies ? &p1 : NULL));
    solaris_config_admission_t *a2 = commit(&f);
    ask(&f, a1, "cached.test", SOLARIS_OK, SOLARIS_DNS_SOURCE_CACHE, 1);
    CHECK(atomic_load(&s1.queries) == 1u);

    /* Network 42 with another server and policy. The in-flight query's reply
     * already waits at the DNS owner when the commit publishes the switch. */
    prepare(&f, network(3, 42, &s2, policies ? &p2 : NULL));
    query_t held;
    gate_t gate;
    hold_and_reply(&f, &s1, &held, a2, "held.test", &gate);
    solaris_config_admission_t *a3 = commit(&f);
    gate_open(&gate);
    query_wait(&held);
    CHECK(held.status == SOLARIS_ENETWORK_CHANGED);
    solaris_test_event_destroy(&gate.closed);
    solaris_test_event_destroy(&gate.open);
    ask(&f, a1, "cached.test", SOLARIS_ENETWORK_CHANGED, 0, 0);
    ask(&f, a3, "held.test", SOLARIS_OK, SOLARIS_DNS_SOURCE_UPSTREAM, 2);
    ask(&f, a3, "held.test", SOLARIS_OK, SOLARIS_DNS_SOURCE_CACHE, 2);
    CHECK(atomic_load(&s1.queries) == 2u && atomic_load(&s2.queries) == 1u);
    CHECK(!policies || (atomic_load(&p1.starts) == 2u && atomic_load(&p2.starts) == 1u));

    /* Network 41 returns. Nothing from its earlier visit survived: neither the
     * cached answer nor the reply that arrived during the switch. */
    prepare(&f, network(4, 41, &s1, policies ? &p1 : NULL));
    solaris_config_admission_t *a4 = commit(&f);
    ask(&f, a3, "held.test", SOLARIS_ENETWORK_CHANGED, 0, 0);
    ask(&f, a1, "cached.test", SOLARIS_OK, SOLARIS_DNS_SOURCE_UPSTREAM, 1);
    ask(&f, a2, "held.test", SOLARIS_OK, SOLARIS_DNS_SOURCE_UPSTREAM, 1);
    CHECK(atomic_load(&s1.queries) == 4u && atomic_load(&s2.queries) == 1u);
    CHECK(!policies || (atomic_load(&p1.starts) == 4u && atomic_load(&p2.starts) == 1u));

    /* A switch away and back, both declared before the owner applies either:
     * the late reply of the first visit still never reaches the cache. */
    query_t raced;
    hold_and_reply(&f, &s1, &raced, a2, "race.test", &gate);
    CHECK(solaris_dns_service_invalidate_network(manager->dns_service, 43, NULL) == SOLARIS_OK);
    CHECK(solaris_dns_service_invalidate_network(manager->dns_service, 41, NULL) == SOLARIS_OK);
    CHECK(solaris_dns_service_invalidate_network(manager->dns_service, 41, NULL) == SOLARIS_EINVAL);
    gate_open(&gate);
    query_wait(&raced);
    CHECK(raced.status == SOLARIS_ENETWORK_CHANGED);
    solaris_test_event_destroy(&gate.closed);
    solaris_test_event_destroy(&gate.open);
    ask(&f, a2, "race.test", SOLARIS_OK, SOLARIS_DNS_SOURCE_UPSTREAM, 1);
    ask(&f, a4, "race.test", SOLARIS_OK, SOLARIS_DNS_SOURCE_UPSTREAM, 1);
    CHECK(atomic_load(&s1.queries) == 7u);

    solaris_config_admission_release(a1);
    solaris_config_admission_release(a2);
    solaris_config_admission_release(a3);
    solaris_config_admission_release(a4);
    solaris_config_release(f.image);
    CHECK(solaris_engine_stop(f.engine, &operation, NULL) == SOLARIS_OK);
    flush(&f);
    CHECK(solaris_engine_destroy(f.engine, NULL) == SOLARIS_OK);
    CHECK(atomic_load(&p1.references) == 0 && atomic_load(&p2.references) == 0);
    upstream_stop(&s1);
    upstream_stop(&s2);
    puts("DNS network switch: new servers and policy after commit, cache kept on the same network and flushed on "
         "change, in-flight replies never cached, previous network returns clean");
    return 0;
}
