/* Resolver policy, concurrent upstream queries, failure RCODEs, egress
 * carriers and the role-level cycle guard, against three independent loopback
 * peers (see support/dns/policy.py). Peer N answers A 127.0.0.N; peer 2
 * answers SERVFAIL for *.fail.test, *.double.test and *.late.test and NXDOMAIN
 * for *.nx.test; peer 2 delays *.slow.test and peer 1 delays *.late.test and
 * *.nx.test. A fourth port refuses TCP connections. */
#include "contracts/dns/service.h"
#include "support/runtime/event.h"
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define CHECK(x) do { if (!(x)) { fprintf(stderr, "%s:%d: %s\n", __FILE__, __LINE__, #x); abort(); } } while (0)
typedef struct step {
    const char *name;
    uint32_t role, view; /* view 0 selects failover_rcodes=SERVFAIL, view 1 none */
    uint32_t expect_last, expect_rcode, expect_source; /* source 0: the request fails */
} step_t;
static const step_t steps[] = {
    {"www.corp.test", SOLARIS_DNS_CLIENT_QUERY, 0, 2, 0, SOLARIS_DNS_SOURCE_UPSTREAM},
    {"WWW.Corp.Test.", SOLARIS_DNS_CLIENT_QUERY, 0, 2, 0, SOLARIS_DNS_SOURCE_CACHE},
    {"corp.test", SOLARIS_DNS_ROUTE_TARGET, 0, 2, 0, SOLARIS_DNS_SOURCE_UPSTREAM},
    {"notcorp.test", SOLARIS_DNS_CLIENT_QUERY, 0, 1, 0, SOLARIS_DNS_SOURCE_UPSTREAM},
    {"api.test", SOLARIS_DNS_DIRECT_TARGET, 0, 3, 0, SOLARIS_DNS_SOURCE_UPSTREAM},
    {"sub.api.test", SOLARIS_DNS_CLIENT_QUERY, 0, 1, 0, SOLARIS_DNS_SOURCE_UPSTREAM},
    /* Proxy-server/bootstrap roles never consult policies. */
    {"www.corp.test", SOLARIS_DNS_PROXY_SERVER, 1, 3, 0, SOLARIS_DNS_SOURCE_UPSTREAM},
    {"www.corp.test", SOLARIS_DNS_BOOTSTRAP, 1, 1, 0, SOLARIS_DNS_SOURCE_UPSTREAM},
    /* SERVFAIL is a failure answer, selected or not; when every upstream
     * fails, a failure answer is returned. */
    {"a.fail.test", SOLARIS_DNS_CLIENT_QUERY, 0, 1, 0, SOLARIS_DNS_SOURCE_UPSTREAM},
    {"b.fail.test", SOLARIS_DNS_CLIENT_QUERY, 1, 1, 0, SOLARIS_DNS_SOURCE_UPSTREAM},
    {"c.double.test", SOLARIS_DNS_CLIENT_QUERY, 0, 0, 2, SOLARIS_DNS_SOURCE_UPSTREAM},
    /* Egress carriers: the client role may use a lookup-dependent egress. */
    {"x.egress.test", SOLARIS_DNS_CLIENT_QUERY, 0, 3, 0, SOLARIS_DNS_SOURCE_UPSTREAM},
    {"x.loop.test", SOLARIS_DNS_CLIENT_QUERY, 0, 3, 0, SOLARIS_DNS_SOURCE_UPSTREAM},
    /* Proxy-server role: lookup-dependent egress refused, next upstream used. */
    {"node.test", SOLARIS_DNS_PROXY_SERVER, 0, 1, 0, SOLARIS_DNS_SOURCE_UPSTREAM},
    /* Retired egress generation is an ordinary upstream failure. */
    {"x.gone.test", SOLARIS_DNS_CLIENT_QUERY, 0, 1, 0, SOLARIS_DNS_SOURCE_UPSTREAM},
    /* Concurrent upstreams: the slow first upstreams lose to the fast third. */
    {"a.slow.test", SOLARIS_DNS_CLIENT_QUERY, 0, 3, 0, SOLARIS_DNS_SOURCE_UPSTREAM},
    /* A fast SERVFAIL waits for the slower answer, even with no failover
     * RCODE selected; a fast NXDOMAIN is an answer and wins. */
    {"a.late.test", SOLARIS_DNS_CLIENT_QUERY, 1, 1, 0, SOLARIS_DNS_SOURCE_UPSTREAM},
    {"a.nx.test", SOLARIS_DNS_CLIENT_QUERY, 1, 0, 3, SOLARIS_DNS_SOURCE_UPSTREAM},
    /* Every upstream fails at the transport: the request fails. */
    {"x.dead.test", SOLARIS_DNS_CLIENT_QUERY, 0, 0, 0, 0},
};
#define STEP_COUNT (sizeof(steps) / sizeof(*steps))
typedef struct environment {
    solaris_executor_t *owner;
    solaris_budget_t *budget;
    solaris_dns_service_t *service;
    solaris_dns_binding_t *bindings[2];
    const solaris_dns_wire_t *query;
    solaris_test_event_t finished;
    uint16_t ports[4]; /* peers 1-3, then a refusing TCP port */
    size_t step;
    atomic_uint acquired, released, opened, refused, closed;
    atomic_size_t calls, fail_at;
} environment_t;
static void *allocate(void *context, size_t n)
{
    environment_t *e = context;
    return atomic_fetch_add(&e->calls, 1u) + 1u == atomic_load(&e->fail_at) ? NULL : malloc(n);
}
static void deallocate(void *context, void *p) { (void)context; free(p); }
static uint64_t now(void *context) { (void)context; return uv_hrtime(); }

typedef struct lease { environment_t *env; } lease_t;
static solaris_status_t egress_open(void *context, solaris_executor_t *owner, const solaris_dialer_options_t *options,
    const solaris_address_t *peer, const solaris_stream_callbacks_t *callbacks, void *callback_context,
    solaris_stream_t **out)
{
    lease_t *lease = context; atomic_fetch_add(&lease->env->opened, 1u);
    return solaris_dialer_open_stream(owner, options, peer, callbacks, callback_context, out);
}
static void lease_release(void *context)
{
    lease_t *lease = context; atomic_fetch_add(&lease->env->released, 1u); free(lease);
}
/* 7: plain egress; 8: egress whose leaf would resolve its own server name;
 * 9: a retired generation. */
static solaris_status_t egress_acquire(void *context, solaris_executor_t *owner, uint64_t id,
                                       const solaris_address_t *destination, solaris_dns_egress_lease_t *out)
{
    (void)destination;
    environment_t *e = context; CHECK(solaris_executor_is_owner(owner) && owner == e->owner);
    memset(out, 0, sizeof(*out));
    if (id == 9u) return SOLARIS_ECLOSED;
    CHECK(id == 7u || id == 8u);
    lease_t *lease = malloc(sizeof(*lease)); CHECK(lease); lease->env = e;
    atomic_fetch_add(&e->acquired, 1u);
    *out = (solaris_dns_egress_lease_t){.factory = {lease, egress_open}, .selection_revision = 5u,
        .server_lookup = id == 8u, .context = lease, .release = lease_release};
    return SOLARIS_OK;
}
static void egress_retain(void *context) { (void)context; }
static void egress_release(void *context) { (void)context; }
static void on_close(void *context)
{
    environment_t *e = context; atomic_fetch_add(&e->closed, 1u); solaris_test_event_signal(&e->finished);
}
static void next_step(environment_t *e);
static void done(void *context, solaris_dns_request_t *request, const solaris_dns_service_result_t *result)
{
    environment_t *e = context; (void)request;
    const step_t *step = &steps[e->step];
    if ((result->status != SOLARIS_OK) != !step->expect_source)
        fprintf(stderr, "step %zu (%s): status %d\n", e->step, step->name, result->status);
    if (!step->expect_source) {
        CHECK(result->status != SOLARIS_OK && !result->response && !solaris_dns_lookup_terminal(result->status));
        solaris_dns_wire_release(e->query); e->query = NULL;
        e->step++; next_step(e); return;
    }
    CHECK(result->status == SOLARIS_OK && result->response);
    const solaris_dns_header_t *header = solaris_dns_wire_header(result->response);
    if (header->rcode != step->expect_rcode || result->source != step->expect_source)
        fprintf(stderr, "step %zu (%s): rcode %u source %u\n", e->step, step->name, header->rcode, result->source);
    CHECK(header->rcode == step->expect_rcode && result->source == step->expect_source);
    if (step->expect_last) {
        const solaris_dns_record_t *record = solaris_dns_wire_record(result->response, 0);
        CHECK(record && record->type == SOLARIS_DNS_A);
        if (record->value.address[3] != step->expect_last)
            fprintf(stderr, "step %zu (%s): answered by peer %u\n", e->step, step->name, record->value.address[3]);
        CHECK(record->value.address[3] == step->expect_last);
    }
    solaris_dns_wire_release(e->query); e->query = NULL;
    e->step++; next_step(e);
}
static void next_step(environment_t *e)
{
    if (e->step == STEP_COUNT) {
        for (unsigned i = 0; i < 2; i++) solaris_dns_binding_release(e->bindings[i]);
        e->bindings[0] = e->bindings[1] = NULL;
        CHECK(solaris_dns_service_close(e->service) == SOLARIS_OK); return;
    }
    const step_t *step = &steps[e->step];
    solaris_dns_question_t question; memset(&question, 0, sizeof(question));
    question.type = SOLARIS_DNS_A; question.class_code = SOLARIS_DNS_IN;
    CHECK(solaris_dns_name_from_text(step->name, &question.name) == SOLARIS_OK);
    solaris_buffer_t *bytes;
    CHECK(solaris_dns_wire_make_query(e->budget, (uint16_t)(0x2000u + e->step), SOLARIS_DNS_RD, &question, NULL, &bytes) == SOLARIS_OK);
    solaris_dns_wire_t *query;
    CHECK(solaris_dns_wire_parse(e->budget, solaris_buffer_data(bytes), solaris_buffer_length(bytes), NULL, &query, NULL) == SOLARIS_OK);
    solaris_buffer_release(bytes); e->query = query;
    solaris_dns_query_options_t options = {.owner = e->owner,
        .view = {step->role, 1u, 12u + step->view, 13u, 0u}, .deadline_ns = uv_hrtime() + UINT64_C(3000000000)};
    solaris_dns_request_t *request;
    CHECK(solaris_dns_service_query(e->bindings[step->view], &options, query, done, e, &request) == SOLARIS_OK);
}
static solaris_dns_upstream_t upstream(environment_t *e, uint64_t id, unsigned peer, const char *scheme, uint64_t egress)
{
    solaris_dns_upstream_t u; memset(&u, 0, sizeof(u)); u.id = id; u.egress_id = egress;
    u.transport = solaris_dns_transport_find(scheme, strlen(scheme)); CHECK(u.transport);
    CHECK(solaris_address_parse("127.0.0.1", e->ports[peer - 1u], &u.address) == SOLARIS_OK); return u;
}
static void setup(void *context, solaris_status_t status)
{
    environment_t *e = context; CHECK(status == SOLARIS_OK);
    const char *udp = "udp", *tcp = "tcp";
    solaris_dns_upstream_t base[] = {upstream(e, 1, 1, udp, 0)}, proxy[] = {upstream(e, 1, 3, tcp, 0)},
        corp[] = {upstream(e, 1, 2, udp, 0)}, api[] = {upstream(e, 1, 3, udp, 0)},
        fail[] = {upstream(e, 1, 2, udp, 0), upstream(e, 2, 1, tcp, 0)},
        twice[] = {upstream(e, 1, 2, udp, 0), upstream(e, 2, 2, tcp, 0)},
        egress[] = {upstream(e, 1, 3, tcp, 7)}, loop[] = {upstream(e, 1, 3, tcp, 8)},
        gone[] = {upstream(e, 1, 3, tcp, 9), upstream(e, 2, 1, udp, 0)},
        proxy_loop[] = {upstream(e, 1, 3, tcp, 8), upstream(e, 2, 1, udp, 0)},
        slow[] = {upstream(e, 1, 2, udp, 0), upstream(e, 2, 2, tcp, 0), upstream(e, 3, 3, udp, 0)},
        late[] = {upstream(e, 1, 2, udp, 0), upstream(e, 2, 1, tcp, 0)},
        dead[] = {upstream(e, 1, 3, tcp, 9), upstream(e, 2, 4, tcp, 0)};
    solaris_dns_policy_rule_t rules[] = {
        {SOLARIS_DOMAIN_SUFFIX, "corp.test", {1u, 11u, corp, 1u}},
        {SOLARIS_DOMAIN_EXACT, "api.test", {2u, 12u, api, 1u}},
        {SOLARIS_DOMAIN_SUFFIX, "fail.test", {3u, 13u, fail, 2u}},
        {SOLARIS_DOMAIN_SUFFIX, "double.test", {4u, 14u, twice, 2u}},
        {SOLARIS_DOMAIN_SUFFIX, "egress.test", {5u, 15u, egress, 1u}},
        {SOLARIS_DOMAIN_SUFFIX, "loop.test", {6u, 16u, loop, 1u}},
        {SOLARIS_DOMAIN_SUFFIX, "gone.test", {7u, 17u, gone, 2u}},
        {SOLARIS_DOMAIN_SUFFIX, "slow.test", {8u, 18u, slow, 3u}},
        {SOLARIS_DOMAIN_SUFFIX, "late.test", {9u, 19u, late, 2u}},
        {SOLARIS_DOMAIN_SUFFIX, "nx.test", {10u, 20u, late, 2u}},
        {SOLARIS_DOMAIN_SUFFIX, "dead.test", {11u, 21u, dead, 2u}}};
    solaris_dns_resolver_view_options_t options; solaris_dns_resolver_view_options_init(&options);
    options.network_revision = 13u; options.query_timeout_ms = 2000u; options.wire_use_hosts = 0u;
    for (size_t i = 0; i < SOLARIS_DNS_ROLE_COUNT; i++) options.role[i] = (solaris_dns_role_options_t){0u, i + 1u, base, 1u};
    options.policies = rules; options.policy_count = sizeof(rules) / sizeof(*rules);
    options.egress = (solaris_dns_egress_t){e, egress_retain, egress_release, egress_acquire};
    options.resolver_revision = 12u;
    /* Invalid shapes are rejected before any allocation is kept. */
    solaris_dns_resolver_view_t *view = (void *)1;
    solaris_dns_policy_rule_t bad = rules[0]; bad.name = "Corp.test";
    solaris_dns_resolver_view_options_t invalid = options; invalid.policies = &bad; invalid.policy_count = 1u;
    CHECK(solaris_dns_resolver_view_create(e->budget, &invalid, &view) == SOLARIS_EINVAL && !view);
    invalid = options; invalid.failover_rcodes = 1u << 3;
    CHECK(solaris_dns_resolver_view_create(e->budget, &invalid, &view) == SOLARIS_EINVAL);
    invalid = options; invalid.resolver_revision = 12u; invalid.egress = (solaris_dns_egress_t){0};
    CHECK(solaris_dns_resolver_view_create(e->budget, &invalid, &view) == SOLARIS_EINVAL);
    solaris_dns_upstream_t udp_egress = upstream(e, 1, 1, udp, 7);
    invalid = options; invalid.role[0].upstreams = &udp_egress;
    CHECK(solaris_dns_resolver_view_create(e->budget, &invalid, &view) == SOLARIS_EINVAL);
    solaris_dns_service_options_t service; solaris_dns_service_options_init(&service);
    service.owner = e->owner; service.budget = e->budget; service.initial_network_revision = 13u;
    service.context = e; service.on_close = on_close;
    CHECK(solaris_dns_service_create(&service, &e->service) == SOLARIS_OK);
    for (unsigned i = 0; i < 2; i++) {
        options.resolver_revision = 12u + i;
        options.failover_rcodes = i ? 0u : SOLARIS_DNS_FAILOVER_SERVFAIL;
        options.role[SOLARIS_DNS_PROXY_SERVER - 1u] = i ? (solaris_dns_role_options_t){0u, 3u, proxy, 1u} :
            (solaris_dns_role_options_t){0u, 3u, proxy_loop, 2u};
        CHECK(solaris_dns_resolver_view_create(e->budget, &options, &view) == SOLARIS_OK);
        CHECK(solaris_dns_binding_create(e->service, view, &e->bindings[i]) == SOLARIS_OK);
        solaris_dns_resolver_view_release(view);
    }
    /* Deep copies: the caller's arrays and names may now change. */
    memset(rules, 0xee, sizeof(rules)); memset(corp, 0xee, sizeof(corp)); memset(base, 0xee, sizeof(base));
    next_step(e);
}
int main(int argc, char **argv)
{
    CHECK(argc == 5);
    environment_t e; memset(&e, 0, sizeof(e));
    for (unsigned i = 0; i < 4; i++) e.ports[i] = (uint16_t)strtoul(argv[1 + i], NULL, 10);
    atomic_init(&e.acquired, 0u); atomic_init(&e.released, 0u); atomic_init(&e.opened, 0u);
    atomic_init(&e.refused, 0u); atomic_init(&e.closed, 0u); atomic_init(&e.calls, 0u); atomic_init(&e.fail_at, 0u);
    CHECK(!solaris_test_event_init(&e.finished, 0));
    solaris_runtime_services_t services = {&e, allocate, deallocate, now, NULL};
    CHECK(solaris_budget_create(32u * 1024u * 1024u, &services, &e.budget) == SOLARIS_OK);
    solaris_executor_options_t options = {.id = 0, .owner_context = &e, .queue_capacity = 128u, .resource_limit = 2048u,
        .budget = e.budget, .services = &services};
    CHECK(solaris_executor_create(&options, &e.owner) == SOLARIS_OK && solaris_executor_activate(e.owner, 1u) == SOLARIS_OK);
    CHECK(solaris_executor_post(e.owner, setup, &e) == SOLARIS_OK);
    solaris_test_event_wait(&e.finished);
    CHECK(solaris_executor_begin_quiesce(e.owner) == SOLARIS_OK && solaris_executor_wait_quiescent(e.owner) == SOLARIS_OK);
    solaris_dns_service_release(e.service);
    CHECK(solaris_executor_destroy(e.owner) == SOLARIS_OK);
    /* Every lease was released after its channel closed; the lookup-dependent
     * lease was refused for the proxy-server role before opening anything. */
    CHECK(atomic_load(&e.acquired) == 3u && atomic_load(&e.released) == 3u && atomic_load(&e.opened) == 2u);
    CHECK(atomic_load(&e.closed) == 1u && solaris_budget_used(e.budget) == 0u);
    solaris_budget_release(e.budget); solaris_test_event_destroy(&e.finished);
    printf("{\"steps\":%zu,\"acquired\":%u,\"opened\":%u}\n", e.step, atomic_load(&e.acquired), atomic_load(&e.opened));
    return 0;
}
