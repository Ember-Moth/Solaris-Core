#ifndef SOLARIS_DNS_SERVICE_H
#define SOLARIS_DNS_SERVICE_H

#include "contracts/dns/cache.h"
#include "contracts/dns/transport.h"
#include "contracts/dns/hosts.h"
#include "core/domain/domain.h"

#define SOLARIS_DNS_ROLE_COUNT 5u
#define SOLARIS_DNS_MAX_UPSTREAMS 16u
typedef struct solaris_dns_service solaris_dns_service_t;
typedef struct solaris_dns_resolver_view solaris_dns_resolver_view_t;
typedef struct solaris_dns_binding solaris_dns_binding_t;
typedef struct solaris_dns_request solaris_dns_request_t;
#define SOLARIS_DNS_MAX_POLICIES 1024u
#define SOLARIS_DNS_MAX_FAKEIP_FILTERS 1024u
struct solaris_dns_upstream {
    uint64_t id;
    solaris_address_t address; /* Numeric, nonzero port. */
    /* Registered transport module (solaris_dns_transport_find). Its flags
     * decide which fields below may be set. */
    const solaris_dns_transport_module_t *transport;
    /* Zero selects the protected physical dialer. Otherwise an opaque target
     * that the view's egress provider turns into a stream carrier on the
     * service owner; requires SOLARIS_DNS_CARRIER. */
    uint64_t egress_id;
    /* SOLARIS_DNS_IDENTITY: TLS identity (DNS name or IP text, independent of
     * the numeric address). SOLARIS_DNS_HTTP: request path and method.
     * NULL/zero otherwise. Copied by view creation. */
    const char *server_name, *path;
    uint32_t method;
};
typedef struct solaris_dns_role_options {
    uint64_t policy_id, upstream_set_id;
    const solaris_dns_upstream_t *upstreams;
    size_t upstream_count;
} solaris_dns_role_options_t;
/* Ordered name policy. kind is SOLARIS_DOMAIN_EXACT or SOLARIS_DOMAIN_SUFFIX
 * and name is normalized by solaris_domain_normalize (the shared routing
 * matcher). Policies apply to ROUTE/DIRECT/CLIENT roles only; PROXY_SERVER and
 * BOOTSTRAP always use their role lists. policy_id and upstream_set_id of each
 * rule must be unique within the view. */
typedef struct solaris_dns_policy_rule {
    uint32_t kind;
    const char *name;
    solaris_dns_role_options_t servers;
} solaris_dns_policy_rule_t;
/* failover_rcodes bits, indexed by RCODE. Only these three are accepted.
 * SERVFAIL is a failure answer whether or not its bit is set. */
#define SOLARIS_DNS_FAILOVER_SERVFAIL (1u << 2)
#define SOLARIS_DNS_FAILOVER_NOTIMP (1u << 4)
#define SOLARIS_DNS_FAILOVER_REFUSED (1u << 5)
/* Fake-IP name filter entry: SOLARIS_DOMAIN_EXACT or SOLARIS_DOMAIN_SUFFIX
 * with a normalized name, matched like policy rules. */
typedef struct solaris_dns_name_filter {
    uint32_t kind;
    const char *name;
} solaris_dns_name_filter_t;
/* Engine-level synthetic address provider (Fake-IP pool). Service-owner only;
 * synthesize maps a normalized name to an address of family and extends its
 * client-visible lifetime to ttl_ms. ENOTSUP: no pool for that family. Other
 * failures (exhaustion, closed pool) become SERVFAIL answers. */
typedef struct solaris_dns_fakeip {
    void *context;
    void (*retain)(void *context);
    void (*release)(void *context);
    solaris_status_t (*synthesize)(void *context, solaris_executor_t *owner, const char *name, uint32_t family,
        uint64_t ttl_ms, solaris_address_t *out);
} solaris_dns_fakeip_t;
/* A per-exchange egress lease, owned by the service owner until release.
 * The factory context stays valid until release; the service releases only
 * after every channel opened through it has closed. server_lookup reports
 * that the leaf outbound must resolve its own server name through the
 * PROXY_SERVER role; such a lease is refused for PROXY_SERVER/BOOTSTRAP
 * queries (EDEADLOCK), which is the runtime half of the cycle rule. */
typedef struct solaris_dns_egress_lease {
    solaris_stream_factory_t factory;
    uint64_t selection_revision, node_id;
    uint32_t server_lookup;
    void *context;
    void (*release)(void *context);
} solaris_dns_egress_lease_t;
typedef struct solaris_dns_egress {
    void *context;
    /* Paired thread-safe hooks; the view retains context for its lifetime. */
    void (*retain)(void *context);
    void (*release)(void *context);
    /* Service-owner only and without network I/O. Rejection leaves *out empty.
     * ECLOSED means the configuration generation owning the target retired. */
    solaris_status_t (*acquire)(void *context, solaris_executor_t *owner, uint64_t egress_id,
        const solaris_address_t *destination, solaris_dns_egress_lease_t *out);
} solaris_dns_egress_t;
typedef struct solaris_dns_resolver_view_options {
    uint64_t resolver_revision, network_revision;
    const solaris_hosts_t *hosts;
    uint32_t wire_use_hosts, ipv6, prefer_ipv6, ipv6_wait_ms;
    uint64_t query_timeout_ms;
    uint32_t allow_stale, allow_system_lookup;
    /* allow_system_lookup defaults to 0. Only the address adapter may use OS
     * resolution after a hosts miss with no explicit upstream. Never for wire
     * queries, and never enabled by strict TUN configuration. */
    /* Index is lookup.h role - 1. An empty role has no network upstream.
     * Every upstream of the selected list is queried at once; the first
     * answer wins and the other queries are cancelled. Transport errors
     * (including egress/protocol validation and timeouts), SERVFAIL and the
     * RCODEs selected in failover_rcodes are failures, which never win while
     * another upstream is pending; NOERROR, NXDOMAIN and NODATA are answers.
     * If every upstream fails, the last failure answer received is returned,
     * else the last transport error. A terminal status (lookup.h) from any
     * upstream ends the exchange. No implicit public DNS or answer filtering.
     * Set/list/order/policy changes require a new resolver revision. */
    solaris_dns_role_options_t role[SOLARIS_DNS_ROLE_COUNT];
    const solaris_dns_policy_rule_t *policies;
    size_t policy_count;
    uint32_t failover_rcodes;
    /* Required when any upstream has a nonzero egress_id; copied/retained. */
    solaris_dns_egress_t egress;
    /* Shared host trust for TLS/HTTPS upstreams (one per prepare); retained.
     * Its pointer identity is part of every encrypted connection-pool key. */
    solaris_tls_context_t *tls_trust;
    /* Fake-IP answers for CLIENT_QUERY IN A/AAAA when synthesize is set. Host
     * hits and filtered names resolve normally; other roles never see them.
     * ttl is seconds (1..3600); filters are deep-copied. */
    solaris_dns_fakeip_t fakeip;
    uint32_t fakeip_ttl;
    const solaris_dns_name_filter_t *fakeip_filter;
    size_t fakeip_filter_count;
} solaris_dns_resolver_view_options_t;
void solaris_dns_resolver_view_options_init(solaris_dns_resolver_view_options_t *options);
/* Pure, bounded construction; deep-copies upstream arrays, policy rules and
 * names, retains hosts and the egress context. No I/O or executor affinity.
 * View references may cross owner boundaries. */
solaris_status_t solaris_dns_resolver_view_create(solaris_budget_t *budget,
    const solaris_dns_resolver_view_options_t *options, solaris_dns_resolver_view_t **out);
void solaris_dns_resolver_view_retain(const solaris_dns_resolver_view_t *view);
void solaris_dns_resolver_view_release(const solaris_dns_resolver_view_t *view);

typedef struct solaris_dns_service_options {
    solaris_executor_t *owner; /* First implementation: engine worker 0. */
    solaris_budget_t *budget;
    solaris_scope_t *parent_scope; /* Optional same-owner rejected-create fence. */
    uint64_t initial_network_revision;
    size_t inflight_limit, waiter_limit, waiters_per_query;
    solaris_dns_cache_options_t cache;
    solaris_dialer_options_t dialer;
    /* Optional paired thread-safe hooks for dialer.policy_context. Retained
     * through service I/O close, not through inert external binding lifetime.
     * Other borrowed dialer contexts must likewise outlive on_close. */
    void (*policy_context_retain)(void *context);
    void (*policy_context_release)(void *context);
    void *context;
    void (*on_close)(void *context);
} solaris_dns_service_options_t;
void solaris_dns_service_options_init(solaris_dns_service_options_t *options);
/* Owner-only activation. Rejection sets *out=NULL with no on_close; the parent
 * scope fences any already-created asynchronous cleanup. Successful close
 * waits for transports, refreshes, requester callbacks and their final ACKs.
 * Engine stop also closes the service. External refs keep only an inert handle
 * after on_close; they never delay I/O close or executor quiescence. */
solaris_status_t solaris_dns_service_create(const solaris_dns_service_options_t *options,
    solaris_dns_service_t **out);
void solaris_dns_service_retain(solaris_dns_service_t *service);
void solaris_dns_service_release(solaris_dns_service_t *service);
solaris_status_t solaris_dns_service_close(solaris_dns_service_t *service);
/* Any thread. Switches to a different nonzero physical-network revision (an
 * identity, not an order: a previous network may return). Requests and
 * bindings of other revisions fail with ENETWORK_CHANGED from this call on,
 * including success queued to another owner. Before beginning any further
 * request the owner flushes the cache, settles earlier groups (their replies
 * are never cached) and closes earlier clients. A non-NULL dialer replaces the
 * create-time dialer for clients created afterwards; prepare_socket and
 * policy_context must stay the same. Like the create-time dialer, its async
 * policy context is borrowed until a later switch or on_close; the owner
 * retains it itself once applied. No host hook runs here. ECLOSED: closing. */
solaris_status_t solaris_dns_service_invalidate_network(solaris_dns_service_t *service,
    uint64_t network_revision, const solaris_dialer_options_t *dialer);
/* Owner-only memory relief. Drops cache entries past their stale window; with
 * all nonzero drops every entry and closes upstream clients without an
 * in-flight query. Pending queries, groups and busy clients are untouched. Adds what it
 * released to the counters. ECLOSED: closing. */
solaris_status_t solaris_dns_service_trim(solaris_dns_service_t *service, int all, size_t *entries,
    size_t *clients);

/* Inert thread-safe binding; no I/O. Pins service handle + immutable view.
 * Request view resolver/network revisions must match this binding; config and
 * selection revisions come from the flow's captured publication. */
solaris_status_t solaris_dns_binding_create(solaris_dns_service_t *service,
    const solaris_dns_resolver_view_t *view, solaris_dns_binding_t **out);
void solaris_dns_binding_retain(solaris_dns_binding_t *binding);
void solaris_dns_binding_release(solaris_dns_binding_t *binding);
solaris_dns_lookup_t solaris_dns_binding_lookup(solaris_dns_binding_t *binding);

enum { SOLARIS_DNS_SOURCE_HOSTS = 1, SOLARIS_DNS_SOURCE_CACHE = 2, SOLARIS_DNS_SOURCE_UPSTREAM = 3,
       SOLARIS_DNS_SOURCE_FAKEIP = 4 };
typedef struct solaris_dns_service_result {
    solaris_status_t status;
    const solaris_dns_wire_t *response; /* Borrowed until done returns; retainable. */
    solaris_dns_lookup_view_t view;
    uint64_t upstream_id;
    uint32_t source, stale;
} solaris_dns_service_result_t;
typedef void (*solaris_dns_service_fn)(void *context, solaris_dns_request_t *request,
    const solaris_dns_service_result_t *result);
typedef struct solaris_dns_query_options {
    solaris_executor_t *owner; /* Requesting owner, same non-NULL engine context. */
    solaris_scope_t *parent_scope; /* Optional same-owner request/cleanup fence. */
    solaris_dns_lookup_view_t view;
    uint64_t deadline_ns;
    uint32_t address_lookup; /* Internal lookup adapter: hosts always enabled. */
} solaris_dns_query_options_t;
/* Caller-owner start/cancel. Query retained on acceptance, never consumed.
 * Deadline is absolute in the shared engine monotonic domain. Same-owner hits
 * are also deferred. Acceptance guarantees exactly one done, including cancel;
 * rejection has no callback. Request expires when done returns. A cancelled
 * waiter cannot cancel peers; the last waiter cancels/drains its exchange.
 * Data admission is bounded. Preallocated result/cancel/ACK nodes remain usable
 * after ordinary executor admission closes. No callbacks under service lock.
 * Wire use-hosts is view-controlled; address lookup always consults hosts.
 * Binary/opaque upstream replies may be forwarded unchanged in layout. Hosts
 * alias rewriting that requires relocating opaque RDATA is explicitly ENOTSUP.
 * Policy selection uses the (alias-rewritten) upstream question name. */
solaris_status_t solaris_dns_service_query(solaris_dns_binding_t *binding,
    const solaris_dns_query_options_t *options, const solaris_dns_wire_t *query,
    solaris_dns_service_fn done, void *context, solaris_dns_request_t **out);
solaris_status_t solaris_dns_request_cancel(solaris_dns_request_t *request);

#endif
