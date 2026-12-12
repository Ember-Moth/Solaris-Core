#ifndef SOLARIS_ROUTE_H
#define SOLARIS_ROUTE_H
#include <solaris/config.h>
#include <solaris/observe.h>
#include "contracts/flow/plan.h"
#include "contracts/policy/rule.h"
#include "dns/system/resolver.h"
#include "contracts/dns/lookup.h"

/* Immutable compiled routing table owned by a configuration image (or test).
 * Holds merged domain hash table, destination/source CIDR tries, sorted
 * residual matcher list, and per-rule targets/flags. */
typedef struct solaris_route_table solaris_route_table_t;

typedef struct solaris_route_builder_options {
    solaris_budget_t *budget;
    const solaris_rule_resource_t *resources;
    size_t resource_count;
    size_t resource_limit_bytes;
    uint32_t line_limit_bytes;
    uint32_t entry_limit;
} solaris_route_builder_options_t;

solaris_status_t solaris_rule_builder_create(const solaris_route_builder_options_t *options,
                                             solaris_rule_builder_t **out);
solaris_status_t solaris_rule_builder_add(solaris_rule_builder_t *builder, const char *kind,
                                          const char *value, int no_resolve, uint64_t target_id,
                                          const solaris_config_sink_t *diag);
solaris_status_t solaris_rule_builder_add_final(solaris_rule_builder_t *builder, uint64_t target_id);
/* Freezes the table and always consumes/destroys *builder (*builder = NULL). */
solaris_status_t solaris_rule_builder_finish(solaris_rule_builder_t **builder,
                                             solaris_route_table_t **out);
void solaris_rule_builder_destroy(solaris_rule_builder_t *builder);
void solaris_route_table_destroy(solaris_route_table_t *table);
size_t solaris_route_table_rule_count(const solaris_route_table_t *table);
uint64_t solaris_route_table_rule_target(const solaris_route_table_t *table, size_t index);
uint64_t solaris_route_table_fingerprint(const solaris_route_table_t *table);

typedef struct solaris_flow_metadata {
    solaris_address_t source, destination, resolved;
    solaris_address_t original_destination, sniffed;
    uint32_t network, resolved_valid, domain_source;
    uint64_t inbound_id, connection_id, config_revision, selection_revision;
} solaris_flow_metadata_t;
/* An owned, thread-safe reference (e.g. a Fake-IP mapping pin). release may
 * run on any thread exactly once; a zero lease has no release. */
typedef struct solaris_route_lease {
    void *context;
    void (*release)(void *context);
} solaris_route_lease_t;
void solaris_route_lease_release(solaris_route_lease_t *lease);
/* Restore callback: name is borrowed until return (normalized ASCII); lease is
 * transferred to the callee on SOLARIS_OK and is zero otherwise. EACCESS means
 * a synthetic address without a mapping: never dial it. */
typedef void (*solaris_restore_fn)(void *user, solaris_status_t status, const char *name,
    solaris_route_lease_t lease);
typedef struct solaris_route_result {
    solaris_dial_plan_t plan;
    solaris_flow_metadata_t metadata;
    /* Client-visible synthetic destination when restore replaced a numeric
     * destination by its name (metadata.destination). The lease pins that
     * mapping; take it with solaris_route_result_take_lease. */
    solaris_address_t synthetic;
    uint32_t synthetic_valid;
    solaris_route_lease_t lease;
    /* Independent from the logical/rule target; can preserve the original
     * numeric endpoint or reuse an address from local resolution. */
    solaris_address_t dial_target;
    /* UINT64_MAX means mode selection or the legitimate DIRECT fallback. */
    uint64_t rule_index;
    uint32_t effective_capabilities;
} solaris_route_result_t;
typedef struct solaris_route_job solaris_route_job_t;
typedef struct solaris_route_options {
    solaris_executor_t *owner;
    solaris_flow_metadata_t metadata;
    solaris_mode_t mode;
    const struct solaris_sniff_config *sniff; /* Pinned by context like table. */
    int sniff_override_destination;
    /* Borrowed immutable route table pinned by context for the full job.
     * NULL is valid and means zero rules (DIRECT fallback in rule mode). */
    const solaris_route_table_t *table;
    uint64_t direct_target, global_target, timeout_ms;
    /* Global mode only: loopback, private (RFC 1918, CGNAT, IPv6 ULA),
     * link-local, multicast and broadcast addresses and the names localhost
     * and *.local go to direct_target instead of global_target. A Fake-IP
     * destination is judged by its restored name, never by its address. */
    int global_bypass;
    void *context;
    /* Context pins immutable config AND control views for the full job. These
     * optional functions must be provided as a pair, and run on owner. */
    void (*retain)(void *context);
    void (*release)(void *context);
    /* No network I/O. Acquire one owned leaf plan plus its effective (module x
     * configuration x host) capabilities. On rejection returns no lease. */
    solaris_status_t (*acquire)(void *context, solaris_executor_t *owner, uint64_t target_id,
        const solaris_flow_metadata_t *flow, solaris_dial_plan_t *plan, uint32_t *effective_capabilities);
    /* Same as solaris_resolve_start: acceptance promises a deferred exactly-
     * once callback, including cancellation; rejection has no callback. The
     * request expires when that callback returns. cancel never omits it. */
    solaris_status_t (*resolve)(void *context, solaris_executor_t *owner, const solaris_address_t *target,
        uint64_t timeout_ms, solaris_resolve_fn callback, void *user, void **request);
    void (*cancel_resolve)(void *context, void *request);
    /* Optional fixed address lookup for later Direct UDP destination mappings.
     * A routed association pins this routing context until final destruction
     * when these hooks are set; retain/release must therefore be present.
     * This lookup uses DIRECT_TARGET and the captured revisions, independent
     * of a listener's older dispatcher context. It never reselects the plan. */
    solaris_dns_lookup_t dial_lookup;
    solaris_dns_lookup_view_t dial_lookup_view;
    /* Optional synthetic-destination restore (Fake-IP), all or none. synthetic
     * is pure and thread-safe. restore runs once, before rule evaluation, for
     * a numeric destination that synthetic accepts; it follows the resolve
     * contract (deferred exactly once on owner, including cancellation). Hooks
     * are also used later by a UDP association for new destination mappings. */
    int (*synthetic)(void *context, const solaris_address_t *address);
    solaris_status_t (*restore)(void *context, solaris_executor_t *owner, const solaris_address_t *address,
        solaris_restore_fn callback, void *user, void **request);
    void (*cancel_restore)(void *context, void *request);
    /* Deferred, exactly once after accepted start, including cancel. result is
     * borrowed; move its owned plan with result_take_plan during this callback.
     * Unclaimed plans are released after callback. Job expires on return. */
    void (*done)(void *user, solaris_status_t status, solaris_route_result_t *result);
    void *user;
} solaris_route_options_t;
/* Job creation, cancellation and result transfer run on options.owner. */
solaris_status_t solaris_route_start(const solaris_route_options_t *options, solaris_route_job_t **out);
void solaris_route_cancel(solaris_route_job_t *job);
solaris_status_t solaris_route_result_take_plan(solaris_route_result_t *result, solaris_dial_plan_t *out);
/* Moves the optional restore lease out of the result (zero if none). */
void solaris_route_result_take_lease(solaris_route_result_t *result, solaris_route_lease_t *out);
#endif
