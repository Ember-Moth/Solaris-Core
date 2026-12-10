#ifndef SOLARIS_DNS_SERVICE_INTERNAL_H
#define SOLARIS_DNS_SERVICE_INTERNAL_H
#include "contracts/dns/service.h"
#include <stdatomic.h>

struct solaris_dns_resolver_view {
    atomic_size_t references;
    /* Every pointer below refers into this single owned allocation, except
     * hosts and the egress context, which are retained. */
    solaris_dns_resolver_view_options_t options;
};
/* Wire name to a normalized domain (see core/domain); 0 when the name has
 * bytes the shared matcher cannot represent, which then matches nothing. */
int solaris_dns_name_normalized(const solaris_dns_name_t *name, char out[256]);
/* Role list or the first matching policy for the upstream question name.
 * PROXY_SERVER and BOOTSTRAP never consult policies. Pure, any thread. */
const solaris_dns_role_options_t *solaris_dns_view_servers(const solaris_dns_resolver_view_t *view,
    uint32_t role, const solaris_dns_name_t *name);
struct solaris_dns_binding {
    atomic_size_t references;
    solaris_dns_service_t *service;
    const solaris_dns_resolver_view_t *view;
};
solaris_budget_t *solaris_dns_service_budget(solaris_dns_service_t *service);
/* Tracks an entire address lookup (including requester-local OS cleanup) in
 * the service's shutdown barrier. Finish after its user callback returns. */
solaris_status_t solaris_dns_activity_start(solaris_dns_binding_t *binding,
    const solaris_dns_query_options_t *options, void (*cancel)(void *, solaris_status_t),
    void *context, solaris_dns_request_t **out);
solaris_status_t solaris_dns_activity_status(solaris_dns_request_t *request);
void solaris_dns_activity_finish(solaris_dns_request_t *request);
solaris_status_t solaris_dns_lookup_start(void *context, solaris_executor_t *owner,
    const solaris_dns_lookup_view_t *view, const solaris_address_t *target,
    uint64_t deadline_ns, solaris_resolve_fn callback, void *user, void **request);
void solaris_dns_lookup_cancel(void *context, void *request);
#endif
