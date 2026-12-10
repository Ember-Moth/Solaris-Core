#include "dns/dot/internal.h"
#include "contracts/dns/transport.h"
#include <string.h>

/* tls:// module: the pooled DoT client behind the DNS transport descriptor. */
typedef struct dot_request {
    solaris_dot_query_t *query;
    solaris_dns_transport_done_fn done;
    void *context;
} dot_request_t;
static solaris_status_t create(solaris_executor_t *owner, const solaris_dns_transport_options_t *o, void **client)
{
    if (!client) return SOLARIS_EINVAL;
    *client = NULL;
    if (!o || o->path) return SOLARIS_EINVAL;
    solaris_dot_options_t d; solaris_dot_options_init(&d);
    d.peer = o->peer; d.trust = o->trust; d.identity = o->identity; d.view = o->view; d.egress_id = o->egress_id;
    d.dialer = o->dialer; d.carrier = o->carrier; d.parent_scope = o->parent_scope;
    d.on_close = o->on_close; d.context = o->context;
    return solaris_dot_client_create(owner, &d, (solaris_dot_client_t **)client);
}
static void answered(void *context, solaris_dot_query_t *query, const solaris_dot_result_t *result)
{
    dot_request_t *r = context; (void)query;
    r->done(r->context, result->status, result->response);
    solaris_memory_free(r);
}
static solaris_status_t query(void *client, const solaris_dns_wire_t *wire, const solaris_dns_transport_query_t *o,
    solaris_dns_transport_done_fn done, void *context, void **out)
{
    if (!out) return SOLARIS_EINVAL;
    *out = NULL;
    solaris_dot_client_t *c = client;
    if (!c || !o || !done) return SOLARIS_EINVAL;
    if (!solaris_executor_is_owner(c->scope.owner)) return SOLARIS_ETHREAD;
    dot_request_t *r = solaris_memory_allocate(solaris_executor_budget(c->scope.owner), sizeof(*r));
    if (!r) return SOLARIS_ENOMEM;
    r->done = done; r->context = context;
    solaris_dot_query_options_t q = {.deadline_ns = o->deadline_ns, .view = o->view, .parent_scope = o->parent_scope};
    solaris_status_t rc = solaris_dot_query_start(c, wire, &q, answered, r, &r->query);
    if (rc != SOLARIS_OK) { solaris_memory_free(r); return rc; }
    *out = r; return SOLARIS_OK;
}
static solaris_status_t cancel(void *request)
{ return request ? solaris_dot_query_cancel(((dot_request_t *)request)->query) : SOLARIS_EINVAL; }
static solaris_status_t close_client(void *client, solaris_status_t reason)
{ return solaris_dot_client_close(client, reason); }
const solaris_dns_transport_module_t solaris_dns_tls_transport = {
    .scheme = "tls", .default_port = 853, .flags = SOLARIS_DNS_CARRIER | SOLARIS_DNS_IDENTITY,
    .create = create, .query = query, .cancel = cancel, .close = close_client};
