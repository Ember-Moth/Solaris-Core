#include "dns/doh/internal.h"
#include "contracts/dns/service.h"
#include "dns/doh/parse.h"
#include <string.h>

/* https:// module: the pooled HTTP/2 DoH client behind the DNS transport
 * descriptor. The path grammar is the client's own. */
typedef struct doh_request {
    solaris_doh_query_t *query;
    solaris_dns_transport_done_fn done;
    void *context;
} doh_request_t;
static solaris_status_t compile(solaris_dns_upstream_t *upstream, const char **message)
{
    if (!upstream->path) upstream->path = "/dns-query";
    if (!doh_path_valid(upstream->path, strlen(upstream->path))) {
        *message = "DNS-over-HTTPS path must be an absolute path without query or fragment";
        return SOLARIS_EINVAL;
    }
    return SOLARIS_OK;
}
static solaris_status_t create(solaris_executor_t *owner, const solaris_dns_transport_options_t *o, void **client)
{
    if (!client) return SOLARIS_EINVAL;
    *client = NULL;
    if (!o) return SOLARIS_EINVAL;
    solaris_doh_options_t d; solaris_doh_options_init(&d);
    d.peer = o->peer; d.trust = o->trust; d.identity = o->identity; d.path = o->path; d.view = o->view;
    d.egress_id = o->egress_id; d.dialer = o->dialer; d.carrier = o->carrier; d.parent_scope = o->parent_scope;
    d.on_close = o->on_close; d.context = o->context;
    return solaris_doh_client_create(owner, &d, (solaris_doh_client_t **)client);
}
static void answered(void *context, solaris_doh_query_t *query, const solaris_doh_result_t *result)
{
    doh_request_t *r = context; (void)query;
    r->done(r->context, result->status, result->response);
    solaris_memory_free(r);
}
static solaris_status_t query(void *client, const solaris_dns_wire_t *wire, const solaris_dns_transport_query_t *o,
    solaris_dns_transport_done_fn done, void *context, void **out)
{
    if (!out) return SOLARIS_EINVAL;
    *out = NULL;
    solaris_doh_client_t *c = client;
    if (!c || !o || !done) return SOLARIS_EINVAL;
    if (!solaris_executor_is_owner(c->scope.owner)) return SOLARIS_ETHREAD;
    doh_request_t *r = solaris_memory_allocate(solaris_executor_budget(c->scope.owner), sizeof(*r));
    if (!r) return SOLARIS_ENOMEM;
    r->done = done; r->context = context;
    solaris_doh_query_options_t q = {.method = o->method == SOLARIS_DNS_HTTPS_GET ? SOLARIS_DOH_GET : SOLARIS_DOH_POST,
        .deadline_ns = o->deadline_ns, .view = o->view, .parent_scope = o->parent_scope};
    solaris_status_t rc = solaris_doh_query_start(c, wire, &q, answered, r, &r->query);
    if (rc != SOLARIS_OK) { solaris_memory_free(r); return rc; }
    *out = r; return SOLARIS_OK;
}
static solaris_status_t cancel(void *request)
{ return request ? solaris_doh_query_cancel(((doh_request_t *)request)->query) : SOLARIS_EINVAL; }
static solaris_status_t close_client(void *client, solaris_status_t reason)
{ return solaris_doh_client_close(client, reason); }
const solaris_dns_transport_module_t solaris_dns_https_transport = {
    .scheme = "https", .default_port = 443, .flags = SOLARIS_DNS_CARRIER | SOLARIS_DNS_IDENTITY | SOLARIS_DNS_HTTP,
    .compile = compile, .create = create, .query = query, .cancel = cancel, .close = close_client};
