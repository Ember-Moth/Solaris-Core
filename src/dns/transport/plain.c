#include "dns/transport/plain.h"
#include <string.h>

typedef struct plain_query plain_query_t;
typedef struct plain_client {
    solaris_scope_t scope;
    solaris_scope_t *parent;
    uint32_t kind;
    solaris_address_t peer;
    solaris_dialer_options_t dialer;
    solaris_stream_factory_t carrier;
    void (*on_close)(void *context);
    void *context;
    plain_query_t *queries;
    int closing;
} plain_client_t;
struct plain_query {
    plain_query_t *next;
    plain_client_t *client;
    solaris_dns_exchange_t *exchange;
    solaris_scope_t *parent;
    solaris_dns_transport_done_fn done;
    void *context;
};
static void cancelled(void *context)
{
    plain_client_t *c = context; c->closing = 1;
    for (plain_query_t *q = c->queries; q; q = q->next) (void)solaris_dns_exchange_cancel(q->exchange);
}
static void destroyed(void *context)
{
    plain_client_t *c = context; solaris_scope_t *parent = c->parent;
    c->on_close(c->context); solaris_memory_free(c);
    if (parent) solaris_scope_release(parent);
}
solaris_status_t solaris_dns_plain_create(solaris_executor_t *owner, uint32_t kind,
    const solaris_dns_transport_options_t *o, void **out)
{
    if (!out) return SOLARIS_EINVAL;
    *out = NULL;
    if (!owner || !o || !o->on_close || o->trust || o->identity || o->path ||
        (kind == SOLARIS_DNS_TRANSPORT_UDP && (o->carrier.open || o->carrier.context))) return SOLARIS_EINVAL;
    if (!solaris_executor_is_owner(owner)) return SOLARIS_ETHREAD;
    if (o->parent_scope && (o->parent_scope->owner != owner || o->parent_scope->cancelled || o->parent_scope->finishing))
        return SOLARIS_ECLOSED;
    plain_client_t *c = solaris_memory_allocate(solaris_executor_budget(owner), sizeof(*c));
    if (!c) return SOLARIS_ENOMEM;
    memset(c, 0, sizeof(*c)); c->kind = kind; c->peer = o->peer; c->dialer = o->dialer; c->carrier = o->carrier;
    c->on_close = o->on_close; c->context = o->context;
    solaris_status_t rc = solaris_scope_init(&c->scope, owner, cancelled, destroyed, c);
    if (rc != SOLARIS_OK) { solaris_memory_free(c); return rc; }
    c->parent = o->parent_scope; if (c->parent) solaris_scope_retain(c->parent);
    *out = c; return SOLARIS_OK;
}
static void exchanged(void *context, solaris_dns_exchange_t *exchange, const solaris_dns_exchange_result_t *result)
{
    plain_query_t *q = context; plain_client_t *c = q->client; (void)exchange;
    plain_query_t **cursor = &c->queries; while (*cursor != q) cursor = &(*cursor)->next;
    *cursor = q->next;
    q->done(q->context, result->status, result->response);
    solaris_scope_t *parent = q->parent; solaris_memory_free(q);
    if (parent) solaris_scope_release(parent);
}
solaris_status_t solaris_dns_plain_query(void *client, const solaris_dns_wire_t *query,
    const solaris_dns_transport_query_t *o, solaris_dns_transport_done_fn done, void *context, void **out)
{
    if (!out) return SOLARIS_EINVAL;
    *out = NULL;
    plain_client_t *c = client;
    if (!c || !query || !o || !done) return SOLARIS_EINVAL;
    if (!solaris_executor_is_owner(c->scope.owner)) return SOLARIS_ETHREAD;
    if (c->closing || c->scope.cancelled) return SOLARIS_ECLOSED;
    plain_query_t *q = solaris_memory_allocate(solaris_executor_budget(c->scope.owner), sizeof(*q));
    if (!q) return SOLARIS_ENOMEM;
    memset(q, 0, sizeof(*q)); q->client = c; q->done = done; q->context = context;
    solaris_dns_exchange_options_t e; solaris_dns_exchange_options_init(&e);
    e.upstream = c->peer; e.transport = c->kind; e.deadline_ns = o->deadline_ns; e.view = o->view;
    e.dialer = c->dialer; e.carrier = c->carrier; e.parent_scope = &c->scope;
    solaris_status_t rc = solaris_dns_exchange_start(c->scope.owner, query, &e, exchanged, q, &q->exchange);
    if (rc != SOLARIS_OK) { solaris_memory_free(q); return rc; }
    q->next = c->queries; c->queries = q;
    q->parent = o->parent_scope; if (q->parent) solaris_scope_retain(q->parent);
    *out = q; return SOLARIS_OK;
}
solaris_status_t solaris_dns_plain_cancel(void *request)
{
    plain_query_t *q = request;
    return q ? solaris_dns_exchange_cancel(q->exchange) : SOLARIS_EINVAL;
}
solaris_status_t solaris_dns_plain_close(void *client, solaris_status_t reason)
{
    plain_client_t *c = client; (void)reason;
    if (!c) return SOLARIS_EINVAL;
    if (!solaris_executor_is_owner(c->scope.owner)) return SOLARIS_ETHREAD;
    if (c->closing || c->scope.cancelled) return SOLARIS_ECLOSED;
    solaris_scope_cancel(&c->scope); return SOLARIS_OK;
}
