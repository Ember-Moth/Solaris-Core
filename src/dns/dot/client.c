#include "dns/dot/internal.h"
#include <assert.h>
#include <string.h>

static uint64_t delay_ms(uint64_t remaining_ns) { return (remaining_ns - 1) / UINT64_C(1000000) + 1; }
static int view_valid(const solaris_dns_lookup_view_t *view)
{ return view->role >= SOLARIS_DNS_ROUTE_TARGET && view->role <= SOLARIS_DNS_CLIENT_QUERY; }
static int revisions_equal(const solaris_dns_lookup_view_t *a, const solaris_dns_lookup_view_t *b)
{
    return a->resolver_revision == b->resolver_revision && a->network_revision == b->network_revision &&
        a->selection_revision == b->selection_revision;
}

void solaris_dot_options_init(solaris_dot_options_t *options)
{
    if (!options) return;
    memset(options, 0, sizeof(*options));
    options->view.role = SOLARIS_DNS_CLIENT_QUERY;
    solaris_dialer_options_init(&options->dialer);
    solaris_dns_wire_limits_init(&options->wire_limits);
    options->pipeline_limit = DOT_DEFAULT_PIPELINE; options->queue_limit = DOT_DEFAULT_QUEUE;
    options->connection_limit = DOT_MAX_CONNECTIONS;
    options->connect_timeout_ms = DOT_DEFAULT_CONNECT_MS; options->idle_timeout_ms = DOT_DEFAULT_IDLE_MS;
}

void dot_schedule(solaris_dot_client_t *client)
{
    if (client->closing || client->pump.queued) return;
    solaris_scope_retain(&client->scope);
    if (solaris_executor_defer(client->scope.owner, &client->pump) != SOLARIS_OK) solaris_scope_release(&client->scope);
}
int dot_waiters(const solaris_dot_client_t *client, uint64_t *earliest)
{
    int count = 0; if (earliest) *earliest = UINT64_MAX;
    for (const solaris_dot_query_t *q = client->queries; q; q = q->next) {
        if (q->settled || q->entry) continue;
        ++count; if (earliest && q->deadline_ns < *earliest) *earliest = q->deadline_ns;
    }
    return count;
}

static void bind_waiters(solaris_dot_client_t *client, dot_connection_t *connection)
{
    for (solaris_dot_query_t *q = client->queries; q; q = q->next) {
        if (q->settled || q->entry || q->bound) continue;
        q->bound = connection; ++q->result.attempts;
    }
}
static void fail_waiters(solaris_dot_client_t *client, solaris_status_t status)
{
    for (solaris_dot_query_t *q = client->queries; q; q = q->next)
        if (!q->settled && !q->entry) dot_query_settle(q, status);
}
static void connect_waiters(solaris_dot_client_t *client, uint64_t earliest)
{
    const solaris_dot_options_t *options = &client->options;
    uint64_t now = solaris_executor_now_ns(client->scope.owner), cap = options->connect_timeout_ms * UINT64_C(1000000);
    uint64_t deadline = cap > UINT64_MAX - now ? UINT64_MAX : now + cap;
    int clamped = earliest < deadline;
    if (clamped) deadline = earliest;
    dot_connection_t *connection = NULL;
    solaris_status_t rc = dot_connection_new(client, deadline, clamped, &connection);
    if (rc != SOLARIS_OK) { fail_waiters(client, rc); return; }
    bind_waiters(client, connection);
    dot_connection_open(connection);
}
static void assign_waiters(solaris_dot_client_t *client, dot_connection_t *connection)
{
    for (solaris_dot_query_t *q = client->queries; q && !client->closing && !connection->failed; q = q->next) {
        if (q->settled || q->entry) continue;
        solaris_status_t rc = dot_connection_assign(connection, q);
        if (rc == SOLARIS_EAGAIN) break;
        if (rc != SOLARIS_OK) dot_query_settle(q, rc);
    }
}
static int bound_to(const solaris_dot_client_t *client, const dot_connection_t *connection)
{
    for (const solaris_dot_query_t *q = client->queries; q; q = q->next) if (!q->settled && q->bound == connection) return 1;
    return 0;
}
static void dispatch(solaris_dot_client_t *client)
{
    uint64_t now = solaris_executor_now_ns(client->scope.owner), earliest;
    /* Waiting queries own no wire state, so expiring them here is final. */
    for (solaris_dot_query_t *q = client->queries; q; q = q->next)
        if (!q->settled && !q->entry && now >= q->deadline_ns) dot_query_settle(q, SOLARIS_ETIMEDOUT);
    int waiters = dot_waiters(client, &earliest);
    if (client->draining && client->draining->ready) { dot_connection_flush(client->draining); dot_connection_maintain(client->draining); }
    if (client->active && client->active->ready) { dot_connection_flush(client->active); dot_connection_maintain(client->active); }
    dot_connection_t *active = client->active;
    if (waiters) {
        if (active && active->ready) assign_waiters(client, active);
        else if (active) bind_waiters(client, active);
        else if (client->connection_count < client->options.connection_limit) { connect_waiters(client, earliest); return; }
    } else if (active && !active->ready && !bound_to(client, active)) {
        dot_connection_fail(active, SOLARIS_ECANCELLED, 0); /* nobody waits for this setup any more */
        return;
    }
    if (client->closing) return;
    active = client->active;
    if (active && active->ready) dot_connection_idle(active, dot_waiters(client, NULL));
}
static void pump(void *context)
{
    solaris_dot_client_t *client = context;
    if (!client->closing && solaris_executor_accepting(client->scope.owner)) dispatch(client);
    solaris_scope_release(&client->scope);
}

static void client_cancelled(void *context)
{
    solaris_dot_client_t *client = context;
    if (!client->closing) { client->closing = 1; client->close_status = SOLARIS_ECANCELLED; }
    for (solaris_dot_query_t *q = client->queries; q; q = q->next) dot_query_settle(q, client->close_status);
    for (dot_connection_t *c = client->connections; c; c = c->next) solaris_scope_cancel(&c->scope);
}
static void client_destroyed(void *context)
{
    solaris_dot_client_t *client = context;
    assert(!client->queries && !client->connections && !client->pump.queued);
    solaris_scope_t *parent = client->parent;
    if (client->options.on_close) client->options.on_close(client->options.context);
    solaris_tls_context_release(client->trust);
    solaris_memory_free(client);
    if (parent) solaris_scope_release(parent);
}

static solaris_status_t normalize(const solaris_dot_options_t *input, solaris_dot_options_t *out, size_t *identity_length)
{
    *out = *input;
    if (out->peer.port == 0 || (out->peer.family != SOLARIS_ADDRESS_IPV4 && out->peer.family != SOLARIS_ADDRESS_IPV6)) return SOLARIS_EINVAL;
    size_t length = 0;
    while (length < 254 && input->identity[length]) ++length;
    solaris_address_t identity;
    if (!length || length > 253 || solaris_address_parse(input->identity, 853, &identity) != SOLARIS_OK) return SOLARIS_EINVAL;
    *identity_length = length;
    if (out->view.role && !view_valid(&out->view)) return SOLARIS_EINVAL;
    if (!out->pipeline_limit) out->pipeline_limit = DOT_DEFAULT_PIPELINE;
    if (!out->queue_limit) out->queue_limit = DOT_DEFAULT_QUEUE;
    if (!out->connection_limit) out->connection_limit = DOT_MAX_CONNECTIONS;
    if (!out->connect_timeout_ms) out->connect_timeout_ms = DOT_DEFAULT_CONNECT_MS;
    if (!out->idle_timeout_ms) out->idle_timeout_ms = DOT_DEFAULT_IDLE_MS;
    if (out->pipeline_limit > DOT_MAX_PIPELINE || out->queue_limit > DOT_MAX_QUEUE ||
        out->connection_limit > DOT_MAX_CONNECTIONS || out->connect_timeout_ms > UINT64_MAX / UINT64_C(1000000) ||
        out->idle_timeout_ms > UINT64_MAX / UINT64_C(1000000)) return SOLARIS_EINVAL;
    if (!out->abandoned_limit) out->abandoned_limit = out->pipeline_limit / 2;
    else if (out->abandoned_limit >= out->pipeline_limit) return SOLARIS_EINVAL;
    solaris_status_t rc = solaris_dialer_options_normalize(&input->dialer, &out->dialer);
    if (rc != SOLARIS_OK) return rc;
    out->dialer.parent_scope = NULL; out->dialer.require_lookup = 1;
    out->dialer.lookup_view = out->view;
    if (!out->dialer.lookup_view.role) out->dialer.lookup_view.role = SOLARIS_DNS_CLIENT_QUERY;
    solaris_dns_wire_limits_t limits; solaris_dns_wire_limits_init(&limits);
    if (input->wire_limits.message_bytes) limits.message_bytes = input->wire_limits.message_bytes;
    if (input->wire_limits.records) limits.records = input->wire_limits.records;
    if (input->wire_limits.pointer_hops) limits.pointer_hops = input->wire_limits.pointer_hops;
    if (limits.message_bytes < 12 || limits.message_bytes > SOLARIS_DNS_MAX_MESSAGE ||
        limits.records > SOLARIS_DNS_MAX_RECORDS || limits.pointer_hops > SOLARIS_DNS_MAX_POINTER_HOPS) return SOLARIS_EINVAL;
    out->wire_limits = limits;
    return SOLARIS_OK;
}

solaris_status_t solaris_dot_client_create(solaris_executor_t *owner, const solaris_dot_options_t *options,
    solaris_dot_client_t **out)
{
    if (out) *out = NULL;
    if (!out || !owner || !options || !options->trust || !options->identity) return SOLARIS_EINVAL;
    if (!solaris_executor_is_owner(owner) || (options->parent_scope && options->parent_scope->owner != owner)) return SOLARIS_ETHREAD;
    if (options->parent_scope && (options->parent_scope->cancelled || options->parent_scope->finishing)) return SOLARIS_ECLOSED;
    solaris_dot_options_t selected; size_t identity_length = 0;
    solaris_status_t rc = normalize(options, &selected, &identity_length);
    if (rc != SOLARIS_OK) return rc;
    solaris_dot_client_t *client = solaris_memory_allocate(solaris_executor_budget(owner), sizeof(*client));
    if (!client) return SOLARIS_ENOMEM;
    memset(client, 0, sizeof(*client));
    client->options = selected;
    memcpy(client->identity, options->identity, identity_length + 1);
    client->options.identity = client->identity;
    client->pump = (solaris_deferred_t){.run = pump, .context = client};
    rc = solaris_scope_init(&client->scope, owner, client_cancelled, client_destroyed, client);
    if (rc != SOLARIS_OK) { solaris_memory_free(client); return rc; }
    client->trust = selected.trust; solaris_tls_context_retain(client->trust);
    if (selected.parent_scope) { client->parent = selected.parent_scope; solaris_scope_retain(client->parent); }
    *out = client; return SOLARIS_OK;
}

static int fold_equal(const char *a, const char *b)
{
    for (; *a && *b; ++a, ++b) {
        char x = *a, y = *b;
        if (x >= 'A' && x <= 'Z') x = (char)(x - 'A' + 'a');
        if (y >= 'A' && y <= 'Z') y = (char)(y - 'A' + 'a');
        if (x != y) return 0;
    }
    return *a == *b;
}
int solaris_dot_client_key_matches(const solaris_dot_client_t *client, const solaris_dot_options_t *options)
{
    if (!client || !options || !options->identity || !options->trust) return 0;
    const solaris_dot_options_t *k = &client->options;
    const solaris_dialer_options_t *a = &k->dialer, *b = &options->dialer;
    int same_bind = a->local_bind.family == b->local_bind.family &&
        (!a->local_bind.family || solaris_address_equal(&a->local_bind, &b->local_bind));
    return solaris_address_equal(&k->peer, &options->peer) && k->trust == options->trust &&
        fold_equal(client->identity, options->identity) && k->egress_id == options->egress_id &&
        k->carrier.open == options->carrier.open && k->carrier.context == options->carrier.context &&
        revisions_equal(&k->view, &options->view) && same_bind && a->prepare_socket == b->prepare_socket &&
        a->policy_context == b->policy_context && a->async_policy.context == b->async_policy.context &&
        a->async_policy.start == b->async_policy.start && a->traffic == b->traffic &&
        a->network_view_present == b->network_view_present && a->allowed_families == b->allowed_families;
}

solaris_status_t solaris_dot_client_close(solaris_dot_client_t *client, solaris_status_t reason)
{
    if (!client || (reason != SOLARIS_ECANCELLED && reason != SOLARIS_ECLOSED &&
        reason != SOLARIS_ENETWORK_CHANGED && reason != SOLARIS_EACCESS)) return SOLARIS_EINVAL;
    if (!solaris_executor_is_owner(client->scope.owner)) return SOLARIS_ETHREAD;
    if (client->closing) return SOLARIS_ECLOSED;
    client->closing = 1; client->close_status = reason;
    solaris_scope_cancel(&client->scope);
    return SOLARIS_OK;
}
solaris_status_t solaris_dot_client_statistics(const solaris_dot_client_t *client, solaris_dot_statistics_t *out)
{
    if (!client || !out) return SOLARIS_EINVAL;
    if (!solaris_executor_is_owner(client->scope.owner)) return SOLARIS_ETHREAD;
    *out = client->stats;
    out->connections = (uint32_t)client->connection_count; out->pending_queries = (uint32_t)client->query_count;
    return SOLARIS_OK;
}

void dot_query_settle(solaris_dot_query_t *query, solaris_status_t status)
{
    if (query->settled) return;
    solaris_dot_client_t *client = query->client;
    uint64_t now = solaris_executor_now_ns(client->scope.owner);
    /* A deadline must not soften a policy/network invalidation into an ordinary
     * lookup failure that a caller could interpret as permission to continue. */
    if (!solaris_dns_lookup_terminal(status) && now >= query->deadline_ns) status = SOLARIS_ETIMEDOUT;
    query->settled = 1; query->result.status = status; query->result.completed_ns = now;
    query->result.duration_ns = now >= query->result.started_ns ? now - query->result.started_ns : 0;
    if (query->entry) dot_connection_abandon(query->entry);
    query->bound = NULL;
    if (query->deadline) solaris_deadline_cancel(query->deadline);
    dot_schedule(client);
    solaris_scope_cancel(&query->scope);
}
static void query_cancelled(void *context) { dot_query_settle(context, SOLARIS_ECANCELLED); }
static void query_deadline(void *context, solaris_status_t status)
{
    solaris_dot_query_t *query = context; query->deadline = NULL;
    if (status == SOLARIS_OK) dot_query_settle(query, SOLARIS_ETIMEDOUT);
    solaris_scope_release(&query->scope);
}
static void query_destroyed(void *context)
{
    solaris_dot_query_t *query = context; solaris_dot_client_t *client = query->client;
    assert(!query->deadline && !query->entry);
    query->delivering = 1;
    query->result.response = query->result.status == SOLARIS_OK ? query->response : NULL;
    if (query->accepted) query->done(query->context, query, &query->result);
    if (query->linked) {
        if (query->previous) query->previous->next = query->next; else client->queries = query->next;
        if (query->next) query->next->previous = query->previous; else client->tail = query->previous;
        --client->query_count;
    }
    solaris_scope_t *parent = query->parent;
    solaris_dns_wire_release(query->query); solaris_dns_wire_release(query->response);
    solaris_memory_free(query);
    if (parent) solaris_scope_release(parent);
    dot_schedule(client);
    solaris_scope_release(&client->scope);
}

solaris_status_t solaris_dot_query_start(solaris_dot_client_t *client, const solaris_dns_wire_t *wire,
    const solaris_dot_query_options_t *options, solaris_dot_done_fn done, void *context, solaris_dot_query_t **out)
{
    if (out) *out = NULL;
    if (!out || !client || !wire || !options || !done) return SOLARIS_EINVAL;
    solaris_executor_t *owner = client->scope.owner;
    if (!solaris_executor_is_owner(owner) || (options->parent_scope && options->parent_scope->owner != owner)) return SOLARIS_ETHREAD;
    if (client->closing) return SOLARIS_ECLOSED;
    if (options->parent_scope && (options->parent_scope->cancelled || options->parent_scope->finishing)) return SOLARIS_ECLOSED;
    const solaris_dot_options_t *k = &client->options;
    if (!view_valid(&options->view) || !revisions_equal(&options->view, &k->view) ||
        (solaris_dns_wire_header(wire)->flags & SOLARIS_DNS_QR)) return SOLARIS_EINVAL;
    size_t size = solaris_buffer_length(solaris_dns_wire_buffer(wire));
    if (size > k->wire_limits.message_bytes || size + 2 > k->dialer.pending_byte_limit) return SOLARIS_EMSGSIZE;
    uint64_t now = solaris_executor_now_ns(owner);
    if (!options->deadline_ns || options->deadline_ns <= now) return SOLARIS_ETIMEDOUT;
    uint64_t delay = delay_ms(options->deadline_ns - now);
    if (delay > UINT64_MAX / UINT64_C(1000000) || now > UINT64_MAX - delay * UINT64_C(1000000)) return SOLARIS_EOVERFLOW;
    if (client->query_count >= k->queue_limit) return SOLARIS_EAGAIN;
    solaris_dot_query_t *query = solaris_memory_allocate(solaris_executor_budget(owner), sizeof(*query));
    if (!query) return SOLARIS_ENOMEM;
    memset(query, 0, sizeof(*query));
    query->client = client; query->done = done; query->context = context; query->deadline_ns = options->deadline_ns;
    query->result = (solaris_dot_result_t){.status = SOLARIS_ECANCELLED, .view = options->view, .started_ns = now};
    solaris_status_t rc = solaris_scope_init(&query->scope, owner, query_cancelled, query_destroyed, query);
    if (rc != SOLARIS_OK) { solaris_memory_free(query); return rc; }
    /* From here a rejection is cleaned asynchronously, fenced by the parent. */
    solaris_scope_retain(&client->scope);
    query->query = wire; solaris_dns_wire_retain(wire);
    if (options->parent_scope) { query->parent = options->parent_scope; solaris_scope_retain(query->parent); }
    solaris_scope_retain(&query->scope);
    rc = solaris_deadline_start(owner, delay, query_deadline, query, &query->deadline);
    if (rc != SOLARIS_OK) { solaris_scope_release(&query->scope); dot_query_settle(query, rc); return rc; }
    query->previous = client->tail;
    if (client->tail) client->tail->next = query; else client->queries = query;
    client->tail = query; query->linked = 1; ++client->query_count; ++client->stats.queries;
    query->accepted = 1; dot_schedule(client);
    *out = query; return SOLARIS_OK;
}
solaris_status_t solaris_dot_query_cancel(solaris_dot_query_t *query)
{
    if (!query) return SOLARIS_EINVAL;
    if (!solaris_executor_is_owner(query->client->scope.owner)) return SOLARIS_ETHREAD;
    if (query->delivering) return SOLARIS_ECLOSED;
    if (query->settled && query->result.status == SOLARIS_OK) {
        query->result.status = SOLARIS_ECANCELLED;
        query->result.completed_ns = solaris_executor_now_ns(query->client->scope.owner);
        query->result.duration_ns = query->result.completed_ns >= query->result.started_ns ?
            query->result.completed_ns - query->result.started_ns : 0;
    }
    dot_query_settle(query, SOLARIS_ECANCELLED);
    return SOLARIS_OK;
}
