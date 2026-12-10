#include "dns/doh/internal.h"
#include <assert.h>
#include <stdio.h>
#include <string.h>

#define DOH_MAX_TIMEOUT_MS UINT64_C(86400000)

void solaris_doh_options_init(solaris_doh_options_t *options)
{
    if (!options) return;
    memset(options, 0, sizeof(*options));
    options->view.role = SOLARIS_DNS_CLIENT_QUERY;
    solaris_dialer_options_init(&options->dialer);
    solaris_dns_wire_limits_init(&options->wire_limits);
}

/* ---- names ---- */
static size_t bounded_length(const char *text, size_t limit)
{ size_t length = 0; while (length <= limit && text[length]) ++length; return length; }
static int resolve_names(const solaris_doh_options_t *options, const char **identity, size_t *identity_length,
    char *authority, char *path)
{
    if (!options->identity) return 0;
    size_t length = bounded_length(options->identity, 253);
    if (!length || length > 253) return 0;
    solaris_address_t parsed;
    if (solaris_address_parse(options->identity, options->peer.port, &parsed) != SOLARIS_OK) return 0;
    *identity = options->identity; *identity_length = length;
    const char *selected_path = options->path ? options->path : SOLARIS_DOH_DEFAULT_PATH;
    size_t path_length = bounded_length(selected_path, SOLARIS_DOH_MAX_PATH);
    if (!doh_path_valid(selected_path, path_length)) return 0;
    memcpy(path, selected_path, path_length); path[path_length] = '\0';
    if (options->authority) {
        size_t authority_length = bounded_length(options->authority, SOLARIS_DOH_MAX_AUTHORITY);
        if (!doh_authority_valid(options->authority, authority_length)) return 0;
        memcpy(authority, options->authority, authority_length); authority[authority_length] = '\0';
    } else {
        /* RFC 9110 section 4.2.2: the default https port is omitted. An IPv6
         * literal is bracketed. */
        int bracket = parsed.family == SOLARIS_ADDRESS_IPV6;
        int written = options->peer.port == 443 ?
            snprintf(authority, SOLARIS_DOH_MAX_AUTHORITY + 1u, bracket ? "[%s]" : "%s", options->identity) :
            snprintf(authority, SOLARIS_DOH_MAX_AUTHORITY + 1u, bracket ? "[%s]:%u" : "%s:%u", options->identity,
                (unsigned)options->peer.port);
        if (written < 0 || (size_t)written > SOLARIS_DOH_MAX_AUTHORITY || !doh_authority_valid(authority, (size_t)written)) return 0;
    }
    return 1;
}

/* ---- pool key ---- */
static int dialer_equal(const solaris_dialer_options_t *a, const solaris_dialer_options_t *b)
{
    int local = a->local_bind.family == b->local_bind.family &&
        (a->local_bind.family == 0 || solaris_address_equal(&a->local_bind, &b->local_bind));
    return local && a->prepare_socket == b->prepare_socket && a->policy_context == b->policy_context &&
        a->async_policy.context == b->async_policy.context && a->async_policy.start == b->async_policy.start &&
        a->async_policy.cancel == b->async_policy.cancel && a->async_policy.retain == b->async_policy.retain &&
        a->async_policy.release == b->async_policy.release && a->traffic == b->traffic &&
        a->lookup.context == b->lookup.context && a->lookup.start == b->lookup.start && a->lookup.cancel == b->lookup.cancel &&
        a->network_view_present == b->network_view_present && a->allowed_families == b->allowed_families;
}
int solaris_doh_client_key_matches(const solaris_doh_client_t *client, const solaris_doh_options_t *options)
{
    if (!client || !options || !options->trust) return 0;
    const char *identity; size_t identity_length; char authority[SOLARIS_DOH_MAX_AUTHORITY + 1u], path[SOLARIS_DOH_MAX_PATH + 1u];
    if (!resolve_names(options, &identity, &identity_length, authority, path)) return 0;
    solaris_dialer_options_t dialer;
    if (solaris_dialer_options_normalize(&options->dialer, &dialer) != SOLARIS_OK) return 0;
    const solaris_doh_options_t *own = &client->options;
    return solaris_address_equal(&own->peer, &options->peer) && own->trust == options->trust &&
        !strcmp(client->identity, identity) && !strcmp(client->authority, authority) && !strcmp(client->path, path) &&
        own->egress_id == options->egress_id &&
        own->view.resolver_revision == options->view.resolver_revision &&
        own->view.network_revision == options->view.network_revision &&
        own->view.selection_revision == options->view.selection_revision &&
        own->carrier.context == options->carrier.context && own->carrier.open == options->carrier.open &&
        dialer_equal(&own->dialer, &dialer);
}

/* ---- lifecycle ---- */
void doh_client_fail_waiting(solaris_doh_client_t *client, solaris_status_t status)
{
    solaris_doh_query_t *query = client->queries, *next;
    for (; query; query = next) {
        next = query->next;
        if (!query->settled && query->state == DOH_QUERY_WAITING) doh_query_settle(query, status, NGHTTP2_CANCEL);
    }
}
static void client_cancelled(void *context)
{
    solaris_doh_client_t *client = context;
    client->closing = 1;
    if (client->close_status == SOLARIS_OK) client->close_status = SOLARIS_ECANCELLED;
    solaris_status_t status = client->close_status;
    solaris_doh_query_t *query = client->queries, *next;
    for (; query; query = next) { next = query->next; doh_query_settle(query, status, NGHTTP2_CANCEL); }
    doh_connection_t *connection = client->connections, *following;
    for (; connection; connection = following) { following = connection->next; doh_connection_fail(connection, status); }
}
static void client_done(void *context)
{
    solaris_doh_client_t *client = context;
    assert(!client->queries && !client->connections && !client->pump.queued);
    void (*closed)(void *) = client->options.on_close; void *closed_context = client->options.context;
    solaris_scope_t *parent = client->parent;
    solaris_tls_context_release(client->options.trust);
    solaris_memory_free(client);
    if (closed) closed(closed_context);
    if (parent) solaris_scope_release(parent);
}
static void pump_run(void *context)
{
    solaris_doh_client_t *client = context;
    if (!client->closing) {
        solaris_doh_query_t *query = client->queries, *next;
        for (; query; query = next) {
            next = query->next;
            if (query->settled || query->state != DOH_QUERY_WAITING) continue;
            doh_connection_t *selected = NULL;
            for (doh_connection_t *connection = client->connections; connection; connection = connection->next)
                if (doh_connection_usable(connection)) { selected = connection; break; }
            if (!selected) break;
            solaris_status_t rc = doh_connection_submit(selected, query);
            if (rc == SOLARIS_EAGAIN) { next = query; continue; } /* that connection is retired: look again */
            if (rc != SOLARIS_OK) doh_query_settle(query, rc, NGHTTP2_CANCEL);
        }
        int waiting = 0, covered = 0;
        for (query = client->queries; query; query = query->next)
            if (!query->settled && query->state == DOH_QUERY_WAITING) { waiting = 1; break; }
        for (doh_connection_t *connection = client->connections; connection; connection = connection->next)
            if (!connection->closing && !connection->goaway) covered = 1;
        if (waiting && !covered && client->connection_count < DOH_MAX_CONNECTIONS) (void)doh_connection_create(client);
    }
    solaris_scope_release(&client->scope);
}
void doh_schedule(solaris_doh_client_t *client)
{
    if (client->closing || client->pump.queued) return;
    solaris_scope_retain(&client->scope);
    solaris_status_t rc = solaris_executor_defer(client->scope.owner, &client->pump);
    if (rc != SOLARIS_OK) { solaris_scope_release(&client->scope); doh_client_fail_waiting(client, rc); }
}

static uint32_t limit_or(uint32_t value, uint32_t fallback, uint32_t maximum, int *bad)
{
    if (!value) return fallback;
    if (value > maximum) *bad = 1;
    return value;
}
solaris_status_t solaris_doh_client_create(solaris_executor_t *owner, const solaris_doh_options_t *options,
    solaris_doh_client_t **out)
{
    if (out) *out = NULL;
    if (!out || !owner || !options || !options->trust || !options->identity ||
        (options->peer.family != SOLARIS_ADDRESS_IPV4 && options->peer.family != SOLARIS_ADDRESS_IPV6) || !options->peer.port ||
        options->view.role < SOLARIS_DNS_ROUTE_TARGET || options->view.role > SOLARIS_DNS_CLIENT_QUERY) return SOLARIS_EINVAL;
    if (!solaris_executor_is_owner(owner) || (options->parent_scope && options->parent_scope->owner != owner)) return SOLARIS_ETHREAD;
    if (options->parent_scope && (options->parent_scope->cancelled || options->parent_scope->finishing)) return SOLARIS_ECLOSED;
    const char *identity; size_t identity_length; char authority[SOLARIS_DOH_MAX_AUTHORITY + 1u], path[SOLARIS_DOH_MAX_PATH + 1u];
    if (!resolve_names(options, &identity, &identity_length, authority, path)) return SOLARIS_EINVAL;
    solaris_doh_options_t selected = *options; int bad = 0;
    solaris_status_t rc = solaris_dialer_options_normalize(&options->dialer, &selected.dialer);
    if (rc != SOLARIS_OK) return rc;
    solaris_dns_wire_limits_t limits; solaris_dns_wire_limits_init(&limits);
    if (selected.wire_limits.message_bytes) limits.message_bytes = selected.wire_limits.message_bytes;
    if (selected.wire_limits.records) limits.records = selected.wire_limits.records;
    if (selected.wire_limits.pointer_hops) limits.pointer_hops = selected.wire_limits.pointer_hops;
    if (limits.message_bytes < 12 || limits.message_bytes > SOLARIS_DNS_MAX_MESSAGE ||
        limits.records > SOLARIS_DNS_MAX_RECORDS || limits.pointer_hops > SOLARIS_DNS_MAX_POINTER_HOPS) return SOLARIS_EINVAL;
    selected.wire_limits = limits;
    selected.stream_limit = limit_or(options->stream_limit, 16, 128, &bad);
    selected.header_count_limit = limit_or(options->header_count_limit, 64, 256, &bad);
    selected.header_bytes_limit = options->header_bytes_limit ? options->header_bytes_limit : 16u * 1024u;
    selected.queued_bytes_limit = options->queued_bytes_limit ? options->queued_bytes_limit : 512u * 1024u;
    selected.codec_bytes_limit = options->codec_bytes_limit ? options->codec_bytes_limit : 512u * 1024u;
    selected.connect_timeout_ms = options->connect_timeout_ms ? options->connect_timeout_ms : 5000u;
    selected.idle_timeout_ms = options->idle_timeout_ms ? options->idle_timeout_ms : 30000u;
    selected.ping_interval_ms = options->ping_interval_ms ? options->ping_interval_ms : 10000u;
    selected.ping_timeout_ms = options->ping_timeout_ms ? options->ping_timeout_ms : 5000u;
    if (bad || selected.header_bytes_limit < 1024u || selected.header_bytes_limit > 64u * 1024u ||
        selected.queued_bytes_limit < SOLARIS_DNS_MAX_MESSAGE || selected.queued_bytes_limit > 8u * 1024u * 1024u ||
        selected.codec_bytes_limit < DOH_MIN_CODEC_BYTES || selected.codec_bytes_limit > 8u * 1024u * 1024u ||
        selected.connect_timeout_ms > DOH_MAX_TIMEOUT_MS || selected.idle_timeout_ms > DOH_MAX_TIMEOUT_MS ||
        selected.ping_interval_ms > DOH_MAX_TIMEOUT_MS || selected.ping_timeout_ms > DOH_MAX_TIMEOUT_MS ||
        selected.dialer.pending_byte_limit < DOH_MIN_PENDING_WRITE) return SOLARIS_EINVAL;
    solaris_doh_client_t *client = solaris_memory_allocate(solaris_executor_budget(owner), sizeof(*client));
    if (!client) return SOLARIS_ENOMEM;
    memset(client, 0, sizeof(*client));
    client->options = selected;
    memcpy(client->identity, identity, identity_length + 1u);
    memcpy(client->authority, authority, strlen(authority) + 1u); memcpy(client->path, path, strlen(path) + 1u);
    client->options.identity = client->identity; client->options.authority = client->authority; client->options.path = client->path;
    client->pump = (solaris_deferred_t){.run = pump_run, .context = client};
    rc = solaris_scope_init(&client->scope, owner, client_cancelled, client_done, client);
    if (rc != SOLARIS_OK) { solaris_memory_free(client); return rc; }
    solaris_tls_context_retain(client->options.trust);
    if (options->parent_scope) { client->parent = options->parent_scope; solaris_scope_retain(client->parent); }
    *out = client; return SOLARIS_OK;
}
solaris_status_t solaris_doh_client_close(solaris_doh_client_t *client, solaris_status_t reason)
{
    if (!client) return SOLARIS_EINVAL;
    if (!solaris_executor_is_owner(client->scope.owner)) return SOLARIS_ETHREAD;
    if (!solaris_dns_lookup_terminal(reason)) return SOLARIS_EINVAL;
    if (client->closing) return SOLARIS_ECLOSED;
    client->close_status = reason;
    solaris_scope_cancel(&client->scope);
    return SOLARIS_OK;
}
