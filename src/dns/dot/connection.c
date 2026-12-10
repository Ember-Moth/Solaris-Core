#include "dns/dot/internal.h"
#include <assert.h>
#include <string.h>
#include <openssl/rand.h>

static dot_entry_t *find(dot_connection_t *connection, uint16_t id)
{
    for (dot_entry_t *e = connection->entries; e; e = e->next) if (e->id == id) return e;
    return NULL;
}
static void entry_release(dot_entry_t *entry)
{
    if (entry->write_pending) { entry->retired = 1; return; } /* the write completion frees it */
    solaris_buffer_release(entry->frame); solaris_memory_free(entry);
}
/* Removes the entry from its connection; a still attached query loses it too. */
static void entry_unlink(dot_connection_t *connection, dot_entry_t *entry)
{
    dot_entry_t **cursor = &connection->entries;
    while (*cursor != entry) cursor = &(*cursor)->next;
    *cursor = entry->next;
    if (entry->query) { entry->query->entry = NULL; entry->query = NULL; --connection->live; } else --connection->abandoned;
    entry_release(entry);
}
void dot_connection_abandon(dot_entry_t *entry)
{
    dot_connection_t *connection = entry->connection;
    if (entry->state == DOT_ENTRY_UNSUBMITTED) { entry_unlink(connection, entry); return; } /* nothing reached the wire */
    entry->query->entry = NULL; entry->query = NULL;
    --connection->live; ++connection->abandoned; ++connection->client->stats.abandoned;
}

/* The unwritten may move to another connection once; written queries may have
 * been processed by the peer and fail with the connection's status. */
static void lost(dot_connection_t *connection, solaris_dot_query_t *query, int written, solaris_status_t status)
{
    solaris_dot_client_t *client = connection->client;
    query->bound = NULL;
    if (!written && connection->retry_ok && query->result.attempts < DOT_MAX_ATTEMPTS && !client->closing &&
        !solaris_dns_lookup_terminal(status) && solaris_executor_now_ns(client->scope.owner) < query->deadline_ns) {
        ++client->stats.retries; return;
    }
    dot_query_settle(query, status);
}
static void fates(dot_connection_t *connection)
{
    solaris_dot_client_t *client = connection->client;
    solaris_status_t status = connection->status == SOLARIS_OK ? SOLARIS_EIO : connection->status;
    while (connection->entries) {
        dot_entry_t *entry = connection->entries; solaris_dot_query_t *query = entry->query;
        int written = entry->state == DOT_ENTRY_SENT;
        entry_unlink(connection, entry);
        if (query) lost(connection, query, written, status);
    }
    for (solaris_dot_query_t *q = client->queries; q; q = q->next)
        if (!q->settled && q->bound == connection) lost(connection, q, 0, status);
}

static void idle_fired(void *context, solaris_status_t status)
{
    dot_connection_t *connection = context; solaris_dot_client_t *client = connection->client;
    int cancelled = connection->idle_cancelled;
    connection->idle = NULL; connection->idle_cancelled = 0;
    if (!connection->failed && status == SOLARIS_OK && !cancelled && connection->ready && !connection->draining &&
        !connection->live && !dot_waiters(client, NULL)) {
        ++client->stats.idle_closes; dot_connection_fail(connection, SOLARIS_OK, 0);
    } else dot_schedule(client);
    solaris_scope_release(&connection->scope);
}
void dot_connection_idle(dot_connection_t *connection, int waiters)
{
    if (connection->failed || !connection->ready || connection->draining) return;
    int idle = !connection->live && !waiters;
    if (idle && !connection->idle) {
        solaris_scope_retain(&connection->scope);
        solaris_status_t rc = solaris_deadline_start(connection->client->scope.owner,
            connection->client->options.idle_timeout_ms, idle_fired, connection, &connection->idle);
        if (rc != SOLARIS_OK) { solaris_scope_release(&connection->scope); dot_connection_fail(connection, SOLARIS_OK, 0); }
    } else if (!idle && connection->idle && !connection->idle_cancelled) {
        connection->idle_cancelled = 1; solaris_deadline_cancel(connection->idle);
    }
}
void dot_connection_maintain(dot_connection_t *connection)
{
    solaris_dot_client_t *client = connection->client;
    if (connection->failed || !connection->ready) return;
    if (connection->draining) { if (!connection->live) dot_connection_fail(connection, SOLARIS_OK, 0); return; }
    if (connection->abandoned <= client->options.abandoned_limit) return;
    if (!connection->live) { ++client->stats.retired; dot_connection_fail(connection, SOLARIS_OK, 0); } /* nothing left to wait for */
    else if (!client->draining) {
        ++client->stats.retired; connection->draining = 1; client->draining = connection; client->active = NULL;
        if (connection->idle && !connection->idle_cancelled) { connection->idle_cancelled = 1; solaris_deadline_cancel(connection->idle); }
    }
}

static void conn_cancelled(void *context)
{
    dot_connection_t *connection = context; solaris_dot_client_t *client = connection->client;
    if (!connection->failed) { connection->failed = 1; connection->status = SOLARIS_ECANCELLED; connection->retry_ok = 0; }
    if (!connection->ready && connection->status != SOLARIS_ECANCELLED) ++client->stats.connection_failures;
    if (client->active == connection) client->active = NULL;
    if (client->draining == connection) client->draining = NULL;
    if (connection->stream) (void)solaris_stream_close(connection->stream);
    if (connection->idle && !connection->idle_cancelled) { connection->idle_cancelled = 1; solaris_deadline_cancel(connection->idle); }
    fates(connection);
    dot_schedule(client);
}
static void conn_destroyed(void *context)
{
    dot_connection_t *connection = context; solaris_dot_client_t *client = connection->client;
    assert(!connection->stream && !connection->idle);
    while (connection->entries) { /* only reachable if fates found nothing to unlink */
        dot_entry_t *entry = connection->entries; connection->entries = entry->next;
        assert(!entry->write_pending); solaris_buffer_release(entry->frame); solaris_memory_free(entry);
    }
    dot_connection_t **cursor = &client->connections;
    while (*cursor != connection) cursor = &(*cursor)->next;
    *cursor = connection->next; --client->connection_count;
    solaris_memory_free(connection->frame); solaris_memory_free(connection);
    dot_schedule(client);
    solaris_scope_release(&client->scope);
}
void dot_connection_fail(dot_connection_t *connection, solaris_status_t status, int retry_ok)
{
    if (connection->failed) return;
    connection->failed = 1; connection->status = status; connection->retry_ok = retry_ok;
    solaris_scope_cancel(&connection->scope);
}

static void written(void *context, solaris_status_t status)
{
    dot_entry_t *entry = context; dot_connection_t *connection = entry->connection;
    entry->write_pending = 0;
    if (entry->retired) { solaris_buffer_release(entry->frame); solaris_memory_free(entry); }
    else if (status == SOLARIS_OK) {
        if (entry->state == DOT_ENTRY_WRITING) entry->state = DOT_ENTRY_SENT;
        if (entry->query) entry->query->result.bytes_written = entry->size;
    } else dot_connection_fail(connection, status == SOLARIS_ENOMEM ? SOLARIS_ENOMEM : SOLARIS_EIO, status != SOLARIS_ENOMEM);
    solaris_scope_release(&connection->scope);
}
void dot_connection_flush(dot_connection_t *connection)
{
    if (!connection->stream || !connection->ready || connection->failed) return;
    for (dot_entry_t *entry = connection->entries; entry; entry = entry->next) {
        if (entry->state != DOT_ENTRY_UNSUBMITTED) continue;
        solaris_slice_t slice = {entry->frame, 0, entry->size};
        solaris_status_t rc = solaris_stream_write(connection->stream, &slice, written, entry);
        if (rc == SOLARIS_EAGAIN || rc == SOLARIS_ECLOSED) return; /* on_writable resumes; a closing stream reports itself */
        if (rc == SOLARIS_ENOMEM) { dot_query_settle(entry->query, rc); return; } /* only this query; the pump resumes */
        if (rc != SOLARIS_OK) { dot_connection_fail(connection, SOLARIS_EIO, 1); return; }
        entry->state = DOT_ENTRY_WRITING; entry->write_pending = 1; solaris_scope_retain(&connection->scope);
        solaris_buffer_release(entry->frame); entry->frame = NULL; /* the stream holds the slice */
    }
}
solaris_status_t dot_connection_assign(dot_connection_t *connection, solaris_dot_query_t *query)
{
    solaris_dot_client_t *client = connection->client; solaris_budget_t *budget = solaris_executor_budget(client->scope.owner);
    if (connection->failed || !connection->ready) return SOLARIS_ECLOSED;
    if (connection->live + connection->abandoned >= client->options.pipeline_limit) return SOLARIS_EAGAIN;
    const solaris_buffer_t *wire = solaris_dns_wire_buffer(query->query);
    size_t length = solaris_buffer_length(wire);
    dot_entry_t *entry = solaris_memory_allocate(budget, sizeof(*entry));
    if (!entry) return SOLARIS_ENOMEM;
    memset(entry, 0, sizeof(*entry));
    solaris_status_t rc = solaris_buffer_allocate(budget, length + 2, &entry->frame);
    if (rc != SOLARIS_OK) { solaris_memory_free(entry); return rc; }
    do entry->id = connection->next_id++; while (find(connection, entry->id));
    uint8_t *bytes = solaris_buffer_mutable_data(entry->frame);
    bytes[0] = (uint8_t)(length >> 8); bytes[1] = (uint8_t)length;
    memcpy(bytes + 2, solaris_buffer_data(wire), length);
    bytes[2] = (uint8_t)(entry->id >> 8); bytes[3] = (uint8_t)entry->id; /* the caller's ID returns on the response */
    (void)solaris_buffer_set_length(entry->frame, length + 2); solaris_buffer_publish(entry->frame);
    entry->connection = connection; entry->query = query; entry->size = length + 2;
    dot_entry_t **tail = &connection->entries;
    while (*tail) tail = &(*tail)->next;
    *tail = entry; ++connection->live; query->entry = entry;
    /* A query that waited for this connection's setup is its first user; one that
     * found it established reuses it. */
    int waited = query->bound == connection;
    if (!waited) { query->bound = connection; ++query->result.attempts; ++client->stats.connection_reuses; }
    query->result.new_connection = waited; query->result.reused_connection = !waited;
    memcpy(query->result.selected_alpn, connection->alpn, sizeof(connection->alpn));
    query->result.selected_alpn_length = connection->alpn_length;
    dot_connection_flush(connection);
    return SOLARIS_OK;
}

static void discard(dot_connection_t *connection) { ++connection->client->stats.discarded_frames; }
static void handle_frame(dot_connection_t *connection, uint8_t *bytes, size_t size)
{
    solaris_dot_client_t *client = connection->client;
    uint16_t id = (uint16_t)(((unsigned)bytes[0] << 8) | bytes[1]);
    dot_entry_t *entry = find(connection, id);
    if (!(bytes[2] & 0x80u) || !entry) { discard(connection); return; }
    solaris_dot_query_t *query = entry->query;
    if (!query) { entry_unlink(connection, entry); discard(connection); return; } /* late reply to an abandoned query */
    uint16_t original = solaris_dns_wire_header(query->query)->id;
    bytes[0] = (uint8_t)(original >> 8); bytes[1] = (uint8_t)original;
    solaris_dns_wire_t *message = NULL;
    solaris_status_t rc = solaris_dns_wire_parse(solaris_executor_budget(client->scope.owner), bytes, size,
        &client->options.wire_limits, &message, NULL);
    if (rc != SOLARIS_OK) {
        if (rc == SOLARIS_ENOMEM) { entry_unlink(connection, entry); dot_query_settle(query, rc); } else discard(connection);
        return;
    }
    if (solaris_dns_wire_validate_reply(query->query, message) != SOLARIS_OK) { solaris_dns_wire_release(message); discard(connection); return; }
    size_t sent = entry->size;
    entry_unlink(connection, entry);
    query->result.bytes_read = size + 2; query->result.bytes_written = sent;
    if (solaris_dns_wire_header(message)->flags & SOLARIS_DNS_TC) { /* a stream never falls back to anything */
        solaris_dns_wire_release(message); dot_query_settle(query, SOLARIS_EIO); return;
    }
    query->response = message;
    dot_query_settle(query, SOLARIS_OK);
}
static void receive(dot_connection_t *connection, const uint8_t *bytes, size_t length)
{
    solaris_dot_client_t *client = connection->client;
    while (length && !connection->failed) {
        if (connection->prefix_have < 2) {
            connection->prefix[connection->prefix_have++] = *bytes++; --length;
            if (connection->prefix_have < 2) continue;
            connection->frame_size = ((size_t)connection->prefix[0] << 8) | connection->prefix[1];
            connection->frame_have = 0;
            if (connection->frame_size < 12) { dot_connection_fail(connection, SOLARIS_EINVAL, 1); return; }
            if (connection->frame_size > client->options.wire_limits.message_bytes) { dot_connection_fail(connection, SOLARIS_EMSGSIZE, 1); return; }
            if (connection->frame_capacity < connection->frame_size) {
                solaris_memory_free(connection->frame); connection->frame_capacity = 0;
                connection->frame = solaris_memory_allocate(solaris_executor_budget(client->scope.owner), connection->frame_size);
                if (!connection->frame) { dot_connection_fail(connection, SOLARIS_ENOMEM, 0); return; }
                connection->frame_capacity = connection->frame_size;
            }
            continue;
        }
        size_t copy = connection->frame_size - connection->frame_have;
        if (copy > length) copy = length;
        memcpy(connection->frame + connection->frame_have, bytes, copy);
        connection->frame_have += copy; bytes += copy; length -= copy;
        if (connection->frame_have == connection->frame_size) {
            connection->prefix_have = 0;
            handle_frame(connection, connection->frame, connection->frame_size);
        }
    }
}

static void stream_open(void *context, solaris_stream_t *stream, solaris_status_t status)
{
    dot_connection_t *connection = context;
    if (connection->failed) return;
    if (status != SOLARIS_OK) { dot_connection_fail(connection, status, status == SOLARIS_ETIMEDOUT && connection->clamped); return; }
    size_t length = 0;
    status = solaris_tls_selected_alpn(stream, connection->alpn, sizeof(connection->alpn), &length);
    if (status != SOLARIS_OK || (length && (length != 3 || memcmp(connection->alpn, "dot", 3)))) {
        dot_connection_fail(connection, status == SOLARIS_OK ? SOLARIS_ENOTSUP : status, 0); return;
    }
    connection->alpn_length = length; connection->ready = 1; ++connection->client->stats.connections_opened;
    dot_schedule(connection->client);
}
static void stream_data(void *context, solaris_stream_t *stream, const solaris_buffer_t *buffer)
{
    (void)stream; dot_connection_t *connection = context;
    if (!connection->failed) receive(connection, solaris_buffer_data(buffer), solaris_buffer_length(buffer));
}
static void stream_eof(void *context, solaris_stream_t *stream)
{ (void)stream; dot_connection_fail(context, SOLARIS_EIO, 1); }
static void stream_writable(void *context, solaris_stream_t *stream)
{ (void)stream; dot_connection_flush(context); }
static void stream_closed(void *context, solaris_stream_t *stream, solaris_status_t status)
{
    (void)stream; dot_connection_t *connection = context; connection->stream = NULL;
    /* Anything not requested by this client is a lost connection. */
    dot_connection_fail(connection, status == SOLARIS_OK ? SOLARIS_EIO : status,
        status == SOLARIS_OK || status == SOLARIS_EIO);
    solaris_scope_release(&connection->scope);
}
static const solaris_stream_callbacks_t callbacks = {stream_open, stream_data, stream_eof, stream_writable, stream_closed};

solaris_status_t dot_connection_new(solaris_dot_client_t *client, uint64_t deadline_ns, int clamped, dot_connection_t **out)
{
    solaris_executor_t *owner = client->scope.owner;
    dot_connection_t *connection = solaris_memory_allocate(solaris_executor_budget(owner), sizeof(*connection));
    if (!connection) return SOLARIS_ENOMEM;
    memset(connection, 0, sizeof(*connection));
    connection->client = client; connection->deadline_ns = deadline_ns; connection->clamped = clamped;
    connection->next_id = 1; (void)RAND_bytes((uint8_t *)&connection->next_id, sizeof(connection->next_id));
    solaris_status_t rc = solaris_scope_init(&connection->scope, owner, conn_cancelled, conn_destroyed, connection);
    if (rc != SOLARIS_OK) { solaris_memory_free(connection); return rc; }
    solaris_scope_retain(&client->scope);
    connection->next = client->connections; client->connections = connection; ++client->connection_count;
    client->active = connection;
    *out = connection; return SOLARIS_OK;
}
static solaris_status_t prepare(void *context, uintptr_t handle, uint32_t family, uint32_t kind)
{
    dot_connection_t *connection = context; const solaris_dialer_options_t *dialer = &connection->client->options.dialer;
    solaris_status_t rc = dialer->prepare_socket ? dialer->prepare_socket(dialer->policy_context, handle, family, kind) : SOLARIS_OK;
    /* The host callback may close the client or cancel the last waiter. Check
     * again before the physical dialer may connect or send anything. */
    if (rc == SOLARIS_OK && connection->failed) rc = connection->status == SOLARIS_OK ? SOLARIS_ECANCELLED : connection->status;
    return rc;
}
void dot_connection_open(dot_connection_t *connection)
{
    solaris_dot_client_t *client = connection->client; solaris_executor_t *owner = client->scope.owner;
    uint64_t now = solaris_executor_now_ns(owner);
    if (connection->failed) return;
    if (now >= connection->deadline_ns) { dot_connection_fail(connection, SOLARIS_ETIMEDOUT, connection->clamped); return; }
    solaris_dialer_options_t dialer = client->options.dialer;
    dialer.parent_scope = &connection->scope; dialer.prepare_socket = prepare; dialer.policy_context = connection;
    dialer.require_lookup = 1; dialer.open_timeout_ms = (connection->deadline_ns - now - 1) / UINT64_C(1000000) + 1;
    static const uint8_t offer[] = {3, 'd', 'o', 't'};
    solaris_tls_open_options_t tls = {.alpn = offer, .alpn_length = sizeof(offer), .require_alpn = 0,
        .deadline_ns = connection->deadline_ns};
    /* The stream's on_close owns this reference. It is taken before open because the
     * socket-preparation hook may close the client while open is still running. */
    solaris_scope_retain(&connection->scope);
    solaris_status_t rc = solaris_tls_open_ex(owner, client->trust, client->identity, SOLARIS_TLS_1_2, &tls,
        client->options.carrier.open ? &client->options.carrier : NULL, &dialer, &client->options.peer,
        &callbacks, connection, &connection->stream);
    if (rc != SOLARIS_OK) {
        connection->stream = NULL;
        dot_connection_fail(connection, rc, rc == SOLARIS_ETIMEDOUT && connection->clamped);
        solaris_scope_release(&connection->scope);
        return;
    }
    if (connection->failed) (void)solaris_stream_close(connection->stream);
}
