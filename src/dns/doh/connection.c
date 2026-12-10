#include "dns/doh/internal.h"
#include "runtime/memory/alignment.h"
#include <assert.h>
#include <string.h>

#define DOH_WRITE_WINDOW (64u * 1024u)

/* ---- nghttp2 allocator: every session allocation is charged to the engine
 * budget and to this connection's codec limit. A refusal is a clean NOMEM. ---- */
typedef union doh_allocation { solaris_max_align_t alignment; size_t size; } doh_allocation_t;
static void *codec_allocate(size_t size, void *user)
{
    doh_connection_t *connection = user;
    if (size > SIZE_MAX - sizeof(doh_allocation_t)) return NULL;
    size_t total = size + sizeof(doh_allocation_t);
    if (total > connection->client->options.codec_bytes_limit - connection->codec_used) return NULL;
    doh_allocation_t *header = solaris_memory_allocate(solaris_executor_budget(connection->scope.owner), total);
    if (!header) return NULL;
    header->size = total; connection->codec_used += total;
    return header + 1;
}
static void codec_free(void *pointer, void *user)
{
    doh_connection_t *connection = user;
    if (!pointer) return;
    doh_allocation_t *header = (doh_allocation_t *)pointer - 1;
    connection->codec_used -= header->size; solaris_memory_free(header);
}
static void *codec_calloc(size_t count, size_t size, void *user)
{
    if (size && count > SIZE_MAX / size) return NULL;
    void *pointer = codec_allocate(count * size, user);
    if (pointer) memset(pointer, 0, count * size);
    return pointer;
}
static void *codec_realloc(void *pointer, size_t size, void *user)
{
    if (!pointer) return codec_allocate(size, user);
    if (!size) { codec_free(pointer, user); return NULL; }
    size_t old = ((doh_allocation_t *)pointer - 1)->size - sizeof(doh_allocation_t);
    void *replacement = codec_allocate(size, user);
    if (!replacement) return NULL;
    memcpy(replacement, pointer, old < size ? old : size); codec_free(pointer, user);
    return replacement;
}

/* ---- stream records ---- */
static void stream_remove(doh_connection_t *connection, doh_stream_t *record)
{
    for (doh_stream_t **link = &connection->streams; *link; link = &(*link)->next)
        if (*link == record) { *link = record->next; break; }
    --connection->stream_count;
    solaris_buffer_release(record->body); solaris_memory_free(record);
}
static void settle_stream(doh_stream_t *record, solaris_status_t status)
{
    solaris_doh_query_t *query = record->query;
    if (!query) return;
    record->query = NULL; query->stream = NULL;
    doh_query_settle(query, status, NGHTTP2_CANCEL);
}

/* ---- output path ---- */
static void flush_request(doh_connection_t *connection);
static void written(void *context, solaris_status_t status)
{
    doh_connection_t *connection = context;
    if (!connection->closing) { if (status == SOLARIS_OK) flush_request(connection); else doh_connection_fail(connection, status); }
    solaris_scope_release(&connection->scope);
}
static solaris_status_t send_output(doh_connection_t *connection)
{
    solaris_slice_t slice = {connection->output, 0, solaris_buffer_length(connection->output)};
    solaris_status_t rc = solaris_stream_write(connection->wire, &slice, written, connection);
    if (rc == SOLARIS_OK) {
        solaris_scope_retain(&connection->scope);
        connection->codec_used -= slice.length; solaris_buffer_release(connection->output); connection->output = NULL;
    }
    return rc;
}
static void flush_now(doh_connection_t *connection)
{
    if (connection->closing || !connection->session || connection->in_flush) return;
    connection->in_flush = 1;
    solaris_budget_t *budget = solaris_executor_budget(connection->scope.owner);
    for (;;) {
        if (connection->output) {
            solaris_status_t rc = send_output(connection);
            if (rc == SOLARIS_EAGAIN) break; /* resumes from on_writable */
            if (rc != SOLARIS_OK) { doh_connection_fail(connection, rc); break; }
        }
        solaris_io_snapshot_t snapshot;
        solaris_status_t rc = solaris_stream_get_snapshot(connection->wire, &snapshot);
        if (rc != SOLARIS_OK) { doh_connection_fail(connection, rc); break; }
        if (snapshot.pending_bytes >= DOH_WRITE_WINDOW) break; /* resumes from write completion */
        const uint8_t *data = NULL;
        nghttp2_ssize size = nghttp2_session_mem_send2(connection->session, &data);
        if (size < 0) { doh_connection_fail(connection, size == NGHTTP2_ERR_NOMEM ? SOLARIS_ENOMEM : SOLARIS_EIO); break; }
        if (size == 0) {
            if (!connection->closing && !snapshot.pending_bytes && !nghttp2_session_want_read(connection->session) &&
                !nghttp2_session_want_write(connection->session))
                doh_connection_fail(connection, connection->stream_count ? SOLARIS_EIO : SOLARIS_ECLOSED);
            break;
        }
        if ((size_t)size > connection->client->options.codec_bytes_limit - connection->codec_used) {
            doh_connection_fail(connection, SOLARIS_ENOMEM); break;
        }
        rc = solaris_buffer_copy(budget, data, (size_t)size, &connection->output);
        if (rc != SOLARIS_OK) { connection->output = NULL; doh_connection_fail(connection, rc); break; }
        connection->codec_used += (size_t)size;
    }
    connection->in_flush = 0;
}
static void flush_run(void *context)
{
    doh_connection_t *connection = context;
    flush_now(connection);
    solaris_scope_release(&connection->scope);
}
static void flush_request(doh_connection_t *connection)
{
    if (connection->closing || !connection->session || connection->flush.queued) return;
    solaris_scope_retain(&connection->scope);
    solaris_status_t rc = solaris_executor_defer(connection->scope.owner, &connection->flush);
    if (rc != SOLARIS_OK) { solaris_scope_release(&connection->scope); doh_connection_fail(connection, rc); }
}

/* ---- nghttp2 callbacks (never delete the session or write to TLS here) ---- */
static doh_stream_t *record_for(nghttp2_session *session, int32_t stream_id)
{ return nghttp2_session_get_stream_user_data(session, stream_id); }
static solaris_doh_query_t *query_for(nghttp2_session *session, int32_t stream_id)
{ doh_stream_t *record = stream_id > 0 ? record_for(session, stream_id) : NULL; return record ? record->query : NULL; }
static int on_begin_headers(nghttp2_session *session, const nghttp2_frame *frame, void *user)
{
    doh_connection_t *connection = user;
    if (frame->hd.type != NGHTTP2_HEADERS) return 0;
    if (frame->headers.cat == NGHTTP2_HCAT_PUSH_RESPONSE) { doh_connection_fail(connection, SOLARIS_EIO); return NGHTTP2_ERR_CALLBACK_FAILURE; }
    solaris_doh_query_t *query = query_for(session, frame->hd.stream_id);
    if (query) (void)doh_query_begin_block(query);
    return 0;
}
static int on_header(nghttp2_session *session, const nghttp2_frame *frame, const uint8_t *name, size_t name_length,
    const uint8_t *value, size_t value_length, uint8_t flags, void *user)
{
    (void)flags; (void)user;
    if (frame->hd.type != NGHTTP2_HEADERS) return 0;
    solaris_doh_query_t *query = query_for(session, frame->hd.stream_id);
    if (query) (void)doh_query_header(query, name, name_length, value, value_length);
    return 0;
}
/* nghttp2 silently drops a header it deems invalid for HTTP/2 (leading/trailing
 * whitespace, connection-specific fields, malformed pseudo headers...). A DoH
 * answer whose Age or Content-Type could be lost that way would be interpreted
 * with the wrong lifetime, so any invalid response header fails the query. */
static int on_invalid_header(nghttp2_session *session, const nghttp2_frame *frame, const uint8_t *name, size_t name_length,
    const uint8_t *value, size_t value_length, uint8_t flags, void *user)
{
    (void)name; (void)name_length; (void)value; (void)value_length; (void)flags; (void)user;
    if (frame->hd.type != NGHTTP2_HEADERS) return 0;
    solaris_doh_query_t *query = query_for(session, frame->hd.stream_id);
    if (query) doh_query_settle(query, SOLARIS_EIO, NGHTTP2_PROTOCOL_ERROR);
    return 0;
}
static int on_data(nghttp2_session *session, uint8_t flags, int32_t stream_id, const uint8_t *data, size_t length, void *user)
{
    (void)flags; (void)user;
    solaris_doh_query_t *query = query_for(session, stream_id);
    if (query) (void)doh_query_data(query, data, length);
    return 0;
}
static int on_frame(nghttp2_session *session, const nghttp2_frame *frame, void *user)
{
    doh_connection_t *connection = user;
    switch (frame->hd.type) {
    case NGHTTP2_HEADERS:
    case NGHTTP2_DATA: {
        doh_stream_t *record = frame->hd.stream_id > 0 ? record_for(session, frame->hd.stream_id) : NULL;
        if (!record) return 0;
        int end = (frame->hd.flags & NGHTTP2_FLAG_END_STREAM) != 0;
        if (end) record->remote_ended = 1;
        solaris_doh_query_t *query = record->query;
        if (!query) return 0;
        if (frame->hd.type == NGHTTP2_HEADERS) {
            if (frame->hd.flags & NGHTTP2_FLAG_END_HEADERS) (void)doh_query_end_block(query, end);
        } else if (end) doh_query_end_stream(query);
        return 0;
    }
    case NGHTTP2_PING:
        if (frame->hd.flags & NGHTTP2_FLAG_ACK) connection->ping_outstanding = 0;
        return 0;
    case NGHTTP2_SETTINGS:
        /* Requests wait for the peer's first SETTINGS so MAX_CONCURRENT_STREAMS is known:
         * a RST_STREAM(REFUSED_STREAM) is never replayed, so bursting past the limit would
         * fail queries that nghttp2 can simply queue. The frame normally shares the flight
         * that completes the TLS handshake, so this adds no round trip. */
        if (!(frame->hd.flags & NGHTTP2_FLAG_ACK) && !connection->peer_settings) { connection->peer_settings = 1; doh_schedule(connection->client); }
        return 0;
    case NGHTTP2_GOAWAY: {
        connection->goaway = 1;
        /* nghttp2 reports this frame first and only then closes the refused
         * streams. A stream above last_stream_id was never processed by the
         * peer (RFC 9113 section 6.8); only those may be retried. */
        for (doh_stream_t *record = connection->streams; record; record = record->next)
            if (record->id > frame->goaway.last_stream_id) record->unprocessed = 1;
        doh_schedule(connection->client);
        return 0;
    }
    case NGHTTP2_PUSH_PROMISE:
        if (++connection->pushes > DOH_MAX_PUSH) { doh_connection_fail(connection, SOLARIS_EIO); return NGHTTP2_ERR_CALLBACK_FAILURE; }
        (void)nghttp2_submit_rst_stream(session, NGHTTP2_FLAG_NONE, frame->push_promise.promised_stream_id, NGHTTP2_REFUSED_STREAM);
        return 0;
    default: return 0;
    }
}
static int on_close(nghttp2_session *session, int32_t stream_id, uint32_t error_code, void *user)
{
    doh_connection_t *connection = user;
    doh_stream_t *record = record_for(session, stream_id);
    if (!record) return 0;
    solaris_doh_query_t *query = record->query;
    if (query) {
        record->query = NULL; query->stream = NULL;
        if (!query->settled) {
            if (record->unprocessed && query->result.attempts < DOH_MAX_ATTEMPTS && !connection->client->closing)
                doh_query_requeue(query);
            else doh_query_settle(query, SOLARIS_EIO, NGHTTP2_CANCEL);
        }
    }
    (void)error_code;
    stream_remove(connection, record);
    if (!connection->stream_count) connection->idle_since_ns = solaris_executor_now_ns(connection->scope.owner);
    doh_schedule(connection->client);
    return 0;
}
static nghttp2_ssize read_body(nghttp2_session *session, int32_t stream_id, uint8_t *buffer, size_t length,
    uint32_t *flags, nghttp2_data_source *source, void *user)
{
    (void)session; (void)stream_id; (void)user;
    doh_stream_t *record = source->ptr;
    size_t total = solaris_buffer_length(record->body), count = total - record->offset;
    if (count > length) count = length;
    memcpy(buffer, solaris_buffer_data(record->body) + record->offset, count);
    record->offset += count;
    if (record->offset == total) *flags |= NGHTTP2_DATA_FLAG_EOF;
    return (nghttp2_ssize)count;
}

/* ---- keepalive / idle housekeeping: one recurring timer per connection ---- */
static void tick_start(doh_connection_t *connection);
static void tick(void *context, solaris_status_t status)
{
    doh_connection_t *connection = context; connection->tick = NULL;
    if (status == SOLARIS_OK && !connection->closing) {
        const solaris_doh_options_t *options = &connection->client->options;
        uint64_t now = solaris_executor_now_ns(connection->scope.owner);
        if (!connection->peer_settings && now - connection->opened_ns >= options->connect_timeout_ms * UINT64_C(1000000))
            doh_connection_fail(connection, SOLARIS_ETIMEDOUT); /* no HTTP/2 SETTINGS: not an HTTP/2 server */
        else if (connection->ping_outstanding && now - connection->ping_sent_ns >= options->ping_timeout_ms * UINT64_C(1000000))
            doh_connection_fail(connection, SOLARIS_ETIMEDOUT);
        else if (!connection->stream_count && !connection->ping_outstanding &&
                 now - connection->idle_since_ns >= options->idle_timeout_ms * UINT64_C(1000000))
            doh_connection_fail(connection, SOLARIS_ECLOSED);
        else {
            if (connection->stream_count && !connection->ping_outstanding &&
                now - connection->last_receive_ns >= options->ping_interval_ms * UINT64_C(1000000)) {
                uint8_t payload[8] = {'s', 'o', 'l', 'd', 'o', 'h', 0, 0};
                ++connection->ping_counter; payload[6] = (uint8_t)(connection->ping_counter >> 8); payload[7] = (uint8_t)connection->ping_counter;
                if (nghttp2_submit_ping(connection->session, NGHTTP2_FLAG_NONE, payload) == 0) {
                    connection->ping_outstanding = 1; connection->ping_sent_ns = now; flush_request(connection);
                }
            }
            if (!connection->closing) tick_start(connection);
        }
    }
    solaris_scope_release(&connection->scope);
}
static void tick_start(doh_connection_t *connection)
{
    solaris_scope_retain(&connection->scope);
    solaris_status_t rc = solaris_deadline_start(connection->scope.owner, connection->tick_ms, tick, connection, &connection->tick);
    if (rc != SOLARIS_OK) { solaris_scope_release(&connection->scope); doh_connection_fail(connection, rc); }
}

/* ---- TLS stream callbacks ---- */
static solaris_status_t session_create(doh_connection_t *connection)
{
    const solaris_doh_options_t *options = &connection->client->options;
    nghttp2_session_callbacks *callbacks = NULL; nghttp2_option *option = NULL;
    connection->mem = (nghttp2_mem){connection, codec_allocate, codec_free, codec_calloc, codec_realloc};
    /* Callback and option objects are short-lived but still charged to this
     * connection through the same allocator. */
    if (nghttp2_session_callbacks_new(&callbacks) != 0) return SOLARIS_ENOMEM;
    nghttp2_session_callbacks_set_on_begin_headers_callback(callbacks, on_begin_headers);
    nghttp2_session_callbacks_set_on_header_callback(callbacks, on_header);
    nghttp2_session_callbacks_set_on_invalid_header_callback(callbacks, on_invalid_header);
    nghttp2_session_callbacks_set_on_data_chunk_recv_callback(callbacks, on_data);
    nghttp2_session_callbacks_set_on_frame_recv_callback(callbacks, on_frame);
    nghttp2_session_callbacks_set_on_stream_close_callback(callbacks, on_close);
    solaris_status_t rc = SOLARIS_ENOMEM;
    if (nghttp2_option_new(&option) == 0) {
        nghttp2_option_set_max_reserved_remote_streams(option, 0);
        nghttp2_option_set_max_send_header_block_length(option, options->header_bytes_limit);
        nghttp2_option_set_max_deflate_dynamic_table_size(option, 4096);
        nghttp2_option_set_max_outbound_ack(option, 64);
        nghttp2_option_set_max_settings(option, 32);
        nghttp2_option_set_max_continuations(option, 4);
        if (nghttp2_session_client_new3(&connection->session, callbacks, connection, option, &connection->mem) == 0) {
            const nghttp2_settings_entry settings[] = {
                {NGHTTP2_SETTINGS_ENABLE_PUSH, 0}, {NGHTTP2_SETTINGS_MAX_CONCURRENT_STREAMS, 0},
                {NGHTTP2_SETTINGS_MAX_HEADER_LIST_SIZE, (uint32_t)options->header_bytes_limit}};
            rc = nghttp2_submit_settings(connection->session, NGHTTP2_FLAG_NONE, settings, sizeof(settings) / sizeof(settings[0])) == 0 ?
                SOLARIS_OK : SOLARIS_ENOMEM;
        }
        nghttp2_option_del(option);
    }
    nghttp2_session_callbacks_del(callbacks);
    return rc;
}
static void wire_opened(void *context, solaris_stream_t *stream, solaris_status_t status)
{
    doh_connection_t *connection = context;
    if (connection->closing) return;
    uint8_t alpn[8]; size_t length = 0;
    if (status == SOLARIS_OK) status = solaris_tls_selected_alpn(stream, alpn, sizeof(alpn), &length);
    if (status == SOLARIS_OK && (length != 2 || memcmp(alpn, "h2", 2))) status = SOLARIS_ENOTSUP; /* no HTTP/1.1, ever */
    if (status == SOLARIS_OK) status = session_create(connection);
    if (status != SOLARIS_OK) { doh_connection_fail(connection, status); return; }
    connection->ready = 1;
    connection->last_receive_ns = connection->idle_since_ns = connection->opened_ns = solaris_executor_now_ns(connection->scope.owner);
    tick_start(connection); flush_request(connection); doh_schedule(connection->client);
}
static void wire_data(void *context, solaris_stream_t *stream, const solaris_buffer_t *buffer)
{
    (void)stream; doh_connection_t *connection = context;
    if (connection->closing || !connection->session) return;
    connection->last_receive_ns = solaris_executor_now_ns(connection->scope.owner);
    size_t length = solaris_buffer_length(buffer);
    nghttp2_ssize used = nghttp2_session_mem_recv2(connection->session, solaris_buffer_data(buffer), length);
    if (used < 0 || (size_t)used != length) {
        if (!connection->closing) doh_connection_fail(connection, used == NGHTTP2_ERR_NOMEM ? SOLARIS_ENOMEM : SOLARIS_EIO);
        return;
    }
    flush_request(connection);
}
static void wire_eof(void *context, solaris_stream_t *stream)
{
    (void)stream; doh_connection_t *connection = context;
    doh_connection_fail(connection, connection->stream_count ? SOLARIS_EIO : SOLARIS_ECLOSED);
}
static void wire_writable(void *context, solaris_stream_t *stream)
{ (void)stream; flush_request(context); }
static void wire_closed(void *context, solaris_stream_t *stream, solaris_status_t status)
{
    (void)stream; doh_connection_t *connection = context; connection->wire = NULL;
    doh_connection_fail(connection, status == SOLARIS_OK ? SOLARIS_EIO : status);
}
static const solaris_stream_callbacks_t wire_callbacks = {wire_opened, wire_data, wire_eof, wire_writable, wire_closed};

/* ---- lifecycle ---- */
static void connection_cancelled(void *context)
{
    doh_connection_t *connection = context;
    if (!connection->closing) connection->closing = 1;
    if (connection->status == SOLARIS_OK) connection->status = SOLARIS_ECANCELLED;
    solaris_doh_client_t *client = connection->client;
    if (connection->tick) solaris_deadline_cancel(connection->tick);
    /* Streams the peer may or may not have processed are never replayed: they
     * fail now. Retried (GOAWAY-proven) streams were already requeued by nghttp2's
     * own close notifications before this point. */
    for (doh_stream_t *record = connection->streams; record; record = record->next) settle_stream(record, connection->status);
    if (!connection->ready) doh_client_fail_waiting(client, connection->status);
    if (connection->wire) (void)solaris_stream_close(connection->wire);
    if (connection->output) {
        connection->codec_used -= solaris_buffer_length(connection->output);
        solaris_buffer_release(connection->output); connection->output = NULL;
    }
    doh_schedule(client);
}
static void connection_done(void *context)
{
    doh_connection_t *connection = context;
    solaris_doh_client_t *client = connection->client;
    assert(!connection->wire && !connection->tick && !connection->flush.queued);
    if (connection->session) nghttp2_session_del(connection->session);
    while (connection->streams) {
        doh_stream_t *record = connection->streams; connection->streams = record->next;
        solaris_buffer_release(record->body); solaris_memory_free(record);
    }
    for (doh_connection_t **link = &client->connections; *link; link = &(*link)->next)
        if (*link == connection) { *link = connection->next; break; }
    --client->connection_count;
    solaris_memory_free(connection);
    doh_schedule(client);
    solaris_scope_release(&client->scope);
}
solaris_status_t doh_connection_create(solaris_doh_client_t *client)
{
    solaris_executor_t *owner = client->scope.owner;
    doh_connection_t *connection = solaris_memory_allocate(solaris_executor_budget(owner), sizeof(*connection));
    if (!connection) return SOLARIS_ENOMEM;
    memset(connection, 0, sizeof(*connection));
    connection->client = client; connection->flush = (solaris_deferred_t){.run = flush_run, .context = connection};
    solaris_status_t rc = solaris_scope_init(&connection->scope, owner, connection_cancelled, connection_done, connection);
    if (rc != SOLARIS_OK) { solaris_memory_free(connection); return rc; }
    solaris_scope_retain(&client->scope);
    connection->next = client->connections; client->connections = connection; ++client->connection_count;
    const solaris_doh_options_t *options = &client->options;
    uint64_t minimum = options->idle_timeout_ms < options->ping_interval_ms ? options->idle_timeout_ms : options->ping_interval_ms;
    if (options->ping_timeout_ms < minimum) minimum = options->ping_timeout_ms;
    if (options->connect_timeout_ms < minimum) minimum = options->connect_timeout_ms;
    connection->tick_ms = minimum / 2u > 10u ? minimum / 2u : 10u;
    solaris_dialer_options_t dialer = options->dialer;
    dialer.parent_scope = &connection->scope; dialer.lookup_view = options->view; dialer.require_lookup = 1;
    dialer.open_timeout_ms = options->connect_timeout_ms;
    static const uint8_t offer[] = {2, 'h', '2'};
    uint64_t now = solaris_executor_now_ns(owner);
    solaris_tls_open_options_t tls = {.alpn = offer, .alpn_length = sizeof(offer), .require_alpn = 1,
        .cipher_profile = SOLARIS_TLS_CIPHERS_HTTP2, .deadline_ns = now + options->connect_timeout_ms * UINT64_C(1000000)};
    rc = solaris_tls_open_ex(owner, options->trust, client->identity, SOLARIS_TLS_1_2, &tls,
        options->carrier.open ? &options->carrier : NULL, &dialer, &options->peer, &wire_callbacks, connection, &connection->wire);
    if (rc != SOLARIS_OK) { connection->wire = NULL; doh_connection_fail(connection, rc); return rc; }
    if (connection->closing) (void)solaris_stream_close(connection->wire);
    return SOLARIS_OK;
}
void doh_connection_fail(doh_connection_t *connection, solaris_status_t status)
{
    if (connection->closing) return;
    connection->closing = 1; connection->status = status;
    solaris_scope_cancel(&connection->scope);
}
int doh_connection_usable(const doh_connection_t *connection)
{
    return connection->ready && connection->peer_settings && !connection->closing && !connection->goaway &&
        connection->stream_count < connection->client->options.stream_limit;
}
solaris_status_t doh_connection_submit(doh_connection_t *connection, solaris_doh_query_t *query)
{
    solaris_budget_t *budget = solaris_executor_budget(connection->scope.owner);
    doh_stream_t *record = solaris_memory_allocate(budget, sizeof(*record));
    if (!record) return SOLARIS_ENOMEM;
    memset(record, 0, sizeof(*record));
    record->connection = connection; record->query = query;
    nghttp2_nv headers[8]; char length_text[24];
    size_t count = doh_query_request(query, headers, length_text);
    nghttp2_data_provider2 provider = {.source = {.ptr = record}, .read_callback = read_body};
    if (query->method == SOLARIS_DOH_POST) { record->body = query->request; solaris_buffer_retain(record->body); }
    int32_t id = nghttp2_submit_request2(connection->session, NULL, headers, count,
        query->method == SOLARIS_DOH_POST ? &provider : NULL, record);
    if (id < 0) {
        solaris_buffer_release(record->body); solaris_memory_free(record);
        if (id == NGHTTP2_ERR_NOMEM) return SOLARIS_ENOMEM;
        if (id == NGHTTP2_ERR_INVALID_ARGUMENT) return SOLARIS_EINVAL;
        connection->goaway = 1; /* START_STREAM_NOT_ALLOWED / STREAM_ID_NOT_AVAILABLE: not usable again */
        return SOLARIS_EAGAIN;
    }
    record->id = id; record->next = connection->streams; connection->streams = record; ++connection->stream_count;
    query->stream = record; query->state = DOH_QUERY_SUBMITTED; ++query->result.attempts;
    flush_request(connection);
    return SOLARIS_OK;
}
void doh_connection_detach(solaris_doh_query_t *query, uint32_t reset_code)
{
    doh_stream_t *record = query->stream;
    if (!record) return;
    doh_connection_t *connection = record->connection;
    query->stream = NULL; record->query = NULL;
    if (connection->closing || !connection->session) return;
    /* A fully finished exchange needs no RST_STREAM; otherwise end exactly this stream. */
    if (record->remote_ended && nghttp2_session_get_stream_local_close(connection->session, record->id) == 1) return;
    (void)nghttp2_submit_rst_stream(connection->session, NGHTTP2_FLAG_NONE, record->id,
        record->remote_ended ? NGHTTP2_NO_ERROR : reset_code);
    flush_request(connection);
}
