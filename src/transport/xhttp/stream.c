#include "transport/xhttp/internal.h"
#include <assert.h>
#include <stdio.h>
#include <string.h>

/* One Xray splitConn. stream-one: one POST carries both directions.
 * stream-up: GET downloads, a streaming POST uploads. packet-up: GET
 * downloads, sequential POSTs (seq 0, 1, ...) upload batches. */
enum { PART_DOWN = 1u, PART_UP = 2u, PART_POST = 4u };
/* Go has no response deadline; bound a packet-up POST's whole exchange. */
#define POST_TIMEOUT_MS 300000u

typedef struct xhttp_stream xhttp_stream_t;
/* packet-up's upload pipe: a write is acknowledged once it fits in the
 * buffered bytes (Xray's pipe.WithSizeLimit(maxUploadSize - buf.Size)), and
 * POSTs take acknowledged bytes in order. */
typedef struct upload {
    struct upload *next;
    solaris_slice_t slice;
    size_t assigned;              /* bytes given to POSTs */
    solaris_io_done_fn done;      /* NULL once acknowledged */
    void *context;
} upload_t;
typedef struct part {
    struct part *next;
    xhttp_stream_t *stream;
    solaris_xhttp_client_t *client;
    solaris_stream_t *h2;
    uint32_t role;
    size_t slice_count, written; /* packet-up body pieces */
    solaris_slice_t *slices;
    int opened, eof, body;
} part_t;
struct xhttp_stream {
    solaris_stream_t stream;
    solaris_scope_t scope, *parent;
    solaris_deferred_t pump;
    solaris_xhttp_pool_t *pool;
    solaris_xhttp_client_t *client, *dynamic;
    solaris_dialer_options_t limits;
    solaris_stream_callbacks_t callbacks;
    void *context;
    part_t *down, *up, *parts, *writing;
    solaris_io_snapshot_t stats;
    solaris_status_t status;
    uint32_t mode;
    char session[XHTTP_TABLE_MAX];
    int accepted, opened, closing, reading, writable, up_finished;
    solaris_io_done_fn shutdown_done;
    void *shutdown_context;
    /* packet-up */
    upload_t *head, *tail;
    size_t unacked_bytes, unacked_count, buffered, buffer_limit;
    int32_t max_post;
    uint64_t seq, last_post_ns;
    solaris_deadline_t *interval;
    int interval_ready, posted;
};

static void fail(xhttp_stream_t *s, solaris_status_t status)
{
    if (s->closing) return;
    s->closing = 1; s->status = status;
    solaris_scope_cancel(&s->scope);
}
static void pump(void *context);
static void schedule(xhttp_stream_t *s)
{
    if (s->pump.queued || s->closing) return;
    solaris_scope_retain(&s->scope);
    solaris_status_t rc = solaris_executor_defer(s->scope.owner, &s->pump);
    assert(rc == SOLARIS_OK); (void)rc;
}
static void check_open(xhttp_stream_t *s)
{
    if (s->opened || s->closing) return;
    if (s->down == NULL || !s->down->opened || (s->mode == XHTTP_STREAM_UP && (s->up == NULL || !s->up->opened))) return;
    s->opened = 1;
    s->callbacks.on_open(s->context, &s->stream, SOLARIS_OK);
}
static void check_done(xhttp_stream_t *s)
{
    if (!s->closing && s->stats.read_eof && (s->stats.write_shutdown || s->up_finished)) fail(s, SOLARIS_OK);
}

/* ---- HTTP/2 request callbacks (one part). */
static solaris_status_t part_headers(void *context, uint32_t kind, unsigned status, int end_stream)
{
    (void)context; (void)end_stream;
    /* Xray accepts only 200 for every request; trailers are ignored. */
    return kind == SOLARIS_HTTP2_FINAL && status != 200u ? SOLARIS_EIO : SOLARIS_OK;
}
static void post_write(part_t *p);
static void part_opened(void *context, solaris_stream_t *h2, solaris_status_t status)
{
    (void)h2;
    part_t *p = context; xhttp_stream_t *s = p->stream;
    if (status != SOLARIS_OK) { fail(s, status); return; }
    p->opened = 1;
    if ((p->role & PART_DOWN) && !s->reading) (void)solaris_stream_set_reading(p->h2, 0);
    if (p->role == PART_POST) post_write(p);
    else check_open(s);
}
static void part_data(void *context, solaris_stream_t *h2, const solaris_buffer_t *buffer)
{
    (void)h2;
    part_t *p = context; xhttp_stream_t *s = p->stream;
    /* Upload responses only carry the server's keepalive padding. */
    if ((p->role & PART_DOWN) == 0u || s->closing) return;
    s->stats.bytes_read += solaris_buffer_length(buffer);
    s->callbacks.on_data(s->context, &s->stream, buffer);
}
static void part_eof(void *context, solaris_stream_t *h2)
{
    (void)h2;
    part_t *p = context; xhttp_stream_t *s = p->stream;
    p->eof = 1;
    if (s->closing) return;
    if (p->role & PART_DOWN) {
        s->stats.read_eof = 1u;
        if (s->callbacks.on_eof != NULL) s->callbacks.on_eof(s->context, &s->stream);
    } else if (p->role == PART_UP) {
        /* The upload response ends with the server's session: Xray closes
         * the upload pipe, so later writes fail rather than reach it. */
        s->up_finished = 1;
        (void)solaris_stream_close(p->h2);
    }
    check_done(s);
}
static void part_writable(void *context, solaris_stream_t *h2)
{
    (void)h2;
    part_t *p = context; xhttp_stream_t *s = p->stream;
    if (!s->closing && (p->role & PART_UP) && s->callbacks.on_writable != NULL)
        s->callbacks.on_writable(s->context, &s->stream);
}
static void part_closed(void *context, solaris_stream_t *h2, solaris_status_t status)
{
    part_t *p = context; xhttp_stream_t *s = p->stream;
    if (p->role & PART_UP) {
        solaris_io_snapshot_t stats;
        if (solaris_stream_get_snapshot(h2, &stats) == SOLARIS_OK) s->stats.bytes_written += stats.bytes_written;
    }
    p->h2 = NULL;
    solaris_xhttp_client_finished(p->client);
    solaris_xhttp_client_drop(p->client);
    part_t **link = &s->parts;
    while (*link != p) link = &(*link)->next;
    *link = p->next;
    if (s->down == p) s->down = NULL;
    if (s->up == p) s->up = NULL;
    if (s->writing == p) s->writing = NULL;
    for (size_t i = 0u; i < p->slice_count; ++i) solaris_buffer_release(p->slices[i].buffer);
    /* A part may close normally only after its response ended. */
    if (status == SOLARIS_OK && !p->eof && !s->up_finished) status = SOLARIS_EIO;
    if (status != SOLARIS_OK && !(p->role == PART_UP && s->up_finished)) fail(s, status);
    else check_done(s);
    solaris_memory_free(p->slices); solaris_memory_free(p);
    solaris_scope_release(&s->scope);
}
static const solaris_stream_callbacks_t part_callbacks = {part_opened, part_data, part_eof, part_writable, part_closed};

static solaris_status_t part_open(xhttp_stream_t *s, solaris_xhttp_client_t *client, uint32_t role,
    const solaris_xhttp_target_t *target, int body, part_t **out)
{
    *out = NULL;
    solaris_budget_t *budget = solaris_executor_budget(s->scope.owner);
    solaris_xhttp_request_t *request = solaris_memory_allocate(budget, sizeof(*request));
    part_t *p = solaris_memory_allocate(budget, sizeof(*p));
    solaris_status_t rc = request == NULL || p == NULL ? SOLARIS_ENOMEM :
        solaris_xhttp_request_build(&s->pool->config, s->pool->authority, &s->pool->crypto, target, request);
    if (rc == SOLARIS_OK) {
        memset(p, 0, sizeof(*p)); p->stream = s; p->client = client; p->role = role; p->body = body;
        solaris_http2_request_t h2 = {
            .headers = request->fields, .header_count = request->count,
            .flags = SOLARIS_HTTP2_EARLY_OPEN | (body ? SOLARIS_HTTP2_REQUEST_BODY : 0u),
            .on_headers = part_headers, .context = p
        };
        solaris_dialer_options_t options = s->limits;
        options.parent_scope = &s->scope;
        if (role == PART_POST && options.open_timeout_ms < POST_TIMEOUT_MS) options.open_timeout_ms = POST_TIMEOUT_MS;
        rc = solaris_xhttp_client_request(client, &options, &h2, &part_callbacks, p, &p->h2);
    }
    solaris_memory_free(request);
    if (rc != SOLARIS_OK) { solaris_memory_free(p); return rc; }
    solaris_xhttp_client_hold(client);
    solaris_scope_retain(&s->scope);
    p->next = s->parts; s->parts = p;
    *out = p; return SOLARIS_OK;
}

/* ---- packet-up uploads */
static void uploads_cancel(xhttp_stream_t *s, solaris_status_t status)
{
    while (s->head != NULL) {
        upload_t *u = s->head;
        s->head = u->next;
        if (u->done != NULL) u->done(u->context, status);
        solaris_buffer_release(u->slice.buffer); solaris_memory_free(u);
    }
    s->tail = NULL; s->unacked_bytes = s->unacked_count = s->buffered = 0u;
    s->stats.pending_bytes = s->stats.pending_requests = 0u;
}
/* Acknowledge writes in order while they fit; a single write always fits an
 * empty buffer. Fully posted, acknowledged writes leave the queue. */
static void uploads_ack(xhttp_stream_t *s)
{
    for (upload_t *u = s->head; u != NULL && !s->closing; u = u->next) {
        if (u->done == NULL) continue;
        size_t unposted = u->slice.length - u->assigned;
        if (s->buffered != 0u && s->buffered + unposted > s->buffer_limit) break;
        solaris_io_done_fn done = u->done;
        u->done = NULL; s->buffered += unposted;
        s->unacked_count--; s->unacked_bytes -= u->slice.length;
        s->stats.bytes_written += u->slice.length;
        s->stats.pending_bytes = s->unacked_bytes; s->stats.pending_requests = s->unacked_count;
        done(u->context, SOLARIS_OK);
    }
    while (s->head != NULL && s->head->done == NULL && s->head->assigned == s->head->slice.length) {
        upload_t *u = s->head;
        s->head = u->next; if (s->head == NULL) s->tail = NULL;
        solaris_buffer_release(u->slice.buffer); solaris_memory_free(u);
    }
    if (s->writable && !s->closing && s->callbacks.on_writable != NULL &&
        s->unacked_count < s->limits.pending_request_limit && s->unacked_bytes < s->limits.pending_byte_limit) {
        s->writable = 0; s->callbacks.on_writable(s->context, &s->stream);
    }
}
static void post_written(xhttp_stream_t *s, part_t *p)
{
    if (s->writing == p) s->writing = NULL;
    schedule(s);
}
static void post_piece(void *context, solaris_status_t status)
{
    part_t *p = context; xhttp_stream_t *s = p->stream;
    if (status != SOLARIS_OK) { fail(s, status); solaris_scope_release(&s->scope); return; }
    p->written++;
    if (!s->closing) post_write(p);
    solaris_scope_release(&s->scope);
}
static void post_write(part_t *p)
{
    xhttp_stream_t *s = p->stream;
    if (!p->body) { post_written(s, p); return; }
    solaris_status_t rc;
    solaris_scope_retain(&s->scope);
    if (p->written < p->slice_count) rc = solaris_stream_write(p->h2, &p->slices[p->written], post_piece, p);
    else if (p->written == p->slice_count) rc = solaris_stream_shutdown_write(p->h2, post_piece, p);
    else { solaris_scope_release(&s->scope); post_written(s, p); return; }
    if (rc != SOLARIS_OK) { solaris_scope_release(&s->scope); fail(s, rc); }
}
static void interval_fired(void *context, solaris_status_t status)
{
    xhttp_stream_t *s = context;
    s->interval = NULL;
    if (status == SOLARIS_OK) { s->interval_ready = 1; schedule(s); }
    solaris_scope_release(&s->scope);
}
/* One upload POST: Dial's loop body in dialer.go. */
static solaris_status_t post_next(xhttp_stream_t *s)
{
    const solaris_xhttp_config_t *config = &s->pool->config;
    uint64_t now = solaris_executor_now_ns(s->scope.owner);
    if (!s->interval_ready && config->min_interval.from > 0 && s->posted) {
        int32_t wait = 0;
        solaris_status_t rc = solaris_xhttp_between(&s->pool->crypto, config->min_interval, &wait);
        if (rc != SOLARIS_OK) return rc;
        uint64_t elapsed = now - s->last_post_ns, target = (uint64_t)(wait > 0 ? wait : 0) * UINT64_C(1000000);
        if (target > elapsed) {
            solaris_scope_retain(&s->scope);
            rc = solaris_deadline_start(s->scope.owner, (target - elapsed + 999999u) / 1000000u, interval_fired, s, &s->interval);
            if (rc != SOLARIS_OK) solaris_scope_release(&s->scope);
            return rc;
        }
    }
    s->interval_ready = 0; s->posted = 1; s->last_post_ns = now;
    /* LeftRequests.Add(-1) <= 0 or past UnreusableAt selects another client;
     * a closed (GOAWAY) client is replaced like Go's transparent redial. */
    solaris_xhttp_client_t *d = s->dynamic;
    if (--d->left_requests <= 0 || (d->unreusable_ns != 0u && now > d->unreusable_ns) || d->closed) {
        solaris_xhttp_client_t *next = NULL;
        solaris_status_t rc = solaris_xhttp_client_select(s->pool, 1, &next);
        if (rc != SOLARIS_OK) return rc;
        solaris_xhttp_client_drop(d); s->dynamic = d = next;
    }
    /* buf.SplitSize: up to the stream's maxUploadSize of buffered bytes. */
    size_t budget = (size_t)s->max_post, pieces = 0u, total = 0u;
    upload_t *first = s->head;
    while (first != NULL && first->done == NULL && first->assigned == first->slice.length) first = first->next;
    for (upload_t *u = first; u != NULL && u->done == NULL && total < budget; u = u->next) {
        size_t take = u->slice.length - u->assigned;
        if (take > budget - total) take = budget - total;
        total += take; pieces++;
    }
    solaris_slice_t *slices = solaris_memory_allocate(solaris_executor_budget(s->scope.owner), pieces * sizeof(*slices));
    if (slices == NULL) return SOLARIS_ENOMEM;
    int body = config->data_placement != XHTTP_HEADER && config->data_placement != XHTTP_COOKIE;
    uint8_t *flat = NULL;
    if (!body && (flat = solaris_memory_allocate(solaris_executor_budget(s->scope.owner), total ? total : 1u)) == NULL) {
        solaris_memory_free(slices); return SOLARIS_ENOMEM;
    }
    size_t index = 0u, copied = 0u;
    for (upload_t *u = first; u != NULL && index < pieces; u = u->next) {
        size_t take = u->slice.length - u->assigned;
        if (take > total - copied) take = total - copied;
        slices[index++] = (solaris_slice_t){u->slice.buffer, u->slice.offset + u->assigned, take};
        if (flat != NULL) memcpy(flat + copied, solaris_buffer_data(u->slice.buffer) + u->slice.offset + u->assigned, take);
        copied += take;
    }
    char seq[24];
    (void)snprintf(seq, sizeof(seq), "%llu", (unsigned long long)s->seq);
    solaris_xhttp_target_t target = {.method = config->method, .session = s->session, .seq = seq,
        .data = flat, .data_length = total, .content_length = body ? (int64_t)total : 0};
    part_t *p = NULL;
    solaris_status_t rc = part_open(s, d, PART_POST, &target, body, &p);
    solaris_memory_free(flat);
    if (rc != SOLARIS_OK) { solaris_memory_free(slices); return rc; }
    s->seq++;
    p->slices = slices; p->slice_count = body ? pieces : 0u;
    index = 0u;
    for (upload_t *u = first; u != NULL && index < pieces; u = u->next, ++index) {
        u->assigned += slices[index].length;
        if (body) solaris_buffer_retain(slices[index].buffer);
    }
    s->buffered -= total;
    s->writing = p;
    return SOLARIS_OK;
}
static void pump(void *context)
{
    xhttp_stream_t *s = context;
    if (!s->closing && s->mode == XHTTP_PACKET_UP) uploads_ack(s);
    if (!s->closing && s->mode == XHTTP_PACKET_UP && s->writing == NULL && s->interval == NULL) {
        solaris_status_t rc = s->buffered != 0u ? post_next(s) : SOLARIS_OK;
        if (rc != SOLARIS_OK) fail(s, rc);
        else if (s->buffered == 0u && s->shutdown_done != NULL && s->head == NULL) {
            solaris_io_done_fn done = s->shutdown_done;
            s->shutdown_done = NULL; s->stats.write_shutdown = 1u;
            done(s->shutdown_context, SOLARIS_OK);
            check_done(s);
        }
    }
    solaris_scope_release(&s->scope);
}

/* ---- Application stream operations. */
static solaris_status_t write_stream(void *state, const solaris_slice_t *data, solaris_io_done_fn done, void *context)
{
    xhttp_stream_t *s = state;
    if (s->closing || s->stats.write_shutdown || s->shutdown_done != NULL || s->up_finished ||
        !solaris_executor_accepting(s->scope.owner)) return SOLARIS_ECLOSED;
    if (!s->opened) return SOLARIS_EBUSY;
    if (data == NULL || data->length > s->limits.pending_byte_limit) return SOLARIS_EMSGSIZE;
    if (s->mode != XHTTP_PACKET_UP) {
        if (s->up == NULL) return SOLARIS_ECLOSED;
        return solaris_stream_write(s->up->h2, data, done, context);
    }
    if (s->unacked_count >= s->limits.pending_request_limit || s->unacked_bytes > s->limits.pending_byte_limit - data->length) {
        s->writable = 1; return SOLARIS_EAGAIN;
    }
    upload_t *u = solaris_memory_allocate(solaris_executor_budget(s->scope.owner), sizeof(*u));
    if (u == NULL) return SOLARIS_ENOMEM;
    *u = (upload_t){.slice = *data, .done = done, .context = context};
    solaris_buffer_retain(data->buffer);
    if (s->tail != NULL) s->tail->next = u; else s->head = u;
    s->tail = u; s->unacked_bytes += data->length; s->unacked_count++;
    s->stats.pending_bytes = s->unacked_bytes; s->stats.pending_requests = s->unacked_count;
    schedule(s);
    return SOLARIS_OK;
}
static void shutdown_finished(void *context, solaris_status_t status)
{
    xhttp_stream_t *s = context;
    solaris_io_done_fn done = s->shutdown_done;
    s->shutdown_done = NULL;
    if (status == SOLARIS_OK) s->stats.write_shutdown = 1u;
    done(s->shutdown_context, status);
    check_done(s);
    solaris_scope_release(&s->scope);
}
static solaris_status_t shutdown_stream(void *state, solaris_io_done_fn done, void *context)
{
    xhttp_stream_t *s = state;
    if (s->closing || s->stats.write_shutdown || s->shutdown_done != NULL || !solaris_executor_accepting(s->scope.owner))
        return SOLARIS_ECLOSED;
    if (!s->opened) return SOLARIS_EBUSY;
    /* packet-up has no end marker: Xray stops posting after the last batch. */
    if (s->mode == XHTTP_PACKET_UP) {
        s->shutdown_done = done; s->shutdown_context = context;
        schedule(s); return SOLARIS_OK;
    }
    if (s->up == NULL) return SOLARIS_ECLOSED;
    solaris_status_t rc = solaris_stream_shutdown_write(s->up->h2, shutdown_finished, s);
    if (rc == SOLARIS_OK) {
        s->shutdown_done = done; s->shutdown_context = context;
        solaris_scope_retain(&s->scope);
    }
    return rc;
}
static solaris_status_t set_reading(void *state, int enabled)
{
    xhttp_stream_t *s = state;
    if (s->closing || (enabled && s->stats.read_eof)) return SOLARIS_ECLOSED;
    s->reading = enabled;
    return s->down != NULL && s->down->h2 != NULL ? solaris_stream_set_reading(s->down->h2, enabled) : SOLARIS_OK;
}
static solaris_status_t close_stream(void *state) { fail(state, SOLARIS_OK); return SOLARIS_OK; }
static solaris_status_t snapshot(void *state, solaris_io_snapshot_t *out)
{
    xhttp_stream_t *s = state;
    *out = s->stats;
    if (s->mode != XHTTP_PACKET_UP && s->up != NULL && s->up->h2 != NULL) {
        solaris_io_snapshot_t up;
        if (solaris_stream_get_snapshot(s->up->h2, &up) == SOLARIS_OK) {
            out->bytes_written += up.bytes_written;
            out->pending_bytes = up.pending_bytes; out->pending_requests = up.pending_requests;
        }
    }
    return SOLARIS_OK;
}
static const solaris_stream_ops_t stream_ops = {write_stream, shutdown_stream, set_reading, close_stream, snapshot, NULL};

static void cancelled(void *context)
{
    xhttp_stream_t *s = context;
    if (!s->closing) { s->closing = 1; s->status = SOLARIS_ECANCELLED; }
    if (s->interval != NULL) solaris_deadline_cancel(s->interval);
    for (part_t *p = s->parts; p != NULL; p = p->next)
        if (p->h2 != NULL) (void)solaris_stream_close(p->h2);
}
static void destroyed(void *context)
{
    xhttp_stream_t *s = context;
    assert(s->parts == NULL);
    solaris_xhttp_pool_t *pool = s->pool;
    /* Queued packet-up writes and shutdown settle here, never inside close(). */
    solaris_status_t status = s->status == SOLARIS_OK ? SOLARIS_ECANCELLED : s->status;
    uploads_cancel(s, status);
    if (s->shutdown_done != NULL) {
        solaris_io_done_fn done = s->shutdown_done;
        s->shutdown_done = NULL; done(s->shutdown_context, status);
    }
    if (s->accepted) {
        if (!s->opened) s->callbacks.on_open(s->context, &s->stream, s->status == SOLARIS_OK ? SOLARIS_ECANCELLED : s->status);
        s->callbacks.on_close(s->context, &s->stream, s->status);
    }
    if (s->dynamic != NULL) solaris_xhttp_client_drop(s->dynamic);
    if (s->client != NULL) { s->client->running--; solaris_xhttp_client_drop(s->client); }
    if (s->parent != NULL) solaris_scope_release(s->parent);
    solaris_memory_free(s);
    solaris_xhttp_stream_released(pool);
    solaris_scope_release(&pool->scope);
}

solaris_status_t solaris_xhttp_stream_open(solaris_xhttp_pool_t *pool, const solaris_dialer_options_t *options,
    const solaris_stream_callbacks_t *callbacks, void *context, solaris_stream_t **out)
{
    if (out == NULL) return SOLARIS_EINVAL;
    *out = NULL;
    if (pool == NULL || callbacks == NULL || callbacks->on_open == NULL || callbacks->on_data == NULL ||
        callbacks->on_close == NULL) return SOLARIS_EINVAL;
    if (!solaris_executor_is_owner(pool->scope.owner)) return SOLARIS_ETHREAD;
    if (pool->retired || pool->done || !solaris_executor_accepting(pool->scope.owner)) return SOLARIS_ECLOSED;
    solaris_dialer_options_t limits;
    solaris_status_t rc = solaris_dialer_options_normalize(options != NULL ? options : &pool->secure.dialer, &limits);
    if (rc != SOLARIS_OK) return rc;
    solaris_scope_t *parent = limits.parent_scope;
    if (parent != NULL && parent->owner != pool->scope.owner) return SOLARIS_ETHREAD;
    if (parent != NULL && (parent->cancelled || parent->finishing)) return SOLARIS_ECLOSED;
    solaris_xhttp_client_t *client = NULL;
    rc = solaris_xhttp_client_select(pool, 0, &client);
    if (rc != SOLARIS_OK) return rc;
    xhttp_stream_t *s = solaris_memory_allocate(solaris_executor_budget(pool->scope.owner), sizeof(*s));
    if (s == NULL) { solaris_xhttp_client_drop(client); return SOLARIS_ENOMEM; }
    memset(s, 0, sizeof(*s));
    s->pool = pool; s->client = client; s->limits = limits; s->callbacks = *callbacks; s->context = context;
    s->mode = pool->mode; s->reading = 1; s->stats.max_message_bytes = limits.pending_byte_limit;
    s->stream = (solaris_stream_t){&stream_ops, s, pool->scope.owner};
    s->pump = (solaris_deferred_t){.run = pump, .context = s};
    rc = solaris_scope_init(&s->scope, pool->scope.owner, cancelled, destroyed, s);
    if (rc != SOLARIS_OK) { solaris_memory_free(s); solaris_xhttp_client_drop(client); return rc; }
    /* From here destroyed() owns the client, pool and parent references. */
    client->running++;
    pool->streams++; solaris_scope_retain(&pool->scope);
    if (parent != NULL) { s->parent = parent; solaris_scope_retain(parent); }
    const solaris_xhttp_config_t *config = &pool->config;
    if (s->mode != XHTTP_STREAM_ONE) rc = solaris_xhttp_session_id(config, &pool->crypto, s->session, sizeof(s->session));
    if (rc == SOLARIS_OK && s->mode == XHTTP_PACKET_UP) rc = solaris_xhttp_between(&pool->crypto, config->max_post, &s->max_post);
    if (rc == SOLARIS_OK && s->max_post <= 0 && s->mode == XHTTP_PACKET_UP) rc = SOLARIS_EINVAL;
    if (s->max_post > 8192) s->buffer_limit = (size_t)s->max_post - 8192u;
    /* LeftRequests counts each request; a packet-up stream's POSTs start on
     * its download client (dynamicXmuxClient). */
    if (rc == SOLARIS_OK && s->mode == XHTTP_STREAM_ONE) {
        solaris_xhttp_target_t one = {.method = config->method, .content_length = -1, .grpc = 1};
        client->left_requests--;
        rc = part_open(s, client, PART_DOWN | PART_UP, &one, 1, &s->down);
        s->up = s->down;
    } else if (rc == SOLARIS_OK) {
        solaris_xhttp_target_t get = {.session = s->session, .content_length = 0};
        client->left_requests--;
        rc = part_open(s, client, PART_DOWN, &get, 0, &s->down);
        if (rc == SOLARIS_OK && s->mode == XHTTP_STREAM_UP) {
            solaris_xhttp_target_t up = {.method = config->method, .session = s->session, .content_length = -1, .grpc = 1};
            client->left_requests--;
            rc = part_open(s, client, PART_UP, &up, 1, &s->up);
        }
        if (rc == SOLARIS_OK && s->mode == XHTTP_PACKET_UP) { s->dynamic = client; solaris_xhttp_client_hold(client); }
    }
    if (rc != SOLARIS_OK) { fail(s, rc); return rc; }
    s->accepted = 1; *out = &s->stream;
    return SOLARIS_OK;
}
