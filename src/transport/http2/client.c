#include "transport/http2/profile.h"
#include "runtime/memory/alignment.h"
#include <assert.h>
#include <string.h>

#define H2_CODEC_LIMIT (2u * 1024u * 1024u)
#define H2_RX_BLOCK 16384u
#define H2_WIRE_FRAME (16384u + 9u)
#define H2_WIRE_BATCH (64u * 1024u)
#define H2_WIRE_REQUESTS 4u

typedef struct h2_stream h2_stream_t;
typedef struct h2_input {
    struct h2_input *next;
    solaris_buffer_t *buffer;
    size_t length;
} h2_input_t;
typedef struct h2_write {
    solaris_slice_t slice;
    size_t offset;
    solaris_io_done_fn done;
    void *context;
    int encoded;
} h2_write_t;
typedef struct h2_batch {
    solaris_http2_client_t *session;
    solaris_buffer_t *buffer;
    h2_stream_t *head, *tail;
    solaris_status_t status;
    int done;
} h2_batch_t;
struct solaris_http2_client {
    solaris_scope_t scope, *parent;
    solaris_http2_client_options_t options;
    solaris_deferred_t pump;
    solaris_deadline_t *keepalive;
    uint64_t received_ns, ping_ns;
    solaris_stream_t *wire;
    nghttp2_session *h2;
    h2_stream_t *streams, *completion;
    /* Accepted batches in wire order, followed by at most one staged batch. */
    h2_batch_t batches[H2_WIRE_REQUESTS];
    size_t wire_head, wire_count, codec_bytes, active;
    solaris_status_t status;
    int32_t last_stream_id;
    uint32_t goaway_error;
    int accepted, connected, closing, write_error, draining, report_goaway, ping;
};
struct h2_stream {
    h2_stream_t *next, *completion_next;
    solaris_http2_client_t *session;
    solaris_scope_t scope, *parent;
    solaris_deadline_t *deadline;
    uint64_t expires;
    solaris_stream_t stream;
    solaris_stream_callbacks_t callbacks;
    void *context;
    solaris_status_t (*on_header)(void *, const uint8_t *, size_t, const uint8_t *, size_t);
    solaris_status_t (*on_headers)(void *, uint32_t, unsigned, int);
    void (*on_reset)(void *, uint32_t);
    void (*on_drained)(void *);
    void *response_context;
    uint32_t flags, reset_error;
    int32_t id;
    h2_write_t write;
    h2_input_t *input, *input_tail;
    solaris_io_snapshot_t stats;
    solaris_status_t status;
    unsigned status_code;
    int accepted, headers_sent, ready, opened, remote_end, h2_closed, report_reset;
    int closing, reading, writable, deferred, aborted;
};

static void schedule(solaris_http2_client_t *s)
{
    if (s->pump.queued) return;
    solaris_scope_retain(&s->scope);
    solaris_status_t rc = solaris_executor_defer(s->scope.owner, &s->pump);
    assert(rc == SOLARIS_OK); (void)rc;
}
void solaris_http2_client_close(solaris_http2_client_t *s, solaris_status_t status)
{
    if (s == NULL || s->closing) return;
    s->status = status;
    solaris_scope_cancel(&s->scope);
}
void solaris_http2_client_retire(solaris_http2_client_t *s)
{
    if (s == NULL || s->closing) return;
    s->draining = 1;
    if (s->active == 0u) solaris_http2_client_close(s, SOLARIS_OK);
}
static void fail(solaris_http2_client_t *s, solaris_status_t rc)
{ solaris_http2_client_close(s, rc); }
static solaris_status_t h2_error(int rc)
{ return rc == NGHTTP2_ERR_NOMEM ? SOLARIS_ENOMEM : SOLARIS_EIO; }
static h2_stream_t *find_stream(solaris_http2_client_t *s, int32_t id)
{
    /* No nghttp2 user data points to a Solaris stream; nghttp2 may still own
     * queued HEADERS / DATA after the corresponding child has closed. */
    for (h2_stream_t *c = s->streams; c != NULL; c = c->next)
        if (c->id == id) return c;
    return NULL;
}
static void child_close(h2_stream_t *c, solaris_status_t status)
{
    if (c->closing) return;
    c->closing = 1; c->status = status;
    solaris_scope_cancel(&c->scope);
}

/* nghttp2 allocations use both an owner budget and a codec-local ceiling. */
typedef union codec_allocation { solaris_max_align_t alignment; size_t size; } codec_allocation_t;
static void *codec_allocate(size_t size, void *context)
{
    solaris_http2_client_t *s = context;
    if (size > H2_CODEC_LIMIT - sizeof(codec_allocation_t) ||
        size + sizeof(codec_allocation_t) > H2_CODEC_LIMIT - s->codec_bytes) return NULL;
    size_t total = size + sizeof(codec_allocation_t);
    codec_allocation_t *p = solaris_memory_allocate(solaris_executor_budget(s->scope.owner), total);
    if (p == NULL) return NULL;
    p->size = total; s->codec_bytes += total;
    return p + 1;
}
static void codec_free(void *pointer, void *context)
{
    if (pointer == NULL) return;
    solaris_http2_client_t *s = context;
    codec_allocation_t *p = (codec_allocation_t *)pointer - 1;
    s->codec_bytes -= p->size; solaris_memory_free(p);
}
static void *codec_calloc(size_t count, size_t size, void *context)
{
    if (size != 0u && count > SIZE_MAX / size) return NULL;
    void *p = codec_allocate(count * size, context);
    if (p != NULL) memset(p, 0, count * size);
    return p;
}
static void *codec_realloc(void *pointer, size_t size, void *context)
{
    if (pointer == NULL) return codec_allocate(size, context);
    if (size == 0u) { codec_free(pointer, context); return NULL; }
    size_t old = ((codec_allocation_t *)pointer - 1)->size - sizeof(codec_allocation_t);
    void *p = codec_allocate(size, context);
    if (p != NULL) { memcpy(p, pointer, old < size ? old : size); codec_free(pointer, context); }
    return p;
}

static int match(const uint8_t *text, size_t size, const char *expected)
{ return size == strlen(expected) && !memcmp(text, expected, size); }
static int header_received(nghttp2_session *h2, const nghttp2_frame *frame,
    const uint8_t *name, size_t namelen, const uint8_t *value, size_t valuelen, uint8_t flags, void *context)
{
    (void)h2; (void)flags;
    h2_stream_t *c = find_stream(context, frame->hd.stream_id);
    if (frame->hd.type != NGHTTP2_HEADERS || c == NULL || c->closing) return 0;
    if (match(name, namelen, ":status")) {
        if (valuelen != 3u || value[0] < '1' || value[0] > '9' || value[1] < '0' || value[1] > '9' ||
            value[2] < '0' || value[2] > '9' || c->status_code != 0u || c->ready) child_close(c, SOLARIS_EIO);
        else c->status_code = (unsigned)((value[0] - '0') * 100 + (value[1] - '0') * 10 + value[2] - '0');
    }
    if (!c->closing && c->on_header != NULL) {
        solaris_status_t rc = c->on_header(c->response_context, name, namelen, value, valuelen);
        if (rc != SOLARIS_OK) child_close(c, rc);
    }
    return 0;
}
static int invalid_header(nghttp2_session *h2, const nghttp2_frame *frame,
    const uint8_t *name, size_t namelen, const uint8_t *value, size_t valuelen, uint8_t flags, void *context)
{
    (void)h2; (void)name; (void)namelen; (void)value; (void)valuelen; (void)flags;
    h2_stream_t *c = find_stream(context, frame->hd.stream_id);
    if (c != NULL) child_close(c, SOLARIS_EIO);
    return 0;
}
static int frame_received(nghttp2_session *h2, const nghttp2_frame *frame, void *context)
{
    (void)h2;
    solaris_http2_client_t *s = context;
    if (frame->hd.type == NGHTTP2_PING && (frame->hd.flags & NGHTTP2_FLAG_ACK) != 0u) s->ping = 0;
    if (frame->hd.type == NGHTTP2_GOAWAY) {
        s->draining = 1; s->report_goaway = 1;
        s->last_stream_id = frame->goaway.last_stream_id; s->goaway_error = frame->goaway.error_code;
        schedule(s);
        if (s->goaway_error != NGHTTP2_NO_ERROR) { fail(s, SOLARIS_EIO); return NGHTTP2_ERR_CALLBACK_FAILURE; }
        for (h2_stream_t *c = s->streams; c != NULL; c = c->next)
            if (c->id > s->last_stream_id) child_close(c, SOLARIS_EIO);
        return 0;
    }
    h2_stream_t *c = find_stream(s, frame->hd.stream_id);
    if (c == NULL || c->closing) return 0;
    int end = (frame->hd.flags & NGHTTP2_FLAG_END_STREAM) != 0u;
    if (frame->hd.type == NGHTTP2_RST_STREAM) {
        /* RFC 9113 8.1: after a complete response, NO_ERROR asks the client
         * to stop sending the request; the response stays valid. A request
         * frame already in flight may still draw STREAM_CLOSED afterwards. */
        if (c->aborted) return 0;
        if (frame->rst_stream.error_code == NGHTTP2_NO_ERROR && c->ready && c->remote_end) {
            c->aborted = 1; schedule(s); return 0;
        }
        c->report_reset = 1; c->reset_error = frame->rst_stream.error_code;
        child_close(c, SOLARIS_EIO);
    } else if (frame->hd.type == NGHTTP2_HEADERS) {
        uint32_t kind = c->ready ? SOLARIS_HTTP2_TRAILERS :
            (c->status_code < 200u ? SOLARIS_HTTP2_INFORMATIONAL : SOLARIS_HTTP2_FINAL);
        solaris_status_t rc = SOLARIS_OK;
        if (!c->ready && c->status_code == 0u) rc = SOLARIS_EIO;
        else if (!c->ready && solaris_executor_now_ns(s->scope.owner) >= c->expires) rc = SOLARIS_ETIMEDOUT;
        else if (c->on_headers != NULL) rc = c->on_headers(c->response_context, kind, c->status_code, end);
        c->status_code = 0u;
        if (rc != SOLARIS_OK) child_close(c, rc);
        else if (kind == SOLARIS_HTTP2_FINAL) {
            c->ready = 1;
            if (c->deadline != NULL) solaris_deadline_cancel(c->deadline);
        }
    }
    if (end && (frame->hd.type == NGHTTP2_HEADERS || frame->hd.type == NGHTTP2_DATA)) c->remote_end = 1;
    return 0;
}
static int stream_closed(nghttp2_session *h2, int32_t id, uint32_t error_code, void *context)
{
    (void)h2;
    h2_stream_t *c = find_stream(context, id);
    if (c == NULL) return 0;
    c->h2_closed = 1;
    if (error_code != NGHTTP2_NO_ERROR || !c->ready || !c->remote_end) child_close(c, SOLARIS_EIO);
    return 0;
}
static int frame_not_sent(nghttp2_session *h2, const nghttp2_frame *frame, int error, void *context)
{
    (void)h2;
    h2_stream_t *c = find_stream(context, frame->hd.stream_id);
    if (c != NULL && frame->hd.type == NGHTTP2_HEADERS) child_close(c, h2_error(error));
    return 0;
}
static solaris_status_t input_append(h2_stream_t *c, const uint8_t *data, size_t size)
{
    solaris_budget_t *budget = solaris_executor_budget(c->scope.owner);
    while (size != 0u) {
        h2_input_t *item = c->input_tail;
        if (item == NULL || item->length == H2_RX_BLOCK) {
            item = solaris_memory_allocate(budget, sizeof(*item));
            if (item == NULL) return SOLARIS_ENOMEM;
            *item = (h2_input_t){0};
            solaris_status_t rc = solaris_buffer_allocate(budget, H2_RX_BLOCK, &item->buffer);
            if (rc != SOLARIS_OK) { solaris_memory_free(item); return rc; }
            if (c->input_tail != NULL) c->input_tail->next = item; else c->input = item;
            c->input_tail = item;
        }
        size_t n = H2_RX_BLOCK - item->length;
        if (size < n) n = size;
        memcpy(solaris_buffer_mutable_data(item->buffer) + item->length, data, n);
        item->length += n; data += n; size -= n;
    }
    return SOLARIS_OK;
}
static int data_received(nghttp2_session *h2, uint8_t flags, int32_t id, const uint8_t *data, size_t size, void *context)
{
    (void)flags;
    solaris_http2_client_t *s = context;
    h2_stream_t *c = find_stream(s, id);
    if (c == NULL || c->closing || !c->ready) {
        if (c != NULL && !c->ready) child_close(c, SOLARIS_EIO);
        int rc = nghttp2_session_consume_connection(h2, size);
        if (rc != 0) { fail(s, h2_error(rc)); return NGHTTP2_ERR_CALLBACK_FAILURE; }
        return 0;
    }
    solaris_status_t rc = input_append(c, data, size);
    if (rc != SOLARIS_OK) { fail(s, rc); return NGHTTP2_ERR_CALLBACK_FAILURE; }
    return 0;
}
static nghttp2_ssize provide_data(nghttp2_session *h2, int32_t id, uint8_t *data, size_t capacity,
    uint32_t *flags, nghttp2_data_source *source, void *context)
{
    (void)h2; (void)source;
    solaris_http2_client_t *s = context;
    h2_stream_t *c = find_stream(s, id);
    if (c == NULL || c->closing) return NGHTTP2_ERR_TEMPORAL_CALLBACK_FAILURE;
    if (c->write.done == NULL || c->write.encoded) { c->deferred = 1; return NGHTTP2_ERR_DEFERRED; }
    size_t n = c->write.slice.length - c->write.offset;
    if (s->options.profile == SOLARIS_HTTP2_CHROME_159 && n > SOLARIS_HTTP2_CHROME_DATA) n = SOLARIS_HTTP2_CHROME_DATA;
    if (n > capacity) n = capacity;
    if (n != 0u) memcpy(data, solaris_buffer_data(c->write.slice.buffer) + c->write.slice.offset + c->write.offset, n);
    c->write.offset += n;
    if (c->write.offset == c->write.slice.length) {
        if (c->write.slice.buffer == NULL) *flags |= NGHTTP2_DATA_FLAG_EOF;
        assert(s->completion == NULL);
        c->write.encoded = 1;
        solaris_scope_retain(&c->scope); s->completion = c;
    }
    return (nghttp2_ssize)n;
}

static solaris_status_t codec_init(solaris_http2_client_t *s)
{
    nghttp2_session_callbacks *callbacks = NULL;
    nghttp2_option *option = NULL;
    nghttp2_mem mem = {s, codec_allocate, codec_free, codec_calloc, codec_realloc};
    int rc = nghttp2_session_callbacks_new(&callbacks);
    if (rc == 0) rc = nghttp2_option_new(&option);
    if (rc == 0) {
        nghttp2_session_callbacks_set_on_header_callback(callbacks, header_received);
        nghttp2_session_callbacks_set_on_invalid_header_callback(callbacks, invalid_header);
        nghttp2_session_callbacks_set_on_frame_recv_callback(callbacks, frame_received);
        nghttp2_session_callbacks_set_on_frame_not_send_callback(callbacks, frame_not_sent);
        nghttp2_session_callbacks_set_on_data_chunk_recv_callback(callbacks, data_received);
        nghttp2_session_callbacks_set_on_stream_close_callback(callbacks, stream_closed);
        nghttp2_option_set_no_auto_window_update(option, 1);
        nghttp2_option_set_max_send_header_block_length(option, s->options.header_block);
        nghttp2_option_set_max_settings(option, 32);
        nghttp2_option_set_max_outbound_ack(option, 64);
        nghttp2_option_set_max_continuations(option, 4);
        rc = nghttp2_session_client_new3(&s->h2, callbacks, s, option, &mem);
    }
    nghttp2_option_del(option); nghttp2_session_callbacks_del(callbacks);
    if (rc != 0) return h2_error(rc);
    solaris_status_t status = solaris_http2_profile_preface(s->h2, s->options.profile);
    if (status != SOLARIS_OK) return status;
    /* Commit the initial flight before accepting peer SETTINGS. An early
     * SETTINGS ACK must never overtake Chrome's connection WINDOW_UPDATE. */
    uint8_t preface[70]; size_t used = 0u;
    size_t parts = s->options.profile == SOLARIS_HTTP2_CHROME_159 ? 3u : 2u;
    for (size_t i = 0u; i < parts; ++i) {
        const uint8_t *wire = NULL;
        nghttp2_ssize n = nghttp2_session_mem_send2(s->h2, &wire);
        if (n <= 0) return h2_error((int)n);
        if ((size_t)n > sizeof(preface) - used) return SOLARIS_EIO;
        memcpy(preface + used, wire, (size_t)n); used += (size_t)n;
    }
    return solaris_buffer_copy(solaris_executor_budget(s->scope.owner), preface, used, &s->batches[0].buffer);
}

static void settle_write(h2_stream_t *c, solaris_status_t status)
{
    h2_write_t request = c->write;
    c->write = (h2_write_t){0};
    c->stats.pending_bytes = c->stats.pending_requests = 0u;
    if (status == SOLARIS_OK) {
        if (request.slice.buffer == NULL) c->stats.write_shutdown = 1u;
        else c->stats.bytes_written += request.slice.length;
    }
    request.done(request.context, status);
    solaris_buffer_release(request.slice.buffer);
    if (c->writable && !c->closing && c->write.done == NULL && !c->stats.write_shutdown && c->callbacks.on_writable != NULL) {
        c->writable = 0; c->callbacks.on_writable(c->context, &c->stream);
    }
}
static h2_batch_t *next_batch(solaris_http2_client_t *s)
{ return &s->batches[(s->wire_head + s->wire_count) % H2_WIRE_REQUESTS]; }

static void settle_batch(h2_stream_t *c)
{
    while (c != NULL) {
        h2_stream_t *next = c->completion_next;
        c->completion_next = NULL;
        if (!c->closing && c->write.done != NULL) settle_write(c, SOLARIS_OK);
        solaris_scope_release(&c->scope);
        c = next;
    }
}
static void written(void *context, solaris_status_t status)
{
    h2_batch_t *batch = context;
    solaris_http2_client_t *s = batch->session;
    batch->status = status; batch->done = 1;
    if (status != SOLARIS_OK) s->write_error = 1;
    /* A carrier need not call done in wire order. Keep the successful prefix
     * and don't announce a later batch until all earlier batches resolve. */
    while (s->wire_count != 0u && s->batches[s->wire_head].done) {
        batch = &s->batches[s->wire_head];
        h2_stream_t *head = batch->head;
        solaris_status_t result = batch->status;
        *batch = (h2_batch_t){0};
        s->wire_head = (s->wire_head + 1u) % H2_WIRE_REQUESTS;
        --s->wire_count;
        if (result != SOLARIS_OK) fail(s, result);
        settle_batch(head);
    }
    if (!s->closing) schedule(s);
    solaris_scope_release(&s->scope);
}
static solaris_status_t append_frame(solaris_http2_client_t *s, uint8_t *out, const uint8_t *data, size_t *size)
{
    if (*size >= 9u && data[3] == NGHTTP2_HEADERS &&
        ((size_t)data[0] << 16 | (size_t)data[1] << 8 | data[2]) == *size - 9u) {
        int32_t id = (int32_t)((uint32_t)(data[5] & 0x7fu) << 24 | (uint32_t)data[6] << 16 | (uint32_t)data[7] << 8 | data[8]);
        h2_stream_t *c = find_stream(s, id);
        if (c == NULL || c->closing || c->headers_sent) return SOLARIS_EIO;
        c->headers_sent = 1;
        if (s->options.profile == SOLARIS_HTTP2_CHROME_159) {
            int32_t parent = 0;
            for (h2_stream_t *other = s->streams; other != NULL; other = other->next)
                if (other->headers_sent && !other->h2_closed && !other->closing && other->id < id && other->id > parent) parent = other->id;
            solaris_status_t rc = solaris_http2_chrome_priority(out, data, *size, (uint32_t)parent);
            *size += 5u;
            return rc;
        }
    }
    memcpy(out, data, *size);
    return SOLARIS_OK;
}
static solaris_status_t stage_batch(solaris_http2_client_t *s, h2_batch_t *batch, int *exhausted)
{
    size_t used = 0u;
    uint8_t *out = NULL;
    /* Pinned nghttp2 emits at most 16 KiB of DATA per call; HEADERS (with
     * priority) also fits. Leave room for one whole frame before advancing
     * nghttp2, whose returned bytes must be copied before the next call. */
    while (H2_WIRE_BATCH - used >= H2_WIRE_FRAME) {
        const uint8_t *data = NULL;
        nghttp2_ssize n = nghttp2_session_mem_send2(s->h2, &data);
        if (n < 0) return h2_error((int)n);
        if (n == 0) {
            if (s->completion != NULL || (used == 0u && s->wire_count == 0u && !s->draining &&
                !nghttp2_session_want_read(s->h2) && !nghttp2_session_want_write(s->h2))) return SOLARIS_EIO;
            *exhausted = 1;
            break;
        }
        if ((size_t)n > H2_WIRE_FRAME) return SOLARIS_EIO;
        if (out == NULL) {
            solaris_status_t rc = solaris_buffer_allocate(solaris_executor_budget(s->scope.owner), H2_WIRE_BATCH, &batch->buffer);
            if (rc != SOLARIS_OK) return rc;
            out = solaris_buffer_mutable_data(batch->buffer);
        }
        size_t size = (size_t)n;
        solaris_status_t rc = append_frame(s, out + used, data, &size);
        if (rc != SOLARIS_OK) return rc;
        used += size;
        if (s->completion != NULL) {
            if (batch->tail != NULL) batch->tail->completion_next = s->completion; else batch->head = s->completion;
            batch->tail = s->completion; s->completion = NULL;
        }
    }
    if (batch->buffer != NULL) {
        (void)solaris_buffer_set_length(batch->buffer, used);
        solaris_buffer_publish(batch->buffer);
    }
    return SOLARIS_OK;
}
static void flush(solaris_http2_client_t *s)
{
    while (!s->closing && s->connected && !s->write_error && s->wire_count < H2_WIRE_REQUESTS) {
        h2_batch_t *batch = next_batch(s);
        int exhausted = 0;
        solaris_status_t rc = batch->buffer == NULL ? stage_batch(s, batch, &exhausted) : SOLARIS_OK;
        if (rc == SOLARIS_OK && batch->buffer == NULL) return;
        if (rc == SOLARIS_OK) {
            solaris_slice_t slice = {batch->buffer, 0u, solaris_buffer_length(batch->buffer)};
            rc = solaris_stream_write(s->wire, &slice, written, batch);
            if (rc == SOLARIS_EAGAIN) return; /* Retry the same bytes and completions. */
        }
        if (rc != SOLARIS_OK) { fail(s, rc); return; }
        batch->session = s;
        ++s->wire_count; solaris_scope_retain(&s->scope);
        solaris_buffer_release(batch->buffer); batch->buffer = NULL;
        if (exhausted) return;
    }
}
static void consume_input(h2_stream_t *c, int deliver)
{
    solaris_http2_client_t *s = c->session;
    h2_input_t *item = c->input;
    c->input = item->next;
    if (c->input == NULL) c->input_tail = NULL;
    if (!s->closing) {
        int rc = deliver && !c->h2_closed ? nghttp2_session_consume(s->h2, c->id, item->length) :
            nghttp2_session_consume_connection(s->h2, item->length);
        if (rc != 0) fail(s, h2_error(rc));
    }
    if (deliver && !c->closing) {
        (void)solaris_buffer_set_length(item->buffer, item->length);
        solaris_buffer_publish(item->buffer); c->stats.bytes_read += item->length;
        c->callbacks.on_data(c->context, &c->stream, item->buffer);
    }
    solaris_buffer_release(item->buffer); solaris_memory_free(item);
}
static void pump(void *context)
{
    solaris_http2_client_t *s = context;
    if (s->report_goaway) {
        s->report_goaway = 0;
        if (s->options.on_goaway != NULL) s->options.on_goaway(s->options.context, s->last_stream_id, s->goaway_error);
        if (s->active == 0u) solaris_http2_client_close(s, SOLARIS_OK);
    }
    h2_stream_t **link = &s->streams;
    while (*link != NULL) {
        h2_stream_t *c = *link;
        if (!c->closing && !c->ready && solaris_executor_now_ns(s->scope.owner) >= c->expires)
            child_close(c, SOLARIS_ETIMEDOUT);
        if (!c->closing && !c->opened && c->headers_sent && (c->ready || (c->flags & SOLARIS_HTTP2_EARLY_OPEN) != 0u)) {
            c->opened = 1;
            c->callbacks.on_open(c->context, &c->stream, SOLARIS_OK);
        }
        if (!c->closing && c->opened && c->aborted && !c->stats.write_shutdown) {
            c->stats.write_shutdown = 1u;
            if (c->write.done != NULL) settle_write(c, SOLARIS_OK);
        }
        if (!c->closing && c->opened && c->reading && c->input != NULL) {
            consume_input(c, 1);
            if (c->input != NULL && c->reading) schedule(s);
        }
        if (!c->closing && c->opened && c->remote_end && c->reading && c->input == NULL && !c->stats.read_eof) {
            c->stats.read_eof = 1u;
            if (c->callbacks.on_eof != NULL) c->callbacks.on_eof(c->context, &c->stream);
        }
        if (!c->closing && c->stats.read_eof && c->stats.write_shutdown) child_close(c, SOLARIS_OK);
        if (c->closing) {
            if (c->report_reset && c->on_reset != NULL) c->on_reset(c->response_context, c->reset_error);
            if (!s->closing && !c->h2_closed) {
                int rc = nghttp2_submit_rst_stream(s->h2, NGHTTP2_FLAG_NONE, c->id, NGHTTP2_CANCEL);
                if (rc != 0) fail(s, h2_error(rc));
            }
            solaris_status_t status = c->status == SOLARIS_OK ? SOLARIS_ECANCELLED : c->status;
            if (!c->opened) { c->opened = 1; c->callbacks.on_open(c->context, &c->stream, status); }
            if (c->write.done != NULL) settle_write(c, status);
            while (c->input != NULL) consume_input(c, 0);
            *link = c->next; solaris_scope_release(&c->scope);
        } else link = &c->next;
    }
    flush(s);
    solaris_scope_release(&s->scope);
}

static void child_cancelled(void *context)
{
    h2_stream_t *c = context;
    if (!c->closing) { c->closing = 1; c->status = SOLARIS_ECANCELLED; }
    if (c->deadline != NULL) solaris_deadline_cancel(c->deadline);
    if (c->accepted) schedule(c->session);
}
static void child_destroyed(void *context)
{
    h2_stream_t *c = context;
    if (c->accepted) {
        solaris_http2_client_t *s = c->session;
        --s->active;
        c->callbacks.on_close(c->context, &c->stream, c->status);
        if (c->on_drained != NULL) c->on_drained(c->response_context);
        if (s->draining && s->active == 0u) solaris_http2_client_close(s, SOLARIS_OK);
        solaris_scope_release(&s->scope);
    }
    if (c->parent != NULL) solaris_scope_release(c->parent);
    solaris_memory_free(c);
}
static void expired(void *context, solaris_status_t status)
{
    h2_stream_t *c = context;
    c->deadline = NULL;
    if (!c->ready && status == SOLARIS_OK) child_close(c, SOLARIS_ETIMEDOUT);
    solaris_scope_release(&c->scope);
}
static solaris_status_t submit_write(h2_stream_t *c, const solaris_slice_t *data, solaris_io_done_fn done, void *context)
{
    solaris_http2_client_t *s = c->session;
    if (c->closing || s->closing || c->h2_closed || c->stats.write_shutdown || !solaris_executor_accepting(c->scope.owner)) return SOLARIS_ECLOSED;
    if (!c->opened) return SOLARIS_EBUSY;
    if (data != NULL && data->length > c->stats.max_message_bytes) return SOLARIS_EMSGSIZE;
    if (c->write.done != NULL) { c->writable = 1; return SOLARIS_EAGAIN; }
    if (c->deferred) {
        int rc = nghttp2_session_resume_data(s->h2, c->id);
        if (rc != 0) return h2_error(rc);
        c->deferred = 0;
    }
    c->write = (h2_write_t){.done = done, .context = context};
    if (data != NULL) { c->write.slice = *data; solaris_buffer_retain(data->buffer); }
    c->stats.pending_bytes = c->write.slice.length; c->stats.pending_requests = 1u;
    schedule(s); return SOLARIS_OK;
}
static solaris_status_t write_stream(void *state, const solaris_slice_t *data, solaris_io_done_fn done, void *context)
{ return submit_write(state, data, done, context); }
static solaris_status_t shutdown_stream(void *state, solaris_io_done_fn done, void *context)
{ return submit_write(state, NULL, done, context); }
static solaris_status_t set_reading(void *state, int enabled)
{
    h2_stream_t *c = state;
    if (c->closing || (enabled && c->stats.read_eof)) return SOLARIS_ECLOSED;
    c->reading = enabled; schedule(c->session); return SOLARIS_OK;
}
static solaris_status_t close_stream(void *state) { child_close(state, SOLARIS_OK); return SOLARIS_OK; }
static solaris_status_t snapshot(void *state, solaris_io_snapshot_t *out)
{ *out = ((h2_stream_t *)state)->stats; return SOLARIS_OK; }
static const solaris_stream_ops_t stream_ops = {write_stream, shutdown_stream, set_reading, close_stream, snapshot, NULL};

solaris_status_t solaris_http2_request_open(solaris_http2_client_t *s, const solaris_dialer_options_t *options,
    const solaris_http2_request_t *request, const solaris_stream_callbacks_t *callbacks, void *context, solaris_stream_t **out)
{
    if (out == NULL) return SOLARIS_EINVAL;
    *out = NULL;
    if (s == NULL || request == NULL || callbacks == NULL || !callbacks->on_open || !callbacks->on_data ||
        !callbacks->on_close || (request->flags & ~(uint32_t)(SOLARIS_HTTP2_EARLY_OPEN | SOLARIS_HTTP2_REQUEST_BODY)) != 0u) return SOLARIS_EINVAL;
    if (!solaris_executor_is_owner(s->scope.owner)) return SOLARIS_ETHREAD;
    if (s->closing || s->draining || !solaris_executor_accepting(s->scope.owner)) return SOLARIS_ECLOSED;
    if (s->active >= s->options.max_streams) return SOLARIS_EBUSY;
    solaris_dialer_options_t limits;
    solaris_status_t rc = solaris_dialer_options_normalize(options == NULL ? &s->options.dialer : options, &limits);
    if (rc != SOLARIS_OK) return rc;
    solaris_scope_t *parent = limits.parent_scope;
    if (parent != NULL && parent->owner != s->scope.owner) return SOLARIS_ETHREAD;
    if (parent != NULL && (parent->cancelled || parent->finishing)) return SOLARIS_ECLOSED;
    nghttp2_nv fields[SOLARIS_HTTP2_HEADER_COUNT];
    rc = solaris_http2_profile_headers(s->options.profile, s->options.header_block, request, fields);
    if (rc != SOLARIS_OK) return rc;
    uint64_t now = solaris_executor_now_ns(s->scope.owner), duration = limits.open_timeout_ms * UINT64_C(1000000);
    if (duration > UINT64_MAX - now) return SOLARIS_EOVERFLOW;
    h2_stream_t *c = solaris_memory_allocate(solaris_executor_budget(s->scope.owner), sizeof(*c));
    if (c == NULL) return SOLARIS_ENOMEM;
    memset(c, 0, sizeof(*c)); c->session = s; c->expires = now + duration;
    c->callbacks = *callbacks; c->context = context; c->reading = 1; c->flags = request->flags;
    c->on_header = request->on_header; c->on_headers = request->on_headers;
    c->on_reset = request->on_reset; c->on_drained = request->on_drained; c->response_context = request->context;
    c->stats.max_message_bytes = limits.pending_byte_limit;
    c->stats.write_shutdown = (request->flags & SOLARIS_HTTP2_REQUEST_BODY) == 0u;
    c->stream = (solaris_stream_t){&stream_ops, c, s->scope.owner};
    rc = solaris_scope_init(&c->scope, s->scope.owner, child_cancelled, child_destroyed, c);
    if (rc != SOLARIS_OK) { solaris_memory_free(c); return rc; }
    if (parent != NULL) { c->parent = parent; solaris_scope_retain(parent); }
    rc = solaris_deadline_start(c->scope.owner, limits.open_timeout_ms, expired, c, &c->deadline);
    if (rc != SOLARIS_OK) { child_close(c, rc); return rc; }
    solaris_scope_retain(&c->scope);
    nghttp2_data_provider2 provider = {.read_callback = provide_data};
    c->id = nghttp2_submit_request2(s->h2, NULL, fields, request->header_count,
        c->stats.write_shutdown ? NULL : &provider, NULL);
    if (c->id < 0) {
        if (c->id == NGHTTP2_ERR_STREAM_ID_NOT_AVAILABLE) solaris_http2_client_retire(s);
        rc = h2_error(c->id); child_close(c, rc); return rc;
    }
    solaris_scope_retain(&s->scope); ++s->active;
    solaris_scope_retain(&c->scope); /* list membership */
    h2_stream_t **link = &s->streams;
    while (*link != NULL) link = &(*link)->next;
    *link = c;
    c->accepted = 1; *out = &c->stream; schedule(s); return SOLARIS_OK;
}

/* Go x/net/http2 ReadIdleTimeout: PING after a quiet period, fail on a
 * missing ACK. Any received frame or byte restarts the quiet period. */
static void keepalive_arm(solaris_http2_client_t *s, uint64_t delay_ms);
static void keepalive_fired(void *context, solaris_status_t status)
{
    solaris_http2_client_t *s = context;
    s->keepalive = NULL;
    if (status == SOLARIS_OK && !s->closing) {
        uint64_t now = solaris_executor_now_ns(s->scope.owner), quiet = s->options.keepalive_ms * UINT64_C(1000000);
        if (s->ping) {
            if (now - s->ping_ns >= s->options.ping_timeout_ms * UINT64_C(1000000)) fail(s, SOLARIS_ETIMEDOUT);
            else keepalive_arm(s, (s->options.ping_timeout_ms * UINT64_C(1000000) - (now - s->ping_ns)) / UINT64_C(1000000) + 1u);
        } else if (now - s->received_ns < quiet) {
            keepalive_arm(s, (quiet - (now - s->received_ns)) / UINT64_C(1000000) + 1u);
        } else {
            int rc = nghttp2_submit_ping(s->h2, NGHTTP2_FLAG_NONE, NULL);
            if (rc != 0) fail(s, h2_error(rc));
            else { s->ping = 1; s->ping_ns = now; schedule(s); keepalive_arm(s, s->options.ping_timeout_ms); }
        }
    }
    solaris_scope_release(&s->scope);
}
static void keepalive_arm(solaris_http2_client_t *s, uint64_t delay_ms)
{
    if (s->closing || s->keepalive != NULL || s->options.keepalive_ms == 0u) return;
    solaris_scope_retain(&s->scope);
    solaris_status_t rc = solaris_deadline_start(s->scope.owner, delay_ms, keepalive_fired, s, &s->keepalive);
    if (rc != SOLARIS_OK) { solaris_scope_release(&s->scope); fail(s, rc); }
}
static void wire_opened(void *context, solaris_stream_t *stream, solaris_status_t status)
{
    solaris_http2_client_t *s = context;
    if (s->closing) return;
    if (status == SOLARIS_OK && s->options.check_carrier != NULL)
        status = s->options.check_carrier(s->options.context, stream);
    if (status != SOLARIS_OK) fail(s, status);
    else {
        s->connected = 1; s->received_ns = solaris_executor_now_ns(s->scope.owner);
        keepalive_arm(s, s->options.keepalive_ms); schedule(s);
    }
}
static void wire_data(void *context, solaris_stream_t *stream, const solaris_buffer_t *buffer)
{
    (void)stream;
    solaris_http2_client_t *s = context;
    if (s->closing) return;
    s->received_ns = solaris_executor_now_ns(s->scope.owner);
    size_t length = solaris_buffer_length(buffer);
    nghttp2_ssize used = nghttp2_session_mem_recv2(s->h2, solaris_buffer_data(buffer), length);
    if (used < 0 || (size_t)used != length) fail(s, used == NGHTTP2_ERR_NOMEM ? SOLARIS_ENOMEM : SOLARIS_EIO);
    if (!s->closing) schedule(s);
}
static void wire_eof(void *context, solaris_stream_t *stream) { (void)stream; fail(context, SOLARIS_EIO); }
static void wire_writable(void *context, solaris_stream_t *stream)
{ (void)stream; solaris_http2_client_t *s = context; if (!s->closing) schedule(s); }
static void wire_closed(void *context, solaris_stream_t *stream, solaris_status_t status)
{
    (void)stream;
    solaris_http2_client_t *s = context; s->wire = NULL;
    fail(s, status == SOLARIS_OK ? SOLARIS_EIO : status);
    solaris_scope_release(&s->scope);
}
static const solaris_stream_callbacks_t wire_callbacks = {wire_opened, wire_data, wire_eof, wire_writable, wire_closed};

static void cancelled(void *context)
{
    solaris_http2_client_t *s = context;
    s->closing = 1;
    solaris_status_t status = s->status == SOLARIS_OK ? SOLARIS_ECANCELLED : s->status;
    if (s->keepalive != NULL) solaris_deadline_cancel(s->keepalive);
    if (s->wire != NULL) (void)solaris_stream_close(s->wire);
    for (h2_stream_t *c = s->streams; c != NULL; c = c->next) child_close(c, status);
    if (s->wire_count < H2_WIRE_REQUESTS) {
        h2_batch_t *batch = next_batch(s);
        solaris_buffer_release(batch->buffer); batch->buffer = NULL;
        settle_batch(batch->head); batch->head = batch->tail = NULL;
    }
    if (s->completion != NULL) { solaris_scope_release(&s->completion->scope); s->completion = NULL; }
    if (s->accepted && s->options.on_closing != NULL) s->options.on_closing(s->options.context, s->status);
}
static void destroyed(void *context)
{
    solaris_http2_client_t *s = context;
    assert(s->streams == NULL && s->wire == NULL && s->completion == NULL && s->active == 0u && s->wire_count == 0u);
    nghttp2_session_del(s->h2);
    if (s->accepted && s->options.on_close != NULL) s->options.on_close(s->options.context);
    if (s->parent != NULL) solaris_scope_release(s->parent);
    solaris_memory_free(s);
}
solaris_status_t solaris_http2_client_open(solaris_executor_t *owner, const solaris_http2_client_options_t *options,
    solaris_http2_client_t **out)
{
    if (out == NULL) return SOLARIS_EINVAL;
    *out = NULL;
    if (owner == NULL || options == NULL || options->profile > SOLARIS_HTTP2_CHROME_159 || options->max_streams > 1024u ||
        (options->header_block != 0u && (options->header_block < SOLARIS_HTTP2_HEADER_BLOCK ||
         options->header_block > SOLARIS_HTTP2_HEADER_BLOCK_MAX)) ||
        options->keepalive_ms > UINT64_MAX / UINT64_C(1000000) || options->ping_timeout_ms > UINT64_MAX / UINT64_C(1000000))
        return SOLARIS_EINVAL;
    if (!solaris_executor_is_owner(owner)) return SOLARIS_ETHREAD;
    solaris_scope_t *parent = options->dialer.parent_scope;
    if (parent != NULL && parent->owner != owner) return SOLARIS_ETHREAD;
    if (parent != NULL && (parent->cancelled || parent->finishing)) return SOLARIS_ECLOSED;
    solaris_http2_client_t *s = solaris_memory_allocate(solaris_executor_budget(owner), sizeof(*s));
    if (s == NULL) return SOLARIS_ENOMEM;
    memset(s, 0, sizeof(*s)); s->options = *options; s->status = SOLARIS_ECANCELLED;
    if (s->options.max_streams == 0u) s->options.max_streams = 100u;
    if (s->options.header_block == 0u) s->options.header_block = SOLARIS_HTTP2_HEADER_BLOCK;
    if (s->options.ping_timeout_ms == 0u) s->options.ping_timeout_ms = 15000u;
    s->pump = (solaris_deferred_t){.run = pump, .context = s};
    solaris_status_t rc = solaris_scope_init(&s->scope, owner, cancelled, destroyed, s);
    if (rc != SOLARIS_OK) { solaris_memory_free(s); return rc; }
    if (parent != NULL) { s->parent = parent; solaris_scope_retain(parent); }
    rc = codec_init(s);
    if (rc != SOLARIS_OK) { fail(s, rc); return rc; }
    solaris_dialer_options_t dialer = options->dialer;
    dialer.parent_scope = &s->scope; dialer.read_chunk_size = H2_RX_BLOCK;
    dialer.pending_byte_limit = H2_WIRE_REQUESTS * H2_WIRE_BATCH; dialer.pending_request_limit = H2_WIRE_REQUESTS;
    rc = solaris_carrier_open(&options->carrier, owner, &dialer, &options->peer, &wire_callbacks, s, &s->wire);
    if (rc != SOLARIS_OK) { fail(s, rc); return rc; }
    solaris_scope_retain(&s->scope);
    s->accepted = 1; *out = s; return SOLARIS_OK;
}
