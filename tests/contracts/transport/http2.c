#include "solaris_builtin_modules.h"
#include "support/runtime/event.h"
#include "support/runtime/files.h"
#include "transport/http2/profile.h"
#if SOLARIS_HAS_TLS
#include "transport/tls/tls.h"
#endif
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define CHECK(x) do { if (!(x)) { fprintf(stderr, "%s:%d: %s\n", __FILE__, __LINE__, #x); abort(); } } while (0)
#define POST_SIZE 48000u
#define GET_SIZE 73728u

typedef struct fixture fixture_t;
typedef struct exchange {
    fixture_t *test;
    solaris_stream_t *stream;
    size_t id, received;
    unsigned final, informational, trailer, eof, reset;
    solaris_deferred_t upload;
    int opened, wrote, shutdown;
} exchange_t;
struct fixture {
    solaris_executor_t *owner;
    solaris_budget_t *budget;
    solaris_test_event_t done;
    solaris_address_t peer;
    solaris_http2_client_t *client;
#if SOLARIS_HAS_TLS
    solaris_tls_context_t *trust;
#endif
    exchange_t exchanges[4];
    size_t completed;
    uint32_t profile;
    int goaway;
};

static const solaris_http2_header_t get[] = {{":path", "/download", 0}, {":method", "GET", 0},
    {":scheme", "http", 0}, {":authority", "localhost", 0}, {"x-sample", "test", 1}};
static const solaris_http2_header_t post[] = {{":path", "/upload", 0}, {":method", "POST", 0},
    {":scheme", "http", 0}, {":authority", "localhost", 0}, {"x-sample", "test", 1}};
static void shutdown_done(void *context, solaris_status_t status)
{
    exchange_t *x = context;
    CHECK(status == SOLARIS_OK && x->wrote && !x->shutdown); x->shutdown = 1;
}
static void write_done(void *context, solaris_status_t status)
{
    exchange_t *x = context;
    CHECK(status == SOLARIS_OK && !x->wrote); x->wrote = 1;
}
static void writable(void *context, solaris_stream_t *stream)
{
    exchange_t *x = context;
    CHECK(x->id == 1u && x->wrote);
    CHECK(solaris_stream_shutdown_write(stream, shutdown_done, x) == SOLARIS_OK);
}
static void send_upload(void *context)
{
    exchange_t *x = context;
    if (!x->opened || x->stream == NULL) return;
    CHECK(x->final == 0u); /* POST body begins before its final response */
    solaris_buffer_t *buffer = NULL;
    CHECK(solaris_buffer_allocate(x->test->budget, POST_SIZE, &buffer) == SOLARIS_OK);
    memset(solaris_buffer_mutable_data(buffer), 'P', POST_SIZE);
    CHECK(solaris_buffer_set_length(buffer, POST_SIZE) == SOLARIS_OK);
    solaris_slice_t slice = {buffer, 0u, POST_SIZE};
    CHECK(solaris_stream_write(x->stream, &slice, write_done, x) == SOLARIS_OK);
    CHECK(solaris_stream_write(x->stream, &slice, write_done, x) == SOLARIS_EAGAIN);
    solaris_buffer_release(buffer);
}
static void queue_upload(exchange_t *x)
{
    if (x->opened && x->informational != 0u && !x->upload.queued)
        CHECK(solaris_executor_defer(x->test->owner, &x->upload) == SOLARIS_OK);
}
static void opened(void *context, solaris_stream_t *stream, solaris_status_t status)
{
    exchange_t *x = context;
    if (x->id >= 2u) { CHECK(status == SOLARIS_EIO); return; }
    CHECK(status == SOLARIS_OK && x->stream == stream);
    x->opened = 1;
    if (x->id == 0u) CHECK(x->final == 200u && solaris_stream_set_reading(stream, 0) == SOLARIS_OK);
    else { CHECK(x->final == 0u); queue_upload(x); }
}
static void data(void *context, solaris_stream_t *stream, const solaris_buffer_t *buffer)
{
    exchange_t *x = context;
    CHECK(x->id <= 1u && x->stream == stream && !x->eof);
    if (x->id == 0u) CHECK(x->test->exchanges[1].eof); /* A pause does not starve B. */
    size_t size = solaris_buffer_length(buffer);
    const uint8_t *bytes = solaris_buffer_data(buffer);
    const unsigned char expected = x->id == 0u ? 'G' : 'B';
    for (size_t i = 0u; i < size; ++i) CHECK(bytes[i] == expected);
    x->received += size;
}
static void eof(void *context, solaris_stream_t *stream)
{
    exchange_t *x = context;
    CHECK(x->id <= 1u && x->stream == stream && !x->eof);
    if (x->id == 0u) CHECK(x->received == GET_SIZE && x->final == 200u);
    else {
        CHECK(x->received == 37u && x->wrote && x->shutdown && x->informational == 103u && x->final == 201u && x->trailer == 1u);
        CHECK(x->test->exchanges[0].received == 0u);
        CHECK(solaris_stream_set_reading(x->test->exchanges[0].stream, 1) == SOLARIS_OK);
    }
    x->eof = 1u;
}
static void closed(void *context, solaris_stream_t *stream, solaris_status_t status)
{
    exchange_t *x = context;
    CHECK(x->stream == stream);
    if (x->id >= 2u) {
        CHECK(status == SOLARIS_EIO && x->received == 0u && x->final == 0u && !x->eof);
        CHECK((x->id == 2u && x->reset == 8u) || (x->id == 3u && x->reset == 0u && x->test->goaway));
    } else CHECK(status == SOLARIS_OK && x->eof);
    x->stream = NULL; ++x->test->completed;
}
static const solaris_stream_callbacks_t callbacks = {opened, data, eof, writable, closed};

static solaris_status_t response_header(void *context, const uint8_t *name, size_t name_length,
    const uint8_t *value, size_t value_length)
{
    exchange_t *x = context;
    if (name_length == 7u && memcmp(name, "x-final", 7u) == 0) {
        CHECK(x->id == 1u && value_length == 3u && memcmp(value, "yes", 3u) == 0);
        ++x->trailer;
    }
    return SOLARIS_OK;
}
static solaris_status_t response_block(void *context, uint32_t kind, unsigned code, int end)
{
    exchange_t *x = context;
    CHECK(x->id <= 1u);
    if (kind == SOLARIS_HTTP2_INFORMATIONAL) { CHECK(x->id == 1u && code == 103u && !end); x->informational = code; queue_upload(x); }
    else if (kind == SOLARIS_HTTP2_FINAL) { CHECK(!end); x->final = code; }
    else CHECK(kind == SOLARIS_HTTP2_TRAILERS && x->id == 1u && code == 0u && end);
    return SOLARIS_OK;
}
static void reset(void *context, uint32_t error)
{
    exchange_t *x = context;
    CHECK(x->id == 2u && x->reset == 0u); x->reset = error;
}
static void peer_goaway(void *context, int32_t last, uint32_t error)
{
    fixture_t *f = context;
    CHECK(!f->goaway && last == 3 && error == 0u); f->goaway = 1;
    const solaris_http2_request_t request = {.headers = get, .header_count = sizeof(get) / sizeof(*get)};
    solaris_stream_t *rejected = NULL;
    CHECK(solaris_http2_request_open(f->client, NULL, &request, &callbacks, NULL, &rejected) == SOLARIS_ECLOSED && !rejected);
}
static void client_closed(void *context)
{
    fixture_t *f = context;
    CHECK(f->completed == 4u && f->goaway); f->client = NULL;
    solaris_test_event_signal(&f->done);
}
#if SOLARIS_HAS_TLS
static solaris_status_t open_tls(void *context, solaris_executor_t *owner, const solaris_dialer_options_t *options,
    const solaris_address_t *peer, const solaris_stream_callbacks_t *cb, void *data_context, solaris_stream_t **out)
{
    fixture_t *f = context;
    return solaris_tls_open_ex(owner, f->trust, "localhost", SOLARIS_TLS_1_2, NULL, NULL, options, peer, cb, data_context, out);
}
static solaris_status_t check_tls(void *context, solaris_stream_t *wire)
{
    (void)context;
    uint8_t alpn[2]; size_t length = 0u;
    CHECK(solaris_tls_selected_alpn(wire, alpn, sizeof(alpn), &length) == SOLARIS_OK && length == 2u && !memcmp(alpn, "h2", 2u));
    return SOLARIS_OK;
}
#endif
static void run(void *context, solaris_status_t status)
{
    fixture_t *f = context;
    CHECK(status == SOLARIS_OK);
    solaris_http2_client_options_t options = {.peer = f->peer, .profile = f->profile, .max_streams = 4u,
        .on_goaway = peer_goaway, .on_close = client_closed, .context = f};
    solaris_dialer_options_init(&options.dialer);
    options.dialer.open_timeout_ms = 5000u; options.dialer.pending_byte_limit = 65536u;
#if SOLARIS_HAS_TLS
    if (f->trust != NULL) { options.carrier = (solaris_stream_factory_t){f, open_tls}; options.check_carrier = check_tls; }
#endif
    CHECK(solaris_http2_client_open(f->owner, &options, &f->client) == SOLARIS_OK);
    for (size_t i = 0u; i < sizeof(f->exchanges) / sizeof(*f->exchanges); ++i) {
        exchange_t *x = &f->exchanges[i]; x->test = f; x->id = i;
        x->upload = (solaris_deferred_t){.run = send_upload, .context = x};
        solaris_http2_header_t fields[sizeof(get) / sizeof(*get)];
        for (size_t j = 0u; j < sizeof(fields) / sizeof(*fields); ++j) fields[j] = i == 1u ? post[j] : get[j];
        if (f->profile == SOLARIS_HTTP2_CHROME_159) fields[2].value = "https";
        solaris_http2_request_t request = {.headers = fields, .header_count = sizeof(fields) / sizeof(*fields),
            .flags = i == 1u ? SOLARIS_HTTP2_REQUEST_BODY | SOLARIS_HTTP2_EARLY_OPEN : 0u,
            .on_header = response_header, .on_headers = response_block, .on_reset = reset, .context = x};
        CHECK(solaris_http2_request_open(f->client, NULL, &request, &callbacks, x, &x->stream) == SOLARIS_OK);
        /* The request no longer refers to this caller-owned array. */
        memset(fields, 0, sizeof(fields));
    }
    const solaris_http2_request_t request = {.headers = get, .header_count = sizeof(get) / sizeof(*get)};
    solaris_stream_t *rejected = NULL;
    CHECK(solaris_http2_request_open(f->client, NULL, &request, &callbacks, NULL, &rejected) == SOLARIS_EBUSY && !rejected);
}
static void chrome_order(void)
{
    const solaris_http2_request_t request = {.headers = get, .header_count = sizeof(get) / sizeof(*get)};
    nghttp2_nv fields[SOLARIS_HTTP2_HEADER_COUNT];
    const char *const expected[] = {":method", ":authority", ":scheme", ":path", "x-sample"};
    CHECK(solaris_http2_profile_headers(SOLARIS_HTTP2_CHROME_159, SOLARIS_HTTP2_HEADER_BLOCK, &request, fields) == SOLARIS_OK);
    for (size_t i = 0u; i < sizeof(expected) / sizeof(*expected); ++i) CHECK(!strcmp((const char *)fields[i].name, expected[i]));
    CHECK(fields[4].flags == NGHTTP2_NV_FLAG_NO_INDEX);
    CHECK(solaris_http2_profile_headers(SOLARIS_HTTP2_DEFAULT, SOLARIS_HTTP2_HEADER_BLOCK, &request, fields) == SOLARIS_OK);
    CHECK(!strcmp((const char *)fields[0].name, ":path"));
}
/* Keepalive and RFC 9113 8.1: a PING after idle is answered once; the
 * second is not and fails the connection. A NO_ERROR reset after a complete
 * response ends the request without error and settles its pending body. */
typedef struct keepalive {
    solaris_executor_t *owner;
    solaris_budget_t *budget;
    solaris_test_event_t done;
    solaris_address_t peer;
    solaris_http2_client_t *client;
    solaris_stream_t *stream;
    int wrote, eof, closed;
} keepalive_t;
static void ka_written(void *context, solaris_status_t status)
{ keepalive_t *k = context; CHECK(status == SOLARIS_OK && !k->wrote); k->wrote = 1; }
static void ka_opened(void *context, solaris_stream_t *stream, solaris_status_t status)
{
    keepalive_t *k = context;
    CHECK(status == SOLARIS_OK && stream == k->stream);
    solaris_buffer_t *buffer = NULL;
    CHECK(solaris_buffer_allocate(k->budget, 32768u, &buffer) == SOLARIS_OK);
    memset(solaris_buffer_mutable_data(buffer), 'P', 32768u);
    CHECK(solaris_buffer_set_length(buffer, 32768u) == SOLARIS_OK);
    solaris_slice_t slice = {buffer, 0u, 32768u};
    CHECK(solaris_stream_write(stream, &slice, ka_written, k) == SOLARIS_OK);
    solaris_buffer_release(buffer);
}
static void ka_data(void *context, solaris_stream_t *stream, const solaris_buffer_t *buffer)
{ (void)context; (void)stream; (void)buffer; CHECK(0); }
static void ka_eof(void *context, solaris_stream_t *stream)
{ keepalive_t *k = context; CHECK(stream == k->stream && !k->eof); k->eof = 1; }
static void ka_closed(void *context, solaris_stream_t *stream, solaris_status_t status)
{
    keepalive_t *k = context;
    CHECK(stream == k->stream && status == SOLARIS_OK && k->eof && k->wrote);
    k->stream = NULL; k->closed = 1;
}
static const solaris_stream_callbacks_t ka_callbacks = {ka_opened, ka_data, ka_eof, NULL, ka_closed};
static void ka_closing(void *context, solaris_status_t status)
{ keepalive_t *k = context; CHECK(status == SOLARIS_ETIMEDOUT && k->closed); }
static void ka_client_closed(void *context)
{ keepalive_t *k = context; k->client = NULL; solaris_test_event_signal(&k->done); }
static void ka_run(void *context, solaris_status_t status)
{
    keepalive_t *k = context;
    CHECK(status == SOLARIS_OK);
    solaris_http2_client_options_t options = {.peer = k->peer, .max_streams = 4u, .keepalive_ms = 300u,
        .ping_timeout_ms = 400u, .on_closing = ka_closing, .on_close = ka_client_closed, .context = k};
    solaris_dialer_options_init(&options.dialer);
    options.dialer.open_timeout_ms = 5000u; options.dialer.pending_byte_limit = 65536u;
    CHECK(solaris_http2_client_open(k->owner, &options, &k->client) == SOLARIS_OK);
    solaris_http2_request_t request = {.headers = post, .header_count = sizeof(post) / sizeof(*post),
        .flags = SOLARIS_HTTP2_REQUEST_BODY | SOLARIS_HTTP2_EARLY_OPEN};
    CHECK(solaris_http2_request_open(k->client, NULL, &request, &ka_callbacks, k, &k->stream) == SOLARIS_OK);
}
static int keepalive(solaris_address_t peer)
{
    keepalive_t k = {.peer = peer};
    CHECK(solaris_test_event_init(&k.done, 0u) == 0);
    CHECK(solaris_budget_create(8u * 1024u * 1024u, NULL, &k.budget) == SOLARIS_OK);
    const solaris_executor_options_t options = {.id = 1u, .queue_capacity = 32u, .resource_limit = 64u, .budget = k.budget};
    CHECK(solaris_executor_create(&options, &k.owner) == SOLARIS_OK && solaris_executor_activate(k.owner, 1u) == SOLARIS_OK);
    CHECK(solaris_executor_post(k.owner, ka_run, &k) == SOLARIS_OK);
    solaris_test_event_wait(&k.done);
    CHECK(solaris_executor_quiesce(k.owner) == SOLARIS_OK && solaris_executor_destroy(k.owner) == SOLARIS_OK);
    CHECK(solaris_budget_used(k.budget) == 0u); solaris_budget_release(k.budget);
    solaris_test_event_destroy(&k.done);
    return 0;
}
/* Hold and reverse carrier completions so this checks the submission and
 * completion boundaries, not how TCP happened to packetize the wire bytes. */
#define BATCH_BODY 130000u

typedef struct batch_test batch_test_t;
typedef struct batch_request {
    batch_test_t *test;
    solaris_stream_t *stream;
    size_t id, received;
    int wrote, shutdown;
} batch_request_t;
typedef struct batch_wire_write {
    solaris_slice_t slice;
    solaris_io_done_fn done;
    void *context;
} batch_wire_write_t;
struct batch_test {
    solaris_executor_t *owner;
    solaris_budget_t *budget;
    solaris_test_event_t done;
    solaris_http2_client_t *client;
    solaris_stream_t wire;
    solaris_stream_callbacks_t callbacks;
    void *context;
    solaris_deferred_t advance, open, close;
    batch_request_t requests[3];
    batch_wire_write_t writes[12];
    uint8_t rejected[1024];
    size_t rejected_length, count, pending, opened, completed, closed;
    int phase, goaway, fail_wire, cancel;
};
static solaris_status_t batch_wire_write(void *context, const solaris_slice_t *slice, solaris_io_done_fn done, void *data)
{
    batch_test_t *t = context;
    CHECK(t->pending < 4u && t->count < sizeof(t->writes) / sizeof(*t->writes));
    CHECK(slice->offset == 0u && slice->length <= 65536u);
    const uint8_t *bytes = solaris_buffer_data(slice->buffer);
    if (t->count == 1u) {
        if (t->phase == 0) {
            CHECK(t->rejected_length == 0u && slice->length <= sizeof(t->rejected));
            memcpy(t->rejected, bytes, slice->length); t->rejected_length = slice->length;
            return SOLARIS_EAGAIN;
        }
        CHECK(slice->length == t->rejected_length && !memcmp(bytes, t->rejected, slice->length));
    }
    if (t->cancel && t->count == 5u) return SOLARIS_EAGAIN;
    t->writes[t->count++] = (batch_wire_write_t){*slice, done, data};
    ++t->pending; solaris_buffer_retain(slice->buffer);
    if (!t->advance.queued) CHECK(solaris_executor_defer(t->owner, &t->advance) == SOLARIS_OK);
    return SOLARIS_OK;
}
static void batch_complete(batch_test_t *t, size_t i, solaris_status_t status)
{
    batch_wire_write_t w = t->writes[i];
    CHECK(w.done != NULL && t->pending != 0u);
    t->writes[i].done = NULL; --t->pending;
    w.done(w.context, status);
    solaris_buffer_release(w.slice.buffer);
}
static void batch_feed(batch_test_t *t, const uint8_t *bytes, size_t length)
{
    solaris_buffer_t *buffer = NULL;
    CHECK(solaris_buffer_copy(t->budget, bytes, length, &buffer) == SOLARIS_OK);
    t->callbacks.on_data(t->context, &t->wire, buffer);
    solaris_buffer_release(buffer);
}
static void batch_wire_opened(void *context)
{
    batch_test_t *t = context;
    const uint8_t settings[] = {
        0, 0, 6, NGHTTP2_SETTINGS, 0, 0, 0, 0, 0, 0, 4, 0, 4, 0, 0,
        0, 0, 4, NGHTTP2_WINDOW_UPDATE, 0, 0, 0, 0, 0, 0, 4, 0, 0
    };
    t->callbacks.on_open(t->context, &t->wire, SOLARIS_OK);
    batch_feed(t, settings, sizeof(settings));
}
static void batch_wire_closed(void *context)
{
    batch_test_t *t = context;
    if (t->cancel)
        for (size_t i = t->count; i != 0u; --i)
            if (t->writes[i - 1u].done != NULL) batch_complete(t, i - 1u, SOLARIS_ECANCELLED);
    CHECK(t->pending == 0u);
    t->callbacks.on_close(t->context, &t->wire, SOLARIS_OK);
}
static solaris_status_t batch_wire_close(void *context)
{
    batch_test_t *t = context;
    return solaris_executor_defer(t->owner, &t->close);
}
static const solaris_stream_ops_t batch_wire_ops = {.write = batch_wire_write, .close = batch_wire_close};
static solaris_status_t batch_carrier(void *context, solaris_executor_t *owner, const solaris_dialer_options_t *options,
    const solaris_address_t *peer, const solaris_stream_callbacks_t *cb, void *data, solaris_stream_t **out)
{
    (void)peer;
    batch_test_t *t = context;
    CHECK(options->pending_byte_limit == 256u * 1024u && options->pending_request_limit == 4u);
    t->wire = (solaris_stream_t){&batch_wire_ops, t, owner}; t->callbacks = *cb; t->context = data;
    CHECK(solaris_executor_defer(owner, &t->open) == SOLARIS_OK);
    *out = &t->wire;
    return SOLARIS_OK;
}
static void batch_shutdown(void *context, solaris_status_t status)
{
    batch_request_t *r = context;
    CHECK(r->wrote && !r->shutdown && status == (r->test->fail_wire ? SOLARIS_EIO : SOLARIS_OK));
    r->shutdown = 1;
}
static void batch_body_done(void *context, solaris_status_t status)
{
    batch_request_t *r = context;
    CHECK(!r->wrote && r->test->completed++ == r->id);
    r->wrote = 1;
    if (r->test->cancel) CHECK(status == SOLARIS_ECANCELLED);
    else if (r->id == 2u && r->test->fail_wire) CHECK(status == SOLARIS_EIO);
    else {
        CHECK(status == SOLARIS_OK);
        CHECK(solaris_stream_shutdown_write(r->stream, batch_shutdown, r) == SOLARIS_OK);
    }
}
static void batch_send(batch_request_t *r, size_t size)
{
    solaris_buffer_t *buffer = NULL;
    CHECK(solaris_buffer_allocate(r->test->budget, size, &buffer) == SOLARIS_OK);
    memset(solaris_buffer_mutable_data(buffer), (int)('a' + r->id), size);
    CHECK(solaris_buffer_set_length(buffer, size) == SOLARIS_OK);
    solaris_slice_t slice = {buffer, 0u, size};
    CHECK(solaris_stream_write(r->stream, &slice, batch_body_done, r) == SOLARIS_OK);
    solaris_buffer_release(buffer);
}
static void batch_send_small(batch_test_t *t)
{
    if (t->opened == 3u && t->phase >= 2)
        for (size_t i = 0u; i < 2u; ++i) batch_send(&t->requests[i], 5u);
}
static void batch_opened(void *context, solaris_stream_t *stream, solaris_status_t status)
{
    batch_request_t *r = context;
    CHECK(status == SOLARIS_OK && r->stream == stream);
    ++r->test->opened; batch_send_small(r->test);
}
static void batch_closed(void *context, solaris_stream_t *stream, solaris_status_t status)
{
    batch_request_t *r = context;
    CHECK(r->stream == stream && r->wrote && r->shutdown == (!r->test->cancel && !(r->test->fail_wire && r->id == 2u)));
    CHECK(status == (r->test->cancel ? SOLARIS_ECANCELLED : r->test->fail_wire ? SOLARIS_EIO : SOLARIS_OK));
    r->stream = NULL; ++r->test->closed;
}
static const solaris_stream_callbacks_t batch_callbacks = {batch_opened, ka_data, NULL, NULL, batch_closed};
static void batch_goaway(void *context, int32_t last, uint32_t error)
{
    batch_test_t *t = context;
    CHECK(!t->goaway && !t->closed && last == 5 && error == 0u); t->goaway = 1;
    const solaris_http2_request_t request = {.headers = get, .header_count = sizeof(get) / sizeof(*get)};
    solaris_stream_t *rejected = NULL;
    CHECK(solaris_http2_request_open(t->client, NULL, &request, &batch_callbacks, NULL, &rejected) == SOLARIS_ECLOSED && !rejected);
}
static void batch_client_closed(void *context)
{
    batch_test_t *t = context;
    CHECK(t->completed == 3u && t->closed == 3u && t->pending == 0u && t->goaway == (!t->fail_wire && !t->cancel));
    solaris_test_event_signal(&t->done);
}
static void batch_data_frames(batch_test_t *t, size_t i, size_t frames)
{
    solaris_slice_t slice = t->writes[i].slice;
    const uint8_t *p = solaris_buffer_data(slice.buffer);
    while (slice.length != 0u) {
        CHECK(frames-- != 0u && slice.length >= 9u && p[3] == NGHTTP2_DATA && p[4] == 0u);
        size_t n = (size_t)p[0] << 16 | (size_t)p[1] << 8 | p[2];
        CHECK(n != 0u && n <= slice.length - 9u && p[8] >= 1u && p[8] <= 5u && (p[8] & 1u));
        batch_request_t *r = &t->requests[p[8] / 2u];
        for (size_t b = 0u; b < n; ++b) CHECK(p[9u + b] == (uint8_t)('a' + r->id));
        r->received += n;
        p += 9u + n; slice.length -= 9u + n;
    }
    CHECK(frames == 0u);
}
static void batch_advance(void *context)
{
    batch_test_t *t = context;
    switch (t->phase++) {
    case 0: {
        CHECK(t->count == 1u && t->rejected_length != 0u && t->writes[0].slice.length == 70u);
        const uint8_t *preface = solaris_buffer_data(t->writes[0].slice.buffer);
        CHECK(!memcmp(preface, "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n", 24u));
        CHECK(preface[27] == NGHTTP2_SETTINGS && preface[60] == NGHTTP2_WINDOW_UPDATE);
        t->callbacks.on_writable(t->context, &t->wire);
        break;
    }
    case 1: {
        CHECK(t->count == 2u && t->pending == 2u);
        solaris_slice_t slice = t->writes[1].slice;
        const uint8_t *p = solaris_buffer_data(slice.buffer);
        CHECK(p[3] == NGHTTP2_SETTINGS && p[4] == NGHTTP2_FLAG_ACK);
        p += 9u; slice.length -= 9u;
        for (uint8_t id = 1u; id <= 5u; id += 2u) {
            CHECK(slice.length >= 14u && p[3] == NGHTTP2_HEADERS && p[8] == id);
            CHECK(p[4] == (NGHTTP2_FLAG_PRIORITY | NGHTTP2_FLAG_END_HEADERS));
            CHECK(p[9] == 0x80u && p[10] == 0u && p[11] == 0u && p[12] == (id == 1u ? 0u : id - 2u) && p[13] == 146u);
            size_t n = ((size_t)p[0] << 16 | (size_t)p[1] << 8 | p[2]) + 9u;
            CHECK(n > 14u && n <= slice.length); p += n; slice.length -= n;
        }
        CHECK(slice.length == 0u);
        batch_complete(t, 1u, SOLARIS_OK); batch_complete(t, 0u, SOLARIS_OK);
        batch_send_small(t);
        break;
    }
    case 2:
        CHECK(t->count == 3u && t->pending == 1u && t->completed == 0u);
        batch_data_frames(t, 2u, 2u);
        CHECK(t->requests[0].received == 5u && t->requests[1].received == 5u);
        batch_send(&t->requests[2], BATCH_BODY);
        break;
    case 3: {
        if (t->cancel) {
            CHECK(t->count == 5u && t->pending == 3u && t->completed == 0u);
            solaris_http2_client_close(t->client, SOLARIS_ECANCELLED);
            break;
        }
        CHECK(t->count == 6u && t->pending == 4u && t->completed == 0u);
        batch_data_frames(t, 3u, 3u); batch_data_frames(t, 4u, 3u); batch_data_frames(t, 5u, 2u);
        CHECK(t->requests[2].received == BATCH_BODY);
        if (!t->fail_wire) {
            const uint8_t reply[] = {
                0, 0, 8, NGHTTP2_GOAWAY, 0, 0, 0, 0, 0, 0, 0, 0, 5, 0, 0, 0, 0,
                0, 0, 1, NGHTTP2_HEADERS, 5, 0, 0, 0, 1, 0x88,
                0, 0, 1, NGHTTP2_HEADERS, 5, 0, 0, 0, 3, 0x88,
                0, 0, 1, NGHTTP2_HEADERS, 5, 0, 0, 0, 5, 0x88
            };
            batch_feed(t, reply, sizeof(reply));
        }
        batch_complete(t, 5u, t->fail_wire ? SOLARIS_EIO : SOLARIS_OK);
        batch_complete(t, 4u, SOLARIS_OK); batch_complete(t, 3u, SOLARIS_OK);
        CHECK(t->completed == 0u && t->closed == 0u);
        batch_complete(t, 2u, SOLARIS_OK);
        break;
    }
    default:
        for (size_t i = 6u; i < t->count; ++i)
            if (t->writes[i].done != NULL) batch_complete(t, i, SOLARIS_OK);
        break;
    }
}
static void batch_run(void *context, solaris_status_t status)
{
    batch_test_t *t = context;
    CHECK(status == SOLARIS_OK);
    solaris_http2_client_options_t options = {.carrier = {t, batch_carrier}, .profile = SOLARIS_HTTP2_CHROME_159,
        .on_goaway = batch_goaway, .on_close = batch_client_closed, .context = t};
    solaris_dialer_options_init(&options.dialer);
    options.dialer.open_timeout_ms = 5000u; options.dialer.pending_byte_limit = BATCH_BODY;
    CHECK(solaris_address_parse("127.0.0.1", 1u, &options.peer) == SOLARIS_OK);
    CHECK(solaris_http2_client_open(t->owner, &options, &t->client) == SOLARIS_OK);
    const solaris_http2_request_t request = {.headers = post, .header_count = sizeof(post) / sizeof(*post),
        .flags = SOLARIS_HTTP2_REQUEST_BODY | SOLARIS_HTTP2_EARLY_OPEN};
    for (size_t i = 0u; i < 3u; ++i) {
        batch_request_t *r = &t->requests[i]; r->test = t; r->id = i;
        CHECK(solaris_http2_request_open(t->client, NULL, &request, &batch_callbacks, r, &r->stream) == SOLARIS_OK);
    }
}
static void batch_contract(int fail_wire, int cancel)
{
    batch_test_t t = {.fail_wire = fail_wire, .cancel = cancel};
    t.advance = (solaris_deferred_t){.run = batch_advance, .context = &t};
    t.open = (solaris_deferred_t){.run = batch_wire_opened, .context = &t};
    t.close = (solaris_deferred_t){.run = batch_wire_closed, .context = &t};
    CHECK(solaris_test_event_init(&t.done, 0u) == 0);
    CHECK(solaris_budget_create(8u * 1024u * 1024u, NULL, &t.budget) == SOLARIS_OK);
    const solaris_executor_options_t options = {.id = 1u, .queue_capacity = 32u, .resource_limit = 64u, .budget = t.budget};
    CHECK(solaris_executor_create(&options, &t.owner) == SOLARIS_OK && solaris_executor_activate(t.owner, 1u) == SOLARIS_OK);
    CHECK(solaris_executor_post(t.owner, batch_run, &t) == SOLARIS_OK);
    solaris_test_event_wait(&t.done);
    CHECK(solaris_executor_quiesce(t.owner) == SOLARIS_OK && solaris_executor_destroy(t.owner) == SOLARIS_OK);
    CHECK(solaris_budget_used(t.budget) == 0u); solaris_budget_release(t.budget);
    solaris_test_event_destroy(&t.done);
}
int main(int argc, char **argv)
{
    CHECK(argc == 2 || argc == 3);
    if (argc == 2 && !strcmp(argv[1], "batch")) {
        batch_contract(0, 0); batch_contract(1, 0); batch_contract(0, 1);
        return 0;
    }
    unsigned long port = strtoul(argv[1], NULL, 10);
    CHECK(port > 0ul && port <= (unsigned long)UINT16_MAX);
    if (argc == 3 && !strcmp(argv[2], "keepalive")) {
        solaris_address_t peer;
        CHECK(solaris_address_parse("127.0.0.1", (uint16_t)port, &peer) == SOLARIS_OK);
        return keepalive(peer);
    }
    chrome_order();
    fixture_t f = {0};
    CHECK(solaris_address_parse("127.0.0.1", (uint16_t)port, &f.peer) == SOLARIS_OK);
    CHECK(solaris_test_event_init(&f.done, 0u) == 0);
    CHECK(solaris_budget_create(8u * 1024u * 1024u, NULL, &f.budget) == SOLARIS_OK);
#if SOLARIS_HAS_TLS
    if (argc == 3) {
        f.profile = SOLARIS_HTTP2_CHROME_159;
        FILE *file = solaris_test_fopen(argv[2], "rb"); CHECK(file);
        char pem[8192]; size_t length = fread(pem, 1u, sizeof(pem), file);
        CHECK(length > 0u && length < sizeof(pem)); fclose(file);
        CHECK(solaris_tls_context_create(f.budget, pem, length, &f.trust) == SOLARIS_OK);
    }
#else
    CHECK(argc == 2);
#endif
    const solaris_executor_options_t options = {.id = 1u, .queue_capacity = 32u, .resource_limit = 64u, .budget = f.budget};
    CHECK(solaris_executor_create(&options, &f.owner) == SOLARIS_OK && solaris_executor_activate(f.owner, 1u) == SOLARIS_OK);
    CHECK(solaris_executor_post(f.owner, run, &f) == SOLARIS_OK);
    solaris_test_event_wait(&f.done);
    CHECK(solaris_executor_quiesce(f.owner) == SOLARIS_OK && solaris_executor_destroy(f.owner) == SOLARIS_OK);
#if SOLARIS_HAS_TLS
    solaris_tls_context_release(f.trust);
#endif
    CHECK(solaris_budget_used(f.budget) == 0u); solaris_budget_release(f.budget);
    solaris_test_event_destroy(&f.done);
    return 0;
}
