#include "adapters/outbound/naive/internal.h"
#include <assert.h>
#include <string.h>

typedef struct naive_session {
    solaris_pooled_session_t *pooled;
    solaris_naive_parameters_t *parameters;
    solaris_http2_client_t *client;
} naive_session_t;
typedef struct naive_connect {
    naive_session_t *session;
    solaris_naive_padding_state_t *negotiated;
    int padding_present, padding_reply, padding_enabled;
} naive_connect_t;

static int equal(const uint8_t *text, size_t size, const char *expected)
{ return size == strlen(expected) && !memcmp(text, expected, size); }
static solaris_status_t header(void *context, const uint8_t *name, size_t namelen, const uint8_t *value, size_t valuelen)
{
    naive_connect_t *c = context;
    if (equal(name, namelen, "padding")) c->padding_present = 1;
    else if (equal(name, namelen, "padding-type-reply")) {
        if (c->padding_reply) return SOLARIS_EIO;
        solaris_status_t rc = solaris_naive_padding_mode(0, value, valuelen, &c->padding_enabled);
        if (rc != SOLARIS_OK) return rc;
        c->padding_reply = 1;
    }
    return SOLARIS_OK;
}
static solaris_status_t headers(void *context, uint32_t kind, unsigned status, int end_stream)
{
    (void)end_stream;
    naive_connect_t *c = context;
    if (kind == SOLARIS_HTTP2_TRAILERS) return SOLARIS_EIO;
    if (status != 200u) return SOLARIS_EACCESS;
    if (!c->padding_reply) c->padding_enabled = c->padding_present;
    c->session->parameters->padding_enabled = c->padding_enabled;
    c->session->parameters->padding_known = 1;
    /* We may already have irreversibly sent bytes in the other mode. A
     * later CONNECT can use the reply, but this stream must not mix modes. */
    if (c->negotiated->encoded && c->negotiated->enabled != c->padding_enabled) return SOLARIS_EIO;
    c->negotiated->enabled = c->padding_enabled;
    if (c->padding_reply) c->negotiated->omit_reply_padding = 0;
    return SOLARIS_OK;
}
static void released(void *context)
{
    naive_connect_t *c = context;
    solaris_pooled_session_t *pooled = c->session->pooled;
    solaris_memory_free(c);
    solaris_pooled_session_release(pooled);
}
static solaris_status_t open_stream(void *state, const solaris_dialer_options_t *options,
    const solaris_address_t *peer, void *parameters, const solaris_stream_callbacks_t *callbacks, void *context, solaris_stream_t **out)
{
    naive_session_t *s = state;
    if (parameters == NULL) return SOLARIS_EINVAL;
    solaris_naive_headers_t fields;
    solaris_status_t rc = solaris_naive_headers(peer, s->parameters->auth, &s->parameters->crypto, &fields);
    if (rc != SOLARIS_OK) return rc;
    solaris_scope_t *scope = solaris_pooled_session_scope(s->pooled);
    naive_connect_t *c = solaris_memory_allocate(solaris_executor_budget(scope->owner), sizeof(*c));
    if (c == NULL) return SOLARIS_ENOMEM;
    *c = (naive_connect_t){.session = s, .negotiated = parameters};
    c->negotiated->enabled = s->parameters->padding_enabled;
    /* Take the decision when constructing this CONNECT. Streams submitted
     * before negotiation each wait for their own response; reconnecting to
     * the same proxy on this owner does not forget the negotiated mode. */
    solaris_http2_request_t request = {
        .headers = fields.fields, .header_count = fields.count,
        .flags = SOLARIS_HTTP2_REQUEST_BODY |
            (s->parameters->padding_known ? SOLARIS_HTTP2_EARLY_OPEN : 0u),
        .on_header = header, .on_headers = headers, .on_drained = released, .context = c
    };
    rc = solaris_http2_request_open(s->client, options, &request, callbacks, context, out);
    if (rc != SOLARIS_OK) solaris_memory_free(c);
    return rc;
}
static solaris_status_t check_alpn(void *context, solaris_stream_t *wire)
{
    (void)context;
    uint8_t alpn[SOLARIS_TLS_MAX_ALPN_PROTOCOL]; size_t length = 0u;
    solaris_status_t rc = solaris_tls_selected_alpn(wire, alpn, sizeof(alpn), &length);
    return rc == SOLARIS_OK && !equal(alpn, length, "h2") ? SOLARIS_ENOTSUP : rc;
}
static void goaway(void *context, int32_t last, uint32_t error)
{
    (void)last; (void)error;
    solaris_pooled_session_retire(((naive_session_t *)context)->pooled);
}
static void closing(void *context, solaris_status_t status)
{ solaris_pooled_session_fail(((naive_session_t *)context)->pooled, status); }
static void closed(void *context)
{ ((naive_session_t *)context)->client = NULL; }
static solaris_status_t create(void *parameters, solaris_pooled_session_t *pooled, void **state)
{
    solaris_scope_t *scope = solaris_pooled_session_scope(pooled);
    naive_session_t *s = solaris_memory_allocate(solaris_executor_budget(scope->owner), sizeof(*s));
    if (s == NULL) return SOLARIS_ENOMEM;
    *s = (naive_session_t){.pooled = pooled, .parameters = parameters}; *state = s;
    solaris_proxy_transport_t *transport = s->parameters->transport;
    solaris_http2_client_options_t options = {
        .carrier = {.context = transport, .open = solaris_proxy_transport_open}, .peer = transport->server,
        .dialer = transport->dialer, .profile = SOLARIS_HTTP2_CHROME_159,
        .check_carrier = check_alpn, .on_goaway = goaway, .on_closing = closing, .on_close = closed, .context = s
    };
    options.dialer.parent_scope = scope;
    /* The carrier offers Chrome's h2,http/1.1; check the selected protocol
     * before permitting the generic client to write a preface. */
    return solaris_http2_client_open(scope->owner, &options, &s->client);
}
static void cancel(void *state, solaris_status_t status)
{ solaris_http2_client_close(((naive_session_t *)state)->client, status); }
static void destroy(void *state)
{
    naive_session_t *s = state;
    assert(s->client == NULL);
    solaris_memory_free(s);
}
const solaris_session_native_ops_t solaris_naive_session_ops = {create, open_stream, cancel, destroy};
