#include "transport/grpc/internal.h"
#include <assert.h>
#include <stdio.h>
#include <string.h>
#include <uv.h>

/* Xray keeps one grpc.ClientConn per destination: every stream is an HTTP/2
 * request on a shared connection. A full or closed (GOAWAY) connection is
 * replaced by a new one; a connection without requests closes after
 * grpc-go's default channel idle timeout. */
#define GRPC_IDLE_MS 1800000u
/* grpc-go servers send response headers with the first message, which with
 * VLESS/Trojan waits for the target; the stream's own deadline covers dial. */
#define GRPC_RESPONSE_MS (24u * 3600u * 1000u)

typedef struct grpc_pool grpc_pool_t;
typedef struct grpc_client {
    struct grpc_client *next;
    grpc_pool_t *pool;
    solaris_http2_client_t *h2;
    solaris_deadline_t *idle;
    size_t active;
    uint64_t idle_since_ns;
    int listed, closed;
} grpc_client_t;
struct grpc_pool {
    solaris_scope_t scope, *instance;
    size_t references, clients;
    grpc_client_t *list;
    int retired, done, tls;
    solaris_proxy_transport_t secure;
    solaris_http2_header_t fields[7];
    char authority[GRPC_AUTHORITY_MAX + 8];
    solaris_grpc_config_t config;
};
/* One request; lives until the HTTP/2 stream drains. */
typedef struct grpc_call {
    grpc_client_t *client;
    int content_type, status_seen, status_ok;
} grpc_call_t;

static uint64_t now_ns(grpc_pool_t *pool) { return solaris_executor_now_ns(pool->scope.owner); }
static void pool_check(grpc_pool_t *pool)
{
    if (pool->retired && !pool->done && pool->clients == 0u) solaris_scope_cancel(&pool->scope);
}
static void client_free(grpc_client_t *c)
{
    if (c->h2 != NULL || c->active != 0u || c->listed || c->idle != NULL) return;
    grpc_pool_t *pool = c->pool;
    solaris_memory_free(c);
    pool->clients--;
    pool_check(pool);
}
static void client_unlist(grpc_client_t *c)
{
    if (!c->listed) return;
    grpc_client_t **link = &c->pool->list;
    while (*link != c) link = &(*link)->next;
    *link = c->next; c->next = NULL; c->listed = 0;
    if (c->active == 0u && c->h2 != NULL) solaris_http2_client_retire(c->h2);
    client_free(c);
}
static void idle_arm(grpc_client_t *c, uint64_t delay_ms);
static void idle_expired(void *context, solaris_status_t status)
{
    grpc_client_t *c = context;
    c->idle = NULL;
    if (status == SOLARIS_OK && c->active == 0u && c->h2 != NULL && !c->closed) {
        uint64_t idle = now_ns(c->pool) - c->idle_since_ns, period = GRPC_IDLE_MS * UINT64_C(1000000);
        if (idle >= period) { c->closed = 1; solaris_http2_client_close(c->h2, SOLARIS_OK); }
        else idle_arm(c, (period - idle) / UINT64_C(1000000) + 1u);
    }
    client_free(c);
}
static void idle_arm(grpc_client_t *c, uint64_t delay_ms)
{
    if (c->idle != NULL) return;
    if (solaris_deadline_start(c->pool->scope.owner, delay_ms, idle_expired, c, &c->idle) != SOLARIS_OK) {
        c->closed = 1; solaris_http2_client_close(c->h2, SOLARIS_ENOMEM);
    }
}

/* Xray dials TLS itself and gives grpc-go the connection without an ALPN
 * check; REALITY may select none. HTTP/1.1 cannot carry the preface. */
static solaris_status_t check_alpn(void *context, solaris_stream_t *wire)
{
    grpc_client_t *c = context;
    if (!c->pool->tls) return SOLARIS_OK;
    uint8_t alpn[SOLARIS_TLS_MAX_ALPN_PROTOCOL]; size_t length = 0u;
    solaris_status_t rc = solaris_tls_selected_alpn(wire, alpn, sizeof(alpn), &length);
    if (rc != SOLARIS_OK) return rc;
    return length == 0u || (length == 2u && !memcmp(alpn, "h2", 2u)) ? SOLARIS_OK : SOLARIS_ENOTSUP;
}
static void goaway(void *context, int32_t last, uint32_t error)
{ (void)last; (void)error; ((grpc_client_t *)context)->closed = 1; }
static void closing(void *context, solaris_status_t status)
{ (void)status; ((grpc_client_t *)context)->closed = 1; }
static void closed(void *context)
{
    grpc_client_t *c = context;
    c->h2 = NULL; c->closed = 1;
    if (c->idle != NULL) solaris_deadline_cancel(c->idle);
    client_free(c);
}
static solaris_status_t client_create(grpc_pool_t *pool, grpc_client_t **out)
{
    grpc_client_t *c = solaris_memory_allocate(solaris_executor_budget(pool->scope.owner), sizeof(*c));
    if (c == NULL) return SOLARIS_ENOMEM;
    memset(c, 0, sizeof(*c)); c->pool = pool;
    solaris_http2_client_options_t options = {
        .carrier = {.context = &pool->secure, .open = solaris_proxy_transport_open}, .peer = pool->secure.server,
        .dialer = pool->secure.dialer, .profile = SOLARIS_HTTP2_CHROME_159, .max_streams = GRPC_STREAMS,
        .header_block = GRPC_HEADER_BLOCK, .keepalive_ms = pool->config.keepalive_ms, .ping_timeout_ms = pool->config.ping_timeout_ms,
        .check_carrier = check_alpn, .on_goaway = goaway, .on_closing = closing, .on_close = closed, .context = c
    };
    options.dialer.parent_scope = &pool->scope;
    solaris_status_t rc = solaris_http2_client_open(pool->scope.owner, &options, &c->h2);
    if (rc != SOLARIS_OK) { solaris_memory_free(c); return rc; }
    pool->clients++; c->listed = 1;
    grpc_client_t **link = &pool->list;
    while (*link != NULL) link = &(*link)->next;
    *link = c;
    *out = c; return SOLARIS_OK;
}
static solaris_status_t client_select(grpc_pool_t *pool, grpc_client_t **out)
{
    for (grpc_client_t *c = pool->list, *next; c != NULL; c = next) {
        next = c->next;
        if (c->closed) client_unlist(c);
        else if (c->active < GRPC_STREAMS) { *out = c; return SOLARIS_OK; }
    }
    return client_create(pool, out);
}

/* ---- One request: grpc-go's status checks on headers and trailers. */
static int equal(const uint8_t *text, size_t size, const char *expected)
{ return size == strlen(expected) && !memcmp(text, expected, size); }
static solaris_status_t call_header(void *context, const uint8_t *name, size_t name_length,
    const uint8_t *value, size_t value_length)
{
    grpc_call_t *call = context;
    if (equal(name, name_length, "content-type"))
        call->content_type = value_length >= 16u && !memcmp(value, "application/grpc", 16u) &&
            (value_length == 16u || value[16] == '+' || value[16] == ';');
    else if (equal(name, name_length, "grpc-status")) { call->status_seen = 1; call->status_ok = equal(value, value_length, "0"); }
    return SOLARIS_OK;
}
static solaris_status_t call_headers(void *context, uint32_t kind, unsigned status, int end_stream)
{
    grpc_call_t *call = context;
    solaris_status_t rc = SOLARIS_OK;
    if (kind == SOLARIS_HTTP2_FINAL && (status != 200u || !call->content_type)) rc = SOLARIS_EIO;
    /* Trailers, or a trailers-only response, end the call with grpc-status. */
    else if ((kind == SOLARIS_HTTP2_TRAILERS || (kind == SOLARIS_HTTP2_FINAL && end_stream)) &&
        (!call->status_seen || !call->status_ok)) rc = SOLARIS_EIO;
    call->status_seen = call->status_ok = 0;
    return rc;
}
static void call_drained(void *context)
{
    grpc_call_t *call = context;
    grpc_client_t *c = call->client;
    solaris_memory_free(call);
    assert(c->active != 0u);
    if (--c->active == 0u && c->h2 != NULL && !c->closed) {
        if (!c->listed) solaris_http2_client_retire(c->h2);
        else { c->idle_since_ns = now_ns(c->pool); idle_arm(c, GRPC_IDLE_MS); }
    }
    client_free(c);
}
/* The filter's carrier: one request on a pooled connection. */
static solaris_status_t call_open(void *context, solaris_executor_t *owner, const solaris_dialer_options_t *options,
    const solaris_address_t *peer, const solaris_stream_callbacks_t *callbacks, void *callback_context,
    solaris_stream_t **out)
{
    (void)peer;
    grpc_pool_t *pool = context;
    *out = NULL;
    if (pool->retired || pool->done || pool->scope.cancelled) return SOLARIS_ECLOSED;
    grpc_call_t *call = solaris_memory_allocate(solaris_executor_budget(owner), sizeof(*call));
    if (call == NULL) return SOLARIS_ENOMEM;
    memset(call, 0, sizeof(*call));
    solaris_http2_request_t request = {
        .headers = pool->fields, .header_count = sizeof(pool->fields) / sizeof(*pool->fields),
        .flags = SOLARIS_HTTP2_EARLY_OPEN | SOLARIS_HTTP2_REQUEST_BODY,
        .on_header = call_header, .on_headers = call_headers, .on_drained = call_drained, .context = call
    };
    solaris_dialer_options_t limits = *options;
    limits.open_timeout_ms = GRPC_RESPONSE_MS;
    solaris_status_t rc = SOLARIS_ECLOSED;
    /* A connection that started draining (GOAWAY, stream IDs exhausted) is
     * replaced once, as grpc-go moves new RPCs to a fresh transport. */
    for (int attempt = 0; attempt < 2 && (rc == SOLARIS_ECLOSED || rc == SOLARIS_EBUSY); ++attempt) {
        grpc_client_t *client = NULL;
        rc = client_select(pool, &client);
        if (rc != SOLARIS_OK) break;
        call->client = client;
        rc = solaris_http2_request_open(client->h2, &limits, &request, callbacks, callback_context, out);
        if (rc == SOLARIS_OK) { client->active++; return SOLARIS_OK; }
        if (rc == SOLARIS_ECLOSED || rc == SOLARIS_EBUSY) client->closed = 1;
        client_free(client);
    }
    solaris_memory_free(call);
    return rc;
}

/* ---- Pool lifetime: transport references own the memory, the scope owns I/O. */
static void pool_retire(grpc_pool_t *pool)
{
    if (pool->retired || pool->done) return;
    pool->retired = 1;
    while (pool->list != NULL) client_unlist(pool->list);
    pool_check(pool);
}
static void pool_cancelled(void *context)
{
    grpc_pool_t *pool = context;
    pool->retired = 1;
    while (pool->list != NULL) {
        grpc_client_t *c = pool->list;
        if (c->h2 != NULL) solaris_http2_client_close(c->h2, SOLARIS_ECANCELLED);
        client_unlist(c);
    }
}
static void pool_done(void *context)
{
    grpc_pool_t *pool = context;
    pool->done = 1;
    solaris_scope_t *instance = pool->instance;
    pool->instance = NULL;
    if (pool->references == 0u) {
        solaris_proxy_transport_clear(&pool->secure);
        solaris_memory_free(pool);
    }
    solaris_scope_release(instance);
}
static int ip_literal(const char *text)
{
    unsigned char ip[16];
    return uv_inet_pton(AF_INET, text, ip) == 0 || uv_inet_pton(AF_INET6, text, ip) == 0;
}
/* grpc.WithAuthority: grpcSettings.authority, else the TLS server name, else
 * a domain address without REALITY, else grpc-go's host:port target. */
static solaris_status_t authority(grpc_pool_t *pool)
{
    const solaris_proxy_transport_t *s = &pool->secure;
    char host[INET6_ADDRSTRLEN > 256 ? INET6_ADDRSTRLEN : 256];
    if (pool->config.authority[0] != '\0') { memcpy(pool->authority, pool->config.authority, strlen(pool->config.authority) + 1u); return SOLARIS_OK; }
    if (s->tls != NULL && !ip_literal(s->identity)) { memcpy(pool->authority, s->identity, strlen(s->identity) + 1u); return SOLARIS_OK; }
    if (s->server.family == SOLARIS_ADDRESS_DOMAIN) {
        memcpy(host, s->server.host, strlen(s->server.host) + 1u);
        if (s->security == NULL) { memcpy(pool->authority, host, strlen(host) + 1u); return SOLARIS_OK; }
    } else if (uv_inet_ntop(s->server.family == SOLARIS_ADDRESS_IPV6 ? AF_INET6 : AF_INET, s->server.ip, host, sizeof(host)) != 0)
        return SOLARIS_EINVAL;
    int v6 = s->server.family == SOLARIS_ADDRESS_IPV6;
    int n = snprintf(pool->authority, sizeof(pool->authority), "%s%s%s:%u", v6 ? "[" : "", host, v6 ? "]" : "",
        (unsigned)s->server.port);
    return n > 0 && (size_t)n < sizeof(pool->authority) ? SOLARIS_OK : SOLARIS_EINVAL;
}
solaris_status_t solaris_grpc_create(const void *compiled, const solaris_module_services_t *services,
    const solaris_proxy_transport_t *secure, void **state)
{
    *state = NULL;
    if (!solaris_executor_is_owner(services->owner)) return SOLARIS_ETHREAD;
    grpc_pool_t *pool = solaris_memory_allocate(solaris_executor_budget(services->owner), sizeof(*pool));
    if (pool == NULL) return SOLARIS_ENOMEM;
    memset(pool, 0, sizeof(*pool));
    pool->config = *(const solaris_grpc_config_t *)compiled;
    pool->secure = *secure; pool->secure.network = NULL; pool->secure.network_state = NULL;
    pool->tls = secure->tls != NULL || secure->security != NULL;
    solaris_status_t rc = authority(pool);
    if (rc == SOLARIS_OK) rc = solaris_scope_init(&pool->scope, services->owner, pool_cancelled, pool_done, pool);
    if (rc != SOLARIS_OK) { solaris_memory_free(pool); return rc; }
    /* grpc-go's field order; the Chrome template reorders pseudo-headers.
     * :scheme is the connection's real one (grpc-go says http under Xray's
     * own TLS dialer, which is invisible on the wire). */
    const char *agent = pool->config.user_agent[0] != '\0' ? pool->config.user_agent :
        "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/159.0.0.0 Safari/537.36";
    const solaris_http2_header_t fields[] = {
        {":method", "POST", 0}, {":scheme", pool->tls ? "https" : "http", 0}, {":path", pool->config.path, 0},
        {":authority", pool->authority, 0}, {"content-type", "application/grpc", 0}, {"user-agent", agent, 0},
        {"te", "trailers", 0}
    };
    memcpy(pool->fields, fields, sizeof(fields));
    solaris_proxy_transport_retain(&pool->secure);
    pool->instance = services->scope;
    solaris_scope_retain(pool->instance);
    pool->references = 1u;
    *state = pool; return SOLARIS_OK;
}
solaris_status_t solaris_grpc_open(void *state, const solaris_dialer_options_t *options,
    const solaris_stream_callbacks_t *callbacks, void *context, solaris_stream_t **out)
{
    grpc_pool_t *pool = state;
    if (out == NULL) return SOLARIS_EINVAL;
    *out = NULL;
    if (!solaris_executor_is_owner(pool->scope.owner)) return SOLARIS_ETHREAD;
    if (pool->retired || pool->done || !solaris_executor_accepting(pool->scope.owner)) return SOLARIS_ECLOSED;
    solaris_stream_factory_t carrier = {.context = pool, .open = call_open};
    return solaris_filter_open(pool->scope.owner, &carrier, options != NULL ? options : &pool->secure.dialer,
        &pool->secure.server, &solaris_grpc_codec, NULL, callbacks, context, out);
}
/* Memory pressure: what idle_expired would close later, closed now. */
size_t solaris_grpc_trim(void *state, uint32_t level)
{
    grpc_pool_t *pool = state;
    size_t closed = 0u;
    if (level != SOLARIS_MEMORY_CRITICAL) return 0u;
    for (grpc_client_t *c = pool->list; c != NULL; c = c->next)
        if (!c->closed && c->h2 != NULL && c->active == 0u) {
            c->closed = 1; solaris_http2_client_close(c->h2, SOLARIS_OK); closed++;
        }
    return closed;
}
void solaris_grpc_retain(void *state) { ((grpc_pool_t *)state)->references++; }
void solaris_grpc_retire(void *state) { pool_retire(state); }
void solaris_grpc_release(void *state)
{
    grpc_pool_t *pool = state;
    assert(pool->references != 0u);
    if (--pool->references != 0u) return;
    if (!pool->done) { pool_retire(pool); return; }
    solaris_proxy_transport_clear(&pool->secure);
    solaris_memory_free(pool);
}
