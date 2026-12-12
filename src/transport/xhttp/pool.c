#include "transport/xhttp/internal.h"
#include <assert.h>
#include <string.h>
#include <uv.h>

/* net.ConnIdleTimeout: Go's http2.Transport IdleConnTimeout. */
#define XHTTP_IDLE_MS 300000u

static uint64_t now_ns(solaris_xhttp_pool_t *pool) { return solaris_executor_now_ns(pool->scope.owner); }
static void pool_check(solaris_xhttp_pool_t *pool)
{
    if (pool->retired && !pool->done && pool->streams == 0u && pool->clients == 0u)
        solaris_scope_cancel(&pool->scope);
}

/* ---- One XMUX client: one HTTP/2 connection with Xray's reuse counters. */
static void client_free(solaris_xhttp_client_t *c)
{
    if (c->h2 != NULL || c->holders != 0u || c->listed || c->idle != NULL) return;
    solaris_xhttp_pool_t *pool = c->pool;
    solaris_memory_free(c);
    pool->clients--;
    pool_check(pool);
}
/* XmuxClient.NotUsed + maybeClose: without holders the connection drains. */
static void client_unlist(solaris_xhttp_client_t *c)
{
    if (!c->listed) return;
    solaris_xhttp_client_t **link = &c->pool->list;
    while (*link != c) link = &(*link)->next;
    *link = c->next; c->next = NULL; c->listed = 0;
    if (c->holders == 0u && c->h2 != NULL) solaris_http2_client_retire(c->h2);
    client_free(c);
}
/* The timer is never cancelled for new requests: on expiry it closes a
 * connection idle for the whole period, or waits out the remainder. */
static void idle_arm(solaris_xhttp_client_t *c, uint64_t delay_ms);
static void idle_expired(void *context, solaris_status_t status)
{
    solaris_xhttp_client_t *c = context;
    c->idle = NULL;
    if (status == SOLARIS_OK && c->active == 0u && c->h2 != NULL && !c->closed) {
        uint64_t idle = now_ns(c->pool) - c->idle_since_ns, period = XHTTP_IDLE_MS * UINT64_C(1000000);
        if (idle >= period) { c->closed = 1; solaris_http2_client_close(c->h2, SOLARIS_OK); }
        else idle_arm(c, (period - idle) / UINT64_C(1000000) + 1u);
    }
    client_free(c);
}
static void idle_arm(solaris_xhttp_client_t *c, uint64_t delay_ms)
{
    if (c->idle != NULL) return;
    if (solaris_deadline_start(c->pool->scope.owner, delay_ms, idle_expired, c, &c->idle) != SOLARIS_OK) {
        c->closed = 1; solaris_http2_client_close(c->h2, SOLARIS_ENOMEM);
    }
}
void solaris_xhttp_client_hold(solaris_xhttp_client_t *c) { c->holders++; }
void solaris_xhttp_client_drop(solaris_xhttp_client_t *c)
{
    assert(c->holders != 0u);
    if (--c->holders == 0u && !c->listed && c->h2 != NULL) solaris_http2_client_retire(c->h2);
    client_free(c);
}
solaris_status_t solaris_xhttp_client_request(solaris_xhttp_client_t *c, const solaris_dialer_options_t *options,
    const solaris_http2_request_t *request, const solaris_stream_callbacks_t *callbacks, void *context,
    solaris_stream_t **out)
{
    *out = NULL;
    if (c->h2 == NULL || c->closed) return SOLARIS_ECLOSED;
    solaris_status_t rc = solaris_http2_request_open(c->h2, options, request, callbacks, context, out);
    if (rc != SOLARIS_OK) return rc;
    c->active++;
    return SOLARIS_OK;
}
void solaris_xhttp_client_finished(solaris_xhttp_client_t *c)
{
    assert(c->active != 0u);
    if (--c->active != 0u || c->h2 == NULL || c->closed) return;
    c->idle_since_ns = now_ns(c->pool);
    idle_arm(c, XHTTP_IDLE_MS);
}

static int equal(const uint8_t *text, size_t size, const char *expected)
{ return size == strlen(expected) && !memcmp(text, expected, size); }
/* Xray's http2.Transport uses its dialed TLS connection without an ALPN
 * check (REALITY may select none); HTTP/1.1 cannot carry the preface. */
static solaris_status_t check_alpn(void *context, solaris_stream_t *wire)
{
    (void)context;
    uint8_t alpn[SOLARIS_TLS_MAX_ALPN_PROTOCOL]; size_t length = 0u;
    solaris_status_t rc = solaris_tls_selected_alpn(wire, alpn, sizeof(alpn), &length);
    if (rc != SOLARIS_OK) return rc;
    return length == 0u || equal(alpn, length, "h2") ? SOLARIS_OK : SOLARIS_ENOTSUP;
}
static void goaway(void *context, int32_t last, uint32_t error)
{ (void)last; (void)error; ((solaris_xhttp_client_t *)context)->closed = 1; }
static void closing(void *context, solaris_status_t status)
{ (void)status; ((solaris_xhttp_client_t *)context)->closed = 1; }
static void closed(void *context)
{
    solaris_xhttp_client_t *c = context;
    c->h2 = NULL; c->closed = 1;
    if (c->idle != NULL) solaris_deadline_cancel(c->idle);
    client_free(c);
}

static solaris_status_t client_create(solaris_xhttp_pool_t *pool, solaris_xhttp_client_t **out)
{
    const solaris_xhttp_config_t *config = &pool->config;
    solaris_xhttp_client_t *c = solaris_memory_allocate(solaris_executor_budget(pool->scope.owner), sizeof(*c));
    if (c == NULL) return SOLARIS_ENOMEM;
    memset(c, 0, sizeof(*c)); c->pool = pool; c->left_usage = -1; c->left_requests = INT32_MAX;
    int32_t x = 0;
    solaris_status_t rc = solaris_xhttp_between(&pool->crypto, config->reuse, &x);
    if (rc == SOLARIS_OK && x > 0) c->left_usage = x - 1;
    if (rc == SOLARIS_OK) rc = solaris_xhttp_between(&pool->crypto, config->requests, &x);
    if (rc == SOLARIS_OK && x > 0) c->left_requests = x;
    if (rc == SOLARIS_OK) rc = solaris_xhttp_between(&pool->crypto, config->reusable, &x);
    if (rc == SOLARIS_OK && x > 0) c->unreusable_ns = now_ns(pool) + (uint64_t)x * UINT64_C(1000000000);
    if (rc != SOLARIS_OK) { solaris_memory_free(c); return rc; }
    /* hKeepAlivePeriod: 0 is net.ChromeH2KeepAlivePeriod (45 s), negative off. */
    uint64_t keepalive = config->keepalive_seconds == 0 ? 45000u :
        config->keepalive_seconds < 0 ? 0u : (uint64_t)config->keepalive_seconds * 1000u;
    solaris_http2_client_options_t options = {
        .carrier = {.context = &pool->secure, .open = solaris_proxy_transport_open}, .peer = pool->secure.server,
        .dialer = pool->secure.dialer, .profile = SOLARIS_HTTP2_CHROME_159, .max_streams = 1024u,
        .header_block = XHTTP_HEADER_BLOCK, .keepalive_ms = keepalive, .check_carrier = check_alpn,
        .on_goaway = goaway, .on_closing = closing, .on_close = closed, .context = c
    };
    options.dialer.parent_scope = &pool->scope;
    rc = solaris_http2_client_open(pool->scope.owner, &options, &c->h2);
    if (rc != SOLARIS_OK) { solaris_memory_free(c); return rc; }
    pool->clients++;
    /* A retired pool serves its live streams from unlisted connections. */
    if (!pool->retired) {
        c->listed = 1;
        solaris_xhttp_client_t **link = &pool->list;
        while (*link != NULL) link = &(*link)->next;
        *link = c;
    }
    *out = c; return SOLARIS_OK;
}

/* XmuxManager.GetXmuxClient(create=true). */
solaris_status_t solaris_xhttp_client_select(solaris_xhttp_pool_t *pool, int existing, solaris_xhttp_client_t **out)
{
    *out = NULL;
    if ((pool->retired && !existing) || pool->done || pool->scope.cancelled) return SOLARIS_ECLOSED;
    uint64_t now = now_ns(pool);
    size_t count = 0u;
    for (solaris_xhttp_client_t *c = pool->list, *next; c != NULL; c = next) {
        next = c->next;
        if (c->closed || c->left_usage == 0 || c->left_requests <= 0 || (c->unreusable_ns != 0u && now > c->unreusable_ns))
            client_unlist(c);
        else count++;
    }
    solaris_xhttp_client_t *chosen = NULL;
    if (count == 0u || (pool->connections > 0 && count < (size_t)pool->connections)) {
        solaris_status_t rc = client_create(pool, &chosen);
        if (rc != SOLARIS_OK) return rc;
    } else {
        size_t candidates = 0u;
        for (solaris_xhttp_client_t *c = pool->list; c != NULL; c = c->next)
            candidates += pool->concurrency <= 0 || c->running < (size_t)pool->concurrency;
        if (candidates == 0u) {
            solaris_status_t rc = client_create(pool, &chosen);
            if (rc != SOLARIS_OK) return rc;
        } else {
            int32_t pick = 0;
            solaris_status_t rc = solaris_xhttp_between(&pool->crypto, (solaris_xhttp_range_t){0, (int32_t)candidates}, &pick);
            if (rc != SOLARIS_OK) return rc;
            for (solaris_xhttp_client_t *c = pool->list; c != NULL; c = c->next)
                if ((pool->concurrency <= 0 || c->running < (size_t)pool->concurrency) && pick-- == 0) { chosen = c; break; }
            if (chosen->left_usage > 0) chosen->left_usage--;
        }
    }
    solaris_xhttp_client_hold(chosen);
    *out = chosen; return SOLARIS_OK;
}

/* ---- Pool lifetime: transport references own the memory, the scope owns I/O. */
static void pool_retire(solaris_xhttp_pool_t *pool)
{
    if (pool->retired || pool->done) return;
    pool->retired = 1;
    while (pool->list != NULL) client_unlist(pool->list);
    pool_check(pool);
}
static void pool_cancelled(void *context)
{
    solaris_xhttp_pool_t *pool = context;
    pool->retired = 1;
    while (pool->list != NULL) {
        solaris_xhttp_client_t *c = pool->list;
        if (c->h2 != NULL) solaris_http2_client_close(c->h2, SOLARIS_ECANCELLED);
        client_unlist(c);
    }
}
static void pool_done(void *context)
{
    solaris_xhttp_pool_t *pool = context;
    pool->done = 1;
    solaris_scope_t *instance = pool->instance;
    pool->instance = NULL;
    if (pool->references == 0u) {
        solaris_proxy_transport_clear(&pool->secure);
        solaris_memory_free(pool);
    }
    solaris_scope_release(instance);
}
solaris_status_t solaris_xhttp_create(const void *compiled, const solaris_module_services_t *services,
    const solaris_proxy_transport_t *secure, void **state)
{
    const solaris_xhttp_config_t *config = compiled;
    *state = NULL;
    if (!solaris_executor_is_owner(services->owner)) return SOLARIS_ETHREAD;
    solaris_xhttp_pool_t *pool = solaris_memory_allocate(solaris_executor_budget(services->owner), sizeof(*pool));
    if (pool == NULL) return SOLARIS_ENOMEM;
    memset(pool, 0, sizeof(*pool));
    pool->config = *config; pool->crypto = services->crypto; pool->secure = *secure;
    pool->secure.network = NULL; pool->secure.network_state = NULL;
    /* Auto: packet-up over TLS, stream-one over REALITY (no downloadSettings). */
    pool->mode = config->mode != XHTTP_AUTO ? config->mode : secure->security != NULL ? XHTTP_STREAM_ONE : XHTTP_PACKET_UP;
    const char *host = config->host[0] != '\0' ? config->host : secure->identity;
    unsigned char ip[16] = {0};
    int bracket = config->host[0] == '\0' && uv_inet_pton(AF_INET6, host, ip) == 0;
    size_t length = strlen(host);
    if (length + 3u > sizeof(pool->authority)) { solaris_memory_free(pool); return SOLARIS_EINVAL; }
    if (bracket) { pool->authority[0] = '['; memcpy(pool->authority + 1, host, length); memcpy(pool->authority + 1 + length, "]", 2u); }
    else memcpy(pool->authority, host, length + 1u);
    solaris_status_t rc = solaris_xhttp_between(&pool->crypto, config->concurrency, &pool->concurrency);
    if (rc == SOLARIS_OK) rc = solaris_xhttp_between(&pool->crypto, config->connections, &pool->connections);
    if (rc == SOLARIS_OK) rc = solaris_scope_init(&pool->scope, services->owner, pool_cancelled, pool_done, pool);
    if (rc != SOLARIS_OK) { solaris_memory_free(pool); return rc; }
    solaris_proxy_transport_retain(&pool->secure);
    pool->instance = services->scope;
    solaris_scope_retain(pool->instance);
    pool->references = 1u;
    *state = pool; return SOLARIS_OK;
}
solaris_status_t solaris_xhttp_open(void *state, const solaris_dialer_options_t *options,
    const solaris_stream_callbacks_t *callbacks, void *context, solaris_stream_t **out)
{ return solaris_xhttp_stream_open(state, options, callbacks, context, out); }
/* Memory pressure: what idle_expired would close later, closed now. A client
 * a live stream holds (packet-up between requests) is not idle. */
size_t solaris_xhttp_trim(void *state, uint32_t level)
{
    solaris_xhttp_pool_t *pool = state;
    size_t closed = 0u;
    if (level != SOLARIS_MEMORY_CRITICAL) return 0u;
    for (solaris_xhttp_client_t *c = pool->list; c != NULL; c = c->next)
        if (!c->closed && c->h2 != NULL && c->active == 0u && c->holders == 0u) {
            c->closed = 1; solaris_http2_client_close(c->h2, SOLARIS_OK); closed++;
        }
    return closed;
}
void solaris_xhttp_retain(void *state) { ((solaris_xhttp_pool_t *)state)->references++; }
void solaris_xhttp_retire(void *state) { pool_retire(state); }
void solaris_xhttp_release(void *state)
{
    solaris_xhttp_pool_t *pool = state;
    assert(pool->references != 0u);
    if (--pool->references != 0u) return;
    if (!pool->done) { pool_retire(pool); return; }
    solaris_proxy_transport_clear(&pool->secure);
    solaris_memory_free(pool);
}
void solaris_xhttp_stream_released(solaris_xhttp_pool_t *pool)
{
    assert(pool->streams != 0u);
    pool->streams--;
    pool_check(pool);
}
