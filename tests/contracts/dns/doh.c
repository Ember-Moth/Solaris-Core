/* DoH client contract. Network-facing runs are scripted by tests/support/dns/doh.py
 * against the independent Go HTTP/2 peer; this binary reports facts as JSON and
 * itself enforces the lifecycle invariants (exactly-once deferred completion,
 * owner-thread callbacks, cleanup order, zero budget at exit). */
#include "dns/doh/client.h"
#include "dns/doh/parse.h"
#include "support/runtime/event.h"
#include "solaris_builtin_modules.h"
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define CHECK(x) do { if (!(x)) { fprintf(stderr, "%s:%d: %s\n", __FILE__, __LINE__, #x); abort(); } } while (0)
#define MAX_ITEMS 16

typedef struct env env_t;
typedef struct item {
    env_t *env;
    size_t index;
    char scenario[48];
    uint32_t method;
    uint64_t deadline_ms, cancel_ms, start_ms;
    solaris_dns_wire_t *query;
    solaris_doh_query_t *handle;
    solaris_deadline_t *start_timer, *cancel_timer;
    int accepted, started, finished;
    solaris_status_t start_rc;
    unsigned callbacks;
    solaris_doh_result_t result;
    uint32_t ttls[8];
    size_t ttl_count;
    uint32_t soa_ttl, soa_minimum;
    uint16_t rcode, response_id, answers;
    uint8_t last_octet;
} item_t;
struct env {
    solaris_executor_t *owner;
    solaris_budget_t *budget;
    solaris_scope_t parent;
    solaris_tls_context_t *trust;
    solaris_doh_client_t *client;
    solaris_doh_options_t options;
    item_t items[MAX_ITEMS];
    size_t count, completed;
    solaris_test_event_t finished, stop_ready;
    solaris_deadline_t *control, *linger;
    const char *host, *mode;
    uint16_t port;
    char identity[254], authority[256], path[64];
    uint64_t gap_ms, linger_ms, close_ms, stop_ms, wire_limit, ping_interval, ping_timeout, idle, connect, header_bytes, header_count, stream_limit;
    solaris_status_t close_reason;
    int sequential, carrier, deny, closing, post_close_start, linger_scheduled;
    solaris_status_t create_rc;
    unsigned policy_calls, carrier_opens, on_close_calls, parent_closed_calls, validations;
    int client_closed;
    atomic_size_t allocations, deallocations, calls, failed;
    atomic_int fail_at;
    int fail_request;
};

static void *allocate(void *context, size_t size)
{
    env_t *env = context;
    size_t call = atomic_fetch_add(&env->calls, 1) + 1;
    int fail = atomic_load(&env->fail_at);
    if (fail > 0 && call == (size_t)fail) { atomic_fetch_add(&env->failed, 1); return NULL; }
    void *pointer = malloc(size);
    if (pointer) atomic_fetch_add(&env->allocations, 1);
    return pointer;
}
static void deallocate(void *context, void *pointer)
{ env_t *env = context; atomic_fetch_add(&env->deallocations, 1); free(pointer); }

static solaris_status_t protect_socket(void *context, uintptr_t handle, uint32_t family, uint32_t kind)
{
    (void)handle; (void)family; env_t *env = context;
    CHECK(kind == SOLARIS_SOCKET_TCP);
    ++env->policy_calls;
    return env->deny ? SOLARIS_EACCESS : SOLARIS_OK;
}
static solaris_status_t no_lookup(void *context, solaris_executor_t *owner, const solaris_dns_lookup_view_t *view,
    const solaris_address_t *target, uint64_t deadline, solaris_resolve_fn callback, void *user, void **out)
{ (void)context; (void)owner; (void)view; (void)target; (void)deadline; (void)callback; (void)user; *out = NULL; CHECK(0); return SOLARIS_EACCESS; }
static void no_cancel(void *context, void *request) { (void)context; (void)request; CHECK(0); }
static solaris_status_t carrier_open(void *context, solaris_executor_t *owner, const solaris_dialer_options_t *options,
    const solaris_address_t *peer, const solaris_stream_callbacks_t *callbacks, void *cb_context, solaris_stream_t **out)
{
    env_t *env = context; ++env->carrier_opens;
    CHECK(options->parent_scope && options->parent_scope->owner == owner); /* the cleanup fence reaches the carrier */
    return solaris_dialer_open_stream(owner, options, peer, callbacks, cb_context, out);
}

/* ---- lifecycle plumbing ---- */
static void parent_closed(void *context)
{
    env_t *env = context;
    CHECK(!env->client && env->on_close_calls <= 1);
    ++env->parent_closed_calls; solaris_test_event_signal(&env->finished);
}
static void on_close(void *context)
{
    env_t *env = context;
    CHECK(solaris_executor_is_owner(env->owner));
    /* close is the last event: every accepted query already completed. */
    size_t accepted = 0, callbacks = 0;
    for (size_t i = 0; i < env->count; ++i) { accepted += (size_t)env->items[i].accepted; callbacks += env->items[i].callbacks; }
    CHECK(callbacks == accepted);
    ++env->on_close_calls; env->client_closed = 1; env->client = NULL;
    if (env->control) solaris_deadline_cancel(env->control);
    solaris_scope_cancel(&env->parent);
}
static void linger_fired(void *context, solaris_status_t status);
static void maybe_close(env_t *env)
{
    if (!env->client || env->closing || env->completed != env->count) return;
    if (!solaris_executor_accepting(env->owner)) return; /* executor stop already cancelled the client scope */
    if (env->linger_ms && !env->linger_scheduled) {
        /* Keep the idle client open so the peer can observe frames sent at completion (RST_STREAM). */
        env->linger_scheduled = 1; solaris_scope_retain(&env->parent);
        CHECK(solaris_deadline_start(env->owner, env->linger_ms, linger_fired, env, &env->linger) == SOLARIS_OK);
        return;
    }
    env->closing = 1;
    CHECK(solaris_doh_client_close(env->client, SOLARIS_ECLOSED) == SOLARIS_OK);
    CHECK(solaris_doh_client_close(env->client, SOLARIS_ECLOSED) == SOLARIS_ECLOSED);
}
static void start_item(item_t *item);
static void schedule_start(item_t *item);
static void item_complete(item_t *item)
{
    env_t *env = item->env;
    if (item->finished) return;
    item->finished = 1; ++env->completed;
    if (item->start_timer) solaris_deadline_cancel(item->start_timer);
    if (item->cancel_timer) solaris_deadline_cancel(item->cancel_timer);
    if (env->sequential && item->index + 1 < env->count) {
        item_t *next = &env->items[item->index + 1];
        if (env->gap_ms) { next->start_ms = env->gap_ms; schedule_start(next); }
        else start_item(next);
    }
    maybe_close(env);
}
static void linger_fired(void *context, solaris_status_t status)
{
    env_t *env = context; env->linger = NULL;
    if (status == SOLARIS_OK && env->client && !env->closing) {
        env->linger_ms = 0; maybe_close(env);
    }
    solaris_scope_release(&env->parent);
}
static void start_timer_fired(void *context, solaris_status_t status)
{
    item_t *item = context; item->start_timer = NULL;
    if (status == SOLARIS_OK && !item->started) start_item(item);
    solaris_scope_release(&item->env->parent);
}
static void schedule_start(item_t *item)
{
    solaris_scope_retain(&item->env->parent); /* released by the timer callback */
    CHECK(solaris_deadline_start(item->env->owner, item->start_ms, start_timer_fired, item, &item->start_timer) == SOLARIS_OK);
}
static void cancel_timer_fired(void *context, solaris_status_t status)
{
    item_t *item = context; item->cancel_timer = NULL;
    if (status == SOLARIS_OK && item->handle) CHECK(solaris_doh_query_cancel(item->handle) == SOLARIS_OK);
    solaris_scope_release(&item->env->parent);
}
static void never_done(void *context, solaris_doh_query_t *query, const solaris_doh_result_t *result);
static void control_fired(void *context, solaris_status_t status)
{
    env_t *env = context; env->control = NULL;
    if (status == SOLARIS_OK) {
        if (env->stop_ms) solaris_test_event_signal(&env->stop_ready);
        else if (env->client && !env->closing) {
            env->closing = 1;
            CHECK(solaris_doh_client_close(env->client, env->close_reason) == SOLARIS_OK);
            /* Admission is closed immediately, while the client still exists. */
            solaris_dns_question_t question = {.type = SOLARIS_DNS_A, .class_code = SOLARIS_DNS_IN};
            CHECK(solaris_dns_name_from_text("ok.doh.test", &question.name) == SOLARIS_OK);
            solaris_buffer_t *buffer; solaris_dns_wire_t *wire;
            CHECK(solaris_dns_wire_make_query(env->budget, 0x7777, SOLARIS_DNS_RD, &question, NULL, &buffer) == SOLARIS_OK);
            CHECK(solaris_dns_wire_parse(env->budget, solaris_buffer_data(buffer), solaris_buffer_length(buffer), NULL, &wire, NULL) == SOLARIS_OK);
            solaris_buffer_release(buffer);
            solaris_doh_query_options_t options = {.method = SOLARIS_DOH_POST, .deadline_ns = solaris_executor_now_ns(env->owner) + UINT64_C(1000000000),
                .view = env->options.view};
            solaris_doh_query_t *late = (solaris_doh_query_t *)1;
            env->post_close_start = solaris_doh_query_start(env->client, wire, &options, never_done, NULL, &late);
            CHECK(!late);
            solaris_dns_wire_release(wire);
        }
    }
}

static void never_done(void *context, solaris_doh_query_t *query, const solaris_doh_result_t *result)
{ (void)context; (void)query; (void)result; CHECK(0); }
static void done(void *context, solaris_doh_query_t *query, const solaris_doh_result_t *result)
{
    item_t *item = context; env_t *env = item->env;
    CHECK(query == item->handle && ++item->callbacks == 1);
    CHECK(solaris_executor_is_owner(env->owner));
    CHECK(solaris_doh_query_cancel(query) == SOLARIS_ECLOSED);
    CHECK(result->completed_ns >= result->started_ns && result->duration_ns == result->completed_ns - result->started_ns);
    CHECK(result->view.resolver_revision == 12 && result->view.network_revision == 13 && result->view.selection_revision == 14);
    CHECK(result->view.config_revision == 1000 + item->index && result->view.role == SOLARIS_DNS_CLIENT_QUERY);
    item->result = *result;
    if (result->status == SOLARIS_OK) {
        const solaris_dns_wire_t *response = result->response;
        CHECK(response && result->attempts >= 1 && result->http_status == 200);
        CHECK(solaris_dns_wire_header(response)->id == (uint16_t)(0x1000 + item->index)); /* original ID restored */
        item->response_id = solaris_dns_wire_header(response)->id; item->rcode = solaris_dns_wire_header(response)->rcode;
        item->answers = solaris_dns_wire_header(response)->answers;
        for (size_t i = 0; i < solaris_dns_wire_record_count(response); ++i) {
            const solaris_dns_record_t *record = solaris_dns_wire_record(response, i);
            if (record->section == SOLARIS_DNS_ANSWER && record->type == SOLARIS_DNS_A && item->ttl_count < 8) {
                item->ttls[item->ttl_count++] = record->ttl; item->last_octet = record->value.address[3];
            }
            if (record->section == SOLARIS_DNS_AUTHORITY && record->type == SOLARIS_DNS_SOA) {
                item->soa_ttl = record->ttl; item->soa_minimum = record->value.soa.minimum;
            }
        }
    } else CHECK(!result->response);
    item->handle = NULL;
    item_complete(item);
}
static void start_item(item_t *item)
{
    env_t *env = item->env;
    item->started = 1;
    if (!env->client || env->client_closed) { item->start_rc = SOLARIS_ECLOSED; item_complete(item); return; }
    solaris_doh_query_options_t options = {.method = item->method,
        .deadline_ns = solaris_executor_now_ns(env->owner) + item->deadline_ms * UINT64_C(1000000), .parent_scope = &env->parent,
        .view = {.role = SOLARIS_DNS_CLIENT_QUERY, .config_revision = 1000 + item->index, .resolver_revision = 12,
            .network_revision = 13, .selection_revision = 14}};
    solaris_status_t rc = solaris_doh_query_start(env->client, item->query, &options, done, item, &item->handle);
    if (rc != SOLARIS_OK) { CHECK(!item->handle); item->start_rc = rc; item_complete(item); return; }
    item->accepted = 1;
    if (item->cancel_ms) {
        solaris_scope_retain(&env->parent);
        CHECK(solaris_deadline_start(env->owner, item->cancel_ms, cancel_timer_fired, item, &item->cancel_timer) == SOLARIS_OK);
    }
}

/* ---- option helpers ---- */
static void base_options(env_t *env, solaris_doh_options_t *options)
{
    solaris_doh_options_init(options);
    CHECK(solaris_address_parse(env->host, env->port, &options->peer) == SOLARIS_OK);
    options->trust = env->trust; options->identity = env->identity;
    options->authority = env->authority[0] ? env->authority : NULL; options->path = env->path[0] ? env->path : NULL;
    options->egress_id = 7;
    options->view = (solaris_dns_lookup_view_t){.role = SOLARIS_DNS_CLIENT_QUERY, .config_revision = 11, .resolver_revision = 12,
        .network_revision = 13, .selection_revision = 14};
    options->dialer.prepare_socket = protect_socket; options->dialer.policy_context = env;
    options->dialer.lookup = (solaris_dns_lookup_t){env, no_lookup, no_cancel};
    if (env->carrier) options->carrier = (solaris_stream_factory_t){env, carrier_open};
    options->wire_limits.message_bytes = env->wire_limit;
    options->stream_limit = (uint32_t)env->stream_limit; options->header_bytes_limit = env->header_bytes;
    options->header_count_limit = (uint32_t)env->header_count;
    options->connect_timeout_ms = env->connect; options->idle_timeout_ms = env->idle;
    options->ping_interval_ms = env->ping_interval; options->ping_timeout_ms = env->ping_timeout;
    options->parent_scope = &env->parent; options->on_close = on_close; options->context = env;
}
static void expect_invalid(env_t *env, const solaris_doh_options_t *options)
{
    solaris_doh_client_t *client = (solaris_doh_client_t *)1;
    solaris_status_t rc = solaris_doh_client_create(env->owner, options, &client);
    CHECK(rc == SOLARIS_EINVAL && client == NULL);
    ++env->validations;
}
static void validate_mode(env_t *env)
{
    solaris_doh_options_t o;
    base_options(env, &o); o.trust = NULL; expect_invalid(env, &o);
    base_options(env, &o); o.identity = NULL; expect_invalid(env, &o);
    base_options(env, &o); o.identity = "bad name"; expect_invalid(env, &o);
    base_options(env, &o); o.identity = ""; expect_invalid(env, &o);
    base_options(env, &o); o.peer.port = 0; expect_invalid(env, &o);
    base_options(env, &o); CHECK(solaris_address_parse("localhost", 443, &o.peer) == SOLARIS_OK); expect_invalid(env, &o); /* no OS lookup */
    base_options(env, &o); o.path = "dns-query"; expect_invalid(env, &o);
    base_options(env, &o); o.path = "/a?x=1"; expect_invalid(env, &o);
    base_options(env, &o); o.path = "/a#f"; expect_invalid(env, &o);
    base_options(env, &o); o.path = "/a/../b"; expect_invalid(env, &o);
    base_options(env, &o); o.path = "/a b"; expect_invalid(env, &o);
    base_options(env, &o); o.authority = "user@host"; expect_invalid(env, &o);
    base_options(env, &o); o.authority = "host:0"; expect_invalid(env, &o);
    base_options(env, &o); o.authority = "host:65536"; expect_invalid(env, &o);
    base_options(env, &o); o.authority = ""; expect_invalid(env, &o);
    base_options(env, &o); o.authority = "a b"; expect_invalid(env, &o);
    base_options(env, &o); o.view.role = 0; expect_invalid(env, &o);
    base_options(env, &o); o.view.role = 6; expect_invalid(env, &o);
    base_options(env, &o); o.stream_limit = 129; expect_invalid(env, &o);
    base_options(env, &o); o.header_count_limit = 257; expect_invalid(env, &o);
    base_options(env, &o); o.header_bytes_limit = 100; expect_invalid(env, &o);
    base_options(env, &o); o.header_bytes_limit = 65537; expect_invalid(env, &o);
    base_options(env, &o); o.queued_bytes_limit = 100; expect_invalid(env, &o);
    base_options(env, &o); o.codec_bytes_limit = 1024; expect_invalid(env, &o);
    base_options(env, &o); o.codec_bytes_limit = 9u * 1024u * 1024u; expect_invalid(env, &o);
    base_options(env, &o); o.dialer.pending_byte_limit = 1024; expect_invalid(env, &o);
    base_options(env, &o); o.wire_limits.message_bytes = 4; expect_invalid(env, &o);
    base_options(env, &o); o.wire_limits.message_bytes = 70000; expect_invalid(env, &o);
    base_options(env, &o); o.idle_timeout_ms = UINT64_MAX; expect_invalid(env, &o);
    /* Query-start rejections on a live client leave out == NULL and never call back. */
    base_options(env, &o); o.parent_scope = NULL; o.on_close = NULL;
    solaris_doh_client_t *client = NULL;
    CHECK(solaris_doh_client_create(env->owner, &o, &client) == SOLARIS_OK && client);
    solaris_doh_query_options_t q = {.method = SOLARIS_DOH_POST, .deadline_ns = solaris_executor_now_ns(env->owner) + UINT64_C(1000000000), .view = o.view};
    solaris_doh_query_t *handle = (solaris_doh_query_t *)1;
    item_t *item = &env->items[0];
    q.method = 2; CHECK(solaris_doh_query_start(client, item->query, &q, done, item, &handle) == SOLARIS_EINVAL && !handle); q.method = 0;
    handle = (solaris_doh_query_t *)1; q.deadline_ns = 1; CHECK(solaris_doh_query_start(client, item->query, &q, done, item, &handle) == SOLARIS_ETIMEDOUT && !handle);
    q.deadline_ns = solaris_executor_now_ns(env->owner) + UINT64_C(1000000000);
    handle = (solaris_doh_query_t *)1; q.view.resolver_revision = 99; CHECK(solaris_doh_query_start(client, item->query, &q, done, item, &handle) == SOLARIS_EINVAL && !handle);
    q.view.resolver_revision = 12; handle = (solaris_doh_query_t *)1; q.view.network_revision = 99;
    CHECK(solaris_doh_query_start(client, item->query, &q, done, item, &handle) == SOLARIS_EINVAL && !handle);
    q.view.network_revision = 13; handle = (solaris_doh_query_t *)1; q.view.selection_revision = 99;
    CHECK(solaris_doh_query_start(client, item->query, &q, done, item, &handle) == SOLARIS_EINVAL && !handle);
    q.view.selection_revision = 14; handle = (solaris_doh_query_t *)1; q.view.role = 0;
    CHECK(solaris_doh_query_start(client, item->query, &q, done, item, &handle) == SOLARIS_EINVAL && !handle);
    q.view.role = SOLARIS_DNS_CLIENT_QUERY;
    CHECK(solaris_doh_query_start(client, item->query, &q, NULL, item, &handle) == SOLARIS_EINVAL);
    CHECK(solaris_doh_client_close(client, SOLARIS_OK) == SOLARIS_EINVAL); /* a reason is mandatory and must be terminal */
    CHECK(solaris_doh_client_close(client, SOLARIS_EIO) == SOLARIS_EINVAL);
    CHECK(solaris_doh_client_close(client, SOLARIS_ECANCELLED) == SOLARIS_OK);
    CHECK(solaris_doh_client_close(client, SOLARIS_ECANCELLED) == SOLARIS_ECLOSED);
    handle = (solaris_doh_query_t *)1; /* after close: rejected while the client object may still exist */
    CHECK(solaris_doh_query_start(client, item->query, &q, done, item, &handle) == SOLARIS_ECLOSED && !handle);
    ++env->validations;
}
static void keymatch_mode(env_t *env)
{
    solaris_doh_options_t o, b;
    base_options(env, &o); o.on_close = NULL; o.parent_scope = NULL;
    solaris_doh_client_t *client = NULL;
    CHECK(solaris_doh_client_create(env->owner, &o, &client) == SOLARIS_OK);
    base_options(env, &b); CHECK(solaris_doh_client_key_matches(client, &b) == 1);
    /* Identical key spelled differently: defaults resolve to the same path/authority. */
    base_options(env, &b); b.path = "/dns-query"; b.authority = NULL;
    char expected[sizeof(env->identity) + 8]; (void)snprintf(expected, sizeof(expected), "%s:%u", env->identity, (unsigned)env->port);
    b.authority = expected; CHECK(solaris_doh_client_key_matches(client, &b) == 1);
    /* Not part of the key: role, config revision, limits, timeouts, callbacks, parent scope. */
    base_options(env, &b); b.view.role = SOLARIS_DNS_BOOTSTRAP; b.view.config_revision = 999; CHECK(solaris_doh_client_key_matches(client, &b) == 1);
    base_options(env, &b); b.stream_limit = 3; b.header_bytes_limit = 4096; b.queued_bytes_limit = 100000; b.codec_bytes_limit = 300000;
    b.connect_timeout_ms = 77; b.idle_timeout_ms = 88; b.ping_interval_ms = 99; b.ping_timeout_ms = 11; b.header_count_limit = 8;
    b.wire_limits.message_bytes = 4096; b.on_close = NULL; b.context = NULL; b.parent_scope = NULL; CHECK(solaris_doh_client_key_matches(client, &b) == 1);
    /* Part of the key. */
    base_options(env, &b); b.view.resolver_revision = 13; CHECK(solaris_doh_client_key_matches(client, &b) == 0);
    base_options(env, &b); b.view.network_revision = 14; CHECK(solaris_doh_client_key_matches(client, &b) == 0);
    base_options(env, &b); b.view.selection_revision = 15; CHECK(solaris_doh_client_key_matches(client, &b) == 0);
    base_options(env, &b); b.egress_id = 8; CHECK(solaris_doh_client_key_matches(client, &b) == 0);
    base_options(env, &b); b.peer.port = (uint16_t)(env->port + 1); CHECK(solaris_doh_client_key_matches(client, &b) == 0);
    base_options(env, &b); CHECK(solaris_address_parse("127.0.0.2", env->port, &b.peer) == SOLARIS_OK); CHECK(solaris_doh_client_key_matches(client, &b) == 0);
    base_options(env, &b); b.identity = "other.test"; CHECK(solaris_doh_client_key_matches(client, &b) == 0);
    base_options(env, &b); b.authority = "other.test"; CHECK(solaris_doh_client_key_matches(client, &b) == 0);
    base_options(env, &b); b.path = "/other"; CHECK(solaris_doh_client_key_matches(client, &b) == 0);
    base_options(env, &b); b.carrier = (solaris_stream_factory_t){env, carrier_open}; CHECK(solaris_doh_client_key_matches(client, &b) == 0);
    base_options(env, &b); b.dialer.policy_context = &b; CHECK(solaris_doh_client_key_matches(client, &b) == 0);
    base_options(env, &b); b.dialer.prepare_socket = NULL; CHECK(solaris_doh_client_key_matches(client, &b) == 0);
    base_options(env, &b); b.trust = (solaris_tls_context_t *)&b; CHECK(solaris_doh_client_key_matches(client, &b) == 0); /* identity compare only */
    base_options(env, &b); b.trust = NULL; CHECK(solaris_doh_client_key_matches(client, &b) == 0);
    base_options(env, &b); b.identity = "bad name"; CHECK(solaris_doh_client_key_matches(client, &b) == 0); /* invalid options never match */
    CHECK(solaris_doh_client_key_matches(NULL, &b) == 0 && solaris_doh_client_key_matches(client, NULL) == 0);
    CHECK(solaris_doh_client_close(client, SOLARIS_ECLOSED) == SOLARIS_OK);
}

/* ---- main flow ---- */
static void begin(void *context, solaris_status_t status)
{
    env_t *env = context; CHECK(status == SOLARIS_OK);
    CHECK(solaris_scope_init(&env->parent, env->owner, NULL, parent_closed, env) == SOLARIS_OK);
    if (env->mode && !strcmp(env->mode, "validate")) { validate_mode(env); solaris_scope_cancel(&env->parent); return; }
    if (env->mode && !strcmp(env->mode, "keymatch")) { keymatch_mode(env); solaris_scope_cancel(&env->parent); return; }
    if (env->fail_request > 0) { atomic_store(&env->calls, 0); atomic_store(&env->fail_at, env->fail_request); }
    base_options(env, &env->options);
    env->create_rc = solaris_doh_client_create(env->owner, &env->options, &env->client);
    memset(env->identity, 0xee, sizeof(env->identity)); memset(env->authority, 0xee, sizeof(env->authority));
    memset(env->path, 0xee, sizeof(env->path)); /* the client owns independent copies */
    if (env->create_rc != SOLARIS_OK) {
        CHECK(!env->client);
        for (size_t i = 0; i < env->count; ++i) { env->items[i].start_rc = env->create_rc; env->items[i].started = 1; env->items[i].finished = 1; }
        env->completed = env->count; solaris_scope_cancel(&env->parent); return;
    }
    env->options.identity = NULL; env->options.authority = NULL; env->options.path = NULL;
    if (env->close_ms || env->stop_ms) {
        CHECK(solaris_deadline_start(env->owner, env->close_ms ? env->close_ms : env->stop_ms, control_fired, env, &env->control) == SOLARIS_OK);
    }
    for (size_t i = 0; i < env->count; ++i) {
        item_t *item = &env->items[i];
        if (env->sequential && i) break;
        if (item->start_ms) schedule_start(item); else start_item(item);
        if (!env->client) break;
    }
    maybe_close(env);
}

static int parse_spec(env_t *env, const char *text)
{
    /* scenario[:P|G[:deadline_ms[:cancel_ms[:start_ms]]]] */
    CHECK(env->count < MAX_ITEMS);
    item_t *item = &env->items[env->count]; item->env = env; item->index = env->count; item->deadline_ms = 3000;
    char copy[128]; CHECK(strlen(text) < sizeof(copy)); memcpy(copy, text, strlen(text) + 1);
    char *fields[5] = {copy, NULL, NULL, NULL, NULL}; size_t n = 1;
    for (char *p = copy; *p && n < 5; ++p) if (*p == ':') { *p = '\0'; fields[n++] = p + 1; }
    CHECK(strlen(fields[0]) < sizeof(item->scenario)); memcpy(item->scenario, fields[0], strlen(fields[0]) + 1);
    item->method = n > 1 && fields[1][0] == 'G' ? SOLARIS_DOH_GET : SOLARIS_DOH_POST;
    if (n > 2 && fields[2][0]) item->deadline_ms = strtoull(fields[2], NULL, 10);
    if (n > 3 && fields[3][0]) item->cancel_ms = strtoull(fields[3], NULL, 10);
    if (n > 4 && fields[4][0]) item->start_ms = strtoull(fields[4], NULL, 10);
    char name[160]; (void)snprintf(name, sizeof(name), "%s.doh.test", item->scenario);
    solaris_dns_question_t question = {.type = SOLARIS_DNS_A, .class_code = SOLARIS_DNS_IN};
    CHECK(solaris_dns_name_from_text(name, &question.name) == SOLARIS_OK);
    solaris_buffer_t *buffer;
    CHECK(solaris_dns_wire_make_query(env->budget, (uint16_t)(0x1000 + env->count), SOLARIS_DNS_RD, &question, NULL, &buffer) == SOLARIS_OK);
    CHECK(solaris_dns_wire_parse(env->budget, solaris_buffer_data(buffer), solaris_buffer_length(buffer), NULL, &item->query, NULL) == SOLARIS_OK);
    solaris_buffer_release(buffer);
    return (int)(++env->count);
}

/* ---- pure helpers and wire aging (no network) ---- */
static void parse_tests(env_t *env)
{
    uint32_t age = 7; uint64_t length = 7;
    static const struct { const char *text; int ok; uint32_t value; } ages[] = {
        {"0", 1, 0}, {"20", 1, 20}, {" 20 ", 1, 20}, {"\t7\t", 1, 7}, {"007", 1, 7}, {"4294967295", 1, UINT32_MAX},
        {"4294967296", 1, UINT32_MAX}, {"99999999999999999999999999999999", 1, UINT32_MAX},
        {"", 0, 0}, {" ", 0, 0}, {"-1", 0, 0}, {"+1", 0, 0}, {"1.5", 0, 0}, {"1,2", 0, 0}, {"0x10", 0, 0}, {"1 2", 0, 0},
        {"abc", 0, 0}, {"1\n", 0, 0}, {"\xd9\xa1", 0, 0}, {"1e3", 0, 0}};
    for (size_t i = 0; i < sizeof(ages) / sizeof(ages[0]); ++i) {
        solaris_status_t rc = doh_parse_age(ages[i].text, strlen(ages[i].text), &age);
        CHECK(ages[i].ok ? rc == SOLARIS_OK && age == ages[i].value : rc == SOLARIS_EINVAL && age == 0);
    }
    CHECK(doh_parse_age("1\0" "2", 3, &age) == SOLARIS_EINVAL && doh_parse_age(NULL, 0, &age) == SOLARIS_EINVAL && doh_parse_age("1", 1, NULL) == SOLARIS_EINVAL);
    CHECK(doh_parse_length("0", 1, &length) == SOLARIS_OK && length == 0);
    CHECK(doh_parse_length(" 123 ", 5, &length) == SOLARIS_OK && length == 123);
    CHECK(doh_parse_length("18446744073709551615", 20, &length) == SOLARIS_OK && length == UINT64_MAX);
    CHECK(doh_parse_length("18446744073709551616", 20, &length) == SOLARIS_EOVERFLOW && length == 0);
    CHECK(doh_parse_length("184467440737095516150", 21, &length) == SOLARIS_EOVERFLOW);
    CHECK(doh_parse_length("-1", 2, &length) == SOLARIS_EINVAL && doh_parse_length("", 0, &length) == SOLARIS_EINVAL && doh_parse_length("1a", 2, &length) == SOLARIS_EINVAL);
    static const struct { const char *text; size_t length; int ok; } types[] = {
        {"application/dns-message", 23, 1}, {"Application/DNS-Message", 23, 1}, {" application/dns-message\t", 25, 1},
        {"application/dns-message;", 24, 0}, {"application/dns-message; charset=utf-8", 38, 0}, {"application/dns-messages", 24, 0},
        {"application/dns-messag", 22, 0}, {"", 0, 0}, {"text/html", 9, 0}, {"application/dns-message, application/dns-message", 48, 0},
        {"application/dns-message\0", 24, 0}, {"*/*", 3, 0}, {"application/dns-json", 20, 0}};
    for (size_t i = 0; i < sizeof(types) / sizeof(types[0]); ++i) CHECK(doh_media_type_valid(types[i].text, types[i].length) == types[i].ok);
    static const struct { const char *text; int ok; } paths[] = {
        {"/dns-query", 1}, {"/", 1}, {"/a/b", 1}, {"/a%2Fb", 1}, {"/a%2", 0}, {"/a%zz", 0}, {"//", 0}, {"", 0}, {"dns", 0}, {"/a?b", 0},
        {"/a#b", 0}, {"/./a", 0}, {"/a/../b", 0}, {"/a/..", 0}, {"/a b", 0}, {"/\x01", 0}, {"/.well-known/dns", 1}, {"/..a", 1}, {"/a/", 1}, {"/a\\b", 0}};
    for (size_t i = 0; i < sizeof(paths) / sizeof(paths[0]); ++i) CHECK(doh_path_valid(paths[i].text, strlen(paths[i].text)) == paths[i].ok);
    static const struct { const char *text; int ok; } authorities[] = {
        {"localhost", 1}, {"localhost:8443", 1}, {"127.0.0.1:443", 1}, {"[::1]", 1}, {"[::1]:853", 1}, {"[::ffff:1.2.3.4]:1", 1}, {"[::1", 0},
        {"::1", 0}, {"a@b", 0}, {"host:", 0}, {"host:0", 0}, {"host:65536", 0}, {"host:65535", 1}, {"", 0}, {"a..b", 0}, {".a", 0},
        {"a b", 0}, {"[]", 0}, {"[::1]x", 0}, {"[fe80::1%25eth0]", 0}, {"a/b", 0}, {"host:1:2", 0}, {"[1]:80", 0}};
    for (size_t i = 0; i < sizeof(authorities) / sizeof(authorities[0]); ++i) CHECK(doh_authority_valid(authorities[i].text, strlen(authorities[i].text)) == authorities[i].ok);
    static const struct { const char *plain, *encoded; } vectors[] = {
        {"", ""}, {"f", "Zg"}, {"fo", "Zm8"}, {"foo", "Zm9v"}, {"foob", "Zm9vYg"}, {"fooba", "Zm9vYmE"}, {"foobar", "Zm9vYmFy"}};
    for (size_t i = 0; i < sizeof(vectors) / sizeof(vectors[0]); ++i) {
        char out[32]; uint8_t back[32]; size_t written = 99, plain = strlen(vectors[i].plain);
        CHECK(doh_base64url_length(plain) == strlen(vectors[i].encoded));
        CHECK(doh_base64url_encode((const uint8_t *)vectors[i].plain, plain, out) == strlen(vectors[i].encoded) && !memcmp(out, vectors[i].encoded, strlen(vectors[i].encoded)));
        CHECK(doh_base64url_decode(vectors[i].encoded, strlen(vectors[i].encoded), back, sizeof(back), &written) == SOLARIS_OK && written == plain && !memcmp(back, vectors[i].plain, plain));
    }
    { uint8_t raw[2] = {0xfb, 0xff}, back[2]; char out[4]; size_t written;
      CHECK(doh_base64url_encode(raw, 2, out) == 3 && !memcmp(out, "-_8", 3));
      CHECK(doh_base64url_decode("-_8", 3, back, 2, &written) == SOLARIS_OK && written == 2 && !memcmp(raw, back, 2)); }
    static const char *bad[] = {"Zg==", "Zh", "Z", "Zm+v", "Zm/v", " Zg", "Zg ", "Zm9v\n", "Zm9vY", "Zm 9v", "=", "Zm9=", "Z!"};
    for (size_t i = 0; i < sizeof(bad) / sizeof(bad[0]); ++i) { uint8_t back[16]; size_t written = 5; CHECK(doh_base64url_decode(bad[i], strlen(bad[i]), back, sizeof(back), &written) == SOLARIS_EINVAL && written == 0); }
    { uint8_t back[1]; size_t written; CHECK(doh_base64url_decode("Zm9v", 4, back, 1, &written) == SOLARIS_EMSGSIZE && written == 0); }
    for (size_t size = 0; size < 200; ++size) { /* round trip every residue class and the DNS size range */
        uint8_t raw[200], back[200]; char text[300]; size_t written;
        for (size_t i = 0; i < size; ++i) raw[i] = (uint8_t)(i * 37u + size);
        CHECK(doh_base64url_encode(raw, size, text) == doh_base64url_length(size));
        CHECK(doh_base64url_decode(text, doh_base64url_length(size), back, sizeof(back), &written) == SOLARIS_OK && written == size && !memcmp(raw, back, size));
    }
    /* Wire aging: positive TTLs and RFC 2308 negative lifetime min(TTL, MINIMUM). */
    solaris_dns_question_t question = {.type = SOLARIS_DNS_A, .class_code = SOLARIS_DNS_IN};
    CHECK(solaris_dns_name_from_text("aged.doh.test", &question.name) == SOLARIS_OK);
    solaris_buffer_t *buffer; solaris_dns_wire_t *query;
    CHECK(solaris_dns_wire_make_query(env->budget, 0x4242, SOLARIS_DNS_RD, &question, NULL, &buffer) == SOLARIS_OK);
    CHECK(solaris_dns_wire_parse(env->budget, solaris_buffer_data(buffer), solaris_buffer_length(buffer), NULL, &query, NULL) == SOLARIS_OK);
    solaris_buffer_release(buffer);
    static const struct { uint32_t answer_ttl, soa_ttl, minimum, age, answer_after, soa_after; } cases[] = {
        {100, 300, 60, 0, 100, 300}, {100, 300, 60, 20, 80, 40}, {100, 300, 60, 500, 0, 0}, {100, 300, 400, 50, 50, 250},
        {100, 30, 60, 50, 50, 0}, {5, 300, 60, UINT32_MAX, 0, 0}, {100, 300, 60, 60, 40, 0}, {100, 300, 0, 10, 90, 0}};
    for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); ++i) {
        solaris_dns_record_t records[2]; memset(records, 0, sizeof(records));
        records[0].type = SOLARIS_DNS_A; records[0].class_code = SOLARIS_DNS_IN; records[0].ttl = cases[i].answer_ttl;
        records[0].section = SOLARIS_DNS_ANSWER; records[0].kind = SOLARIS_DNS_RDATA_ADDRESS; records[0].value.address[0] = 127; records[0].value.address[3] = 42;
        records[0].name = question.name;
        records[1].type = SOLARIS_DNS_SOA; records[1].class_code = SOLARIS_DNS_IN; records[1].ttl = cases[i].soa_ttl;
        records[1].section = SOLARIS_DNS_AUTHORITY; records[1].kind = SOLARIS_DNS_RDATA_SOA; records[1].name = question.name;
        CHECK(solaris_dns_name_from_text("ns.doh.test", &records[1].value.soa.primary) == SOLARIS_OK);
        CHECK(solaris_dns_name_from_text("hostmaster.doh.test", &records[1].value.soa.mailbox) == SOLARIS_OK);
        records[1].value.soa.serial = 1; records[1].value.soa.refresh = 3600; records[1].value.soa.retry = 600;
        records[1].value.soa.expire = 86400; records[1].value.soa.minimum = cases[i].minimum;
        solaris_buffer_t *response; solaris_dns_wire_t *source, *aged;
        CHECK(solaris_dns_wire_make_response(env->budget, query, 0, 0, records, 2, &response) == SOLARIS_OK);
        CHECK(solaris_dns_wire_parse(env->budget, solaris_buffer_data(response), solaris_buffer_length(response), NULL, &source, NULL) == SOLARIS_OK);
        solaris_buffer_release(response);
        solaris_buffer_t *rewritten;
        CHECK(solaris_dns_wire_rewrite_aged(source, env->budget, 0x1111, cases[i].age, &rewritten) == SOLARIS_OK);
        CHECK(solaris_dns_wire_parse(env->budget, solaris_buffer_data(rewritten), solaris_buffer_length(rewritten), NULL, &aged, NULL) == SOLARIS_OK);
        solaris_buffer_release(rewritten);
        CHECK(solaris_dns_wire_header(aged)->id == 0x1111);
        CHECK(solaris_dns_wire_record_count(aged) == 2);
        CHECK(solaris_dns_wire_record(aged, 0)->ttl == cases[i].answer_after);
        CHECK(solaris_dns_wire_record(aged, 1)->ttl == cases[i].soa_after);
        CHECK(solaris_dns_wire_record(aged, 1)->value.soa.minimum == cases[i].minimum); /* RDATA is never edited */
        /* The consumer-visible negative lifetime shrinks by exactly Age (saturating). */
        if (cases[i].age) {
            uint32_t before = cases[i].soa_ttl < cases[i].minimum ? cases[i].soa_ttl : cases[i].minimum;
            uint32_t after = solaris_dns_wire_record(aged, 1)->ttl < cases[i].minimum ? solaris_dns_wire_record(aged, 1)->ttl : cases[i].minimum;
            CHECK(after == (before > cases[i].age ? before - cases[i].age : 0));
        }
        solaris_dns_wire_release(source); solaris_dns_wire_release(aged);
    }
    solaris_dns_wire_release(query);
}

int main(int argc, char **argv)
{
    if (argc == 2 && !strcmp(argv[1], "--capabilities")) {
        printf("{\"tls\":%s,\"doh\":%s}\n", SOLARIS_HAS_TLS ? "true" : "false", SOLARIS_HAS_DNS_DOH ? "true" : "false"); return 0;
    }
    env_t *envp = calloc(1, sizeof(*envp)); CHECK(envp);
    env_t *env = envp;
    solaris_runtime_services_t services; solaris_runtime_services_init(&services);
    services.context = env; services.allocate = allocate; services.deallocate = deallocate;
    CHECK(solaris_budget_create(16u * 1024u * 1024u, &services, &env->budget) == SOLARIS_OK);
    if (argc == 2 && !strcmp(argv[1], "--parse")) {
        parse_tests(env);
        CHECK(solaris_budget_used(env->budget) == 0); solaris_budget_release(env->budget);
        CHECK(atomic_load(&env->allocations) == atomic_load(&env->deallocations));
        printf("{\"parse\":\"ok\"}\n"); free(envp); return 0;
    }
    CHECK(argc >= 5);
    env->host = argv[1]; env->port = (uint16_t)strtoul(argv[2], NULL, 10);
    (void)snprintf(env->identity, sizeof(env->identity), "localhost");
    env->wire_limit = 0; env->close_reason = SOLARIS_ECLOSED;
    solaris_executor_options_t executor = {.id = 0, .queue_capacity = 64, .resource_limit = 256, .budget = env->budget, .services = &services};
    CHECK(solaris_executor_create(&executor, &env->owner) == SOLARIS_OK);
    CHECK(solaris_test_event_init(&env->finished, 0) == 0 && solaris_test_event_init(&env->stop_ready, 0) == 0);
    FILE *file = fopen(argv[3], "rb"); CHECK(file);
    char *pem = malloc(262145); CHECK(pem);
    size_t size = fread(pem, 1, 262145, file); CHECK(!ferror(file) && feof(file) && size && size <= 262144); fclose(file);
    CHECK(solaris_tls_context_create(env->budget, pem, size, &env->trust) == SOLARIS_OK);
    memset(pem, 0, size); free(pem);
    int i = 4;
    for (; i < argc && strcmp(argv[i], "--"); ++i) {
        const char *flag = argv[i], *eq = strchr(flag, '='); size_t n = eq ? (size_t)(eq - flag) : strlen(flag);
        const char *value = eq ? eq + 1 : "";
#define IS(name) (n == strlen(name) && !strncmp(flag, name, n))
        if (IS("mode")) env->mode = value;
        else if (IS("identity")) (void)snprintf(env->identity, sizeof(env->identity), "%s", value);
        else if (IS("authority")) (void)snprintf(env->authority, sizeof(env->authority), "%s", value);
        else if (IS("path")) (void)snprintf(env->path, sizeof(env->path), "%s", value);
        else if (IS("wire-limit")) env->wire_limit = strtoull(value, NULL, 10);
        else if (IS("ping-interval")) env->ping_interval = strtoull(value, NULL, 10);
        else if (IS("ping-timeout")) env->ping_timeout = strtoull(value, NULL, 10);
        else if (IS("idle")) env->idle = strtoull(value, NULL, 10);
        else if (IS("connect")) env->connect = strtoull(value, NULL, 10);
        else if (IS("stream-limit")) env->stream_limit = strtoull(value, NULL, 10);
        else if (IS("header-bytes")) env->header_bytes = strtoull(value, NULL, 10);
        else if (IS("header-count")) env->header_count = strtoull(value, NULL, 10);
        else if (IS("gap")) env->gap_ms = strtoull(value, NULL, 10);
        else if (IS("linger")) env->linger_ms = strtoull(value, NULL, 10);
        else if (IS("sequential")) env->sequential = 1;
        else if (IS("carrier")) env->carrier = 1;
        else if (IS("deny")) env->deny = 1;
        else if (IS("close-at")) env->close_ms = strtoull(value, NULL, 10);
        else if (IS("close-reason")) env->close_reason = (solaris_status_t)strtol(value, NULL, 10);
        else if (IS("stop-at")) env->stop_ms = strtoull(value, NULL, 10);
        else if (IS("fail-alloc")) env->fail_request = atoi(value);
        else { fprintf(stderr, "unknown flag %s\n", flag); return 2; }
#undef IS
    }
    for (++i; i < argc; ++i) (void)parse_spec(env, argv[i]);
    if (env->mode && (!strcmp(env->mode, "validate") || !strcmp(env->mode, "keymatch")) && !env->count) (void)parse_spec(env, "ok");
    CHECK(solaris_executor_activate(env->owner, 1) == SOLARIS_OK);
    CHECK(solaris_executor_post(env->owner, begin, env) == SOLARIS_OK);
    if (env->stop_ms) { solaris_test_event_wait(&env->stop_ready); CHECK(solaris_executor_begin_quiesce(env->owner) == SOLARIS_OK); }
    solaris_test_event_wait(&env->finished);
    CHECK(solaris_executor_quiesce(env->owner) == SOLARIS_OK);
    CHECK(solaris_executor_destroy(env->owner) == SOLARIS_OK);
    unsigned accepted = 0, callbacks = 0;
    for (size_t k = 0; k < env->count; ++k) { accepted += (unsigned)env->items[k].accepted; callbacks += env->items[k].callbacks; }
    CHECK(callbacks == accepted);
    if (env->create_rc == SOLARIS_OK && !(env->mode)) CHECK(env->on_close_calls == 1 && env->parent_closed_calls == 1);
    solaris_tls_context_release(env->trust);
    for (size_t k = 0; k < env->count; ++k) solaris_dns_wire_release(env->items[k].query);
    CHECK(solaris_budget_used(env->budget) == 0);
    solaris_budget_release(env->budget);
    CHECK(atomic_load(&env->allocations) == atomic_load(&env->deallocations));
    printf("{\"create\":%d,\"on_close\":%u,\"parent_closed\":%u,\"policy_calls\":%u,\"carrier_opens\":%u,\"allocation_failures\":%zu,"
        "\"post_close_start\":%d,\"validations\":%u,\"accepted\":%u,\"callbacks\":%u,\"queries\":[",
        env->create_rc, env->on_close_calls, env->parent_closed_calls, env->policy_calls, env->carrier_opens, atomic_load(&env->failed),
        env->post_close_start, env->validations, accepted, callbacks);
    for (size_t k = 0; k < env->count; ++k) {
        item_t *item = &env->items[k];
        printf("%s{\"scenario\":\"%s\",\"method\":%u,\"start_rc\":%d,\"accepted\":%d,\"callbacks\":%u,\"status\":%d,\"http_status\":%u,"
            "\"age\":%u,\"attempts\":%u,\"duration_ms\":%llu,\"id\":%u,\"rcode\":%u,\"answers\":%u,\"last_octet\":%u,\"soa_ttl\":%u,\"soa_minimum\":%u,\"ttls\":[",
            k ? "," : "", item->scenario, item->method, item->start_rc, item->accepted, item->callbacks, item->result.status,
            item->result.http_status, item->result.http_age, item->result.attempts, (unsigned long long)(item->result.duration_ns / 1000000u),
            item->response_id, item->rcode, item->answers, item->last_octet, item->soa_ttl, item->soa_minimum);
        for (size_t t = 0; t < item->ttl_count; ++t) printf("%s%u", t ? "," : "", item->ttls[t]);
        printf("]}");
    }
    printf("]}\n");
    solaris_test_event_destroy(&env->finished); solaris_test_event_destroy(&env->stop_ready);
    free(envp);
    return 0;
}
