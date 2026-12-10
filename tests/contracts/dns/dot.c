#include "dns/dot/client.h"
#include "support/runtime/event.h"
#include "solaris_builtin_modules.h"
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* One scenario per process: a scripted sequence over pooled DoT clients against
 * an independent Python peer. The C side asserts the contract invariants that
 * hold for every scenario (exactly-once, owner-thread, deferred delivery,
 * restored IDs, zero leaks) and prints facts the driver compares with the
 * peer's own view of the wire. */
#define CHECK(x) do { if (!(x)) { fprintf(stderr, "%s:%d: %s\n", __FILE__, __LINE__, #x); abort(); } } while (0)
enum { MAX_CLIENTS = 8, MAX_SLOTS = 32, MAX_WIRES = 16, SCRATCH_SLOT = MAX_SLOTS - 1, QUERY_ID = 0x7777 };
enum { PREPARE_CLOSES_CLIENT = 1 }; /* statuses are never positive */
enum { OP_CLIENT, OP_START, OP_WAIT, OP_WAIT_SLOT, OP_SLEEP, OP_CANCEL, OP_CLOSE, OP_ARM, OP_KEYS, OP_REJECTS, OP_HOOK, OP_STOP };
enum {
    V_TRUST2 = 1, V_WRONG_CA = 2, V_WRONG_NAME = 4, V_EGRESS = 8, V_NUMERIC_ID = 16, V_NETWORK = 32, V_RESOLVER = 64,
    V_PIPE1 = 128, V_IDLE = 256, V_FAULT = 512, V_SMALL = 1024, V_QUEUE2 = 2048, V_CONFIG_ROLE = 4096, V_RETIRE = 8192
};
typedef struct step { int op, a, b, c, d; } step_t;
typedef struct scenario { const char *name; const step_t *steps; size_t count; solaris_status_t prepare; } scenario_t;
typedef struct env env_t;
typedef struct slot {
    env_t *env;
    solaris_dot_query_t *query;
    int client, number, attempted, accepted;
    unsigned callbacks;
    solaris_status_t start_status;
    solaris_dns_lookup_view_t view;
    solaris_dot_result_t result;
    const solaris_dns_wire_t *response;
    unsigned order;
} slot_t;
typedef struct client_context { env_t *env; int index; } client_context_t;
typedef struct wire { const solaris_stream_ops_t *original; void *state; env_t *env; solaris_stream_ops_t patched; } wire_t;
struct env {
    solaris_executor_t *owner;
    solaris_budget_t *budget;
    solaris_scope_t parent, fence;
    solaris_tls_context_t *trust[3];
    char host[64];
    solaris_address_t peer;
    const scenario_t *scenario;
    size_t pc;
    int waiting, fail_mode;
    solaris_dot_client_t *clients[MAX_CLIENTS];
    client_context_t contexts[MAX_CLIENTS];
    unsigned variant[MAX_CLIENTS], closes[MAX_CLIENTS], pending[MAX_CLIENTS], explicit_close[MAX_CLIENTS];
    solaris_dns_lookup_view_t views[MAX_CLIENTS];
    solaris_dot_statistics_t final[MAX_CLIENTS];
    slot_t slots[MAX_SLOTS];
    solaris_deferred_t resume;
    solaris_deadline_t *sleeper;
    unsigned outstanding, callbacks, order, policy_calls, lookups, carrier_opens, faults, key_checks, reject_checks;
    int arm_write, stopped, hook_set, hook_slot, hook_action, hook_arg, hook_number;
    solaris_status_t prepare_status;
    wire_t wires[MAX_WIRES];
    size_t wire_count;
    solaris_test_event_t finished;
    atomic_size_t allocations, deallocations, calls, failed;
    atomic_int fail_at, suspend;
};

static void *allocate(void *context, size_t size)
{
    env_t *env = context;
    if (atomic_load(&env->suspend)) { void *p = malloc(size); if (p) atomic_fetch_add(&env->allocations, 1); return p; }
    size_t call = atomic_fetch_add(&env->calls, 1) + 1;
    int fail = atomic_load(&env->fail_at);
    if (fail > 0 && call == (size_t)fail) { atomic_fetch_add(&env->failed, 1); return NULL; }
    void *p = malloc(size); if (p) atomic_fetch_add(&env->allocations, 1); return p;
}
static void deallocate(void *context, void *pointer)
{ env_t *env = context; atomic_fetch_add(&env->deallocations, 1); free(pointer); }
static uint64_t now(void *context) { (void)context; return uv_hrtime(); }
static solaris_status_t protect_socket(void *context, uintptr_t handle, uint32_t family, uint32_t kind)
{
    env_t *env = context; (void)handle; (void)family; CHECK(kind == SOLARIS_SOCKET_TCP);
    ++env->policy_calls;
    if (env->prepare_status == PREPARE_CLOSES_CLIENT) { /* the host reacts to the socket hook by closing the client */
        env->explicit_close[0] = 1; CHECK(solaris_dot_client_close(env->clients[0], SOLARIS_EACCESS) == SOLARIS_OK); return SOLARIS_OK;
    }
    return env->prepare_status;
}
static solaris_status_t no_lookup(void *context, solaris_executor_t *owner, const solaris_dns_lookup_view_t *view,
    const solaris_address_t *target, uint64_t deadline, solaris_resolve_fn callback, void *user, void **out)
{
    (void)owner; (void)view; (void)target; (void)deadline; (void)callback; (void)user;
    ++((env_t *)context)->lookups; *out = NULL; return SOLARIS_EACCESS;
}
static void no_cancel(void *context, void *request) { (void)context; (void)request; CHECK(0); }

/* A carrier under TLS that can reject the next wire write: the failure then
 * reaches the client as a lost connection while a query is still unwritten. */
static solaris_status_t wire_write(void *state, const solaris_slice_t *data, solaris_io_done_fn done, void *context)
{
    wire_t *wire = state;
    if (wire->env->arm_write) { wire->env->arm_write = 0; ++wire->env->faults; return SOLARIS_EIO; }
    return wire->original->write(wire->state, data, done, context);
}
static solaris_status_t wire_shutdown(void *state, solaris_io_done_fn done, void *context)
{ wire_t *wire = state; return wire->original->shutdown_write(wire->state, done, context); }
static solaris_status_t wire_reading(void *state, int enabled)
{ wire_t *wire = state; return wire->original->set_reading(wire->state, enabled); }
static solaris_status_t wire_close(void *state) { wire_t *wire = state; return wire->original->close(wire->state); }
static solaris_status_t wire_snapshot(void *state, solaris_io_snapshot_t *out)
{ wire_t *wire = state; return wire->original->snapshot(wire->state, out); }
static solaris_status_t carrier_open(void *context, solaris_executor_t *owner, const solaris_dialer_options_t *options,
    const solaris_address_t *peer, const solaris_stream_callbacks_t *callbacks, void *callback_context, solaris_stream_t **out)
{
    env_t *env = context; CHECK(env->wire_count < MAX_WIRES); ++env->carrier_opens;
    solaris_status_t rc = solaris_dialer_open_stream(owner, options, peer, callbacks, callback_context, out);
    if (rc != SOLARIS_OK) return rc;
    wire_t *wire = &env->wires[env->wire_count++];
    wire->original = (*out)->ops; wire->state = (*out)->state; wire->env = env; wire->patched = *wire->original;
    wire->patched.write = wire_write; wire->patched.shutdown_write = wire_shutdown; wire->patched.set_reading = wire_reading;
    wire->patched.close = wire_close; wire->patched.snapshot = wire_snapshot; wire->patched.raw = NULL;
    (*out)->ops = &wire->patched; (*out)->state = wire;
    return SOLARIS_OK;
}

static void build(env_t *env, unsigned v, solaris_dot_options_t *o, solaris_dns_lookup_view_t *view)
{
    solaris_dot_options_init(o);
    o->peer = env->peer;
    o->trust = env->trust[(v & V_WRONG_CA) ? 2 : (v & V_TRUST2) ? 1 : 0];
    o->identity = (v & V_WRONG_NAME) ? "wrong.example" : (v & V_NUMERIC_ID) ? env->host : "localhost";
    *view = (solaris_dns_lookup_view_t){.role = (v & V_CONFIG_ROLE) ? SOLARIS_DNS_BOOTSTRAP : SOLARIS_DNS_CLIENT_QUERY,
        .config_revision = (v & V_CONFIG_ROLE) ? 77 : 11, .resolver_revision = (v & V_RESOLVER) ? 55 : 12,
        .network_revision = (v & V_NETWORK) ? 99 : 13, .selection_revision = 14};
    o->view = *view; o->egress_id = (v & V_EGRESS) ? 7 : 0;
    o->dialer.prepare_socket = protect_socket; o->dialer.policy_context = env;
    o->dialer.lookup = (solaris_dns_lookup_t){env, no_lookup, no_cancel};
    if (v & V_PIPE1) o->pipeline_limit = 1;
    if (v & V_IDLE) o->idle_timeout_ms = 150;
    if (v & V_SMALL) o->wire_limits.message_bytes = 32;
    if (v & V_QUEUE2) o->queue_limit = 2;
    if (v & V_RETIRE) { o->pipeline_limit = 4; o->abandoned_limit = 1; }
    if (v & V_FAULT) o->carrier = (solaris_stream_factory_t){env, carrier_open};
}
static void client_closed(void *context)
{
    client_context_t *c = context; env_t *env = c->env;
    CHECK(solaris_executor_is_owner(env->owner) && !env->closes[c->index] && env->clients[c->index]);
    CHECK(env->pending[c->index] == 0); /* on_close follows every completion of this client */
    CHECK(solaris_dot_client_statistics(env->clients[c->index], &env->final[c->index]) == SOLARIS_OK);
    CHECK(env->final[c->index].connections == 0 && env->final[c->index].pending_queries == 0);
    env->closes[c->index] = 1;
}

static solaris_dns_wire_t *make_wire(env_t *env, int number, int qr)
{
    atomic_fetch_add(&env->suspend, 1);
    char name[48]; (void)snprintf(name, sizeof(name), "q%d.dot.test", number);
    solaris_dns_question_t question = {.type = SOLARIS_DNS_A, .class_code = SOLARIS_DNS_IN};
    CHECK(solaris_dns_name_from_text(name, &question.name) == SOLARIS_OK);
    solaris_buffer_t *buffer; solaris_dns_wire_t *wire;
    CHECK(solaris_dns_wire_make_query(env->budget, QUERY_ID, SOLARIS_DNS_RD, &question, NULL, &buffer) == SOLARIS_OK);
    uint8_t copy[512]; size_t length = solaris_buffer_length(buffer); CHECK(length <= sizeof(copy));
    memcpy(copy, solaris_buffer_data(buffer), length); solaris_buffer_release(buffer);
    if (qr) copy[2] |= 0x80u;
    CHECK(solaris_dns_wire_parse(env->budget, copy, length, NULL, &wire, NULL) == SOLARIS_OK);
    atomic_fetch_sub(&env->suspend, 1);
    return wire;
}
static const solaris_status_t reasons[] = {SOLARIS_ECLOSED, SOLARIS_ECANCELLED, SOLARIS_ENETWORK_CHANGED, SOLARIS_EACCESS};
static solaris_status_t start_query(env_t *env, int client, int index, int number, int deadline_ms, int qr, int view_shift);
static void close_client(env_t *env, int index, solaris_status_t reason);
static void request_resume(env_t *env)
{ if (!env->resume.queued) CHECK(solaris_executor_defer(env->owner, &env->resume) == SOLARIS_OK); }
static void done(void *context, solaris_dot_query_t *query, const solaris_dot_result_t *result)
{
    slot_t *slot = context; env_t *env = slot->env;
    CHECK(solaris_executor_is_owner(env->owner) && query == slot->query && ++slot->callbacks == 1);
    CHECK(!env->closes[slot->client]); /* nothing follows on_close */
    CHECK(result->completed_ns >= result->started_ns && result->duration_ns == result->completed_ns - result->started_ns);
    CHECK(result->view.role == slot->view.role && result->view.config_revision == slot->view.config_revision &&
        result->view.resolver_revision == slot->view.resolver_revision &&
        result->view.network_revision == slot->view.network_revision &&
        result->view.selection_revision == slot->view.selection_revision);
    CHECK(result->selected_alpn_length == 0 || (result->selected_alpn_length == 3 && !memcmp(result->selected_alpn, "dot", 3)));
    CHECK(result->attempts <= 2 && !(result->new_connection && result->reused_connection));
    slot->result = *result; slot->order = ++env->order;
    if (result->status == SOLARIS_OK) {
        CHECK(result->response && result->attempts >= 1 && result->bytes_read > 2 && result->bytes_written > 2);
        const solaris_dns_wire_t *response = result->response;
        CHECK(solaris_dns_wire_header(response)->id == QUERY_ID && solaris_dns_wire_header(response)->rcode == 0);
        CHECK(solaris_dns_wire_record_count(response) == 1 && solaris_dns_wire_record(response, 0)->type == SOLARIS_DNS_A);
        const uint8_t *address = solaris_dns_wire_record(response, 0)->value.address;
        CHECK(address[0] == 10 && address[1] == 0 && address[2] == (uint8_t)(slot->number >> 8) && address[3] == (uint8_t)slot->number);
        slot->response = response; solaris_dns_wire_retain(response);
    } else CHECK(!result->response);
    CHECK(solaris_dot_query_cancel(query) == SOLARIS_ECLOSED); /* during delivery */
    slot->query = NULL; --env->outstanding; --env->pending[slot->client]; ++env->callbacks;
    if (env->hook_set && slot == &env->slots[env->hook_slot]) { /* reentrancy: the integration reacts inside the callback */
        env->hook_set = 0;
        if (env->hook_action == 0) close_client(env, slot->client, reasons[env->hook_arg]);
        else CHECK(start_query(env, slot->client, env->hook_arg, env->hook_number, 0, 0, 0) == SOLARIS_OK);
    }
    if (env->waiting) request_resume(env); /* advance re-evaluates the wait */
}
static solaris_status_t start_query(env_t *env, int client, int index, int number, int deadline_ms, int qr, int view_shift)
{
    slot_t *slot = &env->slots[index]; CHECK(!slot->attempted);
    slot->env = env; slot->client = client; slot->number = number; slot->attempted = 1;
    solaris_dns_wire_t *wire = make_wire(env, number, qr);
    solaris_dot_query_options_t options = {.view = env->views[client], .parent_scope = &env->parent};
    options.view.resolver_revision += (uint64_t)view_shift; slot->view = options.view;
    options.deadline_ns = solaris_executor_now_ns(env->owner) + (uint64_t)(deadline_ms ? deadline_ms : 3000) * UINT64_C(1000000);
    if (deadline_ms < 0) options.deadline_ns = 1;
    unsigned before = env->callbacks;
    slot->start_status = solaris_dot_query_start(env->clients[client], wire, &options, done, slot, &slot->query);
    solaris_dns_wire_release(wire);
    CHECK(env->callbacks == before); /* completion is never inline */
    if (slot->start_status == SOLARIS_OK) { CHECK(slot->query); slot->accepted = 1; ++env->outstanding; ++env->pending[client]; }
    else CHECK(!slot->query);
    return slot->start_status;
}
static void create_client(env_t *env, int index, unsigned variant)
{
    solaris_dot_options_t options; solaris_dns_lookup_view_t view;
    build(env, variant, &options, &view);
    env->contexts[index] = (client_context_t){env, index}; options.on_close = client_closed; options.context = &env->contexts[index];
    options.parent_scope = &env->parent; env->views[index] = view; env->variant[index] = variant;
    solaris_status_t rc = solaris_dot_client_create(env->owner, &options, &env->clients[index]);
    memset(&options, 0xee, sizeof(options)); /* the client keeps its own copy */
    if (rc != SOLARIS_OK) { CHECK(env->fail_mode && rc == SOLARIS_ENOMEM && !env->clients[index]); env->closes[index] = 1; }
}
static void close_client(env_t *env, int index, solaris_status_t reason)
{
    solaris_dot_client_t *client = env->clients[index]; if (!client) return;
    env->explicit_close[index] = 1;
    unsigned before = env->callbacks;
    CHECK(solaris_dot_client_close(client, reason) == SOLARIS_OK && env->callbacks == before);
    CHECK(solaris_dot_client_close(client, reason) == SOLARIS_ECLOSED);
    CHECK(start_query(env, index, SCRATCH_SLOT, 1, 0, 0, 0) == SOLARIS_ECLOSED);
    env->slots[SCRATCH_SLOT].attempted = 0;
}
static void check_keys(env_t *env)
{
    for (int i = 0; i < MAX_CLIENTS; ++i) {
        if (!env->clients[i]) continue;
        for (int j = 0; j < MAX_CLIENTS; ++j) {
            if (!env->clients[j]) continue;
            solaris_dot_options_t options; solaris_dns_lookup_view_t view;
            build(env, env->variant[j], &options, &view);
            CHECK(solaris_dot_client_key_matches(env->clients[i], &options) == (env->variant[i] == env->variant[j])); ++env->key_checks;
        }
    }
    solaris_dot_options_t options; solaris_dns_lookup_view_t view;
    solaris_dot_client_t *first = env->clients[0];
    build(env, 0, &options, &view); options.identity = "LocalHost"; /* names compare case-insensitively */
    CHECK(solaris_dot_client_key_matches(first, &options)); ++env->key_checks;
    build(env, V_CONFIG_ROLE, &options, &view); /* role and config revision are not part of the key */
    CHECK(solaris_dot_client_key_matches(first, &options)); ++env->key_checks;
    build(env, V_FAULT, &options, &view); CHECK(!solaris_dot_client_key_matches(first, &options)); ++env->key_checks;
    build(env, 0, &options, &view); options.peer.port = (uint16_t)(options.peer.port ^ 1u);
    CHECK(!solaris_dot_client_key_matches(first, &options)); ++env->key_checks;
    build(env, 0, &options, &view); options.view.selection_revision += 1;
    CHECK(!solaris_dot_client_key_matches(first, &options)); ++env->key_checks;
    build(env, 0, &options, &view); options.trust = NULL; CHECK(!solaris_dot_client_key_matches(first, &options));
    CHECK(!solaris_dot_client_key_matches(NULL, &options)); env->key_checks += 2;
}
static void fence_done(void *context) { (void)context; }
static void check_rejects(env_t *env)
{
    solaris_dot_options_t o; solaris_dns_lookup_view_t view; solaris_dot_client_t *client;
    solaris_dot_options_t invalid[12]; size_t count = 0;
#define MUTATE(statement) do { build(env, 0, &o, &view); statement; invalid[count++] = o; } while (0)
    MUTATE(o.trust = NULL); MUTATE(o.identity = NULL); MUTATE(o.identity = ""); MUTATE(o.identity = "bad name");
    MUTATE(o.peer.port = 0); MUTATE(CHECK(solaris_address_parse("localhost", 853, &o.peer) == SOLARIS_OK));
    MUTATE(o.pipeline_limit = 129); MUTATE(o.abandoned_limit = 16); MUTATE(o.connection_limit = 3);
    MUTATE(o.queue_limit = 4097); MUTATE(o.view.role = 9); MUTATE(o.wire_limits.message_bytes = 11);
#undef MUTATE
    for (size_t i = 0; i < count; ++i) {
        client = (solaris_dot_client_t *)1;
        CHECK(solaris_dot_client_create(env->owner, &invalid[i], &client) == SOLARIS_EINVAL && !client); ++env->reject_checks;
    }
    build(env, 0, &o, &view);
    CHECK(solaris_dot_client_create(env->owner, &o, NULL) == SOLARIS_EINVAL && solaris_dot_client_create(NULL, &o, &client) == SOLARIS_EINVAL);
    CHECK(solaris_dot_client_create(env->owner, NULL, &client) == SOLARIS_EINVAL && !client);
    CHECK(solaris_scope_init(&env->fence, env->owner, NULL, fence_done, NULL) == SOLARIS_OK);
    solaris_scope_retain(&env->fence); solaris_scope_cancel(&env->fence);
    o.parent_scope = &env->fence; CHECK(solaris_dot_client_create(env->owner, &o, &client) == SOLARIS_ECLOSED && !client);
    solaris_scope_release(&env->fence); env->reject_checks += 4;
    /* A valid client reaches the peer only when a query is accepted, never at create. */
    create_client(env, 0, V_QUEUE2); client = env->clients[0]; CHECK(client);
    CHECK(solaris_dot_client_close(client, SOLARIS_ETIMEDOUT) == SOLARIS_EINVAL && solaris_dot_client_close(NULL, SOLARIS_ECLOSED) == SOLARIS_EINVAL);
    CHECK(start_query(env, 0, 0, 1, 0, 1, 0) == SOLARIS_EINVAL);           /* a response is not a query */
    CHECK(start_query(env, 0, 1, 1, 0, 0, 1) == SOLARIS_EINVAL);           /* view revisions must match the client */
    CHECK(start_query(env, 0, 2, 1, -1, 0, 0) == SOLARIS_ETIMEDOUT);       /* deadline already passed */
    solaris_dot_query_options_t q = {.view = env->views[0], .parent_scope = &env->parent};
    solaris_dns_wire_t *wire = make_wire(env, 1, 0); q.deadline_ns = solaris_executor_now_ns(env->owner) + UINT64_C(1000000000);
    solaris_dot_query_t *out = (solaris_dot_query_t *)1;
    CHECK(solaris_dot_query_start(client, wire, &q, NULL, NULL, &out) == SOLARIS_EINVAL && !out);
    CHECK(solaris_dot_query_start(client, NULL, &q, done, NULL, &out) == SOLARIS_EINVAL);
    q.view.role = 0; CHECK(solaris_dot_query_start(client, wire, &q, done, &env->slots[3], &out) == SOLARIS_EINVAL);
    q.view = env->views[0]; q.view.network_revision += 1; CHECK(solaris_dot_query_start(client, wire, &q, done, &env->slots[3], &out) == SOLARIS_EINVAL);
    solaris_dns_wire_release(wire);
    env->reject_checks += 9;
    for (int i = 0; i < 4; ++i) env->slots[i].attempted = 0;
    close_client(env, 0, SOLARIS_ECLOSED);
}
static void sleep_done(void *context, solaris_status_t status)
{
    env_t *env = context; env->sleeper = NULL;
    if (status == SOLARIS_OK) request_resume(env);
    solaris_scope_release(&env->parent);
}
static void advance(env_t *env)
{
    env->waiting = 0;
    while (env->pc < env->scenario->count) {
        const step_t *s = &env->scenario->steps[env->pc];
        if (s->op == OP_WAIT && env->outstanding) { env->waiting = 1; return; }
        if (s->op == OP_WAIT_SLOT && !env->slots[s->a].callbacks) { env->waiting = 1; return; }
        ++env->pc;
        switch (s->op) {
        case OP_WAIT: case OP_WAIT_SLOT: break; /* satisfied */
        case OP_CLIENT: create_client(env, s->a, (unsigned)s->b); break;
        case OP_START:
            if (!env->clients[s->a]) { CHECK(env->fail_mode); break; }
            { solaris_status_t rc = start_query(env, s->a, s->b, s->c, s->d, 0, 0);
              CHECK(rc == SOLARIS_OK || rc == SOLARIS_EAGAIN || (env->fail_mode && rc == SOLARIS_ENOMEM)); }
            break;
        case OP_SLEEP:
            solaris_scope_retain(&env->parent);
            CHECK(solaris_deadline_start(env->owner, (uint64_t)s->a, sleep_done, env, &env->sleeper) == SOLARIS_OK);
            return;
        case OP_CANCEL: {
            slot_t *slot = &env->slots[s->a]; if (!slot->accepted) { CHECK(env->fail_mode); break; }
            CHECK(!slot->callbacks); unsigned before = env->callbacks;
            CHECK(solaris_dot_query_cancel(slot->query) == SOLARIS_OK && env->callbacks == before);
            CHECK(solaris_dot_query_cancel(slot->query) == SOLARIS_OK && env->callbacks == before); /* idempotent until delivery */
            break; }
        case OP_CLOSE: close_client(env, s->a, reasons[s->b]); break;
        case OP_ARM: env->arm_write = 1; break;
        case OP_HOOK: env->hook_set = 1; env->hook_slot = s->a; env->hook_action = s->b; env->hook_arg = s->c; env->hook_number = s->d; break;
        case OP_KEYS: check_keys(env); break;
        case OP_REJECTS: check_rejects(env); break;
        case OP_STOP:
            for (int i = 0; i < MAX_CLIENTS; ++i) if (env->clients[i] && !env->explicit_close[i] && !env->closes[i]) close_client(env, i, SOLARIS_ECLOSED);
            for (int i = 0; i < 3; ++i) { solaris_tls_context_release(env->trust[i]); env->trust[i] = NULL; }
            env->stopped = 1; solaris_scope_cancel(&env->parent); return;
        default: CHECK(0);
        }
    }
}
static void resume_run(void *context) { advance(context); }
static void parent_closed(void *context)
{
    env_t *env = context; CHECK(env->stopped && !env->outstanding && !env->sleeper);
    solaris_test_event_signal(&env->finished);
}
static void begin(void *context, solaris_status_t status)
{
    env_t *env = context; CHECK(status == SOLARIS_OK);
    CHECK(solaris_scope_init(&env->parent, env->owner, NULL, parent_closed, env) == SOLARIS_OK);
    env->resume = (solaris_deferred_t){.run = resume_run, .context = env};
    advance(env);
}

#define CLIENT(i, v) {OP_CLIENT, i, v, 0, 0}
#define START(c, s, n) {OP_START, c, s, n, 0}
#define STARTD(c, s, n, ms) {OP_START, c, s, n, ms}
#define WAIT {OP_WAIT, 0, 0, 0, 0}
#define WAIT_SLOT(s) {OP_WAIT_SLOT, s, 0, 0, 0}
#define SLEEP(ms) {OP_SLEEP, ms, 0, 0, 0}
#define CANCEL(s) {OP_CANCEL, s, 0, 0, 0}
#define CLOSE(c, r) {OP_CLOSE, c, r, 0, 0}
#define ARM {OP_ARM, 0, 0, 0, 0}
#define KEYS {OP_KEYS, 0, 0, 0, 0}
#define REJECTS {OP_REJECTS, 0, 0, 0, 0}
#define HOOK(slot, action, arg, number) {OP_HOOK, slot, action, arg, number}
#define STOP {OP_STOP, 0, 0, 0, 0}
enum { R_CLOSED, R_CANCELLED, R_NETWORK, R_ACCESS };
static const step_t basic[] = {CLIENT(0, 0), START(0, 0, 1), WAIT, START(0, 1, 2), WAIT, START(0, 2, 3), WAIT, STOP};
static const step_t pipeline[] = {CLIENT(0, 0), START(0, 0, 1), START(0, 1, 2), START(0, 2, 3), START(0, 3, 4), START(0, 4, 5),
    START(0, 5, 6), WAIT, STOP};
static const step_t pipe1[] = {CLIENT(0, V_PIPE1), START(0, 0, 1), START(0, 1, 2), START(0, 2, 3), START(0, 3, 4), WAIT, STOP};
static const step_t cancel_one[] = {CLIENT(0, 0), START(0, 0, 1), START(0, 1, 2), START(0, 2, 3), START(0, 3, 4), SLEEP(300),
    CANCEL(1), WAIT, STOP};
static const step_t cancel_waiting[] = {CLIENT(0, 0), START(0, 0, 1), START(0, 1, 2), CANCEL(0), WAIT, STOP};
static const step_t late[] = {CLIENT(0, 0), STARTD(0, 0, 100, 150), START(0, 1, 1), WAIT, SLEEP(600), START(0, 2, 2), WAIT, STOP};
static const step_t deadline[] = {CLIENT(0, 0), STARTD(0, 0, 200, 150), START(0, 1, 1), START(0, 2, 100), WAIT, STOP};
static const step_t handshake_slow[] = {CLIENT(0, 0), STARTD(0, 0, 1, 200), WAIT, START(0, 1, 2), WAIT, STOP};
static const step_t clamp[] = {CLIENT(0, 0), STARTD(0, 0, 1, 200), START(0, 1, 2), WAIT, STOP};
static const step_t isolation[] = {CLIENT(0, 0), CLIENT(1, V_TRUST2), CLIENT(2, V_EGRESS), CLIENT(3, V_NETWORK),
    CLIENT(4, V_NUMERIC_ID), CLIENT(5, V_RESOLVER),
    START(0, 0, 1), START(1, 1, 2), START(2, 2, 3), START(3, 3, 4), START(4, 4, 5), START(5, 5, 6), WAIT,
    START(0, 6, 7), START(1, 7, 8), START(2, 8, 9), START(3, 9, 10), START(4, 10, 11), START(5, 11, 12), WAIT, KEYS, STOP};
static const step_t netchange[] = {CLIENT(0, 0), START(0, 0, 100), START(0, 1, 1), SLEEP(150), CLIENT(1, V_NETWORK | V_TRUST2),
    START(1, 2, 2), WAIT, STOP};
static const step_t close_inflight[] = {CLIENT(0, 0), START(0, 0, 200), START(0, 1, 201), START(0, 2, 202), SLEEP(300),
    CLOSE(0, R_NETWORK), WAIT, STOP};
static const step_t close_early[] = {CLIENT(0, 0), START(0, 0, 1), START(0, 1, 2), CLOSE(0, R_CLOSED), WAIT, STOP};
static const step_t close_connecting[] = {CLIENT(0, 0), START(0, 0, 1), SLEEP(150), CLOSE(0, R_ACCESS), WAIT, STOP};
static const step_t retry[] = {CLIENT(0, V_FAULT), START(0, 0, 1), WAIT, ARM, START(0, 1, 2), WAIT, STOP};
static const step_t four[] = {CLIENT(0, 0), START(0, 0, 1), START(0, 1, 2), START(0, 2, 3), START(0, 3, 4), WAIT, STOP};
static const step_t single[] = {CLIENT(0, 0), START(0, 0, 1), WAIT, STOP};
static const step_t wrong_ca[] = {CLIENT(0, V_WRONG_CA), START(0, 0, 1), WAIT, STOP};
static const step_t wrong_name[] = {CLIENT(0, V_WRONG_NAME), START(0, 0, 1), WAIT, STOP};
static const step_t numeric[] = {CLIENT(0, V_NUMERIC_ID), START(0, 0, 1), WAIT, STOP};
static const step_t linger[] = {CLIENT(0, 0), START(0, 0, 1), WAIT, SLEEP(150), START(0, 1, 2), WAIT, STOP};
static const step_t recover[] = {CLIENT(0, 0), START(0, 0, 1), WAIT, START(0, 1, 2), WAIT, STOP};
static const step_t drop[] = {CLIENT(0, 0), START(0, 0, 1), WAIT, SLEEP(200), START(0, 1, 2), WAIT, STOP};
static const step_t malformed[] = {CLIENT(0, V_PIPE1), START(0, 0, 1), START(0, 1, 2), WAIT, STOP};
static const step_t oversize[] = {CLIENT(0, V_SMALL), START(0, 0, 1), WAIT, STOP};
static const step_t idle[] = {CLIENT(0, V_IDLE), START(0, 0, 1), WAIT, SLEEP(700), START(0, 1, 2), WAIT, STOP};
static const step_t queue_limit[] = {CLIENT(0, V_QUEUE2), START(0, 0, 1), START(0, 1, 2), START(0, 2, 3), WAIT, STOP};
static const step_t retire_drain[] = {CLIENT(0, V_RETIRE), START(0, 0, 100), STARTD(0, 1, 200, 100), STARTD(0, 2, 201, 100),
    WAIT_SLOT(1), WAIT_SLOT(2), START(0, 3, 1), WAIT, SLEEP(250), STOP};
static const step_t retire_idle[] = {CLIENT(0, V_RETIRE), STARTD(0, 0, 200, 100), STARTD(0, 1, 201, 100), WAIT, START(0, 2, 1), WAIT, STOP};
static const step_t close_in_callback[] = {CLIENT(0, 0), HOOK(0, 0, R_NETWORK, 0), START(0, 0, 1), START(0, 1, 100), WAIT, STOP};
static const step_t start_in_callback[] = {CLIENT(0, 0), HOOK(0, 1, 1, 2), START(0, 0, 1), WAIT, STOP};
static const step_t rejects[] = {REJECTS, STOP};
static const step_t fail[] = {CLIENT(0, 0), START(0, 0, 1), START(0, 1, 2), START(0, 2, 3), CANCEL(1), WAIT,
    START(0, 3, 4), WAIT, CLOSE(0, R_CLOSED), STOP};
#define SCENARIO(n, a, p) {n, a, sizeof(a) / sizeof((a)[0]), p}
static const scenario_t scenarios[] = {
    SCENARIO("basic", basic, 0), SCENARIO("pipeline", pipeline, 0), SCENARIO("pipe1", pipe1, 0),
    SCENARIO("cancel_one", cancel_one, 0), SCENARIO("cancel_waiting", cancel_waiting, 0), SCENARIO("late", late, 0),
    SCENARIO("deadline", deadline, 0), SCENARIO("handshake_slow", handshake_slow, 0), SCENARIO("clamp", clamp, 0),
    SCENARIO("isolation", isolation, 0), SCENARIO("netchange", netchange, 0), SCENARIO("close_inflight", close_inflight, 0),
    SCENARIO("close_early", close_early, 0), SCENARIO("close_connecting", close_connecting, 0), SCENARIO("retry", retry, 0),
    SCENARIO("wrong_ca", wrong_ca, 0), SCENARIO("wrong_name", wrong_name, 0),
    SCENARIO("numeric", numeric, 0), SCENARIO("mid_frame", recover, 0), SCENARIO("drop", drop, 0),
    SCENARIO("malformed", malformed, 0), SCENARIO("oversize", oversize, 0), SCENARIO("idle", idle, 0),
    SCENARIO("queue_limit", queue_limit, 0), SCENARIO("rejects", rejects, 0), SCENARIO("fail", fail, 0),
    SCENARIO("deny", single, SOLARIS_EACCESS), SCENARIO("network_changed", single, SOLARIS_ENETWORK_CHANGED),
    SCENARIO("tc", single, 0), SCENARIO("unrelated", linger, 0), SCENARIO("alpn_none", single, 0),
    SCENARIO("alpn_mismatch", single, 0), SCENARIO("plaintext", single, 0), SCENARIO("split", basic, 0),
    SCENARIO("coalesced", four, 0), SCENARIO("retire_drain", retire_drain, 0), SCENARIO("retire_idle", retire_idle, 0),
    SCENARIO("close_in_callback", close_in_callback, 0), SCENARIO("close_in_prepare", single, PREPARE_CLOSES_CLIENT), SCENARIO("start_in_callback", start_in_callback, 0),
};
static char *read_pem(const char *path, size_t *size)
{
    FILE *file = NULL;
#ifdef _MSC_VER
    CHECK(fopen_s(&file, path, "rb") == 0);
#else
    file = fopen(path, "rb");
#endif
    CHECK(file);
    char *pem = malloc(262145); CHECK(pem);
    *size = fread(pem, 1, 262145, file); CHECK(!ferror(file) && feof(file) && *size && *size <= 262144); fclose(file);
    return pem;
}
int main(int argc, char **argv)
{
    if (argc == 2 && !strcmp(argv[1], "--capabilities")) {
        printf("{\"tls\":%s}\n", SOLARIS_HAS_TLS ? "true" : "false"); return 0;
    }
    CHECK(argc == 6 || argc == 7);
    static env_t env; memset(&env, 0, sizeof(env));
    for (size_t i = 0; i < sizeof(scenarios) / sizeof(scenarios[0]); ++i) if (!strcmp(scenarios[i].name, argv[3])) env.scenario = &scenarios[i];
    CHECK(env.scenario); env.prepare_status = env.scenario->prepare;
    env.fail_mode = !strcmp(argv[3], "fail"); int fail_at = argc == 7 ? atoi(argv[6]) : 0;
    (void)snprintf(env.host, sizeof(env.host), "%s", argv[1]);
    CHECK(solaris_address_parse(argv[1], (uint16_t)strtoul(argv[2], NULL, 10), &env.peer) == SOLARIS_OK);
    solaris_runtime_services_t services = {&env, allocate, deallocate, now, NULL};
    CHECK(solaris_budget_create(32u * 1024u * 1024u, &services, &env.budget) == SOLARIS_OK);
    solaris_executor_options_t executor = {.id = 0, .queue_capacity = 256, .resource_limit = 4096, .budget = env.budget, .services = &services};
    CHECK(solaris_executor_create(&executor, &env.owner) == SOLARIS_OK);
    CHECK(solaris_test_event_init(&env.finished, 0) == 0);
    atomic_fetch_add(&env.suspend, 1);
    size_t size; char *pem = read_pem(argv[4], &size);
    CHECK(solaris_tls_context_create(env.budget, pem, size, &env.trust[0]) == SOLARIS_OK);
    CHECK(solaris_tls_context_create(env.budget, pem, size, &env.trust[1]) == SOLARIS_OK); /* same roots, another context */
    free(pem); pem = read_pem(argv[5], &size);
    CHECK(solaris_tls_context_create(env.budget, pem, size, &env.trust[2]) == SOLARIS_OK);
    free(pem);
    atomic_fetch_sub(&env.suspend, 1);
    solaris_dot_options_t options; solaris_dns_lookup_view_t view; solaris_dot_client_t *client = (solaris_dot_client_t *)1;
    build(&env, 0, &options, &view);
    solaris_status_t foreign = solaris_dot_client_create(env.owner, &options, &client); /* not on the owner thread */
    CHECK(foreign == SOLARIS_ETHREAD && !client);
    CHECK(solaris_executor_activate(env.owner, 1) == SOLARIS_OK);
    atomic_store(&env.calls, 0); atomic_store(&env.fail_at, fail_at);
    CHECK(solaris_executor_post(env.owner, begin, &env) == SOLARIS_OK);
    solaris_test_event_wait(&env.finished);
    CHECK(solaris_executor_quiesce(env.owner) == SOLARIS_OK);
    CHECK(solaris_executor_destroy(env.owner) == SOLARIS_OK);
    for (int i = 0; i < MAX_CLIENTS; ++i) CHECK(!env.clients[i] || env.closes[i]);
    for (int i = 0; i < MAX_SLOTS; ++i) {
        slot_t *slot = &env.slots[i];
        CHECK(slot->callbacks == (unsigned)slot->accepted && !slot->query);
    }
    CHECK(!env.lookups && !env.outstanding);
    size_t calls = atomic_load(&env.calls), failed = atomic_load(&env.failed);
    printf("{\"slots\":[");
    const char *separator = "";
    for (int i = 0; i < MAX_SLOTS; ++i) {
        slot_t *slot = &env.slots[i]; if (!slot->attempted && !slot->accepted) continue;
        const solaris_dot_result_t *r = &slot->result;
        printf("%s{\"i\":%d,\"start\":%d,\"status\":%d,\"attempts\":%u,\"new\":%u,\"reused\":%u,\"read\":%llu,\"written\":%llu,"
            "\"callbacks\":%u,\"duration_ns\":%llu,\"order\":%u,\"alpn\":%zu}", separator, i, slot->start_status, r->status, r->attempts,
            r->new_connection, r->reused_connection, (unsigned long long)r->bytes_read, (unsigned long long)r->bytes_written,
            slot->callbacks, (unsigned long long)r->duration_ns, slot->order, r->selected_alpn_length);
        separator = ",";
    }
    printf("],\"clients\":[");
    separator = "";
    for (int i = 0; i < MAX_CLIENTS; ++i) {
        if (!env.clients[i]) continue;
        const solaris_dot_statistics_t *s = &env.final[i];
        printf("%s{\"i\":%d,\"opened\":%llu,\"failures\":%llu,\"reuses\":%llu,\"queries\":%llu,\"retries\":%llu,\"abandoned\":%llu,"
            "\"discarded\":%llu,\"idle_closes\":%llu,\"retired\":%llu,\"closes\":%u}", separator, i,
            (unsigned long long)s->connections_opened, (unsigned long long)s->connection_failures,
            (unsigned long long)s->connection_reuses, (unsigned long long)s->queries, (unsigned long long)s->retries,
            (unsigned long long)s->abandoned, (unsigned long long)s->discarded_frames, (unsigned long long)s->idle_closes,
            (unsigned long long)s->retired, env.closes[i]);
        separator = ",";
    }
    for (int i = 0; i < MAX_SLOTS; ++i) solaris_dns_wire_release(env.slots[i].response);
    CHECK(solaris_budget_used(env.budget) == 0);
    solaris_budget_release(env.budget); CHECK(atomic_load(&env.allocations) == atomic_load(&env.deallocations));
    solaris_test_event_destroy(&env.finished);
    printf("],\"policy_calls\":%u,\"carrier_opens\":%u,\"faults\":%u,\"key_checks\":%u,\"reject_checks\":%u,\"calls\":%zu,"
        "\"allocation_failures\":%zu,\"thread_status\":%d}\n", env.policy_calls, env.carrier_opens, env.faults, env.key_checks,
        env.reject_checks, calls, failed, foreign);
    return 0;
}
