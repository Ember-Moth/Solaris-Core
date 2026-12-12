#include "runtime/config/manager_internal.h"
#include "runtime/config/health.h"
#include "api/common/error.h"
#include <assert.h>
#include <string.h>

/* One scheduler per engine. Generations own prepared check tables and their
 * scratch space, but only the active table is scheduled. The timer and all
 * publications run on the control owner, HTTP probes on worker 0. */
enum { CHECK_LIMIT = 4096, CHECK_SLOTS = 8192, IN_FLIGHT_LIMIT = 8, RETRY_MS = 250 };
#define NS_PER_MS UINT64_C(1000000)

struct solaris_health_runtime {
    uv_timer_t timer;
    solaris_config_bundle_t *active;
    solaris_health_probe_backend_t backend;
    uint64_t serial;
    size_t in_flight;
    int timer_initialized, timer_closing, closed;
};
typedef struct health_request {
    struct health_request *next;
    solaris_health_plan_t *plan;
    solaris_runtime_operation_t *operation;
    solaris_health_check_result_t result;
    solaris_health_check_callback_t callback;
    void *context;
    uint8_t *pending;
    size_t remaining;
} health_request_t;
typedef struct health_job health_job_t;
typedef struct health_check {
    const char *url;
    uint64_t node, key, interval_ms, timeout_ms, due;
    solaris_group_health_t result;
    health_job_t *job; /* control only */
} health_check_t;
struct solaris_health_plan {
    size_t count, capacity, cursor;
    health_check_t *checks;
    size_t *stack;
    uint64_t *leaves; /* current leaf, or zero when the path reaches a FLOW group */
    uint8_t *seen;
    health_request_t *requests;
    int dirty;
    uint16_t slots[CHECK_SLOTS]; /* check index + 1 */
};
struct health_job {
    atomic_size_t references; /* ACK and optional queued cancellation */
    atomic_int cancelled;
    solaris_config_bundle_t *bundle;
    health_check_t *check;
    solaris_http_probe_t *probe; /* worker 0 only */
    solaris_deferred_t cancel;
    solaris_control_completion_t ack;
    solaris_control_view_t *control; /* selects a chained node's hops */
    uint64_t deadline, selection_revision, latency;
    solaris_status_t status;
};

static uint64_t check_key(uint64_t node, const char *url)
{
    uint64_t h = node;
    for (const unsigned char *p = (const unsigned char *)url; *p; ++p)
        h = (h ^ *p) * UINT64_C(1099511628211);
    return h ^ (h >> 32u);
}
static size_t check_slot(const solaris_health_plan_t *plan, uint64_t node, const char *url, uint64_t key)
{
    size_t slot = (size_t)key & (CHECK_SLOTS - 1u);
    while (plan->slots[slot]) {
        const health_check_t *check = &plan->checks[plan->slots[slot] - 1u];
        if (check->node == node && check->key == key && !strcmp(check->url, url))
            break;
        slot = (slot + 1u) & (CHECK_SLOTS - 1u);
    }
    return slot;
}
static solaris_status_t add_check(solaris_health_plan_t *plan, solaris_budget_t *budget, uint64_t node,
                                  const solaris_group_options_t *options)
{
    uint64_t key = check_key(node, options->url);
    size_t slot = check_slot(plan, node, options->url, key);
    if (plan->slots[slot]) {
        /* A shared check uses the fastest requested cadence and the tightest
         * timeout. A single result is then meaningful to all its subscribers. */
        health_check_t *check = &plan->checks[plan->slots[slot] - 1u];
        if (check->interval_ms > options->interval_ms)
            check->interval_ms = options->interval_ms;
        if (check->timeout_ms > options->timeout_ms)
            check->timeout_ms = options->timeout_ms;
        return SOLARIS_OK;
    }
    if (plan->count == CHECK_LIMIT)
        return SOLARIS_EOVERFLOW;
    if (plan->count == plan->capacity) {
        size_t capacity = plan->capacity ? plan->capacity * 2u : 16u;
        health_check_t *checks = solaris_memory_allocate(budget, capacity * sizeof(*checks));
        if (!checks)
            return SOLARIS_ENOMEM;
        if (plan->count)
            memcpy(checks, plan->checks, plan->count * sizeof(*checks));
        solaris_memory_free(plan->checks);
        plan->checks = checks;
        plan->capacity = capacity;
    }
    plan->checks[plan->count++] = (health_check_t){.url = options->url, .node = node, .key = key,
                                                  .interval_ms = options->interval_ms, .timeout_ms = options->timeout_ms};
    plan->slots[slot] = (uint16_t)plan->count;
    return SOLARIS_OK;
}
static void push_group(solaris_health_plan_t *plan, size_t *depth, size_t index)
{
    if (!plan->seen[index]) {
        plan->seen[index] = 1;
        plan->stack[(*depth)++] = index;
    }
}
static void plan_destroy(solaris_health_plan_t *plan)
{
    if (!plan)
        return;
    assert(!plan->requests);
    solaris_memory_free(plan->checks);
    solaris_memory_free(plan->stack);
    solaris_memory_free(plan->leaves);
    solaris_memory_free(plan->seen);
    solaris_memory_free(plan);
}
static uint64_t network_revision(const solaris_config_bundle_t *bundle)
{
    solaris_network_snapshot_info_t info;
    return bundle && solaris_network_snapshot_get_info(bundle->network, &info) == SOLARIS_OK
               ? info.network_revision : 1u; /* Same default as the DNS view. */
}
static solaris_status_t snapshot_create(solaris_budget_t *budget, size_t count, solaris_health_snapshot_t **out)
{
    *out = NULL;
    if (count > (SIZE_MAX - sizeof(solaris_health_snapshot_t)) / sizeof(solaris_group_health_t))
        return SOLARIS_EOVERFLOW;
    size_t bytes = count * sizeof(solaris_group_health_t);
    solaris_health_snapshot_t *snapshot = solaris_memory_allocate(budget, sizeof(*snapshot) + bytes);
    if (!snapshot)
        return SOLARIS_ENOMEM;
    atomic_init(&snapshot->references, 1);
    memset(snapshot->members, 0, bytes);
    *out = snapshot;
    return SOLARIS_OK;
}
static solaris_status_t ensure_health(solaris_config_manager_t *manager)
{
    if (!manager->health) {
        manager->health = solaris_memory_allocate(manager->budget, sizeof(*manager->health));
        if (!manager->health)
            return SOLARIS_ENOMEM;
        memset(manager->health, 0, sizeof(*manager->health));
    }
    return SOLARIS_OK;
}
solaris_status_t solaris_config_health_set_backend(solaris_config_manager_t *manager,
                                                     solaris_health_probe_backend_t backend)
{
    solaris_status_t rc = ensure_health(manager);
    if (rc == SOLARIS_OK)
        manager->health->backend = backend;
    return rc;
}
static void timer_fire(uv_timer_t *timer);
static solaris_status_t plan_prepare(solaris_service_prepare_t phase, solaris_config_request_t *request,
                                      solaris_config_bundle_t *bundle)
{
    if (phase != SOLARIS_SERVICE_PREPARE_BUNDLE || !bundle->control->health_count)
        return SOLARIS_OK;
    solaris_config_manager_t *manager = bundle->manager;
    solaris_status_t rc = ensure_health(manager);
    if (rc != SOLARIS_OK)
        return rc;
    solaris_budget_t *budget = manager->budget;
    solaris_health_plan_t *plan = solaris_memory_allocate(budget, sizeof(*plan));
    if (!plan)
        return SOLARIS_ENOMEM;
    memset(plan, 0, sizeof(*plan));
    bundle->health = plan;
    size_t count;
    const solaris_config_group_t *groups = solaris_config_groups(request->image, &count);
    plan->stack = solaris_memory_allocate(budget, count * sizeof(*plan->stack));
    plan->seen = solaris_memory_allocate(budget, count);
    plan->leaves = solaris_memory_allocate(budget, count * sizeof(*plan->leaves));
    if (!plan->stack || !plan->leaves || !plan->seen)
        return SOLARIS_ENOMEM;
    for (size_t i = 0; i < count; ++i) {
        if (!(groups[i].module->needs & SOLARIS_GROUP_HEALTH))
            continue;
        size_t depth = 0;
        memset(plan->seen, 0, count);
        push_group(plan, &depth, i);
        while (depth) {
            const solaris_config_group_t *group = &groups[plan->stack[--depth]];
            for (size_t j = 0; j < group->member_count; ++j) {
                size_t child = group->member_groups[j];
                if (child != SIZE_MAX) {
                    push_group(plan, &depth, child);
                    continue;
                }
                rc = add_check(plan, budget, group->members[j], groups[i].config);
                if (rc != SOLARIS_OK)
                    return rc;
            }
        }
    }
    /* The commit fence must not allocate, even when carrying measurements
     * into a differently shaped candidate. */
    rc = snapshot_create(budget, bundle->control->health_count, &bundle->health_snapshot);
    if (rc != SOLARIS_OK)
        return rc;
    return SOLARIS_OK;
}

static size_t current_member(const solaris_config_group_t *group, uint64_t selected)
{
    for (size_t i = 0; i < group->member_count; ++i)
        if (group->members[i] == selected)
            return i;
    return SIZE_MAX;
}
static solaris_group_health_t leaf_result(const solaris_health_plan_t *plan, uint64_t node, const char *url)
{
    size_t slot = check_slot(plan, node, url, check_key(node, url));
    return plan->slots[slot] ? plan->checks[plan->slots[slot] - 1u].result : (solaris_group_health_t){0};
}
static int better_result(solaris_group_health_t sample, solaris_group_health_t best)
{
    if (sample.state == best.state)
        return (sample.state == SOLARIS_HEALTH_PASS && sample.latency_ns != best.latency_ns)
                   ? sample.latency_ns < best.latency_ns
                   : sample.check_revision > best.check_revision;
    return sample.state == SOLARIS_HEALTH_PASS || best.state == SOLARIS_HEALTH_FAIL;
}
/* A non-FLOW group contributes only its selected path. A nested FLOW group
 * has no current member: sample its eligible leaves at the parent's URL and
 * report the fastest PASS, else UNKNOWN if any, else FAIL. Its all-dead path
 * uses every member, exactly as at admission. The DAG is visited at most once. */
static solaris_group_health_t member_result(solaris_health_plan_t *plan, const solaris_config_group_t *groups,
                                            const solaris_control_view_t *next, size_t group, size_t member)
{
    const char *url = groups[group].config->url;
    size_t child = groups[group].member_groups[member];
    if (child == SIZE_MAX)
        return leaf_result(plan, groups[group].members[member], url);
    if (plan->leaves[child])
        return leaf_result(plan, plan->leaves[child], url);
    size_t depth = 0;
    memset(plan->seen, 0, next->count);
    push_group(plan, &depth, child);
    solaris_group_health_t best = {.state = SOLARIS_HEALTH_FAIL};
    while (depth) {
        size_t index = plan->stack[--depth];
        const solaris_config_group_t *entry = &groups[index];
        size_t first = 0, end = entry->member_count;
        const uint8_t *alive = solaris_control_alive_read(next, index);
        if (!(entry->module->needs & SOLARIS_GROUP_FLOW)) {
            first = current_member(entry, next->groups[index].selected);
            if (first == SIZE_MAX)
                continue;
            end = first + 1u;
        } else if (alive && !memchr(alive, 1, end)) {
            alive = NULL;
        }
        for (size_t i = first; i < end; ++i) {
            if (alive && !alive[i])
                continue;
            size_t nested = entry->member_groups[i];
            uint64_t leaf = nested == SIZE_MAX ? entry->members[i] : plan->leaves[nested];
            if (!leaf) {
                push_group(plan, &depth, nested);
                continue;
            }
            solaris_group_health_t sample = leaf_result(plan, leaf, url);
            if (better_result(sample, best))
                best = sample;
        }
    }
    return best;
}
static void fill_health(solaris_config_bundle_t *bundle, solaris_control_view_t *next,
                         solaris_health_snapshot_t *snapshot, int *changed)
{
    solaris_config_t *image = solaris_config_module_set_image(bundle->set);
    const solaris_config_group_t *groups = solaris_config_groups(image, NULL);
    const size_t *order = solaris_config_group_order(image);
    solaris_health_plan_t *plan = bundle->health;
    for (size_t n = 0; n < next->count; ++n) {
        size_t i = order[n];
        const solaris_config_group_t *group = &groups[i];
        solaris_control_selection_t *selection = &next->groups[i];
        uint8_t *alive = solaris_control_alive(next, i);
        int updated = 0;
        size_t chosen = current_member(group, selection->selected);
        if (selection->health_offset != SIZE_MAX) {
            solaris_group_health_t *health = snapshot->members + selection->health_offset;
            for (size_t j = 0; j < group->member_count; ++j) {
                health[j] = member_result(plan, groups, next, i, j);
                if (alive) {
                    uint8_t usable = (uint8_t)(health[j].state != SOLARIS_HEALTH_FAIL);
                    updated |= alive[j] != usable;
                    alive[j] = usable;
                }
            }
            if (!alive) {
                solaris_group_input_t input = {.members = group->members, .count = group->member_count,
                                               .current = chosen, .health = health};
                chosen = group->module->choose(group->config, &input);
                uint64_t selected = group->members[chosen];
                if (selected != selection->selected) {
                    selection->previous = selection->selected;
                    selection->selected = selected;
                    updated = 1;
                }
            }
        }
        plan->leaves[i] = 0;
        if (!alive && chosen != SIZE_MAX) {
            size_t child = group->member_groups[chosen];
            plan->leaves[i] = child == SIZE_MAX ? group->members[chosen] : plan->leaves[child];
        }
        if (updated && changed) {
            *changed = 1;
            selection->reason = SOLARIS_SELECTION_HEALTH;
            selection->reason_revision = 0;
        }
    }
}
static solaris_status_t compute(solaris_config_bundle_t *bundle, solaris_control_view_t *next,
                                               solaris_health_snapshot_t **out, int *changed)
{
    *out = NULL;
    if (!bundle->health)
        return SOLARIS_OK;
    solaris_status_t rc = snapshot_create(bundle->manager->budget, next->health_count, out);
    if (rc == SOLARIS_OK)
        fill_health(bundle, next, *out, changed);
    return rc;
}
static void rebase(solaris_config_bundle_t *bundle, const solaris_config_bundle_t *old)
{
    /* A new network starts with the prepared UNKNOWN view and every check
     * due immediately. Never import an old-network result in that case. */
    if (!bundle->health || !old || !old->health || network_revision(bundle) != network_revision(old))
        return;
    solaris_health_plan_t *plan = bundle->health;
    const solaris_health_plan_t *previous = old->health;
    solaris_config_t *image = solaris_config_module_set_image(bundle->set);
    solaris_config_t *old_image = solaris_config_module_set_image(old->set);
    for (size_t i = 0; i < plan->count; ++i) {
        health_check_t *check = &plan->checks[i];
        size_t slot = check_slot(previous, check->node, check->url, check->key);
        if (!previous->slots[slot])
            continue;
        const health_check_t *prior = &previous->checks[previous->slots[slot] - 1u];
        check->result = prior->result;
        /* A new image can change an outbound under the same stable ID. Keep
         * its last observation visible, but refresh it through the new plan. */
        if (image == old_image && !prior->job)
            check->due = prior->due;
    }
    size_t count, old_count;
    const solaris_config_group_t *groups = solaris_config_groups(image, &count);
    const solaris_config_group_t *old_groups = solaris_config_groups(old_image, &old_count);
    for (size_t i = 0; i < count; ++i) {
        const solaris_config_group_t *group = &groups[i];
        if (!(group->module->needs & SOLARIS_GROUP_HEALTH) || (group->module->needs & SOLARIS_GROUP_FLOW))
            continue;
        for (size_t j = 0; j < old_count; ++j) {
            if (group->id != old_groups[j].id || group->module != old_groups[j].module ||
                strcmp(group->config->url, old_groups[j].config->url))
                continue;
            uint64_t selected = old->control->groups[j].selected;
            if (current_member(group, selected) != SIZE_MAX)
                bundle->control->groups[i].selected = selected;
            break;
        }
    }
    fill_health(bundle, bundle->control, bundle->health_snapshot, NULL);
}

static solaris_status_t publish_health(solaris_config_bundle_t *bundle)
{
    solaris_config_manager_t *manager = bundle->manager;
    solaris_control_view_t *current = bundle->control, *next = NULL, *old = NULL;
    solaris_health_snapshot_t *health = NULL, *old_health = NULL;
    solaris_status_t rc = solaris_control_view_clone(manager->budget, current, &next);
    int changed = 0;
    if (rc == SOLARIS_OK)
        rc = compute(bundle, next, &health, &changed);
    if (!changed) {
        solaris_control_view_release(next);
        next = NULL;
    }
    if (rc == SOLARIS_OK) {
        solaris_snapshot_ref_t active = {0};
        uv_mutex_lock(&manager->policy_mutex);
        rc = solaris_publication_acquire(manager->publication, &active);
        if (rc == SOLARIS_OK)
            rc = active.context == bundle && manager->lifecycle == MANAGER_RUNNING
                     ? solaris_config_control_replace(bundle, current, &next, &old, &health, &old_health)
                     : SOLARIS_EAGAIN;
        uv_mutex_unlock(&manager->policy_mutex);
        solaris_snapshot_ref_release(&active);
    }
    if (rc == SOLARIS_OK && old) {
        /* Control owner: the published view is stable here. Groups changed by
         * this publication carry its revision as their reason revision. */
        const solaris_control_view_t *view = bundle->control;
        const solaris_config_group_t *groups = solaris_config_groups(solaris_config_module_set_image(bundle->set), NULL);
        for (size_t i = 0; i < view->count; ++i)
            if (view->groups[i].reason == SOLARIS_SELECTION_HEALTH && view->groups[i].reason_revision == view->revision)
                solaris_config_selection_changed(manager, groups[i].id);
    }
    solaris_control_view_release(next);
    solaris_control_view_release(old);
    solaris_health_snapshot_release(health);
    solaris_health_snapshot_release(old_health);
    return rc;
}
static uint64_t plus_ms(uint64_t now, uint64_t ms)
{
    uint64_t ns = ms * NS_PER_MS;
    return now <= UINT64_MAX - ns ? now + ns : UINT64_MAX;
}
static void release_job(health_job_t *job)
{
    if (atomic_fetch_sub_explicit(&job->references, 1, memory_order_acq_rel) == 1) {
        solaris_control_view_release(job->control);
        solaris_config_bundle_release(job->bundle);
        solaris_memory_free(job);
    }
}
static void pump(solaris_config_manager_t *manager);
static void finish_request(health_request_t *request, solaris_status_t status)
{
    health_request_t **cursor = &request->plan->requests;
    while (*cursor != request)
        cursor = &(*cursor)->next;
    *cursor = request->next;
    request->plan = NULL;
    solaris_runtime_operation_complete(request->operation, status, 0);
}
static void consume(void *context)
{
    health_job_t *job = context;
    solaris_config_bundle_t *bundle = job->bundle;
    solaris_config_manager_t *manager = bundle->manager;
    solaris_health_runtime_t *health = manager->health;
    health_check_t *check = job->check;
    assert(check->job == job && health->in_flight);
    check->job = NULL;
    --health->in_flight;
    if (health->active == bundle && !atomic_load_explicit(&job->cancelled, memory_order_acquire)) {
        uint64_t now = solaris_executor_now_ns(bundle->owners[0].owner);
        if (job->status != SOLARIS_ECANCELLED && job->status != SOLARIS_ECLOSED &&
            job->status != SOLARIS_ENOMEM && job->status != SOLARIS_EAGAIN && job->status != SOLARIS_EBUSY) {
            if (health->serial != UINT64_MAX)
                ++health->serial;
            check->result = (solaris_group_health_t){.state = job->status == SOLARIS_OK ? SOLARIS_HEALTH_PASS
                                                                                      : SOLARIS_HEALTH_FAIL,
                                                     .check_revision = health->serial,
                                                     .latency_ns = job->status == SOLARIS_OK ? job->latency : 0};
            bundle->health->dirty = 1;
            uint64_t spread = check->interval_ms / 10u;
            uint64_t jitter = ((check->key ^ health->serial) * UINT64_C(0x9e3779b97f4a7c15)) >> 32u;
            check->due = plus_ms(now, check->interval_ms - spread + jitter % (spread * 2u + 1u));
        } else {
            check->due = plus_ms(now, RETRY_MS);
        }
        solaris_health_plan_t *plan = bundle->health;
        size_t index = (size_t)(check - plan->checks);
        for (health_request_t *request = plan->requests; request; request = request->next) {
            if (!request->pending[index])
                continue;
            request->pending[index] = 0;
            --request->remaining;
            if (job->status == SOLARIS_OK)
                ++request->result.passed;
            else
                ++request->result.failed;
        }
    }
    release_job(job);
    pump(manager);
}
static void post_result(health_job_t *job, solaris_status_t status, uint64_t latency)
{
    job->status = status;
    job->latency = latency;
    solaris_status_t rc = solaris_runtime_control_post(job->bundle->manager->engine, &job->ack);
    assert(rc == SOLARIS_OK);
    (void)rc;
}
static void probe_done(void *context, solaris_http_probe_t *probe, const solaris_http_probe_result_t *result)
{
    health_job_t *job = context;
    (void)probe;
    job->probe = NULL;
    post_result(job, result->status, result->duration_ns);
}
static void start_job(void *context, solaris_status_t status)
{
    health_job_t *job = context;
    solaris_config_bundle_t *bundle = job->bundle;
    solaris_config_owner_t *worker = &bundle->owners[0];
    const solaris_health_probe_backend_t *backend = &bundle->manager->health->backend;
    if (atomic_load_explicit(&job->cancelled, memory_order_acquire))
        status = SOLARIS_ECANCELLED;
    if (status == SOLARIS_OK && !worker->worker)
        status = SOLARIS_ECLOSED;
    solaris_dial_plan_t plan = {0};
    uint32_t caps = 0;
    if (status == SOLARIS_OK)
        status = solaris_config_owner_acquire(worker, job->control, job->check->node, NULL, &plan, &caps, NULL);
    if (status == SOLARIS_OK) {
        solaris_http_probe_options_t options = {.url = job->check->url, .timeout_ms = job->check->timeout_ms,
                                                .deadline_ns = job->deadline, .config_revision = bundle->revision,
                                                .trust = solaris_config_module_set_trust(bundle->set),
                                                .tracker = bundle->manager->tracker, .parent_scope = &worker->scope};
        status = backend->start ? backend->start(backend->context, worker->owner, &plan, &options,
                                                  probe_done, job, &job->probe)
                                 : solaris_http_probe_start(worker->owner, &plan, &options, probe_done, job, &job->probe);
    }
    if (status != SOLARIS_OK) {
        (void)solaris_dial_plan_release(&plan);
        post_result(job, status, 0);
    }
}
static void cancel_owner(void *context)
{
    health_job_t *job = context;
    const solaris_health_probe_backend_t *backend = &job->bundle->manager->health->backend;
    if (job->probe) {
        if (backend->cancel)
            backend->cancel(backend->context, job->probe);
        else
            (void)solaris_http_probe_cancel(job->probe);
    }
    release_job(job);
}
static void cancel_job(health_job_t *job)
{
    if (!job || atomic_exchange_explicit(&job->cancelled, 1, memory_order_acq_rel))
        return;
    (void)atomic_fetch_add_explicit(&job->references, 1, memory_order_relaxed);
    if (solaris_executor_defer(job->bundle->owners[0].owner, &job->cancel) != SOLARIS_OK)
        release_job(job);
}
static void dispatch(solaris_config_bundle_t *bundle, health_check_t *check, uint64_t now)
{
    solaris_config_manager_t *manager = bundle->manager;
    health_job_t *job = solaris_memory_allocate(manager->budget, sizeof(*job));
    if (job) {
        memset(job, 0, sizeof(*job));
        atomic_init(&job->references, 1);
        atomic_init(&job->cancelled, 0);
        job->bundle = bundle;
        job->check = check;
        job->selection_revision = bundle->control->revision;
        job->control = bundle->control;
        solaris_control_view_retain(job->control);
        job->deadline = plus_ms(now, check->timeout_ms);
        job->ack = (solaris_control_completion_t){.run = consume, .context = job};
        job->cancel = (solaris_deferred_t){.run = cancel_owner, .context = job};
        solaris_config_bundle_retain(bundle);
        if (solaris_executor_post(bundle->owners[0].owner, start_job, job) == SOLARIS_OK) {
            check->job = job;
            ++manager->health->in_flight;
            return;
        }
        release_job(job);
    }
    check->due = plus_ms(now, RETRY_MS);
}
/* The control-loop timer exists only while a plan can be scheduled: created
 * on first use and never again once the service closed. A candidate prepared
 * during shutdown therefore cannot re-arm a handle that stop already closed. */
static int ensure_timer(solaris_config_manager_t *manager)
{
    solaris_health_runtime_t *health = manager->health;
    if (health->timer_initialized)
        return !health->timer_closing;
    if (health->closed || uv_timer_init(solaris_runtime_control_loop(manager->engine), &health->timer))
        return 0;
    health->timer.data = manager;
    health->timer_initialized = 1;
    return 1;
}
static void pump(solaris_config_manager_t *manager)
{
    solaris_health_runtime_t *health = manager->health;
    solaris_config_bundle_t *bundle = health->active;
    if (!bundle || !ensure_timer(manager))
        return;
    solaris_health_plan_t *plan = bundle->health;
    uv_timer_stop(&health->timer);
    if (plan->dirty) {
        solaris_status_t status = publish_health(bundle);
        if (status == SOLARIS_ENOMEM) {
            (void)uv_timer_start(&health->timer, timer_fire, RETRY_MS, 0);
            return;
        }
        plan->dirty = 0;
    }
    for (health_request_t *request = plan->requests; request;) {
        health_request_t *next = request->next;
        if (!request->remaining)
            finish_request(request, SOLARIS_OK);
        request = next;
    }
    uint64_t now = solaris_executor_now_ns(bundle->owners[0].owner), due = UINT64_MAX;
    size_t index = plan->cursor;
    /* Resume after the last dispatch. Starting from zero every time could
     * starve later checks when an earlier batch becomes due again while all
     * slots are occupied by slower probes. */
    for (size_t n = 0; n < plan->count && health->in_flight < IN_FLIGHT_LIMIT; ++n) {
        health_check_t *check = &plan->checks[index];
        index = index + 1u == plan->count ? 0 : index + 1u;
        if (!check->job && check->due <= now) {
            dispatch(bundle, check, now);
            plan->cursor = index;
        }
        if (!check->job && check->due < due)
            due = check->due;
    }
    if (due != UINT64_MAX && health->in_flight < IN_FLIGHT_LIMIT) {
        uint64_t remaining = due > now ? due - now : 0;
        (void)uv_timer_start(&health->timer, timer_fire,
                             remaining / NS_PER_MS + (remaining % NS_PER_MS != 0), 0);
    }
}
static void timer_fire(uv_timer_t *timer) { pump(timer->data); }
static void activate(solaris_config_manager_t *manager, solaris_config_bundle_t *bundle)
{
    solaris_health_runtime_t *health = manager->health;
    if (!health)
        return;
    solaris_config_bundle_t *old = health->active;
    /* A commit that reaches ACTIVATE after stop's CLOSE leaves health idle. */
    health->active = !health->closed && bundle && bundle->health ? bundle : NULL;
    if (health->active)
        solaris_config_bundle_retain(bundle);
    if (old) {
        solaris_status_t status = !bundle ? SOLARIS_ECANCELLED
                                  : network_revision(bundle) != network_revision(old) ? SOLARIS_ENETWORK_CHANGED
                                                                                      : SOLARIS_EAGAIN;
        while (old->health->requests)
            finish_request(old->health->requests, status);
        if (health->timer_initialized && !health->timer_closing)
            uv_timer_stop(&health->timer);
        for (size_t i = 0; i < old->health->count; ++i)
            cancel_job(old->health->checks[i].job);
        solaris_config_bundle_release(old);
    }
    pump(manager);
}
static void timer_closed(uv_handle_t *timer)
{
    solaris_config_manager_t *manager = timer->data;
    manager->health->timer_initialized = manager->health->timer_closing = 0;
    solaris_config_manager_schedule(manager);
}
static int health_stop(solaris_service_stop_t phase, solaris_config_manager_t *manager)
{
    solaris_health_runtime_t *health = manager->health;
    if (!health)
        return 1;
    if (phase == SOLARIS_SERVICE_DRAINED)
        return !health->timer_closing && !health->in_flight;
    if (phase == SOLARIS_SERVICE_DESTROY) {
        assert(!health->timer_initialized && !health->in_flight && !health->active);
        manager->health = NULL;
        solaris_memory_free(health);
    } else {
        if (phase == SOLARIS_SERVICE_CLOSE)
            health->closed = 1;
        activate(manager, NULL);
        if (phase == SOLARIS_SERVICE_CLOSE && health->timer_initialized && !health->timer_closing) {
            health->timer_closing = 1;
            uv_close((uv_handle_t *)&health->timer, timer_closed);
        }
    }
    return 1;
}
static void mark_request(solaris_health_plan_t *plan, health_request_t *request, uint64_t node, const char *url)
{
    if (url) {
        size_t slot = check_slot(plan, node, url, check_key(node, url));
        if (plan->slots[slot])
            request->pending[plan->slots[slot] - 1u] = 1;
    } else {
        for (size_t i = 0; i < plan->count; ++i)
            if (plan->checks[i].node == node)
                request->pending[i] = 1;
    }
}
/* The leaf a group currently routes to, or zero when its path reaches a FLOW
 * group (or a selection that is no longer a member). */
static uint64_t current_leaf(const solaris_config_group_t *groups, const solaris_control_view_t *control, size_t index)
{
    for (size_t depth = 0; depth < control->count; ++depth) {
        const solaris_config_group_t *group = &groups[index];
        size_t member = (group->module->needs & SOLARIS_GROUP_FLOW)
                            ? SIZE_MAX
                            : current_member(group, control->groups[index].selected);
        if (member == SIZE_MAX)
            return 0;
        index = group->member_groups[member];
        if (index == SIZE_MAX)
            return group->members[member];
    }
    return 0;
}
static solaris_status_t check_request(solaris_config_manager_t *manager, health_request_t *request)
{
    solaris_config_admission_t *admission = NULL;
    solaris_status_t rc = solaris_config_capture_current(manager, request->result.config_revision, &admission);
    if (rc != SOLARIS_OK)
        return rc;
    solaris_config_bundle_t *bundle = admission->bundle;
    solaris_health_plan_t *plan = bundle->health;
    if (!plan || manager->health->active != bundle) {
        solaris_config_admission_release(admission);
        return SOLARIS_ENOTSUP;
    }
    request->pending = solaris_memory_allocate(manager->budget, plan->count);
    if (!request->pending) {
        solaris_config_admission_release(admission);
        return SOLARIS_ENOMEM;
    }
    memset(request->pending, 0, plan->count);
    size_t count, index = 0;
    solaris_config_t *image = solaris_config_module_set_image(bundle->set);
    const solaris_config_group_t *groups = solaris_config_groups(image, &count);
    uint64_t target = request->result.target_id;
    while (index < count && groups[index].id != target)
        ++index;
    if (index == count) {
        size_t nodes;
        const solaris_config_node_t *leaves = solaris_config_nodes(image, &nodes);
        size_t n = 0;
        while (n < nodes && leaves[n].id != target)
            ++n;
        if (n == nodes) {
            solaris_config_admission_release(admission);
            return SOLARIS_EINVAL;
        }
        mark_request(plan, request, target, NULL);
    } else {
        /* One path per member: a leaf, or the leaf a member group routes to
         * now. Only a path through a load-balance group (no single current
         * leaf) refreshes every leaf below that member. */
        const solaris_config_group_t *top = &groups[index];
        const char *url = top->config ? top->config->url : NULL;
        size_t depth = 0;
        memset(plan->seen, 0, count);
        for (size_t i = 0; i < top->member_count; ++i) {
            size_t child = top->member_groups[i];
            uint64_t leaf = child == SIZE_MAX ? top->members[i] : current_leaf(groups, admission->control, child);
            if (leaf)
                mark_request(plan, request, leaf, url);
            else
                push_group(plan, &depth, child);
        }
        while (depth) {
            const solaris_config_group_t *group = &groups[plan->stack[--depth]];
            for (size_t i = 0; i < group->member_count; ++i) {
                if (group->member_groups[i] == SIZE_MAX)
                    mark_request(plan, request, group->members[i], url);
                else
                    push_group(plan, &depth, group->member_groups[i]);
            }
        }
    }
    for (size_t i = 0; i < plan->count; ++i) {
        if (request->pending[i]) {
            ++request->remaining;
            plan->checks[i].due = 0;
        }
    }
    solaris_config_admission_release(admission);
    if (!request->remaining)
        return SOLARIS_ENOTSUP;
    request->plan = plan;
    request->next = plan->requests;
    plan->requests = request;
    pump(manager);
    return SOLARIS_OK;
}

static solaris_status_t check_start(void *context, solaris_engine_t *engine, solaris_runtime_operation_t *operation)
{
    health_request_t *request = context;
    request->operation = operation;
    solaris_config_manager_t *manager = solaris_config_manager_find(engine);
    return manager ? check_request(manager, request) : SOLARIS_ECLOSED;
}
static void check_cancel(void *context)
{
    health_request_t *request = context;
    if (request->plan)
        finish_request(request, SOLARIS_ECANCELLED);
}
static void check_complete(void *context, solaris_status_t status, uint64_t revision)
{
    health_request_t *request = context;
    (void)revision;
    solaris_error_t error;
    (void)solaris_error_set(&error, status, 0, NULL);
    if (request->callback)
        request->callback(request->context, status, status == SOLARIS_OK ? &request->result : NULL,
                          status == SOLARIS_OK ? NULL : &error);
}
static void check_dispose(void *context)
{
    health_request_t *request = context;
    solaris_memory_free(request->pending);
    solaris_memory_free(request);
}
static solaris_status_t check_now(solaris_engine_t *engine, uint64_t expected, uint64_t target,
                                   solaris_health_check_callback_t callback, void *context, uint64_t *id,
                                   solaris_error_t *error)
{
    health_request_t *request = solaris_memory_allocate(solaris_runtime_budget(engine), sizeof(*request));
    if (!request)
        return solaris_error_set(error, SOLARIS_ENOMEM, 0, NULL);
    *request = (health_request_t){.result = {.config_revision = expected, .target_id = target},
                                   .callback = callback, .context = context};
    solaris_runtime_request_t descriptor = {.operation = SOLARIS_OPERATION_CHECK_NOW, .requires_running = 1,
                                            .context = request, .start = check_start, .cancel = check_cancel,
                                            .complete = check_complete, .dispose = check_dispose};
    solaris_status_t status = solaris_runtime_request_submit(engine, &descriptor, id, error);
    if (status != SOLARIS_OK)
        check_dispose(request);
    return status;
}
static solaris_status_t refresh(solaris_config_bundle_t *bundle, solaris_control_view_t *next,
                                 solaris_health_snapshot_t **out)
{
    int changed = 0;
    return compute(bundle, next, out, &changed);
}
static void health_commit(solaris_service_commit_t phase, solaris_config_request_t *request)
{
    if (phase == SOLARIS_SERVICE_BEFORE_PUBLISH)
        rebase(request->bundle, request->base.context);
    else if (phase == SOLARIS_SERVICE_ACTIVATE)
        activate(request->manager, request->bundle);
}
static void health_release(solaris_service_release_t phase, solaris_config_request_t *request,
                            solaris_config_bundle_t *bundle)
{
    (void)request;
    if (phase == SOLARIS_SERVICE_RELEASE_BUNDLE)
        plan_destroy(bundle->health);
}
const solaris_engine_service_t solaris_health_engine_service = {.name = "group-health", .prepare = plan_prepare,
    .commit = health_commit, .stop = health_stop, .release = health_release};
const solaris_health_control_t solaris_group_health_control = {.refresh = refresh, .check_now = check_now};
