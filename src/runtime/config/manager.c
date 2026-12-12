#include "runtime/config/manager_internal.h"
#include "api/common/error.h"
#include "transport/tls/roots.h"
#include <assert.h>
#include <stdlib.h>
#include <string.h>

static void bundle_abort(solaris_config_bundle_t *bundle);
static void owner_action(void *context);
static void owner_prepare(void *context, solaris_status_t status);
static void prepare_start_owners(solaris_config_request_t *request);
static void apply_commit(solaris_config_request_t *request);

static solaris_status_t services_prepare(solaris_service_prepare_t phase, solaris_config_request_t *request,
                                         solaris_config_bundle_t *bundle)
{
    const solaris_engine_service_t *service;
    for (size_t i = 0; (service = solaris_engine_service_at(i)); ++i) {
        if (!service->prepare)
            continue;
        solaris_status_t rc = service->prepare(phase, request, bundle);
        if (rc != SOLARIS_OK)
            return rc;
    }
    return SOLARIS_OK;
}
static void services_commit(solaris_service_commit_t phase, solaris_config_request_t *request)
{
    const solaris_engine_service_t *service;
    for (size_t i = 0; (service = solaris_engine_service_at(i)); ++i)
        if (service->commit)
            service->commit(phase, request);
}
static int services_stop(solaris_service_stop_t phase, solaris_config_manager_t *manager)
{
    const solaris_engine_service_t *service;
    int drained = 1;
    for (size_t i = 0; (service = solaris_engine_service_at(i)); ++i)
        if (service->stop)
            drained &= service->stop(phase, manager);
    return drained;
}
static void services_release(solaris_service_release_t phase, solaris_config_request_t *request,
                             solaris_config_bundle_t *bundle)
{
    const solaris_engine_service_t *service;
    for (size_t i = 0; (service = solaris_engine_service_at(i)); ++i)
        if (service->release)
            service->release(phase, request, bundle);
}

void solaris_config_manager_retain(solaris_config_manager_t *manager)
{
    atomic_fetch_add_explicit(&manager->references, 1, memory_order_relaxed);
}
void solaris_config_manager_release(solaris_config_manager_t *manager)
{
    if (atomic_fetch_sub_explicit(&manager->references, 1, memory_order_acq_rel) == 1) {
        assert(!manager->engine && !manager->bundles && !manager->preparing && !manager->switching);
        uv_mutex_destroy(&manager->policy_mutex);
        uv_mutex_destroy(&manager->mutex);
        free(manager);
    }
}
static void prepared_drop(solaris_prepared_config_t *prepared)
{
    if (atomic_fetch_sub_explicit(&prepared->references, 1, memory_order_acq_rel) == 1) {
        solaris_config_manager_t *manager = prepared->manager;
        free(prepared);
        solaris_config_manager_release(manager);
    }
}
void solaris_prepared_config_retain(solaris_prepared_config_t *prepared)
{
    if (!prepared)
        return;
    atomic_fetch_add_explicit(&prepared->references, 1, memory_order_relaxed);
    atomic_fetch_add_explicit(&prepared->external, 1, memory_order_relaxed);
}
void solaris_prepared_config_release(solaris_prepared_config_t *prepared)
{
    if (!prepared)
        return;
    if (atomic_fetch_sub_explicit(&prepared->external, 1, memory_order_acq_rel) == 1)
        solaris_config_manager_schedule(prepared->manager);
    prepared_drop(prepared);
}
solaris_status_t solaris_prepared_config_get_info(const solaris_prepared_config_t *prepared,
                                                  solaris_prepared_config_info_t *out)
{
    if (!prepared || !out)
        return SOLARIS_EINVAL;
    *out = prepared->info;
    out->state = atomic_load_explicit(&prepared->state, memory_order_acquire);
    out->committed_revision = out->state == SOLARIS_PREPARED_COMMITTED
                                  ? atomic_load_explicit(&prepared->committed_revision, memory_order_acquire)
                                  : 0;
    return SOLARIS_OK;
}
void solaris_config_bundle_retain(void *context)
{
    atomic_fetch_add_explicit(&((solaris_config_bundle_t *)context)->references, 1, memory_order_relaxed);
}
void solaris_config_bundle_release(void *context)
{
    solaris_config_bundle_t *bundle = context;
    solaris_config_manager_t *manager = bundle->manager;
    solaris_config_manager_retain(manager);
    size_t previous = atomic_fetch_sub_explicit(&bundle->references, 1, memory_order_acq_rel);
    assert(previous > 1); /* manager owns the final list reference */
    if (previous == 2)
        solaris_config_manager_schedule(manager);
    solaris_config_manager_release(manager);
}
static void manager_wake(void *context)
{
    solaris_config_manager_t *manager = context;
    uv_mutex_lock(&manager->mutex);
    manager->wake_pending = 0;
    uv_mutex_unlock(&manager->mutex);
    solaris_config_manager_progress(manager);
}
void solaris_config_manager_schedule(solaris_config_manager_t *manager)
{
    uv_mutex_lock(&manager->mutex);
    solaris_engine_t *engine = manager->engine;
    int post = engine && !manager->wake_pending;
    if (post)
        manager->wake_pending = 1;
    if (post) {
        /* Serialize the borrowed engine pointer with attachment destruction.
         * Publication actions never acquire this mutex or post control work. */
        solaris_status_t rc = solaris_runtime_control_post(engine, &manager->wake);
        if (rc == SOLARIS_ECLOSED)
            manager->wake_pending = 0;
        else {
            assert(rc == SOLARIS_OK);
            (void)rc;
        }
    }
    uv_mutex_unlock(&manager->mutex);
}
static void worker_closed(void *context)
{
    ((solaris_config_owner_t *)context)->worker = NULL;
}
static void owner_cancelled(void *context)
{
    solaris_config_owner_t *owner = context;
    atomic_store_explicit(&owner->desired, OWNER_ACTION_FORCE, memory_order_release);
    solaris_config_owner_detach_listeners(owner, 1);
    if (owner->worker)
        (void)solaris_config_worker_retire(owner->worker);
}
static void owner_done_control(void *context)
{
    solaris_config_owner_t *owner = context;
    owner->drained = 1;
    solaris_config_manager_progress(owner->bundle->manager);
}
static void owner_done(void *context)
{
    solaris_config_owner_t *owner = context;
    if (owner->index == 0)
        services_release(SOLARIS_SERVICE_RELEASE_OWNER_ZERO, NULL, owner->bundle);
    solaris_memory_free(owner->group_sequence);
    solaris_status_t rc = solaris_runtime_control_post(owner->bundle->manager->engine, &owner->done_node);
    assert(rc == SOLARIS_OK);
    (void)rc;
}
static void owner_ready_control(void *context)
{
    solaris_config_owner_t *owner = context;
    owner->ready = 1;
    solaris_config_manager_progress(owner->bundle->manager);
}
static solaris_status_t owner_create_worker(solaris_config_owner_t *owner)
{
    solaris_config_bundle_t *bundle = owner->bundle;
    size_t count;
    const solaris_config_group_t *groups = solaris_config_groups(solaris_config_module_set_image(bundle->set), &count);
    for (size_t i = 0; i < count; ++i) {
        if (!(groups[i].module->needs & SOLARIS_GROUP_FLOW))
            continue;
        owner->group_sequence = solaris_memory_allocate(bundle->manager->budget, count * sizeof(*owner->group_sequence));
        if (!owner->group_sequence)
            return SOLARIS_ENOMEM;
        memset(owner->group_sequence, 0, count * sizeof(*owner->group_sequence));
        break;
    }
    solaris_config_worker_options_t options = {.owner = owner->owner,
                                               .set = bundle->set,
                                               .parent_scope = &owner->scope,
                                               .lease_context = bundle,
                                               .lease_retain = solaris_config_bundle_retain,
                                               .lease_release = solaris_config_bundle_release,
                                               .on_close = worker_closed,
                                               .context = owner};
    options.services.replay = bundle->manager->replay;
    options.services.dialer.traffic = bundle->manager->traffic;
    options.services.dialer.lookup_view.network_revision = 1u; /* no host network view */
    if (bundle->network) {
        solaris_network_snapshot_info_t info;
        (void)solaris_network_snapshot_get_info(bundle->network, &info);
        const solaris_socket_policy_t *policy = solaris_network_snapshot_policy(bundle->network);
        if (policy)
            options.services.dialer.async_policy = *policy;
        options.services.dialer.require_lookup = (int)info.strict_dns;
        options.services.dialer.lookup_view.network_revision = info.network_revision;
        options.services.dialer.lookup_view.resolver_revision = info.resolver_revision;
        options.services.dialer.lookup_view.config_revision = bundle->revision;
        options.services.dialer.network_view_present = 1;
        options.services.dialer.allowed_families = (info.ipv4_available ? 1u : 0u) | (info.ipv6_available ? 2u : 0u);
    }
    if (bundle->dns_lookup.start) {
        options.services.dialer.lookup = bundle->dns_lookup;
        options.services.dialer.lookup_view = bundle->dns_lookup_view;
    }
    options.services.diagnostic = solaris_log_service_diagnostic(bundle->manager->log);
    return solaris_config_worker_create(&options, &owner->worker, &owner->error);
}
static void owner_prepare(void *context, solaris_status_t status)
{
    solaris_config_owner_t *owner = context;
    solaris_config_bundle_t *bundle = owner->bundle;
    if (status == SOLARIS_OK)
        status = solaris_scope_init(&owner->scope, owner->owner, owner_cancelled, owner_done, owner);
    if (status == SOLARIS_OK) {
        owner->initialized = 1;
        status = owner_create_worker(owner);
    }
    if (status == SOLARIS_OK && owner->index == 0)
        status = services_prepare(SOLARIS_SERVICE_PREPARE_OWNER_ZERO, NULL, bundle);
    if (status == SOLARIS_OK)
        status = solaris_config_owner_bind_listeners(owner);
    owner->status = status;
    if (status != SOLARIS_OK && owner->initialized) {
        solaris_config_owner_detach_listeners(owner, 1);
        if (owner->worker)
            (void)solaris_config_worker_retire(owner->worker);
        solaris_scope_cancel(&owner->scope);
    }
    solaris_status_t rc = solaris_runtime_control_post(bundle->manager->engine, &owner->ready_node);
    assert(rc == SOLARIS_OK);
    (void)rc;
    if (!owner->initialized) {
        rc = solaris_runtime_control_post(bundle->manager->engine, &owner->done_node);
        assert(rc == SOLARIS_OK);
        (void)rc;
    }
}
void solaris_config_bundle_resume_owners(solaris_config_bundle_t *bundle, solaris_status_t status)
{
    solaris_config_manager_t *manager = bundle->manager;
    solaris_config_request_t *request = bundle->request;
    bundle->prepare_pending = 0;
    if (request->cancelled || manager->lifecycle != MANAGER_RUNNING || bundle->state != BUNDLE_PREPARING)
        status = SOLARIS_ECANCELLED;
    for (size_t i = 0; i < bundle->owner_count; ++i) {
        solaris_config_owner_t *owner = &bundle->owners[i];
        solaris_status_t rc = status == SOLARIS_OK ? solaris_executor_post(owner->owner, owner_prepare, owner) : status;
        if (rc != SOLARIS_OK) {
            owner->ready = owner->drained = 1;
            owner->status = rc;
            if (status != SOLARIS_OK && request->error.code == rc)
                owner->error = request->error;
        }
    }
    solaris_config_manager_progress(manager);
}
static void owner_action(void *context)
{
    solaris_config_owner_t *owner = context;
    int action = atomic_load_explicit(&owner->desired, memory_order_acquire);
    if (owner->initialized && !owner->scope.finishing) {
        solaris_config_owner_detach_listeners(owner, action >= OWNER_ACTION_FORCE);
        if (action >= OWNER_ACTION_RETIRE) {
            if (owner->worker)
                (void)solaris_config_worker_retire(owner->worker);
            solaris_scope_cancel(&owner->scope);
        }
    }
    solaris_config_bundle_release(owner->bundle);
}
static void send_action(solaris_config_bundle_t *bundle, solaris_owner_action_t action)
{
    for (size_t i = 0; i < bundle->owner_count; ++i) {
        solaris_config_owner_t *owner = &bundle->owners[i];
        if (owner->drained || !owner->ready)
            continue;
        int previous = atomic_load_explicit(&owner->desired, memory_order_relaxed);
        while ((int)action > previous &&
               !atomic_compare_exchange_weak_explicit(&owner->desired, &previous, (int)action, memory_order_acq_rel,
                                                      memory_order_acquire)) {
        }
        if ((int)action <= previous)
            continue;
        solaris_config_bundle_retain(bundle);
        solaris_status_t rc = solaris_executor_defer(owner->owner, &owner->action);
        if (rc != SOLARIS_OK)
            solaris_config_bundle_release(bundle);
        assert(rc == SOLARIS_OK || rc == SOLARIS_EBUSY);
        (void)rc;
    }
}
static void bundle_abort(solaris_config_bundle_t *bundle)
{
    /* The accepted switch still owns its owner completion and base lease.
     * It will abort after the ACK, letting stop suppress any rollback. */
    if (bundle->state == BUNDLE_SWITCHING && bundle->manager->switching == bundle->request)
        return;
    bundle->state = BUNDLE_ABORTING;
    if (bundle->prepared)
        atomic_store_explicit(&bundle->prepared->state, SOLARIS_PREPARED_CLOSED, memory_order_release);
    send_action(bundle, OWNER_ACTION_FORCE);
}
static void bundle_destroy_unlinked(solaris_config_bundle_t *bundle)
{
    if (!bundle)
        return;
    solaris_config_module_set_release(bundle->set);
    solaris_control_view_release(bundle->control);
    solaris_health_snapshot_release(bundle->health_snapshot);
    services_release(SOLARIS_SERVICE_RELEASE_BUNDLE, NULL, bundle);
    solaris_memory_free(bundle->infos);
    for (size_t i = 0; bundle->bindings && i < bundle->binding_count; ++i)
        solaris_config_source_release(bundle->bindings[i].source);
    solaris_memory_free(bundle->bindings);
    solaris_memory_free(bundle->owners);
    solaris_network_snapshot_release(bundle->network);
    solaris_memory_free(bundle);
}
static void bundle_free(solaris_config_bundle_t *bundle)
{
    solaris_config_manager_t *manager = bundle->manager;
    assert(atomic_load_explicit(&bundle->references, memory_order_acquire) == 1);
    solaris_config_bundle_t **cursor = &manager->bundles;
    while (*cursor != bundle) {
        assert(*cursor);
        cursor = &(*cursor)->next;
    }
    *cursor = bundle->next;
    if (bundle->prepared) {
        bundle->prepared->bundle = NULL;
        atomic_store_explicit(&bundle->prepared->state, SOLARIS_PREPARED_CLOSED, memory_order_release);
        prepared_drop(bundle->prepared);
    }
    bundle_destroy_unlinked(bundle);
}
static void finish_request(solaris_config_request_t *request, solaris_status_t status)
{
    solaris_config_manager_t *manager = request->manager;
    if (manager->preparing == request)
        manager->preparing = NULL;
    request->status = status;
    solaris_runtime_operation_t *operation = request->operation;
    request->operation = NULL;
    solaris_runtime_operation_complete(operation, status, 0);
}
static solaris_status_t prepare_publish(void *context, uint64_t *revision)
{
    solaris_config_request_t *request = context;
    solaris_config_bundle_t *bundle = request->bundle;
    *revision = 0;
    solaris_config_manager_t *manager = request->manager;
    if (manager->lifecycle != MANAGER_RUNNING)
        return SOLARIS_ECANCELLED;
    atomic_store_explicit(&bundle->prepared->state, SOLARIS_PREPARED_READY, memory_order_release);
    solaris_prepared_config_retain(bundle->prepared);
    request->output = bundle->prepared;
    bundle->state = BUNDLE_READY;
    bundle->request = NULL;
    manager->preparing = NULL;
    return SOLARIS_OK;
}
static void bundle_finish_prepare(solaris_config_bundle_t *bundle)
{
    solaris_config_request_t *request = bundle->request;
    solaris_config_manager_t *manager = bundle->manager;
    solaris_status_t status =
        request->cancelled || manager->lifecycle != MANAGER_RUNNING ? SOLARIS_ECANCELLED : SOLARIS_OK;
    for (size_t i = 0; i < bundle->owner_count; ++i)
        if (status == SOLARIS_OK && bundle->owners[i].status != SOLARIS_OK) {
            status = bundle->owners[i].status;
            request->error = bundle->owners[i].error;
        }
    if (status == SOLARIS_OK)
        status = solaris_config_validate_unique_slots(bundle, &request->error);
    if (status == SOLARIS_OK) {
        memcpy(bundle->prepared->listeners, bundle->infos, bundle->binding_count * sizeof(*bundle->infos));
        if (request->kind == SOLARIS_OPERATION_CONFIG_APPLY) {
            /* Not a result: the same operation continues into its commit. */
            uint64_t unused;
            status = solaris_runtime_operation_cancelled(request->operation) ? SOLARIS_ECANCELLED
                                                                             : prepare_publish(request, &unused);
            if (status == SOLARIS_OK) {
                apply_commit(request);
                return;
            }
        } else {
            status = solaris_runtime_operation_finish(request->operation, prepare_publish, request);
            if (status == SOLARIS_OK) {
                request->operation = NULL;
                request->bundle = NULL;
            }
        }
    }
    if (status != SOLARIS_OK) {
        request->status = status;
        bundle_abort(bundle);
    }
}
/* Services may let borrowers upgrade a weak bundle pointer under policy_mutex.
 * Detach those pointers before giving up the final list reference. */
static int bundle_detach(solaris_config_bundle_t *bundle)
{
    solaris_config_manager_t *manager = bundle->manager;
    uv_mutex_lock(&manager->policy_mutex);
    int idle = atomic_load_explicit(&bundle->references, memory_order_acquire) == 1;
    if (idle)
        services_release(SOLARIS_SERVICE_DETACH_BUNDLE, NULL, bundle);
    uv_mutex_unlock(&manager->policy_mutex);
    return idle;
}
void solaris_config_manager_progress(solaris_config_manager_t *manager)
{
    if (manager->progressing)
        return;
    manager->progressing = 1;
    for (solaris_config_bundle_t *bundle = manager->bundles, *next; bundle; bundle = next) {
        next = bundle->next;
        int ready = !bundle->prepare_pending, drained = !bundle->prepare_pending;
        for (size_t i = 0; i < bundle->owner_count; ++i) {
            ready &= bundle->owners[i].ready;
            drained &= bundle->owners[i].drained;
        }
        if (bundle->state == BUNDLE_PREPARING && ready)
            bundle_finish_prepare(bundle);
        if (bundle->state == BUNDLE_READY && !atomic_load_explicit(&bundle->prepared->external, memory_order_acquire))
            bundle_abort(bundle);
        if (bundle->state == BUNDLE_RETIRING) {
            bundle->state = BUNDLE_DRAINING;
            send_action(bundle, OWNER_ACTION_DETACH);
        }
        if (bundle->state == BUNDLE_ABORTING)
            send_action(bundle, OWNER_ACTION_FORCE);
        if (bundle->state == BUNDLE_DRAINING && atomic_load_explicit(&bundle->references, memory_order_acquire) == 1) {
            bundle->state = BUNDLE_CLOSING;
            send_action(bundle, OWNER_ACTION_RETIRE);
        }
        if (bundle->state >= BUNDLE_RETIRING && drained &&
            atomic_load_explicit(&bundle->references, memory_order_acquire) == 1 &&
            (manager->lifecycle == MANAGER_RUNNING || solaris_config_slots_drained(manager->slots)) &&
            bundle_detach(bundle)) {
            solaris_config_request_t *request = bundle->request;
            if (request) {
                request->bundle = NULL;
                bundle->request = NULL;
            }
            bundle_free(bundle);
            if (request)
                finish_request(request, request->status == SOLARIS_OK ? SOLARIS_ECANCELLED : request->status);
        }
    }
    manager->progressing = 0;
}
static void prepare_work(uv_work_t *work)
{
    solaris_config_request_t *request = work->data;
    request->status =
        solaris_config_module_set_create(request->manager->budget, request->image, request->trust,
                                         request->trust_length, request->trust_flags, &request->set, &request->error);
    if (request->status == SOLARIS_OK)
        request->status = services_prepare(SOLARIS_SERVICE_PREPARE_WORK, request, NULL);
}
static void prepare_after_work(uv_work_t *work, int status)
{
    solaris_config_request_t *request = work->data;
    request->work_active = 0;
    if (status == UV_ECANCELED || request->cancelled || request->manager->lifecycle != MANAGER_RUNNING ||
        solaris_runtime_operation_cancelled(request->operation))
        request->status = SOLARIS_ECANCELLED;
    if (request->status != SOLARIS_OK) {
        solaris_config_module_set_release(request->set);
        request->set = NULL;
        solaris_snapshot_ref_release(&request->base);
        finish_request(request, request->status);
        return;
    }
    prepare_start_owners(request);
}
static solaris_status_t ensure_replay_store(solaris_config_manager_t *manager, const solaris_config_t *image)
{
    if (manager->replay)
        return SOLARIS_OK;
    size_t node_count;
    const solaris_config_node_t *nodes = solaris_config_nodes(image, &node_count);
    for (size_t i = 0; i < node_count; ++i)
        if (nodes[i].requirements & SOLARIS_MODULE_REQUIRES_REPLAY)
            return solaris_replay_create(manager->budget, 16384, 0, NULL, NULL, &manager->replay);
    return SOLARIS_OK;
}
static solaris_status_t bundle_allocate(solaris_config_request_t *request, solaris_config_bundle_t **out)
{
    *out = NULL;
    solaris_config_manager_t *manager = request->manager;
    solaris_budget_t *budget = manager->budget;
    size_t listener_count, group_count;
    (void)solaris_config_listeners(request->image, &listener_count);
    (void)solaris_config_groups(request->image, &group_count);
    uint32_t owner_count = solaris_runtime_worker_count(manager->engine);
    solaris_config_bundle_t *bundle = solaris_memory_allocate(budget, sizeof(*bundle));
    if (!bundle)
        return SOLARIS_ENOMEM;
    memset(bundle, 0, sizeof(*bundle));
    bundle->manager = manager;
    bundle->network = request->network;
    request->network = NULL;
    atomic_init(&bundle->fakeip_candidate, 0);
    atomic_init(&bundle->references, 1);
    bundle->owner_count = owner_count;
    bundle->binding_count = listener_count;
    bundle->group_count = group_count;
    bundle->owners = solaris_memory_allocate(budget, owner_count * sizeof(*bundle->owners));
    bundle->bindings =
        solaris_memory_allocate(budget, (listener_count ? listener_count : 1) * sizeof(*bundle->bindings));
    if (bundle->bindings) memset(bundle->bindings, 0, listener_count * sizeof(*bundle->bindings));
    bundle->infos = solaris_memory_allocate(budget, (listener_count ? listener_count : 1) * sizeof(*bundle->infos));
    solaris_status_t rc = solaris_control_view_create(budget, request->image, &bundle->control);
    if (!owner_count || !bundle->owners || !bundle->bindings || !bundle->infos || !bundle->control ||
        listener_count > (SIZE_MAX - sizeof(solaris_prepared_config_t)) / sizeof(solaris_config_listener_info_t)) {
        bundle_destroy_unlinked(bundle);
        return rc != SOLARIS_OK ? rc : SOLARIS_ENOMEM;
    }
    memset(bundle->owners, 0, owner_count * sizeof(*bundle->owners));
    memset(bundle->infos, 0, listener_count * sizeof(*bundle->infos));
    rc = services_prepare(SOLARIS_SERVICE_PREPARE_BUNDLE, request, bundle);
    if (rc != SOLARIS_OK) {
        bundle_destroy_unlinked(bundle);
        return rc;
    }
    /* The base was pinned before asynchronous module preparation. Never
     * silently rebase a candidate over a commit that happened meanwhile.
     * Keep the final revision available for a stop tombstone, even at the
     * counter boundary; an active MAX revision could otherwise never drain. */
    if (request->base.revision >= UINT64_MAX - 1) {
        bundle_destroy_unlinked(bundle);
        return SOLARIS_EOVERFLOW;
    }
    bundle->base_revision = request->base.revision;
    bundle->revision = request->base.revision + 1;
    bundle->runtime_generation = manager->generation;
    *out = bundle;
    return SOLARIS_OK;
}
static solaris_status_t bundle_init_owners(solaris_config_bundle_t *bundle)
{
    solaris_config_manager_t *manager = bundle->manager;
    for (size_t i = 0; i < bundle->owner_count; ++i) {
        solaris_config_owner_t *owner = &bundle->owners[i];
        owner->bundle = bundle;
        owner->index = (uint32_t)i;
        owner->owner = solaris_runtime_executor(manager->engine, i);
        if (!owner->owner)
            return SOLARIS_ECANCELLED;
        atomic_init(&owner->desired, OWNER_ACTION_NONE);
        owner->action = (solaris_deferred_t){.run = owner_action, .context = owner};
        owner->ready_node = (solaris_control_completion_t){.run = owner_ready_control, .context = owner};
        owner->done_node = (solaris_control_completion_t){.run = owner_done_control, .context = owner};
    }
    return SOLARIS_OK;
}
static solaris_status_t prepared_create(solaris_config_bundle_t *bundle)
{
    /* Public metadata deliberately uses library-default allocation: it can
     * outlive engine destruction and therefore cannot retain host allocator
     * callbacks whose lifetime ends with that engine. */
    solaris_prepared_config_t *prepared =
        calloc(1, sizeof(*prepared) + bundle->binding_count * sizeof(*bundle->infos));
    if (!prepared)
        return SOLARIS_ENOMEM;
    atomic_init(&prepared->references, 1);
    atomic_init(&prepared->external, 0);
    atomic_init(&prepared->state, SOLARIS_PREPARED_COMMITTING);
    atomic_init(&prepared->committed_revision, 0);
    solaris_config_manager_retain(bundle->manager);
    prepared->manager = bundle->manager;
    prepared->bundle = bundle;
    prepared->info = (solaris_prepared_config_info_t){.base_revision = bundle->base_revision,
                                                      .runtime_generation = bundle->runtime_generation,
                                                      .listener_count = bundle->binding_count};
    bundle->prepared = prepared;
    return SOLARIS_OK;
}
static void prepare_start_owners(solaris_config_request_t *request)
{
    solaris_config_manager_t *manager = request->manager;
    solaris_config_bundle_t *bundle = NULL;
    solaris_status_t rc = ensure_replay_store(manager, request->image);
    if (rc == SOLARIS_OK)
        rc = bundle_allocate(request, &bundle);
    if (rc == SOLARIS_OK)
        rc = bundle_init_owners(bundle);
    if (rc == SOLARIS_OK)
        rc = solaris_config_plan_bindings(bundle, request, request->base.context);
    if (rc == SOLARIS_OK)
        rc = prepared_create(bundle);
    if (rc != SOLARIS_OK) {
        bundle_destroy_unlinked(bundle);
        solaris_snapshot_ref_release(&request->base);
        finish_request(request, rc);
        return;
    }
    bundle->set = request->set;
    request->set = NULL;
    bundle->state = BUNDLE_PREPARING;
    bundle->request = request;
    request->bundle = bundle;
    bundle->next = manager->bundles;
    manager->bundles = bundle;
    /* Base/auth metadata is now copied. Do not keep the old runtime lease
     * through rollback callbacks: stop must be able to drain that old bundle. */
    solaris_snapshot_ref_release(&request->base);
    rc = services_prepare(SOLARIS_SERVICE_PREPARE_OWNERS, request, bundle);
    if (rc == SOLARIS_OK && bundle->prepare_pending)
        solaris_config_manager_progress(manager);
    else
        solaris_config_bundle_resume_owners(bundle, rc);
}
static solaris_status_t prepare_start(void *context, solaris_engine_t *engine, solaris_runtime_operation_t *operation)
{
    solaris_config_request_t *request = context;
    request->operation_id = solaris_runtime_operation_id(operation);
    solaris_config_manager_t *manager = request->manager;
    solaris_engine_info_t runtime;
    (void)solaris_engine_get_info(engine, &runtime, NULL);
    if (manager->lifecycle == MANAGER_DESTROYING ||
        (manager->lifecycle == MANAGER_STOPPING && runtime.generation == manager->generation))
        return SOLARIS_ECLOSED;
    if (manager->preparing || manager->switching)
        return SOLARIS_EBUSY;
    solaris_status_t acquired = solaris_publication_acquire(manager->publication, &request->base);
    if (acquired != SOLARIS_OK)
        return acquired;
    manager->lifecycle = MANAGER_RUNNING;
    manager->generation = runtime.generation;
    manager->preparing = request;
    request->operation = operation;
    if (!request->network) {
        solaris_config_bundle_t *base = request->base.context;
        if (base) {
            request->network = base->network;
            solaris_network_snapshot_retain(request->network);
        } else {
            request->network = solaris_runtime_network_acquire(engine);
        }
    }
    request->work.data = request;
    int rc = uv_queue_work(solaris_runtime_control_loop(engine), &request->work, prepare_work, prepare_after_work);
    if (rc != 0) {
        manager->preparing = NULL;
        request->operation = NULL;
        solaris_snapshot_ref_release(&request->base);
        return rc == UV_ENOMEM ? SOLARIS_ENOMEM : SOLARIS_EIO;
    }
    request->work_active = 1;
    return SOLARIS_OK;
}
/* Only the control owner changes published mode or advances the base. Check
 * before interrupting any source, then again inside the publication fence. */
static solaris_status_t commit_validate(solaris_config_request_t *request)
{
    solaris_config_manager_t *manager = request->manager;
    solaris_config_bundle_t *bundle = request->bundle;
    if (manager->lifecycle != MANAGER_RUNNING)
        return SOLARIS_ECANCELLED;
    if (manager->selection_serial == UINT64_MAX)
        return SOLARIS_EOVERFLOW;
    if (request->base.revision != bundle->base_revision)
        return SOLARIS_EAGAIN;
    solaris_config_bundle_t *old = request->base.context;
    size_t rule_count =
        solaris_route_table_rule_count(solaris_config_route_table(solaris_config_module_set_image(bundle->set)));
    if (old && old->control->mode == SOLARIS_MODE_RULE && !rule_count)
        return solaris_error_set(&request->error, SOLARIS_EINVAL, 0,
                                 "preserving rule mode requires an explicit FINAL rule in the candidate");
    return SOLARIS_OK;
}
static solaris_status_t commit_publish(void *context, uint64_t *revision)
{
    solaris_config_request_t *request = context;
    solaris_config_manager_t *manager = request->manager;
    solaris_config_bundle_t *bundle = request->bundle;
    solaris_config_bundle_t *old = request->base.context;
    solaris_status_t status = commit_validate(request);
    if (status != SOLARIS_OK)
        return status;
    uv_mutex_lock(&manager->policy_mutex);
    solaris_control_view_migrate(bundle->control, solaris_config_module_set_image(bundle->set),
                                 old ? old->control : NULL, old ? solaris_config_module_set_image(old->set) : NULL,
                                 manager->selection_serial + 1);
    services_commit(SOLARIS_SERVICE_BEFORE_PUBLISH, request);
    solaris_snapshot_ref_t next = {.context = bundle,
                                   .retain = solaris_config_bundle_retain,
                                   .release = solaris_config_bundle_release,
                                   .revision = bundle->revision};
    uint64_t actual;
    solaris_status_t rc = solaris_publication_publish(manager->publication, bundle->base_revision, &next, &actual);
    if (rc == SOLARIS_OK) {
        solaris_runtime_network_committed(manager->engine, bundle->network);
        manager->selection_serial++;
        services_commit(SOLARIS_SERVICE_PUBLISHED, request);
        bundle->state = BUNDLE_ACTIVE;
        bundle->request = NULL;
        if (old)
            old->state = BUNDLE_RETIRING;
        atomic_store_explicit(&request->prepared->committed_revision, actual, memory_order_release);
        atomic_store_explicit(&request->prepared->state, SOLARIS_PREPARED_COMMITTED, memory_order_release);
        request->prepared->bundle = NULL;
        bundle->prepared = NULL;
        *revision = actual;
    }
    uv_mutex_unlock(&manager->policy_mutex);
    return rc;
}
static void commit_complete(solaris_config_request_t *request, solaris_status_t status)
{
    solaris_config_manager_t *manager = request->manager;
    if (manager->switching == request) manager->switching = NULL;
    /* This lease prevents publication.release from posting to the engine
     * while runtime_operation_finish holds the cancellation mutex. */
    solaris_snapshot_ref_release(&request->base);
    if (status == SOLARIS_OK) {
        services_commit(SOLARIS_SERVICE_ACTIVATE, request);
        solaris_config_events_committed(request->bundle);
        request->operation = NULL;
        request->bundle = NULL;
        prepared_drop(request->prepared); /* release candidate's internal metadata ref */
        solaris_config_manager_schedule(manager);
    } else {
        request->status = status;
        if (request->error.code != status)
            solaris_error_set(&request->error, status, 0,
                              status == SOLARIS_EAGAIN ? "prepared configuration base revision is stale" : NULL);
        bundle_abort(request->bundle);
        solaris_config_manager_progress(manager);
    }
}

static solaris_status_t post_source_switch(solaris_config_request_t *request, size_t index)
{
    const solaris_config_bundle_t *bundle = request->bundle;
    request->switch_index = index;
    request->switch_touched = 0;
    request->switch_error = (solaris_error_t){0};
    return solaris_executor_defer(bundle->owners[bundle->bindings[index].owner_index].owner, &request->switch_owner);
}

static void commit_switch_continue(solaris_config_request_t *request)
{
    solaris_config_manager_t *manager = request->manager;
    solaris_config_bundle_t *bundle = request->bundle;
    if (!request->switch_revert) {
        solaris_status_t status = request->status;
        if (request->cancelled || solaris_runtime_operation_cancelled(request->operation))
            status = SOLARIS_ECANCELLED;
        if (status == SOLARIS_OK) status = commit_validate(request);
        while (status == SOLARIS_OK && request->switch_cursor < bundle->binding_count) {
            size_t index = request->switch_cursor++;
            if (!bundle->bindings[index].source_rebuild) continue;
            status = post_source_switch(request, index);
            if (status == SOLARIS_OK) return;
            request->switch_cursor--; /* This source was not touched. */
        }
        if (status == SOLARIS_OK)
            status = solaris_runtime_operation_finish(request->operation, commit_publish, request);
        if (status == SOLARIS_OK) { commit_complete(request, status); return; }
        request->status = status;
        request->switch_revert = 1;
    }
    if (manager->lifecycle == MANAGER_RUNNING) {
        /* Unwind only attempted sources, including one that failed after
         * closing its old instance. No new candidate may start concurrently. */
        while (request->switch_cursor) {
            size_t index = --request->switch_cursor;
            if (!bundle->bindings[index].source_rebuild) continue;
            if (post_source_switch(request, index) == SOLARIS_OK) return;
            request->switch_restore_failed = 1;
        }
    } else request->status = SOLARIS_ECANCELLED;
    if (request->switch_interrupted) {
        const char *message = manager->lifecycle != MANAGER_RUNNING ? "packet source rebuild interrupted by stop" :
            request->switch_restore_failed ? "packet source rebuild interrupted flows and could not restore the old device" :
            "packet source rebuild interrupted flows; previous device restored";
        solaris_error_set(&request->error, request->status, request->error.system_code, message);
    }
    commit_complete(request, request->status);
}

static void commit_switch_done(void *context)
{
    solaris_config_request_t *request = context;
    if (!request->switch_revert) {
        if (request->switch_touched) request->switch_interrupted = 1;
        else request->switch_cursor--; /* Cancelled before closing the old device. */
    }
    if (request->switch_status != SOLARIS_OK) {
        if (request->switch_revert) request->switch_restore_failed = 1;
        else if (!request->cancelled) {
            request->status = request->switch_status;
            request->error = request->switch_error;
        }
    }
    commit_switch_continue(request);
}

/* Claims request->prepared for this operation, or fails without touching it. */
static solaris_status_t commit_begin(solaris_config_request_t *request, solaris_runtime_operation_t *operation)
{
    solaris_config_manager_t *manager = request->manager;
    solaris_prepared_config_t *prepared = request->prepared;
    if (prepared->manager != manager ||
        atomic_load_explicit(&prepared->state, memory_order_acquire) != SOLARIS_PREPARED_READY || !prepared->bundle ||
        manager->lifecycle != MANAGER_RUNNING || prepared->info.runtime_generation != manager->generation)
        return SOLARIS_ECLOSED;
    solaris_config_bundle_t *bundle = prepared->bundle;
    if (manager->switching || (bundle->source_rebuild_count && manager->preparing))
        return SOLARIS_EBUSY;
    atomic_store_explicit(&prepared->state, SOLARIS_PREPARED_COMMITTING, memory_order_release);
    request->bundle = bundle;
    request->operation = operation;
    bundle->request = request;
    solaris_status_t status = solaris_publication_acquire(manager->publication, &request->base);
    if (status == SOLARIS_OK && bundle->source_rebuild_count) {
        manager->switching = request;
        bundle->state = BUNDLE_SWITCHING;
        request->switch_owner = (solaris_deferred_t){.run = solaris_config_source_switch_owner, .context = request};
        request->switch_done = (solaris_control_completion_t){.run = commit_switch_done, .context = request};
        commit_switch_continue(request);
    } else {
        if (status == SOLARIS_OK)
            status = solaris_runtime_operation_finish(operation, commit_publish, request);
        commit_complete(request, status);
    }
    return SOLARIS_OK;
}
static solaris_status_t commit_start(void *context, solaris_engine_t *engine, solaris_runtime_operation_t *operation)
{
    solaris_config_request_t *request = context;
    (void)engine;
    request->operation_id = solaris_runtime_operation_id(operation);
    return commit_begin(request, operation);
}
/* The prepare half of an apply succeeded: its candidate becomes the commit
 * half's reference, exactly as if the host had passed it to commit. */
static void apply_commit(solaris_config_request_t *request)
{
    solaris_runtime_operation_t *operation = request->operation;
    request->prepared = request->output;
    request->output = NULL;
    request->bundle = NULL;
    solaris_status_t status = commit_begin(request, operation);
    if (status != SOLARIS_OK)
        finish_request(request, status); /* dispose releases the unclaimed candidate */
}
static void request_cancel(void *context)
{
    solaris_config_request_t *request = context;
    request->cancelled = 1;
    if (request->work_active)
        (void)uv_cancel((uv_req_t *)&request->work);
    if (request->bundle) {
        request->status = SOLARIS_ECANCELLED;
        bundle_abort(request->bundle);
        solaris_config_manager_progress(request->manager);
    }
}
static void request_complete(void *context, solaris_status_t status, uint64_t revision)
{
    solaris_config_request_t *request = context;
    if (request->error.code != status)
        solaris_error_set(&request->error, status, 0, NULL);
    solaris_log_record_t record = {.runtime_generation = request->manager->generation,
                                   .config_revision = revision,
                                   .operation_id = request->operation_id,
                                   .event = request->kind == SOLARIS_OPERATION_CONFIG_PREPARE ? SOLARIS_LOG_PREPARE
                                                                                              : SOLARIS_LOG_COMMIT,
                                   .level = status == SOLARIS_OK           ? SOLARIS_LOG_INFO
                                            : status == SOLARIS_ECANCELLED ? SOLARIS_LOG_WARNING
                                                                           : SOLARIS_LOG_ERROR,
                                   .status = status,
                                   .component = "config"};
    solaris_log_service_emit(request->manager->log, &record);
    const solaris_error_t *error = status == SOLARIS_OK ? NULL : &request->error;
    if (request->kind == SOLARIS_OPERATION_CONFIG_PREPARE) {
        /* Without a callback the output stays here and dispose releases it. */
        solaris_prepared_config_t *output = status == SOLARIS_OK ? request->output : NULL;
        if (request->prepare_callback) {
            if (output) request->output = NULL; /* only a delivered candidate changes owner */
            request->prepare_callback(request->user, status, output, error);
        }
    } else if (request->commit_callback) {
        const solaris_config_commit_result_t result = {.config_revision = revision};
        request->commit_callback(request->user, status, status == SOLARIS_OK ? &result : NULL, error);
    }
}
static void request_dispose(void *context)
{
    solaris_config_request_t *request = context;
    if (request->output)
        solaris_prepared_config_release(request->output);
    if (request->prepared)
        solaris_prepared_config_release(request->prepared);
    solaris_snapshot_ref_release(&request->base);
    solaris_config_module_set_release(request->set);
    services_release(SOLARIS_SERVICE_RELEASE_REQUEST, request, NULL);
    solaris_network_snapshot_release(request->network);
    solaris_config_release(request->image);
    if (request->trust) {
        for (size_t i = 0; i < request->trust_length; ++i)
            ((volatile uint8_t *)request->trust)[i] = 0;
    }
    solaris_memory_free(request->trust);
    solaris_buffer_release(request->fakeip_checkpoint);
    solaris_memory_free(request->overrides);
    solaris_memory_free(request->override_addresses);
    solaris_config_dispose_sources(request);
    solaris_memory_free(request);
}
static solaris_status_t manager_stop(void *context, int destroy)
{
    solaris_config_manager_t *manager = context;
    if (destroy)
        manager->lifecycle = MANAGER_DESTROYING;
    else if (manager->lifecycle == MANAGER_RUNNING)
        manager->lifecycle = MANAGER_STOPPING;
    (void)services_stop(destroy ? SOLARIS_SERVICE_CLOSE : SOLARIS_SERVICE_STOP, manager);
    solaris_snapshot_ref_t old = {0};
    uv_mutex_lock(&manager->policy_mutex);
    solaris_status_t rc = solaris_publication_acquire(manager->publication, &old);
    if (rc == SOLARIS_OK) {
        if (old.revision != UINT64_MAX) {
            solaris_snapshot_ref_t empty = {.revision = old.revision + 1};
            uint64_t actual;
            rc = solaris_publication_publish(manager->publication, old.revision, &empty, &actual);
        } else if (old.context)
            rc = SOLARIS_EOVERFLOW;
    }
    uv_mutex_unlock(&manager->policy_mutex);
    solaris_snapshot_ref_release(&old);
    solaris_log_service_stop(manager->log, destroy);
    if (manager->preparing)
        request_cancel(manager->preparing);
    for (solaris_config_bundle_t *bundle = manager->bundles; bundle; bundle = bundle->next) {
        if (bundle->request) {
            bundle->request->cancelled = 1;
            bundle->request->status = SOLARIS_ECANCELLED;
        }
        bundle_abort(bundle);
    }
    solaris_config_manager_progress(manager);
    return rc;
}
static int manager_drained(void *context)
{
    solaris_config_manager_t *manager = context;
    solaris_config_manager_progress(manager);
    uv_mutex_lock(&manager->mutex);
    int queued = manager->wake_pending || solaris_config_events_pending(manager) ||
                 !services_stop(SOLARIS_SERVICE_DRAINED, manager);
    uv_mutex_unlock(&manager->mutex);
    return !manager->bundles && !manager->preparing && !queued &&
           solaris_config_slots_drained(manager->slots) && solaris_tracker_drained(manager->tracker) &&
           solaris_log_service_drained(manager->log);
}
static void manager_destroy(void *context)
{
    solaris_config_manager_t *manager = context;
    assert(!manager->bundles && !manager->preparing);
    (void)services_stop(SOLARIS_SERVICE_DESTROY, manager);
    uv_mutex_lock(&manager->mutex);
    manager->engine = NULL;
    manager->wake_pending = 0;
    manager->event_pending = 0;
    uv_mutex_unlock(&manager->mutex);
    solaris_publication_destroy(manager->publication);
    manager->publication = NULL;
    solaris_status_t rc = solaris_config_slots_destroy(manager->slots);
    assert(rc == SOLARIS_OK);
    (void)rc;
    manager->slots = NULL;
    solaris_replay_release(manager->replay);
    manager->replay = NULL;
    rc = solaris_tracker_destroy(manager->tracker);
    assert(rc == SOLARIS_OK);
    (void)rc;
    manager->tracker = NULL;
    solaris_traffic_counter_release(manager->traffic);
    manager->traffic = NULL;
    solaris_log_service_destroy(manager->log);
    manager->log = NULL;
    solaris_config_manager_release(manager);
}
solaris_config_manager_t *solaris_config_manager_find(solaris_engine_t *engine)
{
    return engine ? solaris_runtime_attachment_get(engine) : NULL;
}
solaris_status_t solaris_config_manager_ensure(solaris_engine_t *engine, solaris_config_manager_t **out)
{
    if (!engine || !out)
        return SOLARIS_EINVAL;
    *out = solaris_config_manager_find(engine);
    if (*out)
        return SOLARIS_OK;
    solaris_config_manager_t *manager = calloc(1, sizeof(*manager));
    if (!manager)
        return SOLARIS_ENOMEM;
    atomic_init(&manager->references, 1);
    atomic_init(&manager->fakeip_published, 0);
    atomic_init(&manager->fakeip_authorized, 0);
    if (uv_mutex_init(&manager->mutex)) {
        free(manager);
        return SOLARIS_EIO;
    }
    if (uv_mutex_init(&manager->policy_mutex)) {
        uv_mutex_destroy(&manager->mutex);
        free(manager);
        return SOLARIS_EIO;
    }
    manager->engine = engine;
    manager->budget = solaris_runtime_budget(engine);
    manager->fakeip_path = solaris_runtime_fakeip_checkpoint_path(engine);
    manager->wake = (solaris_control_completion_t){.run = manager_wake, .context = manager};
    solaris_config_events_init(manager);
    solaris_status_t rc = solaris_publication_create(manager->budget, &manager->publication);
    if (rc == SOLARIS_OK)
        rc = solaris_config_slots_create(manager->budget, solaris_config_slot_accept, solaris_config_slot_packet,
                                         solaris_config_slot_failed, manager, &manager->slots);
    if (rc == SOLARIS_OK)
        rc = solaris_tracker_create(manager->budget, 4096, 256, &manager->tracker);
    if (rc == SOLARIS_OK)
        rc = solaris_traffic_counter_create(manager->budget, &manager->traffic);
    if (rc == SOLARIS_OK)
        rc = solaris_log_service_create(manager->budget, &manager->log);
    if (rc == SOLARIS_OK) {
        solaris_runtime_attachment_t attachment = {
            .context = manager, .stop = manager_stop, .drained = manager_drained, .destroy = manager_destroy};
        void *existing = NULL;
        rc = solaris_runtime_attachment_install(engine, &attachment, &existing);
        if (rc == SOLARIS_OK) {
            *out = manager;
            return SOLARIS_OK;
        }
        if (rc == SOLARIS_EBUSY) {
            *out = existing;
            rc = SOLARIS_OK;
        }
    }
    if (manager->log)
        solaris_log_service_destroy(manager->log);
    if (manager->traffic)
        solaris_traffic_counter_release(manager->traffic);
    if (manager->tracker)
        (void)solaris_tracker_destroy(manager->tracker);
    if (manager->slots)
        (void)solaris_config_slots_destroy(manager->slots);
    solaris_publication_destroy(manager->publication);
    manager->engine = NULL;
    solaris_config_manager_release(manager);
    return rc;
}
void solaris_config_prepare_options_init(solaris_config_prepare_options_t *options)
{
    if (options)
        memset(options, 0, sizeof(*options));
}
/* Shared by prepare and apply; exactly one of the callbacks is used. */
static solaris_status_t submit_prepare(solaris_engine_t *engine, solaris_config_t *image,
                                       const solaris_config_prepare_options_t *options, solaris_operation_t kind,
                                       solaris_config_prepare_callback_t prepare_callback,
                                       solaris_config_commit_callback_t commit_callback, void *context,
                                       uint64_t *operation_id, solaris_error_t *error)
{
    if (operation_id)
        *operation_id = 0;
    if (!engine || !image || !operation_id ||
        (options && ((options->trust_length && !options->trust_pem) ||
                     options->trust_length > SOLARIS_TRUST_PEM_MAX_BYTES ||
                     (options->trust_flags & ~(uint32_t)SOLARIS_TRUST_PEM_ONLY) ||
                     (options->binding_count && !options->bindings) ||
                     (options->packet_source_count && !options->packet_sources) ||
                     (options->fakeip_flags &
                      ~(uint32_t)(SOLARIS_FAKEIP_HOST_DIRTY_RECORDED | SOLARIS_FAKEIP_HOST_FRESH_POOL)))))
        return solaris_error_set(error, SOLARIS_EINVAL, 0, "invalid configuration prepare inputs");
    const solaris_fakeip_checkpoint_input_t *checkpoint = options ? options->fakeip_checkpoint : NULL;
    if (checkpoint) {
        if (checkpoint->length > SOLARIS_FAKEIP_CHECKPOINT_MAX_BYTES)
            return solaris_error_set(error, SOLARIS_EOVERFLOW, 0, "Fake-IP checkpoint exceeds the size limit");
        const solaris_config_dns_t *dns = solaris_config_dns(image);
        if (!checkpoint->bytes || !checkpoint->length || !dns || !dns->fakeip ||
            (options->fakeip_flags & SOLARIS_FAKEIP_HOST_FRESH_POOL))
            return solaris_error_set(error, SOLARIS_EINVAL, 0, "Fake-IP import requires bytes and an enabled non-fresh pool");
    }
    size_t count;
    const solaris_config_listener_t *listeners = solaris_config_listeners(image, &count);
    size_t overrides = options ? options->binding_count : 0;
    size_t sources = options ? options->packet_source_count : 0;
    if (overrides > count || sources > count)
        return solaris_error_set(error, SOLARIS_EINVAL, 0, "too many listener overrides");
    solaris_config_manager_t *manager;
    solaris_status_t rc = solaris_config_manager_ensure(engine, &manager);
    if (rc != SOLARIS_OK)
        return solaris_error_set(error, rc, 0, NULL);
    solaris_config_request_t *request = solaris_memory_allocate(manager->budget, sizeof(*request));
    if (!request)
        return solaris_error_set(error, SOLARIS_ENOMEM, 0, NULL);
    memset(request, 0, sizeof(*request));
    request->manager = manager;
    request->kind = kind;
    request->prepare_callback = prepare_callback;
    request->commit_callback = commit_callback;
    request->user = context;
    request->image = image;
    solaris_config_retain(image);
    request->network = options ? options->network : NULL;
    solaris_network_snapshot_retain(request->network);
    request->override_count = overrides;
    rc = solaris_config_parse_overrides(request, listeners, count, options);
    if (rc != SOLARIS_OK)
        goto rejected;
    request->source_count = sources;
    rc = solaris_config_copy_sources(request, listeners, count, options);
    if (rc != SOLARIS_OK)
        goto rejected;
    request->fakeip_flags = options ? options->fakeip_flags : 0;
    if (checkpoint) {
        request->fakeip_manifest = checkpoint->manifest;
        rc = solaris_buffer_copy(manager->budget, checkpoint->bytes, checkpoint->length, &request->fakeip_checkpoint);
        if (rc != SOLARIS_OK) goto rejected;
    }
    request->trust_length = options ? options->trust_length : 0;
    request->trust_flags = solaris_tls_trust_flags(options ? options->trust_flags : 0);
    if (request->trust_length) {
        request->trust = solaris_memory_allocate(manager->budget, request->trust_length);
        if (!request->trust) {
            rc = SOLARIS_ENOMEM;
            goto rejected;
        }
        memcpy(request->trust, options->trust_pem, request->trust_length);
    }
    solaris_runtime_request_t operation = {.operation = kind,
                                           .requires_running = 1,
                                           .context = request,
                                           .start = prepare_start,
                                           .cancel = request_cancel,
                                           .complete = request_complete,
                                           .dispose = request_dispose};
    rc = solaris_runtime_request_submit(engine, &operation, operation_id, error);
    if (rc == SOLARIS_OK)
        return SOLARIS_OK;
rejected:
    request_dispose(request);
    return solaris_error_set(error, rc, 0, "configuration prepare was not accepted");
}
solaris_status_t solaris_engine_prepare_config(solaris_engine_t *engine, solaris_config_t *image,
                                               const solaris_config_prepare_options_t *options,
                                               solaris_config_prepare_callback_t callback, void *context,
                                               uint64_t *operation_id, solaris_error_t *error)
{
    return submit_prepare(engine, image, options, SOLARIS_OPERATION_CONFIG_PREPARE, callback, NULL, context,
                          operation_id, error);
}
solaris_status_t solaris_engine_apply_config(solaris_engine_t *engine, solaris_config_t *image,
                                             const solaris_config_prepare_options_t *options,
                                             solaris_config_commit_callback_t callback, void *context,
                                             uint64_t *operation_id, solaris_error_t *error)
{
    return submit_prepare(engine, image, options, SOLARIS_OPERATION_CONFIG_APPLY, NULL, callback, context,
                          operation_id, error);
}
solaris_status_t solaris_engine_commit_config(solaris_engine_t *engine, solaris_prepared_config_t *prepared,
                                              solaris_config_commit_callback_t callback, void *context,
                                              uint64_t *operation_id, solaris_error_t *error)
{
    if (operation_id)
        *operation_id = 0;
    if (!engine || !prepared || !operation_id)
        return solaris_error_set(error, SOLARIS_EINVAL, 0, NULL);
    solaris_config_manager_t *manager = solaris_config_manager_find(engine);
    if (!manager || manager != prepared->manager)
        return solaris_error_set(error, SOLARIS_EINVAL, 0, "prepared configuration belongs to another engine");
    solaris_config_request_t *request = solaris_memory_allocate(manager->budget, sizeof(*request));
    if (!request)
        return solaris_error_set(error, SOLARIS_ENOMEM, 0, NULL);
    memset(request, 0, sizeof(*request));
    request->manager = manager;
    request->kind = SOLARIS_OPERATION_CONFIG_COMMIT;
    request->prepared = prepared;
    solaris_prepared_config_retain(prepared);
    request->commit_callback = callback;
    request->user = context;
    solaris_runtime_request_t operation = {.operation = SOLARIS_OPERATION_CONFIG_COMMIT,
                                           .requires_running = 1,
                                           .context = request,
                                           .start = commit_start,
                                           .cancel = request_cancel,
                                           .complete = request_complete,
                                           .dispose = request_dispose};
    solaris_status_t rc = solaris_runtime_request_submit(engine, &operation, operation_id, error);
    if (rc != SOLARIS_OK)
        request_dispose(request);
    return rc;
}
solaris_tracker_t *solaris_config_manager_tracker(solaris_config_manager_t *manager)
{
    return manager ? manager->tracker : NULL;
}
solaris_traffic_counter_t *solaris_config_manager_traffic(solaris_config_manager_t *manager)
{
    return manager ? manager->traffic : NULL;
}
solaris_log_service_t *solaris_config_manager_log(solaris_config_manager_t *manager)
{
    return manager ? manager->log : NULL;
}
