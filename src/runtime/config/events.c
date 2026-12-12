#include "runtime/config/manager_internal.h"
#include <assert.h>

/* Runtime events are owed, not queued: a binding carries a sticky failure and
 * one pending flag, the manager one selection summary, and a single control
 * node delivers whatever is owed against the active publication. A flapping
 * producer therefore never grows a queue or calls the host from I/O threads. */

static void deliver(void *context);

void solaris_config_events_init(solaris_config_manager_t *manager)
{
    manager->event_node = (solaris_control_completion_t){.run = deliver, .context = manager};
}

int solaris_config_events_pending(solaris_config_manager_t *manager)
{
    return manager->event_pending;
}

static void schedule_locked(solaris_config_manager_t *manager)
{
    if (manager->event_pending || !manager->engine)
        return;
    solaris_status_t rc = solaris_runtime_control_post(manager->engine, &manager->event_node);
    if (rc == SOLARIS_OK)
        manager->event_pending = 1;
    else
        assert(rc == SOLARIS_ECLOSED);
}

void solaris_config_binding_failed(solaris_config_manager_t *manager, solaris_config_binding_t *binding,
                                   solaris_status_t status)
{
    int expected = SOLARIS_OK;
    if (status == SOLARIS_OK)
        status = SOLARIS_EIO;
    /* Only the first failure is reported; the listener stays FAILED. */
    if (!atomic_compare_exchange_strong_explicit(&binding->failure, &expected, (int)status, memory_order_acq_rel,
                                                 memory_order_acquire))
        return;
    atomic_store_explicit(&binding->event_pending, 1, memory_order_release);
    uv_mutex_lock(&manager->mutex);
    schedule_locked(manager);
    uv_mutex_unlock(&manager->mutex);
}

void solaris_config_slot_failed(void *context, solaris_config_slot_t *slot, solaris_status_t status)
{
    solaris_config_manager_t *manager = context;
    solaris_snapshot_ref_t active;
    if (status == SOLARIS_ECANCELLED || solaris_publication_acquire(manager->publication, &active) != SOLARIS_OK)
        return;
    solaris_config_bundle_t *bundle = active.context;
    uint64_t id = solaris_config_slot_id(slot);
    for (size_t i = 0; bundle && i < bundle->binding_count; ++i)
        if (bundle->bindings[i].slot_id == id)
            solaris_config_binding_failed(manager, &bundle->bindings[i], status);
    solaris_snapshot_ref_release(&active);
}

/* A commit owes the host every group's selection, so it can learn the state
 * of a new configuration from events alone. A selection change still owed
 * at that point is folded into these events, which carry the latest state. */
void solaris_config_events_committed(solaris_config_bundle_t *bundle)
{
    solaris_config_manager_t *manager = bundle->manager;
    uv_mutex_lock(&manager->mutex);
    manager->selection_snapshot = 1;
    schedule_locked(manager);
    uv_mutex_unlock(&manager->mutex);
    for (size_t i = 0; i < bundle->binding_count; ++i) {
        solaris_config_binding_t *binding = &bundle->bindings[i];
        /* The owner only clears binding->slot while retiring, never while active. */
        solaris_status_t failure = binding->slot ? solaris_config_slot_failure(binding->slot)
                                                 : solaris_config_source_failure(binding->source);
        if (failure != SOLARIS_OK)
            solaris_config_binding_failed(bundle->manager, binding, failure);
    }
}

void solaris_config_selection_changed(solaris_config_manager_t *manager, uint64_t group_id)
{
    uv_mutex_lock(&manager->mutex);
    if (!manager->selection_pending) {
        manager->selection_pending = 1;
        manager->selection_group = group_id;
    } else if (manager->selection_group != group_id) {
        manager->selection_group = 0;
    }
    schedule_locked(manager);
    uv_mutex_unlock(&manager->mutex);
}

void solaris_config_binding_state(solaris_config_binding_t *binding, solaris_config_listener_info_t *info)
{
    int failure = atomic_load_explicit(&binding->failure, memory_order_acquire);
    info->state = failure ? SOLARIS_LISTENER_FAILED : SOLARIS_LISTENER_ACTIVE;
    info->last_error = (solaris_status_t)failure;
}

static void deliver(void *context)
{
    solaris_config_manager_t *manager = context;
    uv_mutex_lock(&manager->mutex);
    manager->event_pending = 0;
    int selection = manager->selection_pending, snapshot = manager->selection_snapshot;
    uint64_t group = manager->selection_group;
    manager->selection_pending = 0;
    manager->selection_snapshot = 0;
    manager->selection_group = 0;
    solaris_engine_t *engine = manager->engine;
    uv_mutex_unlock(&manager->mutex);
    if (!engine)
        return;
    solaris_snapshot_ref_t active = {0};
    solaris_control_view_t *control = NULL;
    uv_mutex_lock(&manager->policy_mutex);
    solaris_config_bundle_t *bundle =
        solaris_publication_acquire(manager->publication, &active) == SOLARIS_OK ? active.context : NULL;
    if (bundle) {
        control = bundle->control;
        solaris_control_view_retain(control);
    }
    uv_mutex_unlock(&manager->policy_mutex);
    /* An event owed to a retired configuration is dropped with it. */
    if (bundle && manager->lifecycle == MANAGER_RUNNING) {
        for (size_t i = 0; i < bundle->binding_count; ++i) {
            solaris_config_binding_t *binding = &bundle->bindings[i];
            if (!atomic_exchange_explicit(&binding->event_pending, 0, memory_order_acq_rel))
                continue;
            const solaris_event_t event = {
                .kind = SOLARIS_EVENT_LISTENER,
                .status = (solaris_status_t)atomic_load_explicit(&binding->failure, memory_order_acquire),
                .config_revision = bundle->revision,
                .listener_id = binding->definition->id};
            solaris_runtime_emit(engine, &event);
        }
        size_t count;
        const solaris_config_group_t *groups =
            solaris_config_groups(solaris_config_module_set_image(bundle->set), &count);
        solaris_event_t event = {.kind = SOLARIS_EVENT_SELECTION,
                                 .config_revision = bundle->revision,
                                 .selection_revision = control->revision,
                                 .selection_reason = snapshot ? SOLARIS_SELECTION_CONFIG : SOLARIS_SELECTION_HEALTH};
        for (size_t i = 0; i < count; ++i) {
            /* After a commit every group with a selection, otherwise the one changed group. */
            int owed = snapshot ? !(groups[i].module->needs & SOLARIS_GROUP_FLOW) : selection && groups[i].id == group;
            if (!owed)
                continue;
            event.group_id = groups[i].id;
            event.selected_id = control->groups[i].selected;
            solaris_runtime_emit(engine, &event);
        }
        if (!snapshot && selection && !group)
            solaris_runtime_emit(engine, &event);
    }
    solaris_control_view_release(control);
    solaris_snapshot_ref_release(&active);
}
