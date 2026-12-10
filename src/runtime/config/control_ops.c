#include "runtime/config/manager_internal.h"
#include "api/common/error.h"
#include <string.h>

solaris_status_t solaris_engine_get_control_snapshot(solaris_engine_t *engine, solaris_control_snapshot_t **out,
                                                     solaris_error_t *error)
{
    if (!out)
        return solaris_error_set(error, SOLARIS_EINVAL, 0, NULL);
    *out = NULL;
    solaris_config_manager_t *manager = solaris_config_manager_find(engine);
    if (!manager)
        return solaris_error_set(error, engine ? SOLARIS_ECLOSED : SOLARIS_EINVAL, 0, NULL);
    solaris_snapshot_ref_t active = {0};
    solaris_control_view_t *control = NULL;
    solaris_health_snapshot_t *health = NULL;
    uv_mutex_lock(&manager->policy_mutex);
    solaris_status_t rc = solaris_publication_acquire(manager->publication, &active);
    solaris_config_bundle_t *bundle = active.context;
    if (rc == SOLARIS_OK && bundle) {
        control = bundle->control;
        health = bundle->health_snapshot;
        solaris_control_view_retain(control);
        solaris_health_snapshot_retain(health);
    } else if (rc == SOLARIS_OK) {
        rc = SOLARIS_ECLOSED;
    }
    uv_mutex_unlock(&manager->policy_mutex);
    if (rc == SOLARIS_OK)
        rc = solaris_control_snapshot_copy(solaris_config_module_set_image(bundle->set), control, health,
                                           bundle->revision, bundle->runtime_generation, out);
    solaris_control_view_release(control);
    solaris_health_snapshot_release(health);
    solaris_snapshot_ref_release(&active);
    return solaris_error_set(error, rc, 0, NULL);
}
typedef struct control_request {
    solaris_config_manager_t *manager;
    solaris_config_admission_t *admission;
    solaris_control_view_t *next, *replaced;
    solaris_health_snapshot_t *health, *replaced_health;
    uint64_t expected, group_id, node_id, operation_id;
    size_t group_index;
    solaris_mode_t mode;
    solaris_operation_t kind;
    solaris_control_callback_t callback;
    void *context;
    solaris_control_result_t result;
    solaris_error_t error;
} control_request_t;
solaris_status_t solaris_config_control_replace(solaris_config_bundle_t *bundle, const solaris_control_view_t *expected,
                                                solaris_control_view_t **next, solaris_control_view_t **old,
                                                solaris_health_snapshot_t **health, solaris_health_snapshot_t **old_health)
{
    solaris_config_manager_t *manager = bundle->manager;
    if (bundle->control != expected)
        return SOLARIS_EAGAIN;
    if (*next) {
        if (manager->selection_serial == UINT64_MAX)
            return SOLARIS_EOVERFLOW;
        (*next)->revision = ++manager->selection_serial;
        for (size_t i = 0; i < (*next)->count; ++i)
            if (!(*next)->groups[i].reason_revision)
                (*next)->groups[i].reason_revision = (*next)->revision;
        *old = bundle->control;
        bundle->control = *next;
        *next = NULL;
    }
    if (*health) {
        *old_health = bundle->health_snapshot;
        bundle->health_snapshot = *health;
        *health = NULL;
    }
    return SOLARIS_OK;
}
static solaris_status_t control_publish(void *context, uint64_t *revision)
{
    control_request_t *request = context;
    solaris_config_manager_t *manager = request->manager;
    solaris_snapshot_ref_t active = {0};
    solaris_status_t status;
    uv_mutex_lock(&manager->policy_mutex);
    status = solaris_publication_acquire(manager->publication, &active);
    solaris_config_bundle_t *bundle = active.context;
    if (status == SOLARIS_OK) {
        if (!bundle || manager->lifecycle != MANAGER_RUNNING)
            status = SOLARIS_ECLOSED;
        else if (active.revision != request->expected || bundle != request->admission->bundle)
            status = SOLARIS_EAGAIN;
        else
            status = solaris_config_control_replace(bundle, request->admission->control, &request->next,
                                                     &request->replaced, &request->health, &request->replaced_health);
    }
    if (status == SOLARIS_OK) {
        request->result = (solaris_control_result_t){.config_revision = active.revision,
                                                     .selection_revision = bundle->control->revision,
                                                     .mode = bundle->control->mode,
                                                     .group_id = request->group_id,
                                                     .selected_id = request->node_id};
        *revision = active.revision;
    }
    uv_mutex_unlock(&manager->policy_mutex);
    /* The active publication itself and manager list still pin this bundle;
     * this temporary release cannot enqueue retirement under engine's fence. */
    solaris_snapshot_ref_release(&active);
    return status;
}
static solaris_status_t control_start(void *context, solaris_engine_t *engine, solaris_runtime_operation_t *operation)
{
    control_request_t *request = context;
    request->operation_id = solaris_runtime_operation_id(operation);
    (void)engine;
    solaris_status_t rc = solaris_config_capture_current(request->manager, request->expected, &request->admission);
    if (rc != SOLARIS_OK)
        return solaris_error_set(&request->error, rc, 0, "active configuration revision does not match");
    solaris_control_view_t *current = request->admission->control;
    int unchanged = 0;
    if (request->kind == SOLARIS_OPERATION_SET_MODE) {
        size_t rule_count = solaris_route_table_rule_count(
            solaris_config_route_table(solaris_config_module_set_image(request->admission->bundle->set)));
        if (request->mode == SOLARIS_MODE_RULE && !rule_count)
            return solaris_error_set(&request->error, SOLARIS_EINVAL, 0,
                                     "rule mode requires a configuration with an explicit FINAL rule");
        if (request->mode == SOLARIS_MODE_GLOBAL &&
            !solaris_config_global_target(solaris_config_module_set_image(request->admission->bundle->set)))
            return solaris_error_set(&request->error, SOLARIS_ENOTSUP, 0, "global mode is disabled in this build");
        unchanged = current->mode == request->mode;
    } else {
        size_t count;
        const solaris_config_group_t *groups =
            solaris_config_groups(solaris_config_module_set_image(request->admission->bundle->set), &count);
        size_t index = 0;
        while (index < count && groups[index].id != request->group_id)
            index++;
        if (index == count)
            return solaris_error_set(&request->error, SOLARIS_EINVAL, 0, "unknown policy group");
        if (!(groups[index].module->needs & SOLARIS_GROUP_MANUAL))
            return solaris_error_set(&request->error, SOLARIS_ENOTSUP, 0, "group does not support manual selection");
        size_t member = 0;
        while (member < groups[index].member_count && groups[index].members[member] != request->node_id)
            member++;
        if (member == groups[index].member_count)
            return solaris_error_set(&request->error, SOLARIS_EINVAL, 0, "target is not a member of the policy group");
        request->group_index = index;
        unchanged = current->groups[index].selected == request->node_id;
    }
    if (!unchanged) {
        rc = solaris_control_view_clone(request->manager->budget, current, &request->next);
        if (rc != SOLARIS_OK)
            return solaris_error_set(&request->error, rc, 0, NULL);
        if (request->kind == SOLARIS_OPERATION_SET_MODE)
            request->next->mode = request->mode;
        else {
            solaris_control_selection_t *selection = &request->next->groups[request->group_index];
            selection->previous = selection->selected;
            selection->selected = request->node_id;
            selection->reason = SOLARIS_SELECTION_MANUAL;
            selection->reason_revision = 0;
#if SOLARIS_HAS_GROUP_HEALTH
            int changed = 0;
            rc = solaris_config_health_compute(request->admission->bundle, request->next, &request->health, &changed);
            if (rc != SOLARIS_OK)
                return solaris_error_set(&request->error, rc, 0, NULL);
#endif
        }
    }
    rc = solaris_runtime_operation_finish(operation, control_publish, request);
    solaris_control_view_release(request->replaced);
    request->replaced = NULL;
    if (rc != SOLARIS_OK)
        solaris_error_set(&request->error, rc, 0, NULL);
    return rc;
}
static void control_complete(void *context, solaris_status_t status, uint64_t revision)
{
    control_request_t *request = context;
    if (status != SOLARIS_OK) {
        memset(&request->result, 0, sizeof(request->result));
        if (request->error.code != status)
            solaris_error_set(&request->error, status, 0, NULL);
    }
    solaris_log_record_t record = {.config_revision = revision,
                                   .operation_id = request->operation_id,
                                   .node_id = request->result.selected_id,
                                   .runtime_generation =
                                       request->admission ? request->admission->bundle->runtime_generation : 0,
                                   .level = status == SOLARIS_OK           ? SOLARIS_LOG_INFO
                                            : status == SOLARIS_ECANCELLED ? SOLARIS_LOG_WARNING
                                                                           : SOLARIS_LOG_ERROR,
                                   .event = SOLARIS_LOG_CONTROL,
                                   .status = status,
                                   .component = "control"};
    solaris_log_service_emit(request->manager->log, &record);
    if (request->callback)
        request->callback(request->context, status, &request->result, &request->error);
}
static void control_dispose(void *context)
{
    control_request_t *request = context;
    solaris_control_view_release(request->next);
    solaris_control_view_release(request->replaced);
    solaris_health_snapshot_release(request->health);
    solaris_health_snapshot_release(request->replaced_health);
    solaris_config_admission_release(request->admission);
    solaris_memory_free(request);
}
static solaris_status_t control_submit(solaris_engine_t *engine, uint64_t expected, solaris_mode_t mode, uint64_t group,
                                       uint64_t node, solaris_operation_t kind, solaris_control_callback_t callback,
                                       void *context, uint64_t *id, solaris_error_t *error)
{
    if (id)
        *id = 0;
    if (!engine || !id || !expected ||
        (kind == SOLARIS_OPERATION_SET_MODE && (mode < SOLARIS_MODE_RULE || mode > SOLARIS_MODE_DIRECT)) ||
        (kind == SOLARIS_OPERATION_SELECT && (!group || !node)))
        return solaris_error_set(error, SOLARIS_EINVAL, 0, NULL);
    solaris_config_manager_t *manager = solaris_config_manager_find(engine);
    if (!manager)
        return solaris_error_set(error, SOLARIS_ECLOSED, 0, NULL);
    control_request_t *request = solaris_memory_allocate(manager->budget, sizeof(*request));
    if (!request)
        return solaris_error_set(error, SOLARIS_ENOMEM, 0, NULL);
    memset(request, 0, sizeof(*request));
    request->manager = manager;
    request->expected = expected;
    request->mode = mode;
    request->group_id = group;
    request->node_id = node;
    request->kind = kind;
    request->callback = callback;
    request->context = context;
    solaris_runtime_request_t descriptor = {.operation = kind,
                                            .requires_running = 1,
                                            .context = request,
                                            .start = control_start,
                                            .complete = control_complete,
                                            .dispose = control_dispose};
    solaris_status_t status = solaris_runtime_request_submit(engine, &descriptor, id, error);
    if (status != SOLARIS_OK)
        control_dispose(request);
    return status;
}
solaris_status_t solaris_engine_set_mode(solaris_engine_t *engine, uint64_t expected, solaris_mode_t mode,
                                         solaris_control_callback_t callback, void *context, uint64_t *id,
                                         solaris_error_t *error)
{
    return control_submit(engine, expected, mode, 0, 0, SOLARIS_OPERATION_SET_MODE, callback, context, id, error);
}
solaris_status_t solaris_engine_select(solaris_engine_t *engine, uint64_t expected, uint64_t group, uint64_t node,
                                       solaris_control_callback_t callback, void *context, uint64_t *id,
                                       solaris_error_t *error)
{
    return control_submit(engine, expected, 0, group, node, SOLARIS_OPERATION_SELECT, callback, context, id, error);
}

#if SOLARIS_HAS_GROUP_HEALTH
static solaris_status_t health_start(void *context, solaris_engine_t *engine, solaris_runtime_operation_t *operation)
{
    solaris_health_request_t *request = context;
    request->operation = operation;
    solaris_config_manager_t *manager = solaris_config_manager_find(engine);
    return manager ? solaris_config_health_request(manager, request) : SOLARIS_ECLOSED;
}
static void health_cancel(void *context) { solaris_config_health_cancel(context); }
static void health_complete(void *context, solaris_status_t status, uint64_t revision)
{
    solaris_health_request_t *request = context;
    (void)revision;
    if (request->callback)
        request->callback(request->context, status, status == SOLARIS_OK ? &request->result : NULL);
}
static void health_dispose(void *context)
{
    solaris_health_request_t *request = context;
    solaris_memory_free(request->pending);
    solaris_memory_free(request);
}
#endif
solaris_status_t solaris_engine_check_now(solaris_engine_t *engine, uint64_t expected, uint64_t target,
                                           solaris_health_check_callback_t callback, void *context,
                                           uint64_t *id, solaris_error_t *error)
{
    if (id)
        *id = 0;
    if (!engine || !expected || !target || !id)
        return solaris_error_set(error, SOLARIS_EINVAL, 0, NULL);
#if SOLARIS_HAS_GROUP_HEALTH
    solaris_health_request_t *request = solaris_memory_allocate(solaris_runtime_budget(engine), sizeof(*request));
    if (!request)
        return solaris_error_set(error, SOLARIS_ENOMEM, 0, NULL);
    *request = (solaris_health_request_t){.result = {.config_revision = expected, .target_id = target},
                                          .callback = callback, .context = context};
    solaris_runtime_request_t descriptor = {.operation = SOLARIS_OPERATION_CHECK_NOW, .requires_running = 1,
                                            .context = request, .start = health_start, .cancel = health_cancel,
                                            .complete = health_complete, .dispose = health_dispose};
    solaris_status_t status = solaris_runtime_request_submit(engine, &descriptor, id, error);
    if (status != SOLARIS_OK)
        health_dispose(request);
    return status;
#else
    (void)callback;
    (void)context;
    return solaris_error_set(error, SOLARIS_ENOTSUP, 0, NULL);
#endif
}
