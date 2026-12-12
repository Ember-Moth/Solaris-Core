#include "runtime/config/manager_internal.h"
#include "contracts/config/chain.h"
#include "contracts/dns/module.h"
#include <string.h>

void solaris_config_admission_retain(solaris_config_admission_t *admission)
{
    if (admission)
        (void)atomic_fetch_add_explicit(&admission->references, 1, memory_order_relaxed);
}
void solaris_config_admission_release(solaris_config_admission_t *admission)
{
    if (!admission || atomic_fetch_sub_explicit(&admission->references, 1, memory_order_acq_rel) != 1)
        return;
    if (admission->udp_reply_slot) {
        /* The last pending reply may outlive the binding's slot reference.
         * Fence physical close behind the generation that owned this reply. */
        solaris_config_owner_t *owner = &admission->bundle->owners[admission->binding->owner_index];
        solaris_config_slot_release(admission->udp_reply_slot, &owner->scope);
    }
    solaris_control_view_release(admission->control);
    solaris_config_bundle_release(admission->bundle);
    solaris_memory_free(admission);
}
void solaris_config_admission_retain_hook(void *context)
{
    solaris_config_admission_retain(context);
}
void solaris_config_admission_release_hook(void *context)
{
    solaris_config_admission_release(context);
}
solaris_status_t solaris_config_capture_current(solaris_config_manager_t *manager, uint64_t expected,
                                                solaris_config_admission_t **out)
{
    *out = NULL;
    solaris_snapshot_ref_t active = {0};
    solaris_control_view_t *control = NULL;
    uv_mutex_lock(&manager->policy_mutex);
    solaris_status_t rc = solaris_publication_acquire(manager->publication, &active);
    if (rc == SOLARIS_OK) {
        solaris_config_bundle_t *bundle = active.context;
        if (!bundle)
            rc = SOLARIS_ECLOSED;
        else if (expected && expected != active.revision)
            rc = SOLARIS_EAGAIN;
        else {
            control = bundle->control;
            solaris_control_view_retain(control);
        }
    }
    uv_mutex_unlock(&manager->policy_mutex);
    if (rc != SOLARIS_OK) {
        solaris_snapshot_ref_release(&active);
        return rc;
    }
    solaris_config_admission_t *admission = solaris_memory_allocate(manager->budget, sizeof(*admission));
    if (!admission) {
        solaris_control_view_release(control);
        solaris_snapshot_ref_release(&active);
        return SOLARIS_ENOMEM;
    }
    memset(admission, 0, sizeof(*admission));
    atomic_init(&admission->references, 1);
    admission->bundle = active.context;
    admission->control = control;
    *out = admission;
    return SOLARIS_OK;
}
solaris_status_t solaris_config_admission_acquire(solaris_engine_t *engine, uint64_t expected,
                                                  solaris_config_admission_t **out)
{
    if (!out)
        return SOLARIS_EINVAL;
    *out = NULL;
    if (!engine)
        return SOLARIS_EINVAL;
    solaris_config_manager_t *manager = solaris_config_manager_find(engine);
    return manager ? solaris_config_capture_current(manager, expected, out) : SOLARIS_ECLOSED;
}
solaris_status_t solaris_config_admission_get_state(const solaris_config_admission_t *admission,
                                                    solaris_control_info_t *out)
{
    if (!admission || !out)
        return SOLARIS_EINVAL;
    solaris_config_bundle_t *bundle = admission->bundle;
    solaris_config_info_t image;
    (void)solaris_config_get_info(solaris_config_module_set_image(bundle->set), &image);
    *out = (solaris_control_info_t){.config_revision = bundle->revision,
                                    .selection_revision = admission->control->revision,
                                    .runtime_generation = bundle->runtime_generation,
                                    .mode = admission->control->mode,
                                    .node_count = image.node_count,
                                    .group_count = image.group_count};
    return SOLARIS_OK;
}
uint64_t solaris_config_resolve_target(solaris_config_owner_t *owner, const solaris_control_view_t *control,
                                       uint64_t target, const solaris_flow_metadata_t *flow)
{
    size_t count;
    const solaris_config_group_t *groups =
        solaris_config_groups(solaris_config_module_set_image(owner->bundle->set), &count);
    size_t index = 0;
    while (index < count && groups[index].id != target)
        ++index;
    if (index == count)
        return target;
    for (size_t depth = 0; depth < count; ++depth) {
        const solaris_config_group_t *group = &groups[index];
        size_t member = 0;
        if (group->module->needs & SOLARIS_GROUP_FLOW) {
            solaris_group_input_t input = {.members = group->members, .count = group->member_count,
                                           .current = SIZE_MAX, .alive = solaris_control_alive_read(control, index),
                                           .source = flow ? &flow->source : NULL,
                                           .destination = flow ? &flow->destination : NULL,
                                           .sequence = owner->group_sequence[index]++};
            member = group->module->choose(group->config, &input);
        } else {
            uint64_t selected = control->groups[index].selected;
            while (member < group->member_count && group->members[member] != selected)
                ++member;
        }
        if (member >= group->member_count)
            return 0;
        index = group->member_groups[member];
        if (index == SIZE_MAX)
            return group->members[member];
    }
    return 0;
}
typedef struct hop_resolution {
    solaris_config_owner_t *owner;
    const solaris_control_view_t *control;
} hop_resolution_t;
static uint64_t resolve_hop(void *context, uint64_t target, const solaris_flow_metadata_t *flow)
{
    hop_resolution_t *resolution = context;
    return solaris_config_resolve_target(resolution->owner, resolution->control, target, flow);
}
solaris_status_t solaris_config_owner_acquire(solaris_config_owner_t *owner, const solaris_control_view_t *control,
                                              uint64_t target, const solaris_flow_metadata_t *flow,
                                              solaris_dial_plan_t *plan, uint32_t *capabilities, uint64_t *leaf)
{
    target = solaris_config_resolve_target(owner, control, target, flow);
    if (leaf)
        *leaf = target;
    if (!target) {
        memset(plan, 0, sizeof(*plan));
        *capabilities = 0;
        return SOLARIS_EINVAL;
    }
    hop_resolution_t resolution = {owner, control};
    solaris_chain_resolver_t resolver = {resolve_hop, &resolution, flow ? &flow->source : NULL};
    return solaris_config_worker_acquire(owner->worker, target, control->revision, &resolver, plan, capabilities);
}
solaris_status_t solaris_config_admission_acquire_plan(solaris_config_admission_t *admission, solaris_executor_t *owner,
                                                       uint64_t target, const solaris_flow_metadata_t *flow,
                                                       solaris_dial_plan_t *plan,
                                                       uint32_t *capabilities)
{
    if (plan)
        memset(plan, 0, sizeof(*plan));
    if (capabilities)
        *capabilities = 0;
    if (!admission || !owner || !plan || !capabilities)
        return SOLARIS_EINVAL;
    if (!solaris_executor_is_owner(owner))
        return SOLARIS_ETHREAD;
    solaris_config_bundle_t *bundle = admission->bundle;
    uint32_t index = solaris_executor_id(owner);
    if (index >= bundle->owner_count || bundle->owners[index].owner != owner || !bundle->owners[index].worker)
        return SOLARIS_ECLOSED;
    return solaris_config_owner_acquire(&bundle->owners[index], admission->control, target, flow, plan, capabilities,
                                        NULL);
}
static solaris_status_t acquire_plan(void *context, solaris_executor_t *owner, uint64_t target,
                                     const solaris_flow_metadata_t *flow, solaris_dial_plan_t *plan,
                                     uint32_t *capabilities)
{
    return solaris_config_admission_acquire_plan(context, owner, target, flow, plan, capabilities);
}
static solaris_status_t admission_resolve(void *context, solaris_executor_t *owner, const solaris_address_t *target,
                                          uint64_t timeout_ms, solaris_resolve_fn callback, void *user, void **request)
{
    solaris_config_admission_t *admission = context;
    solaris_config_bundle_t *bundle = admission->bundle;
    *request = NULL;
    if (!bundle->dns_lookup.start)
        return SOLARIS_ENOTSUP;
    uint64_t now = solaris_executor_now_ns(owner);
    if (!timeout_ms)
        return SOLARIS_ETIMEDOUT;
    if (timeout_ms > (UINT64_MAX - now) / UINT64_C(1000000))
        return SOLARIS_EOVERFLOW;
    solaris_dns_lookup_view_t view = bundle->dns_lookup_view;
    view.role = SOLARIS_DNS_ROUTE_TARGET;
    view.config_revision = bundle->revision;
    view.selection_revision = admission->control->revision;
    solaris_dns_lookup_t lookup = bundle->dns_lookup;
    return lookup.start(lookup.context, owner, &view, target, now + timeout_ms * UINT64_C(1000000), callback, user,
                        request);
}
static void admission_cancel_resolve(void *context, void *request)
{
    solaris_config_admission_t *admission = context;
    solaris_dns_lookup_t lookup = admission->bundle->dns_lookup;
    lookup.cancel(lookup.context, request);
}
static solaris_status_t recapture_udp_admission(solaris_config_admission_t *captured, solaris_config_admission_t **out)
{
    solaris_config_admission_t *admission = NULL;
    solaris_status_t rc = solaris_config_capture_current(captured->bundle->manager, 0, &admission);
    if (rc != SOLARIS_OK)
        return rc;
    solaris_config_binding_t *next = NULL;
    solaris_config_bundle_t *current = admission->bundle;
    for (size_t i = 0; i < current->binding_count; ++i)
        if (current->bindings[i].definition->id == captured->binding->definition->id) {
            next = &current->bindings[i];
            break;
        }
    if (!next || !next->definition->info.udp_relay || next->auth_revision != captured->binding->auth_revision) {
        solaris_config_admission_release(admission);
        return SOLARIS_EACCESS;
    }
    admission->binding = next;
    *out = admission;
    return SOLARIS_OK;
}
solaris_status_t solaris_config_route(void *context, solaris_executor_t *owner,
                                      const solaris_inbound_request_t *request, solaris_route_options_t *out)
{
    solaris_config_admission_t *captured = context, *admission = captured;
    if (captured->recapture_udp && request->network == SOLARIS_INBOUND_UDP) {
        solaris_status_t rc = recapture_udp_admission(captured, &admission);
        if (rc != SOLARIS_OK)
            return rc;
    } else
        solaris_config_admission_retain(admission);
    solaris_config_bundle_t *bundle = admission->bundle;
    solaris_config_t *image = solaris_config_module_set_image(bundle->set);
    memset(out, 0, sizeof(*out));
    out->owner = owner;
    out->context = admission;
    out->retain = solaris_config_admission_retain_hook;
    out->release = solaris_config_admission_release_hook;
    out->acquire = acquire_plan;
    out->mode = admission->control->mode;
    out->table = solaris_config_route_table(image);
    if (admission->binding) out->sniff = admission->binding->definition->info.sniff;
    out->direct_target = solaris_config_direct_target(image);
    out->global_target = solaris_config_global_target(image);
    out->global_bypass = solaris_config_global_bypass(image);
    out->timeout_ms = 10000;
    out->metadata.config_revision = bundle->revision;
    out->metadata.selection_revision = admission->control->revision;
    if (solaris_dns_runtime)
        solaris_dns_runtime->restore_routes(bundle->manager, out);
    if (bundle->dns_lookup.start) {
        out->resolve = admission_resolve;
        out->cancel_resolve = admission_cancel_resolve;
        out->dial_lookup = bundle->dns_lookup;
        out->dial_lookup_view = bundle->dns_lookup_view;
        out->dial_lookup_view.role = SOLARIS_DNS_DIRECT_TARGET;
        out->dial_lookup_view.config_revision = bundle->revision;
        out->dial_lookup_view.selection_revision = admission->control->revision;
    }
    return SOLARIS_OK;
}
