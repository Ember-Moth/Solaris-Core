#include "runtime/config/manager.h"
#include "solaris_builtin_modules.h"
#include "runtime/config/modules.h"
#include "runtime/config/worker.h"
#include "runtime/config/slots.h"
#include "runtime/config/publication.h"
#include "runtime/config/control.h"
#include "contracts/runtime/network.h"
#include "contracts/config/dns.h"
#include "contracts/dns/fakeip.h"
#include "transport/tls/tls.h"
#include "dns/listener/listener.h"
#include "observe/log/service.h"
#include "runtime/engine/internal.h"
#include "contracts/inbound/proxy.h"
#include "api/common/error.h"
#include <assert.h>
#include <stdatomic.h>
#include <stdlib.h>
#include <string.h>
#include <stdio.h>
#include <uv.h>

typedef struct bundle bundle_t;
typedef struct owner_state owner_state_t;
typedef struct binding binding_t;
typedef struct request request_t;
typedef struct dns_egress dns_egress_t;
enum { BUNDLE_PREPARING, BUNDLE_READY, BUNDLE_ACTIVE, BUNDLE_RETIRING, BUNDLE_ABORTING };
enum { DNS_RUNTIME_OFF, DNS_RUNTIME_STARTING, DNS_RUNTIME_READY, DNS_RUNTIME_FAILED, DNS_RUNTIME_CLOSING };
struct solaris_prepared_config {
    atomic_size_t references, external;
    atomic_uint state;
    atomic_uint_fast64_t applied_revision;
    solaris_config_manager_t *manager;
    bundle_t *bundle; /* protected by manager mutex; external refs do not pin it */
    solaris_prepared_config_snapshot_t info;
    solaris_config_listener_info_t listeners[];
};
struct binding {
    bundle_t *bundle;
    const solaris_config_listener_t *definition;
    solaris_config_slot_key_t key;
    solaris_config_slot_t *slot;      /* owner-only */
    solaris_proxy_inbound_t *inbound; /* owner-only */
    solaris_dns_listener_t *dns_listener; /* owner-only */
    uint32_t owner_index;
    uint64_t slot_id, auth_revision;
};
struct owner_state {
    bundle_t *bundle;
    solaris_executor_t *owner;
    uint32_t index;
    solaris_scope_t scope;
    int initialized;
    solaris_config_worker_t *worker;
    solaris_deferred_t action;
    atomic_int desired; /* 0 none, 1 detach listeners, 2 graceful retirement, 3 force */
    solaris_control_completion_t ready_node, done_node;
    solaris_status_t status;
    solaris_error_t error;
    int ready, drained; /* control-only acknowledgements */
};
struct bundle {
    bundle_t *next;
    solaris_config_manager_t *manager;
    atomic_size_t references; /* manager list plus publication/flow/route leases */
    solaris_config_module_set_t *set;
    owner_state_t *owners;
    binding_t *bindings;
    solaris_config_listener_info_t *infos;
    solaris_control_view_t *control;
    solaris_network_snapshot_t *network;
    solaris_dns_resolver_view_t *dns_view;
    solaris_dns_binding_t *dns_binding;
    solaris_dns_lookup_view_t dns_lookup_view;
    dns_egress_t *dns_egress; /* borrowed through dns_view */
    size_t owner_count, binding_count, group_count;
    uint64_t base_revision, revision, runtime_generation;
    int state, detached, retirement_sent, dns_pending;
    uint32_t fakeip_flags;
    request_t *request;
    solaris_prepared_config_t *prepared;
};
struct request {
    solaris_config_manager_t *manager;
    solaris_runtime_operation_t *operation;
    solaris_config_t *image;
    solaris_config_bind_override_t *overrides;
    solaris_address_t *override_addresses;
    size_t override_count;
    void *trust;
    size_t trust_length;
    uint32_t fakeip_flags;
    uv_work_t work;
    int work_active, cancelled, kind;
    uint64_t operation_id;
    solaris_status_t status;
    solaris_error_t error;
    solaris_config_module_set_t *set;
    solaris_network_snapshot_t *network;
    solaris_dns_resolver_view_t *dns_view;
    solaris_dns_lookup_view_t dns_lookup_view;
    dns_egress_t *dns_egress; /* borrowed through dns_view */
    solaris_snapshot_ref_t base;
    bundle_t *bundle;
    solaris_prepared_config_t *prepared, *output;
    solaris_config_prepare_callback_t prepare_callback;
    solaris_config_commit_callback_t commit_callback;
    void *user;
};
struct solaris_config_manager {
    atomic_size_t references;
    uv_mutex_t mutex, policy_mutex;
    solaris_engine_t *engine;
    solaris_budget_t *budget;
    solaris_publication_t *publication;
    solaris_config_slots_t *slots;
    solaris_replay_store_t *replay;
    solaris_tracker_t *tracker;
    solaris_traffic_counter_t *traffic;
    solaris_log_service_t *log;
    bundle_t *bundles;
    request_t *preparing;
    solaris_control_completion_t wake;
    int wake_pending, stopping, destroying, progressing;
    uint64_t generation, auth_serial, selection_serial;
    /* One independent service per runtime generation, never a child of a
     * bundle. Its returned reference remains valid through the scope-done
     * control ACK, including when the service has become inert. */
    solaris_executor_t *dns_owner;
    solaris_scope_t dns_scope;
    solaris_dns_service_t *dns_service;
    solaris_network_snapshot_t *dns_network;
    solaris_deferred_t dns_close;
    solaris_control_completion_t dns_ready, dns_done;
    solaris_status_t dns_status;
    uint64_t dns_network_revision;
    int dns_state; /* control-only */
    int dns_initialized; /* service owner only */
    int dns_close_pending; /* manager mutex */
    /* Engine-lifetime Fake-IP pool owned by worker 0. The CIDRs below are
     * written once before fakeip_published and are immutable afterwards. */
    solaris_executor_t *fakeip_owner;
    solaris_fakeip_store_t *fakeip_store; /* fakeip_owner only */
    int fakeip_running, fakeip_started;    /* fakeip_owner only */
    atomic_int fakeip_published;
    uint32_t fakeip_prefix[2];
    solaris_address_t fakeip_network[2];
};
static void manager_progress(solaris_config_manager_t *manager);
static void manager_schedule(solaris_config_manager_t *manager);
static void bundle_abort(bundle_t *bundle);
static void owner_action(void *context);
static void prepare_start_owners(request_t *request);
static void owner_prepare(void *context, solaris_status_t status);
static void dns_prepare_bundle(bundle_t *bundle);
static void dns_schedule_close(solaris_config_manager_t *manager);
static void manager_retain(solaris_config_manager_t *manager)
{
    atomic_fetch_add_explicit(&manager->references, 1, memory_order_relaxed);
}
static void manager_release(solaris_config_manager_t *manager)
{
    if (atomic_fetch_sub_explicit(&manager->references, 1, memory_order_acq_rel) == 1) {
        assert(!manager->engine && !manager->bundles && !manager->preparing);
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
        manager_release(manager);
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
        manager_schedule(prepared->manager);
    prepared_drop(prepared);
}
solaris_status_t solaris_prepared_config_get_snapshot(const solaris_prepared_config_t *prepared,
                                                      solaris_prepared_config_snapshot_t *out)
{
    if (!prepared || !out)
        return SOLARIS_EINVAL;
    *out = prepared->info;
    out->state = atomic_load_explicit(&prepared->state, memory_order_acquire);
    out->applied_revision = out->state == SOLARIS_PREPARED_COMMITTED
                                ? atomic_load_explicit(&prepared->applied_revision, memory_order_acquire)
                                : 0;
    return SOLARIS_OK;
}
solaris_status_t solaris_prepared_config_get_listener(const solaris_prepared_config_t *prepared, size_t index,
                                                      solaris_config_listener_info_t *out)
{
    if (!prepared || !out || index >= prepared->info.listener_count)
        return SOLARIS_EINVAL;
    *out = prepared->listeners[index];
    return SOLARIS_OK;
}
static solaris_status_t address_text(const solaris_address_t *address, char out[256])
{
    int family = address->family == SOLARIS_ADDRESS_IPV4   ? AF_INET
                 : address->family == SOLARIS_ADDRESS_IPV6 ? AF_INET6
                                                           : 0;
    return family && uv_inet_ntop(family, address->ip, out, 256) == 0 ? SOLARIS_OK : SOLARIS_EINVAL;
}
solaris_status_t solaris_config_get_listener(const solaris_config_t *config, size_t index,
                                             solaris_config_listener_info_t *out)
{
    size_t count;
    const solaris_config_listener_t *listeners = solaris_config_listeners(config, &count);
    if (!config || !out || index >= count)
        return SOLARIS_EINVAL;
    memset(out, 0, sizeof(*out));
    const solaris_config_listener_t *source = &listeners[index];
    out->id = source->id;
    (void)snprintf(out->name, sizeof(out->name), "%s", source->name);
    solaris_status_t rc = address_text(&source->listen, out->address);
    if (rc != SOLARIS_OK)
        return rc;
    memcpy(out->configured_address, out->address, sizeof(out->address));
    memcpy(out->requested_address, out->address, sizeof(out->address));
    out->port = out->configured_port = out->requested_port = source->listen.port;
    out->protocol = source->protocol;
    out->udp_enabled = source->udp;
    out->authentication_required = source->auth_count != 0;
    out->worker_id = UINT32_MAX;
    return SOLARIS_OK;
}
static void bundle_retain(void *context)
{
    atomic_fetch_add_explicit(&((bundle_t *)context)->references, 1, memory_order_relaxed);
}
static void bundle_release(void *context)
{
    bundle_t *bundle = context;
    solaris_config_manager_t *manager = bundle->manager;
    manager_retain(manager);
    size_t previous = atomic_fetch_sub_explicit(&bundle->references, 1, memory_order_acq_rel);
    assert(previous > 1); /* manager owns the final list reference */
    if (previous == 2)
        manager_schedule(manager);
    manager_release(manager);
}
struct solaris_config_admission {
    atomic_size_t references;
    bundle_t *bundle;
    solaris_control_view_t *control;
    solaris_config_slot_t *udp_reply_slot; /* owner-only retained reply endpoint */
    binding_t *binding; /* optional logical/auth identity for TCP-to-UDP admission */
};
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
        owner_state_t *owner = &admission->bundle->owners[admission->binding->owner_index];
        solaris_config_slot_release(admission->udp_reply_slot, &owner->scope);
    }
    solaris_control_view_release(admission->control);
    bundle_release(admission->bundle);
    solaris_memory_free(admission);
}

static void admission_retain(void *context)
{
    solaris_config_admission_retain(context);
}
static void admission_release(void *context)
{
    solaris_config_admission_release(context);
}
static solaris_status_t capture_current(solaris_config_manager_t *manager, uint64_t expected,
                                        solaris_config_admission_t **out)
{
    *out = NULL;
    solaris_snapshot_ref_t active = {0};
    solaris_control_view_t *control = NULL;
    uv_mutex_lock(&manager->policy_mutex);
    solaris_status_t rc = solaris_publication_acquire(manager->publication, &active);
    if (rc == SOLARIS_OK) {
        bundle_t *bundle = active.context;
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
    return manager ? capture_current(manager, expected, out) : SOLARIS_ECLOSED;
}
solaris_status_t solaris_config_admission_get_state(const solaris_config_admission_t *admission,
                                                    solaris_control_info_t *out)
{
    if (!admission || !out)
        return SOLARIS_EINVAL;
    bundle_t *bundle = admission->bundle;
    solaris_config_snapshot_t image;
    (void)solaris_config_get_snapshot(solaris_config_module_set_image(bundle->set), &image);
    *out = (solaris_control_info_t){.config_revision = bundle->revision,
                                    .selection_revision = admission->control->revision,
                                    .runtime_generation = bundle->runtime_generation,
                                    .mode = admission->control->mode,
                                    .node_count = image.node_count,
                                    .group_count = image.group_count};
    return SOLARIS_OK;
}
solaris_status_t solaris_config_admission_acquire_plan(solaris_config_admission_t *admission, solaris_executor_t *owner,
                                                       uint64_t target, solaris_dial_plan_t *plan,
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
    bundle_t *bundle = admission->bundle;
    size_t count;
    const solaris_config_group_t *groups = solaris_config_groups(solaris_config_module_set_image(bundle->set), &count);
    for (size_t i = 0; i < count; ++i)
        if (groups[i].id == target) {
            target = admission->control->groups[i].selected;
            break;
        }
    uint32_t index = solaris_executor_id(owner);
    if (index >= bundle->owner_count || bundle->owners[index].owner != owner || !bundle->owners[index].worker)
        return SOLARIS_ECLOSED;
    return solaris_config_worker_acquire(bundle->owners[index].worker, target, admission->control->revision, plan,
                                         capabilities);
}
/* Fake-IP. The pool lives for the engine on worker 0; DNS synthesis runs
 * there directly, while other owners restore through two reserved deferred
 * nodes (pool owner, then requester), completing exactly once. */
static void manager_retain_hook(void *context)
{
    manager_retain(context);
}
static void manager_release_hook(void *context)
{
    manager_release(context);
}
#if SOLARIS_HAS_PROXY_INBOUND
static int fakeip_contains(solaris_config_manager_t *manager, const solaris_address_t *address)
{
    if (!atomic_load_explicit(&manager->fakeip_published, memory_order_acquire))
        return 0;
    solaris_config_dns_t ranges = {.fakeip = 1};
    memcpy(ranges.fakeip_prefix, manager->fakeip_prefix, sizeof(ranges.fakeip_prefix));
    memcpy(ranges.fakeip_network, manager->fakeip_network, sizeof(ranges.fakeip_network));
    return solaris_config_dns_fakeip_contains(&ranges, address);
}
#endif
static solaris_status_t fakeip_synthesize(void *context, solaris_executor_t *owner, const char *name, uint32_t family,
                                          uint64_t ttl_ms, solaris_address_t *out)
{
    solaris_config_manager_t *manager = context;
    if (owner != manager->fakeip_owner || !manager->fakeip_store || !manager->fakeip_running)
        return SOLARIS_ECLOSED;
    solaris_fakeip_lease_t *lease = NULL;
    solaris_status_t rc = solaris_fakeip_acquire(manager->fakeip_store, name, family, &lease);
    if (rc == SOLARIS_OK)
        rc = solaris_fakeip_mark_visible(manager->fakeip_store, lease, ttl_ms);
    if (rc == SOLARIS_OK)
        *out = *solaris_fakeip_lease_address(lease);
    solaris_fakeip_lease_release(lease);
    return rc;
}
#if SOLARIS_HAS_PROXY_INBOUND
typedef struct fakeip_restore {
    solaris_config_manager_t *manager;
    solaris_executor_t *owner;
    solaris_address_t address;
    solaris_restore_fn callback;
    void *user;
    solaris_fakeip_lease_t *lease;
    solaris_status_t status;
    atomic_int cancelled;
    char name[254];
    solaris_deferred_t to_pool, to_owner;
} fakeip_restore_t;
static void fakeip_lease_release(void *context)
{
    solaris_fakeip_lease_release(context);
}
static void fakeip_restore_deliver(void *context)
{
    fakeip_restore_t *request = context;
    if (request->status == SOLARIS_OK && atomic_load_explicit(&request->cancelled, memory_order_acquire)) {
        solaris_fakeip_lease_release(request->lease);
        request->lease = NULL;
        request->status = SOLARIS_ECANCELLED;
    }
    solaris_route_lease_t lease = {0};
    if (request->status == SOLARIS_OK)
        lease = (solaris_route_lease_t){.context = request->lease, .release = fakeip_lease_release};
    request->callback(request->user, request->status, request->status == SOLARIS_OK ? request->name : NULL, lease);
    solaris_config_manager_t *manager = request->manager;
    solaris_memory_free(request);
    manager_release(manager);
}
static void fakeip_restore_on_pool(void *context)
{
    fakeip_restore_t *request = context;
    solaris_config_manager_t *manager = request->manager;
    if (atomic_load_explicit(&request->cancelled, memory_order_acquire) || !manager->fakeip_store ||
        !manager->fakeip_running)
        request->status = SOLARIS_ECANCELLED;
    else {
        request->status = solaris_fakeip_reverse(manager->fakeip_store, &request->address, &request->lease);
        if (request->status == SOLARIS_OK)
            (void)snprintf(request->name, sizeof(request->name), "%s", solaris_fakeip_lease_name(request->lease));
    }
    solaris_status_t rc = solaris_executor_defer(request->owner, &request->to_owner);
    assert(rc == SOLARIS_OK);
    (void)rc;
}
static int fakeip_synthetic_hook(void *context, const solaris_address_t *address)
{
    return fakeip_contains(((solaris_config_admission_t *)context)->bundle->manager, address);
}
static solaris_status_t fakeip_restore_hook(void *context, solaris_executor_t *owner, const solaris_address_t *address,
                                            solaris_restore_fn callback, void *user, void **out)
{
    *out = NULL;
    solaris_config_manager_t *manager = ((solaris_config_admission_t *)context)->bundle->manager;
    if (!fakeip_contains(manager, address) || !callback)
        return SOLARIS_EINVAL;
    fakeip_restore_t *request = solaris_memory_allocate(solaris_executor_budget(owner), sizeof(*request));
    if (!request)
        return SOLARIS_ENOMEM;
    memset(request, 0, sizeof(*request));
    request->manager = manager;
    request->owner = owner;
    request->address = *address;
    static const uint8_t mapped[12] = {0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff};
    if (request->address.family == SOLARIS_ADDRESS_IPV6 && !memcmp(request->address.ip, mapped, sizeof(mapped))) {
        memmove(request->address.ip, request->address.ip + 12, 4);
        memset(request->address.ip + 4, 0, 12);
        request->address.family = SOLARIS_ADDRESS_IPV4;
    }
    request->address.port = 0;
    request->address.scope_id = 0;
    request->callback = callback;
    request->user = user;
    atomic_init(&request->cancelled, 0);
    request->to_pool = (solaris_deferred_t){.run = fakeip_restore_on_pool, .context = request};
    request->to_owner = (solaris_deferred_t){.run = fakeip_restore_deliver, .context = request};
    manager_retain(manager);
    solaris_status_t rc = solaris_executor_defer(manager->fakeip_owner, &request->to_pool);
    if (rc != SOLARIS_OK) {
        solaris_memory_free(request);
        manager_release(manager);
        return rc;
    }
    *out = request;
    return SOLARIS_OK;
}
static void fakeip_cancel_hook(void *context, void *request)
{
    (void)context;
    atomic_store_explicit(&((fakeip_restore_t *)request)->cancelled, 1, memory_order_release);
}
#endif
/* Worker 0 during prepare: create the engine pool once, keep its CIDRs fixed,
 * and (re)start it under the host's durable-state attestations. */
static solaris_status_t fakeip_activate(bundle_t *bundle, solaris_executor_t *owner, solaris_error_t *error)
{
    const solaris_config_dns_t *dns = solaris_config_dns(solaris_config_module_set_image(bundle->set));
    solaris_config_manager_t *manager = bundle->manager;
    if (!dns || !dns->fakeip)
        return SOLARIS_OK;
    if (!manager->fakeip_store) {
        solaris_fakeip_options_t options = {.owner = owner, .budget = manager->budget, .quarantine_ms = 60000,
                                            .pool_epoch = uv_hrtime() | 1u};
        uint64_t total = 0;
        for (size_t i = 0; i < 2; ++i) {
            if (!dns->fakeip_prefix[i])
                continue;
            solaris_fakeip_range_t *range = i ? &options.ipv6 : &options.ipv4;
            uint32_t host_bits = (i ? 128u : 32u) - dns->fakeip_prefix[i];
            uint64_t size = host_bits >= 33 ? UINT64_MAX : (UINT64_C(1) << host_bits) - (i ? 1u : 2u);
            range->count = size > UINT32_MAX ? UINT32_MAX : (uint32_t)size;
            range->first = dns->fakeip_network[i];
            range->first.port = 0;
            for (size_t b = i ? 16 : 4; b > 0 && ++range->first.ip[b - 1] == 0; --b)
                ;
            total += range->count;
        }
        options.entry_limit = total > 65536 ? 65536u : (uint32_t)total;
        solaris_status_t rc = solaris_fakeip_create(&options, &manager->fakeip_store);
        if (rc != SOLARIS_OK)
            return solaris_error_set(error, rc, 0, "Fake-IP pool creation failed");
        memcpy(manager->fakeip_prefix, dns->fakeip_prefix, sizeof(manager->fakeip_prefix));
        memcpy(manager->fakeip_network, dns->fakeip_network, sizeof(manager->fakeip_network));
        manager->fakeip_owner = owner;
        atomic_store_explicit(&manager->fakeip_published, 1, memory_order_release);
    } else if (memcmp(manager->fakeip_prefix, dns->fakeip_prefix, sizeof(manager->fakeip_prefix)) ||
               (dns->fakeip_prefix[0] && memcmp(manager->fakeip_network[0].ip, dns->fakeip_network[0].ip, 4)) ||
               (dns->fakeip_prefix[1] && memcmp(manager->fakeip_network[1].ip, dns->fakeip_network[1].ip, 16)))
        return solaris_error_set(error, SOLARIS_ENOTSUP, 0,
                                 "Fake-IP pool ranges are fixed for this engine; changing them requires a new engine");
    if (!manager->fakeip_running) {
        int fresh = !manager->fakeip_started && (bundle->fakeip_flags & SOLARIS_FAKEIP_HOST_FRESH_POOL);
        solaris_status_t rc = solaris_fakeip_start(manager->fakeip_store, fresh,
                                                   (bundle->fakeip_flags & SOLARIS_FAKEIP_HOST_DIRTY_RECORDED) ? 1 : 0);
        if (rc != SOLARIS_OK)
            return solaris_error_set(error, rc, 0,
                                     "Fake-IP pool start requires host dirty-marker and first-start fresh-pool flags");
        manager->fakeip_running = manager->fakeip_started = 1;
    }
    return SOLARIS_OK;
}
/* DNS upstream egress. The resolver view of one generation names node/group
 * targets of that generation's image, so a lease always comes from the bundle
 * that compiled the view (weak pointer, cleared under policy_mutex before the
 * bundle is freed) with that bundle's current selection. */
struct dns_egress {
    atomic_size_t references;
    solaris_config_manager_t *manager;
    bundle_t *bundle; /* policy_mutex */
};
typedef struct dns_egress_lease {
    solaris_dial_plan_t plan;
} dns_egress_lease_t;
static void dns_egress_retain(void *context)
{
    atomic_fetch_add_explicit(&((dns_egress_t *)context)->references, 1, memory_order_relaxed);
}
static void dns_egress_release(void *context)
{
    dns_egress_t *egress = context;
    if (atomic_fetch_sub_explicit(&egress->references, 1, memory_order_acq_rel) == 1) {
        solaris_config_manager_t *manager = egress->manager;
        assert(!egress->bundle);
        solaris_memory_free(egress);
        manager_release(manager);
    }
}
/* Outbound channels have independent scopes, but a carrier must honor the
 * caller's same-owner parent fence until its stream has closed. */
typedef struct dns_egress_fence {
    solaris_stream_callbacks_t callbacks;
    void *context;
    solaris_scope_t *parent;
} dns_egress_fence_t;
static void fence_open(void *context, solaris_stream_t *stream, solaris_status_t status)
{
    dns_egress_fence_t *fence = context;
    fence->callbacks.on_open(fence->context, stream, status);
}
static void fence_data(void *context, solaris_stream_t *stream, const solaris_buffer_t *buffer)
{
    dns_egress_fence_t *fence = context;
    fence->callbacks.on_data(fence->context, stream, buffer);
}
static void fence_eof(void *context, solaris_stream_t *stream)
{
    dns_egress_fence_t *fence = context;
    if (fence->callbacks.on_eof)
        fence->callbacks.on_eof(fence->context, stream);
}
static void fence_writable(void *context, solaris_stream_t *stream)
{
    dns_egress_fence_t *fence = context;
    if (fence->callbacks.on_writable)
        fence->callbacks.on_writable(fence->context, stream);
}
static void fence_close(void *context, solaris_stream_t *stream, solaris_status_t status)
{
    dns_egress_fence_t *fence = context;
    solaris_scope_t *parent = fence->parent;
    fence->callbacks.on_close(fence->context, stream, status);
    solaris_memory_free(fence);
    if (parent)
        solaris_scope_release(parent);
}
static const solaris_stream_callbacks_t dns_egress_fence_callbacks = {fence_open, fence_data, fence_eof, fence_writable,
                                                                      fence_close};
static solaris_status_t dns_egress_open(void *context, solaris_executor_t *owner,
    const solaris_dialer_options_t *options, const solaris_address_t *peer,
    const solaris_stream_callbacks_t *callbacks, void *callback_context, solaris_stream_t **out)
{
    dns_egress_lease_t *lease = context;
    if (lease->plan.outbound->owner != owner)
        return SOLARIS_ETHREAD;
    solaris_scope_t *parent = options ? options->parent_scope : NULL;
    if (parent && (parent->owner != owner || parent->cancelled || parent->finishing))
        return parent->owner != owner ? SOLARIS_ETHREAD : SOLARIS_ECLOSED;
    dns_egress_fence_t *fence = solaris_memory_allocate(solaris_executor_budget(owner), sizeof(*fence));
    if (!fence)
        return SOLARIS_ENOMEM;
    *fence = (dns_egress_fence_t){.callbacks = *callbacks, .context = callback_context, .parent = parent};
    if (parent)
        solaris_scope_retain(parent);
    solaris_status_t rc =
        solaris_outbound_open_stream(lease->plan.outbound, peer, &dns_egress_fence_callbacks, fence, out);
    if (rc != SOLARIS_OK) {
        solaris_memory_free(fence);
        if (parent)
            solaris_scope_release(parent);
    }
    return rc;
}
static void dns_egress_lease_release(void *context)
{
    dns_egress_lease_t *lease = context;
    solaris_status_t rc = solaris_dial_plan_release(&lease->plan);
    assert(rc == SOLARIS_OK);
    (void)rc;
    solaris_memory_free(lease);
}
static solaris_status_t dns_egress_acquire(void *context, solaris_executor_t *owner, uint64_t egress_id,
                                           solaris_dns_egress_lease_t *out)
{
    dns_egress_t *egress = context;
    memset(out, 0, sizeof(*out));
    solaris_config_manager_t *manager = egress->manager;
    solaris_control_view_t *control = NULL;
    uv_mutex_lock(&manager->policy_mutex);
    bundle_t *bundle = egress->bundle;
    if (bundle) {
        bundle_retain(bundle);
        control = bundle->control;
        solaris_control_view_retain(control);
    }
    uv_mutex_unlock(&manager->policy_mutex);
    if (!bundle)
        return SOLARIS_ECLOSED;
    solaris_config_t *image = solaris_config_module_set_image(bundle->set);
    size_t count;
    const solaris_config_group_t *groups = solaris_config_groups(image, &count);
    uint64_t target = egress_id, selection = 0;
    for (size_t i = 0; i < count; ++i)
        if (groups[i].id == egress_id) {
            target = control->groups[i].selected;
            selection = control->revision;
            break;
        }
    solaris_status_t rc = SOLARIS_ECLOSED;
    uint32_t index = solaris_executor_id(owner), capabilities = 0;
    dns_egress_lease_t *lease = NULL;
    if (index < bundle->owner_count && bundle->owners[index].owner == owner && bundle->owners[index].worker) {
        lease = solaris_memory_allocate(manager->budget, sizeof(*lease));
        rc = lease ? solaris_config_worker_acquire(bundle->owners[index].worker, target, control->revision,
                                                   &lease->plan, &capabilities)
                   : SOLARIS_ENOMEM;
        if (rc == SOLARIS_OK && !(capabilities & SOLARIS_OUTBOUND_STREAM)) {
            (void)solaris_dial_plan_release(&lease->plan);
            rc = SOLARIS_ENOTSUP;
        }
    }
    if (rc == SOLARIS_OK) {
        out->factory = (solaris_stream_factory_t){.context = lease, .open = dns_egress_open};
        out->selection_revision = selection;
        out->server_lookup = (uint32_t)solaris_config_dns_egress_lookup(image, target);
        out->context = lease;
        out->release = dns_egress_lease_release;
    } else
        solaris_memory_free(lease);
    solaris_control_view_release(control);
    bundle_release(bundle);
    return rc;
}
/* The final bundle reference may only be dropped by the manager; detach the
 * egress weak pointer atomically with that observation. */
static int dns_egress_detach(bundle_t *bundle)
{
    if (!bundle->dns_egress)
        return 1;
    solaris_config_manager_t *manager = bundle->manager;
    uv_mutex_lock(&manager->policy_mutex);
    int idle = atomic_load_explicit(&bundle->references, memory_order_acquire) == 1;
    if (idle)
        bundle->dns_egress->bundle = NULL;
    uv_mutex_unlock(&manager->policy_mutex);
    return idle;
}
#if SOLARIS_HAS_PROXY_INBOUND
static void binding_retain(void *context)
{
    bundle_retain(((binding_t *)context)->bundle);
}
static void binding_release(void *context)
{
    bundle_release(((binding_t *)context)->bundle);
}
#endif
static int auth_equal(const solaris_config_listener_t *a, const solaris_config_listener_t *b)
{
    if (a->auth_count != b->auth_count)
        return 0;
    for (size_t i = 0; i < a->auth_count; ++i) {
        size_t j = 0;
        for (; j < b->auth_count; ++j)
            if (!strcmp(a->auth[i].username, b->auth[j].username) && !strcmp(a->auth[i].password, b->auth[j].password))
                break;
        if (j == b->auth_count)
            return 0;
    }
    return 1;
}
#if SOLARIS_HAS_PROXY_INBOUND
static solaris_status_t authenticate(void *context, const uint8_t *username, size_t user_length,
                                     const uint8_t *password, size_t password_length)
{
    binding_t *binding = context;
    for (size_t i = 0; i < binding->definition->auth_count; ++i) {
        const solaris_config_auth_t *auth = &binding->definition->auth[i];
        if (strlen(auth->username) != user_length || strlen(auth->password) != password_length)
            continue;
        unsigned difference = 0;
        for (size_t j = 0; j < user_length; ++j)
            difference |= (unsigned char)auth->username[j] ^ username[j];
        for (size_t j = 0; j < password_length; ++j)
            difference |= (unsigned char)auth->password[j] ^ password[j];
        if (!difference)
            return SOLARIS_OK;
    }
    return SOLARIS_EACCESS;
}
static solaris_status_t acquire_plan(void *context, solaris_executor_t *owner, uint64_t target,
                                     solaris_dial_plan_t *plan, uint32_t *capabilities)
{
    return solaris_config_admission_acquire_plan(context, owner, target, plan, capabilities);
}
static solaris_status_t admission_resolve(void *context, solaris_executor_t *owner,
    const solaris_address_t *target, uint64_t timeout_ms, solaris_resolve_fn callback, void *user, void **request)
{
    solaris_config_admission_t *admission = context;
    bundle_t *bundle = admission->bundle;
    *request = NULL;
    if (!bundle->dns_binding) return SOLARIS_ENOTSUP;
    uint64_t now = solaris_executor_now_ns(owner);
    if (!timeout_ms) return SOLARIS_ETIMEDOUT;
    if (timeout_ms > (UINT64_MAX - now) / UINT64_C(1000000)) return SOLARIS_EOVERFLOW;
    solaris_dns_lookup_view_t view = bundle->dns_lookup_view;
    view.role = SOLARIS_DNS_ROUTE_TARGET;
    view.config_revision = bundle->revision;
    view.selection_revision = admission->control->revision;
    solaris_dns_lookup_t lookup = solaris_dns_binding_lookup(bundle->dns_binding);
    return lookup.start(lookup.context, owner, &view, target, now + timeout_ms * UINT64_C(1000000), callback, user, request);
}
static void admission_cancel_resolve(void *context, void *request)
{
    solaris_config_admission_t *admission = context;
    solaris_dns_lookup_t lookup = solaris_dns_binding_lookup(admission->bundle->dns_binding);
    lookup.cancel(lookup.context, request);
}
static solaris_status_t route(void *context, solaris_executor_t *owner, const solaris_inbound_request_t *request,
                              solaris_route_options_t *out)
{
    solaris_config_admission_t *captured = context, *admission = captured;
    if (request->network == SOLARIS_INBOUND_UDP) {
        solaris_status_t rc = capture_current(captured->bundle->manager, 0, &admission);
        if (rc != SOLARIS_OK)
            return rc;
        binding_t *next = NULL;
        bundle_t *current = admission->bundle;
        for (size_t i = 0; i < current->binding_count; ++i)
            if (current->bindings[i].definition->id == captured->binding->definition->id) {
                next = &current->bindings[i];
                break;
            }
        if (!next || !next->definition->udp || next->auth_revision != captured->binding->auth_revision) {
            solaris_config_admission_release(admission);
            return SOLARIS_EACCESS;
        }
        admission->binding = next;
    } else
        solaris_config_admission_retain(admission);
    bundle_t *bundle = admission->bundle;
    solaris_config_t *image = solaris_config_module_set_image(bundle->set);
    memset(out, 0, sizeof(*out));
    out->owner = owner;
    out->context = admission;
    out->retain = admission_retain;
    out->release = admission_release;
    out->acquire = acquire_plan;
    out->mode = admission->control->mode;
    out->table = solaris_config_route_table(image);
    out->direct_target = solaris_config_direct_target(image);
    out->global_target = solaris_config_global_target(image);
    out->timeout_ms = 10000;
    out->metadata.config_revision = bundle->revision;
    out->metadata.selection_revision = admission->control->revision;
    if (atomic_load_explicit(&bundle->manager->fakeip_published, memory_order_acquire)) {
        out->synthetic = fakeip_synthetic_hook;
        out->restore = fakeip_restore_hook;
        out->cancel_restore = fakeip_cancel_hook;
    }
    if (bundle->dns_binding) {
        out->resolve = admission_resolve;
        out->cancel_resolve = admission_cancel_resolve;
        out->dial_lookup = solaris_dns_binding_lookup(bundle->dns_binding);
        out->dial_lookup_view = bundle->dns_lookup_view;
        out->dial_lookup_view.role = SOLARIS_DNS_DIRECT_TARGET;
        out->dial_lookup_view.config_revision = bundle->revision;
        out->dial_lookup_view.selection_revision = admission->control->revision;
    }
    return SOLARIS_OK;
}
#endif
/* A prepared socket can receive before publication or after retirement.
 * Resolve its identity through the active publication on every admission. */
static solaris_status_t capture_slot(solaris_config_manager_t *manager, solaris_config_slot_t *slot,
                                     solaris_executor_t *owner, solaris_config_admission_t **out)
{
    solaris_status_t rc = capture_current(manager, 0, out);
    if (rc != SOLARIS_OK) return rc;
    bundle_t *bundle = (*out)->bundle;
    uint64_t id = solaris_config_slot_id(slot);
    for (size_t i = 0; i < bundle->binding_count; ++i) {
        binding_t *binding = &bundle->bindings[i];
        if (bundle->owners[binding->owner_index].owner == owner && binding->slot_id == id) {
            (*out)->binding = binding;
            return SOLARIS_OK;
        }
    }
    solaris_config_admission_release(*out);
    *out = NULL;
    return SOLARIS_ECLOSED;
}

static solaris_status_t send_reply(void *context, const solaris_address_t *peer, const solaris_slice_t *slice,
                                   solaris_io_done_fn done, void *user)
{
    return solaris_config_slot_send(context, peer, slice, done, user);
}

static void slot_packet(void *context, solaris_config_slot_t *slot, solaris_executor_t *owner,
                        const solaris_address_t *peer, const solaris_buffer_t *packet)
{
    solaris_config_admission_t *admission;
    if (capture_slot(context, slot, owner, &admission) != SOLARIS_OK) return;
    if (admission->binding->dns_listener) {
        solaris_config_slot_retain(slot);
        admission->udp_reply_slot = slot;
        const solaris_dns_listener_sender_t sender = {slot, send_reply};
        const solaris_dns_listener_lease_t lease = {admission, admission_retain, admission_release};
        (void)solaris_dns_listener_packet(admission->binding->dns_listener, &sender, peer, packet, &lease);
    }
    solaris_config_admission_release(admission);
}

static solaris_status_t slot_accept(void *context, solaris_config_slot_t *slot, solaris_executor_t *owner,
                                    const solaris_address_t *peer, const solaris_address_t *local,
                                    solaris_stream_t *stream, solaris_stream_callbacks_t *callbacks,
                                    void **stream_context)
{
    solaris_config_admission_t *admission;
    solaris_status_t rc = capture_slot(context, slot, owner, &admission);
    if (rc != SOLARIS_OK) return rc;
    binding_t *binding = admission->binding;
    if (binding->dns_listener) {
        const solaris_dns_listener_lease_t lease = {admission, admission_retain, admission_release};
        rc = solaris_dns_listener_accept(binding->dns_listener, stream, callbacks, stream_context, &lease);
        solaris_config_admission_release(admission);
        return rc;
    }
#if SOLARIS_HAS_PROXY_INBOUND
    solaris_proxy_context_t capture = {.context = admission,
                                       .retain = admission_retain,
                                       .release = admission_release,
                                       .config_revision = admission->bundle->revision,
                                       .selection_revision = admission->control->revision};
    rc = binding && binding->inbound ? solaris_proxy_inbound_accept_with_context(binding->inbound, peer, local, stream,
                                                                                 callbacks, stream_context, &capture)
                                     : SOLARIS_ECLOSED;
#else
    (void)binding;
    (void)peer;
    (void)local;
    (void)stream;
    (void)callbacks;
    (void)stream_context;
    rc = SOLARIS_ENOTSUP;
#endif
    solaris_config_admission_release(admission);
    return rc;
}
static void manager_wake(void *context)
{
    solaris_config_manager_t *manager = context;
    uv_mutex_lock(&manager->mutex);
    manager->wake_pending = 0;
    uv_mutex_unlock(&manager->mutex);
    manager_progress(manager);
}
static void manager_schedule(solaris_config_manager_t *manager)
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
#if SOLARIS_HAS_PROXY_INBOUND
static void inbound_closed(void *context, const solaris_proxy_inbound_snapshot_t *snapshot, solaris_status_t status)
{
    (void)snapshot;
    (void)status;
    ((binding_t *)context)->inbound = NULL;
}
#endif
static void dns_listener_closed(void *context)
{
    ((binding_t *)context)->dns_listener = NULL;
}

static void worker_closed(void *context)
{
    ((owner_state_t *)context)->worker = NULL;
}
static void owner_detach(owner_state_t *owner, int force)
{
    bundle_t *bundle = owner->bundle;
    for (size_t i = 0; i < bundle->binding_count; ++i) {
        binding_t *binding = &bundle->bindings[i];
        if (binding->owner_index != owner->index)
            continue;
        if (binding->slot) {
            solaris_config_slot_t *slot = binding->slot;
            binding->slot = NULL;
            solaris_config_slot_release(slot, owner->scope.cancelled ? NULL : &owner->scope);
        }
        if (binding->dns_listener) {
            if (force) solaris_dns_listener_close(binding->dns_listener);
            else solaris_dns_listener_retire(binding->dns_listener);
        }
#if SOLARIS_HAS_PROXY_INBOUND
        if (binding->inbound) {
            if (force)
                (void)solaris_proxy_inbound_close(binding->inbound);
            else
                (void)solaris_proxy_inbound_retire(binding->inbound);
        }
#else
        (void)force;
#endif
    }
}
static void owner_cancelled(void *context)
{
    owner_state_t *owner = context;
    atomic_store_explicit(&owner->desired, 3, memory_order_release);
    owner_detach(owner, 1);
    if (owner->worker)
        (void)solaris_config_worker_retire(owner->worker);
}
static void owner_done_control(void *context)
{
    owner_state_t *owner = context;
    owner->drained = 1;
    manager_progress(owner->bundle->manager);
}
static void owner_done(void *context)
{
    owner_state_t *owner = context;
    solaris_status_t rc = solaris_runtime_control_post(owner->bundle->manager->engine, &owner->done_node);
    assert(rc == SOLARIS_OK);
    (void)rc;
}
static void owner_ready_control(void *context)
{
    owner_state_t *owner = context;
    owner->ready = 1;
    manager_progress(owner->bundle->manager);
}
/* A wildcard socket also receives queries sent to a concrete local interface.
 * Only consult the OS during prepare, and only if a client upstream shares
 * the actual port. Offline compilation can check literal addresses alone. */
static solaris_status_t validate_dns_bind(const solaris_config_dns_t *dns, const solaris_address_t *bound)
{
    if (solaris_config_dns_self_upstream(dns, bound)) return SOLARIS_EINVAL;
    static const uint8_t zero[16] = {0};
    if (memcmp(bound->ip, zero, bound->family == SOLARIS_ADDRESS_IPV4 ? 4 : 16))
        return SOLARIS_OK;
    const size_t role = SOLARIS_DNS_CLIENT_QUERY - 1;
    size_t candidate = 0;
    while (candidate < dns->upstream_count[role] && dns->upstreams[role][candidate].address.port != bound->port)
        ++candidate;
    if (candidate == dns->upstream_count[role]) return SOLARIS_OK;
    uv_interface_address_t *interfaces = NULL;
    int count = 0;
    int rc = uv_interface_addresses(&interfaces, &count);
    if (rc < 0) return rc == UV_ENOMEM ? SOLARIS_ENOMEM : SOLARIS_EIO;
    solaris_status_t status = SOLARIS_OK;
    for (int i = 0; i < count; ++i) {
        solaris_address_t local;
        if (solaris_address_from_sockaddr((const struct sockaddr *)&interfaces[i].address, &local) != SOLARIS_OK ||
            local.family != bound->family) continue;
        local.port = bound->port;
        if (solaris_config_dns_self_upstream(dns, &local)) {
            status = SOLARIS_EINVAL;
            break;
        }
    }
    uv_free_interface_addresses(interfaces, count);
    return status;
}
static void owner_prepare(void *context, solaris_status_t status)
{
    owner_state_t *owner = context;
    bundle_t *bundle = owner->bundle;
    if (status == SOLARIS_OK)
        status = solaris_scope_init(&owner->scope, owner->owner, owner_cancelled, owner_done, owner);
    if (status == SOLARIS_OK) {
        owner->initialized = 1;
        solaris_config_worker_options_t options = {.owner = owner->owner,
                                                   .set = bundle->set,
                                                   .parent_scope = &owner->scope,
                                                   .lease_context = bundle,
                                                   .lease_retain = bundle_retain,
                                                   .lease_release = bundle_release,
                                                   .on_close = worker_closed,
                                                   .context = owner};
        options.services.replay = bundle->manager->replay;
        options.services.dialer.traffic = bundle->manager->traffic;
        if (bundle->network) {
            solaris_network_snapshot_info_t info;
            (void)solaris_network_snapshot_get_info(bundle->network, &info);
            const solaris_socket_policy_t *policy = solaris_network_snapshot_policy(bundle->network);
            if (policy) options.services.dialer.async_policy = *policy;
            options.services.dialer.require_lookup = (int)info.strict_dns;
            options.services.dialer.lookup_view.network_revision = info.network_revision;
            options.services.dialer.lookup_view.resolver_revision = info.resolver_revision;
            options.services.dialer.lookup_view.config_revision = bundle->revision;
            options.services.dialer.network_view_present = 1;
            options.services.dialer.allowed_families = (info.ipv4_available ? 1u : 0u) | (info.ipv6_available ? 2u : 0u);
        }
        if (bundle->dns_binding) {
            options.services.dialer.lookup = solaris_dns_binding_lookup(bundle->dns_binding);
            options.services.dialer.lookup_view = bundle->dns_lookup_view;
        }
        options.services.diagnostic = solaris_log_service_diagnostic(bundle->manager->log);
        status = solaris_config_worker_create(&options, &owner->worker, &owner->error);
    }
    if (status == SOLARIS_OK && owner->index == 0)
        status = fakeip_activate(bundle, owner->owner, &owner->error);
    for (size_t i = 0; status == SOLARIS_OK && i < bundle->binding_count; ++i) {
        binding_t *binding = &bundle->bindings[i];
        if (binding->owner_index != owner->index)
            continue;
        solaris_address_t bound;
        status = solaris_config_slot_acquire(bundle->manager->slots, owner->owner, &owner->scope, &binding->key,
                                             &binding->slot, &bound);
        if (status != SOLARIS_OK) {
            solaris_error_set(&owner->error, status, 0,
                              status == SOLARIS_ENOTSUP ? "overlapping listener binding requires stop/start"
                                                        : "listener binding failed");
            break;
        }
        binding->slot_id = solaris_config_slot_id(binding->slot);
        bundle->infos[i].port = bound.port;
        (void)address_text(&bound, bundle->infos[i].address);
        if (binding->definition->protocol == SOLARIS_LISTENER_DNS) {
            const solaris_config_t *image = solaris_config_module_set_image(bundle->set);
            status = validate_dns_bind(solaris_config_dns(image), &bound);
            if (status != SOLARIS_OK) {
                solaris_error_set(&owner->error, status, 0, status == SOLARIS_EINVAL
                                  ? "DNS client query upstream resolves to its own listener"
                                  : "failed to validate local DNS listener addresses");
                break;
            }
            status = solaris_dns_listener_create(&owner->scope, bundle->dns_binding, &bundle->dns_lookup_view,
                                                 dns_listener_closed, binding, &binding->dns_listener);
            if (status != SOLARIS_OK)
                solaris_error_set(&owner->error, status, 0, "DNS listener preparation failed");
            continue;
        }
#if SOLARIS_HAS_PROXY_INBOUND
        solaris_proxy_inbound_options_t inbound;
        solaris_proxy_inbound_options_init(&inbound);
        inbound.owner = owner->owner;
        inbound.parent_scope = &owner->scope;
        inbound.protocol = binding->definition->protocol;
        inbound.listen = bound;
        inbound.inbound_id = binding->definition->id;
        inbound.udp = binding->definition->udp;
        inbound.context = binding;
        inbound.retain = binding_retain;
        inbound.release = binding_release;
        inbound.authenticate = binding->definition->auth_count ? authenticate : NULL;
        inbound.route = route;
        inbound.tracker = bundle->manager->tracker;
        inbound.on_close = inbound_closed;
        status = solaris_proxy_inbound_detached_create(&inbound, &binding->inbound);
        if (status != SOLARIS_OK)
            solaris_error_set(&owner->error, status, 0, "detached inbound preparation failed");
#else
        status = SOLARIS_ENOTSUP;
#endif
    }
    owner->status = status;
    if (status != SOLARIS_OK && owner->initialized) {
        owner_detach(owner, 1);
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
static void post_bundle_owners(bundle_t *bundle)
{
    for (size_t i = 0; i < bundle->owner_count; ++i) {
        owner_state_t *owner = &bundle->owners[i];
        solaris_status_t rc = solaris_executor_post(owner->owner, owner_prepare, owner);
        if (rc != SOLARIS_OK) {
            owner->ready = owner->drained = 1;
            owner->status = rc;
        }
    }
}
static void dns_finish_waiter(solaris_config_manager_t *manager, solaris_status_t status)
{
    request_t *request = manager->preparing;
    bundle_t *bundle = request ? request->bundle : NULL;
    if (!bundle || !bundle->dns_pending) return;
    bundle->dns_pending = 0;
    if (request->cancelled || manager->stopping || bundle->state != BUNDLE_PREPARING) status = SOLARIS_ECANCELLED;
    if (status == SOLARIS_OK)
        status = solaris_dns_binding_create(manager->dns_service, bundle->dns_view, &bundle->dns_binding);
    if (status == SOLARIS_OK) post_bundle_owners(bundle);
    else for (size_t i = 0; i < bundle->owner_count; ++i) {
        owner_state_t *owner = &bundle->owners[i];
        owner->ready = owner->drained = 1; owner->status = status;
        solaris_error_set(&owner->error, status, 0, "DNS runtime preparation failed");
    }
    manager_progress(manager);
}
static void dns_ready_control(void *context)
{
    solaris_config_manager_t *manager = context;
    if (manager->dns_status != SOLARIS_OK) {
        /* A rejected service create can still own native/scoped cleanup. Its
         * independent parent done ACK, not this ready ACK, releases the waiter. */
        manager->dns_state = DNS_RUNTIME_FAILED;
        manager_progress(manager);
        return;
    }
    manager->dns_state = manager->stopping ? DNS_RUNTIME_CLOSING : DNS_RUNTIME_READY;
    dns_finish_waiter(manager, SOLARIS_OK);
    if (manager->stopping) dns_schedule_close(manager);
}
static void dns_done_control(void *context)
{
    solaris_config_manager_t *manager = context;
    solaris_status_t status = manager->dns_status == SOLARIS_OK ? SOLARIS_ECANCELLED : manager->dns_status;
    solaris_dns_service_release(manager->dns_service); manager->dns_service = NULL;
    solaris_network_snapshot_release(manager->dns_network); manager->dns_network = NULL;
    manager->dns_state = DNS_RUNTIME_OFF;
    dns_finish_waiter(manager, status);
    manager_progress(manager);
    manager_release(manager); /* Runtime lifetime, independent of every bundle. */
}
static void dns_scope_done(void *context)
{
    solaris_config_manager_t *manager = context;
    manager->dns_initialized = 0;
    solaris_status_t rc = solaris_runtime_control_post(manager->engine, &manager->dns_done);
    assert(rc == SOLARIS_OK); (void)rc;
}
static void dns_scope_cancelled(void *context)
{
    solaris_config_manager_t *manager = context;
    if (manager->dns_service) (void)solaris_dns_service_close(manager->dns_service);
}
static void dns_service_closed(void *context)
{
    solaris_config_manager_t *manager = context;
    /* The service releases its parent reference after this callback. */
    solaris_scope_cancel(&manager->dns_scope);
}
static void dns_start_owner(void *context, solaris_status_t status)
{
    solaris_config_manager_t *manager = context;
    if (status == SOLARIS_OK)
        status = solaris_scope_init(&manager->dns_scope, manager->dns_owner,
            dns_scope_cancelled, dns_scope_done, manager);
    if (status == SOLARIS_OK) {
        manager->dns_initialized = 1;
        solaris_dns_service_options_t options; solaris_dns_service_options_init(&options);
        options.owner = manager->dns_owner; options.budget = manager->budget;
        options.parent_scope = &manager->dns_scope; options.initial_network_revision = manager->dns_network_revision;
        options.context = manager; options.on_close = dns_service_closed;
        options.dialer.traffic = manager->traffic;
        options.dialer.lookup_view.role = SOLARIS_DNS_BOOTSTRAP;
        if (manager->dns_network) {
            solaris_network_snapshot_info_t network;
            (void)solaris_network_snapshot_get_info(manager->dns_network, &network);
            options.dialer.async_policy = *solaris_network_snapshot_policy(manager->dns_network);
            options.dialer.require_lookup = (int)network.strict_dns;
            options.dialer.network_view_present = 1;
            options.dialer.allowed_families = (network.ipv4_available ? 1u : 0u) | (network.ipv6_available ? 2u : 0u);
        }
        /* Upstreams are numeric. Do not install the DNS binding into its own
         * transport dialer, or proxy-server/bootstrap lookup could recurse. */
        status = solaris_dns_service_create(&options, &manager->dns_service);
        if (status != SOLARIS_OK) solaris_scope_cancel(&manager->dns_scope);
    }
    manager->dns_status = status;
    solaris_status_t rc = solaris_runtime_control_post(manager->engine, &manager->dns_ready);
    assert(rc == SOLARIS_OK); (void)rc;
    if (!manager->dns_initialized) {
        rc = solaris_runtime_control_post(manager->engine, &manager->dns_done);
        assert(rc == SOLARIS_OK); (void)rc;
    }
}
static void dns_close_owner(void *context)
{
    solaris_config_manager_t *manager = context;
    if (manager->fakeip_store && manager->fakeip_running && manager->fakeip_owner == manager->dns_owner) {
        /* Engine stop: close Fake-IP admission; mappings and leases remain. */
        (void)solaris_fakeip_stop(manager->fakeip_store);
        manager->fakeip_running = 0;
    }
    if (manager->dns_initialized) solaris_scope_cancel(&manager->dns_scope);
    uv_mutex_lock(&manager->mutex); manager->dns_close_pending = 0; uv_mutex_unlock(&manager->mutex);
    manager_schedule(manager);
    manager_release(manager);
}
static void dns_schedule_close(solaris_config_manager_t *manager)
{
    if (manager->dns_state == DNS_RUNTIME_OFF) return;
    manager->dns_state = DNS_RUNTIME_CLOSING;
    uv_mutex_lock(&manager->mutex);
    if (!manager->dns_close_pending) {
        manager->dns_close_pending = 1; manager_retain(manager);
        solaris_status_t rc = solaris_executor_defer(manager->dns_owner, &manager->dns_close);
        assert(rc == SOLARIS_OK); (void)rc;
    }
    uv_mutex_unlock(&manager->mutex);
}
static void dns_prepare_bundle(bundle_t *bundle)
{
    solaris_config_manager_t *manager = bundle->manager;
    bundle->dns_pending = 1;
    if (manager->dns_state == DNS_RUNTIME_READY) {
        dns_finish_waiter(manager, bundle->dns_lookup_view.network_revision == manager->dns_network_revision ?
            SOLARIS_OK : SOLARIS_ENETWORK_CHANGED);
        return;
    }
    if (manager->dns_state != DNS_RUNTIME_OFF) {
        dns_finish_waiter(manager, SOLARIS_ECLOSED);
        return;
    }
    manager->dns_state = DNS_RUNTIME_STARTING;
    manager->dns_owner = bundle->owners[0].owner;
    manager->dns_network_revision = bundle->dns_lookup_view.network_revision;
    manager->dns_network = bundle->network; solaris_network_snapshot_retain(manager->dns_network);
    manager_retain(manager);
    solaris_status_t rc = solaris_executor_post(manager->dns_owner, dns_start_owner, manager);
    if (rc != SOLARIS_OK) {
        solaris_network_snapshot_release(manager->dns_network); manager->dns_network = NULL;
        manager->dns_state = DNS_RUNTIME_OFF;
        dns_finish_waiter(manager, rc);
        manager_release(manager);
    }
}
static void owner_action(void *context)
{
    owner_state_t *owner = context;
    int action = atomic_load_explicit(&owner->desired, memory_order_acquire);
    if (owner->initialized && !owner->scope.finishing) {
        owner_detach(owner, action >= 3);
        if (action >= 2) {
            if (owner->worker)
                (void)solaris_config_worker_retire(owner->worker);
            solaris_scope_cancel(&owner->scope);
        }
    }
    bundle_release(owner->bundle);
}
static void send_action(bundle_t *bundle, int action)
{
    for (size_t i = 0; i < bundle->owner_count; ++i) {
        owner_state_t *owner = &bundle->owners[i];
        if (owner->drained || !owner->ready)
            continue;
        int previous = atomic_load_explicit(&owner->desired, memory_order_relaxed);
        while (action > previous &&
               !atomic_compare_exchange_weak_explicit(&owner->desired, &previous, action, memory_order_acq_rel,
                                                      memory_order_acquire)) {
        }
        if (action <= previous)
            continue;
        bundle_retain(bundle);
        solaris_status_t rc = solaris_executor_defer(owner->owner, &owner->action);
        if (rc != SOLARIS_OK)
            bundle_release(bundle);
        assert(rc == SOLARIS_OK || rc == SOLARIS_EBUSY);
        (void)rc;
    }
}
static void bundle_abort(bundle_t *bundle)
{
    bundle->state = BUNDLE_ABORTING;
    bundle->detached = bundle->retirement_sent = 1;
    if (bundle->prepared)
        atomic_store_explicit(&bundle->prepared->state, SOLARIS_PREPARED_CLOSED, memory_order_release);
    send_action(bundle, 3);
}
static void bundle_free(bundle_t *bundle)
{
    solaris_config_manager_t *manager = bundle->manager;
    assert(atomic_load_explicit(&bundle->references, memory_order_acquire) == 1);
    bundle_t **cursor = &manager->bundles;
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
    solaris_config_module_set_release(bundle->set);
    solaris_control_view_release(bundle->control);
    solaris_dns_binding_release(bundle->dns_binding);
    solaris_dns_resolver_view_release(bundle->dns_view);
    solaris_memory_free(bundle->infos);
    solaris_memory_free(bundle->bindings);
    solaris_memory_free(bundle->owners);
    solaris_network_snapshot_release(bundle->network);
    solaris_memory_free(bundle);
}
static void finish_request(request_t *request, solaris_status_t status)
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
    request_t *request = context;
    bundle_t *bundle = request->bundle;
    *revision = 0;
    solaris_config_manager_t *manager = request->manager;
    if (manager->stopping || manager->destroying)
        return SOLARIS_ECANCELLED;
    atomic_store_explicit(&bundle->prepared->state, SOLARIS_PREPARED_READY, memory_order_release);
    solaris_prepared_config_retain(bundle->prepared);
    request->output = bundle->prepared;
    bundle->state = BUNDLE_READY;
    bundle->request = NULL;
    manager->preparing = NULL;
    return SOLARIS_OK;
}
static void manager_progress(solaris_config_manager_t *manager)
{
    if (manager->progressing)
        return;
    manager->progressing = 1;
    for (bundle_t *bundle = manager->bundles, *next; bundle; bundle = next) {
        next = bundle->next;
        int ready = !bundle->dns_pending, drained = !bundle->dns_pending;
        for (size_t i = 0; i < bundle->owner_count; ++i) {
            ready &= bundle->owners[i].ready;
            drained &= bundle->owners[i].drained;
        }
        if (bundle->state == BUNDLE_PREPARING && ready) {
            request_t *request = bundle->request;
            solaris_status_t status = request->cancelled || manager->stopping ? SOLARIS_ECANCELLED : SOLARIS_OK;
            for (size_t i = 0; i < bundle->owner_count; ++i)
                if (status == SOLARIS_OK && bundle->owners[i].status != SOLARIS_OK) {
                    status = bundle->owners[i].status;
                    request->error = bundle->owners[i].error;
                }
            for (size_t i = 0; status == SOLARIS_OK && i < bundle->binding_count; ++i)
                for (size_t j = 0; j < i; ++j)
                    if (bundle->bindings[i].slot_id == bundle->bindings[j].slot_id) {
                        status = SOLARIS_EINVAL;
                        solaris_error_set(&request->error, status, 0,
                                          "multiple logical listeners resolve to one physical socket");
                        break;
                    }
            if (status == SOLARIS_OK) {
                memcpy(bundle->prepared->listeners, bundle->infos, bundle->binding_count * sizeof(*bundle->infos));
                status = solaris_runtime_operation_finish(request->operation, prepare_publish, request);
                if (status == SOLARIS_OK) {
                    request->operation = NULL;
                    request->bundle = NULL;
                }
            }
            if (status != SOLARIS_OK) {
                request->status = status;
                bundle_abort(bundle);
            }
        }
        if (bundle->state == BUNDLE_READY && !atomic_load_explicit(&bundle->prepared->external, memory_order_acquire))
            bundle_abort(bundle);
        if (bundle->state == BUNDLE_RETIRING && !bundle->detached) {
            bundle->detached = 1;
            send_action(bundle, 1);
        }
        if (bundle->state == BUNDLE_ABORTING)
            send_action(bundle, 3);
        if (bundle->state == BUNDLE_RETIRING && !bundle->retirement_sent &&
            atomic_load_explicit(&bundle->references, memory_order_acquire) == 1) {
            bundle->retirement_sent = 1;
            send_action(bundle, 2);
        }
        if ((bundle->state == BUNDLE_ABORTING || bundle->state == BUNDLE_RETIRING) && drained &&
            atomic_load_explicit(&bundle->references, memory_order_acquire) == 1 &&
            (!manager->stopping || solaris_config_slots_drained(manager->slots)) && dns_egress_detach(bundle)) {
            request_t *request = bundle->request;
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
static solaris_status_t prepare_dns_view(request_t *request)
{
    const solaris_config_dns_t *config = solaris_config_dns(request->image);
    solaris_network_snapshot_info_t network = {0};
    if (request->network) (void)solaris_network_snapshot_get_info(request->network, &network);
    if (!config && !network.strict_dns) return SOLARIS_OK;
    if (config && config->enabled && config->use_system_hosts && !request->network)
        return solaris_error_set(&request->error, SOLARIS_ENOTSUP, 0, "DNS system hosts requires an explicit host network snapshot");
    const solaris_socket_policy_t *policy = solaris_network_snapshot_policy(request->network);
    if (network.strict_dns && (!policy || !policy->start))
        return solaris_error_set(&request->error, SOLARIS_ENOTSUP, 0, "strict DNS requires an explicit socket protection policy");
    size_t system_count = 0, server_count = 0;
    const solaris_hosts_entry_t *system = NULL;
    if (request->network && (!config || config->use_system_hosts))
        system = solaris_network_snapshot_system_hosts(request->network, &system_count);
    const solaris_address_t *servers = solaris_network_snapshot_dns_servers(request->network, &server_count);
    solaris_hosts_t *hosts = NULL; solaris_hosts_diagnostic_t diagnostic;
    solaris_status_t rc = solaris_hosts_build(request->manager->budget, config ? config->hosts : NULL,
        config ? config->host_count : 0u, system, system_count, NULL, &hosts, &diagnostic);
    if (rc != SOLARIS_OK) return solaris_error_set(&request->error, rc, 0, diagnostic.message);
    solaris_dns_resolver_view_options_t options; solaris_dns_resolver_view_options_init(&options);
    options.hosts = hosts;
    options.resolver_revision = request->operation_id;
    options.network_revision = request->network ? network.network_revision : 1u;
    options.wire_use_hosts = config ? config->use_hosts : 1u;
    options.ipv6 = config ? config->ipv6 : network.ipv6_available;
    if (request->network && !network.ipv6_available) options.ipv6 = 0u;
    if (config) options.ipv6_wait_ms = config->ipv6_wait_ms;
    options.allow_system_lookup = !network.strict_dns && (!config || !config->enabled);
    /* Host-snapshot DNS servers are plain UDP; without the udp module they
     * are unusable rather than silently replaced by another transport. */
    const solaris_dns_transport_module_t *udp = solaris_dns_transport_find("udp", 3);
    if (!udp) server_count = 0;
    solaris_dns_upstream_t system_upstreams[SOLARIS_DNS_MAX_UPSTREAMS];
    if (server_count > SOLARIS_DNS_MAX_UPSTREAMS) rc = SOLARIS_EOVERFLOW;
    for (size_t i = 0; rc == SOLARIS_OK && i < server_count; ++i)
        system_upstreams[i] = (solaris_dns_upstream_t){.id = i + 1u, .address = servers[i], .transport = udp};
    if (config && config->enabled && config->fakeip) {
        options.fakeip = (solaris_dns_fakeip_t){.context = request->manager, .retain = manager_retain_hook,
            .release = manager_release_hook, .synthesize = fakeip_synthesize};
        options.fakeip_ttl = config->fakeip_ttl;
        options.fakeip_filter = config->fakeip_filter;
        options.fakeip_filter_count = config->fakeip_filter_count;
    }
    solaris_tls_context_t *trust = NULL;
    if (config && config->enabled) {
        options.policies = config->policies;
        options.policy_count = config->policy_count;
        options.failover_rcodes = config->failover_rcodes;
        int egress = 0, secure = 0;
        for (size_t role = 0; role < SOLARIS_DNS_ROLE_COUNT; ++role)
            for (size_t i = 0; i < config->upstream_count[role]; ++i) {
                egress |= config->upstreams[role][i].egress_id != 0;
                secure |= config->upstreams[role][i].server_name != NULL;
            }
        for (size_t p = 0; p < config->policy_count; ++p)
            for (size_t i = 0; i < config->policies[p].servers.upstream_count; ++i) {
                egress |= config->policies[p].servers.upstreams[i].egress_id != 0;
                secure |= config->policies[p].servers.upstreams[i].server_name != NULL;
            }
        if (secure) {
            /* One shared, immutable trust object per prepare; its identity
             * separates encrypted connection pools across trust changes. */
#if SOLARIS_HAS_TLS
            if (!request->trust_length)
                rc = solaris_error_set(&request->error, SOLARIS_EINVAL, 0,
                                       "encrypted DNS upstreams require a host TLS trust bundle");
            else if ((rc = solaris_tls_context_create(request->manager->budget, request->trust, request->trust_length,
                                                      &trust)) != SOLARIS_OK)
                rc = solaris_error_set(&request->error, rc, 0, "invalid host TLS trust bundle for DNS upstreams");
            options.tls_trust = trust;
#else
            rc = solaris_error_set(&request->error, SOLARIS_ENOTSUP, 0, "encrypted DNS is disabled in this build");
#endif
            if (rc != SOLARIS_OK) {
                solaris_hosts_release(hosts);
                return rc;
            }
        }
        if (egress) {
            dns_egress_t *provider = solaris_memory_allocate(request->manager->budget, sizeof(*provider));
            if (!provider)
                rc = SOLARIS_ENOMEM;
            else {
                memset(provider, 0, sizeof(*provider));
                atomic_init(&provider->references, 0);
                provider->manager = request->manager;
                manager_retain(request->manager);
                options.egress = (solaris_dns_egress_t){.context = provider, .retain = dns_egress_retain,
                    .release = dns_egress_release, .acquire = dns_egress_acquire};
                request->dns_egress = provider;
            }
        }
    }
    for (size_t role = 0; rc == SOLARIS_OK && role < SOLARIS_DNS_ROLE_COUNT; ++role) {
        if (config && config->enabled && config->upstream_count[role]) {
            options.role[role].upstreams = config->upstreams[role];
            options.role[role].upstream_count = config->upstream_count[role];
            options.role[role].upstream_set_id = config->upstream_set_id[role];
        } else if (server_count) {
            options.role[role].upstreams = system_upstreams;
            options.role[role].upstream_count = server_count;
            options.role[role].upstream_set_id = UINT64_MAX - role;
        }
        if (network.strict_dns && !options.role[role].upstream_count) rc = SOLARIS_ENOTSUP;
    }
    if (rc == SOLARIS_OK)
        rc = solaris_dns_resolver_view_create(request->manager->budget, &options, &request->dns_view);
#if SOLARIS_HAS_TLS
    solaris_tls_context_release(trust); /* The view retained its own reference. */
#else
    (void)trust;
#endif
    if (request->dns_egress && !request->dns_view) {
        /* The view never retained the provider; drop the creation hold. */
        dns_egress_retain(request->dns_egress);
        dns_egress_release(request->dns_egress);
        request->dns_egress = NULL;
    }
    solaris_hosts_release(hosts);
    if (rc != SOLARIS_OK)
        return solaris_error_set(&request->error, rc, 0, "DNS role has no supported protected numeric upstream path");
    request->dns_lookup_view = (solaris_dns_lookup_view_t){.role = SOLARIS_DNS_DIRECT_TARGET,
        .config_revision = request->base.revision + 1u, .resolver_revision = options.resolver_revision,
        .network_revision = options.network_revision};
    return SOLARIS_OK;
}
static void prepare_work(uv_work_t *work)
{
    request_t *request = work->data;
    request->status = solaris_config_module_set_create(request->manager->budget, request->image, request->trust,
                                                       request->trust_length, &request->set, &request->error);
    if (request->status == SOLARIS_OK) request->status = prepare_dns_view(request);
}
static void prepare_after_work(uv_work_t *work, int status)
{
    request_t *request = work->data;
    request->work_active = 0;
    if (status == UV_ECANCELED || request->cancelled || request->manager->stopping ||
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
static void prepare_start_owners(request_t *request)
{
    solaris_config_manager_t *manager = request->manager;
    solaris_budget_t *budget = manager->budget;
    size_t listener_count, group_count, node_count;
    const solaris_config_listener_t *listeners = solaris_config_listeners(request->image, &listener_count);
    (void)solaris_config_groups(request->image, &group_count);
    const solaris_config_node_t *nodes = solaris_config_nodes(request->image, &node_count);
    uint32_t owner_count = solaris_runtime_worker_count(manager->engine);
    solaris_status_t rc = SOLARIS_OK;
    if (!manager->replay)
        for (size_t i = 0; i < node_count; ++i)
            if (nodes[i].requirements & SOLARIS_MODULE_REQUIRES_REPLAY) {
                rc = solaris_replay_create(budget, 16384, 0, NULL, NULL, &manager->replay);
                break;
            }
    bundle_t *bundle = rc == SOLARIS_OK ? solaris_memory_allocate(budget, sizeof(*bundle)) : NULL;
    if (!bundle) {
        solaris_snapshot_ref_release(&request->base);
        finish_request(request, rc == SOLARIS_OK ? SOLARIS_ENOMEM : rc);
        return;
    }
    memset(bundle, 0, sizeof(*bundle));
    bundle->manager = manager;
    bundle->network = request->network; request->network = NULL;
    bundle->dns_view = request->dns_view; request->dns_view = NULL;
    bundle->dns_egress = request->dns_egress; request->dns_egress = NULL;
    bundle->fakeip_flags = request->fakeip_flags;
    if (bundle->dns_egress) {
        uv_mutex_lock(&manager->policy_mutex);
        bundle->dns_egress->bundle = bundle;
        uv_mutex_unlock(&manager->policy_mutex);
    }
    bundle->dns_lookup_view = request->dns_lookup_view;
    atomic_init(&bundle->references, 1);
    bundle->owner_count = owner_count;
    bundle->binding_count = listener_count;
    bundle->group_count = group_count;
    bundle->owners = solaris_memory_allocate(budget, owner_count * sizeof(*bundle->owners));
    bundle->bindings =
        solaris_memory_allocate(budget, (listener_count ? listener_count : 1) * sizeof(*bundle->bindings));
    bundle->infos = solaris_memory_allocate(budget, (listener_count ? listener_count : 1) * sizeof(*bundle->infos));
    rc = solaris_control_view_create(budget, request->image, &bundle->control);
    if (!owner_count || !bundle->owners || !bundle->bindings || !bundle->infos || !bundle->control ||
        listener_count > (SIZE_MAX - sizeof(solaris_prepared_config_t)) / sizeof(solaris_config_listener_info_t)) {
        rc = SOLARIS_ENOMEM;
        goto failed;
    }
    memset(bundle->owners, 0, owner_count * sizeof(*bundle->owners));
    memset(bundle->bindings, 0, listener_count * sizeof(*bundle->bindings));
    memset(bundle->infos, 0, listener_count * sizeof(*bundle->infos));
    /* The base was pinned before asynchronous module preparation. Never
     * silently rebase a candidate over a commit that happened meanwhile. */
    solaris_snapshot_ref_t active = request->base;
    bundle_t *previous = active.context;
    bundle->base_revision = active.revision;
    /* Keep the final revision available for a stop tombstone, even at the
     * counter boundary; an active MAX revision could otherwise never drain. */
    if (active.revision >= UINT64_MAX - 1) {
        rc = SOLARIS_EOVERFLOW;
        goto failed;
    }
    bundle->revision = active.revision + 1;
    bundle->runtime_generation = manager->generation;
    for (size_t i = 0; i < owner_count; ++i) {
        owner_state_t *owner = &bundle->owners[i];
        owner->bundle = bundle;
        owner->index = (uint32_t)i;
        owner->owner = solaris_runtime_executor(manager->engine, i);
        if (!owner->owner) {
            rc = SOLARIS_ECANCELLED;
            break;
        }
        atomic_init(&owner->desired, 0);
        owner->action = (solaris_deferred_t){.run = owner_action, .context = owner};
        owner->ready_node = (solaris_control_completion_t){.run = owner_ready_control, .context = owner};
        owner->done_node = (solaris_control_completion_t){.run = owner_done_control, .context = owner};
    }
    for (size_t i = 0; rc == SOLARIS_OK && i < listener_count; ++i) {
        binding_t *binding = &bundle->bindings[i];
        binding->bundle = bundle;
        binding->definition = &listeners[i];
        binding->key.address = listeners[i].listen;
        binding->key.paired_udp = listeners[i].protocol == SOLARIS_LISTENER_DNS;
        (void)solaris_config_get_listener(request->image, i, &bundle->infos[i]);
        for (size_t j = 0; j < request->override_count; ++j)
            if (request->overrides[j].listener_id == listeners[i].id) {
                binding->key.address = request->override_addresses[j];
                binding->key.ephemeral_id = binding->key.address.port == 0 ? listeners[i].id : 0;
                bundle->infos[i].binding_overridden = 1;
                (void)address_text(&binding->key.address, bundle->infos[i].requested_address);
                bundle->infos[i].requested_port = binding->key.address.port;
                break;
            }
        for (size_t j = 0; j < i; ++j)
            if (binding->key.address.port &&
                solaris_address_equal(&binding->key.address, &bundle->bindings[j].key.address)) {
                rc = SOLARIS_EINVAL;
                solaris_error_set(&request->error, rc, 0, "duplicate effective listener endpoint");
                break;
            }
        if (rc != SOLARIS_OK)
            break;
        solaris_executor_t *preferred = bundle->owners[listeners[i].id % owner_count].owner;
        solaris_executor_t *owner = solaris_config_slot_owner(manager->slots, &binding->key, preferred);
        binding->owner_index = solaris_executor_id(owner);
        bundle->infos[i].worker_id = binding->owner_index;
        if (binding->owner_index >= owner_count || bundle->owners[binding->owner_index].owner != owner) {
            rc = SOLARIS_EINVAL;
            break;
        }
        if (previous)
            for (size_t j = 0; j < previous->binding_count; ++j) {
                binding_t *old = &previous->bindings[j];
                if (old->definition->id == listeners[i].id && auth_equal(old->definition, &listeners[i])) {
                    binding->auth_revision = old->auth_revision;
                    break;
                }
            }
        if (!binding->auth_revision) {
            if (manager->auth_serial == UINT64_MAX) {
                rc = SOLARIS_EOVERFLOW;
                break;
            }
            binding->auth_revision = ++manager->auth_serial;
        }
    }
    if (rc != SOLARIS_OK)
        goto failed;
    /* Public metadata deliberately uses library-default allocation: it can
     * outlive engine destruction and therefore cannot retain host allocator
     * callbacks whose lifetime ends with that engine. */
    bundle->prepared = calloc(1, sizeof(*bundle->prepared) + listener_count * sizeof(*bundle->infos));
    if (!bundle->prepared) {
        rc = SOLARIS_ENOMEM;
        goto failed;
    }
    atomic_init(&bundle->prepared->references, 1);
    atomic_init(&bundle->prepared->external, 0);
    atomic_init(&bundle->prepared->state, SOLARIS_PREPARED_COMMITTING);
    atomic_init(&bundle->prepared->applied_revision, 0);
    manager_retain(manager);
    bundle->prepared->manager = manager;
    bundle->prepared->bundle = bundle;
    bundle->prepared->info = (solaris_prepared_config_snapshot_t){.base_revision = bundle->base_revision,
                                                                  .runtime_generation = bundle->runtime_generation,
                                                                  .listener_count = listener_count};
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
    if (bundle->dns_view) dns_prepare_bundle(bundle);
    else post_bundle_owners(bundle);
    manager_progress(manager);
    return;
failed:
    solaris_control_view_release(bundle->control);
    solaris_dns_binding_release(bundle->dns_binding);
    solaris_dns_resolver_view_release(bundle->dns_view);
    solaris_memory_free(bundle->infos);
    solaris_memory_free(bundle->bindings);
    solaris_memory_free(bundle->owners);
    solaris_network_snapshot_release(bundle->network);
    solaris_memory_free(bundle);
    solaris_snapshot_ref_release(&request->base);
    finish_request(request, rc);
}
static solaris_status_t prepare_start(void *context, solaris_engine_t *engine, solaris_runtime_operation_t *operation)
{
    request_t *request = context;
    request->operation_id = solaris_runtime_operation_id(operation);
    solaris_config_manager_t *manager = request->manager;
    solaris_engine_snapshot_t runtime;
    (void)solaris_engine_get_snapshot(engine, &runtime, NULL);
    if (manager->destroying || (manager->stopping && runtime.generation == manager->generation))
        return SOLARIS_ECLOSED;
    if (manager->preparing)
        return SOLARIS_EBUSY;
    solaris_status_t acquired = solaris_publication_acquire(manager->publication, &request->base);
    if (acquired != SOLARIS_OK)
        return acquired;
    manager->stopping = 0;
    manager->generation = runtime.generation;
    manager->preparing = request;
    request->operation = operation;
    request->network = solaris_runtime_network_acquire(engine);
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
typedef struct commit_action {
    request_t *request;
    solaris_snapshot_ref_t previous;
} commit_action_t;
static solaris_status_t commit_publish(void *context, uint64_t *revision)
{
    commit_action_t *action = context;
    request_t *request = action->request;
    solaris_config_manager_t *manager = request->manager;
    bundle_t *bundle = request->bundle;
    if (manager->stopping || manager->destroying)
        return SOLARIS_ECANCELLED;
    if (manager->selection_serial == UINT64_MAX)
        return SOLARIS_EOVERFLOW;
    bundle_t *old = action->previous.context;
    if (action->previous.revision != bundle->base_revision)
        return SOLARIS_EAGAIN;
    uv_mutex_lock(&manager->policy_mutex);
    size_t rule_count = solaris_route_table_rule_count(solaris_config_route_table(solaris_config_module_set_image(bundle->set)));
    if (old && old->control->mode == SOLARIS_MODE_RULE && !rule_count) {
        uv_mutex_unlock(&manager->policy_mutex);
        return solaris_error_set(&request->error, SOLARIS_EINVAL, 0,
            "preserving rule mode requires an explicit FINAL rule in the candidate");
    }
    solaris_control_view_migrate(bundle->control, solaris_config_module_set_image(bundle->set),
                                 old ? old->control : NULL, old ? solaris_config_module_set_image(old->set) : NULL,
                                 manager->selection_serial + 1);
    solaris_snapshot_ref_t next = {
        .context = bundle, .retain = bundle_retain, .release = bundle_release, .revision = bundle->revision};
    uint64_t actual;
    solaris_status_t rc = solaris_publication_publish(manager->publication, bundle->base_revision, &next, &actual);
    if (rc == SOLARIS_OK) {
        manager->selection_serial++;
        bundle->state = BUNDLE_ACTIVE;
        bundle->request = NULL;
        if (old)
            old->state = BUNDLE_RETIRING;
        atomic_store_explicit(&request->prepared->applied_revision, actual, memory_order_release);
        atomic_store_explicit(&request->prepared->state, SOLARIS_PREPARED_COMMITTED, memory_order_release);
        request->prepared->bundle = NULL;
        bundle->prepared = NULL;
        *revision = actual;
    }
    uv_mutex_unlock(&manager->policy_mutex);
    return rc;
}
static solaris_status_t commit_start(void *context, solaris_engine_t *engine, solaris_runtime_operation_t *operation)
{
    request_t *request = context;
    request->operation_id = solaris_runtime_operation_id(operation);
    solaris_config_manager_t *manager = request->manager;
    (void)engine;
    solaris_prepared_config_t *prepared = request->prepared;
    if (prepared->manager != manager ||
        atomic_load_explicit(&prepared->state, memory_order_acquire) != SOLARIS_PREPARED_READY || !prepared->bundle ||
        manager->stopping || prepared->info.runtime_generation != manager->generation)
        return SOLARIS_ECLOSED;
    atomic_store_explicit(&prepared->state, SOLARIS_PREPARED_COMMITTING, memory_order_release);
    bundle_t *bundle = prepared->bundle;
    request->bundle = bundle;
    request->operation = operation;
    bundle->request = request;
    commit_action_t action = {.request = request};
    solaris_status_t rc = solaris_publication_acquire(manager->publication, &action.previous);
    if (rc == SOLARIS_OK)
        rc = solaris_runtime_operation_finish(operation, commit_publish, &action);
    /* Old bundle's extra lease prevents publication.release from posting to
     * the engine while the cancellation fence holds its mutex. */
    solaris_snapshot_ref_release(&action.previous);
    if (rc == SOLARIS_OK) {
        request->operation = NULL;
        request->bundle = NULL;
        prepared_drop(prepared); /* release candidate's internal metadata ref */
        manager_schedule(manager);
    } else {
        request->status = rc;
        if (request->error.code != rc)
            solaris_error_set(&request->error, rc, 0,
                              rc == SOLARIS_EAGAIN ? "prepared configuration base revision is stale" : NULL);
        bundle_abort(bundle);
        manager_progress(manager);
    }
    return SOLARIS_OK;
}
static void request_cancel(void *context)
{
    request_t *request = context;
    request->cancelled = 1;
    if (request->work_active)
        (void)uv_cancel((uv_req_t *)&request->work);
    if (request->bundle) {
        request->status = SOLARIS_ECANCELLED;
        bundle_abort(request->bundle);
        manager_progress(request->manager);
    }
}
static void request_complete(void *context, solaris_status_t status, uint64_t revision)
{
    request_t *request = context;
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
    if (request->kind == SOLARIS_OPERATION_CONFIG_PREPARE) {
        solaris_prepared_config_t *output = status == SOLARIS_OK ? request->output : NULL;
        if (output)
            request->output = NULL;
        request->prepare_callback(request->user, status, output, &request->error);
    } else if (request->commit_callback)
        request->commit_callback(request->user, status, revision, &request->error);
}
static void request_dispose(void *context)
{
    request_t *request = context;
    if (request->output)
        solaris_prepared_config_release(request->output);
    if (request->prepared)
        solaris_prepared_config_release(request->prepared);
    solaris_snapshot_ref_release(&request->base);
    solaris_config_module_set_release(request->set);
    solaris_dns_resolver_view_release(request->dns_view);
    solaris_network_snapshot_release(request->network);
    solaris_config_release(request->image);
    if (request->trust) {
        for (size_t i = 0; i < request->trust_length; ++i)
            ((volatile uint8_t *)request->trust)[i] = 0;
    }
    solaris_memory_free(request->trust);
    solaris_memory_free(request->overrides);
    solaris_memory_free(request->override_addresses);
    solaris_memory_free(request);
}
static solaris_status_t manager_stop(void *context, int destroy)
{
    solaris_config_manager_t *manager = context;
    manager->stopping = 1;
    manager->destroying |= destroy;
    dns_schedule_close(manager);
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
    for (bundle_t *bundle = manager->bundles; bundle; bundle = bundle->next) {
        if (bundle->request) {
            bundle->request->cancelled = 1;
            bundle->request->status = SOLARIS_ECANCELLED;
        }
        bundle_abort(bundle);
    }
    manager_progress(manager);
    return rc;
}
static int manager_drained(void *context)
{
    solaris_config_manager_t *manager = context;
    manager_progress(manager);
    uv_mutex_lock(&manager->mutex);
    int queued = manager->wake_pending || manager->dns_close_pending;
    uv_mutex_unlock(&manager->mutex);
    return !manager->bundles && !manager->preparing && !queued && manager->dns_state == DNS_RUNTIME_OFF &&
           solaris_config_slots_drained(manager->slots) &&
           solaris_tracker_drained(manager->tracker) && solaris_log_service_drained(manager->log);
}
static void manager_destroy(void *context)
{
    solaris_config_manager_t *manager = context;
    assert(!manager->bundles && !manager->preparing && manager->dns_state == DNS_RUNTIME_OFF && !manager->dns_service);
    uv_mutex_lock(&manager->mutex);
    manager->engine = NULL;
    manager->wake_pending = 0;
    uv_mutex_unlock(&manager->mutex);
    solaris_publication_destroy(manager->publication);
    manager->publication = NULL;
    if (manager->fakeip_store) {
        /* Workers are quiescent here; every flow and its pins are gone. */
        solaris_status_t destroyed = solaris_fakeip_destroy(manager->fakeip_store);
        assert(destroyed == SOLARIS_OK);
        (void)destroyed;
        manager->fakeip_store = NULL;
    }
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
    manager_release(manager);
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
    manager->wake = (solaris_control_completion_t){.run = manager_wake, .context = manager};
    manager->dns_ready = (solaris_control_completion_t){.run = dns_ready_control, .context = manager};
    manager->dns_done = (solaris_control_completion_t){.run = dns_done_control, .context = manager};
    manager->dns_close = (solaris_deferred_t){.run = dns_close_owner, .context = manager};
    solaris_status_t rc = solaris_publication_create(manager->budget, &manager->publication);
    if (rc == SOLARIS_OK)
        rc = solaris_config_slots_create(manager->budget, slot_accept, slot_packet, manager, &manager->slots);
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
    manager_release(manager);
    return rc;
}
void solaris_config_prepare_options_init(solaris_config_prepare_options_t *options)
{
    if (options)
        memset(options, 0, sizeof(*options));
}
solaris_status_t solaris_engine_prepare_config(solaris_engine_t *engine, solaris_config_t *image,
                                               const solaris_config_prepare_options_t *options,
                                               solaris_config_prepare_callback_t callback, void *context,
                                               uint64_t *operation_id, solaris_error_t *error)
{
    if (operation_id)
        *operation_id = 0;
    if (!engine || !image || !callback || !operation_id ||
        (options && ((options->trust_length && !options->trust_pem) || options->trust_length > 262144 ||
                     (options->binding_count && !options->bindings) ||
                     (options->fakeip_flags & ~(uint32_t)(SOLARIS_FAKEIP_HOST_DIRTY_RECORDED | SOLARIS_FAKEIP_HOST_FRESH_POOL)))))
        return solaris_error_set(error, SOLARIS_EINVAL, 0, "invalid configuration prepare inputs");
    size_t count;
    const solaris_config_listener_t *listeners = solaris_config_listeners(image, &count);
    size_t overrides = options ? options->binding_count : 0;
    if (overrides > count)
        return solaris_error_set(error, SOLARIS_EINVAL, 0, "too many listener overrides");
    solaris_config_manager_t *manager;
    solaris_status_t rc = solaris_config_manager_ensure(engine, &manager);
    if (rc != SOLARIS_OK)
        return solaris_error_set(error, rc, 0, NULL);
    request_t *request = solaris_memory_allocate(manager->budget, sizeof(*request));
    if (!request)
        return solaris_error_set(error, SOLARIS_ENOMEM, 0, NULL);
    memset(request, 0, sizeof(*request));
    request->manager = manager;
    request->kind = SOLARIS_OPERATION_CONFIG_PREPARE;
    request->prepare_callback = callback;
    request->user = context;
    request->image = image;
    solaris_config_retain(image);
    request->override_count = overrides;
    if (overrides) {
        request->overrides = solaris_memory_allocate(manager->budget, overrides * sizeof(*request->overrides));
        request->override_addresses =
            solaris_memory_allocate(manager->budget, overrides * sizeof(*request->override_addresses));
        if (!request->overrides || !request->override_addresses) {
            rc = SOLARIS_ENOMEM;
            goto rejected;
        }
        memset(request->overrides, 0, overrides * sizeof(*request->overrides));
        for (size_t i = 0; i < overrides; ++i) {
            const solaris_config_bind_override_t *binding = &options->bindings[i];
            size_t j = 0;
            for (; j < count && listeners[j].id != binding->listener_id; ++j) {
            }
            if (j == count) {
                rc = SOLARIS_EINVAL;
                goto rejected;
            }
            for (size_t k = 0; k < i; ++k)
                if (request->overrides[k].listener_id == binding->listener_id) {
                    rc = SOLARIS_EINVAL;
                    goto rejected;
                }
            request->overrides[i].listener_id = binding->listener_id;
            request->overrides[i].port = binding->port;
            request->override_addresses[i] = listeners[j].listen;
            request->override_addresses[i].port = binding->port;
            if (binding->address) {
                rc = solaris_address_parse(binding->address, binding->port, &request->override_addresses[i]);
                if (rc != SOLARIS_OK || request->override_addresses[i].family == SOLARIS_ADDRESS_DOMAIN) {
                    rc = SOLARIS_EINVAL;
                    goto rejected;
                }
            }
        }
    }
    request->fakeip_flags = options ? options->fakeip_flags : 0;
    request->trust_length = options ? options->trust_length : 0;
    if (request->trust_length) {
        request->trust = solaris_memory_allocate(manager->budget, request->trust_length);
        if (!request->trust) {
            rc = SOLARIS_ENOMEM;
            goto rejected;
        }
        memcpy(request->trust, options->trust_pem, request->trust_length);
    }
    solaris_runtime_request_t operation = {.operation = SOLARIS_OPERATION_CONFIG_PREPARE,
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
    request_t *request = solaris_memory_allocate(manager->budget, sizeof(*request));
    if (!request)
        return solaris_error_set(error, SOLARIS_ENOMEM, 0, NULL);
    memset(request, 0, sizeof(*request));
    request->manager = manager;
    request->kind = SOLARIS_OPERATION_CONFIG_APPLY;
    request->prepared = prepared;
    solaris_prepared_config_retain(prepared);
    request->commit_callback = callback;
    request->user = context;
    solaris_runtime_request_t operation = {.operation = SOLARIS_OPERATION_CONFIG_APPLY,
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
solaris_status_t solaris_engine_get_config_snapshot(solaris_engine_t *engine, solaris_active_config_snapshot_t *out,
                                                    solaris_error_t *error)
{
    if (!engine || !out)
        return solaris_error_set(error, SOLARIS_EINVAL, 0, NULL);
    memset(out, 0, sizeof(*out));
    solaris_engine_snapshot_t runtime;
    solaris_status_t rc = solaris_engine_get_snapshot(engine, &runtime, error);
    if (rc != SOLARIS_OK)
        return rc;
    out->runtime_generation = runtime.generation;
    solaris_config_manager_t *manager = solaris_config_manager_find(engine);
    if (!manager)
        return solaris_error_set(error, SOLARIS_OK, 0, NULL);
    solaris_snapshot_ref_t active;
    uv_mutex_lock(&manager->policy_mutex);
    rc = solaris_publication_acquire(manager->publication, &active);
    if (rc != SOLARIS_OK) {
        uv_mutex_unlock(&manager->policy_mutex);
        return solaris_error_set(error, rc, 0, NULL);
    }
    out->publication_revision = active.revision;
    bundle_t *bundle = active.context;
    if (bundle) {
        solaris_config_snapshot_t compiled;
        (void)solaris_config_get_snapshot(solaris_config_module_set_image(bundle->set), &compiled);
        out->active_revision = active.revision;
        out->runtime_generation = bundle->runtime_generation;
        out->mode = bundle->control->mode;
        out->listener_count = bundle->binding_count;
        out->node_count = compiled.node_count;
        out->group_count = compiled.group_count;
    }
    uv_mutex_unlock(&manager->policy_mutex);
    solaris_snapshot_ref_release(&active);
    return solaris_error_set(error, SOLARIS_OK, 0, NULL);
}
solaris_status_t solaris_engine_get_bound_listener(solaris_engine_t *engine, uint64_t active_revision, size_t index,
                                                   solaris_config_listener_info_t *out, solaris_error_t *error)
{
    if (!engine || !out)
        return solaris_error_set(error, SOLARIS_EINVAL, 0, NULL);
    memset(out, 0, sizeof(*out));
    solaris_config_manager_t *manager = solaris_config_manager_find(engine);
    if (!manager)
        return solaris_error_set(error, SOLARIS_ECLOSED, 0, NULL);
    solaris_snapshot_ref_t active;
    solaris_status_t rc = solaris_publication_acquire(manager->publication, &active);
    if (rc != SOLARIS_OK)
        return solaris_error_set(error, rc, 0, NULL);
    bundle_t *bundle = active.context;
    if (!bundle)
        rc = SOLARIS_ECLOSED;
    else if (active.revision != active_revision)
        rc = SOLARIS_EAGAIN;
    else if (index >= bundle->binding_count)
        rc = SOLARIS_EINVAL;
    else
        *out = bundle->infos[index];
    solaris_snapshot_ref_release(&active);
    return solaris_error_set(error, rc, 0, NULL);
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
solaris_status_t solaris_engine_get_control_snapshot(solaris_engine_t *engine, solaris_control_snapshot_t **out,
                                                     solaris_error_t *error)
{
    if (!out)
        return solaris_error_set(error, SOLARIS_EINVAL, 0, NULL);
    *out = NULL;
    solaris_config_admission_t *admission;
    solaris_status_t rc = solaris_config_admission_acquire(engine, 0, &admission);
    if (rc != SOLARIS_OK)
        return solaris_error_set(error, rc, 0, NULL);
    bundle_t *bundle = admission->bundle;
    rc = solaris_control_snapshot_copy(solaris_config_module_set_image(bundle->set), admission->control,
                                       bundle->revision, bundle->runtime_generation, out);
    solaris_config_admission_release(admission);
    return solaris_error_set(error, rc, 0, NULL);
}
typedef struct control_request {
    solaris_config_manager_t *manager;
    solaris_config_admission_t *admission;
    solaris_control_view_t *next, *replaced;
    uint64_t expected, group_id, node_id, operation_id;
    size_t group_index;
    solaris_mode_t mode;
    solaris_operation_t kind;
    solaris_control_callback_t callback;
    void *context;
    solaris_control_result_t result;
    solaris_error_t error;
} control_request_t;
static solaris_status_t control_publish(void *context, uint64_t *revision)
{
    control_request_t *request = context;
    solaris_config_manager_t *manager = request->manager;
    solaris_snapshot_ref_t active = {0};
    solaris_status_t status;
    uv_mutex_lock(&manager->policy_mutex);
    status = solaris_publication_acquire(manager->publication, &active);
    bundle_t *bundle = active.context;
    if (status == SOLARIS_OK) {
        if (!bundle || manager->stopping || manager->destroying)
            status = SOLARIS_ECLOSED;
        else if (active.revision != request->expected || bundle != request->admission->bundle ||
                 bundle->control != request->admission->control)
            status = SOLARIS_EAGAIN;
        else if (request->next && manager->selection_serial == UINT64_MAX)
            status = SOLARIS_EOVERFLOW;
    }
    if (status == SOLARIS_OK) {
        if (request->next) {
            request->next->revision = ++manager->selection_serial;
            if (request->kind == SOLARIS_OPERATION_SELECT)
                request->next->groups[request->group_index].reason_revision = request->next->revision;
            request->replaced = bundle->control;
            bundle->control = request->next;
            request->next = NULL;
        }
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
    solaris_status_t rc = capture_current(request->manager, request->expected, &request->admission);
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
        unchanged = current->mode == request->mode;
    } else {
        size_t count;
        const solaris_config_group_t *groups =
            solaris_config_groups(solaris_config_module_set_image(request->admission->bundle->set), &count);
        size_t index = 0;
        while (index < count && groups[index].id != request->group_id)
            index++;
        if (index == count)
            return solaris_error_set(&request->error, SOLARIS_EINVAL, 0, "unknown select group");
        size_t member = 0;
        while (member < groups[index].member_count && groups[index].members[member] != request->node_id)
            member++;
        if (member == groups[index].member_count)
            return solaris_error_set(&request->error, SOLARIS_EINVAL, 0, "node is not a member of the select group");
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
            selection->reason = SOLARIS_SELECTION_USER;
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
