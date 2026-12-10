#include "runtime/config/manager_internal.h"
#include "api/common/error.h"
#include <assert.h>
#include <stdio.h>
#include <string.h>

/* Engine-lifetime Fake-IP pool on worker 0. DNS synthesis runs there directly,
 * while other owners restore through two reserved deferred nodes (pool owner,
 * then requester), completing exactly once. */
static void manager_retain_hook(void *context)
{
    solaris_config_manager_retain(context);
}
static void manager_release_hook(void *context)
{
    solaris_config_manager_release(context);
}
static solaris_status_t fakeip_synthesize(void *context, solaris_executor_t *owner, const char *name, uint32_t family,
                                          uint64_t ttl_ms, solaris_address_t *out)
{
    solaris_config_manager_t *manager = context;
    if (owner != manager->fakeip_owner || !manager->fakeip_store || manager->fakeip_state != FAKEIP_RUNNING)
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
void solaris_config_fakeip_wire_dns(solaris_config_manager_t *manager, const solaris_config_dns_t *config,
                                    solaris_dns_resolver_view_options_t *options)
{
    if (!config || !config->enabled || !config->fakeip)
        return;
    options->fakeip = (solaris_dns_fakeip_t){.context = manager,
                                             .retain = manager_retain_hook,
                                             .release = manager_release_hook,
                                             .synthesize = fakeip_synthesize};
    options->fakeip_ttl = config->fakeip_ttl;
    options->fakeip_filter = config->fakeip_filter;
    options->fakeip_filter_count = config->fakeip_filter_count;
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
static int fakeip_contains(solaris_config_manager_t *manager, const solaris_address_t *address)
{
    if (!atomic_load_explicit(&manager->fakeip_published, memory_order_acquire))
        return 0;
    solaris_config_dns_t ranges = {.fakeip = 1};
    memcpy(ranges.fakeip_prefix, manager->fakeip_prefix, sizeof(ranges.fakeip_prefix));
    memcpy(ranges.fakeip_network, manager->fakeip_network, sizeof(ranges.fakeip_network));
    return solaris_config_dns_fakeip_contains(&ranges, address);
}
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
    solaris_config_manager_release(manager);
}
static void fakeip_restore_on_pool(void *context)
{
    fakeip_restore_t *request = context;
    solaris_config_manager_t *manager = request->manager;
    if (atomic_load_explicit(&request->cancelled, memory_order_acquire) || !manager->fakeip_store ||
        manager->fakeip_state != FAKEIP_RUNNING)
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
    solaris_config_manager_retain(manager);
    solaris_status_t rc = solaris_executor_defer(manager->fakeip_owner, &request->to_pool);
    if (rc != SOLARIS_OK) {
        solaris_memory_free(request);
        solaris_config_manager_release(manager);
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
void solaris_config_fakeip_wire_route(solaris_config_manager_t *manager, solaris_route_options_t *out)
{
    if (atomic_load_explicit(&manager->fakeip_published, memory_order_acquire)) {
        out->synthetic = fakeip_synthetic_hook;
        out->restore = fakeip_restore_hook;
        out->cancel_restore = fakeip_cancel_hook;
    }
}
#endif
static solaris_status_t fakeip_create_pool(solaris_config_manager_t *manager, solaris_executor_t *owner,
                                           const solaris_config_dns_t *dns, solaris_error_t *error)
{
    solaris_fakeip_options_t options = {
        .owner = owner, .budget = manager->budget, .quarantine_ms = 60000, .pool_epoch = uv_hrtime() | 1u};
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
    return SOLARIS_OK;
}
/* Worker 0 during prepare: create the engine pool once, keep its CIDRs fixed,
 * and (re)start it under the host's durable-state attestations. */
solaris_status_t solaris_config_fakeip_activate(solaris_config_bundle_t *bundle, solaris_executor_t *owner,
                                                solaris_error_t *error)
{
    const solaris_config_dns_t *dns = solaris_config_dns(solaris_config_module_set_image(bundle->set));
    solaris_config_manager_t *manager = bundle->manager;
    if (!dns || !dns->fakeip)
        return SOLARIS_OK;
    if (!manager->fakeip_store) {
        solaris_status_t rc = fakeip_create_pool(manager, owner, dns, error);
        if (rc != SOLARIS_OK)
            return rc;
    } else if (memcmp(manager->fakeip_prefix, dns->fakeip_prefix, sizeof(manager->fakeip_prefix)) ||
               (dns->fakeip_prefix[0] && memcmp(manager->fakeip_network[0].ip, dns->fakeip_network[0].ip, 4)) ||
               (dns->fakeip_prefix[1] && memcmp(manager->fakeip_network[1].ip, dns->fakeip_network[1].ip, 16)))
        return solaris_error_set(error, SOLARIS_ENOTSUP, 0,
                                 "Fake-IP pool ranges are fixed for this engine; changing them requires a new engine");
    if (manager->fakeip_state != FAKEIP_RUNNING) {
        int fresh = manager->fakeip_state == FAKEIP_IDLE && (bundle->fakeip_flags & SOLARIS_FAKEIP_HOST_FRESH_POOL);
        int dirty = (bundle->fakeip_flags & SOLARIS_FAKEIP_HOST_DIRTY_RECORDED) ? 1 : 0;
        solaris_status_t rc = solaris_fakeip_start(manager->fakeip_store, fresh, dirty);
        if (rc != SOLARIS_OK)
            return solaris_error_set(error, rc, 0,
                                     "Fake-IP pool start requires host dirty-marker and first-start fresh-pool flags");
        manager->fakeip_state = FAKEIP_RUNNING;
    }
    return SOLARIS_OK;
}
void solaris_config_fakeip_stop_owner(solaris_config_manager_t *manager, solaris_executor_t *owner)
{
    if (manager->fakeip_store && manager->fakeip_state == FAKEIP_RUNNING && manager->fakeip_owner == owner) {
        /* Engine stop: close Fake-IP admission; mappings and leases remain. */
        (void)solaris_fakeip_stop(manager->fakeip_store);
        manager->fakeip_state = FAKEIP_STOPPED;
    }
}
void solaris_config_fakeip_destroy(solaris_config_manager_t *manager)
{
    if (!manager->fakeip_store)
        return;
    /* Workers are quiescent here; every flow and its pins are gone. */
    solaris_status_t destroyed = solaris_fakeip_destroy(manager->fakeip_store);
    assert(destroyed == SOLARIS_OK);
    (void)destroyed;
    manager->fakeip_store = NULL;
}
