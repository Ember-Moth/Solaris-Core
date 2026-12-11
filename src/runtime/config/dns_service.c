#include "runtime/config/fakeip.h"
#include "contracts/dns/module.h"
#include "dns/listener/listener.h"
#include "api/engine/fakeip.h"
#include "transport/tls/tls.h"
#include "api/common/error.h"
#include <assert.h>
#include <string.h>

/* DNS upstream egress. The resolver view of one generation names node/group
 * targets of that generation's image, so a lease always comes from the bundle
 * that compiled the view (weak pointer, cleared under policy_mutex before the
 * bundle is freed) with that bundle's current selection. */
struct solaris_config_dns_egress {
    atomic_size_t references;
    solaris_config_manager_t *manager;
    solaris_config_bundle_t *bundle; /* policy_mutex */
};
typedef struct dns_egress_lease {
    solaris_dial_plan_t plan;
} dns_egress_lease_t;
/* Outbound channels have independent scopes, but a carrier must honor the
 * caller's same-owner parent fence until its stream has closed. */
typedef struct dns_egress_fence {
    solaris_stream_callbacks_t callbacks;
    void *context;
    solaris_scope_t *parent;
} dns_egress_fence_t;

static void dns_egress_retain(void *context)
{
    atomic_fetch_add_explicit(&((solaris_config_dns_egress_t *)context)->references, 1, memory_order_relaxed);
}
static void dns_egress_release(void *context)
{
    solaris_config_dns_egress_t *egress = context;
    if (atomic_fetch_sub_explicit(&egress->references, 1, memory_order_acq_rel) == 1) {
        solaris_config_manager_t *manager = egress->manager;
        assert(!egress->bundle);
        solaris_memory_free(egress);
        solaris_config_manager_release(manager);
    }
}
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
                                        const solaris_stream_callbacks_t *callbacks, void *callback_context,
                                        solaris_stream_t **out)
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
                                           const solaris_address_t *destination, solaris_dns_egress_lease_t *out)
{
    solaris_config_dns_egress_t *egress = context;
    memset(out, 0, sizeof(*out));
    solaris_config_manager_t *manager = egress->manager;
    solaris_control_view_t *control = NULL;
    uv_mutex_lock(&manager->policy_mutex);
    solaris_config_bundle_t *bundle = egress->bundle;
    if (bundle) {
        solaris_config_bundle_retain(bundle);
        control = bundle->control;
        solaris_control_view_retain(control);
    }
    uv_mutex_unlock(&manager->policy_mutex);
    if (!bundle)
        return SOLARIS_ECLOSED;
    solaris_config_t *image = solaris_config_module_set_image(bundle->set);
    uint64_t target = egress_id;
    solaris_status_t rc = SOLARIS_ECLOSED;
    uint32_t index = solaris_executor_id(owner), capabilities = 0;
    dns_egress_lease_t *lease = NULL;
    if (index < bundle->owner_count && bundle->owners[index].owner == owner && bundle->owners[index].worker) {
        solaris_flow_metadata_t flow = {.destination = *destination};
        target = solaris_config_resolve_target(&bundle->owners[index], control, egress_id, &flow);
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
        /* Pool identity includes the resolved leaf, which can vary per
         * exchange even without a selection revision change. */
        out->selection_revision = target == egress_id ? 0 : control->revision;
        out->node_id = target;
        out->server_lookup = (uint32_t)solaris_config_dns_egress_lookup(image, target);
        out->context = lease;
        out->release = dns_egress_lease_release;
    } else
        solaris_memory_free(lease);
    solaris_control_view_release(control);
    solaris_config_bundle_release(bundle);
    return rc;
}
static void dns_egress_bind(solaris_config_bundle_t *bundle)
{
    if (!bundle->dns_egress)
        return;
    uv_mutex_lock(&bundle->manager->policy_mutex);
    bundle->dns_egress->bundle = bundle;
    uv_mutex_unlock(&bundle->manager->policy_mutex);
}
static solaris_status_t dns_build_hosts(solaris_config_request_t *request, const solaris_config_dns_t *config,
                                        const solaris_network_snapshot_info_t *network, solaris_hosts_t **hosts)
{
    if (config && config->enabled && config->use_system_hosts && !request->network)
        return solaris_error_set(&request->error, SOLARIS_ENOTSUP, 0,
                                 "DNS system hosts requires an explicit host network snapshot");
    const solaris_socket_policy_t *policy = solaris_network_snapshot_policy(request->network);
    if (network->strict_dns && (!policy || !policy->start))
        return solaris_error_set(&request->error, SOLARIS_ENOTSUP, 0,
                                 "strict DNS requires an explicit socket protection policy");
    size_t system_count = 0;
    const solaris_hosts_entry_t *system = NULL;
    if (request->network && (!config || config->use_system_hosts))
        system = solaris_network_snapshot_system_hosts(request->network, &system_count);
    solaris_hosts_diagnostic_t diagnostic;
    solaris_status_t rc = solaris_hosts_build(request->manager->budget, config ? config->hosts : NULL,
                                              config ? config->host_count : 0u, system, system_count, NULL, hosts,
                                              &diagnostic);
    if (rc != SOLARIS_OK)
        return solaris_error_set(&request->error, rc, 0, diagnostic.message);
    return SOLARIS_OK;
}
static void dns_scan_upstreams(const solaris_config_dns_t *config, int *needs_egress, int *needs_secure)
{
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
    *needs_egress = egress;
    *needs_secure = secure;
}
static solaris_status_t dns_create_trust(solaris_config_request_t *request, solaris_tls_context_t **out)
{
    *out = NULL;
    /* One shared, immutable trust object per prepare; its identity separates
     * encrypted connection pools across trust changes. */
    if (!solaris_tls_backend)
        return solaris_error_set(&request->error, SOLARIS_ENOTSUP, 0, "encrypted DNS is disabled in this build");
    if (!request->trust_length)
        return solaris_error_set(&request->error, SOLARIS_EINVAL, 0,
                                 "encrypted DNS upstreams require a host TLS trust bundle");
    solaris_status_t rc =
        solaris_tls_backend->create_context(request->manager->budget, request->trust, request->trust_length, out);
    if (rc != SOLARIS_OK)
        return solaris_error_set(&request->error, rc, 0, "invalid host TLS trust bundle for DNS upstreams");
    return SOLARIS_OK;
}
static solaris_status_t dns_create_egress(solaris_config_request_t *request, solaris_dns_egress_t *out)
{
    solaris_config_dns_egress_t *provider = solaris_memory_allocate(request->manager->budget, sizeof(*provider));
    if (!provider)
        return SOLARIS_ENOMEM;
    memset(provider, 0, sizeof(*provider));
    atomic_init(&provider->references, 0);
    provider->manager = request->manager;
    solaris_config_manager_retain(request->manager);
    *out = (solaris_dns_egress_t){
        .context = provider, .retain = dns_egress_retain, .release = dns_egress_release, .acquire = dns_egress_acquire};
    request->dns_egress = provider;
    return SOLARIS_OK;
}
static solaris_status_t dns_configure_roles(const solaris_config_dns_t *config,
                                            const solaris_network_snapshot_info_t *network,
                                            const solaris_dns_upstream_t *system_upstreams, size_t server_count,
                                            solaris_dns_resolver_view_options_t *options)
{
    for (size_t role = 0; role < SOLARIS_DNS_ROLE_COUNT; ++role) {
        if (config && config->enabled && config->upstream_count[role]) {
            options->role[role].upstreams = config->upstreams[role];
            options->role[role].upstream_count = config->upstream_count[role];
            options->role[role].upstream_set_id = config->upstream_set_id[role];
        } else if (server_count) {
            options->role[role].upstreams = system_upstreams;
            options->role[role].upstream_count = server_count;
            options->role[role].upstream_set_id = UINT64_MAX - role;
        }
        if (network->strict_dns && !options->role[role].upstream_count)
            return SOLARIS_ENOTSUP;
    }
    return SOLARIS_OK;
}
static void dns_init_view_options(solaris_config_request_t *request, const solaris_config_dns_t *config,
                                  const solaris_network_snapshot_info_t *network, solaris_hosts_t *hosts,
                                  solaris_dns_resolver_view_options_t *options)
{
    solaris_dns_resolver_view_options_init(options);
    options->hosts = hosts;
    options->resolver_revision = request->operation_id;
    options->network_revision = request->network ? network->network_revision : 1u;
    options->wire_use_hosts = config ? config->use_hosts : 1u;
    options->ipv6 = config ? config->ipv6 : network->ipv6_available;
    if (request->network && !network->ipv6_available)
        options->ipv6 = 0u;
    if (config)
        options->ipv6_wait_ms = config->ipv6_wait_ms;
    options->allow_system_lookup = !network->strict_dns && (!config || !config->enabled);
    solaris_config_fakeip_wire_dns(request->manager, config, options);
}
static solaris_status_t dns_collect_system_upstreams(const solaris_network_snapshot_t *network,
                                                     solaris_dns_upstream_t out[SOLARIS_DNS_MAX_UPSTREAMS],
                                                     size_t *out_count)
{
    /* Host-snapshot DNS servers are plain UDP; without the udp module they
     * are unusable rather than silently replaced by another transport. */
    size_t count = 0;
    const solaris_address_t *servers = solaris_network_snapshot_dns_servers(network, &count);
    const solaris_dns_transport_module_t *udp = solaris_dns_transport_find("udp", 3);
    if (!udp)
        count = 0;
    *out_count = count;
    if (count > SOLARIS_DNS_MAX_UPSTREAMS)
        return SOLARIS_EOVERFLOW;
    for (size_t i = 0; i < count; ++i)
        out[i] = (solaris_dns_upstream_t){.id = i + 1u, .address = servers[i], .transport = udp};
    return SOLARIS_OK;
}
static solaris_status_t dns_prepare_view(solaris_config_request_t *request)
{
    const solaris_config_dns_t *config = solaris_config_dns(request->image);
    solaris_network_snapshot_info_t network = {0};
    if (request->network)
        (void)solaris_network_snapshot_get_info(request->network, &network);
    if (!config && !network.strict_dns)
        return SOLARIS_OK;
    solaris_hosts_t *hosts = NULL;
    solaris_status_t rc = dns_build_hosts(request, config, &network, &hosts);
    if (rc != SOLARIS_OK)
        return rc;
    solaris_dns_resolver_view_options_t options;
    dns_init_view_options(request, config, &network, hosts, &options);
    solaris_dns_upstream_t system_upstreams[SOLARIS_DNS_MAX_UPSTREAMS];
    size_t server_count = 0;
    rc = dns_collect_system_upstreams(request->network, system_upstreams, &server_count);
    solaris_tls_context_t *trust = NULL;
    if (config && config->enabled) {
        options.policies = config->policies;
        options.policy_count = config->policy_count;
        options.failover_rcodes = config->failover_rcodes;
        int needs_egress = 0, needs_secure = 0;
        dns_scan_upstreams(config, &needs_egress, &needs_secure);
        if (needs_secure) {
            solaris_status_t trust_rc = dns_create_trust(request, &trust);
            if (trust_rc != SOLARIS_OK) {
                solaris_hosts_release(hosts);
                return trust_rc;
            }
            options.tls_trust = trust;
        }
        if (rc == SOLARIS_OK && needs_egress)
            rc = dns_create_egress(request, &options.egress);
    }
    if (rc == SOLARIS_OK)
        rc = dns_configure_roles(config, &network, system_upstreams, server_count, &options);
    if (rc == SOLARIS_OK)
        rc = solaris_dns_resolver_view_create(request->manager->budget, &options, &request->dns_view);
    if (trust) solaris_tls_backend->release_context(trust); /* The view retained its own reference. */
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
                                                           .config_revision = request->base.revision + 1u,
                                                           .resolver_revision = options.resolver_revision,
                                                           .network_revision = options.network_revision};
    return SOLARIS_OK;
}
static solaris_status_t dns_bind_view(solaris_config_bundle_t *bundle)
{
    solaris_status_t rc = solaris_dns_binding_create(bundle->manager->dns_service, bundle->dns_view, &bundle->dns_binding);
    if (rc == SOLARIS_OK)
        bundle->dns_lookup = solaris_dns_binding_lookup(bundle->dns_binding);
    return rc;
}
static void dns_finish_waiter(solaris_config_manager_t *manager, solaris_status_t status)
{
    solaris_config_request_t *request = manager->preparing;
    solaris_config_bundle_t *bundle = request ? request->bundle : NULL;
    if (!bundle || !bundle->prepare_pending)
        return;
    if (request->cancelled || manager->lifecycle != MANAGER_RUNNING || bundle->state != BUNDLE_PREPARING)
        status = SOLARIS_ECANCELLED;
    if (status == SOLARIS_OK)
        status = dns_bind_view(bundle);
    if (status != SOLARIS_OK)
        solaris_error_set(&request->error, status, 0, "DNS runtime preparation failed");
    solaris_config_bundle_resume_owners(bundle, status);
}
static void dns_schedule_close(solaris_config_manager_t *manager);
static void dns_ready_control(void *context)
{
    solaris_config_manager_t *manager = context;
    if (manager->dns_status != SOLARIS_OK) {
        /* A rejected service create can still own native/scoped cleanup. Its
         * independent parent done ACK, not this ready ACK, releases the waiter. */
        manager->dns_state = DNS_RUNTIME_FAILED;
        solaris_config_manager_progress(manager);
        return;
    }
    manager->dns_state = manager->lifecycle != MANAGER_RUNNING ? DNS_RUNTIME_CLOSING : DNS_RUNTIME_READY;
    dns_finish_waiter(manager, SOLARIS_OK);
    if (manager->lifecycle != MANAGER_RUNNING)
        dns_schedule_close(manager);
}
static void dns_done_control(void *context)
{
    solaris_config_manager_t *manager = context;
    solaris_status_t status = manager->dns_status == SOLARIS_OK ? SOLARIS_ECANCELLED : manager->dns_status;
    solaris_dns_service_release(manager->dns_service);
    manager->dns_service = NULL;
    solaris_network_snapshot_release(manager->dns_network);
    manager->dns_network = NULL;
    manager->dns_state = DNS_RUNTIME_OFF;
    dns_finish_waiter(manager, status);
    solaris_config_manager_progress(manager);
    solaris_config_manager_release(manager); /* Runtime lifetime, independent of every bundle. */
}
static void dns_scope_done(void *context)
{
    solaris_config_manager_t *manager = context;
    manager->dns_initialized = 0;
    solaris_status_t rc = solaris_runtime_control_post(manager->engine, &manager->dns_done);
    assert(rc == SOLARIS_OK);
    (void)rc;
}
static void dns_scope_cancelled(void *context)
{
    solaris_config_manager_t *manager = context;
    if (manager->dns_service)
        (void)solaris_dns_service_close(manager->dns_service);
}
static void dns_service_closed(void *context)
{
    solaris_config_manager_t *manager = context;
    /* The service releases its parent reference after this callback. */
    solaris_scope_cancel(&manager->dns_scope);
}
/* The physical dialer of DNS upstream clients on one host network. Upstreams
 * are numeric. Do not install the DNS binding into its own transport dialer,
 * or proxy-server/bootstrap lookup could recurse. */
static void dns_dialer(const solaris_config_manager_t *manager, const solaris_network_snapshot_t *snapshot,
                       solaris_dialer_options_t *out)
{
    solaris_dialer_options_init(out);
    out->traffic = manager->traffic;
    out->lookup_view.role = SOLARIS_DNS_BOOTSTRAP;
    if (!snapshot)
        return;
    solaris_network_snapshot_info_t network;
    (void)solaris_network_snapshot_get_info(snapshot, &network);
    out->async_policy = *solaris_network_snapshot_policy(snapshot);
    out->require_lookup = (int)network.strict_dns;
    out->network_view_present = 1;
    out->allowed_families = (network.ipv4_available ? 1u : 0u) | (network.ipv6_available ? 2u : 0u);
}
static void dns_start_owner(void *context, solaris_status_t status)
{
    solaris_config_manager_t *manager = context;
    if (status == SOLARIS_OK)
        status =
            solaris_scope_init(&manager->dns_scope, manager->dns_owner, dns_scope_cancelled, dns_scope_done, manager);
    if (status == SOLARIS_OK) {
        manager->dns_initialized = 1;
        solaris_dns_service_options_t options;
        solaris_dns_service_options_init(&options);
        options.owner = manager->dns_owner;
        options.budget = manager->budget;
        options.parent_scope = &manager->dns_scope;
        options.initial_network_revision = manager->dns_network_revision;
        options.context = manager;
        options.on_close = dns_service_closed;
        dns_dialer(manager, manager->dns_network, &options.dialer);
        status = solaris_dns_service_create(&options, &manager->dns_service);
        if (status != SOLARIS_OK)
            solaris_scope_cancel(&manager->dns_scope);
    }
    manager->dns_status = status;
    solaris_status_t rc = solaris_runtime_control_post(manager->engine, &manager->dns_ready);
    assert(rc == SOLARIS_OK);
    (void)rc;
    if (!manager->dns_initialized) {
        rc = solaris_runtime_control_post(manager->engine, &manager->dns_done);
        assert(rc == SOLARIS_OK);
        (void)rc;
    }
}
static void dns_close_owner(void *context)
{
    solaris_config_manager_t *manager = context;
    solaris_config_fakeip_stop_owner(manager, manager->dns_owner);
    if (manager->dns_initialized)
        solaris_scope_cancel(&manager->dns_scope);
    uv_mutex_lock(&manager->mutex);
    manager->dns_close_pending = 0;
    uv_mutex_unlock(&manager->mutex);
    solaris_config_manager_schedule(manager);
    solaris_config_manager_release(manager);
}
static void dns_schedule_close(solaris_config_manager_t *manager)
{
    if (manager->dns_state == DNS_RUNTIME_OFF)
        return;
    manager->dns_state = DNS_RUNTIME_CLOSING;
    uv_mutex_lock(&manager->mutex);
    if (!manager->dns_close_pending) {
        manager->dns_close_pending = 1;
        solaris_config_manager_retain(manager);
        solaris_status_t rc = solaris_executor_defer(manager->dns_owner, &manager->dns_close);
        assert(rc == SOLARIS_OK);
        (void)rc;
    }
    uv_mutex_unlock(&manager->mutex);
}
/* A candidate on another host network binds to the running service as is;
 * only its publication switches the service. */
static solaris_status_t dns_prepare_owners(solaris_config_bundle_t *bundle)
{
    solaris_config_manager_t *manager = bundle->manager;
    dns_egress_bind(bundle);
    if (!bundle->dns_view)
        return SOLARIS_OK;
    if (manager->dns_state == DNS_RUNTIME_READY)
        return dns_bind_view(bundle);
    if (manager->dns_state != DNS_RUNTIME_OFF)
        return SOLARIS_ECLOSED;
    if (!manager->dns_ready.run) {
        manager->dns_ready = (solaris_control_completion_t){.run = dns_ready_control, .context = manager};
        manager->dns_done = (solaris_control_completion_t){.run = dns_done_control, .context = manager};
        manager->dns_close = (solaris_deferred_t){.run = dns_close_owner, .context = manager};
    }
    manager->dns_state = DNS_RUNTIME_STARTING;
    manager->dns_owner = bundle->owners[0].owner;
    manager->dns_network_revision = bundle->dns_lookup_view.network_revision;
    manager->dns_network = bundle->network;
    solaris_network_snapshot_retain(manager->dns_network);
    solaris_config_manager_retain(manager);
    solaris_status_t rc = solaris_executor_post(manager->dns_owner, dns_start_owner, manager);
    if (rc != SOLARIS_OK) {
        solaris_network_snapshot_release(manager->dns_network);
        manager->dns_network = NULL;
        manager->dns_state = DNS_RUNTIME_OFF;
        solaris_config_manager_release(manager);
    } else
        bundle->prepare_pending = 1;
    return rc;
}
/* Control owner, inside the commit's publication critical section (policy
 * mutex, after a successful publish). Admission sees the new bundle only after
 * this returns, so its flows never meet the old network, while the superseded
 * generation's DNS requests end with ENETWORK_CHANGED. A commit that fails
 * before publishing leaves the service and the active view untouched. */
static void dns_commit(solaris_service_commit_t phase, solaris_config_request_t *request)
{
    if (phase != SOLARIS_SERVICE_PUBLISHED)
        return;
    solaris_config_bundle_t *bundle = request->bundle;
    solaris_config_fakeip_publish(bundle);
    solaris_config_manager_t *manager = bundle->manager;
    uint64_t revision = bundle->dns_lookup_view.network_revision;
    if (!bundle->dns_binding || manager->dns_state != DNS_RUNTIME_READY || revision == manager->dns_network_revision)
        return;
    solaris_dialer_options_t dialer;
    dns_dialer(manager, bundle->network, &dialer);
    /* Only a service already closing for stop rejects the switch. */
    if (solaris_dns_service_invalidate_network(manager->dns_service, revision, &dialer) != SOLARIS_OK)
        return;
    /* The service now borrows the new snapshot's dialer. The old snapshot
     * goes with the request: its last release may run the host's policy hook,
     * which must not happen under the engine lock held here. */
    manager->dns_network_revision = revision;
    solaris_network_snapshot_retain(bundle->network);
    request->network = manager->dns_network;
    manager->dns_network = bundle->network;
}

static solaris_status_t dns_prepare(solaris_service_prepare_t phase, solaris_config_request_t *request,
                                    solaris_config_bundle_t *bundle)
{
    if (phase == SOLARIS_SERVICE_PREPARE_WORK)
        return dns_prepare_view(request);
    if (phase == SOLARIS_SERVICE_PREPARE_BUNDLE) {
        bundle->dns_view = request->dns_view;
        request->dns_view = NULL;
        bundle->dns_egress = request->dns_egress;
        request->dns_egress = NULL;
        bundle->dns_lookup_view = request->dns_lookup_view;
        return SOLARIS_OK;
    }
    if (phase == SOLARIS_SERVICE_PREPARE_OWNER_ZERO)
        return solaris_config_fakeip_prepare(bundle, bundle->owners[0].owner, &bundle->owners[0].error);
    solaris_status_t rc = dns_prepare_owners(bundle);
    if (rc != SOLARIS_OK)
        solaris_error_set(&request->error, rc, 0, "DNS runtime preparation failed");
    return rc;
}
static int dns_stop(solaris_service_stop_t phase, solaris_config_manager_t *manager)
{
    if (phase == SOLARIS_SERVICE_DRAINED)
        return !manager->dns_close_pending && manager->dns_state == DNS_RUNTIME_OFF;
    if (phase == SOLARIS_SERVICE_DESTROY) {
        assert(manager->dns_state == DNS_RUNTIME_OFF && !manager->dns_service);
        solaris_config_fakeip_destroy(manager);
    } else
        dns_schedule_close(manager);
    return 1;
}
static void dns_release(solaris_service_release_t phase, solaris_config_request_t *request,
                         solaris_config_bundle_t *bundle)
{
    if (phase == SOLARIS_SERVICE_RELEASE_REQUEST)
        solaris_dns_resolver_view_release(request->dns_view);
    else if (phase == SOLARIS_SERVICE_RELEASE_BUNDLE) {
        solaris_dns_binding_release(bundle->dns_binding);
        solaris_dns_resolver_view_release(bundle->dns_view);
    } else if (phase == SOLARIS_SERVICE_RELEASE_OWNER_ZERO)
        solaris_config_fakeip_discard(bundle);
    else if (bundle->dns_egress)
        bundle->dns_egress->bundle = NULL;
}
const solaris_engine_service_t solaris_dns_engine_service = {.name = "dns", .prepare = dns_prepare,
    .commit = dns_commit, .stop = dns_stop, .release = dns_release};

static solaris_status_t validate_system_hosts(solaris_budget_t *budget, const solaris_hosts_entry_t *entries,
                                              size_t count, solaris_error_t *error)
{
    solaris_hosts_options_t limits;
    solaris_hosts_options_init(&limits);
    limits.entries = SOLARIS_NETWORK_MAX_SYSTEM_HOSTS + 1u;
    limits.address_total = SOLARIS_NETWORK_MAX_TOTAL_HOST_ADDRESSES + 1u;
    solaris_hosts_t *validated = NULL;
    solaris_hosts_diagnostic_t diagnostic;
    solaris_status_t rc = solaris_hosts_build(budget, NULL, 0u, entries, count, &limits, &validated, &diagnostic);
    if (rc != SOLARIS_OK)
        return solaris_error_set(error, rc, 0, diagnostic.message);
    /* Its default config localhost is validation-only, never system data. */
    solaris_hosts_release(validated);
    return SOLARIS_OK;
}
const solaris_dns_runtime_t solaris_builtin_dns_runtime = {.client_listener = solaris_dns_client_listener_create,
    .restore_routes = solaris_config_fakeip_wire_route, .export_checkpoint = solaris_config_fakeip_export,
    .validate_system_hosts = validate_system_hosts};
