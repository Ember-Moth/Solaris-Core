#include "runtime/config/manager_internal.h"
#include "api/common/error.h"
#include <stdio.h>
#include <string.h>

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
solaris_status_t solaris_prepared_config_get_listener(const solaris_prepared_config_t *prepared, size_t index,
                                                      solaris_config_listener_info_t *out)
{
    if (!prepared || !out || index >= prepared->info.listener_count)
        return SOLARIS_EINVAL;
    *out = prepared->listeners[index];
    return SOLARIS_OK;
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
    solaris_config_bundle_t *bundle = active.context;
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
static void binding_retain(void *context)
{
    solaris_config_bundle_retain(((solaris_config_binding_t *)context)->bundle);
}
static void binding_release(void *context)
{
    solaris_config_bundle_release(((solaris_config_binding_t *)context)->bundle);
}
static solaris_status_t authenticate(void *context, const uint8_t *username, size_t user_length,
                                     const uint8_t *password, size_t password_length)
{
    solaris_config_binding_t *binding = context;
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
static void inbound_closed(void *context, const solaris_proxy_inbound_snapshot_t *snapshot, solaris_status_t status)
{
    (void)snapshot;
    (void)status;
    ((solaris_config_binding_t *)context)->inbound = NULL;
}
#endif
static void dns_listener_closed(void *context)
{
    ((solaris_config_binding_t *)context)->dns_listener = NULL;
}
solaris_status_t solaris_config_parse_overrides(solaris_config_request_t *request,
                                                const solaris_config_listener_t *listeners, size_t listener_count,
                                                const solaris_config_prepare_options_t *options)
{
    size_t overrides = request->override_count;
    if (!overrides)
        return SOLARIS_OK;
    solaris_budget_t *budget = request->manager->budget;
    request->overrides = solaris_memory_allocate(budget, overrides * sizeof(*request->overrides));
    request->override_addresses = solaris_memory_allocate(budget, overrides * sizeof(*request->override_addresses));
    if (!request->overrides || !request->override_addresses)
        return SOLARIS_ENOMEM;
    memset(request->overrides, 0, overrides * sizeof(*request->overrides));
    for (size_t i = 0; i < overrides; ++i) {
        const solaris_config_bind_override_t *binding = &options->bindings[i];
        size_t j = 0;
        for (; j < listener_count && listeners[j].id != binding->listener_id; ++j) {
        }
        if (j == listener_count)
            return SOLARIS_EINVAL;
        for (size_t k = 0; k < i; ++k)
            if (request->overrides[k].listener_id == binding->listener_id)
                return SOLARIS_EINVAL;
        request->overrides[i].listener_id = binding->listener_id;
        request->overrides[i].port = binding->port;
        request->override_addresses[i] = listeners[j].listen;
        request->override_addresses[i].port = binding->port;
        if (binding->address) {
            solaris_status_t rc =
                solaris_address_parse(binding->address, binding->port, &request->override_addresses[i]);
            if (rc != SOLARIS_OK || request->override_addresses[i].family == SOLARIS_ADDRESS_DOMAIN)
                return SOLARIS_EINVAL;
        }
    }
    return SOLARIS_OK;
}
static void apply_binding_override(solaris_config_binding_t *binding, solaris_config_listener_info_t *info,
                                   const solaris_config_request_t *request)
{
    uint64_t id = binding->definition->id;
    for (size_t j = 0; j < request->override_count; ++j) {
        if (request->overrides[j].listener_id != id)
            continue;
        binding->key.address = request->override_addresses[j];
        binding->key.ephemeral_id = binding->key.address.port == 0 ? id : 0;
        info->binding_overridden = 1;
        (void)address_text(&binding->key.address, info->requested_address);
        info->requested_port = binding->key.address.port;
        break;
    }
}
static solaris_status_t assign_auth_revision(solaris_config_manager_t *manager, solaris_config_binding_t *binding,
                                             const solaris_config_bundle_t *previous)
{
    if (previous)
        for (size_t j = 0; j < previous->binding_count; ++j) {
            const solaris_config_binding_t *old = &previous->bindings[j];
            if (old->definition->id == binding->definition->id && auth_equal(old->definition, binding->definition)) {
                binding->auth_revision = old->auth_revision;
                return SOLARIS_OK;
            }
        }
    if (manager->auth_serial == UINT64_MAX)
        return SOLARIS_EOVERFLOW;
    binding->auth_revision = ++manager->auth_serial;
    return SOLARIS_OK;
}
solaris_status_t solaris_config_plan_bindings(solaris_config_bundle_t *bundle, solaris_config_request_t *request,
                                              solaris_config_bundle_t *previous)
{
    solaris_config_manager_t *manager = bundle->manager;
    size_t listener_count;
    const solaris_config_listener_t *listeners = solaris_config_listeners(request->image, &listener_count);
    for (size_t i = 0; i < listener_count; ++i) {
        solaris_config_binding_t *binding = &bundle->bindings[i];
        binding->bundle = bundle;
        binding->definition = &listeners[i];
        binding->key.address = listeners[i].listen;
        binding->key.paired_udp = listeners[i].protocol == SOLARIS_LISTENER_DNS;
        (void)solaris_config_get_listener(request->image, i, &bundle->infos[i]);
        apply_binding_override(binding, &bundle->infos[i], request);
        for (size_t j = 0; j < i; ++j)
            if (binding->key.address.port &&
                solaris_address_equal(&binding->key.address, &bundle->bindings[j].key.address))
                return solaris_error_set(&request->error, SOLARIS_EINVAL, 0, "duplicate effective listener endpoint");
        solaris_executor_t *preferred = bundle->owners[listeners[i].id % bundle->owner_count].owner;
        solaris_executor_t *owner = solaris_config_slot_owner(manager->slots, &binding->key, preferred);
        binding->owner_index = solaris_executor_id(owner);
        bundle->infos[i].worker_id = binding->owner_index;
        if (binding->owner_index >= bundle->owner_count || bundle->owners[binding->owner_index].owner != owner)
            return SOLARIS_EINVAL;
        solaris_status_t rc = assign_auth_revision(manager, binding, previous);
        if (rc != SOLARIS_OK)
            return rc;
    }
    return SOLARIS_OK;
}
solaris_status_t solaris_config_validate_unique_slots(const solaris_config_bundle_t *bundle, solaris_error_t *error)
{
    for (size_t i = 0; i < bundle->binding_count; ++i)
        for (size_t j = 0; j < i; ++j)
            if (bundle->bindings[i].slot_id == bundle->bindings[j].slot_id)
                return solaris_error_set(error, SOLARIS_EINVAL, 0,
                                         "multiple logical listeners resolve to one physical socket");
    return SOLARIS_OK;
}
/* A wildcard socket also receives queries sent to a concrete local interface.
 * Only consult the OS during prepare, and only if a client upstream shares
 * the actual port. Offline compilation can check literal addresses alone. */
static solaris_status_t validate_dns_bind(const solaris_config_dns_t *dns, const solaris_address_t *bound)
{
    if (solaris_config_dns_self_upstream(dns, bound))
        return SOLARIS_EINVAL;
    static const uint8_t zero[16] = {0};
    if (memcmp(bound->ip, zero, bound->family == SOLARIS_ADDRESS_IPV4 ? 4 : 16))
        return SOLARIS_OK;
    const size_t role = SOLARIS_DNS_CLIENT_QUERY - 1;
    size_t candidate = 0;
    while (candidate < dns->upstream_count[role] && dns->upstreams[role][candidate].address.port != bound->port)
        ++candidate;
    if (candidate == dns->upstream_count[role])
        return SOLARIS_OK;
    uv_interface_address_t *interfaces = NULL;
    int count = 0;
    int rc = uv_interface_addresses(&interfaces, &count);
    if (rc < 0)
        return rc == UV_ENOMEM ? SOLARIS_ENOMEM : SOLARIS_EIO;
    solaris_status_t status = SOLARIS_OK;
    for (int i = 0; i < count; ++i) {
        solaris_address_t local;
        if (solaris_address_from_sockaddr((const struct sockaddr *)&interfaces[i].address, &local) != SOLARIS_OK ||
            local.family != bound->family)
            continue;
        local.port = bound->port;
        if (solaris_config_dns_self_upstream(dns, &local)) {
            status = SOLARIS_EINVAL;
            break;
        }
    }
    uv_free_interface_addresses(interfaces, count);
    return status;
}
static solaris_status_t bind_dns_listener(solaris_config_owner_t *owner, solaris_config_binding_t *binding,
                                          const solaris_address_t *bound)
{
    solaris_config_bundle_t *bundle = owner->bundle;
    const solaris_config_t *image = solaris_config_module_set_image(bundle->set);
    solaris_status_t status = validate_dns_bind(solaris_config_dns(image), bound);
    if (status != SOLARIS_OK)
        return solaris_error_set(&owner->error, status, 0,
                                 status == SOLARIS_EINVAL ? "DNS client query upstream resolves to its own listener"
                                                          : "failed to validate local DNS listener addresses");
    status = solaris_dns_listener_create(&owner->scope, bundle->dns_binding, &bundle->dns_lookup_view,
                                         dns_listener_closed, binding, &binding->dns_listener);
    if (status != SOLARIS_OK)
        solaris_error_set(&owner->error, status, 0, "DNS listener preparation failed");
    return status;
}
static solaris_status_t bind_proxy_inbound(solaris_config_owner_t *owner, solaris_config_binding_t *binding,
                                           const solaris_address_t *bound)
{
#if SOLARIS_HAS_PROXY_INBOUND
    solaris_proxy_inbound_options_t inbound;
    solaris_proxy_inbound_options_init(&inbound);
    inbound.owner = owner->owner;
    inbound.parent_scope = &owner->scope;
    inbound.protocol = binding->definition->protocol;
    inbound.listen = *bound;
    inbound.inbound_id = binding->definition->id;
    inbound.udp = binding->definition->udp;
    inbound.context = binding;
    inbound.retain = binding_retain;
    inbound.release = binding_release;
    inbound.authenticate = binding->definition->auth_count ? authenticate : NULL;
    inbound.route = solaris_config_route;
    inbound.tracker = owner->bundle->manager->tracker;
    inbound.on_close = inbound_closed;
    solaris_status_t status = solaris_proxy_inbound_detached_create(&inbound, &binding->inbound);
    if (status != SOLARIS_OK)
        solaris_error_set(&owner->error, status, 0, "detached inbound preparation failed");
    return status;
#else
    (void)owner;
    (void)binding;
    (void)bound;
    return SOLARIS_ENOTSUP;
#endif
}
solaris_status_t solaris_config_owner_bind_listeners(solaris_config_owner_t *owner)
{
    solaris_config_bundle_t *bundle = owner->bundle;
    for (size_t i = 0; i < bundle->binding_count; ++i) {
        solaris_config_binding_t *binding = &bundle->bindings[i];
        if (binding->owner_index != owner->index)
            continue;
        solaris_address_t bound;
        solaris_status_t status = solaris_config_slot_acquire(bundle->manager->slots, owner->owner, &owner->scope,
                                                              &binding->key, &binding->slot, &bound);
        if (status != SOLARIS_OK)
            return solaris_error_set(&owner->error, status, 0,
                                     status == SOLARIS_ENOTSUP ? "overlapping listener binding requires stop/start"
                                                               : "listener binding failed");
        binding->slot_id = solaris_config_slot_id(binding->slot);
        bundle->infos[i].port = bound.port;
        (void)address_text(&bound, bundle->infos[i].address);
        status = binding->definition->protocol == SOLARIS_LISTENER_DNS ? bind_dns_listener(owner, binding, &bound)
                                                                       : bind_proxy_inbound(owner, binding, &bound);
        if (status != SOLARIS_OK)
            return status;
    }
    return SOLARIS_OK;
}
void solaris_config_owner_detach_listeners(solaris_config_owner_t *owner, int force)
{
    solaris_config_bundle_t *bundle = owner->bundle;
    for (size_t i = 0; i < bundle->binding_count; ++i) {
        solaris_config_binding_t *binding = &bundle->bindings[i];
        if (binding->owner_index != owner->index)
            continue;
        if (binding->slot) {
            solaris_config_slot_t *slot = binding->slot;
            binding->slot = NULL;
            solaris_config_slot_release(slot, owner->scope.cancelled ? NULL : &owner->scope);
        }
        if (binding->dns_listener) {
            if (force)
                solaris_dns_listener_close(binding->dns_listener);
            else
                solaris_dns_listener_retire(binding->dns_listener);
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
/* A prepared socket can receive before publication or after retirement.
 * Resolve its identity through the active publication on every admission. */
static solaris_status_t capture_slot(solaris_config_manager_t *manager, solaris_config_slot_t *slot,
                                     solaris_executor_t *owner, solaris_config_admission_t **out)
{
    solaris_status_t rc = solaris_config_capture_current(manager, 0, out);
    if (rc != SOLARIS_OK)
        return rc;
    solaris_config_bundle_t *bundle = (*out)->bundle;
    uint64_t id = solaris_config_slot_id(slot);
    for (size_t i = 0; i < bundle->binding_count; ++i) {
        solaris_config_binding_t *binding = &bundle->bindings[i];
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
void solaris_config_slot_packet(void *context, solaris_config_slot_t *slot, solaris_executor_t *owner,
                                const solaris_address_t *peer, const solaris_buffer_t *packet)
{
    solaris_config_admission_t *admission;
    if (capture_slot(context, slot, owner, &admission) != SOLARIS_OK)
        return;
    if (admission->binding->dns_listener) {
        solaris_config_slot_retain(slot);
        admission->udp_reply_slot = slot;
        const solaris_dns_listener_sender_t sender = {slot, send_reply};
        const solaris_dns_listener_lease_t lease = {admission, solaris_config_admission_retain_hook,
                                                    solaris_config_admission_release_hook};
        (void)solaris_dns_listener_packet(admission->binding->dns_listener, &sender, peer, packet, &lease);
    }
    solaris_config_admission_release(admission);
}
solaris_status_t solaris_config_slot_accept(void *context, solaris_config_slot_t *slot, solaris_executor_t *owner,
                                            const solaris_address_t *peer, const solaris_address_t *local,
                                            solaris_stream_t *stream, solaris_stream_callbacks_t *callbacks,
                                            void **stream_context)
{
    solaris_config_admission_t *admission;
    solaris_status_t rc = capture_slot(context, slot, owner, &admission);
    if (rc != SOLARIS_OK)
        return rc;
    solaris_config_binding_t *binding = admission->binding;
    if (binding->dns_listener) {
        const solaris_dns_listener_lease_t lease = {admission, solaris_config_admission_retain_hook,
                                                    solaris_config_admission_release_hook};
        rc = solaris_dns_listener_accept(binding->dns_listener, stream, callbacks, stream_context, &lease);
        solaris_config_admission_release(admission);
        return rc;
    }
#if SOLARIS_HAS_PROXY_INBOUND
    solaris_proxy_context_t capture = {.context = admission,
                                       .retain = solaris_config_admission_retain_hook,
                                       .release = solaris_config_admission_release_hook,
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
