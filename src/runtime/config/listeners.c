#include "runtime/config/manager_internal.h"
#include "api/common/error.h"
#include <stdio.h>
#include <string.h>

static unsigned transports(const solaris_config_listener_t *listener)
{
    return listener->info.transports ? listener->info.transports : listener->module->transports;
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
    (void)snprintf(out->type, sizeof(out->type), "%s", source->module->name);
    if (source->module->address) {
        solaris_status_t rc = address_text(&source->listen, out->address);
        if (rc != SOLARIS_OK)
            return rc;
    }
    memcpy(out->configured_address, out->address, sizeof(out->address));
    memcpy(out->requested_address, out->address, sizeof(out->address));
    out->port = out->configured_port = out->requested_port = source->listen.port;
    out->udp_enabled = source->info.udp_relay || (transports(source) & SOLARIS_INBOUND_DATAGRAM);
    out->authentication_required = source->info.auth != NULL;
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
static int auth_equal(const solaris_inbound_auth_t *a, const solaris_inbound_auth_t *b)
{
    if (!a || !b)
        return a == b;
    if (a->count != b->count)
        return 0;
    for (size_t i = 0; i < a->count; ++i) {
        size_t j = 0;
        for (; j < b->count; ++j)
            if (!strcmp(a->users[i].username, b->users[j].username) &&
                !strcmp(a->users[i].password, b->users[j].password))
                break;
        if (j == b->count)
            return 0;
    }
    return 1;
}
static solaris_status_t authenticate(void *context, const uint8_t *username, size_t user_length,
                                     const uint8_t *password, size_t password_length)
{
    const solaris_config_binding_t *binding = context;
    const solaris_inbound_auth_t *profile = binding->definition->info.auth;
    for (size_t i = 0; i < profile->count; ++i) {
        const solaris_inbound_user_t *auth = &profile->users[i];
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
        if (j == listener_count || !listeners[j].module->transports)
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
            if (old->definition->id == binding->definition->id &&
                auth_equal(old->definition->info.auth, binding->definition->info.auth)) {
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
        binding->definition = &listeners[i];
        binding->key.address = listeners[i].listen;
        binding->key.transports = transports(&listeners[i]);
        binding->key.profile = listeners[i].info.socket_profile;
        (void)solaris_config_get_listener(request->image, i, &bundle->infos[i]);
        apply_binding_override(binding, &bundle->infos[i], request);
        for (size_t j = 0; j < i; ++j)
            if (binding->key.transports && bundle->bindings[j].key.transports && binding->key.address.port &&
                solaris_address_equal(&binding->key.address, &bundle->bindings[j].key.address))
                return solaris_error_set(&request->error, SOLARIS_EINVAL, 0, "duplicate effective listener endpoint");
        solaris_executor_t *owner = bundle->owners[listeners[i].id % bundle->owner_count].owner;
        if (binding->key.transports)
            owner = solaris_config_slot_owner(manager->slots, &binding->key, owner);
        if (!owner)
            return SOLARIS_EINVAL;
        binding->owner_index = solaris_executor_id(owner);
        bundle->infos[i].worker_id = binding->owner_index;
        if (binding->owner_index >= bundle->owner_count || bundle->owners[binding->owner_index].owner != owner)
            return SOLARIS_EINVAL;
        solaris_status_t rc = assign_auth_revision(manager, binding, previous);
        if (rc == SOLARIS_OK && !binding->key.transports)
            rc = solaris_config_source_plan(binding, request, previous, owner, bundle->revision,
                                            &bundle->infos[i].source_generation);
        if (rc != SOLARIS_OK)
            return rc;
        if (binding->source_rebuild) {
            bundle->infos[i].source_interrupted = 1;
            bundle->source_rebuild_count++;
        }
    }
    return SOLARIS_OK;
}
solaris_status_t solaris_config_validate_unique_slots(const solaris_config_bundle_t *bundle, solaris_error_t *error)
{
    for (size_t i = 0; i < bundle->binding_count; ++i)
        for (size_t j = 0; j < i; ++j)
            if (bundle->bindings[i].slot_id && bundle->bindings[i].slot_id == bundle->bindings[j].slot_id)
                return solaris_error_set(error, SOLARIS_EINVAL, 0,
                                         "multiple logical listeners resolve to one physical socket");
    return SOLARIS_OK;
}
solaris_status_t solaris_config_owner_bind_listeners(solaris_config_owner_t *owner)
{
    solaris_config_bundle_t *bundle = owner->bundle;
    for (size_t i = 0; i < bundle->binding_count; ++i) {
        solaris_config_binding_t *binding = &bundle->bindings[i];
        if (binding->owner_index != owner->index)
            continue;
        solaris_address_t bound = {0};
        if (binding->key.transports) {
            solaris_status_t rc = solaris_config_slot_acquire(bundle->manager->slots, owner->owner, &owner->scope,
                                                              &binding->key, &binding->slot, &bound);
            if (rc != SOLARIS_OK)
                return solaris_error_set(&owner->error, rc, 0,
                                         rc == SOLARIS_ENOTSUP ? "overlapping listener binding requires stop/start"
                                                              : "listener binding failed");
            binding->slot_id = solaris_config_slot_id(binding->slot);
            bundle->infos[i].port = bound.port;
            (void)address_text(&bound, bundle->infos[i].address);
        }
        if (binding->source) {
            if (!binding->source_rebuild) {
                solaris_status_t rc = solaris_config_source_start(binding, &owner->scope, &owner->error);
                if (rc != SOLARIS_OK) return rc;
            }
            continue;
        }
        const solaris_config_listener_t *definition = binding->definition;
        const solaris_inbound_services_t services = {
            .owner = owner->owner, .scope = &owner->scope, .bound = bound, .id = definition->id,
            .tracker = bundle->manager->tracker, .traffic = bundle->manager->traffic,
            .context = binding, .authenticate = definition->info.auth ? authenticate : NULL,
            .route = solaris_config_route
        };
        solaris_error_t *error = &owner->error;
        solaris_status_t rc = definition->module->create(definition->config, &services, &binding->instance, error);
        if (rc != SOLARIS_OK) {
            if (error->code == SOLARIS_OK)
                solaris_error_set(error, rc, 0, "inbound preparation failed");
            return rc;
        }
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
        solaris_config_source_detach(binding, &owner->scope);
        if (binding->slot) {
            solaris_config_slot_t *slot = binding->slot;
            binding->slot = NULL;
            solaris_config_slot_release(slot, owner->scope.cancelled ? NULL : &owner->scope);
        }
        solaris_inbound_instance_t *instance = &binding->instance;
        if (instance->state) {
            if (force)
                instance->ops->close(instance->state);
            else
                instance->ops->retire(instance->state);
        }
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
static solaris_status_t send_reply(void *context, const solaris_address_t *local, const solaris_address_t *peer,
                                   const solaris_slice_t *slice, solaris_io_done_fn done, void *user)
{
    (void)local;
    return solaris_config_slot_send(context, peer, slice, done, user);
}
solaris_inbound_admission_t solaris_config_admission_view(solaris_config_admission_t *admission)
{
    return (solaris_inbound_admission_t){.context = admission,
        .retain = solaris_config_admission_retain_hook, .release = solaris_config_admission_release_hook,
        .config_revision = admission->bundle->revision, .selection_revision = admission->control->revision,
        .dns_binding = admission->bundle->dns_binding, .dns_view = &admission->bundle->dns_lookup_view};
}
void solaris_config_slot_packet(void *context, solaris_config_slot_t *slot, solaris_executor_t *owner,
                                const solaris_address_t *peer, const solaris_address_t *local,
                                const solaris_buffer_t *packet)
{
    solaris_config_admission_t *admission;
    if (capture_slot(context, slot, owner, &admission) != SOLARIS_OK)
        return;
    solaris_inbound_instance_t *instance = &admission->binding->instance;
    if (instance->state && instance->ops->packet) {
        solaris_inbound_sender_t sender = {0};
        if (local) sender.local = *local;
        else {
            solaris_config_slot_retain(slot);
            admission->udp_reply_slot = slot;
            sender.context = slot;
            sender.send = send_reply;
        }
        const solaris_inbound_admission_t capture = solaris_config_admission_view(admission);
        (void)instance->ops->packet(instance->state, &sender, peer, packet, &capture);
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
    admission->recapture_udp = 1;
    solaris_inbound_instance_t *instance = &admission->binding->instance;
    const solaris_inbound_admission_t capture = solaris_config_admission_view(admission);
    rc = instance->state && instance->ops->accept
             ? instance->ops->accept(instance->state, peer, local, stream, callbacks, stream_context, &capture)
             : SOLARIS_ECLOSED;
    solaris_config_admission_release(admission);
    return rc;
}
