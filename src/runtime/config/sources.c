#if defined(__APPLE__) && !defined(_DARWIN_C_SOURCE)
#define _DARWIN_C_SOURCE 1
#endif
#include "runtime/config/manager_internal.h"
#include "api/common/error.h"
#include <assert.h>
#include <string.h>
#ifndef _WIN32
#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>
#endif

struct solaris_config_source {
    atomic_size_t references;
    solaris_config_manager_t *manager;
    solaris_executor_t *owner;
    solaris_config_t *image;
    const solaris_config_listener_t *definition;
    solaris_config_source_input_t input;
    uint64_t generation;
    solaris_scope_t scope;
    solaris_scope_t *fence;
    void (*drained)(void *context);
    void *drain_context;
    solaris_inbound_instance_t instance;
    size_t users;
    int initialized;
    atomic_int failure; /* Set once by the owner when the instance failed on its own. */
};

static void dispose_input(solaris_config_source_input_t *input)
{
#ifndef _WIN32
    if (input->attachment.kind == SOLARIS_PACKET_SOURCE_FD) close(input->attachment.fd);
#endif
    if (input->attachment.release) input->attachment.release(input->attachment.context);
    memset(input, 0, sizeof(*input));
}

static solaris_status_t copy_input(const solaris_config_packet_source_t *input, solaris_config_source_input_t *out)
{
    if (input->kind == SOLARIS_PACKET_SOURCE_IO) {
        if (!input->emit || input->framing != SOLARIS_PACKET_FRAMING_IP ||
            ((input->retain == NULL) != (input->release == NULL))) return SOLARIS_EINVAL;
        out->attachment = *input;
        out->attachment.fd = -1;
        if (input->retain) input->retain(input->context);
        return SOLARIS_OK;
    }
    if (input->kind != SOLARIS_PACKET_SOURCE_FD || input->fd < 0 || input->emit || input->context ||
        input->retain || input->release || input->framing > SOLARIS_PACKET_FRAMING_DARWIN)
        return SOLARIS_EINVAL;
#ifdef _WIN32
    (void)out;
    return SOLARIS_ENOTSUP;
#else
    int fd = fcntl(input->fd, F_DUPFD_CLOEXEC, 0);
    if (fd < 0) return SOLARIS_EIO;
    struct stat st;
    int flags = fcntl(fd, F_GETFL);
    if (flags < 0 || !(flags & O_NONBLOCK) || fstat(fd, &st) != 0 ||
        (!S_ISCHR(st.st_mode) && !S_ISSOCK(st.st_mode))) {
        close(fd);
        return SOLARIS_EINVAL;
    }
    out->attachment = *input;
    out->attachment.fd = fd;
    out->host_fd = input->fd;
    return SOLARIS_OK;
#endif
}

solaris_status_t solaris_config_copy_sources(solaris_config_request_t *request,
    const solaris_config_listener_t *listeners, size_t count, const solaris_config_prepare_options_t *options)
{
    if (!request->source_count) return SOLARIS_OK;
    request->source_inputs = solaris_memory_allocate(request->manager->budget,
        request->source_count * sizeof(*request->source_inputs));
    if (!request->source_inputs) return SOLARIS_ENOMEM;
    memset(request->source_inputs, 0, request->source_count * sizeof(*request->source_inputs));
    for (size_t i = 0; i < request->source_count; ++i) {
        const solaris_config_packet_source_t *input = &options->packet_sources[i];
        size_t index = 0;
        while (index < count && listeners[index].id != input->listener_id) ++index;
        if (index == count || listeners[index].module->transports) return SOLARIS_EINVAL;
        for (size_t j = 0; j < i; ++j) {
            const solaris_config_packet_source_t *prior = &options->packet_sources[j];
            if (input->listener_id == prior->listener_id || (input->kind == SOLARIS_PACKET_SOURCE_FD &&
                prior->kind == input->kind && prior->fd == input->fd)) return SOLARIS_EINVAL;
        }
        solaris_status_t rc = copy_input(input, &request->source_inputs[i]);
        if (rc != SOLARIS_OK) return rc;
    }
    return SOLARIS_OK;
}

void solaris_config_dispose_sources(solaris_config_request_t *request)
{
    if (!request->source_inputs) return;
    for (size_t i = 0; i < request->source_count; ++i) dispose_input(&request->source_inputs[i]);
    solaris_memory_free(request->source_inputs);
}

static int equal_input(const solaris_config_source_input_t *a, const solaris_config_source_input_t *b)
{
    const solaris_config_packet_source_t *x = &a->attachment, *y = &b->attachment;
    return x->kind == y->kind && x->framing == y->framing && x->interface_index == y->interface_index &&
        x->device_revision == y->device_revision && (x->kind == SOLARIS_PACKET_SOURCE_FD ? a->host_fd == b->host_fd :
        x->context == y->context && x->emit == y->emit && x->retain == y->retain && x->release == y->release);
}

static void source_retain(solaris_config_source_t *source)
{
    atomic_fetch_add_explicit(&source->references, 1, memory_order_relaxed);
}

void solaris_config_source_release(solaris_config_source_t *source)
{
    if (!source || atomic_fetch_sub_explicit(&source->references, 1, memory_order_acq_rel) != 1) return;
    assert(!source->instance.state && !source->initialized);
    dispose_input(&source->input);
    solaris_config_release(source->image);
    solaris_memory_free(source);
}

solaris_status_t solaris_config_source_plan(solaris_config_binding_t *binding, solaris_config_request_t *request,
    const solaris_config_bundle_t *previous, solaris_executor_t *owner, uint64_t generation, uint64_t *effective)
{
    const solaris_config_listener_t *definition = binding->definition;
    solaris_config_source_input_t *input = NULL;
    for (size_t i = 0; i < request->source_count; ++i)
        if (request->source_inputs[i].attachment.listener_id == definition->id) {
            input = &request->source_inputs[i];
            break;
        }
    if (!input) return solaris_error_set(&request->error, SOLARIS_EINVAL, 0, "packet-source listener has no host device");
    if (previous)
        for (size_t i = 0; i < previous->binding_count; ++i) {
            solaris_config_source_t *old = previous->bindings[i].source;
            if (!old) continue;
            if (old->definition->id != definition->id) {
                if (old->input.attachment.kind == SOLARIS_PACKET_SOURCE_FD &&
                    input->attachment.kind == SOLARIS_PACKET_SOURCE_FD && old->input.host_fd == input->host_fd &&
                    old->input.attachment.device_revision == input->attachment.device_revision)
                    return solaris_error_set(&request->error, SOLARIS_EBUSY, 0,
                                             "packet fd already belongs to a different active listener");
                continue;
            }
            assert(old->owner == owner);
            if (old->definition->module == definition->module && equal_input(&old->input, input) &&
                definition->info.source_equal && definition->info.source_equal(old->definition->config, definition->config)) {
                source_retain(old);
                binding->source = old;
                binding->source_reused = 1;
                *effective = old->generation;
                return SOLARIS_OK;
            }
            binding->source_rebuild = 1;
        }
    solaris_config_source_t *source = solaris_memory_allocate(request->manager->budget, sizeof(*source));
    if (!source) return SOLARIS_ENOMEM;
    memset(source, 0, sizeof(*source));
    atomic_init(&source->references, 1);
    atomic_init(&source->failure, SOLARIS_OK);
    source->image = request->image;
    solaris_config_retain(source->image);
    source->manager = request->manager;
    source->definition = definition;
    source->owner = owner;
    source->input = *input;
    memset(input, 0, sizeof(*input));
    source->generation = generation;
    binding->source = source;
    *effective = generation;
    return SOLARIS_OK;
}

solaris_status_t solaris_config_source_failure(solaris_config_source_t *source)
{
    return source ? (solaris_status_t)atomic_load(&source->failure) : SOLARIS_OK;
}

static solaris_config_binding_t *find_binding(solaris_config_bundle_t *bundle, uint64_t listener_id)
{
    if (bundle)
        for (size_t i = 0; i < bundle->binding_count; ++i)
            if (bundle->bindings[i].definition->id == listener_id) return &bundle->bindings[i];
    return NULL;
}

static int active(void *context)
{
    solaris_config_source_t *source = context;
    solaris_snapshot_ref_t snapshot;
    if (solaris_publication_acquire(source->manager->publication, &snapshot) != SOLARIS_OK) return 0;
    solaris_config_binding_t *binding = find_binding(snapshot.context, source->definition->id);
    int current = binding && binding->source == source;
    solaris_snapshot_ref_release(&snapshot);
    return current;
}

static solaris_status_t capture(void *context, solaris_inbound_admission_t *out)
{
    solaris_config_source_t *source = context;
    solaris_config_admission_t *admission = NULL;
    solaris_status_t rc = solaris_config_capture_current(source->manager, 0, &admission);
    if (rc != SOLARIS_OK) return rc;
    solaris_config_binding_t *binding = find_binding(admission->bundle, source->definition->id);
    if (!binding || binding->source != source) {
        solaris_config_admission_release(admission);
        return SOLARIS_ECLOSED;
    }
    admission->binding = binding;
    *out = solaris_config_admission_view(admission);
    return SOLARIS_OK;
}

/* The instance closed. Unless the config layer asked for it (scope cancelled),
 * the device failed: mark the active binding that still uses this source. */
static void source_closed(void *context, solaris_status_t status)
{
    solaris_config_source_t *source = context;
    solaris_snapshot_ref_t active;
    if (source->scope.cancelled || status == SOLARIS_ECANCELLED)
        return;
    if (status == SOLARIS_OK)
        status = SOLARIS_EIO;
    /* Before the lookup: a commit racing this failure reads it at activation. */
    atomic_store(&source->failure, (int)status);
    if (solaris_publication_acquire(source->manager->publication, &active) != SOLARIS_OK)
        return;
    solaris_config_binding_t *binding = find_binding(active.context, source->definition->id);
    if (binding && binding->source == source)
        solaris_config_binding_failed(source->manager, binding, status);
    solaris_snapshot_ref_release(&active);
}

static void source_cancel(void *context)
{
    solaris_config_source_t *source = context;
    if (source->instance.state) source->instance.ops->close(source->instance.state);
}

static void source_done(void *context)
{
    solaris_config_source_t *source = context;
    assert(!source->instance.state);
    if (source->fence) solaris_scope_release(source->fence);
    source->fence = NULL;
    source->initialized = 0;
    void (*drained)(void *) = source->drained;
    void *drain_context = source->drain_context;
    source->drained = NULL;
    source->drain_context = NULL;
    solaris_config_source_release(source);
    if (drained) drained(drain_context);
}

static void source_stop(solaris_config_source_t *source, void (*drained)(void *), void *context)
{
    if (!source->initialized) { drained(context); return; }
    assert(!source->drained);
    source->drained = drained;
    source->drain_context = context;
    solaris_scope_cancel(&source->scope);
}

static solaris_status_t source_open(solaris_config_source_t *source, solaris_scope_t *parent, solaris_error_t *error)
{
    assert(source && parent->owner == source->owner);
    if (parent->cancelled || !solaris_executor_accepting(source->owner)) return SOLARIS_ECANCELLED;
    if (!source->initialized) {
        solaris_status_t rc = solaris_scope_init(&source->scope, source->owner, source_cancel, source_done, source);
        if (rc != SOLARIS_OK) return rc;
        source_retain(source);
        source->initialized = 1;
        solaris_executor_t *workers[SOLARIS_MAX_IO_WORKERS];
        uint32_t worker_count = solaris_runtime_worker_count(source->manager->engine);
        for (uint32_t i = 0; i < worker_count; ++i)
            workers[i] = solaris_runtime_executor(source->manager->engine, i);
        const solaris_inbound_services_t services = {
            .owner = source->owner, .scope = &source->scope, .id = source->definition->id,
            .tracker = source->manager->tracker, .traffic = source->manager->traffic, .context = source,
            .route = solaris_config_route, .attachment = &source->input.attachment,
            .workers = workers, .worker_count = worker_count,
            .source_generation = source->generation, .active = active, .capture = capture,
            .closed = source_closed
        };
        rc = source->definition->module->create(source->definition->config, &services, &source->instance, error);
        if (rc != SOLARIS_OK) {
            source->fence = parent;
            solaris_scope_retain(parent);
            solaris_scope_cancel(&source->scope);
            return rc;
        }
    } else if (source->scope.cancelled || !source->instance.state) return SOLARIS_EAGAIN;
    return SOLARIS_OK;
}

solaris_status_t solaris_config_source_start(solaris_config_binding_t *binding, solaris_scope_t *parent,
    solaris_error_t *error)
{
    assert(!binding->source_using);
    if (binding->source_reused && (!binding->source->initialized || !binding->source->instance.state))
        return solaris_error_set(error, SOLARIS_EAGAIN, 0, "previous packet device closed; replace it or stop/start");
    solaris_status_t rc = source_open(binding->source, parent, error);
    if (rc == SOLARIS_OK) {
        binding->source->users++;
        binding->source_using = 1;
    }
    return rc;
}

void solaris_config_source_detach(solaris_config_binding_t *binding, solaris_scope_t *parent)
{
    if (!binding->source_using) return;
    solaris_config_source_t *source = binding->source;
    assert(source->users);
    binding->source_using = 0;
    if (--source->users == 0 && source->initialized && !source->scope.cancelled) {
        if (!parent->cancelled) {
            source->fence = parent;
            solaris_scope_retain(parent);
        }
        solaris_scope_cancel(&source->scope);
    }
}

static void switch_ack(solaris_config_request_t *request, solaris_status_t status)
{
    request->switch_status = status;
    solaris_status_t rc = solaris_runtime_control_post(request->manager->engine, &request->switch_done);
    assert(rc == SOLARIS_OK);
    (void)rc;
}

static void switch_after_drain(void *context)
{
    solaris_config_request_t *request = context;
    solaris_config_binding_t *binding = &request->bundle->bindings[request->switch_index];
    solaris_config_bundle_t *base = request->base.context;
    solaris_config_binding_t *old = find_binding(base, binding->definition->id);
    assert(old && old->source && old->owner_index == binding->owner_index);
    solaris_status_t status;
    if (request->switch_revert)
        status = source_open(old->source, &base->owners[old->owner_index].scope, &request->switch_error);
    else if (solaris_runtime_operation_cancelled(request->operation)) status = SOLARIS_ECANCELLED;
    else status = solaris_config_source_start(binding, &request->bundle->owners[binding->owner_index].scope,
                                              &request->switch_error);
    switch_ack(request, status);
}

void solaris_config_source_switch_owner(void *context)
{
    solaris_config_request_t *request = context;
    solaris_config_binding_t *binding = &request->bundle->bindings[request->switch_index];
    solaris_config_binding_t *old = find_binding(request->base.context, binding->definition->id);
    assert(old && old->source && old->owner_index == binding->owner_index);
    if (!request->switch_revert && solaris_runtime_operation_cancelled(request->operation)) {
        switch_ack(request, SOLARIS_ECANCELLED);
        return;
    }
    /* Keep the logical bundle references. We may need to reactivate the old
     * source from its retained config and host attachment on rollback. */
    request->switch_touched = 1;
    source_stop(request->switch_revert ? binding->source : old->source, switch_after_drain, request);
}

typedef struct input_task {
    solaris_config_source_t *source;
    const solaris_packet_view_t *packets;
    size_t count, accepted;
    solaris_status_t status;
    int done;
    uv_mutex_t mutex;
    uv_cond_t condition;
} input_task_t;

static solaris_status_t input(input_task_t *task)
{
    solaris_config_source_t *source = task->source;
    if (!active(source)) return SOLARIS_EAGAIN;
    solaris_inbound_instance_t *instance = &source->instance;
    if (!instance->state) return SOLARIS_ECLOSED;
    if (!instance->ops->input) return SOLARIS_ENOTSUP;
    for (; task->accepted < task->count; ++task->accepted) {
        const solaris_packet_view_t *packet = &task->packets[task->accepted];
        if (!packet->data || !packet->length) return SOLARIS_EINVAL;
        if (packet->length > UINT16_MAX) return SOLARIS_EMSGSIZE;
        /* The source stays on this owner throughout the admission; its input
         * still checks publication, reentrancy and backpressure per packet. */
        solaris_status_t rc = instance->ops->input(instance->state, packet->data, packet->length);
        if (rc != SOLARIS_OK) return rc;
    }
    return SOLARIS_OK;
}

static void posted_input(void *context, solaris_status_t status)
{
    input_task_t *task = context;
    const solaris_status_t result = status == SOLARIS_OK ? input(task) : status;
    uv_mutex_lock(&task->mutex);
    task->status = result;
    task->done = 1;
    uv_cond_signal(&task->condition);
    uv_mutex_unlock(&task->mutex);
}

solaris_status_t solaris_engine_input_packets(solaris_engine_t *engine, uint64_t listener_id, uint64_t generation,
    const solaris_packet_view_t *packets, size_t count, size_t *accepted)
{
    if (!accepted) return SOLARIS_EINVAL;
    *accepted = 0;
    if (!engine || !listener_id || !generation || !packets || !count || count > SOLARIS_PACKET_INPUT_MAX)
        return SOLARIS_EINVAL;
    if (solaris_runtime_control_loop(engine)) return SOLARIS_EDEADLOCK;
    solaris_config_manager_t *manager = solaris_config_manager_find(engine);
    if (!manager) return SOLARIS_ECLOSED;
    solaris_snapshot_ref_t snapshot;
    solaris_status_t rc = solaris_publication_acquire(manager->publication, &snapshot);
    if (rc != SOLARIS_OK) return rc;
    solaris_config_binding_t *binding = find_binding(snapshot.context, listener_id);
    solaris_config_source_t *source = binding ? binding->source : NULL;
    if (!snapshot.context) rc = SOLARIS_ECLOSED;
    else if (!source) rc = SOLARIS_EINVAL;
    else if (source->generation != generation) rc = SOLARIS_EAGAIN;
    else if (source->input.attachment.kind != SOLARIS_PACKET_SOURCE_IO) rc = SOLARIS_ENOTSUP;
    else {
        input_task_t task = {.source = source, .packets = packets, .count = count};
        if (solaris_executor_is_owner(source->owner)) rc = input(&task);
        else if (solaris_executor_current()) rc = SOLARIS_EBUSY;
        else if (uv_mutex_init(&task.mutex) != 0) rc = SOLARIS_EIO;
        else if (uv_cond_init(&task.condition) != 0) {
            uv_mutex_destroy(&task.mutex);
            rc = SOLARIS_EIO;
        } else {
            /* Mutex and condition, as elsewhere in the runtime: the owner's
             * write of status is ordered before this read on every platform
             * and sanitizer (libuv's Darwin semaphores are invisible to TSan). */
            rc = solaris_executor_post(source->owner, posted_input, &task);
            if (rc == SOLARIS_OK) {
                uv_mutex_lock(&task.mutex);
                while (!task.done)
                    uv_cond_wait(&task.condition, &task.mutex);
                rc = task.status;
                uv_mutex_unlock(&task.mutex);
            }
            uv_cond_destroy(&task.condition);
            uv_mutex_destroy(&task.mutex);
        }
        *accepted = task.accepted;
    }
    solaris_snapshot_ref_release(&snapshot);
    return rc;
}
