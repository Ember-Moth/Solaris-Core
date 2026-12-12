#include "contracts/io/carrier.h"
#include <string.h>

solaris_status_t solaris_carrier_open(const solaris_stream_factory_t *factory,
    solaris_executor_t *owner, const solaris_dialer_options_t *options,
    const solaris_address_t *peer, const solaris_stream_callbacks_t *callbacks,
    void *context, solaris_stream_t **out)
{
    if (out == NULL) return SOLARIS_EINVAL;
    *out = NULL;
    if (owner == NULL || peer == NULL || callbacks == NULL ||
        callbacks->on_open == NULL || callbacks->on_data == NULL || callbacks->on_close == NULL)
        return SOLARIS_EINVAL;
    if (!solaris_executor_is_owner(owner)) return SOLARIS_ETHREAD;
    if (factory == NULL || factory->open == NULL)
        return solaris_dialer_open_stream(owner, options, peer, callbacks, context, out);
    return factory->open(factory->context, owner, options, peer, callbacks, context, out);
}

solaris_status_t solaris_datagram_carrier_open(const solaris_datagram_factory_t *factory,
    solaris_executor_t *owner, const solaris_dialer_options_t *options, uint32_t family,
    const solaris_datagram_callbacks_t *callbacks, void *context, solaris_datagram_t **out)
{
    if (out == NULL) return SOLARIS_EINVAL;
    *out = NULL;
    if (owner == NULL || callbacks == NULL ||
        callbacks->on_open == NULL || callbacks->on_packet == NULL || callbacks->on_close == NULL)
        return SOLARIS_EINVAL;
    if (!solaris_executor_is_owner(owner)) return SOLARIS_ETHREAD;
    if (factory == NULL || factory->open == NULL)
        return solaris_dialer_open_datagram(owner, options, family, callbacks, context, out);
    return factory->open(factory->context, owner, options, family, callbacks, context, out);
}

/* The fence forwards every callback and holds the caller's parent scope
 * until the channel's final on_close. */
typedef struct carrier_fence {
    union {
        solaris_stream_callbacks_t stream;
        solaris_datagram_callbacks_t datagram;
    } callbacks;
    void *context;
    solaris_scope_t *parent;
} carrier_fence_t;

static void fence_release(carrier_fence_t *fence)
{
    solaris_scope_t *parent = fence->parent;
    solaris_memory_free(fence);
    solaris_scope_release(parent);
}
static void stream_open(void *context, solaris_stream_t *stream, solaris_status_t status)
{ carrier_fence_t *f = context; f->callbacks.stream.on_open(f->context, stream, status); }
static void stream_data(void *context, solaris_stream_t *stream, const solaris_buffer_t *buffer)
{ carrier_fence_t *f = context; f->callbacks.stream.on_data(f->context, stream, buffer); }
static void stream_eof(void *context, solaris_stream_t *stream)
{ carrier_fence_t *f = context; if (f->callbacks.stream.on_eof) f->callbacks.stream.on_eof(f->context, stream); }
static void stream_writable(void *context, solaris_stream_t *stream)
{ carrier_fence_t *f = context; if (f->callbacks.stream.on_writable) f->callbacks.stream.on_writable(f->context, stream); }
static void stream_close(void *context, solaris_stream_t *stream, solaris_status_t status)
{ carrier_fence_t *f = context; f->callbacks.stream.on_close(f->context, stream, status); fence_release(f); }
static const solaris_stream_callbacks_t stream_fence = {stream_open, stream_data, stream_eof, stream_writable, stream_close};

static void datagram_open(void *context, solaris_datagram_t *datagram, solaris_status_t status)
{ carrier_fence_t *f = context; f->callbacks.datagram.on_open(f->context, datagram, status); }
static void datagram_packet(void *context, solaris_datagram_t *datagram, const solaris_address_t *source,
    const solaris_buffer_t *buffer)
{ carrier_fence_t *f = context; f->callbacks.datagram.on_packet(f->context, datagram, source, buffer); }
static void datagram_writable(void *context, solaris_datagram_t *datagram)
{ carrier_fence_t *f = context; if (f->callbacks.datagram.on_writable) f->callbacks.datagram.on_writable(f->context, datagram); }
static void datagram_close(void *context, solaris_datagram_t *datagram, solaris_status_t status)
{ carrier_fence_t *f = context; f->callbacks.datagram.on_close(f->context, datagram, status); fence_release(f); }
static const solaris_datagram_callbacks_t datagram_fence = {datagram_open, datagram_packet, datagram_writable, datagram_close};

static solaris_status_t fence_create(solaris_outbound_t *outbound, solaris_executor_t *owner,
    const solaris_dialer_options_t *options, carrier_fence_t **out)
{
    *out = NULL;
    if (outbound == NULL || owner == NULL || outbound->owner != owner) return SOLARIS_EINVAL;
    if (!solaris_executor_is_owner(owner)) return SOLARIS_ETHREAD;
    solaris_scope_t *parent = options != NULL ? options->parent_scope : NULL;
    if (parent == NULL) return SOLARIS_OK;
    if (parent->owner != owner) return SOLARIS_ETHREAD;
    if (parent->cancelled || parent->finishing) return SOLARIS_ECLOSED;
    carrier_fence_t *fence = solaris_memory_allocate(solaris_executor_budget(owner), sizeof(*fence));
    if (fence == NULL) return SOLARIS_ENOMEM;
    memset(fence, 0, sizeof(*fence));
    fence->parent = parent;
    solaris_scope_retain(parent);
    *out = fence;
    return SOLARIS_OK;
}
solaris_status_t solaris_outbound_stream_carrier(solaris_outbound_t *outbound, solaris_executor_t *owner,
    const solaris_dialer_options_t *options, const solaris_address_t *peer,
    const solaris_stream_callbacks_t *callbacks, void *context, solaris_stream_t **out)
{
    if (out == NULL) return SOLARIS_EINVAL;
    *out = NULL;
    if (peer == NULL || callbacks == NULL || callbacks->on_open == NULL || callbacks->on_data == NULL ||
        callbacks->on_close == NULL) return SOLARIS_EINVAL;
    carrier_fence_t *fence;
    solaris_status_t rc = fence_create(outbound, owner, options, &fence);
    if (rc != SOLARIS_OK || fence == NULL)
        return rc != SOLARIS_OK ? rc : solaris_outbound_open_stream(outbound, peer, callbacks, context, out);
    fence->callbacks.stream = *callbacks; fence->context = context;
    rc = solaris_outbound_open_stream(outbound, peer, &stream_fence, fence, out);
    if (rc != SOLARIS_OK) fence_release(fence);
    return rc;
}
solaris_status_t solaris_outbound_datagram_carrier(solaris_outbound_t *outbound, solaris_executor_t *owner,
    const solaris_dialer_options_t *options, uint32_t family,
    const solaris_datagram_callbacks_t *callbacks, void *context, solaris_datagram_t **out)
{
    if (out == NULL) return SOLARIS_EINVAL;
    *out = NULL;
    if (callbacks == NULL || callbacks->on_open == NULL || callbacks->on_packet == NULL || callbacks->on_close == NULL)
        return SOLARIS_EINVAL;
    carrier_fence_t *fence;
    solaris_status_t rc = fence_create(outbound, owner, options, &fence);
    if (rc != SOLARIS_OK || fence == NULL)
        return rc != SOLARIS_OK ? rc : solaris_outbound_open_datagram(outbound, family, callbacks, context, out);
    fence->callbacks.datagram = *callbacks; fence->context = context;
    rc = solaris_outbound_open_datagram(outbound, family, &datagram_fence, fence, out);
    if (rc != SOLARIS_OK) fence_release(fence);
    return rc;
}
