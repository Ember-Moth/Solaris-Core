#if defined(__APPLE__) && !defined(_DARWIN_C_SOURCE)
#define _DARWIN_C_SOURCE 1 /* IP_BOUND_IF / IPV6_BOUND_IF */
#endif
#include "transport/socket/internal.h"
#include "dns/system/resolver.h"
#include <assert.h>
#include <limits.h>
#include <string.h>
#if defined(__APPLE__)
#include <errno.h>
#include <netinet/in.h>
#include <sys/socket.h>
#endif

typedef struct solaris_tcp_write solaris_tcp_write_t;
typedef struct solaris_tcp_shutdown solaris_tcp_shutdown_t;

enum { TCP_WRITE_IOV = 64, TCP_WRITE_BYTES = 256 * 1024 };

typedef struct solaris_tcp {
    solaris_stream_t stream;
    solaris_scope_t scope;
    solaris_scope_t *parent;
    solaris_deferred_t opened, flush;
    solaris_dialer_options_t options;
    solaris_stream_callbacks_t callbacks;
    void *context;
    uv_tcp_t native;
    uv_connect_t connect;
    uv_write_t write;
    solaris_tcp_write_t *write_head, *write_tail;
    solaris_tcp_shutdown_t *shutdown;
    void *resolve;
    solaris_socket_token_t *preparation;
    solaris_address_t attempt;
    solaris_deadline_t *deadline;
    solaris_buffer_t *receive_buffer;
    solaris_address_t candidates[SOLARIS_RESOLVER_MAX_ADDRESSES];
    size_t candidate_count, next_candidate;
    uint64_t open_deadline_ns;
    uint16_t destination_port;
    solaris_io_snapshot_t stats;
    solaris_status_t open_status, close_status;
    int accepted, open_settled, initialized, native_closing, retrying;
    int connected, reading, read_desired, shutdown_requested, shutdown_done;
    int close_requested, writable_requested, write_active;
    int policy_retained;
} solaris_tcp_t;

struct solaris_tcp_write {
    solaris_tcp_write_t *next;
    solaris_slice_t slice;
    size_t sent;
    solaris_io_done_fn callback;
    void *context;
};

struct solaris_tcp_shutdown {
    uv_shutdown_t native;
    solaris_tcp_t *tcp;
    solaris_io_done_fn callback;
    void *context;
};

static solaris_status_t set_reading(void *state, int enabled);
static void close_with_status(solaris_tcp_t *tcp, solaris_status_t status);
static void schedule_open(solaris_tcp_t *tcp, solaris_status_t status);
static solaris_status_t start_attempt(solaris_tcp_t *tcp);

static void on_native_close(uv_handle_t *native)
{
    solaris_tcp_t *tcp = native->data;
    tcp->initialized = 0;
    tcp->native_closing = 0;
    if (tcp->retrying && !tcp->scope.cancelled) {
        tcp->retrying = 0;
        const solaris_status_t rc = start_attempt(tcp);
        if (rc != SOLARIS_OK) {
            schedule_open(tcp, rc);
            close_with_status(tcp, rc);
        }
    }
    solaris_scope_release(&tcp->scope);
}

static void on_cancel(void *context)
{
    solaris_tcp_t *tcp = context;
    if (!tcp->close_requested) {
        tcp->close_requested = 1;
        tcp->close_status = SOLARIS_ECANCELLED;
    }
    if (tcp->accepted && !tcp->open_settled) {
        schedule_open(tcp, tcp->close_status == SOLARIS_OK ? SOLARIS_ECANCELLED : tcp->close_status);
    }
    if (tcp->resolve != NULL) {
        if (tcp->options.lookup.cancel) tcp->options.lookup.cancel(tcp->options.lookup.context, tcp->resolve);
        else solaris_resolve_cancel(tcp->resolve);
    }
    if (tcp->preparation) (void)solaris_socket_preparation_cancel(tcp->preparation);
    if (tcp->deadline != NULL) solaris_deadline_cancel(tcp->deadline);
    if (tcp->initialized && !tcp->native_closing) {
        tcp->native_closing = 1;
        (void)uv_read_stop((uv_stream_t *)&tcp->native);
        uv_close((uv_handle_t *)&tcp->native, on_native_close);
    }
}

static void on_done(void *context)
{
    solaris_tcp_t *tcp = context;
    if (tcp->accepted) tcp->callbacks.on_close(tcp->context, &tcp->stream, tcp->close_status);
    solaris_buffer_release(tcp->receive_buffer);
    solaris_traffic_counter_release(tcp->options.traffic);
    solaris_scope_t *parent = tcp->parent;
    if (tcp->policy_retained) tcp->options.async_policy.release(tcp->options.async_policy.context);
    solaris_memory_free(tcp);
    if (parent) solaris_scope_release(parent);
}

static void close_with_status(solaris_tcp_t *tcp, solaris_status_t status)
{
    if (tcp->close_requested) return;
    tcp->close_requested = 1;
    tcp->close_status = status;
    solaris_scope_cancel(&tcp->scope);
}

static void deliver_open(void *context)
{
    solaris_tcp_t *tcp = context;
    tcp->callbacks.on_open(tcp->context, &tcp->stream, tcp->open_status);
    if (tcp->open_status == SOLARIS_OK && !tcp->scope.cancelled && tcp->read_desired) {
        const solaris_status_t rc = set_reading(tcp, 1);
        if (rc != SOLARIS_OK) close_with_status(tcp, rc);
    }
    solaris_scope_release(&tcp->scope);
}

static void schedule_open(solaris_tcp_t *tcp, solaris_status_t status)
{
    if (tcp->open_settled || !tcp->accepted) return;
    tcp->open_settled = 1;
    tcp->open_status = status;
    if (tcp->deadline != NULL) solaris_deadline_cancel(tcp->deadline);
    solaris_scope_retain(&tcp->scope);
    const solaris_status_t rc = solaris_executor_defer(tcp->scope.owner, &tcp->opened);
    assert(rc == SOLARIS_OK); (void)rc;
}

static void on_timeout(void *context, solaris_status_t status)
{
    solaris_tcp_t *tcp = context;
    tcp->deadline = NULL;
    if (status == SOLARIS_OK && !tcp->open_settled) {
        schedule_open(tcp, SOLARIS_ETIMEDOUT);
        close_with_status(tcp, SOLARIS_ETIMEDOUT);
    }
    solaris_scope_release(&tcp->scope);
}

static void alloc_read(uv_handle_t *native, size_t suggested, uv_buf_t *buffer)
{
    (void)suggested;
    solaris_tcp_t *tcp = native->data;
    assert(tcp->receive_buffer == NULL);
    if (solaris_buffer_allocate(solaris_executor_budget(tcp->scope.owner),
                                 tcp->options.read_chunk_size, &tcp->receive_buffer) != SOLARIS_OK) {
        buffer->base = NULL; buffer->len = 0u;
        return;
    }
    *buffer = uv_buf_init((char *)solaris_buffer_mutable_data(tcp->receive_buffer),
                         (unsigned int)solaris_buffer_capacity(tcp->receive_buffer));
}

static void on_read(uv_stream_t *native, ssize_t count, const uv_buf_t *buffer)
{
    (void)buffer;
    solaris_tcp_t *tcp = native->data;
    solaris_buffer_t *received = tcp->receive_buffer;
    tcp->receive_buffer = NULL;
    if (count > 0) solaris_traffic_record_read(tcp->options.traffic, SOLARIS_TRAFFIC_STREAM, (uint64_t)count);
    if (!tcp->scope.cancelled && count > 0) {
        const solaris_status_t rc = solaris_buffer_set_length(received, (size_t)count);
        assert(rc == SOLARIS_OK); (void)rc;
        solaris_buffer_publish(received);
        tcp->stats.bytes_read += (uint64_t)count;
        tcp->callbacks.on_data(tcp->context, &tcp->stream, received);
    } else if (!tcp->scope.cancelled && count == UV_EOF) {
        tcp->reading = 0;
        tcp->stats.read_eof = 1u;
        (void)uv_read_stop(native);
        if (tcp->callbacks.on_eof != NULL) tcp->callbacks.on_eof(tcp->context, &tcp->stream);
        if (tcp->shutdown_done && !tcp->scope.cancelled) close_with_status(tcp, SOLARIS_OK);
    } else if (!tcp->scope.cancelled && count < 0) {
        tcp->stats.last_system_error = (int32_t)count;
        close_with_status(tcp, solaris_socket_status((int)count));
    }
    solaris_buffer_release(received);
}

static solaris_status_t set_reading(void *state, int enabled)
{
    solaris_tcp_t *tcp = state;
    if (tcp->scope.cancelled) return SOLARIS_ECLOSED;
    tcp->read_desired = enabled;
    if (!tcp->connected) return SOLARIS_OK;
    if (enabled && tcp->stats.read_eof) return SOLARIS_ECLOSED;
    if (enabled == tcp->reading) return SOLARIS_OK;
    const int rc = enabled ? uv_read_start((uv_stream_t *)&tcp->native, alloc_read, on_read)
                           : uv_read_stop((uv_stream_t *)&tcp->native);
    if (rc == 0) tcp->reading = enabled;
    else tcp->stats.last_system_error = rc;
    return solaris_socket_status(rc);
}

static void on_connect(uv_connect_t *native, int status)
{
    solaris_tcp_t *tcp = native->data;
    if (!tcp->scope.cancelled) {
        if (solaris_executor_now_ns(tcp->scope.owner) >= tcp->open_deadline_ns) {
            schedule_open(tcp, SOLARIS_ETIMEDOUT);
            close_with_status(tcp, SOLARIS_ETIMEDOUT);
        } else if (status == 0) {
            tcp->connected = 1;
            schedule_open(tcp, SOLARIS_OK);
        } else if (tcp->next_candidate < tcp->candidate_count) {
            tcp->stats.last_system_error = status;
            tcp->retrying = 1;
            tcp->native_closing = 1;
            uv_close((uv_handle_t *)&tcp->native, on_native_close);
        } else {
            tcp->stats.last_system_error = status;
            schedule_open(tcp, solaris_socket_status(status));
            close_with_status(tcp, solaris_socket_status(status));
        }
    }
    solaris_scope_release(&tcp->scope);
}

static solaris_status_t connect_prepared(solaris_tcp_t *tcp)
{
    if (tcp->scope.cancelled || !solaris_executor_accepting(tcp->scope.owner)) return SOLARIS_ECANCELLED;
    if (solaris_executor_now_ns(tcp->scope.owner) >= tcp->open_deadline_ns) return SOLARIS_ETIMEDOUT;
    struct sockaddr_storage remote;
    solaris_status_t status = solaris_address_to_sockaddr(&tcp->attempt, &remote);
    if (status != SOLARIS_OK) return status;
    tcp->connect.data = tcp;
    solaris_scope_retain(&tcp->scope);
    int rc = uv_tcp_connect(&tcp->connect, &tcp->native, (const struct sockaddr *)&remote, on_connect);
    if (rc != 0) {
        solaris_scope_release(&tcp->scope);
        tcp->stats.last_system_error = rc;
    }
    return solaris_socket_status(rc);
}
static void preparation_done(void *context, solaris_status_t status)
{
    solaris_tcp_t *tcp = context;
    tcp->preparation = NULL;
    if (tcp->scope.cancelled) return;
    if (status == SOLARIS_OK) status = connect_prepared(tcp);
    if (status != SOLARIS_OK) {
        schedule_open(tcp, status);
        close_with_status(tcp, status);
    }
}

static solaris_status_t start_attempt(solaris_tcp_t *tcp)
{
    if (!solaris_executor_accepting(tcp->scope.owner)) return SOLARIS_ECANCELLED;
    if (solaris_executor_now_ns(tcp->scope.owner) >= tcp->open_deadline_ns) return SOLARIS_ETIMEDOUT;
    const solaris_address_t *destination = NULL;
    while (tcp->next_candidate < tcp->candidate_count) {
        const solaris_address_t *candidate = &tcp->candidates[tcp->next_candidate++];
        uint32_t family_bit = candidate->family == SOLARIS_ADDRESS_IPV4 ? 1u : 2u;
        if ((tcp->options.local_bind.family == 0u || tcp->options.local_bind.family == candidate->family) &&
            (!tcp->options.network_view_present || (tcp->options.allowed_families & family_bit))) {
            destination = candidate; break;
        }
    }
    if (destination == NULL) return SOLARIS_ENOTSUP;
    const unsigned int family = destination->family == SOLARIS_ADDRESS_IPV6 ? AF_INET6 : AF_INET;
    int rc = uv_tcp_init_ex(solaris_executor_loop(tcp->scope.owner), &tcp->native, family);
    if (rc != 0) { tcp->stats.last_system_error = rc; return solaris_socket_status(rc); }
    tcp->initialized = 1;
    tcp->native.data = tcp;
    solaris_scope_retain(&tcp->scope);
    if (tcp->options.local_bind.family != 0u) {
        struct sockaddr_storage local;
        solaris_status_t status = solaris_address_to_sockaddr(&tcp->options.local_bind, &local);
        if (status != SOLARIS_OK) return status;
        rc = uv_tcp_bind(&tcp->native, (const struct sockaddr *)&local, 0u);
        if (rc != 0) { tcp->stats.last_system_error = rc; return solaris_socket_status(rc); }
    }
    /* Set the default once, before either host policy can override it. */
    rc = uv_tcp_nodelay(&tcp->native, 1);
    if (rc != 0) { tcp->stats.last_system_error = rc; return solaris_socket_status(rc); }
    solaris_status_t status = solaris_socket_prepare(&tcp->options, (uv_handle_t *)&tcp->native,
                                                    destination->family, SOLARIS_SOCKET_TCP);
    if (status != SOLARIS_OK) return status;
    tcp->attempt = *destination;
    if (tcp->options.async_policy.start)
        return solaris_socket_prepare_async(&tcp->options, tcp->scope.owner, (uv_handle_t *)&tcp->native,
            destination->family, SOLARIS_SOCKET_TCP, tcp->open_deadline_ns, &tcp->scope,
            preparation_done, tcp, &tcp->preparation);
    return connect_prepared(tcp);
}

static void on_resolve(void *context, solaris_status_t status,
                        const solaris_address_t *addresses, size_t count)
{
    solaris_tcp_t *tcp = context;
    tcp->resolve = NULL;
    if (!tcp->scope.cancelled) {
        if (status == SOLARIS_OK && (!addresses || !count || count > SOLARIS_RESOLVER_MAX_ADDRESSES))
            status = SOLARIS_EINVAL;
        if (status == SOLARIS_OK) {
            for (size_t i = 0; i < count; ++i)
                if (addresses[i].family != SOLARIS_ADDRESS_IPV4 && addresses[i].family != SOLARIS_ADDRESS_IPV6)
                    status = SOLARIS_EINVAL;
        }
        if (status == SOLARIS_OK) {
            tcp->candidate_count = count;
            memcpy(tcp->candidates, addresses, count * sizeof(*addresses));
            for (size_t i = 0; i < count; ++i) tcp->candidates[i].port = tcp->destination_port;
            status = start_attempt(tcp);
        }
        if (status != SOLARIS_OK) {
            schedule_open(tcp, status);
            close_with_status(tcp, status);
        }
    }
    solaris_scope_release(&tcp->scope);
}

/* A request cancelled because the stream is already closing reports the
 * recorded close cause (for example ENOMEM after a failed read buffer), not a
 * bare ECANCELLED, so upper layers keep the root cause whichever callback
 * reaches them first. */
static solaris_status_t completion_status(const solaris_tcp_t *tcp, int status)
{
    const solaris_status_t mapped = solaris_socket_status(status);
    if (mapped == SOLARIS_ECANCELLED && tcp->close_requested && tcp->close_status != SOLARIS_OK)
        return tcp->close_status;
    return mapped;
}

static void on_shutdown(uv_shutdown_t *native, int status);
static void flush_writes(void *context);

static void schedule_flush(solaris_tcp_t *tcp)
{
    if (tcp->write_active || tcp->flush.queued) return;
    solaris_scope_retain(&tcp->scope);
    solaris_executor_end_of_turn(tcp->scope.owner, &tcp->flush);
}

static void complete_write(solaris_tcp_t *tcp, int status)
{
    solaris_tcp_write_t *request = tcp->write_head;
    tcp->write_head = request->next;
    if (tcp->write_head == NULL) tcp->write_tail = NULL;
    tcp->stats.pending_bytes -= request->slice.length;
    tcp->stats.pending_requests--;
    if (status == 0) {
        tcp->stats.bytes_written += request->slice.length;
        solaris_traffic_record_write(tcp->options.traffic, SOLARIS_TRAFFIC_STREAM, request->slice.length);
    } else tcp->stats.last_system_error = status;
    request->callback(request->context, completion_status(tcp, status));
    if (status != 0 && !tcp->scope.cancelled) close_with_status(tcp, solaris_socket_status(status));
    if (tcp->writable_requested && !tcp->scope.cancelled && !tcp->shutdown_requested) {
        tcp->writable_requested = 0;
        if (tcp->callbacks.on_writable != NULL) tcp->callbacks.on_writable(tcp->context, &tcp->stream);
    }
    solaris_buffer_release(request->slice.buffer);
    solaris_memory_free(request);
}

static void finish_flush(solaris_tcp_t *tcp)
{
    tcp->write_active = 0;
    if (tcp->scope.cancelled) {
        while (tcp->write_head != NULL) complete_write(tcp, UV_ECANCELED);
    }
    if (tcp->write_head != NULL) schedule_flush(tcp);
    else if (tcp->shutdown != NULL) {
        solaris_tcp_shutdown_t *request = tcp->shutdown;
        tcp->shutdown = NULL;
        int status = tcp->scope.cancelled ? UV_ECANCELED :
            uv_shutdown(&request->native, (uv_stream_t *)&tcp->native, on_shutdown);
        if (status != 0) on_shutdown(&request->native, status);
    }
    solaris_scope_release(&tcp->scope);
}

static void on_write(uv_write_t *native, int status)
{
    solaris_tcp_t *tcp = native->data;
    complete_write(tcp, status);
    finish_flush(tcp);
}

static uv_buf_t write_buffer(const solaris_tcp_write_t *request)
{
    return uv_buf_init((char *)solaris_buffer_data(request->slice.buffer) + request->slice.offset + request->sent,
                       (unsigned int)(request->slice.length - request->sent));
}

static void flush_writes(void *context)
{
    solaris_tcp_t *tcp = context;
    tcp->write_active = 1;
    if (!tcp->scope.cancelled) {
        uv_buf_t buffers[TCP_WRITE_IOV];
        unsigned int count = 0u;
        size_t bytes = 0u;
        for (solaris_tcp_write_t *r = tcp->write_head; r != NULL && count < TCP_WRITE_IOV; r = r->next) {
            const size_t length = r->slice.length - r->sent;
            if (length > TCP_WRITE_BYTES - bytes) break;
            buffers[count++] = write_buffer(r);
            bytes += length;
        }
        /* Try the bounded vector once. If it is short, finish just the head
         * with libuv's writable polling, preserving the successful prefix's
         * per-slice status even if the rest fails. Oversized single requests
         * also use the ordinary one-buffer path. */
        uv_stream_t *native = (uv_stream_t *)&tcp->native;
        int result = count ? uv_try_write(native, buffers, count) : UV_EAGAIN;
        if (result >= 0) {
            size_t written = (size_t)result;
            while (count != 0u && written >= tcp->write_head->slice.length - tcp->write_head->sent) {
                written -= tcp->write_head->slice.length - tcp->write_head->sent;
                complete_write(tcp, 0);
                count--;
            }
            if (count != 0u) tcp->write_head->sent += written;
        }
        if (!tcp->scope.cancelled && (count != 0u || result == UV_EAGAIN)) {
            if (result >= 0 || result == UV_EAGAIN) {
                uv_buf_t head = write_buffer(tcp->write_head);
                tcp->write.data = tcp;
                result = uv_write(&tcp->write, native, &head, 1u, on_write);
                if (result == 0) return; /* The native write inherits the flush reference. */
            }
            complete_write(tcp, result);
        }
    }
    finish_flush(tcp);
}

static solaris_status_t write_stream(void *state, const solaris_slice_t *data,
                                      solaris_io_done_fn callback, void *context)
{
    solaris_tcp_t *tcp = state;
    if (tcp->scope.cancelled || tcp->shutdown_requested ||
        !solaris_executor_accepting(tcp->scope.owner)) return SOLARIS_ECLOSED;
    if (!tcp->connected) return SOLARIS_EBUSY;
    if (data->length > tcp->options.pending_byte_limit || data->length > UINT_MAX) return SOLARIS_EMSGSIZE;
    if (tcp->stats.pending_requests >= tcp->options.pending_request_limit ||
        tcp->stats.pending_bytes > tcp->options.pending_byte_limit - data->length) {
        tcp->writable_requested = 1;
        return SOLARIS_EAGAIN;
    }
    solaris_tcp_write_t *request = solaris_memory_allocate(solaris_executor_budget(tcp->scope.owner), sizeof(*request));
    if (request == NULL) return SOLARIS_ENOMEM;
    *request = (solaris_tcp_write_t){.slice = *data, .callback = callback, .context = context};
    solaris_buffer_retain(data->buffer);
    if (tcp->write_tail != NULL) tcp->write_tail->next = request;
    else tcp->write_head = request;
    tcp->write_tail = request;
    tcp->stats.pending_bytes += data->length; tcp->stats.pending_requests++;
    schedule_flush(tcp);
    return SOLARIS_OK;
}

static void on_shutdown(uv_shutdown_t *native, int status)
{
    solaris_tcp_shutdown_t *request = native->data;
    solaris_tcp_t *tcp = request->tcp;
    if (status == 0) { tcp->shutdown_done = 1; tcp->stats.write_shutdown = 1u; }
    else tcp->stats.last_system_error = status;
    request->callback(request->context, completion_status(tcp, status));
    if (!tcp->scope.cancelled && (status != 0 || tcp->stats.read_eof)) close_with_status(tcp, solaris_socket_status(status));
    solaris_memory_free(request);
    solaris_scope_release(&tcp->scope);
}

static solaris_status_t shutdown_write(void *state, solaris_io_done_fn callback, void *context)
{
    solaris_tcp_t *tcp = state;
    if (tcp->scope.cancelled || tcp->shutdown_requested) return SOLARIS_ECLOSED;
    if (!tcp->connected) return SOLARIS_EBUSY;
    solaris_tcp_shutdown_t *request = solaris_memory_allocate(solaris_executor_budget(tcp->scope.owner), sizeof(*request));
    if (request == NULL) return SOLARIS_ENOMEM;
    memset(request, 0, sizeof(*request));
    request->tcp = tcp; request->callback = callback; request->context = context; request->native.data = request;
    solaris_scope_retain(&tcp->scope);
    if (tcp->write_head != NULL) {
        tcp->shutdown = request;
        tcp->shutdown_requested = 1;
        return SOLARIS_OK;
    }
    int rc = uv_shutdown(&request->native, (uv_stream_t *)&tcp->native, on_shutdown);
    if (rc != 0) {
        solaris_scope_release(&tcp->scope); solaris_memory_free(request);
        tcp->stats.last_system_error = rc; return solaris_socket_status(rc);
    }
    tcp->shutdown_requested = 1;
    return SOLARIS_OK;
}

static solaris_status_t close_stream(void *state)
{ close_with_status(state, SOLARIS_OK); return SOLARIS_OK; }
static solaris_status_t snapshot(void *state, solaris_io_snapshot_t *out)
{ *out = ((solaris_tcp_t *)state)->stats; return SOLARIS_OK; }

static const solaris_stream_ops_t stream_ops = {
    write_stream, shutdown_write, set_reading, close_stream, snapshot, NULL
};

solaris_status_t solaris_tcp_peer_address(solaris_stream_t *stream, solaris_address_t *out)
{
    if (!stream || !out) return SOLARIS_EINVAL;
    if (stream->ops != &stream_ops) return SOLARIS_ENOTSUP;
    if (!solaris_executor_is_owner(stream->owner)) return SOLARIS_ETHREAD;
    solaris_tcp_t *tcp = stream->state;
    if (!tcp->connected || tcp->scope.cancelled) return SOLARIS_ECLOSED;
    struct sockaddr_storage address;
    int length = (int)sizeof(address);
    int rc = uv_tcp_getpeername(&tcp->native, (struct sockaddr *)&address, &length);
    return rc == 0 ? solaris_address_from_sockaddr((struct sockaddr *)&address, out) : solaris_socket_status(rc);
}

solaris_status_t solaris_dialer_open_stream(solaris_executor_t *executor,
                                            const solaris_dialer_options_t *options,
                                            const solaris_address_t *destination,
                                            const solaris_stream_callbacks_t *callbacks,
                                            void *context, solaris_stream_t **out)
{
    if (out == NULL) return SOLARIS_EINVAL;
    *out = NULL;
    if (executor == NULL || destination == NULL || destination->port == 0u || callbacks == NULL ||
        callbacks->on_open == NULL || callbacks->on_data == NULL || callbacks->on_close == NULL) return SOLARIS_EINVAL;
    if (!solaris_executor_is_owner(executor)) return SOLARIS_ETHREAD;
    if (destination->family != SOLARIS_ADDRESS_DOMAIN && destination->family != SOLARIS_ADDRESS_IPV4 &&
        destination->family != SOLARIS_ADDRESS_IPV6) return SOLARIS_EINVAL;
    solaris_dialer_options_t selected;
    solaris_status_t rc = solaris_socket_options(options, &selected);
    if (rc != SOLARIS_OK) return rc;
    if (selected.parent_scope && selected.parent_scope->owner != executor) return SOLARIS_ETHREAD;
    if (selected.parent_scope && (selected.parent_scope->cancelled || selected.parent_scope->finishing)) return SOLARIS_ECLOSED;
    if (selected.network_view_present && !selected.allowed_families) return SOLARIS_ENOTSUP;
    if (destination->family == SOLARIS_ADDRESS_DOMAIN && selected.require_lookup && !selected.lookup.start)
        return SOLARIS_ENOTSUP;
    solaris_tcp_t *tcp = solaris_memory_allocate(solaris_executor_budget(executor), sizeof(*tcp));
    if (tcp == NULL) return SOLARIS_ENOMEM;
    memset(tcp, 0, sizeof(*tcp));
    tcp->options = selected; tcp->callbacks = *callbacks; tcp->context = context;
    tcp->destination_port = destination->port;
    tcp->stream.ops = &stream_ops; tcp->stream.state = tcp; tcp->stream.owner = executor;
    tcp->opened.run = deliver_open; tcp->opened.context = tcp;
    tcp->flush = (solaris_deferred_t){.run = flush_writes, .context = tcp};
    tcp->read_desired = 1;
    tcp->stats.max_message_bytes = selected.pending_byte_limit;
    rc = solaris_scope_init(&tcp->scope, executor, on_cancel, on_done, tcp);
    if (rc != SOLARIS_OK) { solaris_memory_free(tcp); return rc; }
    tcp->parent = selected.parent_scope;
    if (tcp->parent) solaris_scope_retain(tcp->parent);
    if (selected.async_policy.start && selected.async_policy.retain) {
        selected.async_policy.retain(selected.async_policy.context); tcp->policy_retained = 1;
    }
    solaris_traffic_counter_retain(tcp->options.traffic);
    const uint64_t now = solaris_executor_now_ns(executor);
    const uint64_t duration = selected.open_timeout_ms * UINT64_C(1000000);
    if (duration > UINT64_MAX - now) { close_with_status(tcp, SOLARIS_EOVERFLOW); return SOLARIS_EOVERFLOW; }
    tcp->open_deadline_ns = now + duration;
    solaris_scope_retain(&tcp->scope);
    rc = solaris_deadline_start(executor, selected.open_timeout_ms, on_timeout, tcp, &tcp->deadline);
    if (rc != SOLARIS_OK) {
        solaris_scope_release(&tcp->scope); close_with_status(tcp, rc); return rc;
    }
    if (destination->family == SOLARIS_ADDRESS_DOMAIN) {
        solaris_scope_retain(&tcp->scope);
        if (selected.lookup.start) {
            rc = selected.lookup.start(selected.lookup.context, executor, &selected.lookup_view,
                destination, tcp->open_deadline_ns, on_resolve, tcp, &tcp->resolve);
        } else {
            solaris_resolve_t *request = NULL;
            rc = solaris_resolve_start_scoped(executor, &tcp->scope, destination, 0u, on_resolve, tcp, &request);
            tcp->resolve = request;
        }
        if (rc != SOLARIS_OK) solaris_scope_release(&tcp->scope);
    } else {
        tcp->candidates[0] = *destination; tcp->candidate_count = 1u;
        rc = start_attempt(tcp);
    }
    if (rc != SOLARIS_OK) { close_with_status(tcp, rc); return rc; }
    tcp->accepted = 1;
    *out = &tcp->stream;
    return SOLARIS_OK;
}

/* Accepting a socket reuses the exact stream queue/half-close/stop lifecycle
 * above. The listener remains a separate owner resource from its children. */
#include "transport/socket/tcp.h"
struct solaris_tcp_listener {
    solaris_scope_t scope;
    solaris_scope_t *parent;
    uv_tcp_t native;
    /* Reject a single accepted connection without allocating another Solaris
     * resource or revoking the listening endpoint under quota pressure. */
    uv_tcp_t rejected;
    solaris_dialer_options_t options;
    solaris_tcp_accept_fn accept;
    void (*on_close)(void *, solaris_status_t);
    void *context;
    solaris_status_t status;
    int initialized, accepted, close_requested, rejecting, retry_accept;
};
static void listener_native_closed(uv_handle_t *native)
{ solaris_tcp_listener_t *listener = native->data; listener->initialized = 0; solaris_scope_release(&listener->scope); }
static void listener_cancelled(void *context)
{
    solaris_tcp_listener_t *listener = context;
    if (!listener->close_requested) listener->status = SOLARIS_ECANCELLED;
    if (listener->initialized && !uv_is_closing((uv_handle_t *)&listener->native))
        uv_close((uv_handle_t *)&listener->native, listener_native_closed);
}
static void listener_destroyed(void *context)
{
    solaris_tcp_listener_t *listener = context;
    solaris_scope_t *parent = listener->parent;
    if (listener->accepted) listener->on_close(listener->context, listener->status);
    solaris_traffic_counter_release(listener->options.traffic); solaris_memory_free(listener);
    if (parent) solaris_scope_release(parent);
}
static void listener_fail(solaris_tcp_listener_t *listener, solaris_status_t status)
{
    if (listener->scope.cancelled) return;
    listener->close_requested = 1; listener->status = status; solaris_scope_cancel(&listener->scope);
}
static solaris_status_t accept_stream(solaris_tcp_listener_t *listener)
{
    solaris_executor_t *owner = listener->scope.owner;
    solaris_tcp_t *tcp = solaris_memory_allocate(solaris_executor_budget(owner), sizeof(*tcp));
    if (tcp == NULL) return SOLARIS_ENOMEM;
    memset(tcp, 0, sizeof(*tcp)); tcp->options = listener->options;
    tcp->stream = (solaris_stream_t){&stream_ops, tcp, owner};
    tcp->opened.run = deliver_open; tcp->opened.context = tcp;
    tcp->flush = (solaris_deferred_t){.run = flush_writes, .context = tcp};
    tcp->stats.max_message_bytes = tcp->options.pending_byte_limit;
    solaris_status_t rc = solaris_scope_init(&tcp->scope, owner, on_cancel, on_done, tcp);
    if (rc != SOLARIS_OK) { solaris_memory_free(tcp); return rc; }
    solaris_traffic_counter_retain(tcp->options.traffic);
    int uv_status = uv_tcp_init(solaris_executor_loop(owner), &tcp->native);
    if (uv_status != 0) { close_with_status(tcp, solaris_socket_status(uv_status)); return solaris_socket_status(uv_status); }
    tcp->native.data = tcp; tcp->initialized = 1; solaris_scope_retain(&tcp->scope);
    uv_status = uv_accept((uv_stream_t *)&listener->native, (uv_stream_t *)&tcp->native);
    if (uv_status != 0) { close_with_status(tcp, solaris_socket_status(uv_status)); return solaris_socket_status(uv_status); }
    uv_status = uv_tcp_nodelay(&tcp->native, 1);
    if (uv_status != 0) { close_with_status(tcp, solaris_socket_status(uv_status)); return SOLARIS_OK; }
    tcp->connected = 1;
    struct sockaddr_storage address; int length = sizeof(address); solaris_address_t peer, local;
    uv_status = uv_tcp_getpeername(&tcp->native, (struct sockaddr *)&address, &length);
    if (uv_status == 0) rc = solaris_address_from_sockaddr((struct sockaddr *)&address, &peer);
    else rc = solaris_socket_status(uv_status);
    if (rc == SOLARIS_OK) {
        length = sizeof(address); uv_status = uv_tcp_getsockname(&tcp->native, (struct sockaddr *)&address, &length);
        rc = uv_status == 0 ? solaris_address_from_sockaddr((struct sockaddr *)&address, &local) : solaris_socket_status(uv_status);
    }
    if (rc == SOLARIS_OK) rc = listener->accept(listener->context, &peer, &local, &tcp->stream, &tcp->callbacks, &tcp->context);
    if (rc == SOLARIS_OK && (tcp->callbacks.on_open == NULL || tcp->callbacks.on_data == NULL || tcp->callbacks.on_close == NULL))
        rc = SOLARIS_EINVAL;
    if (rc != SOLARIS_OK) { close_with_status(tcp, rc); return SOLARIS_OK; }
    tcp->accepted = 1;
    schedule_open(tcp, tcp->scope.cancelled ? SOLARIS_ECANCELLED : SOLARIS_OK);
    return SOLARIS_OK;
}
static void listener_connection(uv_stream_t *native, int status);
static void rejected_closed(uv_handle_t *native)
{
    solaris_tcp_listener_t *listener = native->data;
    listener->rejecting = 0;
    if (listener->retry_accept && !listener->scope.cancelled) {
        listener->retry_accept = 0;
        listener_connection((uv_stream_t *)&listener->native, 0);
    }
    solaris_scope_release(&listener->scope);
}
static solaris_status_t reject_connection(solaris_tcp_listener_t *listener)
{
    if (listener->rejecting) {
        listener->retry_accept = 1;
        return SOLARIS_OK;
    }
    int rc = uv_tcp_init(solaris_executor_loop(listener->scope.owner), &listener->rejected);
    if (rc != 0) return solaris_socket_status(rc);
    listener->rejected.data = listener;
    listener->rejecting = 1;
    solaris_scope_retain(&listener->scope);
    rc = uv_accept((uv_stream_t *)&listener->native, (uv_stream_t *)&listener->rejected);
    uv_close((uv_handle_t *)&listener->rejected, rejected_closed);
    return rc == 0 || rc == UV_EAGAIN ? SOLARIS_OK : solaris_socket_status(rc);
}
static void listener_connection(uv_stream_t *native, int status)
{
    solaris_tcp_listener_t *listener = native->data;
    if (listener->scope.cancelled) return;
    solaris_status_t rc = status == 0 ? accept_stream(listener) : solaris_socket_status(status);
    if (status == 0 && (rc == SOLARIS_ENOMEM || rc == SOLARIS_EBUSY || rc == SOLARIS_EAGAIN))
        rc = reject_connection(listener);
    if (rc != SOLARIS_OK) listener_fail(listener, rc);
}
/* Apple NetworkExtension does not route the extension's own traffic into its
 * tunnel, so a listener on the TUN address could answer through the physical
 * interface; binding it to the tunnel's interface keeps replies on utun. */
static solaris_status_t bind_interface(uv_tcp_t *native, uint32_t family, uint32_t index)
{
#if defined(__APPLE__)
    uv_os_fd_t fd;
    int rc = uv_fileno((const uv_handle_t *)native, &fd);
    if (rc != 0) return solaris_socket_status(rc);
    unsigned int value = index;
    int level = family == SOLARIS_ADDRESS_IPV6 ? IPPROTO_IPV6 : IPPROTO_IP;
    int name = family == SOLARIS_ADDRESS_IPV6 ? IPV6_BOUND_IF : IP_BOUND_IF;
    return setsockopt(fd, level, name, &value, sizeof(value)) == 0 ? SOLARIS_OK
        : solaris_socket_status(uv_translate_sys_error(errno));
#else
    (void)native; (void)family; (void)index;
    return SOLARIS_ENOTSUP;
#endif
}

solaris_status_t solaris_tcp_listener_open(solaris_executor_t *owner,
    const solaris_address_t *bind, const solaris_dialer_options_t *stream_options,
    solaris_tcp_accept_fn accept, void (*on_close)(void *, solaris_status_t),
    void *context, solaris_tcp_listener_t **out, solaris_address_t *bound)
{
    return solaris_tcp_listener_open_scoped(owner, NULL, bind, stream_options,
        accept, on_close, context, out, bound);
}
solaris_status_t solaris_tcp_listener_open_scoped(solaris_executor_t *owner,
    solaris_scope_t *parent, const solaris_address_t *bind,
    const solaris_dialer_options_t *stream_options, solaris_tcp_accept_fn accept,
    void (*on_close)(void *, solaris_status_t), void *context,
    solaris_tcp_listener_t **out, solaris_address_t *bound)
{
    if (out == NULL) return SOLARIS_EINVAL;
    *out = NULL;
    if (owner == NULL || bind == NULL || bound == NULL || accept == NULL || on_close == NULL ||
        (bind->family != SOLARIS_ADDRESS_IPV4 && bind->family != SOLARIS_ADDRESS_IPV6)) return SOLARIS_EINVAL;
    if (!solaris_executor_is_owner(owner)) return SOLARIS_ETHREAD;
    if (parent && (parent->owner != owner || parent->cancelled || parent->finishing)) return SOLARIS_EINVAL;
    solaris_dialer_options_t options; solaris_status_t rc = solaris_socket_options(stream_options, &options);
    if (rc != SOLARIS_OK) return rc;
    struct sockaddr_storage local; rc = solaris_address_to_sockaddr(bind, &local);
    if (rc != SOLARIS_OK) return rc;
    solaris_tcp_listener_t *listener = solaris_memory_allocate(solaris_executor_budget(owner), sizeof(*listener));
    if (listener == NULL) return SOLARIS_ENOMEM;
    memset(listener, 0, sizeof(*listener)); listener->options = options;
    listener->accept = accept; listener->on_close = on_close; listener->context = context;
    rc = solaris_scope_init(&listener->scope, owner, listener_cancelled, listener_destroyed, listener);
    if (rc != SOLARIS_OK) { solaris_memory_free(listener); return rc; }
    listener->parent = parent;
    if (parent) solaris_scope_retain(parent);
    solaris_traffic_counter_retain(listener->options.traffic);
    /* Create the socket now, not at bind, so an interface binding precedes listen. */
    int uv_status = uv_tcp_init_ex(solaris_executor_loop(owner), &listener->native,
        bind->family == SOLARIS_ADDRESS_IPV6 ? AF_INET6 : AF_INET);
    if (uv_status != 0) { rc = solaris_socket_status(uv_status); listener_fail(listener, rc); return rc; }
    listener->native.data = listener; listener->initialized = 1; solaris_scope_retain(&listener->scope);
    if (options.bound_interface != 0u) {
        rc = bind_interface(&listener->native, bind->family, options.bound_interface);
        if (rc != SOLARIS_OK) { listener_fail(listener, rc); return rc; }
    }
    rc = solaris_socket_prepare(&options, (uv_handle_t *)&listener->native, bind->family, SOLARIS_SOCKET_TCP);
    if (rc != SOLARIS_OK) { listener_fail(listener, rc); return rc; }
    uv_status = uv_tcp_bind(&listener->native, (const struct sockaddr *)&local,
        bind->family == SOLARIS_ADDRESS_IPV6 ? UV_TCP_IPV6ONLY : 0u);
    if (uv_status == 0) uv_status = uv_listen((uv_stream_t *)&listener->native, 128, listener_connection);
    if (uv_status == 0) {
        int length = sizeof(local); uv_status = uv_tcp_getsockname(&listener->native, (struct sockaddr *)&local, &length);
        if (uv_status == 0) rc = solaris_address_from_sockaddr((const struct sockaddr *)&local, bound);
    }
    if (uv_status != 0) rc = solaris_socket_status(uv_status);
    if (rc != SOLARIS_OK) { listener_fail(listener, rc); return rc; }
    listener->accepted = 1; *out = listener; return SOLARIS_OK;
}
void solaris_tcp_listener_close(solaris_tcp_listener_t *listener)
{
    if (listener == NULL) return;
    assert(solaris_executor_is_owner(listener->scope.owner)); listener_fail(listener, SOLARIS_OK);
}
