#include "transport/socket/socket.h"
#include "support/runtime/event.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define CHECK(x) do { if (!(x)) { fprintf(stderr, "%s:%d: %s\n", __FILE__, __LINE__, #x); abort(); } } while (0)

#ifdef _WIN32
int main(void) { puts("TCP batch: POSIX loopback peer only; skipped on Windows"); return 0; }
#else
#include <arpa/inet.h>
#include <poll.h>
#include <sys/socket.h>
#include <unistd.h>

enum { COALESCE, PARTIAL, CANCEL, WRITE_ERROR };
enum { COUNT = 66, LARGE = 128 * 1024 };
typedef struct environment environment_t;
typedef struct request { environment_t *env; size_t index; } request_t;
struct environment {
    solaris_executor_t *owner;
    solaris_budget_t *budget;
    solaris_stream_t *stream;
    solaris_address_t target;
    solaris_buffer_t *buffer;
    solaris_deferred_t probe;
    solaris_test_event_t flushed, closed;
    request_t requests[COUNT];
    size_t submitted, completed, submitted_bytes, completed_bytes, succeeded_bytes;
    unsigned int shutdowns;
    solaris_status_t failure;
    int mode, native;
};

static size_t length(const environment_t *env, size_t index)
{ return env->mode != COALESCE && index == 1u ? LARGE : 17u + index; }
static uint8_t payload(size_t offset) { return (uint8_t)(offset * 31u + offset / 251u); }

static void written(void *context, solaris_status_t status)
{
    request_t *request = context;
    environment_t *env = request->env;
    CHECK(env->completed++ == request->index);
    env->completed_bytes += length(env, request->index);
    if (status == SOLARIS_OK) {
        CHECK(env->failure == SOLARIS_OK);
        env->succeeded_bytes += length(env, request->index);
    } else {
        CHECK(request->index != 0u);
        CHECK(status == (env->mode == CANCEL ? SOLARIS_ECANCELLED : SOLARIS_EIO));
        env->failure = status;
    }
    solaris_io_snapshot_t stats;
    CHECK(solaris_stream_get_snapshot(env->stream, &stats) == SOLARIS_OK);
    CHECK(stats.pending_requests == env->submitted - env->completed);
    CHECK(stats.pending_bytes == env->submitted_bytes - env->completed_bytes);
    CHECK(stats.bytes_written == env->succeeded_bytes);
}

static void submit(environment_t *env)
{
    const size_t i = env->submitted, size = length(env, i);
    CHECK(i < COUNT);
    env->requests[i] = (request_t){env, i};
    solaris_slice_t slice = {env->buffer, env->submitted_bytes, size};
    CHECK(solaris_stream_write(env->stream, &slice, written, &env->requests[i]) == SOLARIS_OK);
    env->submitted++;
    env->submitted_bytes += size;
}

static void shutdown_done(void *context, solaris_status_t status)
{
    environment_t *env = context;
    CHECK(env->completed == env->submitted && ++env->shutdowns == 1u);
    CHECK(status == env->failure);
    if (env->failure == SOLARIS_OK) CHECK(solaris_stream_close(env->stream) == SOLARIS_OK);
}

static void after_flush(void *context)
{
    environment_t *env = context;
    if (env->mode == COALESCE) {
        /* Exactly one bounded vector ran before this same-turn probe. */
        CHECK(env->completed == 64u);
    } else {
        /* The first slice was accepted by try_write, the large one still
         * awaits writability, and the third remains behind it. Append one
         * more slice in-flight, then put FIN behind all four. */
        CHECK(env->completed == 1u);
        submit(env);
        CHECK(solaris_stream_shutdown_write(env->stream, shutdown_done, env) == SOLARIS_OK);
        if (env->mode == CANCEL) CHECK(solaris_stream_close(env->stream) == SOLARIS_OK);
        if (env->mode == WRITE_ERROR) {
            /* Inject a native write error before even a fast peer could
             * drain the socket. The queued suffix must see the root cause. */
            CHECK(shutdown(env->native, SHUT_WR) == 0);
        }
    }
    solaris_buffer_release(env->buffer);
    env->buffer = NULL;
    solaris_test_event_signal(&env->flushed);
}

static void opened(void *context, solaris_stream_t *stream, solaris_status_t status)
{
    environment_t *env = context;
    CHECK(status == SOLARIS_OK && stream == env->stream);
    CHECK(solaris_stream_set_reading(stream, 0) == SOLARIS_OK);
    CHECK(solaris_buffer_allocate(env->budget, LARGE + 8192u, &env->buffer) == SOLARIS_OK);
    uint8_t *bytes = solaris_buffer_mutable_data(env->buffer);
    for (size_t i = 0; i < LARGE + 8192u; i++) bytes[i] = payload(i);
    CHECK(solaris_buffer_set_length(env->buffer, LARGE + 8192u) == SOLARIS_OK);
    solaris_buffer_publish(env->buffer);
    for (size_t i = 0; i < (env->mode == COALESCE ? COUNT : 3u); i++) submit(env);
    CHECK(env->completed == 0u);
    if (env->mode == COALESCE) {
        solaris_slice_t rejected = {env->buffer, 0u, 1u};
        CHECK(solaris_stream_write(stream, &rejected, written, &env->requests[0]) == SOLARIS_EAGAIN);
        CHECK(solaris_stream_shutdown_write(stream, shutdown_done, env) == SOLARIS_OK);
        CHECK(solaris_stream_write(stream, &rejected, written, &env->requests[0]) == SOLARIS_ECLOSED);
    }
    env->probe = (solaris_deferred_t){.run = after_flush, .context = env};
    solaris_executor_end_of_turn(env->owner, &env->probe);
}

static void data(void *context, solaris_stream_t *stream, const solaris_buffer_t *buffer)
{ (void)context; (void)stream; (void)buffer; CHECK(0); }
static void closed(void *context, solaris_stream_t *stream, solaris_status_t status)
{
    environment_t *env = context;
    CHECK(env->stream == stream && env->shutdowns == 1u && env->completed == env->submitted);
    CHECK(status == (env->mode == WRITE_ERROR ? SOLARIS_EIO : SOLARIS_OK));
    solaris_test_event_signal(&env->closed);
}

static solaris_status_t prepare(void *context, uintptr_t handle, uint32_t family, uint32_t kind)
{
    environment_t *env = context;
    CHECK(family == SOLARIS_ADDRESS_IPV4 && kind == SOLARIS_SOCKET_TCP);
    env->native = (int)handle;
    if (env->mode != COALESCE) {
        const int small = 4096;
        CHECK(setsockopt((int)handle, SOL_SOCKET, SO_SNDBUF, &small, sizeof(small)) == 0);
    }
    return SOLARIS_OK;
}

static void start(void *context, solaris_status_t status)
{
    environment_t *env = context;
    CHECK(status == SOLARIS_OK);
    solaris_dialer_options_t options = {.pending_request_limit = COUNT, .prepare_socket = prepare, .policy_context = env};
    const solaris_stream_callbacks_t callbacks = {.on_open = opened, .on_data = data, .on_close = closed};
    CHECK(solaris_dialer_open_stream(env->owner, &options, &env->target, &callbacks, env, &env->stream) == SOLARIS_OK);
}

static void run(int mode)
{
    environment_t env = {.mode = mode};
    CHECK(solaris_test_event_init(&env.flushed, 0u) == 0 && solaris_test_event_init(&env.closed, 0u) == 0);
    int listener = socket(AF_INET, SOCK_STREAM, 0); CHECK(listener >= 0);
    const int small = 8192;
    if (mode != COALESCE) CHECK(setsockopt(listener, SOL_SOCKET, SO_RCVBUF, &small, sizeof(small)) == 0);
    struct sockaddr_in address = {.sin_family = AF_INET};
    CHECK(inet_pton(AF_INET, "127.0.0.1", &address.sin_addr) == 1);
    CHECK(bind(listener, (struct sockaddr *)&address, sizeof(address)) == 0 && listen(listener, 1) == 0);
    socklen_t size = sizeof(address);
    CHECK(getsockname(listener, (struct sockaddr *)&address, &size) == 0);
    CHECK(solaris_address_from_sockaddr((struct sockaddr *)&address, &env.target) == SOLARIS_OK);
    CHECK(solaris_budget_create(1024u * 1024u, NULL, &env.budget) == SOLARIS_OK);
    solaris_executor_options_t options = {.budget = env.budget, .queue_capacity = 8u, .resource_limit = 16u};
    CHECK(solaris_executor_create(&options, &env.owner) == SOLARIS_OK && solaris_executor_activate(env.owner, 1u) == SOLARIS_OK);
    CHECK(solaris_executor_post(env.owner, start, &env) == SOLARIS_OK);
    int peer = accept(listener, NULL, NULL); CHECK(peer >= 0);
    solaris_test_event_wait(&env.flushed);
    if (mode == COALESCE || mode == PARTIAL) {
        size_t received = 0u;
        for (;;) {
            struct pollfd poller = {peer, POLLIN, 0}; CHECK(poll(&poller, 1u, 5000) == 1);
            uint8_t input[8192];
            ssize_t n = recv(peer, input, sizeof(input), 0);
            CHECK(n >= 0);
            if (n == 0) break;
            for (ssize_t i = 0; i < n; i++) CHECK(input[i] == payload(received++));
        }
        CHECK(received == env.submitted_bytes);
    }
    solaris_test_event_wait(&env.closed);
    CHECK(mode == WRITE_ERROR ? env.failure == SOLARIS_EIO : mode == CANCEL ? env.failure == SOLARIS_ECANCELLED : env.failure == SOLARIS_OK);
    close(peer);
    close(listener);
    CHECK(solaris_executor_quiesce(env.owner) == SOLARIS_OK && solaris_executor_destroy(env.owner) == SOLARIS_OK);
    CHECK(solaris_budget_used(env.budget) == 0u); solaris_budget_release(env.budget);
    solaris_test_event_destroy(&env.flushed); solaris_test_event_destroy(&env.closed);
}

int main(void)
{
    for (int mode = COALESCE; mode <= WRITE_ERROR; mode++) run(mode);
    puts("TCP batch: bounded gather, partial write and in-flight enqueue, ordered completion/cancel/error and FIN passed");
    return 0;
}
#endif
