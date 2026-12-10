/* A TCP stream that closes for a recorded cause (here a failed read buffer
 * allocation) must complete still-pending writes with that cause, not a bare
 * ECANCELLED: TLS keeps the first failure it sees, and DoT maps any
 * non-ENOMEM write failure to EIO, so the bare status hid the root cause. */
#include "transport/socket/socket.h"
#include "support/runtime/event.h"
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define CHECK(x) do { if (!(x)) { fprintf(stderr, "%s:%d: %s\n", __FILE__, __LINE__, #x); abort(); } } while (0)

#ifdef _WIN32
int main(void) { puts("TCP close cause: POSIX loopback peer only; skipped on Windows"); return 0; }
#else
#include <arpa/inet.h>
#include <netinet/in.h>
#include <poll.h>
#include <sys/socket.h>
#include <unistd.h>

enum { PAYLOAD_BYTES = 16u * 1024u * 1024u };
typedef struct environment {
    solaris_executor_t *owner;
    solaris_budget_t *budget;
    solaris_runtime_services_t services;
    solaris_stream_t *stream;
    solaris_address_t target;
    solaris_test_event_t opened, written, closed;
    atomic_int fail_next;
    solaris_status_t open_status, write_status, close_status;
} environment_t;

static void *allocate(void *context, size_t size)
{ return atomic_exchange(&((environment_t *)context)->fail_next, 0) ? NULL : malloc(size); }
static void written(void *context, solaris_status_t status)
{ environment_t *env = context; env->write_status = status; solaris_test_event_signal(&env->written); }
static void opened(void *context, solaris_stream_t *stream, solaris_status_t status)
{
    environment_t *env = context; env->open_status = status;
    if (status == SOLARIS_OK) {
        /* Far larger than loopback socket buffers, so the write stays pending
         * while the peer reads nothing. */
        solaris_buffer_t *buffer; CHECK(solaris_buffer_allocate(env->budget, PAYLOAD_BYTES, &buffer) == SOLARIS_OK);
        memset(solaris_buffer_mutable_data(buffer), 'x', PAYLOAD_BYTES);
        CHECK(solaris_buffer_set_length(buffer, PAYLOAD_BYTES) == SOLARIS_OK); solaris_buffer_publish(buffer);
        solaris_slice_t slice = {buffer, 0u, PAYLOAD_BYTES};
        CHECK(solaris_stream_write(stream, &slice, written, env) == SOLARIS_OK);
        solaris_buffer_release(buffer);
    }
    solaris_test_event_signal(&env->opened);
}
static void data(void *context, solaris_stream_t *stream, const solaris_buffer_t *buffer)
{ (void)context; (void)stream; (void)buffer; CHECK(0); /* the only read must fail to allocate */ }
static void closed(void *context, solaris_stream_t *stream, solaris_status_t status)
{ environment_t *env = context; (void)stream; env->close_status = status; solaris_test_event_signal(&env->closed); }
static const solaris_stream_callbacks_t callbacks = {.on_open = opened, .on_data = data, .on_close = closed};

static void start(void *context, solaris_status_t status)
{
    environment_t *env = context; CHECK(status == SOLARIS_OK);
    solaris_dialer_options_t options; solaris_dialer_options_init(&options);
    options.pending_byte_limit = PAYLOAD_BYTES; /* admit the one oversized write */
    CHECK(solaris_dialer_open_stream(env->owner, &options, &env->target, &callbacks, env, &env->stream) == SOLARIS_OK);
}
static void pending_snapshot(void *context, solaris_status_t status)
{
    environment_t *env = context; CHECK(status == SOLARIS_OK);
    solaris_io_snapshot_t snapshot; CHECK(solaris_stream_get_snapshot(env->stream, &snapshot) == SOLARIS_OK);
    CHECK(snapshot.pending_requests == 1u && snapshot.pending_bytes > 0u);
    /* The next allocation on this owner is the read buffer for the peer's byte. */
    atomic_store(&env->fail_next, 1);
    solaris_test_event_signal(&env->opened);
}

int main(void)
{
    environment_t env; memset(&env, 0, sizeof(env)); atomic_init(&env.fail_next, 0);
    CHECK(solaris_test_event_init(&env.opened, 0u) == 0 && solaris_test_event_init(&env.written, 0u) == 0 &&
          solaris_test_event_init(&env.closed, 0u) == 0);
    int listener = socket(AF_INET, SOCK_STREAM, 0); CHECK(listener >= 0);
    struct sockaddr_in address; memset(&address, 0, sizeof(address));
    address.sin_family = AF_INET; CHECK(inet_pton(AF_INET, "127.0.0.1", &address.sin_addr) == 1);
    socklen_t length = sizeof(address);
    CHECK(bind(listener, (struct sockaddr *)&address, length) == 0 && listen(listener, 1) == 0);
    CHECK(getsockname(listener, (struct sockaddr *)&address, &length) == 0);
    CHECK(solaris_address_from_sockaddr((struct sockaddr *)&address, &env.target) == SOLARIS_OK);

    solaris_runtime_services_init(&env.services); env.services.context = &env; env.services.allocate = allocate;
    CHECK(solaris_budget_create(2u * PAYLOAD_BYTES, &env.services, &env.budget) == SOLARIS_OK);
    solaris_executor_options_t options = {.budget = env.budget, .services = &env.services, .queue_capacity = 8u, .resource_limit = 16u};
    CHECK(solaris_executor_create(&options, &env.owner) == SOLARIS_OK && solaris_executor_activate(env.owner, 1u) == SOLARIS_OK);
    CHECK(solaris_executor_post(env.owner, start, &env) == SOLARIS_OK);
    int peer = accept(listener, NULL, NULL); CHECK(peer >= 0);
    solaris_test_event_wait(&env.opened); CHECK(env.open_status == SOLARIS_OK);

    CHECK(solaris_executor_post(env.owner, pending_snapshot, &env) == SOLARIS_OK);
    solaris_test_event_wait(&env.opened);
    CHECK(send(peer, "!", 1u, 0) == 1);
    solaris_test_event_wait(&env.written); solaris_test_event_wait(&env.closed);
    CHECK(env.close_status == SOLARIS_ENOMEM);
    CHECK(env.write_status == SOLARIS_ENOMEM); /* was SOLARIS_ECANCELLED */

    close(peer); close(listener);
    CHECK(solaris_executor_quiesce(env.owner) == SOLARIS_OK && solaris_executor_destroy(env.owner) == SOLARIS_OK);
    CHECK(solaris_budget_used(env.budget) == 0u); solaris_budget_release(env.budget);
    solaris_test_event_destroy(&env.opened); solaris_test_event_destroy(&env.written); solaris_test_event_destroy(&env.closed);
    puts("TCP close cause: a pending write completes with the read-buffer ENOMEM that closed the stream");
    return 0;
}
#endif
