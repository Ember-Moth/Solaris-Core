#ifndef _GNU_SOURCE
#define _GNU_SOURCE 1 /* SO_MARK */
#endif
#include <solaris/config.h>
#include <errno.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/socket.h>

#define CHECK(x) do { if (!(x)) { fprintf(stderr, "%s:%d: %s\n", __FILE__, __LINE__, #x); abort(); } } while (0)

typedef struct result {
    solaris_prepared_config_t *prepared;
    solaris_status_t status;
    solaris_error_t error;
} result_t;
static atomic_uint marked[2][2];

static solaris_status_t mark_socket(void *context, solaris_socket_token_t *token,
    uintptr_t handle, uint32_t family, uint32_t kind)
{
    (void)context;
    CHECK(family == SOLARIS_SOCKET_FAMILY_IPV4 || family == SOLARIS_SOCKET_FAMILY_IPV6);
    CHECK(kind == SOLARIS_SOCKET_POLICY_TCP || kind == SOLARIS_SOCKET_POLICY_UDP);
    unsigned mark = 2;
    if (setsockopt((int)handle, SOL_SOCKET, SO_MARK, &mark, sizeof(mark)) < 0) {
        perror("socket policy SO_MARK");
        return SOLARIS_EACCESS;
    }
    atomic_fetch_add_explicit(&marked[family == SOLARIS_SOCKET_FAMILY_IPV6][kind == SOLARIS_SOCKET_POLICY_UDP],
                              1u, memory_order_relaxed);
    CHECK(solaris_socket_policy_complete(token, SOLARIS_OK) == SOLARIS_OK);
    return SOLARIS_OK;
}

static void cancel_socket(void *context, solaris_socket_token_t *token)
{
    (void)context; (void)token; /* start returns no pending host work. */
}

static void prepared(void *context, solaris_status_t status, solaris_prepared_config_t *config,
    const solaris_error_t *error)
{
    result_t *out = context;
    *out = (result_t){.prepared = config, .status = status, .error = *error};
}

static void committed(void *context, solaris_status_t status, const solaris_config_commit_result_t *result,
                      const solaris_error_t *error)
{
    uint64_t revision = result ? result->config_revision : 0;
    result_t *out = context;
    (void)revision;
    out->status = status;
    out->error = error ? *error : (solaris_error_t){0};
}

static void check(solaris_status_t status, const solaris_error_t *error, const char *step)
{
    if (status == SOLARIS_OK) return;
    fprintf(stderr, "%s failed (%d): %s\n", step, (int)status, error->message);
    exit(1);
}

int main(int argc, char **argv)
{
    CHECK(argc == 2);
    solaris_error_t error = {0};
    solaris_config_t *image = NULL;
    solaris_diagnostics_t *diag = NULL;
    solaris_status_t status = solaris_config_compile_file(argv[1], NULL, &image, &diag, &error);
    for (size_t i = 0; i < solaris_diagnostics_count(diag); ++i) {
        solaris_config_diagnostic_t item;
        CHECK(solaris_diagnostics_get(diag, i, &item) == SOLARIS_OK);
        fprintf(stderr, "%s:%u: %s\n", item.path, item.line, item.message);
    }
    solaris_diagnostics_release(diag);
    check(status, &error, "compile");
    solaris_network_options_t network;
    solaris_network_options_init(&network);
    network.revision = network.network_revision = network.resolver_revision = 1;
    network.ipv4_available = network.ipv6_available = 1;
    network.socket_policy = (solaris_socket_policy_t){.start = mark_socket, .cancel = cancel_socket};
    solaris_network_snapshot_t *snapshot = NULL;
    status = solaris_network_snapshot_create(&network, &snapshot, &error);
    check(status, &error, "network snapshot");
    solaris_engine_options_t engine_options;
    solaris_engine_options_init(&engine_options);
    engine_options.io_workers = 2;
    solaris_engine_t *engine = NULL;
    CHECK(solaris_engine_create(&engine_options, NULL, &engine, NULL) == SOLARIS_OK);
    uint64_t op;
    CHECK(solaris_engine_start(engine, &op, NULL) == SOLARIS_OK);
    CHECK(solaris_engine_flush(engine, 5000, NULL) == SOLARIS_OK);
    solaris_config_prepare_options_t options;
    solaris_config_prepare_options_init(&options);
    options.network = snapshot;
    options.fakeip_flags = SOLARIS_FAKEIP_HOST_DIRTY_RECORDED | SOLARIS_FAKEIP_HOST_FRESH_POOL;
    result_t result = {.status = SOLARIS_EAGAIN};
    status = solaris_engine_prepare_config(engine, image, &options, prepared, &result, &op, &error);
    check(status, &error, "submit prepare");
    solaris_config_release(image);
    solaris_network_snapshot_release(snapshot);
    CHECK(solaris_engine_flush(engine, 5000, NULL) == SOLARIS_OK);
    check(result.status, &result.error, "prepare");
    CHECK(result.prepared);
    result.status = SOLARIS_EAGAIN;
    status = solaris_engine_commit_config(engine, result.prepared, committed, &result, &op, &error);
    check(status, &error, "submit commit");
    solaris_prepared_config_release(result.prepared);
    CHECK(solaris_engine_flush(engine, 5000, NULL) == SOLARIS_OK);
    check(result.status, &result.error, "commit");
    puts("READY");
    CHECK(fflush(stdout) == 0);
    CHECK(getchar() == '\n');
    CHECK(solaris_engine_stop(engine, &op, NULL) == SOLARIS_OK);
    CHECK(solaris_engine_flush(engine, 5000, NULL) == SOLARIS_OK);
    CHECK(solaris_engine_destroy(engine, NULL) == SOLARIS_OK);
    for (unsigned family = 0; family < 2u; ++family)
        for (unsigned kind = 0; kind < 2u; ++kind)
            CHECK(atomic_load_explicit(&marked[family][kind], memory_order_relaxed) > 0u);
    puts("PASS: public socket-policy hook marked both families and transports; SDK drained");
    return 0;
}
