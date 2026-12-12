/* Public-SDK contract for the one-call apply, runtime events delivered through
 * on_event (including the selections a commit reports), live listener state
 * in the control snapshot, build contents and log text. A packet source
 * whose host end disappears must surface as exactly one LISTENER event and a
 * FAILED listener, never as an operation. */
#include <solaris/core.h>
#include <fcntl.h>
#include <pthread.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

#define CHECK(x)                                                                \
    do {                                                                        \
        if (!(x)) {                                                             \
            fprintf(stderr, "%s:%d: %s\n", __FILE__, __LINE__, #x);             \
            abort();                                                            \
        }                                                                       \
    } while (0)

enum { EVENT_CAPACITY = 64 };

typedef struct fixture {
    pthread_mutex_t mutex;
    solaris_event_t events[EVENT_CAPACITY];
    size_t count;
} fixture_t;

typedef struct applied {
    atomic_int calls;
    solaris_status_t status;
    uint64_t revision;
    solaris_error_t error;
} applied_t;

static void on_event(void *context, const solaris_event_t *event)
{
    fixture_t *f = context;
    pthread_mutex_lock(&f->mutex);
    CHECK(f->count < EVENT_CAPACITY);
    f->events[f->count++] = *event;
    pthread_mutex_unlock(&f->mutex);
}

static size_t count_kind(fixture_t *f, solaris_event_kind_t kind, solaris_event_t *last)
{
    size_t n = 0;
    pthread_mutex_lock(&f->mutex);
    for (size_t i = 0; i < f->count; ++i)
        if (f->events[i].kind == kind) {
            ++n;
            if (last)
                *last = f->events[i];
        }
    pthread_mutex_unlock(&f->mutex);
    return n;
}

static int find_operation(fixture_t *f, uint64_t id, solaris_event_t *out)
{
    int found = 0;
    pthread_mutex_lock(&f->mutex);
    for (size_t i = 0; i < f->count; ++i)
        if (f->events[i].kind == SOLARIS_EVENT_OPERATION && f->events[i].operation_id == id) {
            *out = f->events[i];
            ++found;
        }
    pthread_mutex_unlock(&f->mutex);
    return found;
}

static void on_applied(void *context, solaris_status_t status, const solaris_config_commit_result_t *result,
                       const solaris_error_t *error)
{
    applied_t *a = context;
    /* The common callback shape: a result only on success, an error only on failure. */
    CHECK((status == SOLARIS_OK) == (result != NULL) && (status == SOLARIS_OK) == (error == NULL));
    a->status = status;
    a->revision = result ? result->config_revision : 0;
    if (error) {
        CHECK(error->code == status);
        a->error = *error;
    }
    CHECK(atomic_fetch_add(&a->calls, 1) == 0);
}

static void on_prepared(void *context, solaris_status_t status, solaris_prepared_config_t *prepared,
                        const solaris_error_t *error)
{
    if (error)
        fprintf(stderr, "prepare: %d %s\n", (int)status, error->message);
    CHECK(status == SOLARIS_OK && prepared && !error);
    *(solaris_prepared_config_t **)context = prepared;
}

/* These configurations have one group, the generated GLOBAL (DIRECT, REJECT):
 * every commit reports it once, on its first member. */
static size_t global_snapshots(fixture_t *f, uint64_t global, uint64_t direct)
{
    size_t n = 0;
    pthread_mutex_lock(&f->mutex);
    for (size_t i = 0; i < f->count; ++i) {
        const solaris_event_t *e = &f->events[i];
        if (e->kind != SOLARIS_EVENT_SELECTION)
            continue;
        CHECK(e->selection_reason == SOLARIS_SELECTION_CONFIG && e->group_id == global && e->selected_id == direct);
        CHECK(e->config_revision && e->selection_revision && !e->operation_id && !e->listener_id);
        ++n;
    }
    pthread_mutex_unlock(&f->mutex);
    return n;
}

static void wait_listener_events(fixture_t *f, size_t count)
{
    for (int i = 0; i < 500 && count_kind(f, SOLARIS_EVENT_LISTENER, NULL) < count; ++i)
        nanosleep(&(struct timespec){.tv_nsec = 10000000}, NULL);
    CHECK(count_kind(f, SOLARIS_EVENT_LISTENER, NULL) == count);
}

static solaris_config_t *compile(const char *text)
{
    solaris_config_t *image = NULL;
    solaris_diagnostics_t *diagnostics = NULL;
    solaris_status_t rc = solaris_config_compile_bytes(text, strlen(text), NULL, &image, &diagnostics, NULL);
    for (size_t i = 0; i < solaris_diagnostics_count(diagnostics); ++i) {
        solaris_config_diagnostic_t item;
        CHECK(solaris_diagnostics_get(diagnostics, i, &item) == SOLARIS_OK);
        fprintf(stderr, "%u:%u %s\n", item.line, item.column, item.message);
    }
    solaris_diagnostics_release(diagnostics);
    CHECK(rc == SOLARIS_OK && image);
    return image;
}

/* Apply and wait for both the typed callback and the OPERATION event. */
static solaris_status_t apply(solaris_engine_t *engine, fixture_t *f, solaris_config_t *image,
                              const solaris_config_prepare_options_t *options, applied_t *a)
{
    memset(a, 0, sizeof(*a));
    atomic_init(&a->calls, 0);
    uint64_t id = 0;
    CHECK(solaris_engine_apply_config(engine, image, options, on_applied, a, &id, NULL) == SOLARIS_OK && id);
    CHECK(solaris_engine_flush(engine, 10000, NULL) == SOLARIS_OK);
    CHECK(atomic_load(&a->calls) == 1);
    solaris_event_t event;
    CHECK(find_operation(f, id, &event) == 1);
    CHECK(event.operation == SOLARIS_OPERATION_CONFIG_APPLY && event.status == a->status);
    CHECK(event.config_revision == a->revision && !event.listener_id && !event.group_id);
    return a->status;
}

static void active_listener(solaris_engine_t *engine, uint64_t revision, solaris_config_listener_info_t *out)
{
    solaris_control_snapshot_t *snapshot = NULL;
    solaris_control_info_t info;
    CHECK(solaris_engine_get_control_snapshot(engine, &snapshot, NULL) == SOLARIS_OK);
    CHECK(solaris_control_snapshot_get_info(snapshot, &info) == SOLARIS_OK);
    CHECK(info.config_revision == revision && info.listener_count == 1);
    CHECK(solaris_control_snapshot_get_listener(snapshot, 0, out) == SOLARIS_OK);
    CHECK(solaris_control_snapshot_get_listener(snapshot, 1, out) == SOLARIS_EINVAL);
    CHECK(solaris_control_snapshot_get_listener(snapshot, 0, out) == SOLARIS_OK);
    solaris_control_snapshot_release(snapshot);
}

static void build_contents(void)
{
    size_t count = solaris_build_module_count();
    int tun_feature = 0, tun_listener = 0, direct = 0;
    solaris_module_kind_t previous = 0;
    for (size_t i = 0; i < count; ++i) {
        solaris_module_info_t module;
        memset(&module, 0xa5, sizeof(module));
        CHECK(solaris_build_get_module(i, &module) == SOLARIS_OK);
        CHECK(module.kind >= SOLARIS_MODULE_FEATURE && module.kind <= SOLARIS_MODULE_PLUGIN);
        CHECK(module.kind >= previous); /* grouped by kind */
        previous = module.kind;
        size_t length = strnlen(module.name, sizeof(module.name));
        CHECK(length > 0 && length < sizeof(module.name));
        tun_feature |= module.kind == SOLARIS_MODULE_FEATURE && !strcmp(module.name, "tun_lwip");
        tun_listener |= module.kind == SOLARIS_MODULE_LISTENER && !strcmp(module.name, "tun");
        direct |= module.kind == SOLARIS_MODULE_OUTBOUND && !strcmp(module.name, "direct");
    }
    CHECK(tun_feature && tun_listener && direct);
    solaris_module_info_t module;
    CHECK(solaris_build_get_module(count, &module) == SOLARIS_EINVAL);
    CHECK(solaris_build_get_module(0, NULL) == SOLARIS_EINVAL);
}

static void log_text(void)
{
    CHECK(!strcmp(solaris_log_level_string(SOLARIS_LOG_ERROR), "error"));
    CHECK(!strcmp(solaris_log_level_string(0), "unknown"));
    CHECK(!strcmp(solaris_log_event_string(SOLARIS_LOG_COMMIT), "configuration commit"));
    CHECK(!strcmp(solaris_log_event_string(99), "unknown"));
}

int main(void)
{
    build_contents();
    log_text();

    static const char text[] = "[General]\nconfig-version = 1\n"
                               "[Listener]\ntun0 = tun, stack=lwip, inet4=198.19.0.1/16\n"
                               "[Rule]\nFINAL,DIRECT\n";
    solaris_config_t *image = compile(text);
    solaris_config_listener_info_t compiled;
    CHECK(solaris_config_get_listener(image, 0, &compiled) == SOLARIS_OK);
    CHECK(compiled.state == SOLARIS_LISTENER_INACTIVE && compiled.last_error == SOLARIS_OK);

    fixture_t f;
    memset(&f, 0, sizeof(f));
    CHECK(pthread_mutex_init(&f.mutex, NULL) == 0);
    solaris_host_t host = {.context = &f, .on_event = on_event};
    solaris_engine_t *engine = NULL;
    CHECK(solaris_engine_create(NULL, &host, &engine, NULL) == SOLARIS_OK);

    /* Apply follows the common acceptance rule: rejected before start. */
    uint64_t id = 7;
    CHECK(solaris_engine_apply_config(engine, image, NULL, NULL, NULL, &id, NULL) == SOLARIS_ECLOSED && !id);
    CHECK(solaris_engine_start(engine, &id, NULL) == SOLARIS_OK);
    CHECK(solaris_engine_flush(engine, 5000, NULL) == SOLARIS_OK);

    /* A failing apply reports through its callback and keeps nothing active. */
    applied_t a;
    CHECK(apply(engine, &f, image, NULL, &a) == SOLARIS_EINVAL && a.error.message[0]);
    solaris_control_snapshot_t *none = NULL;
    CHECK(solaris_engine_get_control_snapshot(engine, &none, NULL) == SOLARIS_ECLOSED && !none);

    int pair[2];
    CHECK(socketpair(AF_UNIX, SOCK_STREAM, 0, pair) == 0);
    CHECK(fcntl(pair[0], F_SETFL, fcntl(pair[0], F_GETFL) | O_NONBLOCK) == 0);
    solaris_config_packet_source_t device = {.listener_id = compiled.id,
                                             .kind = SOLARIS_PACKET_SOURCE_FD,
                                             .fd = pair[0],
                                             .framing = SOLARIS_PACKET_FRAMING_IP};
    solaris_config_prepare_options_t options;
    solaris_config_prepare_options_init(&options);
    options.packet_sources = &device;
    options.packet_source_count = 1;
    CHECK(apply(engine, &f, image, &options, &a) == SOLARIS_OK && a.revision);
    uint64_t revision = a.revision;
    solaris_config_listener_info_t listener;
    active_listener(engine, revision, &listener);
    CHECK(listener.id == compiled.id && listener.source_generation);
    CHECK(listener.state == SOLARIS_LISTENER_ACTIVE && listener.last_error == SOLARIS_OK);
    CHECK(count_kind(&f, SOLARIS_EVENT_LISTENER, NULL) == 0);
    solaris_control_snapshot_t *control = NULL;
    solaris_group_info_t global;
    solaris_config_node_info_t direct;
    CHECK(solaris_engine_get_control_snapshot(engine, &control, NULL) == SOLARIS_OK);
    CHECK(solaris_control_snapshot_get_group(control, 0, &global) == SOLARIS_OK && !strcmp(global.name, "GLOBAL"));
    CHECK(solaris_control_snapshot_get_node(control, 0, &direct) == SOLARIS_OK && !strcmp(direct.name, "DIRECT"));
    CHECK(global.selected_id == direct.id);
    solaris_control_snapshot_release(control);
    for (int i = 0; i < 500 && !global_snapshots(&f, global.id, direct.id); ++i)
        nanosleep(&(struct timespec){.tv_nsec = 10000000}, NULL);
    solaris_event_t snapshot;
    CHECK(global_snapshots(&f, global.id, direct.id) == 1 && count_kind(&f, SOLARIS_EVENT_SELECTION, &snapshot) == 1);
    CHECK(snapshot.config_revision == revision && snapshot.state == SOLARIS_ENGINE_RUNNING);

    /* Cancelling an apply never reports a committed revision as uncommitted.
     * The same device (fd number and revision) keeps the running source. */
    applied_t cancelled;
    memset(&cancelled, 0, sizeof(cancelled));
    atomic_init(&cancelled.calls, 0);
    CHECK(solaris_engine_apply_config(engine, image, &options, on_applied, &cancelled, &id, NULL) == SOLARIS_OK);
    solaris_status_t cancel = solaris_engine_cancel(engine, id, NULL);
    CHECK(cancel == SOLARIS_OK || cancel == SOLARIS_ECLOSED);
    CHECK(solaris_engine_flush(engine, 10000, NULL) == SOLARIS_OK && atomic_load(&cancelled.calls) == 1);
    CHECK(cancelled.status == SOLARIS_OK ? cancelled.revision > revision
                                         : cancelled.status == SOLARIS_ECANCELLED && !cancelled.revision);
    if (cancelled.status == SOLARIS_OK)
        revision = cancelled.revision;
    active_listener(engine, revision, &listener);
    CHECK(listener.state == SOLARIS_LISTENER_ACTIVE && listener.source_generation);

    /* The host end disappears: the device reads EOF and the core reports it. */
    CHECK(close(pair[1]) == 0);
    solaris_event_t failure;
    wait_listener_events(&f, 1);
    CHECK(count_kind(&f, SOLARIS_EVENT_LISTENER, &failure) == 1);
    CHECK(failure.listener_id == compiled.id && failure.config_revision == revision);
    CHECK(failure.status != SOLARIS_OK && failure.state == SOLARIS_ENGINE_RUNNING);
    CHECK(!failure.operation_id && !failure.operation && !failure.group_id && failure.monotonic_time_ns);
    active_listener(engine, revision, &listener);
    CHECK(listener.state == SOLARIS_LISTENER_FAILED && listener.last_error == failure.status);

    /* The failure is reported once; stop ends the configuration without
     * presenting the requested close as another failure. */
    CHECK(solaris_engine_stop(engine, &id, NULL) == SOLARIS_OK);
    CHECK(solaris_engine_flush(engine, 10000, NULL) == SOLARIS_OK);
    CHECK(count_kind(&f, SOLARIS_EVENT_LISTENER, NULL) == 1);
    CHECK(close(pair[0]) == 0);

    /* A device that dies while its configuration is only a candidate is
     * reported once that candidate is committed. Callbacks are optional: a
     * prepare without one has its candidate released by the core. */
    CHECK(solaris_engine_start(engine, &id, NULL) == SOLARIS_OK);
    CHECK(solaris_engine_flush(engine, 5000, NULL) == SOLARIS_OK);
    CHECK(socketpair(AF_UNIX, SOCK_STREAM, 0, pair) == 0);
    CHECK(fcntl(pair[0], F_SETFL, fcntl(pair[0], F_GETFL) | O_NONBLOCK) == 0);
    device.fd = pair[0];
    /* Listener-free: a released TUN candidate drains asynchronously, and one
     * worker cannot hold two TUN stacks at once. */
    solaris_config_t *bare = compile("[General]\nconfig-version = 1\n[Rule]\nFINAL,DIRECT\n");
    CHECK(solaris_engine_prepare_config(engine, bare, NULL, NULL, NULL, &id, NULL) == SOLARIS_OK);
    solaris_config_release(bare);
    CHECK(solaris_engine_flush(engine, 10000, NULL) == SOLARIS_OK);
    solaris_event_t event;
    CHECK(find_operation(&f, id, &event) == 1 && event.status == SOLARIS_OK);
    solaris_prepared_config_t *candidate = NULL;
    CHECK(solaris_engine_prepare_config(engine, image, &options, on_prepared, &candidate, &id, NULL) == SOLARIS_OK);
    CHECK(solaris_engine_flush(engine, 10000, NULL) == SOLARIS_OK && candidate);
    CHECK(close(pair[1]) == 0);
    nanosleep(&(struct timespec){.tv_nsec = 200000000}, NULL); /* let the candidate's device read EOF */
    CHECK(solaris_engine_commit_config(engine, candidate, NULL, NULL, &id, NULL) == SOLARIS_OK);
    solaris_prepared_config_release(candidate);
    CHECK(solaris_engine_flush(engine, 10000, NULL) == SOLARIS_OK);
    CHECK(find_operation(&f, id, &event) == 1 && event.operation == SOLARIS_OPERATION_CONFIG_COMMIT);
    CHECK(event.status == SOLARIS_OK && event.config_revision > revision);
    wait_listener_events(&f, 2);
    CHECK(count_kind(&f, SOLARIS_EVENT_LISTENER, &failure) == 2);
    CHECK(failure.listener_id == compiled.id && failure.config_revision == event.config_revision);
    active_listener(engine, event.config_revision, &listener);
    CHECK(listener.state == SOLARIS_LISTENER_FAILED && listener.last_error == failure.status);
    CHECK(solaris_engine_stop(engine, &id, NULL) == SOLARIS_OK);
    CHECK(solaris_engine_flush(engine, 10000, NULL) == SOLARIS_OK);
    CHECK(count_kind(&f, SOLARIS_EVENT_LISTENER, NULL) == 2);
    CHECK(global_snapshots(&f, global.id, direct.id) >= 1);
    CHECK(solaris_engine_destroy(engine, NULL) == SOLARIS_OK);
    CHECK(close(pair[0]) == 0);
    solaris_config_release(image);
    CHECK(pthread_mutex_destroy(&f.mutex) == 0);
    puts("runtime events contract passed");
    return 0;
}
