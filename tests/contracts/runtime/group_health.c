#include "runtime/config/manager_internal.h"
#include "runtime/config/health.h"
#include "support/runtime/event.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define CHECK(x) do { if (!(x)) { fprintf(stderr, "%s:%d: %s\n", __FILE__, __LINE__, #x); abort(); } } while (0)
#define URL "url=http://127.0.0.1/health,interval=1"

struct solaris_http_probe {
    solaris_dial_plan_t plan;
    solaris_http_probe_fn done;
    void *user;
};
enum { FAIRNESS_NODES = 17 };
typedef struct fixture {
    solaris_engine_t *engine;
    solaris_executor_t *owner;
    /* Active checks plus an old generation draining at reload. */
    solaris_http_probe_t fake[FAIRNESS_NODES][2];
    atomic_uint starts[FAIRNESS_NODES], cancels;
    atomic_uint_fast64_t clock;
    uint64_t leaves[FAIRNESS_NODES], revision;
    size_t leaf_count;
    solaris_prepared_config_t *prepared;
    solaris_status_t status;
    solaris_health_check_result_t check;
    solaris_test_event_t done;
    /* SELECTION runtime events; each is published before its count. Health
     * changes keep the last one, commits their first per-group reports. */
    solaris_event_t selection, snapshot[16];
    atomic_uint selections, snapshots;
} fixture_t;
static void on_event(void *context, const solaris_event_t *event)
{
    fixture_t *f = context;
    CHECK(event->kind != SOLARIS_EVENT_LISTENER);
    if (event->kind != SOLARIS_EVENT_SELECTION)
        return;
    CHECK(!event->operation_id && !event->listener_id && event->status == SOLARIS_OK);
    if (event->selection_reason == SOLARIS_SELECTION_CONFIG) {
        unsigned count = atomic_load(&f->snapshots);
        if (count < 16)
            f->snapshot[count] = *event;
        atomic_fetch_add(&f->snapshots, 1);
        return;
    }
    CHECK(event->selection_reason == SOLARIS_SELECTION_HEALTH);
    f->selection = *event;
    atomic_fetch_add(&f->selections, 1);
}
static uint64_t now_ns(void *context) { return atomic_load(&((fixture_t *)context)->clock); }
static void finish_fake(solaris_http_probe_t *probe, solaris_status_t status, uint64_t duration)
{
    CHECK(probe->done);
    solaris_http_probe_fn done = probe->done;
    void *user = probe->user;
    uint64_t node = probe->plan.node_id;
    probe->done = NULL;
    CHECK(solaris_dial_plan_release(&probe->plan) == SOLARIS_OK);
    solaris_http_probe_result_t result = {.node_id = node, .status = status, .duration_ns = duration};
    done(user, probe, &result);
}
static solaris_status_t fake_start(void *context, solaris_executor_t *owner, solaris_dial_plan_t *plan,
                                    const solaris_http_probe_options_t *options, solaris_http_probe_fn done,
                                    void *user, solaris_http_probe_t **out)
{
    fixture_t *f = context;
    CHECK(owner == f->owner && solaris_executor_is_owner(owner) && solaris_executor_id(owner) == 0);
    CHECK(!strcmp(options->url, "http://127.0.0.1/health") && options->timeout_ms == 100);
    CHECK(options->deadline_ns == solaris_executor_now_ns(owner) + UINT64_C(100000000));
    size_t index = 0;
    while (index < f->leaf_count && f->leaves[index] != plan->node_id)
        ++index;
    CHECK(index < f->leaf_count);
    solaris_http_probe_t *probe = &f->fake[index][0];
    if (probe->done)
        probe = &f->fake[index][1];
    CHECK(plan->node_id == f->leaves[index] && !probe->done);
    *probe = (solaris_http_probe_t){.plan = *plan, .done = done, .user = user};
    memset(plan, 0, sizeof(*plan));
    *out = probe;
    atomic_fetch_add(&f->starts[index], 1);
    return SOLARIS_OK;
}
static void fake_cancel(void *context, solaris_http_probe_t *probe)
{
    fixture_t *f = context;
    CHECK(solaris_executor_is_owner(f->owner));
    atomic_fetch_add(&f->cancels, 1);
    finish_fake(probe, SOLARIS_ECANCELLED, 0);
}
static void prepared(void *context, solaris_status_t status, solaris_prepared_config_t *config, const solaris_error_t *error)
{
    fixture_t *f = context;
    if (status != SOLARIS_OK)
        fprintf(stderr, "prepare failed: %s\n", error->message);
    CHECK(status == SOLARIS_OK && config);
    f->prepared = config;
}
static void committed(void *context, solaris_status_t status, const solaris_config_commit_result_t *result,
                      const solaris_error_t *error)
{
    uint64_t revision = result ? result->config_revision : 0;
    (void)error;
    fixture_t *f = context;
    CHECK(status == SOLARIS_OK && revision);
    f->revision = revision;
}
static void checked(void *context, solaris_status_t status, const solaris_health_check_result_t *result,
                    const solaris_error_t *error)
{
    fixture_t *f = context;
    f->status = status;
    CHECK((result != NULL) == (status == SOLARIS_OK));
    CHECK(status == SOLARIS_OK ? !error : error && error->code == status);
    if (result)
        f->check = *result;
    solaris_test_event_signal(&f->done);
}
static void controlled(void *context, solaris_status_t status, const solaris_control_result_t *result,
                        const solaris_error_t *error)
{
    fixture_t *f = context;
    (void)result;
    (void)error;
    f->status = status;
    solaris_test_event_signal(&f->done);
}
static void flush(fixture_t *f) { CHECK(solaris_engine_flush(f->engine, 5000, NULL) == SOLARIS_OK); }
static void wait_count(atomic_uint *value, unsigned count)
{
    for (size_t i = 0; i < 2000 && atomic_load(value) < count; ++i)
        uv_sleep(1);
    CHECK(atomic_load(value) == count);
}
typedef struct response {
    fixture_t *f;
    size_t node;
    solaris_status_t status;
    uint64_t latency_ns;
    solaris_test_event_t delivered;
} response_t;
static void answer(void *context, solaris_status_t status)
{
    CHECK(status == SOLARIS_OK);
    response_t *r = context;
    solaris_http_probe_t *probe = &r->f->fake[r->node][0];
    if (!probe->done)
        probe = &r->f->fake[r->node][1];
    finish_fake(probe, r->status, r->latency_ns);
    solaris_test_event_signal(&r->delivered);
}
static void respond(fixture_t *f, size_t node, solaris_status_t status, uint64_t latency_ns)
{
    response_t response = {.f = f, .node = node, .status = status, .latency_ns = latency_ns};
    CHECK(!solaris_test_event_init(&response.delivered, 0));
    CHECK(solaris_executor_post(f->owner, answer, &response) == SOLARIS_OK);
    solaris_test_event_wait(&response.delivered);
    solaris_test_event_destroy(&response.delivered);
}
static solaris_group_info_t group(fixture_t *f, const char *name, solaris_group_member_info_t *members, uint64_t *rev)
{
    solaris_control_snapshot_t *snapshot = NULL;
    solaris_control_info_t info;
    CHECK(solaris_engine_get_control_snapshot(f->engine, &snapshot, NULL) == SOLARIS_OK);
    CHECK(solaris_control_snapshot_get_info(snapshot, &info) == SOLARIS_OK);
    if (rev)
        *rev = info.selection_revision;
    solaris_group_info_t result = {0};
    for (size_t i = 0; i < info.group_count; ++i) {
        CHECK(solaris_control_snapshot_get_group(snapshot, i, &result) == SOLARIS_OK);
        if (strcmp(result.name, name))
            continue;
        if (members) {
            CHECK(result.member_count == 2);
            for (size_t j = 0; j < 2; ++j)
                CHECK(solaris_control_snapshot_get_group_member(snapshot, i, j, &members[j]) == SOLARIS_OK);
        }
        solaris_control_snapshot_release(snapshot);
        return result;
    }
    CHECK(0);
    return result;
}
static uint64_t wait_state(fixture_t *f, const char *name, size_t index, uint32_t state)
{
    for (size_t i = 0; i < 2000; ++i) {
        solaris_group_member_info_t members[2];
        uint64_t revision;
        (void)group(f, name, members, &revision);
        if (members[index].health.state == state)
            return revision;
        uv_sleep(1);
    }
    CHECK(0);
    return 0;
}
typedef struct plan_check {
    fixture_t *f;
    solaris_config_admission_t *admission;
    solaris_executor_t *owner;
    uint64_t group, node, revision;
} plan_check_t;
static void check_plan(void *context, solaris_status_t status)
{
    plan_check_t *probe = context;
    CHECK(status == SOLARIS_OK);
    solaris_flow_metadata_t flow = {0};
    CHECK(solaris_address_parse("leaf.example", 80, &flow.destination) == SOLARIS_OK);
    solaris_dial_plan_t plan;
    uint32_t caps;
    CHECK(solaris_config_admission_acquire_plan(probe->admission, probe->owner, probe->group, &flow, &plan, &caps) == SOLARIS_OK);
    CHECK(plan.node_id == probe->node && plan.selection_revision == probe->revision);
    CHECK(solaris_dial_plan_release(&plan) == SOLARIS_OK);
    solaris_test_event_signal(&probe->f->done);
}
static void verify_plan(fixture_t *f, solaris_config_admission_t *admission, unsigned worker, uint64_t group_id,
                        uint64_t node, uint64_t revision)
{
    plan_check_t probe = {f, admission, solaris_runtime_executor(f->engine, worker), group_id, node, revision};
    CHECK(solaris_executor_post(probe.owner, check_plan, &probe) == SOLARIS_OK);
    solaris_test_event_wait(&f->done);
}

static solaris_network_snapshot_t *make_network(uint64_t revision, uint64_t network_revision)
{
    solaris_network_options_t options;
    solaris_network_options_init(&options);
    options.revision = options.resolver_revision = revision;
    options.network_revision = network_revision;
    options.ipv4_available = 1;
    solaris_network_snapshot_t *network = NULL;
    CHECK(solaris_network_snapshot_create(&options, &network, NULL) == SOLARIS_OK);
    return network;
}
static void start_fixture(fixture_t *f, size_t leaf_count)
{
    f->leaf_count = leaf_count;
    CHECK(!solaris_test_event_init(&f->done, 0));
    for (size_t i = 0; i < f->leaf_count; ++i)
        atomic_init(&f->starts[i], 0);
    atomic_init(&f->cancels, 0);
    atomic_init(&f->selections, 0);
    atomic_init(&f->snapshots, 0);
    atomic_init(&f->clock, UINT64_C(1000000));
    solaris_runtime_services_t services;
    solaris_runtime_services_init(&services);
    services.context = f;
    services.now_ns = now_ns;
    solaris_engine_options_t options;
    solaris_engine_options_init(&options);
    options.io_workers = 2;
    solaris_host_t host = {.context = f, .on_event = on_event, .network = make_network(7, 42)};
    CHECK(solaris_runtime_create(&options, &host, &services, &f->engine, NULL) == SOLARIS_OK);
    solaris_network_snapshot_release(host.network);
    solaris_config_manager_t *manager;
    CHECK(solaris_config_manager_ensure(f->engine, &manager) == SOLARIS_OK);
    const solaris_health_probe_backend_t backend = {.context = f, .start = fake_start, .cancel = fake_cancel};
    CHECK(solaris_config_health_set_backend(manager, backend) == SOLARIS_OK);
    uint64_t operation;
    CHECK(solaris_engine_start(f->engine, &operation, NULL) == SOLARIS_OK);
    flush(f);
    f->owner = solaris_runtime_executor(f->engine, 0);
}
static void verify_fairness(void)
{
    fixture_t f = {0};
    start_fixture(&f, FAIRNESS_NODES);
    char config[1024] = "[General]\nconfig-version=1\nmode=direct\n[Proxy]\n";
    size_t used = strlen(config);
    for (size_t i = 0; i < FAIRNESS_NODES; ++i) {
        int length = snprintf(config + used, sizeof(config) - used, "N%zu=direct\n", i);
        CHECK(length > 0 && (size_t)length < sizeof(config) - used);
        used += (size_t)length;
    }
    const char group_header[] = "[Proxy Group]\nPool=fallback";
    CHECK(sizeof(group_header) <= sizeof(config) - used);
    memcpy(config + used, group_header, sizeof(group_header));
    used += sizeof(group_header) - 1;
    for (size_t i = 0; i < FAIRNESS_NODES; ++i) {
        int length = snprintf(config + used, sizeof(config) - used, ",N%zu", i);
        CHECK(length > 0 && (size_t)length < sizeof(config) - used);
        used += (size_t)length;
    }
    const char tail[] = "," URL ",timeout=100\n";
    CHECK(sizeof(tail) <= sizeof(config) - used);
    memcpy(config + used, tail, sizeof(tail));
    used += sizeof(tail) - 1;
    solaris_config_t *image = NULL;
    CHECK(solaris_config_compile_bytes(config, used, NULL, &image, NULL, NULL) == SOLARIS_OK);
    size_t count;
    const solaris_config_node_t *nodes = solaris_config_nodes(image, &count);
    CHECK(count > f.leaf_count);
    for (size_t i = 0; i < f.leaf_count; ++i)
        f.leaves[i] = nodes[count - f.leaf_count + i].id;
    uint64_t operation;
    CHECK(solaris_engine_prepare_config(f.engine, image, NULL, prepared, &f, &operation, NULL) == SOLARIS_OK);
    solaris_config_release(image);
    flush(&f);
    CHECK(solaris_engine_commit_config(f.engine, f.prepared, committed, &f, &operation, NULL) == SOLARIS_OK);
    solaris_prepared_config_release(f.prepared);
    flush(&f);
    for (size_t i = 0; i < 8; ++i) {
        wait_count(&f.starts[i], 1);
        respond(&f, i, SOLARIS_OK, UINT64_C(1000000));
    }
    for (size_t i = 8; i < 16; ++i)
        wait_count(&f.starts[i], 1);
    CHECK(!atomic_load(&f.starts[16]));
    /* The initial eight are now due again. The unserved leaf must get the
     * next slot rather than waiting behind another pass through those eight. */
    atomic_fetch_add(&f.clock, UINT64_C(2000000000));
    respond(&f, 8, SOLARIS_ETIMEDOUT, 0);
    wait_count(&f.starts[16], 1);
    for (size_t i = 0; i < 8; ++i)
        CHECK(atomic_load(&f.starts[i]) == 1);
    CHECK(solaris_engine_stop(f.engine, &operation, NULL) == SOLARIS_OK);
    flush(&f);
    CHECK(solaris_engine_destroy(f.engine, NULL) == SOLARIS_OK);
    solaris_test_event_destroy(&f.done);
}
int main(void)
{
    const char config[] = "[General]\nconfig-version=1\nmode=rule\n[Proxy]\nA=direct\nB=direct\n[Proxy Group]\n"
                          "Top=select,Auto\nManual=select,A,B\nAuto=url-test,Manual,B," URL ",timeout=100\n"
                          "Backup=fallback,Manual,B," URL ",timeout=200\n"
                          "Nested=fallback,Rotate,A," URL "\n"
                          "Rotate=load-balance,A,B," URL ",strategy=round-robin\n[Rule]\nFINAL,Top\n";
    fixture_t f = {0};
    start_fixture(&f, 2);
    uint64_t operation;
    solaris_config_t *image = NULL;
    CHECK(solaris_config_compile_bytes(config, sizeof(config) - 1u, NULL, &image, NULL, NULL) == SOLARIS_OK);
    size_t node_count;
    const solaris_config_node_t *nodes = solaris_config_nodes(image, &node_count);
    CHECK(node_count >= 3 && !strcmp(nodes[node_count - 2].name, "A") && !strcmp(nodes[node_count - 1].name, "B"));
    f.leaves[0] = nodes[node_count - 2].id;
    f.leaves[1] = nodes[node_count - 1].id;
    CHECK(solaris_engine_prepare_config(f.engine, image, NULL, prepared, &f, &operation, NULL) == SOLARIS_OK);
    flush(&f);
    CHECK(!atomic_load(&f.starts[0]) && !atomic_load(&f.starts[1]));
    CHECK(solaris_engine_commit_config(f.engine, f.prepared, committed, &f, &operation, NULL) == SOLARIS_OK);
    solaris_prepared_config_release(f.prepared);
    flush(&f);
    wait_count(&f.starts[0], 1);
    wait_count(&f.starts[1], 1);

    uint64_t initial_revision;
    uint64_t top = group(&f, "Top", NULL, &initial_revision).id;
    uint64_t manual = group(&f, "Manual", NULL, NULL).id;
    solaris_group_info_t balance = group(&f, "Rotate", NULL, NULL);
    CHECK(!balance.selected_id && !strcmp(balance.kind, "load-balance") && !strcmp(balance.strategy, "round-robin"));
    uint64_t rotate = balance.id;
    /* The commit reported every group with a selection (Rotate balances per
     * flow and has none). GLOBAL starts on the first configured group. */
    const char *const selectable[] = {"Top", "Manual", "Auto", "Backup", "Nested", "GLOBAL"};
    wait_count(&f.snapshots, 6);
    for (size_t i = 0; i < 6; ++i) {
        solaris_group_info_t info = group(&f, selectable[i], NULL, NULL);
        size_t n = 0;
        while (n < 6 && f.snapshot[n].group_id != info.id)
            ++n;
        CHECK(n < 6 && f.snapshot[n].selected_id == info.selected_id && f.snapshot[n].config_revision == f.revision &&
              f.snapshot[n].selection_revision == initial_revision && f.snapshot[n].state == SOLARIS_ENGINE_RUNNING);
    }
    CHECK(group(&f, "GLOBAL", NULL, NULL).selected_id == top);
    solaris_config_admission_t *initial, *latest;
    CHECK(solaris_config_admission_acquire(f.engine, f.revision, &initial) == SOLARIS_OK);
    for (unsigned worker = 0; worker < 2; ++worker) {
        verify_plan(&f, initial, worker, top, f.leaves[0], initial_revision);
        verify_plan(&f, initial, worker, rotate, f.leaves[0], initial_revision);
        verify_plan(&f, initial, worker, rotate, f.leaves[1], initial_revision);
    }
    CHECK(solaris_engine_select(f.engine, f.revision, rotate, f.leaves[0], controlled, &f, &operation, NULL) == SOLARIS_OK);
    solaris_test_event_wait(&f.done);
    CHECK(f.status == SOLARIS_ENOTSUP);

    CHECK(!atomic_load(&f.selections));
    respond(&f, 0, SOLARIS_EIO, 0);
    uint64_t failed_revision = wait_state(&f, "Auto", 0, SOLARIS_HEALTH_FAIL);
    CHECK(failed_revision == initial_revision + 1);
    /* Auto, Backup and Rotate changed in one publication: one coalesced
     * SELECTION event without a single group ID. */
    wait_count(&f.selections, 1);
    CHECK(f.selection.config_revision == f.revision && f.selection.selection_revision == failed_revision &&
          f.selection.group_id == 0 && !f.selection.selected_id && f.selection.state == SOLARIS_ENGINE_RUNNING);
    respond(&f, 1, SOLARIS_OK, UINT64_C(40000000));
    CHECK(wait_state(&f, "Rotate", 1, SOLARIS_HEALTH_PASS) == failed_revision);
    solaris_group_member_info_t nested[2];
    CHECK(group(&f, "Nested", nested, NULL).selected_id == rotate && nested[0].health.state == SOLARIS_HEALTH_PASS &&
          nested[0].health.latency_ns == UINT64_C(40000000) && nested[1].health.state == SOLARIS_HEALTH_FAIL);
    solaris_group_info_t automatic = group(&f, "Auto", NULL, NULL);
    CHECK(automatic.selected_id == f.leaves[1] && automatic.selection_reason == SOLARIS_SELECTION_HEALTH);
    CHECK(group(&f, "Backup", NULL, NULL).selected_id == f.leaves[1]);
    CHECK(solaris_config_admission_acquire(f.engine, f.revision, &latest) == SOLARIS_OK);
    for (unsigned worker = 0; worker < 2; ++worker) {
        verify_plan(&f, initial, worker, top, f.leaves[0], initial_revision);
        verify_plan(&f, latest, worker, top, f.leaves[1], failed_revision);
        verify_plan(&f, latest, worker, rotate, f.leaves[1], failed_revision);
    }
    solaris_config_admission_release(initial);
    solaris_config_admission_release(latest);

    CHECK(solaris_engine_check_now(f.engine, f.revision, automatic.id, checked, &f, &operation, NULL) == SOLARIS_OK);
    wait_count(&f.starts[0], 2);
    wait_count(&f.starts[1], 2);
    respond(&f, 0, SOLARIS_EIO, 0);
    respond(&f, 1, SOLARIS_OK, UINT64_C(20000000));
    solaris_test_event_wait(&f.done);
    CHECK(f.status == SOLARIS_OK && f.check.config_revision == f.revision && f.check.target_id == automatic.id &&
          f.check.passed == 1 && f.check.failed == 1);
    solaris_group_member_info_t members[2];
    uint64_t latency_revision;
    (void)group(&f, "Rotate", members, &latency_revision);
    CHECK(latency_revision == failed_revision && !members[0].alive && members[1].alive &&
          members[1].health.latency_ns == UINT64_C(20000000) && members[1].health.check_revision == 4u);

    CHECK(solaris_engine_select(f.engine, f.revision, manual, f.leaves[1], controlled, &f, &operation, NULL) == SOLARIS_OK);
    solaris_test_event_wait(&f.done);
    CHECK(f.status == SOLARIS_OK);
    flush(&f);
    /* Latency-only updates and the host's own select raise no SELECTION event. */
    CHECK(atomic_load(&f.selections) == 1);
    uint64_t manual_revision;
    solaris_group_info_t backup = group(&f, "Backup", NULL, &manual_revision);
    CHECK(backup.selected_id == manual && backup.reason_revision == manual_revision && manual_revision == failed_revision + 1);

    /* A distinct snapshot with the host's original physical network revision
     * preserves measurements, the alive set, and the pending periodic dates. */
    solaris_config_prepare_options_t prepare_options;
    solaris_config_prepare_options_init(&prepare_options);
    prepare_options.network = make_network(8, 42);
    CHECK(solaris_engine_prepare_config(f.engine, image, &prepare_options, prepared, &f, &operation, NULL) == SOLARIS_OK);
    solaris_network_snapshot_release(prepare_options.network);
    flush(&f);
    CHECK(solaris_engine_commit_config(f.engine, f.prepared, committed, &f, &operation, NULL) == SOLARIS_OK);
    solaris_prepared_config_release(f.prepared);
    flush(&f);
    uint64_t kept_revision;
    (void)group(&f, "Rotate", members, &kept_revision);
    CHECK(kept_revision == manual_revision + 1 && !members[0].alive && members[1].alive &&
          members[1].health.state == SOLARIS_HEALTH_PASS && members[1].health.latency_ns == UINT64_C(20000000) &&
          members[1].health.check_revision == 4u);
    CHECK(atomic_load(&f.starts[0]) == 2 && atomic_load(&f.starts[1]) == 2);

    CHECK(solaris_engine_check_now(f.engine, f.revision, f.leaves[0], checked, &f, &operation, NULL) == SOLARIS_OK);
    wait_count(&f.starts[0], 3);
    CHECK(solaris_engine_cancel(f.engine, operation, NULL) == SOLARIS_OK);
    solaris_test_event_wait(&f.done);
    CHECK(f.status == SOLARIS_ECANCELLED && !atomic_load(&f.cancels));

    /* Preparing a new physical network leaves the active probe and PASS
     * result alone. Only publication resets health and immediately rechecks. */
    uint64_t previous_config = f.revision;
    prepare_options.network = make_network(9, 43);
    CHECK(solaris_engine_prepare_config(f.engine, image, &prepare_options, prepared, &f, &operation, NULL) == SOLARIS_OK);
    solaris_network_snapshot_release(prepare_options.network);
    flush(&f);
    (void)group(&f, "Rotate", members, NULL);
    CHECK(!atomic_load(&f.cancels) && atomic_load(&f.starts[0]) == 3 && atomic_load(&f.starts[1]) == 2 &&
          members[1].health.state == SOLARIS_HEALTH_PASS);
    CHECK(solaris_engine_commit_config(f.engine, f.prepared, committed, &f, &operation, NULL) == SOLARIS_OK);
    solaris_prepared_config_release(f.prepared);
    flush(&f);
    CHECK(f.revision > previous_config);
    wait_count(&f.cancels, 1);
    wait_count(&f.starts[0], 4);
    wait_count(&f.starts[1], 3);
    uint64_t reset_revision;
    (void)group(&f, "Rotate", members, &reset_revision);
    CHECK(reset_revision == kept_revision + 1 && members[0].alive && members[1].alive &&
          members[0].health.state == SOLARIS_HEALTH_UNKNOWN && members[1].health.state == SOLARIS_HEALTH_UNKNOWN &&
          !members[0].health.check_revision && !members[1].health.check_revision);
    CHECK(solaris_engine_check_now(f.engine, previous_config, rotate, checked, &f, &operation, NULL) == SOLARIS_OK);
    solaris_test_event_wait(&f.done);
    CHECK(f.status == SOLARIS_EAGAIN);
    respond(&f, 0, SOLARIS_OK, UINT64_C(10000000));
    respond(&f, 1, SOLARIS_OK, UINT64_C(15000000));
    CHECK(wait_state(&f, "Rotate", 1, SOLARIS_HEALTH_PASS) == reset_revision);

    /* Omitting a snapshot on subsequent prepares inherits the committed
     * network, not the older snapshot originally passed to engine creation. */
    CHECK(solaris_engine_prepare_config(f.engine, image, NULL, prepared, &f, &operation, NULL) == SOLARIS_OK);
    solaris_config_release(image);
    flush(&f);
    CHECK(solaris_engine_commit_config(f.engine, f.prepared, committed, &f, &operation, NULL) == SOLARIS_OK);
    solaris_prepared_config_release(f.prepared);
    flush(&f);
    (void)group(&f, "Rotate", members, NULL);
    CHECK(members[1].health.state == SOLARIS_HEALTH_PASS && members[1].health.latency_ns == UINT64_C(15000000));
    CHECK(atomic_load(&f.starts[0]) == 4 && atomic_load(&f.starts[1]) == 3);
    /* A group's check covers one path per member: Auto's member Manual now
     * routes to B, so only B is probed, once, and counted once. */
    CHECK(solaris_engine_check_now(f.engine, f.revision, automatic.id, checked, &f, &operation, NULL) == SOLARIS_OK);
    wait_count(&f.starts[1], 4);
    respond(&f, 1, SOLARIS_OK, UINT64_C(5000000));
    solaris_test_event_wait(&f.done);
    CHECK(f.status == SOLARIS_OK && f.check.passed == 1 && !f.check.failed && atomic_load(&f.starts[0]) == 4);
    (void)group(&f, "Auto", members, NULL);
    CHECK(members[0].id == manual && members[0].health.latency_ns == UINT64_C(5000000) &&
          members[1].health.latency_ns == UINT64_C(5000000));
    CHECK(solaris_engine_check_now(f.engine, f.revision, f.leaves[0], checked, &f, &operation, NULL) == SOLARIS_OK);
    wait_count(&f.starts[0], 5);
    CHECK(solaris_engine_stop(f.engine, &operation, NULL) == SOLARIS_OK);
    flush(&f);
    solaris_test_event_wait(&f.done);
    CHECK(f.status == SOLARIS_ECANCELLED && atomic_load(&f.cancels) == 2);
    CHECK(solaris_engine_destroy(f.engine, NULL) == SOLARIS_OK);
    solaris_test_event_destroy(&f.done);
    verify_fairness();
    puts("group health: prepare/commit, dedup, worker revisions, pinning, refresh, reset, reload, stop and scheduling fairness passed");
    return 0;
}
