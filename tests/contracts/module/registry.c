#include <solaris/core.h>
#include "contracts/module/module.h"
#include "contracts/inbound/tun_stack.h"
#include "transport/tls/roots.h"
#include "runtime/engine/internal.h"
#include "runtime/config/service.h"
#include "runtime/config/control.h"
#include "solaris_builtin_modules.h"
#include "support/runtime/event.h"
#include "support/outbound/view.h"
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define CHECK(x) do { if (!(x)) { fprintf(stderr, "%s:%d: %s\n", __FILE__, __LINE__, #x); abort(); } } while (0)

static atomic_uint configs, states, retires, destroys;
typedef struct test_state {
    solaris_outbound_t outbound;
    solaris_scope_t *scope;
    solaris_deferred_t release;
    unsigned value;
    int retired;
} test_state_t;
static uint32_t test_caps(void *context)
{
    test_state_t *state = context;
    CHECK(solaris_executor_is_owner(state->outbound.owner));
    CHECK(state->value == 7u || state->value == 14u);
    return state->retired ? 0u : SOLARIS_OUTBOUND_STREAM;
}
static solaris_status_t test_stream(void *context, const solaris_address_t *address,
                                    const solaris_stream_callbacks_t *callbacks, void *user, solaris_stream_t **out)
{
    (void)address; (void)callbacks; (void)user; (void)out;
    return ((test_state_t *)context)->retired ? SOLARIS_ECLOSED : SOLARIS_EACCESS;
}
static solaris_status_t test_datagram(void *context, uint32_t family,
                                      const solaris_datagram_callbacks_t *callbacks, void *user, solaris_datagram_t **out)
{
    (void)context; (void)family; (void)callbacks; (void)user; (void)out;
    return SOLARIS_ENOTSUP;
}
static void release_lease(void *context)
{
    test_state_t *state = context;
    solaris_scope_release(state->scope);
}
static void test_retire(void *context)
{
    test_state_t *state = context;
    CHECK(!state->retired);
    state->retired = 1;
    atomic_fetch_add(&retires, 1u);
    state->release.run = release_lease; state->release.context = state;
    CHECK(solaris_executor_defer(state->outbound.owner, &state->release) == SOLARIS_OK);
}
static const solaris_outbound_ops_t test_ops = {test_caps, test_stream, test_datagram, test_retire, NULL};
static solaris_status_t test_compile(const solaris_config_view_t *view, const solaris_config_sink_t *sink,
                                     solaris_budget_t *budget, void **out)
{
    static const char *const fields[] = {"value", "flag", "label"};
    solaris_status_t rc = solaris_config_check_fields(view, fields, 3u, sink);
    uint64_t value; int flag; char label[8];
    rc = solaris_config_first(rc, solaris_config_uint(view, "value", 7u, 0u, 99u, &value, sink));
    rc = solaris_config_first(rc, solaris_config_bool(view, "flag", 0, &flag, sink));
    rc = solaris_config_first(rc, solaris_config_string(view, "label", 0u, label, sizeof(label), sink));
    if (rc != SOLARIS_OK) return rc;
    unsigned *payload = solaris_memory_allocate(budget, sizeof(*payload));
    if (payload == NULL) return SOLARIS_ENOMEM;
    *payload = (unsigned)value; *out = payload;
    atomic_fetch_add(&configs, 1u);
    if (value == 13u) return SOLARIS_EINVAL; /* partial compile cleanup, unreported */
    if (value == 12u) /* a reported error fails the compile even if the module returns OK */
        (void)solaris_config_report(sink, 5u, 6u, "value", SOLARIS_EINVAL, "twelve is reserved");
    return SOLARIS_OK;
}
static uint32_t test_requirements(const void *config)
{ return *(const unsigned *)config == 9u ? SOLARIS_MODULE_REQUIRES_TRUST : 0u; }
static void test_free_config(void *payload)
{
    if (payload != NULL) { atomic_fetch_sub(&configs, 1u); solaris_memory_free(payload); }
}
static solaris_status_t test_create(const void *config, const solaris_module_services_t *services,
                                    void **state, solaris_outbound_t **out, solaris_error_t *error)
{
    (void)error;
    test_state_t *result = solaris_memory_allocate(solaris_executor_budget(services->owner), sizeof(*result));
    if (result == NULL) return SOLARIS_ENOMEM;
    memset(result, 0, sizeof(*result));
    result->outbound = (solaris_outbound_t){&test_ops, result, services->owner};
    result->scope = services->scope;
    result->value = *(const unsigned *)config;
    solaris_scope_retain(result->scope); /* asynchronous instance resource */
    *state = result; *out = &result->outbound;
    atomic_fetch_add(&states, 1u);
    return result->value == 14u ? SOLARIS_EIO : SOLARIS_OK;
}
static void test_destroy(void *context)
{
    test_state_t *state = context;
    CHECK(state->retired && solaris_executor_is_owner(state->outbound.owner));
    atomic_fetch_sub(&states, 1u); atomic_fetch_add(&destroys, 1u);
    solaris_memory_free(state);
}
static const solaris_outbound_module_t test_module = {
    .name = "test", .address = 1, .udp_default = 0,
    .capabilities = SOLARIS_OUTBOUND_STREAM,
    .compile = test_compile, .requirements = test_requirements, .free_config = test_free_config,
    .create = test_create, .retire = test_retire, .destroy = test_destroy
};
static const solaris_config_view_t empty = {.kind = SOLARIS_CONFIG_MAP};

static void expect_registry_failure(const solaris_outbound_module_t *const *modules, size_t count,
                                      solaris_budget_t *budget, solaris_status_t expected, const char *message)
{
    solaris_registry_t *registry = (solaris_registry_t *)(uintptr_t)1;
    solaris_error_t error;
    size_t before = solaris_budget_used(budget);
    CHECK(solaris_registry_create(modules, count, budget, &registry, &error) == expected);
    CHECK(registry == NULL && error.code == expected && strstr(error.message, message) != NULL);
    CHECK(solaris_budget_used(budget) == before);
}
static void registry_validation(solaris_budget_t *budget)
{
    solaris_outbound_module_t a = test_module, b = test_module;
    b.name = "other"; b.address = 0; b.builtin = "OTHER";
    const solaris_outbound_module_t *modules[] = {&a, &b};
    solaris_registry_t *registry;
    CHECK(solaris_registry_create(modules, 2u, budget, &registry, NULL) == SOLARIS_OK);
    CHECK(solaris_registry_count(registry) == 2u && solaris_registry_find(registry, "other") == &b);
    CHECK(solaris_registry_at(registry, 0u) == &a && solaris_registry_at(registry, 1u) == &b);
    CHECK(solaris_registry_at(registry, 2u) == NULL && solaris_registry_find(registry, "OTHER") == NULL);
    modules[0] = NULL; /* registry copied its pointer list */
    CHECK(solaris_registry_find(registry, "test") == &a);
    solaris_registry_destroy(registry);
    expect_registry_failure(modules, 2u, budget, SOLARIS_EINVAL, "invalid module");
    modules[0] = &a;
    b.name = "test";
    expect_registry_failure(modules, 2u, budget, SOLARIS_EINVAL, "duplicate");
    b.name = "Other"; /* public names are lowercase protocol words */
    expect_registry_failure(modules, 2u, budget, SOLARIS_EINVAL, "invalid module descriptor");
    b.name = "other"; b.address = 1; /* a reserved node has no address */
    expect_registry_failure(modules, 2u, budget, SOLARIS_EINVAL, "invalid module descriptor");
    b.address = 0; b.builtin = "";
    expect_registry_failure(modules, 2u, budget, SOLARIS_EINVAL, "invalid module descriptor");
    b.builtin = NULL;
    const char *needs_missing[] = {"missing"};
    a.dependencies = needs_missing; a.dependency_count = 1u;
    expect_registry_failure(modules, 2u, budget, SOLARIS_ENOTSUP, "missing dependency of test: missing");
    const char *needs_other[] = {"other"}, *needs_test[] = {"test"};
    a.dependencies = needs_other;
    b.dependencies = needs_test; b.dependency_count = 1u;
    expect_registry_failure(modules, 2u, budget, SOLARIS_EINVAL, "cycle");
    a.dependencies = NULL; a.dependency_count = 0u;
    CHECK(solaris_registry_create(modules, 2u, budget, &registry, NULL) == SOLARIS_OK);
    solaris_registry_destroy(registry);
    CHECK(solaris_registry_create(NULL, 0u, budget, &registry, NULL) == SOLARIS_OK);
    CHECK(solaris_registry_count(registry) == 0u);
    solaris_registry_destroy(registry);
}

typedef struct sink_record {
    unsigned count;
    uint32_t line[4], column[4];
    const char *field[4];
    solaris_status_t status[4];
} sink_record_t;
static void record_report(void *context, uint32_t line, uint32_t column, const char *field,
                          solaris_status_t status, const char *message)
{
    sink_record_t *record = context;
    CHECK(message != NULL && message[0] != '\0');
    if (record->count < 4u) {
        record->line[record->count] = line; record->column[record->count] = column;
        record->field[record->count] = field; record->status[record->count] = status;
    }
    record->count++;
}
static void config_validation(solaris_budget_t *budget)
{
    const solaris_outbound_module_t *modules[] = {&test_module};
    solaris_registry_t *registry;
    CHECK(solaris_registry_create(modules, 1u, budget, &registry, NULL) == SOLARIS_OK);
    solaris_module_config_t *config = NULL;
    solaris_error_t error;
    CHECK(solaris_registry_compile(registry, "disabled", &empty, NULL, &config, &error) == SOLARIS_ENOTSUP);
    CHECK(config == NULL && strstr(error.message, "unknown or disabled") != NULL);
    size_t before = solaris_budget_used(budget);
    solaris_test_view_t view;
    solaris_test_view_init(&view);
    solaris_test_view_text(&view, "value", "13");
    solaris_test_view_text(&view, "value", "7"); /* line 3, name at column 1 */
    CHECK(solaris_registry_compile(registry, "test", &view.view, NULL, &config, &error) == SOLARIS_EINVAL);
    CHECK(config == NULL && strstr(error.message, "value at 3:1: duplicate") != NULL);
    view.view.value.map.count = 1u;
    CHECK(solaris_registry_compile(registry, "test", &view.view, NULL, &config, &error) == SOLARIS_EINVAL);
    CHECK(config == NULL && atomic_load(&configs) == 0u && solaris_budget_used(budget) == before);
    view.fields[0].value.value.string.data = "12"; view.fields[0].value.value.string.length = 2u;
    CHECK(solaris_registry_compile(registry, "test", &view.view, NULL, &config, &error) == SOLARIS_EINVAL);
    CHECK(config == NULL && atomic_load(&configs) == 0u && strstr(error.message, "value at 5:6: twelve") != NULL);
    /* Decimal text only: no sign, hex, separator, empty value or overflow. */
    const char *numbers[] = {"-1", "0x10", "1_0", "+7", "", " 7", "100", "18446744073709551616"};
    for (size_t i = 0; i < sizeof(numbers) / sizeof(numbers[0]); ++i) {
        view.fields[0].value.value.string.data = numbers[i];
        view.fields[0].value.value.string.length = strlen(numbers[i]);
        CHECK(solaris_registry_compile(registry, "test", &view.view, NULL, &config, &error) == SOLARIS_EINVAL);
        CHECK(config == NULL && strstr(error.message, "value at 2:8") != NULL);
    }
    view.fields[0].value.value.string.data = "0007"; view.fields[0].value.value.string.length = 4u;
    CHECK(solaris_registry_compile(registry, "test", &view.view, NULL, &config, NULL) == SOLARIS_OK);
    solaris_module_config_release(config);
    /* Every problem is reported, each at its own field, and none echoes a value. */
    solaris_test_view_init(&view);
    solaris_test_view_text(&view, "value", "100");
    solaris_test_view_text(&view, "SECRET-CREDENTIAL", "x");
    solaris_test_view_text(&view, "flag", "True");
    solaris_test_view_text(&view, "label", "SECRET-CREDENTIAL");
    sink_record_t record = {0};
    solaris_config_sink_t sink = {&record, record_report};
    CHECK(solaris_registry_compile(registry, "test", &view.view, &sink, &config, &error) == SOLARIS_ENOTSUP);
    CHECK(config == NULL && record.count == 4u && !strstr(error.message, "SECRET-CREDENTIAL"));
    CHECK(record.line[0] == 3u && record.column[0] == 1u && strcmp(record.field[0], "unknown-field") == 0 &&
          record.status[0] == SOLARIS_ENOTSUP);
    CHECK(record.line[1] == 2u && record.column[1] == 8u && strcmp(record.field[1], "value") == 0);
    CHECK(record.line[2] == 4u && strcmp(record.field[2], "flag") == 0 && record.status[2] == SOLARIS_EINVAL);
    CHECK(record.line[3] == 5u && strcmp(record.field[3], "label") == 0);
    /* Booleans are exactly true/false; text rejects empty values and NUL. */
    solaris_test_view_init(&view);
    solaris_test_view_text(&view, "flag", "true");
    solaris_test_view_text(&view, "label", "seven");
    solaris_test_view_number(&view, "value", 9u);
    CHECK(solaris_registry_compile(registry, "test", &view.view, NULL, &config, NULL) == SOLARIS_OK);
    CHECK(solaris_module_config_requirements(config) == SOLARIS_MODULE_REQUIRES_TRUST);
    solaris_module_config_release(config);
    char text[8];
    CHECK(solaris_config_string(&view.view, "label", SOLARIS_CONFIG_REQUIRED, text, sizeof(text), NULL) == SOLARIS_OK &&
          strcmp(text, "seven") == 0);
    view.fields[1].value.value.string.length = 0u;
    CHECK(solaris_config_string(&view.view, "label", 0u, text, sizeof(text), NULL) == SOLARIS_EINVAL);
    CHECK(solaris_config_string(&view.view, "label", SOLARIS_CONFIG_EMPTY, text, sizeof(text), NULL) == SOLARIS_OK &&
          text[0] == '\0');
    view.fields[1].value.value.string.data = "a\0b"; view.fields[1].value.value.string.length = 3u;
    CHECK(solaris_config_string(&view.view, "label", 0u, text, sizeof(text), NULL) == SOLARIS_EINVAL);
    CHECK(solaris_config_string(&empty, "required", SOLARIS_CONFIG_REQUIRED, text, sizeof(text), NULL) == SOLARIS_EINVAL);
    CHECK(solaris_config_string(&empty, "optional", 0u, text, sizeof(text), NULL) == SOLARIS_OK && text[0] == '\0');
    int flag = 1;
    CHECK(solaris_config_bool(&empty, "flag", 0, &flag, NULL) == SOLARIS_OK && flag == 0);
    CHECK(solaris_registry_compile(registry, "test", &empty, NULL, &config, NULL) == SOLARIS_OK);
    CHECK(solaris_module_config_requirements(config) == 0u && solaris_module_config_requirements(NULL) == 0u);
    solaris_registry_destroy(registry);
    solaris_module_config_retain(config); solaris_module_config_release(config); solaris_module_config_release(config);
    solaris_module_config_release(NULL);
    CHECK(atomic_load(&configs) == 0u);
}

typedef struct worker_case {
    solaris_module_config_t *config;
    solaris_module_config_t *failure;
    solaris_executor_t *owner;
    solaris_module_instance_t *instance;
    solaris_test_event_t ready;
    unsigned closes;
    int retire_now;
} worker_case_t;
static void instance_closed(void *context)
{
    worker_case_t *test = context;
    CHECK(solaris_executor_is_owner(test->owner));
    CHECK(solaris_module_outbound(test->instance) == NULL);
    CHECK(solaris_module_retire(test->instance) == SOLARIS_OK);
    test->instance = NULL; test->closes++;
}
static void create_on_worker(void *context, solaris_status_t status)
{
    worker_case_t *test = context; CHECK(status == SOLARIS_OK);
    solaris_module_services_t services = {.owner = test->owner};
    solaris_module_instance_t *failure = NULL;
    CHECK(solaris_module_create(test->failure, &services, instance_closed, test, &failure, NULL) == SOLARIS_EIO);
    CHECK(failure == NULL); /* rejected factory never delivers on_close */
    CHECK(solaris_module_create(test->config, &services, instance_closed, test, &test->instance, NULL) == SOLARIS_OK);
    solaris_outbound_t *outbound = solaris_module_outbound(test->instance);
    uint32_t caps;
    CHECK(solaris_outbound_capabilities(outbound, &caps) == SOLARIS_OK && caps == SOLARIS_OUTBOUND_STREAM);
    if (test->retire_now) {
        CHECK(solaris_module_retire(test->instance) == SOLARIS_OK);
        CHECK(solaris_module_retire(test->instance) == SOLARIS_OK);
        CHECK(solaris_module_outbound(test->instance) == NULL);
        CHECK(solaris_outbound_capabilities(outbound, &caps) == SOLARIS_OK && caps == 0u);
    }
    solaris_test_event_signal(&test->ready);
}
static void factory_lifecycle(solaris_budget_t *budget)
{
    const solaris_outbound_module_t *modules[] = {&test_module};
    solaris_registry_t *registry;
    CHECK(solaris_registry_create(modules, 1u, budget, &registry, NULL) == SOLARIS_OK);
    solaris_module_config_t *config, *failure;
    solaris_test_view_t view;
    solaris_test_view_init(&view);
    solaris_test_view_number(&view, "value", 7u);
    CHECK(solaris_registry_compile(registry, "test", &view.view, NULL, &config, NULL) == SOLARIS_OK);
    solaris_test_view_init(&view);
    solaris_test_view_number(&view, "value", 14u);
    CHECK(solaris_registry_compile(registry, "test", &view.view, NULL, &failure, NULL) == SOLARIS_OK);
    solaris_test_view_init(&view); /* both compiled values must be independent of the view */
    solaris_registry_destroy(registry);
    solaris_engine_options_t options; solaris_engine_options_init(&options); options.io_workers = 2u;
    solaris_engine_t *engine;
    CHECK(solaris_engine_create(&options, NULL, &engine, NULL) == SOLARIS_OK);
    uint64_t operation;
    CHECK(solaris_engine_start(engine, &operation, NULL) == SOLARIS_OK);
    CHECK(solaris_engine_flush(engine, 5000u, NULL) == SOLARIS_OK);
    worker_case_t cases[2] = {0};
    for (size_t i = 0; i < 2u; ++i) {
        cases[i].config = config; cases[i].failure = failure;
        cases[i].owner = solaris_runtime_executor(engine, (uint32_t)i); cases[i].retire_now = (int)i;
        CHECK(solaris_test_event_init(&cases[i].ready, 0) == 0);
        CHECK(solaris_executor_post(cases[i].owner, create_on_worker, &cases[i]) == SOLARIS_OK);
    }
    for (size_t i = 0; i < 2u; ++i) solaris_test_event_wait(&cases[i].ready);
    solaris_module_services_t services = {.owner = cases[0].owner};
    solaris_module_instance_t *wrong_thread;
    CHECK(solaris_module_create(config, &services, NULL, NULL, &wrong_thread, NULL) == SOLARIS_ETHREAD);
    CHECK(solaris_module_retire(cases[0].instance) == SOLARIS_ETHREAD);
    solaris_module_config_release(config); solaris_module_config_release(failure);
    CHECK(solaris_engine_stop(engine, &operation, NULL) == SOLARIS_OK);
    CHECK(solaris_engine_flush(engine, 5000u, NULL) == SOLARIS_OK);
    for (size_t i = 0; i < 2u; ++i) {
        CHECK(cases[i].closes == 1u && cases[i].instance == NULL);
        solaris_test_event_destroy(&cases[i].ready);
    }
    solaris_engine_info_t snapshot;
    CHECK(solaris_engine_get_info(engine, &snapshot, NULL) == SOLARIS_OK && snapshot.io_buffer_bytes == 0u);
    CHECK(solaris_engine_destroy(engine, NULL) == SOLARIS_OK);
    CHECK(atomic_load(&states) == 0u && atomic_load(&configs) == 0u);
    CHECK(atomic_load(&retires) == 4u && atomic_load(&destroys) == 4u);
}

static void builtin_registration(solaris_budget_t *budget)
{
    solaris_registry_t *registry;
    CHECK(solaris_builtin_registry_create(budget, &registry, NULL) == SOLARIS_OK);
    CHECK(solaris_registry_count(registry) == SOLARIS_BUILTIN_OUTBOUND_COUNT);
    /* Descriptor names are the public Solaris Conf protocol words. */
    CHECK((solaris_registry_find(registry, "direct") != NULL) == SOLARIS_HAS_DIRECT);
    CHECK((solaris_registry_find(registry, "reject") != NULL) == SOLARIS_HAS_BLOCK);
    CHECK((solaris_registry_find(registry, "ss") != NULL) == SOLARIS_HAS_SHADOWSOCKS);
    CHECK(solaris_registry_find(registry, "block") == NULL && solaris_registry_find(registry, "shadowsocks") == NULL);
    size_t builtin = 0u;
    for (size_t i = 0; i < solaris_registry_count(registry); ++i) {
        const solaris_outbound_module_t *module = solaris_registry_at(registry, i);
        CHECK(module->compile != NULL && (module->builtin == NULL || !module->address));
        builtin += module->builtin != NULL;
    }
    CHECK(builtin == (size_t)SOLARIS_HAS_DIRECT + (size_t)SOLARIS_HAS_BLOCK);
    solaris_module_config_t *config;
    solaris_status_t rc = solaris_registry_compile(registry, "direct", &empty, NULL, &config, NULL);
    CHECK(rc == (SOLARIS_HAS_DIRECT ? SOLARIS_OK : SOLARIS_ENOTSUP));
    solaris_module_config_release(config);
    rc = solaris_registry_compile(registry, "reject", &empty, NULL, &config, NULL);
    CHECK(rc == (SOLARIS_HAS_BLOCK ? SOLARIS_OK : SOLARIS_ENOTSUP));
    solaris_module_config_release(config);
#if SOLARIS_HAS_DIRECT
    /* Dialer policy is host input (services->dialer), not a node field. */
    const solaris_outbound_module_t *direct = solaris_registry_find(registry, "direct");
    CHECK(strcmp(direct->builtin, "DIRECT") == 0 && direct->udp_default && !direct->address);
    solaris_test_view_t view;
    solaris_test_view_init(&view);
    solaris_test_view_number(&view, "read-chunk-size", 1024u);
    solaris_error_t error;
    CHECK(solaris_registry_compile(registry, "direct", &view.view, NULL, &config, &error) == SOLARIS_ENOTSUP && config == NULL);
    CHECK(strstr(error.message, "unknown-field at 2:1") != NULL && !strstr(error.message, "read-chunk-size"));
#endif
    solaris_registry_destroy(registry);

    int dns = 0, health = 0;
    for (size_t i = 0; solaris_engine_service_at(i); ++i) {
        const solaris_engine_service_t *service = solaris_engine_service_at(i);
        CHECK(service->prepare && service->commit && service->stop && service->release);
        dns += !strcmp(service->name, "dns");
        health += !strcmp(service->name, "group-health");
    }
    CHECK(dns == SOLARIS_HAS_DNS_SERVICE && health == SOLARIS_HAS_GROUP_HEALTH);
    CHECK((solaris_health_control != NULL) == SOLARIS_HAS_GROUP_HEALTH);
    CHECK((solaris_tun_backend_find(SOLARIS_TUN_STACK_LWIP) != NULL) == SOLARIS_HAS_TUN_LWIP);
    CHECK((solaris_tun_backend_find(SOLARIS_TUN_STACK_SYSTEM) != NULL) == SOLARIS_HAS_TUN_SYSTEM);
    CHECK(!solaris_tun_backend_find(0));
    CHECK((solaris_tls_backend != NULL) == SOLARIS_HAS_TLS);
    /* Exactly one form of OS trust; without the module hosts keep PEM-only trust. */
    CHECK((solaris_tls_roots != NULL) == SOLARIS_HAS_TLS_SYSTEM_ROOTS);
    if (solaris_tls_roots) CHECK(!solaris_tls_roots->load != !solaris_tls_roots->evaluate);
    CHECK(solaris_tls_trust_flags(0) == (SOLARIS_HAS_TLS_SYSTEM_ROOTS ? SOLARIS_TLS_TRUST_SYSTEM : 0u));
    CHECK(solaris_tls_trust_flags(SOLARIS_TRUST_PEM_ONLY) == 0u);
    if (solaris_tls_backend)
        CHECK(solaris_tls_backend->create_context && solaris_tls_backend->retain_context &&
              solaris_tls_backend->release_context && solaris_tls_backend->open && solaris_tls_backend->selected_alpn);
}

typedef struct allocation_fault {
    atomic_uint until_failure;
    atomic_uint live;
} allocation_fault_t;
static void *fault_allocate(void *context, size_t size)
{
    allocation_fault_t *fault = context;
    if (atomic_load(&fault->until_failure) != 0u && atomic_fetch_sub(&fault->until_failure, 1u) == 1u) return NULL;
    void *memory = malloc(size);
    if (memory != NULL) atomic_fetch_add(&fault->live, 1u);
    return memory;
}
static void fault_free(void *context, void *memory)
{
    allocation_fault_t *fault = context;
    if (memory != NULL) { atomic_fetch_sub(&fault->live, 1u); free(memory); }
}
typedef struct fault_case {
    allocation_fault_t *fault;
    solaris_executor_t *owner;
    solaris_module_config_t *config;
    solaris_test_event_t done;
} fault_case_t;
static void failing_factory(void *context, solaris_status_t status)
{
    fault_case_t *test = context;
    CHECK(status == SOLARIS_OK);
    solaris_module_services_t services = {.owner = test->owner};
    for (unsigned index = 1u; index <= 2u; ++index) {
        atomic_store(&test->fault->until_failure, index);
        solaris_module_instance_t *instance = NULL;
        solaris_error_t error;
        CHECK(solaris_module_create(test->config, &services, NULL, NULL, &instance, &error) == SOLARIS_ENOMEM);
        CHECK(instance == NULL && error.code == SOLARIS_ENOMEM);
        CHECK(atomic_load(&test->fault->until_failure) == 0u);
    }
    solaris_test_event_signal(&test->done);
}
static void allocation_failures(void)
{
    allocation_fault_t fault = {0};
    solaris_runtime_services_t services; solaris_runtime_services_init(&services);
    services.context = &fault; services.allocate = fault_allocate; services.deallocate = fault_free;
    solaris_budget_t *budget;
    CHECK(solaris_budget_create(1024u * 1024u, &services, &budget) == SOLARIS_OK);
    const solaris_outbound_module_t *modules[] = {&test_module};
    atomic_store(&fault.until_failure, 1u);
    expect_registry_failure(modules, 1u, budget, SOLARIS_ENOMEM, "out of memory");
    solaris_registry_t *registry;
    CHECK(solaris_registry_create(modules, 1u, budget, &registry, NULL) == SOLARIS_OK);
    size_t before = solaris_budget_used(budget);
    solaris_module_config_t *config;
    for (unsigned index = 1u; index <= 2u; ++index) {
        atomic_store(&fault.until_failure, index);
        solaris_error_t error;
        CHECK(solaris_registry_compile(registry, "test", &empty, NULL, &config, &error) == SOLARIS_ENOMEM);
        CHECK(config == NULL && error.code == SOLARIS_ENOMEM && solaris_budget_used(budget) == before);
    }
    CHECK(solaris_registry_compile(registry, "test", &empty, NULL, &config, NULL) == SOLARIS_OK);
    solaris_registry_destroy(registry);
    solaris_engine_t *engine;
    CHECK(solaris_runtime_create(NULL, NULL, &services, &engine, NULL) == SOLARIS_OK);
    uint64_t operation;
    CHECK(solaris_engine_start(engine, &operation, NULL) == SOLARIS_OK);
    CHECK(solaris_engine_flush(engine, 5000u, NULL) == SOLARIS_OK);
    fault_case_t test = {.fault = &fault, .owner = solaris_runtime_executor(engine, 0u), .config = config};
    CHECK(solaris_test_event_init(&test.done, 0) == 0);
    CHECK(solaris_executor_post(test.owner, failing_factory, &test) == SOLARIS_OK);
    solaris_test_event_wait(&test.done);
    solaris_module_config_release(config);
    CHECK(solaris_engine_destroy(engine, NULL) == SOLARIS_OK);
    solaris_test_event_destroy(&test.done);
    CHECK(solaris_budget_used(budget) == 0u && atomic_load(&configs) == 0u && atomic_load(&states) == 0u);
    solaris_budget_release(budget);
    CHECK(atomic_load(&fault.live) == 0u);
}

int main(void)
{
    solaris_budget_t *budget;
    CHECK(solaris_budget_create(1024u * 1024u, NULL, &budget) == SOLARIS_OK);
    registry_validation(budget);
    config_validation(budget);
    factory_lifecycle(budget);
    builtin_registration(budget);
    CHECK(solaris_budget_used(budget) == 0u);
    solaris_budget_release(budget);
    allocation_failures();
    puts("module registry/config/factory/lifecycle contracts passed");
    return 0;
}
