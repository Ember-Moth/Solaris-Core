#ifndef SOLARIS_MODULE_H
#define SOLARIS_MODULE_H

#include "contracts/module/config.h"
#include "contracts/io/outbound.h"
#include "transport/socket/socket.h"
#include "contracts/io/carrier.h"
#include "contracts/runtime/replay.h"
#include "contracts/runtime/crypto.h"
#include "contracts/flow/plan.h"
#include "contracts/runtime/diagnostic.h"

typedef struct solaris_registry solaris_registry_t;
typedef struct solaris_module_instance solaris_module_instance_t;
struct solaris_tls_context;

typedef struct solaris_module_services {
    solaris_executor_t *owner;
    /* The factory receives an instance scope. Instance-owned asynchronous
     * resources retain it until closed; channels have independent scopes. */
    solaris_scope_t *scope;
    /* Host/runtime dialer policy. Modules normalize it; it is never part of a
     * node's compiled configuration. */
    solaris_dialer_options_t dialer;
    /* Optional carrier injection for stream-based modules. Null open uses
     * the physical dialer. Its context outlives every dependent channel. */
    solaris_stream_factory_t carrier;
    /* Optional datagram carrier for protocols whose UDP leaves as real
     * datagrams (SS native UDP, SOCKS5 UDP ASSOCIATE). Null open uses the
     * physical socket; a non-null one never needs local server resolution.
     * Same lifetime rule as carrier. */
    solaris_datagram_factory_t datagram;
    /* Shared across workers/configuration generations; channels retain it.
     * Required by protocols with connection-independent replay state. */
    solaris_replay_store_t *replay;
    solaris_crypto_source_t crypto;
    solaris_diagnostic_sink_t diagnostic;
    /* Immutable TLS trust shared by every node of one prepared configuration.
     * Required (non-NULL) when a node's compiled configuration reports
     * SOLARIS_MODULE_REQUIRES_TRUST; borrowed during create, which retains it. */
    struct solaris_tls_context *trust;
    /* Optional same-owner construction/drain barrier. The registry retains it
     * after instance scope initialization and releases it only after complete
     * destruction, including rejected factories with asynchronous cleanup. */
    solaris_scope_t *parent_scope;
} solaris_module_services_t;

/* Bits of solaris_outbound_module_t.requirements for a compiled configuration:
 * TRUST needs services->trust (host PEM), REPLAY needs services->replay.
 * DATAGRAM is not host input: with udp-relay the configuration sends real
 * datagrams through services->datagram, so an underlying proxy must relay UDP. */
enum { SOLARIS_MODULE_REQUIRES_TRUST = 1u, SOLARIS_MODULE_REQUIRES_REPLAY = 2u,
       SOLARIS_MODULE_REQUIRES_DATAGRAM = 4u };

/* Descriptors and their strings have process lifetime. compile runs once, at
 * offline configuration compile, with no network, file, certificate or host
 * input: it is the only place a module reads fields, names, defaults and
 * ranges, and it reports every problem through the sink. create never
 * performs network I/O. Config is immutable, may be shared across workers and
 * across prepared generations, and is released by free_config, which also
 * receives NULL or partial payloads after a rejected compile (zeroize keys).
 * retire closes admission and instance-owned resources; destroy runs only
 * after scope references drain. Channels must retain any config they use.
 *
 * name is the public Solaris Conf [Proxy] protocol word. address says whether
 * a record carries server and port positional parameters; udp_default is the
 * udp-relay value when the record omits it. builtin, when set, names a
 * reserved node (e.g. DIRECT) the compiler instantiates with an empty view.
 * requirements reports host input a compiled configuration still needs;
 * NULL means none. */
typedef struct solaris_outbound_module {
    const char *name;
    const char *builtin;
    int address, udp_default;
    const char *const *dependencies;
    size_t dependency_count;
    uint32_t capabilities;
    solaris_status_t (*compile)(const solaris_config_view_t *view, const solaris_config_sink_t *sink,
                                solaris_budget_t *budget, void **out);
    uint32_t (*requirements)(const void *config);
    void (*free_config)(void *config);
    solaris_status_t (*create)(const void *config, const solaris_module_services_t *services,
                               void **state, solaris_outbound_t **out, solaris_error_t *error);
    void (*retire)(void *state);
    void (*destroy)(void *state);
} solaris_outbound_module_t;

/* Creation validates the entire set, including dependency cycles,
 * then publishes a frozen registry. No partially populated result on error. */
solaris_status_t solaris_registry_create(const solaris_outbound_module_t *const *modules,
                                          size_t count, solaris_budget_t *budget,
                                          solaris_registry_t **out, solaris_error_t *error);
solaris_status_t solaris_builtin_registry_create(solaris_budget_t *budget,
                                                  solaris_registry_t **out, solaris_error_t *error);
void solaris_registry_destroy(solaris_registry_t *registry);
size_t solaris_registry_count(const solaris_registry_t *registry);
/* Descriptors in registration order; NULL past the end. */
const solaris_outbound_module_t *solaris_registry_at(const solaris_registry_t *registry, size_t index);
const solaris_outbound_module_t *solaris_registry_find(const solaris_registry_t *registry, const char *name);
/* Compiles one view with the named module. sink receives every diagnostic; a
 * NULL sink drops them. error, when given, receives the first one formatted
 * with its position. Failure leaves out NULL and releases all partial state;
 * the configuration is allocated from the registry's budget. */
solaris_status_t solaris_registry_compile(const solaris_registry_t *registry, const char *name,
                                           const solaris_config_view_t *view,
                                           const solaris_config_sink_t *sink,
                                           solaris_module_config_t **out, solaris_error_t *error);
void solaris_module_config_retain(solaris_module_config_t *config);
/* NULL-safe. The last release calls the module's free_config. */
void solaris_module_config_release(solaris_module_config_t *config);
uint32_t solaris_module_config_requirements(const solaris_module_config_t *config);

/* services.scope is filled by the framework, not the caller. Accepted factory
 * instances are engine-owned. on_close runs on owner after retire/drain and
 * immediately before destruction; the handle then expires. */
solaris_status_t solaris_module_create(solaris_module_config_t *config,
                                        const solaris_module_services_t *services,
                                        void (*on_close)(void *), void *context,
                                        solaris_module_instance_t **out, solaris_error_t *error);
solaris_outbound_t *solaris_module_outbound(solaris_module_instance_t *instance);
solaris_status_t solaris_module_retire(solaris_module_instance_t *instance);
/* Owner-only leases keep a pinned plan's handle/state alive through engine
 * stop. Retirement still closes new I/O admission. Each successful retain
 * requires release; on_close/destroy wait for those releases. */
solaris_status_t solaris_module_retain(solaris_module_instance_t *instance);
solaris_status_t solaris_module_release(solaris_module_instance_t *instance);
solaris_status_t solaris_module_plan_acquire(solaris_module_instance_t *instance,
                                             uint64_t node_id, solaris_dial_plan_t *out);

#endif
