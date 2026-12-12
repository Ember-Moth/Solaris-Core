#ifndef SOLARIS_CONFIG_MANAGER_INTERNAL_H
#define SOLARIS_CONFIG_MANAGER_INTERNAL_H

#include "runtime/config/manager.h"
#include "runtime/config/modules.h"
#include "runtime/config/worker.h"
#include "runtime/config/slots.h"
#include "runtime/config/publication.h"
#include "runtime/config/control.h"
#include "runtime/config/service.h"
#include "contracts/runtime/network.h"
#include "contracts/config/dns.h"
#include "contracts/dns/fakeip.h"
#include "observe/log/service.h"
#include "runtime/engine/internal.h"
#include "contracts/inbound/module.h"
#include <stdatomic.h>
#include <uv.h>

typedef struct solaris_config_owner solaris_config_owner_t;
typedef struct solaris_config_binding solaris_config_binding_t;
typedef struct solaris_health_plan solaris_health_plan_t;
typedef struct solaris_health_runtime solaris_health_runtime_t;
typedef struct solaris_config_dns_egress solaris_config_dns_egress_t;
typedef struct solaris_config_source solaris_config_source_t;
typedef struct solaris_config_source_input {
    solaris_config_packet_source_t attachment; /* Holds a duplicate in FD mode. */
    int host_fd;
} solaris_config_source_input_t;

/* One temporary-file write and rename on the control loop (fakeip_file.c). */
typedef struct solaris_fakeip_writer {
    uv_fs_t request;
    solaris_buffer_t *current, *waiting;
    char *temporary;
    uv_file file;
    size_t offset;
    int step, writing;
    solaris_status_t failure;
} solaris_fakeip_writer_t;

typedef enum solaris_bundle_state {
    BUNDLE_PREPARING = 0,
    BUNDLE_READY,
    BUNDLE_SWITCHING, /* owner-level replacement or rollback is in flight */
    BUNDLE_ACTIVE,
    BUNDLE_RETIRING, /* superseded: listeners not yet detached */
    BUNDLE_DRAINING, /* listeners detached: waiting for active leases to hit 1 */
    BUNDLE_CLOSING,  /* retirement sent: waiting for owner scopes to drain */
    BUNDLE_ABORTING  /* force-closing: waiting for owner scopes to drain */
} solaris_bundle_state_t;

typedef enum solaris_owner_action {
    OWNER_ACTION_NONE = 0,
    OWNER_ACTION_DETACH = 1,
    OWNER_ACTION_RETIRE = 2,
    OWNER_ACTION_FORCE = 3
} solaris_owner_action_t;

typedef enum solaris_manager_lifecycle {
    MANAGER_RUNNING = 0,
    MANAGER_STOPPING = 1,
    MANAGER_DESTROYING = 2
} solaris_manager_lifecycle_t;

typedef enum solaris_dns_runtime_state {
    DNS_RUNTIME_OFF = 0,
    DNS_RUNTIME_STARTING,
    DNS_RUNTIME_READY,
    DNS_RUNTIME_FAILED,
    DNS_RUNTIME_CLOSING
} solaris_dns_runtime_state_t;

struct solaris_prepared_config {
    atomic_size_t references, external;
    atomic_uint state;
    atomic_uint_fast64_t committed_revision;
    solaris_config_manager_t *manager;
    solaris_config_bundle_t *bundle; /* protected by manager mutex; external refs do not pin it */
    solaris_prepared_config_info_t info;
    solaris_config_listener_info_t listeners[];
};

struct solaris_config_binding {
    const solaris_config_listener_t *definition;
    solaris_config_slot_key_t key;
    solaris_config_slot_t *slot;         /* owner-only */
    solaris_inbound_instance_t instance; /* socket module, owner-only */
    solaris_config_source_t *source;     /* immutable allocation retained by the bundle */
    int source_using;                   /* owner-only */
    int source_rebuild;                 /* dormant until commit; replaces same listener ID */
    int source_reused;                  /* shares the live instance of the base, never reopens it */
    uint32_t owner_index;
    uint64_t slot_id, auth_revision;
    /* Any thread: first failure of the active socket or packet source, and
     * whether a LISTENER event is still owed for it (events.c). */
    atomic_int failure, event_pending;
};

struct solaris_config_owner {
    solaris_config_bundle_t *bundle;
    solaris_executor_t *owner;
    uint32_t index;
    solaris_scope_t scope;
    int initialized;
    solaris_config_worker_t *worker;
    uint64_t *group_sequence; /* Flow chooser input; owner only. */
    solaris_deferred_t action;
    atomic_int desired; /* solaris_owner_action_t */
    solaris_control_completion_t ready_node, done_node;
    solaris_status_t status;
    solaris_error_t error;
    int ready, drained; /* control-only acknowledgements */
};

struct solaris_config_bundle {
    solaris_config_bundle_t *next;
    solaris_config_manager_t *manager;
    atomic_size_t references; /* manager list plus publication/flow/route leases */
    solaris_config_module_set_t *set;
    solaris_config_owner_t *owners;
    solaris_config_binding_t *bindings;
    solaris_config_listener_info_t *infos;
    solaris_control_view_t *control;
    solaris_health_snapshot_t *health_snapshot; /* policy_mutex, like control */
    solaris_health_plan_t *health;
    solaris_network_snapshot_t *network;
    solaris_dns_resolver_view_t *dns_view;
    solaris_dns_binding_t *dns_binding;
    solaris_dns_lookup_t dns_lookup;
    solaris_dns_lookup_view_t dns_lookup_view;
    solaris_config_dns_egress_t *dns_egress; /* borrowed through dns_view */
    size_t owner_count, binding_count, group_count, source_rebuild_count;
    uint64_t base_revision, revision, runtime_generation;
    solaris_bundle_state_t state;
    int prepare_pending, fakeip_enable;
    atomic_uintptr_t fakeip_candidate; /* Private worker 0 store until commit transfers ownership. */
    solaris_config_request_t *request;
    solaris_prepared_config_t *prepared;
};

struct solaris_config_request {
    solaris_config_manager_t *manager;
    solaris_runtime_operation_t *operation;
    solaris_config_t *image;
    solaris_config_bind_override_t *overrides;
    solaris_address_t *override_addresses;
    size_t override_count;
    solaris_config_source_input_t *source_inputs;
    size_t source_count;
    void *trust;
    size_t trust_length;
    uint32_t trust_flags; /* backend flags (solaris_tls_trust_flags) */
    uint32_t fakeip_flags;
    solaris_buffer_t *fakeip_checkpoint;
    solaris_fakeip_checkpoint_manifest_t fakeip_manifest;
    /* Built-in checkpoint file, read in the background before the pool is
     * created: its bytes, or why there are none (fakeip_file.c). */
    solaris_buffer_t *fakeip_file;
    solaris_status_t fakeip_file_status;
    uv_work_t work;
    int work_active, cancelled;
    solaris_operation_t kind;
    uint64_t operation_id;
    solaris_status_t status;
    solaris_error_t error;
    solaris_config_module_set_t *set;
    solaris_network_snapshot_t *network;
    solaris_dns_resolver_view_t *dns_view;
    solaris_dns_lookup_view_t dns_lookup_view;
    solaris_config_dns_egress_t *dns_egress; /* borrowed through dns_view */
    solaris_snapshot_ref_t base;
    /* Exactly one replacement or restoration is dispatched at a time. The
     * base pin covers its old binding; the manager holds the candidate. */
    solaris_deferred_t switch_owner;
    solaris_control_completion_t switch_done;
    size_t switch_cursor, switch_index;
    solaris_status_t switch_status;
    solaris_error_t switch_error;
    int switch_revert, switch_restore_failed, switch_interrupted, switch_touched;
    solaris_config_bundle_t *bundle;
    solaris_prepared_config_t *prepared, *output;
    solaris_config_prepare_callback_t prepare_callback;
    solaris_config_commit_callback_t commit_callback;
    void *user;
};

struct solaris_config_admission {
    atomic_size_t references;
    solaris_config_bundle_t *bundle;
    solaris_control_view_t *control;
    solaris_config_slot_t *udp_reply_slot; /* owner-only retained reply endpoint */
    solaris_config_binding_t *binding;     /* optional logical/auth identity for TCP-to-UDP admission */
    int recapture_udp;                     /* only a socket control stream can admit UDP later */
};

struct solaris_config_manager {
    atomic_size_t references;
    uv_mutex_t mutex, policy_mutex;
    solaris_engine_t *engine;
    solaris_budget_t *budget;
    solaris_publication_t *publication;
    solaris_config_slots_t *slots;
    solaris_replay_store_t *replay;
    solaris_tracker_t *tracker;
    solaris_traffic_counter_t *traffic;
    solaris_log_service_t *log;
    solaris_config_bundle_t *bundles;
    solaris_config_request_t *preparing, *switching;
    solaris_control_completion_t wake;
    int wake_pending, progressing;
    /* Runtime events (events.c), under mutex: one queued node coalesces every
     * listener failure and health selection change until it runs. */
    solaris_control_completion_t event_node;
    int event_pending, selection_pending, selection_snapshot;
    uint64_t selection_group; /* Zero after several groups changed. */
    solaris_manager_lifecycle_t lifecycle;
    uint64_t generation, auth_serial, selection_serial;
    solaris_health_runtime_t *health;
    /* One independent service per runtime generation, never a child of a
     * bundle. Its returned reference remains valid through the scope-done
     * control ACK, including when the service has become inert. */
    solaris_executor_t *dns_owner;
    solaris_scope_t dns_scope;
    solaris_dns_service_t *dns_service;
    solaris_network_snapshot_t *dns_network; /* control: network the service follows */
    solaris_deferred_t dns_close;
    solaris_control_completion_t dns_ready, dns_done;
    solaris_status_t dns_status;
    uint64_t dns_network_revision; /* control: switched by each publication */
    solaris_dns_runtime_state_t dns_state; /* control-only */
    int dns_initialized;                   /* service owner only */
    int dns_close_pending;                 /* manager mutex */
    /* Engine-lifetime Fake-IP pool owned by worker 0. The CIDRs below are
     * written once before fakeip_published and are immutable afterwards. */
    solaris_executor_t *fakeip_owner;
    solaris_fakeip_store_t *fakeip_store; /* Immutable pointer after publication. */
    int fakeip_running; /* Owner only; control may read pool after quiescence. */
    atomic_int fakeip_published, fakeip_authorized;
    uint32_t fakeip_prefix[2];
    solaris_address_t fakeip_network[2];
    /* Built-in checkpoint file (fakeip_file.c), active when the engine option
     * fakeip_path is set. Pool owner: the debounce timer and the revision last
     * saved. Under mutex: the newest unsaved copy and its control node.
     * Control: the write in flight. */
    const char *fakeip_path;
    solaris_deadline_t *fakeip_timer;
    uint64_t fakeip_saved;
    solaris_buffer_t *fakeip_next;
    int fakeip_file_queued;
    solaris_control_completion_t fakeip_file_node;
    solaris_fakeip_writer_t fakeip_writer;
};

/* Core manager and bundle lifecycle (manager.c) */
void solaris_config_manager_retain(solaris_config_manager_t *manager);
void solaris_config_manager_release(solaris_config_manager_t *manager);
void solaris_config_manager_schedule(solaris_config_manager_t *manager);
void solaris_config_manager_progress(solaris_config_manager_t *manager);
void solaris_config_bundle_retain(void *context);
void solaris_config_bundle_release(void *context);
void solaris_config_bundle_resume_owners(solaris_config_bundle_t *bundle, solaris_status_t status);

/* Control owner under policy_mutex; caller has checked the active bundle.
 * On success consumes supplied replacements and returns old references. */
solaris_status_t solaris_config_control_replace(solaris_config_bundle_t *bundle, const solaris_control_view_t *expected,
                                                solaris_control_view_t **next, solaris_control_view_t **old,
                                                solaris_health_snapshot_t **health, solaris_health_snapshot_t **old_health);

/* Admission capture and routing (route.c) */
uint64_t solaris_config_resolve_target(solaris_config_owner_t *owner, const solaris_control_view_t *control,
                                       uint64_t target, const solaris_flow_metadata_t *flow);
/* Owner-only: resolves target (node or group) with control, then acquires the
 * leaf's plan, choosing a chained leaf's underlying hops with the same view.
 * leaf, when given, receives the resolved node id (zero on failure). */
solaris_status_t solaris_config_owner_acquire(solaris_config_owner_t *owner, const solaris_control_view_t *control,
                                              uint64_t target, const solaris_flow_metadata_t *flow,
                                              solaris_dial_plan_t *plan, uint32_t *capabilities, uint64_t *leaf);
void solaris_config_admission_retain_hook(void *context);
void solaris_config_admission_release_hook(void *context);
solaris_status_t solaris_config_capture_current(solaris_config_manager_t *manager, uint64_t expected,
                                                solaris_config_admission_t **out);
solaris_status_t solaris_config_route(void *context, solaris_executor_t *owner,
                                      const solaris_inbound_request_t *request, solaris_route_options_t *out);

/* Module-owned packet sources (sources.c) */
solaris_status_t solaris_config_copy_sources(solaris_config_request_t *request,
    const solaris_config_listener_t *listeners, size_t count, const solaris_config_prepare_options_t *options);
void solaris_config_dispose_sources(solaris_config_request_t *request);
solaris_status_t solaris_config_source_plan(solaris_config_binding_t *binding, solaris_config_request_t *request,
    const solaris_config_bundle_t *previous, solaris_executor_t *owner, uint64_t generation, uint64_t *effective);
solaris_status_t solaris_config_source_start(solaris_config_binding_t *binding, solaris_scope_t *parent,
    solaris_error_t *error);
void solaris_config_source_detach(solaris_config_binding_t *binding, solaris_scope_t *parent);
void solaris_config_source_release(solaris_config_source_t *source);
/* Thread-safe while referenced: the status of an instance that failed on its own, else OK. */
solaris_status_t solaris_config_source_failure(solaris_config_source_t *source);
void solaris_config_source_switch_owner(void *context);
solaris_inbound_admission_t solaris_config_admission_view(solaris_config_admission_t *admission);

/* Runtime events (events.c). Producers run on any thread and only mark state;
 * delivery happens on the control owner against the active publication. */
void solaris_config_events_init(solaris_config_manager_t *manager);
int solaris_config_events_pending(solaris_config_manager_t *manager); /* manager mutex held */
void solaris_config_binding_failed(solaris_config_manager_t *manager, solaris_config_binding_t *binding,
                                   solaris_status_t status);
void solaris_config_slot_failed(void *context, solaris_config_slot_t *slot, solaris_status_t status);
/* Control owner, right after a commit published bundle: adopts failures of
 * sockets or sources that died while it was only a candidate. */
void solaris_config_events_committed(solaris_config_bundle_t *bundle);
/* Control owner, after a health publication changed this group's selection. */
void solaris_config_selection_changed(solaris_config_manager_t *manager, uint64_t group_id);
/* Fills state/last_error of an active binding's listener record. */
void solaris_config_binding_state(solaris_config_binding_t *binding, solaris_config_listener_info_t *info);

/* Listener binding, overrides and slot dispatch (listeners.c) */
solaris_status_t solaris_config_parse_overrides(solaris_config_request_t *request,
                                                const solaris_config_listener_t *listeners, size_t listener_count,
                                                const solaris_config_prepare_options_t *options);
solaris_status_t solaris_config_plan_bindings(solaris_config_bundle_t *bundle, solaris_config_request_t *request,
                                              solaris_config_bundle_t *previous);
solaris_status_t solaris_config_validate_unique_slots(const solaris_config_bundle_t *bundle, solaris_error_t *error);
solaris_status_t solaris_config_owner_bind_listeners(solaris_config_owner_t *owner);
void solaris_config_owner_detach_listeners(solaris_config_owner_t *owner, int force);
void solaris_config_slot_packet(void *context, solaris_config_slot_t *slot, solaris_executor_t *owner,
                                const solaris_address_t *peer, const solaris_address_t *local,
                                const solaris_buffer_t *packet);
solaris_status_t solaris_config_slot_accept(void *context, solaris_config_slot_t *slot, solaris_executor_t *owner,
                                            const solaris_address_t *peer, const solaris_address_t *local,
                                            solaris_stream_t *stream, solaris_stream_callbacks_t *callbacks,
                                            void **stream_context);

#endif
