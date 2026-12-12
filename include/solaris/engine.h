#ifndef SOLARIS_ENGINE_H
#define SOLARIS_ENGINE_H

#include <stdint.h>
#include <solaris/error.h>
#include <solaris/platform.h>

#ifdef __cplusplus
extern "C" {
#endif

/*
 * Naming used by every Solaris header:
 * - *_info_t is a plain, pointer-free struct copied out to the caller.
 * - *_snapshot_t is an owned, immutable, reference-counted handle with
 *   retain/release and index getters; it outlives the engine.
 * - Other handles (config image, prepared config, diagnostics, checkpoint)
 *   are owned objects named for what they hold.
 *
 * Asynchronous operations (config prepare/commit/apply, set_mode, select,
 * check_now, probe, connection close, Fake-IP export) share one contract:
 * - Acceptance writes a nonzero, engine-local operation ID. Rejection writes
 *   zero, retains nothing and has no callback or event.
 * - The typed callback is always optional. It runs once on the control owner,
 *   before the OPERATION event, as (context, status, result, error):
 *   result is non-NULL on success and NULL on failure unless the operation
 *   documents a partial result; error is NULL on success and otherwise
 *   borrowed until return. An owned result (prepared config, checkpoint)
 *   that has no callback is released by the core.
 * - solaris_engine_cancel requests cancellation; the operation still
 *   completes exactly once.
 */

typedef struct solaris_engine solaris_engine_t;

typedef uint32_t solaris_engine_state_t;
enum {
    SOLARIS_ENGINE_IDLE = 0,
    SOLARIS_ENGINE_RUNNING = 1,
    SOLARIS_ENGINE_STOPPED = 2,
    SOLARIS_ENGINE_STARTING = 3,
    SOLARIS_ENGINE_STOPPING = 4
};

typedef uint32_t solaris_operation_t;
enum {
    SOLARIS_OPERATION_START = 1,
    SOLARIS_OPERATION_STOP = 2,
    SOLARIS_OPERATION_CONFIG_PREPARE = 3,
    SOLARIS_OPERATION_CONFIG_COMMIT = 4,
    SOLARIS_OPERATION_SET_MODE = 5,
    SOLARIS_OPERATION_SELECT = 6,
    SOLARIS_OPERATION_CLOSE_CONNECTIONS = 7,
    SOLARIS_OPERATION_PROBE = 8,
    SOLARIS_OPERATION_CHECK_NOW = 9,
    SOLARIS_OPERATION_FAKEIP_EXPORT = 10,
    /* CONFIG_PREPARE followed by CONFIG_COMMIT as one operation. */
    SOLARIS_OPERATION_CONFIG_APPLY = 11
};

#define SOLARIS_TIMEOUT_INFINITE UINT64_MAX
#define SOLARIS_DEFAULT_COMMAND_CAPACITY 32u
#define SOLARIS_MAX_COMMAND_CAPACITY 1024u
#define SOLARIS_MAX_IO_WORKERS 32u
#define SOLARIS_DEFAULT_IO_QUEUE_CAPACITY 128u
#define SOLARIS_DEFAULT_IO_RESOURCE_LIMIT 1024u
#define SOLARIS_DEFAULT_BUFFER_LIMIT_BYTES UINT64_C(16777216)

/* Host TLS trust (prepare and probe options). The PEM is copied, at most
 * SOLARIS_TRUST_PEM_MAX_BYTES. When the build has the tls_system_roots module
 * its certificates are added to the operating system's trust store; with
 * SOLARIS_TRUST_PEM_ONLY in trust_flags they are the only anchors. Without the
 * module the PEM is always the only trust. */
#define SOLARIS_TRUST_PEM_MAX_BYTES (4u * 1024u * 1024u)
enum { SOLARIS_TRUST_PEM_ONLY = 1 };

typedef struct solaris_engine_options {
    /* Zero uses one worker. Valid explicit range: 1..SOLARIS_MAX_IO_WORKERS. */
    uint32_t io_workers;
    /* Pending commands, excluding a callback currently executing. A separate
     * fixed window of capacity+1 also bounds unfinished operations and
     * retained out-of-order results; that window can be full while this queue
     * is empty. */
    uint32_t command_capacity;
    /* Zero uses defaults; queue and resource limits are per worker. */
    uint32_t io_queue_capacity;
    uint32_t io_resource_limit;
    /* Shared engine quota for I/O buffers and request allocations. */
    uint64_t buffer_limit_bytes;
} solaris_engine_options_t;

typedef uint32_t solaris_event_kind_t;
enum {
    /* A submitted operation completed: operation_id, operation, status and
     * config_revision describe its one result. */
    SOLARIS_EVENT_OPERATION = 1,
    /* A listener or packet source of the active configuration closed on its
     * own (socket error, device EOF or error): listener_id, status (the
     * failure) and config_revision. It stays FAILED until a commit replaces
     * it; the control snapshot reports the same state. */
    SOLARIS_EVENT_LISTENER = 2,
    /* A policy-group selection, with config_revision and selection_revision.
     * After each successful commit or apply: one event per group that has a
     * selection (not load-balance), selection_reason CONFIG, group_id and
     * selected_id its current member. Afterwards, when health checks change
     * a selection or the usable members: selection_reason HEALTH, group_id
     * (zero when several groups changed since the last event) and that
     * group's selected_id (zero for load-balance or several groups). Host
     * set_mode/select operations report through their OPERATION event. */
    SOLARIS_EVENT_SELECTION = 3
};

typedef struct solaris_event {
    solaris_event_kind_t kind;
    solaris_engine_state_t state;
    solaris_operation_t operation; /* OPERATION only. */
    solaris_status_t status;
    uint64_t monotonic_time_ns;
    uint64_t operation_id; /* OPERATION only. */
    /* OPERATION: the configuration revision this operation committed, or the
     * active revision a mode/selection change applied to; zero if it
     * published nothing. LISTENER and SELECTION: the active revision. */
    uint64_t config_revision;
    uint64_t selection_revision; /* SELECTION only. */
    uint64_t listener_id;        /* LISTENER only. */
    uint64_t group_id;           /* SELECTION only. */
    uint64_t selected_id;        /* SELECTION only: node or group. */
    /* SELECTION only: SOLARIS_SELECTION_CONFIG or SOLARIS_SELECTION_HEALTH
     * (control.h), the same codes as solaris_group_info_t.selection_reason. */
    uint32_t selection_reason;
} solaris_event_t;

/*
 * Invoked on the engine's control owner, never on an I/O worker and never
 * inline on the submitting stack. It may run before start()/stop() returns on
 * another thread. The event is borrowed until return; copy the struct to keep
 * it. LISTENER and SELECTION events are coalesced: each listener has at most
 * one pending notification, and the event reports the latest state. They are
 * not operations, so flush does not wait for them; none is delivered after the
 * event of the stop that ended the configuration. Callbacks may submit
 * operations or read snapshots but must return promptly; flush() and destroy()
 * from a callback return SOLARIS_EDEADLOCK.
 */
typedef void (*solaris_event_callback_t)(void *context, const solaris_event_t *event);

typedef struct solaris_host {
    void *context;
    /* Optional. Keep context alive until destroy() has returned successfully. */
    solaris_event_callback_t on_event;
    /* Optional initial owned network view; create retains it before return,
     * so callers may release their reference immediately. Policy callbacks run
     * on I/O owners and must drain accepted work before destroy completes. */
    solaris_network_snapshot_t *network;
} solaris_host_t;

typedef struct solaris_engine_info {
    solaris_engine_state_t state;
    uint32_t io_workers;
    uint32_t closing;
    uint32_t command_capacity;
    uint64_t accepted_operations;
    uint64_t completed_operations;
    uint64_t pending_operations;
    uint64_t last_operation_id;
    solaris_status_t last_status;
    uint64_t uptime_ns;
    uint64_t generation;
    uint64_t io_buffer_bytes;
    uint64_t io_buffer_peak_bytes;
} solaris_engine_info_t;

SOLARIS_API void solaris_engine_options_init(solaris_engine_options_t *options);

/*
 * Synchronous initialization; no network, TUN, configuration or protocol
 * activation. options and host may be NULL for defaults and are copied before
 * return. On failure *out_engine is NULL. error is optional and caller-owned.
 */
SOLARIS_API solaris_status_t solaris_engine_create(const solaris_engine_options_t *options,
    const solaris_host_t *host, solaris_engine_t **out_engine, solaris_error_t *error);

/*
 * Thread-safe asynchronous lifecycle commands, FIFO by accepted operation ID.
 * Success assigns a nonzero engine-local ID and promises exactly one OPERATION
 * event. Failure sets *operation_id to zero and has no event. A full queue
 * returns EBUSY without changing the requested state. start rejects an already
 * running or requested-running engine; stop is idempotent. start activates the
 * I/O workers; stop ends the active configuration, cancels their work and
 * waits for resources and callbacks to drain. Neither creates listeners or a
 * system VPN.
 */
SOLARIS_API solaris_status_t solaris_engine_start(solaris_engine_t *engine, uint64_t *operation_id,
    solaris_error_t *error);
SOLARIS_API solaris_status_t solaris_engine_stop(solaris_engine_t *engine, uint64_t *operation_id,
    solaris_error_t *error);

/* Thread-safe request to cancel a still-live non-lifecycle operation. Success
 * requests cancellation, not rollback: the operation still completes once,
 * with the committed revision if publication already happened. */
SOLARIS_API solaris_status_t solaris_engine_cancel(solaris_engine_t *engine, uint64_t operation_id,
    solaris_error_t *error);

/* Copies a pointer-free view of the engine under its lock. */
SOLARIS_API solaris_status_t solaris_engine_get_info(solaris_engine_t *engine, solaris_engine_info_t *out,
    solaris_error_t *error);

/*
 * Waits for all operations accepted at entry AND their callbacks to return.
 * Later submissions need another flush. Zero timeout polls; INFINITE waits.
 * A timeout does not cancel operations. Success is a barrier, not their
 * status: results are delivered through callbacks, events and the engine info.
 */
SOLARIS_API solaris_status_t solaris_engine_flush(solaris_engine_t *engine, uint64_t timeout_ms,
    solaris_error_t *error);

/*
 * Exclusive lifetime operation: the host must stop concurrent API calls first.
 * Prevents new admission, completes queued operations as cancelled, and joins
 * the owner after all callbacks return; an executing callback may finish.
 * Successful return invalidates engine and is the host-context release
 * barrier. NULL is accepted. On error ownership remains with the caller. Never
 * call destroy from a control or I/O callback (EDEADLOCK, engine unchanged).
 */
SOLARIS_API solaris_status_t solaris_engine_destroy(solaris_engine_t *engine, solaris_error_t *error);

#ifdef __cplusplus
}
#endif

#endif
