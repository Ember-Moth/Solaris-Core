#ifndef SOLARIS_OBSERVE_H
#define SOLARIS_OBSERVE_H

#include <stddef.h>
#include <stdint.h>
#include <solaris/engine.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef struct solaris_connection_snapshot solaris_connection_snapshot_t;

/* Engine-local identity; always use it with the engine that returned it. */
typedef struct solaris_connection_id {
    uint64_t generation;
    uint64_t id;
} solaris_connection_id_t;

enum { SOLARIS_FLOW_STREAM = 1, SOLARIS_FLOW_DATAGRAM = 2 };
enum { SOLARIS_FLOW_USER = 0, SOLARIS_FLOW_PROBE = 1, SOLARIS_FLOW_PURPOSE_COUNT = 2 };
enum {
    SOLARIS_CONNECTION_OPENING = 0,
    SOLARIS_CONNECTION_OPEN = 1,
    SOLARIS_CONNECTION_CLOSING = 2,
    SOLARIS_CONNECTION_CLOSED = 3
};
/* Most underlying hops a chained node can dial through (8 nodes in all). */
enum { SOLARIS_CONNECTION_HOP_LIMIT = 7 };
enum {
    SOLARIS_DOMAIN_NONE = 0,
    SOLARIS_DOMAIN_EXPLICIT = 1,
    SOLARIS_DOMAIN_FAKEIP = 2,
    SOLARIS_DOMAIN_SNIFF = 3
};

/* Text is a numeric IP or the original domain, without credentials or a URL.
 * An empty host and zero port mean the endpoint is not known yet. */
typedef struct solaris_endpoint {
    char host[256];
    uint16_t port;
} solaris_endpoint_t;

typedef struct solaris_connection_info {
    solaris_connection_id_t key;
    uint64_t config_revision;
    uint64_t selection_revision;
    uint64_t inbound_id;
    uint64_t rule_index;
    uint64_t node_id;
    /* Proxy chain of node_id when it names an underlying proxy: the node of
     * each hop as selected for this flow, first dialed (the only physical
     * socket) first; groups are already resolved. Zero hops: not chained. */
    uint64_t hop_ids[SOLARIS_CONNECTION_HOP_LIMIT];
    uint32_t hop_count;
    uint32_t worker_id;
    uint32_t kind;
    uint32_t purpose;
    uint32_t state;
    uint32_t domain_source;
    solaris_endpoint_t source;
    solaris_endpoint_t original_target;
    solaris_endpoint_t logical_target;
    solaris_endpoint_t sniffed_target;
    solaris_endpoint_t dial_target;
    solaris_endpoint_t last_destination;
    solaris_endpoint_t last_peer;
    uint64_t created_ns;
    uint64_t opened_ns;
    uint64_t closed_ns;
    uint64_t bytes_read;
    uint64_t bytes_written;
    uint64_t packets_read;
    uint64_t packets_written;
    uint64_t accepted_writes;
    uint64_t write_failures;
    uint64_t rejections;
    size_t pending_bytes;
    size_t pending_requests;
    size_t active_channels;
    solaris_status_t status;
} solaris_connection_info_t;

typedef struct solaris_logical_traffic {
    uint64_t created;
    uint64_t opened;
    uint64_t closed;
    uint64_t active;
    uint64_t open_failures;
    uint64_t bytes_read;
    uint64_t bytes_written;
    uint64_t packets_read;
    uint64_t packets_written;
    uint64_t accepted_writes;
    uint64_t write_failures;
    uint64_t rejections;
} solaris_logical_traffic_t;

typedef struct solaris_physical_traffic {
    uint64_t stream_read;
    uint64_t stream_written;
    uint64_t datagram_read;
    uint64_t datagram_written;
    uint64_t packets_read;
    uint64_t packets_written;
    uint32_t saturated;
} solaris_physical_traffic_t;

typedef struct solaris_traffic_info {
    uint64_t sampled_ns;
    solaris_logical_traffic_t logical[SOLARIS_FLOW_PURPOSE_COUNT];
    /* Outbound socket payload, below TLS/protocol framing; excludes IP/TCP/UDP
     * headers. Shared protocol sessions prevent exact USER/PROBE attribution. */
    solaris_physical_traffic_t physical;
} solaris_traffic_info_t;

/* Thread-safe copies. Snapshots are immutable, bounded by the tracker's
 * active and history limits, and remain valid after engine destruction. Live
 * counters aggregate workers observationally, without a simultaneous owner
 * fence. */
SOLARIS_API solaris_status_t solaris_engine_get_connections(solaris_engine_t *engine, int include_closed,
    solaris_connection_snapshot_t **out, solaris_error_t *error);
SOLARIS_API void solaris_connection_snapshot_retain(solaris_connection_snapshot_t *snapshot);
SOLARIS_API void solaris_connection_snapshot_release(solaris_connection_snapshot_t *snapshot);
SOLARIS_API size_t solaris_connection_snapshot_count(const solaris_connection_snapshot_t *snapshot);
SOLARIS_API solaris_status_t solaris_connection_snapshot_get_connection(
    const solaris_connection_snapshot_t *snapshot, size_t index, solaris_connection_info_t *out);
SOLARIS_API solaris_status_t solaris_engine_get_connection(solaris_engine_t *engine,
    const solaris_connection_id_t *id, solaris_connection_info_t *out, solaris_error_t *error);
SOLARIS_API solaris_status_t solaris_engine_get_traffic(solaris_engine_t *engine, solaris_traffic_info_t *out,
    solaris_error_t *error);

typedef struct solaris_connection_close_result {
    uint64_t matched; /* Flows whose close was requested. */
} solaris_connection_close_result_t;

/* Follows the common callback contract (engine.h), except that result is
 * always non-NULL: a cancelled completion keeps the count of flows whose close
 * was already requested. */
typedef void (*solaris_connection_close_callback_t)(void *context, solaris_status_t status,
    const solaris_connection_close_result_t *result, const solaris_error_t *error);

/* Asynchronous close of the currently admitted flows, including handshakes and
 * pending routes. Completion waits for that captured set to drain; new
 * admissions remain allowed. Cancellation after closing begins cannot reopen
 * flows and still waits for their cleanup. A stale generation is EAGAIN; a
 * missing or closed ID is ECLOSED. */
SOLARIS_API solaris_status_t solaris_engine_close_connection(solaris_engine_t *engine,
    const solaris_connection_id_t *id, solaris_connection_close_callback_t callback, void *context,
    uint64_t *operation_id, solaris_error_t *error);
SOLARIS_API solaris_status_t solaris_engine_close_connections(solaris_engine_t *engine,
    solaris_connection_close_callback_t callback, void *context, uint64_t *operation_id, solaris_error_t *error);

#ifdef __cplusplus
}
#endif

#endif
