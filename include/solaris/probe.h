#ifndef SOLARIS_PROBE_H
#define SOLARIS_PROBE_H

#include <stddef.h>
#include <stdint.h>
#include <solaris/engine.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef struct solaris_probe_options {
    /* Zero captures the current configuration when execution starts; a
     * nonzero stale revision completes with EAGAIN. target_id is any node or
     * policy group: a group is measured along the path it currently routes
     * to (nested selections down to the leaf node, which result.node_id
     * reports, through that node's underlying-proxy chain). */
    uint64_t config_revision;
    uint64_t target_id;
    uint64_t timeout_ms;
    const char *url;
    /* As for prepare: SOLARIS_TRUST_PEM_MAX_BYTES and trust_flags (engine.h). */
    const void *trust_pem;
    size_t trust_length;
    uint32_t trust_flags;
} solaris_probe_options_t;

typedef struct solaris_probe_result {
    uint16_t http_status;
    uint64_t target_id;
    uint64_t node_id;
    uint64_t config_revision;
    uint64_t selection_revision;
    uint64_t runtime_generation;
    uint64_t connection_id;
    uint64_t started_ns;
    uint64_t completed_ns;
    uint64_t duration_ns;
    uint64_t bytes_written;
    uint64_t bytes_read;
} solaris_probe_result_t;

/* Follows the common callback contract (engine.h), except that result is
 * always non-NULL: on failure it reports what was observed (node, revisions,
 * HTTP status, timing). Delivery follows all probe resource cleanup. */
typedef void (*solaris_probe_callback_t)(void *context, solaris_status_t status,
    const solaris_probe_result_t *result, const solaris_error_t *error);

SOLARIS_API void solaris_probe_options_init(solaris_probe_options_t *options);

/*
 * Thread-safe, cancelable through solaris_engine_cancel. One HTTP(S) HEAD
 * request; complete 2xx/3xx response headers plus a completed write mean
 * success. No redirects, retries or body throughput measurement. The timeout
 * defaults to 5000 ms. The URL (at most 2048 bytes) and PEM are copied before
 * acceptance. HTTPS trusts the operating system's store plus the PEM when the
 * build has the tls_system_roots module, else requires the PEM. Accepted work
 * completes once after cleanup, including cancellation and engine stop/destroy.
 * The OPERATION event's config_revision is zero: only the typed result
 * identifies the observed configuration. PROBE traffic is counted apart from
 * USER logical bytes. Without the probe module in the build this returns
 * ENOTSUP and accepts nothing.
 */
SOLARIS_API solaris_status_t solaris_engine_probe(solaris_engine_t *engine, const solaris_probe_options_t *options,
    solaris_probe_callback_t callback, void *context, uint64_t *operation_id, solaris_error_t *error);

#ifdef __cplusplus
}
#endif

#endif
