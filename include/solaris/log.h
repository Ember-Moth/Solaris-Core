#ifndef SOLARIS_LOG_H
#define SOLARIS_LOG_H

#include <stddef.h>
#include <stdint.h>
#include <solaris/engine.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef struct solaris_log_snapshot solaris_log_snapshot_t;

enum { SOLARIS_LOG_INFO = 1, SOLARIS_LOG_WARNING = 2, SOLARIS_LOG_ERROR = 3 };
enum {
    SOLARIS_LOG_DIAGNOSTIC = 1,
    SOLARIS_LOG_PREPARE = 2,
    SOLARIS_LOG_COMMIT = 3, /* Also the outcome of an apply. */
    SOLARIS_LOG_CONTROL = 4,
    SOLARIS_LOG_PROBE = 5,
    /* Built-in Fake-IP checkpoint file (engine.h fakeip_checkpoint_path):
     * INFO with OK when imported, INFO with ECLOSED when there is no file;
     * WARNING when a file was unreadable (EIO, EOVERFLOW), corrupt (EINVAL)
     * or for another pool (EACCESS) and the pool started empty, or when a
     * write failed (EIO). */
    SOLARIS_LOG_FAKEIP_CHECKPOINT = 6
};

typedef struct solaris_log_record {
    uint64_t sequence;
    uint64_t monotonic_time_ns;
    uint64_t runtime_generation;
    uint64_t config_revision;
    uint64_t operation_id;
    uint64_t node_id;
    uint32_t level;
    uint32_t event;
    solaris_status_t status;
    /* Safe component identifier only; no credentials, URLs or peer text. */
    char component[32];
} solaris_log_record_t;

typedef struct solaris_log_info {
    size_t count;
    uint64_t cursor;
    uint64_t oldest_sequence;
    uint64_t latest_sequence;
    uint64_t overwritten;
    uint64_t dropped;
    uint64_t missed;
} solaris_log_info_t;

/* Thread-safe owned copies in ascending sequence, independent of the engine's
 * lifetime. after_sequence is exclusive. max_records=0 selects the ring
 * capacity; larger limits are clamped. cursor is the last copied sequence (or
 * the input cursor if none). overwritten and dropped are cumulative; missed
 * reports records lost before this cursor to ring eviction. Poll again with
 * the returned cursor. Live logging is bounded and never calls the host from
 * I/O workers. */
SOLARIS_API solaris_status_t solaris_engine_get_logs(solaris_engine_t *engine, uint64_t after_sequence,
    size_t max_records, solaris_log_snapshot_t **out, solaris_error_t *error);
SOLARIS_API void solaris_log_snapshot_retain(solaris_log_snapshot_t *snapshot);
SOLARIS_API void solaris_log_snapshot_release(solaris_log_snapshot_t *snapshot);
SOLARIS_API solaris_status_t solaris_log_snapshot_get_info(const solaris_log_snapshot_t *snapshot,
    solaris_log_info_t *out);
SOLARIS_API solaris_status_t solaris_log_snapshot_get_record(const solaris_log_snapshot_t *snapshot, size_t index,
    solaris_log_record_t *out);

/* Static English text for SOLARIS_LOG_* level and event codes; unknown codes
 * return "unknown". Records stay code-only; hosts localize or format them. */
SOLARIS_API const char *solaris_log_level_string(uint32_t level);
SOLARIS_API const char *solaris_log_event_string(uint32_t event);

#ifdef __cplusplus
}
#endif

#endif
