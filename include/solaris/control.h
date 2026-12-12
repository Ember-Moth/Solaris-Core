#ifndef SOLARIS_CONTROL_H
#define SOLARIS_CONTROL_H

#include <stddef.h>
#include <stdint.h>
#include <solaris/config.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef struct solaris_control_snapshot solaris_control_snapshot_t;

typedef struct solaris_control_info {
    uint64_t config_revision;
    uint64_t selection_revision;
    uint64_t runtime_generation;
    solaris_mode_t mode;
    size_t listener_count;
    size_t node_count;
    size_t group_count;
} solaris_control_info_t;

enum { SOLARIS_SELECTION_CONFIG = 1, SOLARIS_SELECTION_MANUAL = 2, SOLARIS_SELECTION_HEALTH = 3 };
enum { SOLARIS_HEALTH_UNKNOWN = 0, SOLARIS_HEALTH_PASS = 1, SOLARIS_HEALTH_FAIL = 2 };

typedef struct solaris_group_health {
    uint64_t latency_ns;
    uint64_t check_revision;
    uint32_t state;
} solaris_group_health_t;

typedef struct solaris_group_member_info {
    uint64_t id; /* Leaf node or policy group. */
    solaris_group_health_t health;
    uint32_t alive; /* For a FLOW group: UNKNOWN and PASS are usable. */
} solaris_group_member_info_t;

typedef struct solaris_group_info {
    uint64_t id;
    uint64_t selected_id;
    uint64_t previous_selected_id;
    uint64_t reason_revision;
    char name[128];
    char kind[32];
    /* FLOW groups: selected IDs are zero and strategy names the chooser.
     * Other groups: strategy is empty. */
    char strategy[32];
    size_t member_count;
    uint32_t selection_reason;
} solaris_group_info_t;

/*
 * One coherent, owned copy of the active configuration: revisions, mode,
 * listeners (with the state they had at capture), nodes, groups and health.
 * No live worker pointers or credentials. Remains usable after engine
 * destruction. ECLOSED means no configuration is active.
 */
SOLARIS_API solaris_status_t solaris_engine_get_control_snapshot(solaris_engine_t *engine,
    solaris_control_snapshot_t **out, solaris_error_t *error);
SOLARIS_API void solaris_control_snapshot_retain(solaris_control_snapshot_t *snapshot);
SOLARIS_API void solaris_control_snapshot_release(solaris_control_snapshot_t *snapshot);
SOLARIS_API solaris_status_t solaris_control_snapshot_get_info(const solaris_control_snapshot_t *snapshot,
    solaris_control_info_t *out);
SOLARIS_API solaris_status_t solaris_control_snapshot_get_listener(const solaris_control_snapshot_t *snapshot,
    size_t index, solaris_config_listener_info_t *out);
SOLARIS_API solaris_status_t solaris_control_snapshot_get_node(const solaris_control_snapshot_t *snapshot,
    size_t index, solaris_config_node_info_t *out);
SOLARIS_API solaris_status_t solaris_control_snapshot_get_group(const solaris_control_snapshot_t *snapshot,
    size_t index, solaris_group_info_t *out);
SOLARIS_API solaris_status_t solaris_control_snapshot_get_group_member(
    const solaris_control_snapshot_t *snapshot, size_t group_index, size_t member_index,
    solaris_group_member_info_t *out);

/* ---- Mode and selection ------------------------------------------------- */

typedef struct solaris_control_result {
    uint64_t config_revision;
    uint64_t selection_revision;
    solaris_mode_t mode;
    uint64_t group_id;
    uint64_t selected_id;
} solaris_control_result_t;

/* Follows the common callback contract (engine.h); result is non-NULL on
 * success and identifies the applied control view. */
typedef void (*solaris_control_callback_t)(void *context, solaris_status_t status,
    const solaris_control_result_t *result, const solaris_error_t *error);

/* Thread-safe, revision-qualified operations. expected_config_revision must
 * be nonzero and match the active configuration at execution, otherwise
 * EINVAL or EAGAIN. An unchanged value preserves selection_revision. New TCP
 * admissions and UDP associations use the new view; existing flows keep
 * theirs. Cancellation before publication prevents it; after publication it
 * cannot roll back the result. */
SOLARIS_API solaris_status_t solaris_engine_set_mode(solaris_engine_t *engine, uint64_t expected_config_revision,
    solaris_mode_t mode, solaris_control_callback_t callback, void *context, uint64_t *operation_id,
    solaris_error_t *error);
SOLARIS_API solaris_status_t solaris_engine_select(solaris_engine_t *engine, uint64_t expected_config_revision,
    uint64_t group_id, uint64_t member_id, solaris_control_callback_t callback, void *context,
    uint64_t *operation_id, solaris_error_t *error);

/* ---- Health checks ------------------------------------------------------ */

typedef struct solaris_health_check_result {
    uint64_t config_revision;
    uint64_t target_id;
    size_t passed;
    size_t failed;
} solaris_health_check_result_t;

typedef void (*solaris_health_check_callback_t)(void *context, solaris_status_t status,
    const solaris_health_check_result_t *result, const solaris_error_t *error);

/* Asynchronously refresh the scheduled checks of a node or of one path per
 * member of a group: a member node, or the leaf a member group currently
 * routes to (every leaf below it when that path reaches a load-balance
 * group); an automatic group checks them at its URL, a manual group reuses
 * their configured checks. A member group's health is its current leaf's
 * result. Reuses in-flight checks. Cancelling only removes this waiter;
 * periodic and shared checks continue. A target with no configured checks
 * completes with ENOTSUP. A probe failure counts in failed rather than failing
 * the operation. */
SOLARIS_API solaris_status_t solaris_engine_check_now(solaris_engine_t *engine, uint64_t expected_config_revision,
    uint64_t target_id, solaris_health_check_callback_t callback, void *context, uint64_t *operation_id,
    solaris_error_t *error);

#ifdef __cplusplus
}
#endif

#endif
