#ifndef SOLARIS_CONTROL_H
#define SOLARIS_CONTROL_H
#include <solaris/config.h>
#ifdef __cplusplus
extern "C"
{
#endif

    typedef struct solaris_control_snapshot solaris_control_snapshot_t;
    typedef struct solaris_control_info
    {
        uint64_t config_revision, selection_revision, runtime_generation;
        solaris_mode_t mode;
        size_t node_count, group_count;
    } solaris_control_info_t;
    enum
    {
        SOLARIS_SELECTION_CONFIG = 1,
        SOLARIS_SELECTION_MANUAL = 2,
        SOLARIS_SELECTION_HEALTH = 3
    };
    enum { SOLARIS_HEALTH_UNKNOWN, SOLARIS_HEALTH_PASS, SOLARIS_HEALTH_FAIL };
    typedef struct solaris_group_health
    {
        uint64_t latency_ns, check_revision;
        uint32_t state;
    } solaris_group_health_t;
    typedef struct solaris_group_member_info
    {
        uint64_t id; /* Leaf node or policy group. */
        solaris_group_health_t health;
        uint32_t alive; /* For a FLOW group: UNKNOWN and PASS are usable. */
    } solaris_group_member_info_t;
    typedef struct solaris_group_info
    {
        uint64_t id, selected_id, previous_selected_id, reason_revision;
        char name[128], kind[32], strategy[32]; /* FLOW: selected IDs zero; otherwise strategy empty. */
        size_t member_count;
        uint32_t selection_reason;
    } solaris_group_info_t;
    typedef struct solaris_control_result
    {
        uint64_t config_revision, selection_revision;
        solaris_mode_t mode;
        uint64_t group_id, selected_id;
    } solaris_control_result_t;
    /* Borrowed result/error, on the control owner before the generic event.
     * Failure has zero revisions. Success identifies the applied control view. */
    typedef void (*solaris_control_callback_t)(void *context, solaris_status_t status,
                                               const solaris_control_result_t *result,
                                               const solaris_error_t *error);

    /* Thread-safe, revision-qualified operations. expected_config_revision must
     * be nonzero and match the active configuration at execution, otherwise
     * EINVAL / EAGAIN. An unchanged value preserves selection_revision. New TCP
     * admissions / UDP associations use the new view; existing flows keep theirs.
     * Cancellation before publication prevents it; after publication it cannot
     * roll back the result. callback may be NULL. Rejection sets operation_id=0. */
    SOLARIS_API solaris_status_t solaris_engine_set_mode(solaris_engine_t *engine,
                                                         uint64_t expected_config_revision,
                                                         solaris_mode_t mode,
                                                         solaris_control_callback_t callback, void *context,
                                                         uint64_t *operation_id, solaris_error_t *error);
    SOLARIS_API solaris_status_t solaris_engine_select(solaris_engine_t *engine,
                                                       uint64_t expected_config_revision, uint64_t group_id,
                                                       uint64_t member_id, solaris_control_callback_t callback,
                                                       void *context, uint64_t *operation_id,
                                                       solaris_error_t *error);

    typedef struct solaris_health_check_result
    {
        uint64_t config_revision, target_id;
        size_t passed, failed;
    } solaris_health_check_result_t;
    typedef void (*solaris_health_check_callback_t)(void *context, solaris_status_t status,
                                                  const solaris_health_check_result_t *result);
    /* Asynchronously refresh the scheduled checks for a node or the leaves of
     * a group. Reuses in-flight checks. Cancelling only removes this waiter;
     * periodic/shared checks continue. A target with no configured checks
     * returns ENOTSUP through completion. Probe failure contributes to failed,
     * rather than failing the operation. Callback may be NULL. */
    SOLARIS_API solaris_status_t solaris_engine_check_now(solaris_engine_t *engine,
        uint64_t expected_config_revision, uint64_t target_id, solaris_health_check_callback_t callback,
        void *context, uint64_t *operation_id, solaris_error_t *error);

    /* One coherent, owned copy of configuration and control metadata. No live
     * worker pointers or credentials. Remains usable after engine destruction. */
    SOLARIS_API solaris_status_t solaris_engine_get_control_snapshot(solaris_engine_t *engine,
                                                                     solaris_control_snapshot_t **out,
                                                                     solaris_error_t *error);
    SOLARIS_API void solaris_control_snapshot_retain(solaris_control_snapshot_t *snapshot);
    SOLARIS_API void solaris_control_snapshot_release(solaris_control_snapshot_t *snapshot);
    SOLARIS_API solaris_status_t solaris_control_snapshot_get_info(const solaris_control_snapshot_t *snapshot,
                                                                   solaris_control_info_t *out);
    SOLARIS_API solaris_status_t solaris_control_snapshot_get_node(const solaris_control_snapshot_t *snapshot,
                                                                   size_t index,
                                                                   solaris_config_node_info_t *out);
    SOLARIS_API solaris_status_t solaris_control_snapshot_get_group(
        const solaris_control_snapshot_t *snapshot, size_t index, solaris_group_info_t *out);
    SOLARIS_API solaris_status_t
    solaris_control_snapshot_get_group_member(const solaris_control_snapshot_t *snapshot, size_t group_index,
                                              size_t member_index, solaris_group_member_info_t *out);
#ifdef __cplusplus
}
#endif
#endif
