#ifndef SOLARIS_RUNTIME_CONFIG_CONTROL_H
#define SOLARIS_RUNTIME_CONFIG_CONTROL_H
#include <solaris/control.h>
#include "contracts/config/image.h"
#include "contracts/io/buffer.h"
#include <stdatomic.h>
typedef struct solaris_control_selection {
    uint64_t selected, previous, reason_revision;
    size_t alive_offset, health_offset;
    uint32_t reason;
} solaris_control_selection_t;
typedef struct solaris_control_view {
    atomic_size_t references;
    uint64_t revision;
    solaris_mode_t mode;
    size_t count, alive_count, health_count;
    solaris_control_selection_t groups[]; /* Followed by FLOW alive flags. */
} solaris_control_view_t;
typedef struct solaris_health_snapshot {
    atomic_size_t references;
    solaris_group_health_t members[];
} solaris_health_snapshot_t;
struct solaris_config_bundle;
typedef struct solaris_health_control {
    solaris_status_t (*refresh)(struct solaris_config_bundle *bundle, solaris_control_view_t *next,
                                 solaris_health_snapshot_t **out);
    solaris_status_t (*check_now)(solaris_engine_t *engine, uint64_t expected, uint64_t target,
                                   solaris_health_check_callback_t callback, void *context, uint64_t *id,
                                   solaris_error_t *error);
} solaris_health_control_t;
extern const solaris_health_control_t *const solaris_health_control;

void solaris_health_snapshot_retain(solaris_health_snapshot_t *snapshot);
void solaris_health_snapshot_release(solaris_health_snapshot_t *snapshot);
static inline uint8_t *solaris_control_alive(solaris_control_view_t *view, size_t group)
{
    size_t offset = view->groups[group].alive_offset;
    return offset == SIZE_MAX ? NULL : (uint8_t *)(view->groups + view->count) + offset;
}
static inline const uint8_t *solaris_control_alive_read(const solaris_control_view_t *view, size_t group)
{
    size_t offset = view->groups[group].alive_offset;
    return offset == SIZE_MAX ? NULL : (const uint8_t *)(view->groups + view->count) + offset;
}
/* Views become immutable when published; clone/migrate only touch an owned,
 * unpublished view. Pointer publication is coordinated by manager policy_mutex. */
solaris_status_t solaris_control_view_create(solaris_budget_t *budget, solaris_config_t *image,
                                             solaris_control_view_t **out);
solaris_status_t solaris_control_view_clone(solaris_budget_t *budget, const solaris_control_view_t *source,
                                            solaris_control_view_t **out);
void solaris_control_view_retain(solaris_control_view_t *view);
void solaris_control_view_release(solaris_control_view_t *view);
void solaris_control_view_migrate(solaris_control_view_t *view, solaris_config_t *image,
                                  const solaris_control_view_t *old, solaris_config_t *old_image, uint64_t revision);
/* Copies the active bundle's listeners (with live state), nodes, groups and
 * the given control/health views into an owned public snapshot. */
solaris_status_t solaris_control_snapshot_copy(struct solaris_config_bundle *bundle, const solaris_control_view_t *view,
                                               const solaris_health_snapshot_t *health,
                                               solaris_control_snapshot_t **out);
#endif
