#ifndef SOLARIS_SNIFF_H
#define SOLARIS_SNIFF_H
#include "contracts/policy/route.h"
#include "contracts/module/config.h"

enum { SOLARIS_SNIFF_PREFIX_MAX = 65536u };
typedef enum solaris_sniff_result {
    SOLARIS_SNIFF_NO, SOLARIS_SNIFF_MORE, SOLARIS_SNIFF_DOMAIN
} solaris_sniff_result_t;
/* An immutable prefix for TCP, or the entire first datagram for UDP. The
 * parser cannot schedule I/O; any temporary allocation uses the caller's
 * budget. A DOMAIN result contains a NUL-terminated name, without a port. */
typedef struct solaris_sniff_module {
    const char *ports_field;
    uint32_t network;
    uint16_t default_port;
    solaris_sniff_result_t (*parse)(const uint8_t *bytes, size_t size, solaris_budget_t *budget, char domain[256]);
} solaris_sniff_module_t;
const solaris_sniff_module_t *solaris_sniff_module_at(size_t index);

/* A borrowed, immutable stage for a route. No stage is represented by NULL;
 * the flow code can run without linking any sniffing implementation. */
typedef struct solaris_sniff_config {
    uint64_t timeout_ms;
    size_t prefix_limit;
    /* Select numeric, non-synthetic destinations and matching ports. */
    uint32_t (*candidates)(const solaris_route_options_t *route);
    /* Removes rejected candidates; MORE requests a longer prefix. DOMAIN
     * puts the parsed name in the route metadata, separately from the target. */
    solaris_sniff_result_t (*apply)(solaris_route_options_t *route, uint32_t *candidates,
        const uint8_t *data, size_t length);
} solaris_sniff_config_t;
/* Shared config compiler, present only with at least one sniffer. The result
 * is one budget allocation, freed by the inbound that owns it. */
typedef struct solaris_sniff_stage {
    solaris_status_t (*check_fields)(const solaris_config_view_t *view, const char *const *other,
        size_t count, const solaris_config_sink_t *diag);
    solaris_status_t (*compile)(const solaris_config_view_t *view, solaris_budget_t *budget,
        solaris_sniff_config_t **out, const solaris_config_sink_t *diag);
} solaris_sniff_stage_t;
extern const solaris_sniff_stage_t *const solaris_sniff_stage;

static inline uint32_t solaris_sniff_candidates(const solaris_route_options_t *route)
{
    return route->sniff ? route->sniff->candidates(route) : 0;
}
#endif
