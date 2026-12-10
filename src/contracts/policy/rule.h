#ifndef SOLARIS_POLICY_RULE_H
#define SOLARIS_POLICY_RULE_H
#include "contracts/io/address.h"
#include "contracts/io/buffer.h"
#include "contracts/module/config.h"
#include "core/domain/domain.h"

/* Needs bitmask: declares which flow dimensions a rule kind inspects.
 * DST_IP determines both whether `no-resolve` is legal on this rule kind and
 * whether a rule without `no-resolve` can trigger lazy DNS resolution. */
enum {
    SOLARIS_RULE_NEED_DOMAIN = 1u << 0,
    SOLARIS_RULE_NEED_DST_IP = 1u << 1,
    SOLARIS_RULE_NEED_SRC_IP = 1u << 2,
    SOLARIS_RULE_NEED_PORT   = 1u << 3
};

/* Direction argument to solaris_rule_emit_cidr. */
enum {
    SOLARIS_RULE_CIDR_DST = 0,
    SOLARIS_RULE_CIDR_SRC = 1
};

/* Transport protocol identifiers carried in flow metadata. */
enum { SOLARIS_NETWORK_TCP = 6, SOLARIS_NETWORK_UDP = 17 };

/* Read-only flow snapshot passed to residual rule matchers. Pure, synchronous,
 * no I/O. domain is normalized ASCII (or "" for numeric destinations); source
 * and destination_ip (when destination_ip_valid is set) are unmapped. */
typedef struct solaris_rule_flow {
    const char *domain;
    solaris_address_t source;
    solaris_address_t destination;
    solaris_address_t destination_ip;
    uint32_t destination_ip_valid;
    uint32_t network;
} solaris_rule_flow_t;

typedef struct solaris_rule_builder solaris_rule_builder_t;

/* Host-supplied named byte blob available during offline compile (RULE-SET).
 * Borrowed only until compilation returns. */
typedef struct solaris_rule_resource {
    const char *name;
    const void *data;
    size_t length;
} solaris_rule_resource_t;

/* Rule module descriptor (exactly 5 members). Registered via
 * modules/builtin.json ("rule_descriptors") and individually trimmable.
 *
 * compile emits entries into the core's indexes via solaris_rule_emit_* and/or
 * stores an immutable residual matcher in *residual (allocated from the
 * builder budget, freed via free). match is pure, synchronous, and performs no
 * I/O; it is called only when *residual != NULL. free may be NULL when compile
 * never produces a residual, and must otherwise accept NULL. */
typedef struct solaris_rule_module {
    const char *name;
    uint32_t needs;
    solaris_status_t (*compile)(const char *value, solaris_rule_builder_t *builder,
                                void **residual, const solaris_config_sink_t *diag);
    int (*match)(const void *residual, const solaris_rule_flow_t *flow);
    void (*free)(void *residual);
} solaris_rule_module_t;

/* Core builder API exposed to rule modules during offline config compile. */
solaris_status_t solaris_rule_emit_domain(solaris_rule_builder_t *builder, const char *text, uint32_t kind);
solaris_status_t solaris_rule_emit_cidr(solaris_rule_builder_t *builder, uint32_t direction,
                                        const solaris_address_t *prefix, uint32_t prefix_length);
solaris_budget_t *solaris_rule_builder_budget(const solaris_rule_builder_t *builder);
const solaris_rule_resource_t *solaris_rule_builder_resource(const solaris_rule_builder_t *builder,
                                                             const char *name);
void solaris_rule_builder_limits(const solaris_rule_builder_t *builder, size_t *resource_bytes,
                                 uint32_t *line_bytes, uint32_t *entry_limit);
/* Compiles one sub-rule (e.g. a line inside RULE-SET) under the current rule
 * index, combining outer and line no-resolve flags. */
solaris_status_t solaris_rule_builder_compile_subrule(solaris_rule_builder_t *builder,
                                                      const solaris_rule_module_t *module,
                                                      const char *value, int line_no_resolve,
                                                      void **residual, const solaris_config_sink_t *diag);
int solaris_rule_builder_in_subrule(const solaris_rule_builder_t *builder);

/* Generated registry of rule modules enabled in this build. */
const solaris_rule_module_t *solaris_rule_module_find(const char *name, size_t length);
size_t solaris_rule_module_count(void);
const solaris_rule_module_t *solaris_rule_module_at(size_t index);
#endif
