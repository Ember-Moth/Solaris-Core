#ifndef SOLARIS_TEST_POLICY_NAIVE_H
#define SOLARIS_TEST_POLICY_NAIVE_H
#include "contracts/policy/route.h"

/* Naive linear reference route matcher moved out of the old job.c switch and
 * extended to RULE-SET. Uses zero index structures; serves as the independent
 * semantic oracle for differential testing against the indexed engine. */
enum {
    SOLARIS_NAIVE_DOMAIN = 1,
    SOLARIS_NAIVE_DOMAIN_SUFFIX,
    SOLARIS_NAIVE_DOMAIN_KEYWORD,
    SOLARIS_NAIVE_IP_CIDR,
    SOLARIS_NAIVE_IP_CIDR6,
    SOLARIS_NAIVE_SRC_IP_CIDR,
    SOLARIS_NAIVE_SRC_PORT,
    SOLARIS_NAIVE_DST_PORT,
    SOLARIS_NAIVE_NETWORK
};

typedef struct solaris_naive_matcher {
    uint32_t kind, no_resolve, network, prefix_length;
    uint16_t port_first, port_last;
    char domain[256];
    solaris_address_t address;
} solaris_naive_matcher_t;

typedef struct solaris_naive_rule {
    uint64_t target_id;
    int is_final, no_resolve;
    solaris_naive_matcher_t *matchers;
    size_t matcher_count, matcher_cap;
} solaris_naive_rule_t;

typedef struct solaris_naive_table {
    solaris_naive_rule_t *rules;
    size_t rule_count, rule_cap;
} solaris_naive_table_t;

typedef struct solaris_naive_decision {
    solaris_status_t status;
    uint64_t rule_index;
    uint64_t node_id;
    solaris_address_t dial_target;
    unsigned dns_calls;
} solaris_naive_decision_t;

typedef struct solaris_naive_env {
    void *context;
    solaris_status_t (*acquire)(void *context, uint64_t target_id, uint64_t *node_id, uint32_t *caps);
    solaris_status_t (*resolve)(void *context, const solaris_address_t *target,
                                solaris_address_t *answers, size_t *count);
} solaris_naive_env_t;

void solaris_naive_table_init(solaris_naive_table_t *table);
void solaris_naive_table_free(solaris_naive_table_t *table);
solaris_status_t solaris_naive_table_add(solaris_naive_table_t *table, const char *kind,
                                         const char *value, int no_resolve, uint64_t target_id,
                                         const solaris_rule_resource_t *resources, size_t resource_count);
solaris_status_t solaris_naive_table_add_final(solaris_naive_table_t *table, uint64_t target_id);
solaris_naive_decision_t solaris_naive_route(const solaris_naive_table_t *table,
                                             const solaris_flow_metadata_t *metadata,
                                             solaris_mode_t mode, uint64_t direct_target,
                                             uint64_t global_target, const solaris_naive_env_t *env);
#endif
