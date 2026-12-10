#ifndef SOLARIS_ROUTE_INTERNAL_H
#define SOLARIS_ROUTE_INTERNAL_H
#include "contracts/policy/route.h"

enum {
    SOLARIS_RULE_SLOT_FINAL    = 1u << 0,
    SOLARIS_RULE_SLOT_RESOLVES = 1u << 1
};

typedef struct solaris_rule_dup {
    uint32_t rule; /* 0-based rule index; chains descend from head */
    uint32_t next; /* 1-based index into dups[], 0 = end */
} solaris_rule_dup_t;

typedef struct solaris_domain_slot {
    uint64_t hash;       /* full hash (XORed with suffix mix when suffix != 0) */
    uint32_t offset;     /* byte offset in strings arena */
    uint32_t rule_plus1; /* earliest rule index + 1; 0 = empty slot */
    uint32_t dup;        /* 1-based head in dups[], 0 = none */
    uint16_t length;     /* 1..255 */
    uint8_t suffix;      /* 0 = exact, 1 = suffix */
} solaris_domain_slot_t;

typedef struct solaris_domain_index {
    solaris_domain_slot_t *slots;
    uint32_t mask, count, capacity;
    char *strings;
    size_t str_len, str_cap;
    solaris_rule_dup_t *dups;
    size_t dup_count, dup_cap;
} solaris_domain_index_t;

typedef struct solaris_cidr_node {
    uint32_t next[2];    /* 1-based child index, 0 = absent */
    uint32_t rule_plus1; /* earliest rule index + 1; 0 = no terminal */
    uint32_t dup;        /* 1-based head in dups[], 0 = none */
} solaris_cidr_node_t;

typedef struct solaris_cidr_trie {
    solaris_cidr_node_t *nodes;
    size_t count, capacity; /* 0 = IPv4 root, 1 = IPv6 root */
    solaris_rule_dup_t *dups;
    size_t dup_count, dup_cap;
} solaris_cidr_trie_t;

typedef struct solaris_rule_residual {
    const solaris_rule_module_t *module;
    void *state;
    uint32_t rule_index;
    uint32_t needs_dst_ip;
} solaris_rule_residual_t;

typedef struct solaris_route_rule_slot {
    uint64_t target_id;
    uint32_t flags;
} solaris_route_rule_slot_t;

struct solaris_route_table {
    solaris_route_rule_slot_t *rules;
    size_t rule_count, rule_cap;
    uint32_t earliest_resolve;
    uint32_t final_index;
    uint64_t fingerprint;
    solaris_domain_index_t domains;
    solaris_cidr_trie_t dst_cidr;
    solaris_cidr_trie_t src_cidr;
    solaris_rule_residual_t *residuals;
    size_t residual_count, residual_cap;
};

/* Core read-only index lookups used by route job (zero allocation). */
uint32_t solaris_route_domain_lookup(const solaris_route_table_t *table, const char *domain,
                                     uint32_t floor, uint32_t limit);
uint32_t solaris_route_cidr_lookup(const solaris_cidr_trie_t *trie, const solaris_address_t *address,
                                   uint32_t floor, uint32_t limit);
uint32_t solaris_route_residual_lookup(const solaris_route_table_t *table, const solaris_rule_flow_t *flow,
                                       uint32_t floor, uint32_t limit, int allow_dst_ip, uint32_t dst_min);
uint32_t solaris_route_next_resolve(const solaris_route_table_t *table, uint32_t floor, uint32_t limit);
#endif
