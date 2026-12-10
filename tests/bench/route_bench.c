/* Standalone route index miss-latency microbenchmark (NOT registered in CTest).
 * Demonstrates O(1) miss latency independent of rule count for both the merged
 * open-addressing domain table and the flat-array bitwise CIDR prefix trie. */
#include "policy/route/internal.h"
#include <inttypes.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <uv.h>

#define CHECK(x) do { if (!(x)) { fprintf(stderr, "%s:%d: %s\n", __FILE__, __LINE__, #x); abort(); } } while (0)

static void bench_domains(size_t count, size_t iterations)
{
    solaris_budget_t *budget = NULL;
    CHECK(solaris_budget_create(256u * 1024u * 1024u, NULL, &budget) == SOLARIS_OK);
    solaris_route_builder_options_t bopts = {.budget = budget};
    solaris_rule_builder_t *b = NULL;
    CHECK(solaris_rule_builder_create(&bopts, &b) == SOLARIS_OK);
    uint64_t t0 = uv_hrtime();
    for (size_t i = 0; i < count; ++i) {
        char buf[64];
        (void)snprintf(buf, sizeof(buf), "r%zu.s%zu.example.com", i, i & 255u);
        CHECK(solaris_rule_builder_add(b, (i & 1u) ? "DOMAIN-SUFFIX" : "DOMAIN", buf, 0, 1u, NULL) == SOLARIS_OK);
    }
    CHECK(solaris_rule_builder_add_final(b, 2u) == SOLARIS_OK);
    solaris_route_table_t *table = NULL;
    CHECK(solaris_rule_builder_finish(&b, &table) == SOLARIS_OK);
    uint64_t compile_us = (uv_hrtime() - t0) / 1000u;
    size_t mem_kb = solaris_budget_used(budget) / 1024u;

    char miss_q[256][64], hit_q[256][64];
    for (size_t i = 0; i < 256u; ++i) {
        (void)snprintf(miss_q[i], sizeof(miss_q[i]), "m%zu.u%zu.notlisted.org", i, (i * 7u) & 63u);
        size_t idx = i % count;
        (void)snprintf(hit_q[i], sizeof(hit_q[i]), "%sr%zu.s%zu.example.com",
                       (idx & 1u) ? "sub." : "", idx, idx & 255u);
    }
    volatile uint32_t sink = 0;
    uint32_t limit = (uint32_t)table->rule_count;
    for (size_t i = 0; i < 20000u; ++i)
        sink ^= solaris_route_domain_lookup(table, miss_q[i & 255u], 0u, limit);

    uint64_t m0 = uv_hrtime();
    for (size_t i = 0; i < iterations; ++i)
        sink ^= solaris_route_domain_lookup(table, miss_q[i & 255u], 0u, limit);
    uint64_t miss_ns = uv_hrtime() - m0;

    uint64_t h0 = uv_hrtime();
    for (size_t i = 0; i < iterations; ++i)
        sink ^= solaris_route_domain_lookup(table, hit_q[i & 255u], 0u, limit);
    uint64_t hit_ns = uv_hrtime() - h0;
    (void)sink;

    printf("domain  N=%-7zu compile=%5" PRIu64 " us  mem=%6zu KiB  miss=%6.1f ns/op  hit=%6.1f ns/op\n",
           count, compile_us, mem_kb, (double)miss_ns / (double)iterations, (double)hit_ns / (double)iterations);
    solaris_route_table_destroy(table);
    CHECK(solaris_budget_used(budget) == 0u);
    solaris_budget_release(budget);
}

static void bench_cidrs(size_t count, size_t iterations)
{
    solaris_budget_t *budget = NULL;
    CHECK(solaris_budget_create(256u * 1024u * 1024u, NULL, &budget) == SOLARIS_OK);
    solaris_route_builder_options_t bopts = {.budget = budget};
    solaris_rule_builder_t *b = NULL;
    CHECK(solaris_rule_builder_create(&bopts, &b) == SOLARIS_OK);
    uint64_t t0 = uv_hrtime();
    for (size_t i = 0; i < count; ++i) {
        char buf[64];
        unsigned a = 10u + (unsigned)((i >> 16) & 63u);
        unsigned b1 = (unsigned)((i >> 8) & 255u);
        unsigned c = (unsigned)(i & 255u);
        (void)snprintf(buf, sizeof(buf), "%u.%u.%u.0/24", a, b1, c);
        CHECK(solaris_rule_builder_add(b, "IP-CIDR", buf, 1, 1u, NULL) == SOLARIS_OK);
    }
    CHECK(solaris_rule_builder_add_final(b, 2u) == SOLARIS_OK);
    solaris_route_table_t *table = NULL;
    CHECK(solaris_rule_builder_finish(&b, &table) == SOLARIS_OK);
    uint64_t compile_us = (uv_hrtime() - t0) / 1000u;
    size_t mem_kb = solaris_budget_used(budget) / 1024u;

    solaris_address_t miss_ip, hit_ip;
    CHECK(solaris_address_parse("203.0.113.7", 443, &miss_ip) == SOLARIS_OK);
    CHECK(solaris_address_parse("10.0.0.7", 443, &hit_ip) == SOLARIS_OK);
    volatile uint32_t sink = 0;
    uint32_t limit = (uint32_t)table->rule_count;
    for (size_t i = 0; i < 10000u; ++i)
        sink ^= solaris_route_cidr_lookup(&table->dst_cidr, &miss_ip, 0u, limit);

    uint64_t m0 = uv_hrtime();
    for (size_t i = 0; i < iterations; ++i)
        sink ^= solaris_route_cidr_lookup(&table->dst_cidr, &miss_ip, 0u, limit);
    uint64_t miss_ns = uv_hrtime() - m0;

    uint64_t h0 = uv_hrtime();
    for (size_t i = 0; i < iterations; ++i)
        sink ^= solaris_route_cidr_lookup(&table->dst_cidr, &hit_ip, 0u, limit);
    uint64_t hit_ns = uv_hrtime() - h0;
    (void)sink;

    printf("cidr    N=%-7zu compile=%5" PRIu64 " us  mem=%6zu KiB  miss=%6.1f ns/op  hit=%6.1f ns/op\n",
           count, compile_us, mem_kb, (double)miss_ns / (double)iterations, (double)hit_ns / (double)iterations);
    solaris_route_table_destroy(table);
    CHECK(solaris_budget_used(budget) == 0u);
    solaris_budget_release(budget);
}

int main(void)
{
    const size_t sizes[] = {10u, 100u, 1000u, 10000u, 100000u};
    const size_t iterations = 1000000u;
    for (size_t i = 0; i < sizeof(sizes) / sizeof(*sizes); ++i) bench_domains(sizes[i], iterations);
    for (size_t i = 0; i < sizeof(sizes) / sizeof(*sizes); ++i) bench_cidrs(sizes[i], iterations);
    return 0;
}
