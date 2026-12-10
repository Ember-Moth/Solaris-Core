#include "config/image/internal.h"
#include "contracts/policy/route.h"
#include "runtime/engine/internal.h"
#include "solaris_builtin_modules.h"
#include "support/runtime/event.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define CHECK(x) do { if (!(x)) { fprintf(stderr, "%s:%d: %s\n", __FILE__, __LINE__, #x); abort(); } } while (0)
#define HEADER "[General]\nconfig-version = 1\nmode = rule\n[Rule]\n"

typedef struct {
    solaris_engine_t *engine;
    solaris_executor_t *owner;
    solaris_outbound_t outbounds[3];
    solaris_test_event_t done;
    solaris_route_table_t *table;
    solaris_flow_metadata_t meta;
    solaris_address_t dns_answer;
    int has_answer;
    solaris_deferred_t dns_defer;
    solaris_resolve_fn dns_cb;
    void *dns_user;
    unsigned dns_calls;
    solaris_status_t status;
    uint64_t rule_index, node_id;
} eval_t;

static uint32_t mock_caps(void *ctx) { (void)ctx; return SOLARIS_OUTBOUND_STREAM | SOLARIS_OUTBOUND_DATAGRAM; }
static const solaris_outbound_ops_t mock_ops = {.capabilities = mock_caps};
static void lease_noop(void *ctx) { (void)ctx; }
static solaris_status_t eval_acquire(void *ctx, solaris_executor_t *owner, uint64_t tid,
                                     const solaris_flow_metadata_t *flow, solaris_dial_plan_t *plan, uint32_t *caps)
{
    (void)flow;
    eval_t *e = ctx; CHECK(owner == e->owner && tid >= 1 && tid <= 3);
    *plan = (solaris_dial_plan_t){.outbound = &e->outbounds[tid - 1], .context = e, .release = lease_noop, .node_id = tid};
    *caps = SOLARIS_OUTBOUND_STREAM | SOLARIS_OUTBOUND_DATAGRAM;
    return SOLARIS_OK;
}
static void eval_dns_deliver(void *ctx)
{
    eval_t *e = ctx;
    e->dns_cb(e->dns_user, e->has_answer ? SOLARIS_OK : SOLARIS_EIO,
              e->has_answer ? &e->dns_answer : NULL, e->has_answer ? 1u : 0u);
}
static solaris_status_t eval_resolve(void *ctx, solaris_executor_t *owner, const solaris_address_t *target,
                                     uint64_t timeout, solaris_resolve_fn cb, void *user, void **req)
{
    eval_t *e = ctx; (void)target; (void)timeout;
    e->dns_calls++; e->dns_cb = cb; e->dns_user = user; *req = e;
    e->dns_defer = (solaris_deferred_t){.run = eval_dns_deliver, .context = e};
    return solaris_executor_defer(owner, &e->dns_defer);
}
static void eval_cancel_resolve(void *ctx, void *req) { (void)ctx; (void)req; }
static void eval_done(void *ctx, solaris_status_t status, solaris_route_result_t *res)
{
    eval_t *e = ctx; e->status = status;
    e->rule_index = status == SOLARIS_OK ? res->rule_index : UINT64_MAX;
    e->node_id = status == SOLARIS_OK ? res->plan.node_id : 0;
    solaris_test_event_signal(&e->done);
}
static void eval_start(void *ctx, solaris_status_t st)
{
    eval_t *e = ctx; CHECK(st == SOLARIS_OK);
    solaris_route_options_t opts = {
        .owner = e->owner, .metadata = e->meta, .mode = SOLARIS_MODE_RULE, .table = e->table,
        .direct_target = 1, .global_target = 1, .timeout_ms = 5000, .context = e,
        .acquire = eval_acquire, .resolve = eval_resolve, .cancel_resolve = eval_cancel_resolve,
        .done = eval_done, .user = e
    };
    solaris_route_job_t *job = NULL;
    CHECK(solaris_route_start(&opts, &job) == SOLARIS_OK && job);
}
static void eval_run(eval_t *e, solaris_route_table_t *table, const char *dst, uint16_t dport,
                     const char *src, uint16_t sport, uint32_t net, const char *dns_ip)
{
    e->table = table; e->dns_calls = 0; e->status = SOLARIS_EINVAL;
    memset(&e->meta, 0, sizeof(e->meta));
    e->meta.network = net;
    CHECK(solaris_address_parse(dst, dport, &e->meta.destination) == SOLARIS_OK);
    if (src) CHECK(solaris_address_parse(src, sport, &e->meta.source) == SOLARIS_OK);
    else e->meta.source.port = sport;
    e->has_answer = dns_ip != NULL;
    if (dns_ip) CHECK(solaris_address_parse(dns_ip, 0, &e->dns_answer) == SOLARIS_OK);
    CHECK(solaris_executor_post(e->owner, eval_start, e) == SOLARIS_OK);
    solaris_test_event_wait(&e->done);
    CHECK(e->status == SOLARIS_OK);
}

static void check_registry(void)
{
    size_t count = solaris_rule_module_count();
    CHECK(count == (size_t)SOLARIS_BUILTIN_RULE_COUNT);
    for (size_t i = 0; i < count; ++i) {
        const solaris_rule_module_t *m = solaris_rule_module_at(i);
        CHECK(m && m->name && m->name[0] && m->compile);
        CHECK((m->needs & ~(SOLARIS_RULE_NEED_DOMAIN | SOLARIS_RULE_NEED_DST_IP |
                            SOLARIS_RULE_NEED_SRC_IP | SOLARIS_RULE_NEED_PORT)) == 0u);
        CHECK(solaris_rule_module_find(m->name, strlen(m->name)) == m);
    }
    CHECK(solaris_rule_module_at(count) == NULL);
    CHECK(solaris_rule_module_find("NONEXISTENT", 11) == NULL);
}

static void check_modules(eval_t *e)
{
    solaris_budget_t *budget; CHECK(solaris_budget_create(4u * 1024u * 1024u, NULL, &budget) == SOLARIS_OK);
    solaris_route_builder_options_t bopts = {.budget = budget};
#if SOLARIS_HAS_RULE_DOMAIN
    {
        solaris_rule_builder_t *b; CHECK(solaris_rule_builder_create(&bopts, &b) == SOLARIS_OK);
        CHECK(solaris_rule_builder_add(b, "DOMAIN", "Exact.Example.", 0, 2, NULL) == SOLARIS_OK);
        CHECK(solaris_rule_builder_add(b, "DOMAIN-SUFFIX", ".Sub.Example.", 0, 3, NULL) == SOLARIS_OK);
        CHECK(solaris_rule_builder_add(b, "DOMAIN-KEYWORD", "Key_Word", 0, 2, NULL) == SOLARIS_OK);
        CHECK(solaris_rule_builder_add(b, "DOMAIN", "a.com", 1, 2, NULL) == SOLARIS_EINVAL);
        CHECK(solaris_rule_builder_add(b, "DOMAIN-SUFFIX", "a.com", 1, 2, NULL) == SOLARIS_EINVAL);
        CHECK(solaris_rule_builder_add(b, "DOMAIN-KEYWORD", "kw", 1, 2, NULL) == SOLARIS_EINVAL);
        CHECK(solaris_rule_builder_add(b, "DOMAIN", "bad..example", 0, 2, NULL) == SOLARIS_EINVAL);
        CHECK(solaris_rule_builder_add(b, "DOMAIN", "", 0, 2, NULL) == SOLARIS_EINVAL);
        CHECK(solaris_rule_builder_add_final(b, 1) == SOLARIS_OK);
        solaris_route_table_t *t; CHECK(solaris_rule_builder_finish(&b, &t) == SOLARIS_OK);
        eval_run(e, t, "exact.example", 443, "127.0.0.1", 1000, SOLARIS_NETWORK_TCP, NULL);
        CHECK(e->rule_index == 0 && e->node_id == 2 && !e->dns_calls);
        eval_run(e, t, "a.b.sub.example", 443, "127.0.0.1", 1000, SOLARIS_NETWORK_TCP, NULL);
        CHECK(e->rule_index == 1 && e->node_id == 3 && !e->dns_calls);
        eval_run(e, t, "notsub.example", 443, "127.0.0.1", 1000, SOLARIS_NETWORK_TCP, NULL);
        CHECK(e->rule_index == 3 && e->node_id == 1);
        eval_run(e, t, "my-key_word-host.test", 443, "127.0.0.1", 1000, SOLARIS_NETWORK_TCP, NULL);
        CHECK(e->rule_index == 2 && e->node_id == 2);
        solaris_route_table_destroy(t);
    }
#endif
#if SOLARIS_HAS_RULE_CIDR
    {
        solaris_rule_builder_t *b; CHECK(solaris_rule_builder_create(&bopts, &b) == SOLARIS_OK);
        CHECK(solaris_rule_builder_add(b, "IP-CIDR", "10.1.2.3/8", 1, 2, NULL) == SOLARIS_OK);
        CHECK(solaris_rule_builder_add(b, "IP-CIDR6", "2001:db8:abcd::1/48", 0, 3, NULL) == SOLARIS_OK);
        CHECK(solaris_rule_builder_add(b, "SRC-IP-CIDR", "192.168.5.9/16", 0, 2, NULL) == SOLARIS_OK);
        CHECK(solaris_rule_builder_add(b, "SRC-IP-CIDR", "fd00::1/64", 0, 3, NULL) == SOLARIS_OK);
        CHECK(solaris_rule_builder_add(b, "SRC-IP-CIDR", "10.0.0.0/8", 1, 2, NULL) == SOLARIS_EINVAL);
        CHECK(solaris_rule_builder_add(b, "IP-CIDR", "::1/128", 0, 2, NULL) == SOLARIS_EINVAL);
        CHECK(solaris_rule_builder_add(b, "IP-CIDR6", "127.0.0.1/8", 0, 2, NULL) == SOLARIS_EINVAL);
        CHECK(solaris_rule_builder_add(b, "IP-CIDR", "10.0.0.0/33", 0, 2, NULL) == SOLARIS_EINVAL);
        CHECK(solaris_rule_builder_add(b, "IP-CIDR6", "::/129", 0, 2, NULL) == SOLARIS_EINVAL);
        CHECK(solaris_rule_builder_add_final(b, 1) == SOLARIS_OK);
        solaris_route_table_t *t; CHECK(solaris_rule_builder_finish(&b, &t) == SOLARIS_OK);
        eval_run(e, t, "::ffff:10.99.0.1", 443, "1.2.3.4", 1000, SOLARIS_NETWORK_TCP, NULL);
        CHECK(e->rule_index == 0 && e->node_id == 2 && !e->dns_calls);
        eval_run(e, t, "host.example", 443, "1.2.3.4", 1000, SOLARIS_NETWORK_TCP, "2001:db8:abcd::99");
        CHECK(e->rule_index == 1 && e->node_id == 3 && e->dns_calls == 1);
        eval_run(e, t, "host.example", 443, "::ffff:192.168.9.9", 1000, SOLARIS_NETWORK_TCP, "10.5.5.5");
        CHECK(e->rule_index == 2 && e->node_id == 2 && e->dns_calls == 1);
        eval_run(e, t, "host.example", 443, "fd00::abcd", 1000, SOLARIS_NETWORK_TCP, "10.5.5.5");
        CHECK(e->rule_index == 3 && e->node_id == 3 && e->dns_calls == 1);
        solaris_route_table_destroy(t);
    }
#endif
#if SOLARIS_HAS_RULE_PORT
    {
        solaris_rule_builder_t *b; CHECK(solaris_rule_builder_create(&bopts, &b) == SOLARIS_OK);
        CHECK(solaris_rule_builder_add(b, "SRC-PORT", "0-1024", 0, 2, NULL) == SOLARIS_OK);
        CHECK(solaris_rule_builder_add(b, "DST-PORT", "8443", 0, 3, NULL) == SOLARIS_OK);
        CHECK(solaris_rule_builder_add(b, "SRC-PORT", "443", 1, 2, NULL) == SOLARIS_EINVAL);
        CHECK(solaris_rule_builder_add(b, "DST-PORT", "443", 1, 2, NULL) == SOLARIS_EINVAL);
        CHECK(solaris_rule_builder_add(b, "DST-PORT", "500-400", 0, 2, NULL) == SOLARIS_EINVAL);
        CHECK(solaris_rule_builder_add(b, "DST-PORT", "65536", 0, 2, NULL) == SOLARIS_EINVAL);
        CHECK(solaris_rule_builder_add_final(b, 1) == SOLARIS_OK);
        solaris_route_table_t *t; CHECK(solaris_rule_builder_finish(&b, &t) == SOLARIS_OK);
        eval_run(e, t, "a.test", 443, "127.0.0.1", 1024, SOLARIS_NETWORK_TCP, NULL);
        CHECK(e->rule_index == 0 && e->node_id == 2);
        eval_run(e, t, "a.test", 8443, "127.0.0.1", 50000, SOLARIS_NETWORK_TCP, NULL);
        CHECK(e->rule_index == 1 && e->node_id == 3);
        solaris_route_table_destroy(t);
    }
#endif
#if SOLARIS_HAS_RULE_NETWORK
    {
        solaris_rule_builder_t *b; CHECK(solaris_rule_builder_create(&bopts, &b) == SOLARIS_OK);
        CHECK(solaris_rule_builder_add(b, "NETWORK", "UDP", 0, 2, NULL) == SOLARIS_OK);
        CHECK(solaris_rule_builder_add(b, "NETWORK", "tcp", 1, 2, NULL) == SOLARIS_EINVAL);
        CHECK(solaris_rule_builder_add(b, "NETWORK", "icmp", 0, 2, NULL) == SOLARIS_EINVAL);
        CHECK(solaris_rule_builder_add_final(b, 1) == SOLARIS_OK);
        solaris_route_table_t *t; CHECK(solaris_rule_builder_finish(&b, &t) == SOLARIS_OK);
        eval_run(e, t, "a.test", 443, "127.0.0.1", 50000, SOLARIS_NETWORK_UDP, NULL);
        CHECK(e->rule_index == 0 && e->node_id == 2);
        eval_run(e, t, "a.test", 443, "127.0.0.1", 50000, SOLARIS_NETWORK_TCP, NULL);
        CHECK(e->rule_index == 1 && e->node_id == 1);
        solaris_route_table_destroy(t);
    }
#endif
    /* FINAL-only table always works even when every rule module is disabled. */
    {
        solaris_rule_builder_t *b; CHECK(solaris_rule_builder_create(&bopts, &b) == SOLARIS_OK);
        CHECK(solaris_rule_builder_add_final(b, 2) == SOLARIS_OK);
        solaris_route_table_t *t; CHECK(solaris_rule_builder_finish(&b, &t) == SOLARIS_OK);
        eval_run(e, t, "final-only.example", 443, "127.0.0.1", 1000, SOLARIS_NETWORK_TCP, NULL);
        CHECK(e->rule_index == 0 && e->node_id == 2 && !e->dns_calls);
        solaris_route_table_destroy(t);
    }
    CHECK(solaris_budget_used(budget) == 0u);
    solaris_budget_release(budget);
}

#if SOLARIS_HAS_RULE_SET && SOLARIS_HAS_DIRECT && SOLARIS_HAS_BLOCK
static void expect_res_error(const char *conf, const solaris_config_resource_t *res, size_t rcnt,
                             size_t rlimit, uint32_t llimit, uint32_t elimit,
                             solaris_status_t expected, const char *path_substr, uint32_t expected_line)
{
    solaris_config_options_t o; solaris_config_options_init(&o);
    o.resources = res; o.resource_count = rcnt;
    if (rlimit) o.resource_limit_bytes = rlimit;
    if (llimit) o.line_limit_bytes = llimit;
    if (elimit) o.entry_limit = elimit;
    solaris_config_t *img = (void *)1; solaris_diagnostics_t *d = NULL; solaris_error_t err;
    solaris_status_t st = solaris_config_compile_bytes(conf, strlen(conf), &o, &img, &d, &err);
    CHECK(st == expected && !img && err.code == expected);
    if (path_substr || expected_line) {
        int found = 0;
        for (size_t i = 0; i < solaris_diagnostics_count(d); ++i) {
            solaris_config_diagnostic_t x; CHECK(solaris_diagnostics_get(d, i, &x) == SOLARIS_OK);
            if ((!path_substr || strstr(x.path, path_substr)) && (!expected_line || x.line == expected_line) &&
                x.status == expected)
                found = 1;
        }
        if (!found) {
            fprintf(stderr, "Expected path~'%s' line=%u status=%d\n", path_substr ? path_substr : "", expected_line, expected);
            for (size_t i = 0; i < solaris_diagnostics_count(d); ++i) {
                solaris_config_diagnostic_t x; solaris_diagnostics_get(d, i, &x);
                fprintf(stderr, "  got path='%s' %u:%u status=%d msg='%s'\n", x.path, x.line, x.column, x.status, x.message);
            }
            abort();
        }
    }
    solaris_diagnostics_release(d);
}

#if SOLARIS_HAS_RULE_DOMAIN && SOLARIS_HAS_RULE_CIDR && SOLARIS_HAS_RULE_PORT && SOLARIS_HAS_RULE_NETWORK
typedef struct { size_t calls, fail, live; } alloc_t;
static void *fail_alloc(void *ctx, size_t n)
{
    alloc_t *a = ctx;
    if (++a->calls == a->fail) return NULL;
    void *p = malloc(n); if (p) a->live++; return p;
}
static void fail_free(void *ctx, void *p) { alloc_t *a = ctx; CHECK(a->live); a->live--; free(p); }
#endif

static void check_ruleset(eval_t *e)
{
    (void)e;
    /* Invalid option-level resource descriptors. */
    {
        solaris_config_resource_t bad_null = {.name = NULL, .data = "", .length = 0};
        expect_res_error(HEADER "FINAL,DIRECT\n", &bad_null, 1, 0, 0, 0, SOLARIS_EINVAL, NULL, 0);
        solaris_config_resource_t bad_empty = {.name = "", .data = "", .length = 0};
        expect_res_error(HEADER "FINAL,DIRECT\n", &bad_empty, 1, 0, 0, 0, SOLARIS_EINVAL, NULL, 0);
        solaris_config_resource_t bad_ctrl = {.name = "a\nb", .data = "", .length = 0};
        expect_res_error(HEADER "FINAL,DIRECT\n", &bad_ctrl, 1, 0, 0, 0, SOLARIS_EINVAL, NULL, 0);
        solaris_config_resource_t bad_data = {.name = "a", .data = NULL, .length = 5};
        expect_res_error(HEADER "FINAL,DIRECT\n", &bad_data, 1, 0, 0, 0, SOLARIS_EINVAL, NULL, 0);
        solaris_config_resource_t dup[2] = {{.name = "x", .data = "", .length = 0}, {.name = "x", .data = "", .length = 0}};
        expect_res_error(HEADER "FINAL,DIRECT\n", dup, 2, 0, 0, 0, SOLARIS_EINVAL, NULL, 0);
        solaris_config_options_t o; solaris_config_options_init(&o);
        o.resources = NULL; o.resource_count = 1;
        solaris_config_t *img = NULL;
        CHECK(solaris_config_compile_bytes(HEADER "FINAL,DIRECT\n", strlen(HEADER "FINAL,DIRECT\n"), &o, &img, NULL, NULL) == SOLARIS_EINVAL);
        solaris_config_options_init(&o); o.resource_limit_bytes = 67108865u;
        CHECK(solaris_config_compile_bytes(HEADER "FINAL,DIRECT\n", strlen(HEADER "FINAL,DIRECT\n"), &o, &img, NULL, NULL) == SOLARIS_EINVAL);
    }
    /* Missing resource. */
    expect_res_error(HEADER "RULE-SET,missing,REJECT\nFINAL,DIRECT\n", NULL, 0, 0, 0, 0, SOLARIS_EINVAL, "Rule[0]", 5);
    /* Oversized referenced and unreferenced resources. */
    {
        char big[64]; memset(big, '#', sizeof(big));
        solaris_config_resource_t r = {.name = "bigset", .data = big, .length = sizeof(big)};
        expect_res_error(HEADER "RULE-SET,bigset,REJECT\nFINAL,DIRECT\n", &r, 1, 32, 0, 0, SOLARIS_EOVERFLOW, "Rule[0].bigset", 1);
        expect_res_error(HEADER "FINAL,DIRECT\n", &r, 1, 32, 0, 0, SOLARIS_EOVERFLOW, "bigset", 0);
    }
    /* Invalid lines inside resource carry resource name and exact 1-based line number. */
    {
        const struct { const char *body; solaris_status_t st; uint32_t line; } cases[] = {
            {"# comment\n\nBADLINE\n", SOLARIS_EINVAL, 3},
            {"# ok\nFINAL,DIRECT\n", SOLARIS_EINVAL, 2},
            {"# ok\n# ok\n# ok\nRULE-SET,other\n", SOLARIS_EINVAL, 4},
            {"UNKNOWN-KIND,foo\n", SOLARIS_ENOTSUP, 1},
            {"# l1\n#!include x\n", SOLARIS_ENOTSUP, 2},
            {"# l1\nbad \xc0\xaf utf8\n", SOLARIS_EINVAL, 2},
            {"# l1\nbare\rcr\n", SOLARIS_EINVAL, 2},
#if SOLARIS_HAS_RULE_DOMAIN
            {"DOMAIN,ok.example\nDOMAIN,bad..example\n", SOLARIS_EINVAL, 2},
            {"DOMAIN,ok.example,no-resolve\n", SOLARIS_EINVAL, 1},
            {"DOMAIN,ok.example,extra\n", SOLARIS_EINVAL, 1},
            {"DOMAIN,ok.example,no-resolve,extra\n", SOLARIS_EINVAL, 1},
#endif
#if SOLARIS_HAS_RULE_CIDR
            {"IP-CIDR,10.0.0.0/8\nIP-CIDR,10.0.0.0/99\n", SOLARIS_EINVAL, 2},
            {"SRC-IP-CIDR,10.0.0.0/8,no-resolve\n", SOLARIS_EINVAL, 1},
#endif
        };
        for (size_t i = 0; i < sizeof(cases) / sizeof(*cases); ++i) {
            solaris_config_resource_t r = {.name = "bad_list", .data = cases[i].body, .length = strlen(cases[i].body)};
            expect_res_error(HEADER "RULE-SET,bad_list,REJECT\nFINAL,DIRECT\n", &r, 1, 0, 0, 0,
                             cases[i].st, "Rule[0].bad_list", cases[i].line);
        }
        /* NUL byte inside resource. */
        const char with_nul[] = "# line1\nDOMAIN,a\0b\n";
        solaris_config_resource_t rn = {.name = "nul_list", .data = with_nul, .length = sizeof(with_nul) - 1u};
        expect_res_error(HEADER "RULE-SET,nul_list,REJECT\nFINAL,DIRECT\n", &rn, 1, 0, 0, 0,
                         SOLARIS_EINVAL, "Rule[0].nul_list", 2);
        /* Line limit & entry limit inside resource. */
#if SOLARIS_HAS_RULE_DOMAIN
        const char *long_line = "DOMAIN,aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa.example\n";
        solaris_config_resource_t rl = {.name = "long_list", .data = long_line, .length = strlen(long_line)};
        expect_res_error(HEADER "RULE-SET,long_list,REJECT\nFINAL,DIRECT\n", &rl, 1, 0, 32, 0,
                         SOLARIS_EOVERFLOW, "Rule[0].long_list", 1);
        const char *many_lines = "DOMAIN,a.t\nDOMAIN,b.t\nDOMAIN,c.t\nDOMAIN,d.t\nDOMAIN,e.t\nDOMAIN,f.t\nDOMAIN,g.t\n";
        solaris_config_resource_t re = {.name = "many_list", .data = many_lines, .length = strlen(many_lines)};
        expect_res_error(HEADER "RULE-SET,many_list,REJECT\nFINAL,DIRECT\n", &re, 1, 0, 0, 6,
                         SOLARIS_EOVERFLOW, "Rule[0].many_list", 7);
#endif
    }
    /* All no-resolve combinations + owned resource independence + BOM/CRLF/comments + OOM rollback. */
#if SOLARIS_HAS_RULE_DOMAIN && SOLARIS_HAS_RULE_CIDR && SOLARIS_HAS_RULE_PORT && SOLARIS_HAS_RULE_NETWORK
    {
        solaris_budget_t *budget; CHECK(solaris_budget_create(4u * 1024u * 1024u, NULL, &budget) == SOLARIS_OK);
        const char *dom_only = "\xef\xbb\xbf# domains\r\nDOMAIN,only.example // inline\r\nDOMAIN-SUFFIX,dom.test ; semi\r\n";
        const char *ip_nr_inner = "IP-CIDR,10.0.0.0/8,no-resolve\n";
        const char *ip_mixed = "IP-CIDR,10.0.0.0/8,no-resolve\nIP-CIDR,192.0.2.0/24\n";
        const char *ip_plain = "IP-CIDR,10.0.0.0/8\n";
        const char *dom_and_ip = "DOMAIN,fast.example\nIP-CIDR,192.0.2.0/24\n";
        const char *empty_res = "# empty\n\n";
        solaris_rule_resource_t res[] = {
            {"dom_only", dom_only, strlen(dom_only)},
            {"ip_nr_inner", ip_nr_inner, strlen(ip_nr_inner)},
            {"ip_mixed", ip_mixed, strlen(ip_mixed)},
            {"ip_plain", ip_plain, strlen(ip_plain)},
            {"dom_and_ip", dom_and_ip, strlen(dom_and_ip)},
            {"empty_res", empty_res, strlen(empty_res)},
        };
        solaris_route_builder_options_t bopts = {.budget = budget, .resources = res, .resource_count = 6};
        /* 1. Domain-only RULE-SET without no-resolve -> never triggers DNS. */
        {
            solaris_rule_builder_t *b; CHECK(solaris_rule_builder_create(&bopts, &b) == SOLARIS_OK);
            CHECK(solaris_rule_builder_add(b, "RULE-SET", "dom_only", 0, 2, NULL) == SOLARIS_OK);
            CHECK(solaris_rule_builder_add(b, "RULE-SET", "empty_res", 0, 3, NULL) == SOLARIS_OK);
            CHECK(solaris_rule_builder_add_final(b, 1) == SOLARIS_OK);
            solaris_route_table_t *t; CHECK(solaris_rule_builder_finish(&b, &t) == SOLARIS_OK);
            eval_run(e, t, "miss.example", 443, "127.0.0.1", 1000, SOLARIS_NETWORK_TCP, "10.1.2.3");
            CHECK(e->rule_index == 2 && e->node_id == 1 && e->dns_calls == 0);
            eval_run(e, t, "a.dom.test", 443, "127.0.0.1", 1000, SOLARIS_NETWORK_TCP, "10.1.2.3");
            CHECK(e->rule_index == 0 && e->node_id == 2 && e->dns_calls == 0);
            solaris_route_table_destroy(t);
        }
        /* 2. Outer no-resolve suppresses inner resolving IP-CIDR, still matches numeric dst. */
        {
            solaris_rule_builder_t *b; CHECK(solaris_rule_builder_create(&bopts, &b) == SOLARIS_OK);
            CHECK(solaris_rule_builder_add(b, "RULE-SET", "ip_plain", 1, 2, NULL) == SOLARIS_OK);
            CHECK(solaris_rule_builder_add_final(b, 1) == SOLARIS_OK);
            solaris_route_table_t *t; CHECK(solaris_rule_builder_finish(&b, &t) == SOLARIS_OK);
            eval_run(e, t, "a.example", 443, "127.0.0.1", 1000, SOLARIS_NETWORK_TCP, "10.1.2.3");
            CHECK(e->rule_index == 1 && e->node_id == 1 && e->dns_calls == 0);
            eval_run(e, t, "10.1.2.3", 443, "127.0.0.1", 1000, SOLARIS_NETWORK_TCP, NULL);
            CHECK(e->rule_index == 0 && e->node_id == 2 && e->dns_calls == 0);
            solaris_route_table_destroy(t);
        }
        /* 3. Inner no-resolve without outer no-resolve -> no DNS. */
        {
            solaris_rule_builder_t *b; CHECK(solaris_rule_builder_create(&bopts, &b) == SOLARIS_OK);
            CHECK(solaris_rule_builder_add(b, "RULE-SET", "ip_nr_inner", 0, 2, NULL) == SOLARIS_OK);
            CHECK(solaris_rule_builder_add_final(b, 1) == SOLARIS_OK);
            solaris_route_table_t *t; CHECK(solaris_rule_builder_finish(&b, &t) == SOLARIS_OK);
            eval_run(e, t, "a.example", 443, "127.0.0.1", 1000, SOLARIS_NETWORK_TCP, "10.1.2.3");
            CHECK(e->rule_index == 1 && e->node_id == 1 && e->dns_calls == 0);
            solaris_route_table_destroy(t);
        }
        /* 4. Mixed inner no-resolve + inner resolving -> triggers DNS! */
        {
            solaris_rule_builder_t *b; CHECK(solaris_rule_builder_create(&bopts, &b) == SOLARIS_OK);
            CHECK(solaris_rule_builder_add(b, "RULE-SET", "ip_mixed", 0, 2, NULL) == SOLARIS_OK);
            CHECK(solaris_rule_builder_add_final(b, 1) == SOLARIS_OK);
            solaris_route_table_t *t; CHECK(solaris_rule_builder_finish(&b, &t) == SOLARIS_OK);
            eval_run(e, t, "a.example", 443, "127.0.0.1", 1000, SOLARIS_NETWORK_TCP, "192.0.2.5");
            CHECK(e->rule_index == 0 && e->node_id == 2 && e->dns_calls == 1);
            solaris_route_table_destroy(t);
        }
        /* 5. Earlier RULE-SET(no-resolve) before resolving IP-CIDR does NOT match post-DNS; later one DOES. */
        {
            solaris_rule_builder_t *b; CHECK(solaris_rule_builder_create(&bopts, &b) == SOLARIS_OK);
            CHECK(solaris_rule_builder_add(b, "RULE-SET", "ip_plain", 1, 2, NULL) == SOLARIS_OK);
            CHECK(solaris_rule_builder_add(b, "IP-CIDR", "192.0.2.0/24", 0, 2, NULL) == SOLARIS_OK);
            CHECK(solaris_rule_builder_add(b, "RULE-SET", "ip_plain", 1, 3, NULL) == SOLARIS_OK);
            CHECK(solaris_rule_builder_add_final(b, 1) == SOLARIS_OK);
            solaris_route_table_t *t; CHECK(solaris_rule_builder_finish(&b, &t) == SOLARIS_OK);
            eval_run(e, t, "a.example", 443, "127.0.0.1", 1000, SOLARIS_NETWORK_TCP, "10.1.2.3");
            CHECK(e->rule_index == 2 && e->node_id == 3 && e->dns_calls == 1);
            solaris_route_table_destroy(t);
        }
        /* 6. RULE-SET with DOMAIN + resolving IP-CIDR: DOMAIN hit avoids DNS! */
        {
            solaris_rule_builder_t *b; CHECK(solaris_rule_builder_create(&bopts, &b) == SOLARIS_OK);
            CHECK(solaris_rule_builder_add(b, "RULE-SET", "dom_and_ip", 0, 2, NULL) == SOLARIS_OK);
            CHECK(solaris_rule_builder_add_final(b, 1) == SOLARIS_OK);
            solaris_route_table_t *t; CHECK(solaris_rule_builder_finish(&b, &t) == SOLARIS_OK);
            eval_run(e, t, "fast.example", 443, "127.0.0.1", 1000, SOLARIS_NETWORK_TCP, "192.0.2.9");
            CHECK(e->rule_index == 0 && e->node_id == 2 && e->dns_calls == 0);
            eval_run(e, t, "other.example", 443, "127.0.0.1", 1000, SOLARIS_NETWORK_TCP, "192.0.2.9");
            CHECK(e->rule_index == 0 && e->node_id == 2 && e->dns_calls == 1);
            solaris_route_table_destroy(t);
        }
        CHECK(solaris_budget_used(budget) == 0u);
        solaris_budget_release(budget);

        /* 7. Public compile: resource memory borrowed only during compile + exhaustive OOM rollback. */
        char conf_buf[] = HEADER "RULE-SET,combo,REJECT\nFINAL,DIRECT\n";
        char res_buf[] = "DOMAIN,d.example\nDOMAIN-KEYWORD,kw\nIP-CIDR,10.0.0.0/8,no-resolve\nDST-PORT,8080\nNETWORK,udp\n";
        solaris_config_resource_t cr = {.name = "combo", .data = res_buf, .length = strlen(res_buf)};
        solaris_config_options_t co; solaris_config_options_init(&co);
        co.resources = &cr; co.resource_count = 1u;
        solaris_config_t *img = NULL; solaris_diagnostics_t *diag = NULL;
        CHECK(solaris_config_compile_bytes(conf_buf, strlen(conf_buf), &co, &img, &diag, NULL) == SOLARIS_OK && img);
        solaris_diagnostics_release(diag);
        uint64_t fp1 = 0;
        { solaris_config_snapshot_t s; CHECK(solaris_config_get_snapshot(img, &s) == SOLARIS_OK); fp1 = s.fingerprint; }
        /* Poison caller buffers after compile: image must remain independent and valid! */
        memset(res_buf, 'X', sizeof(res_buf) - 1);
        const solaris_route_table_t *rt = solaris_config_route_table(img);
        CHECK(solaris_route_table_rule_count(rt) == 2u);
        solaris_config_release(img);

        /* Changing resource bytes changes config fingerprint. */
        const char *res_v2 = "DOMAIN,d2.example\n";
        solaris_config_resource_t cr2 = {.name = "combo", .data = res_v2, .length = strlen(res_v2)};
        co.resources = &cr2;
        CHECK(solaris_config_compile_bytes(conf_buf, strlen(conf_buf), &co, &img, &diag, NULL) == SOLARIS_OK && img);
        { solaris_config_snapshot_t s; CHECK(solaris_config_get_snapshot(img, &s) == SOLARIS_OK); CHECK(s.fingerprint != fp1); }
        solaris_diagnostics_release(diag); solaris_config_release(img);

        /* Exhaustive allocation failure injection across RULE-SET compile. */
        const char *res_oom = "DOMAIN,a.example\nDOMAIN-SUFFIX,b.example\nDOMAIN-KEYWORD,kw\nIP-CIDR,10.0.0.0/8\nDST-PORT,443\nNETWORK,tcp\n";
        solaris_config_resource_t cro = {.name = "combo", .data = res_oom, .length = strlen(res_oom)};
        co.resources = &cro;
        alloc_t a = {0};
        solaris_runtime_services_t svc; solaris_runtime_services_init(&svc);
        svc.context = &a; svc.allocate = fail_alloc; svc.deallocate = fail_free;
        CHECK(solaris_config_compile_bytes_services(conf_buf, strlen(conf_buf), &co, &svc, &img, &diag, NULL) == SOLARIS_OK);
        size_t total = a.calls;
        solaris_config_release(img); solaris_diagnostics_release(diag);
        CHECK(!a.live);
        for (size_t fail = 1u; fail <= total; ++fail) {
            a = (alloc_t){.fail = fail};
            solaris_status_t rc = solaris_config_compile_bytes_services(conf_buf, strlen(conf_buf), &co, &svc, &img, &diag, NULL);
            CHECK(rc != SOLARIS_OK && !img);
            solaris_diagnostics_release(diag);
            CHECK(!a.live);
        }
    }
#endif
}
#endif

int main(void)
{
    check_registry();
    eval_t e; memset(&e, 0, sizeof(e));
    solaris_engine_options_t eopts; solaris_engine_options_init(&eopts); eopts.io_workers = 1;
    CHECK(solaris_engine_create(&eopts, NULL, &e.engine, NULL) == SOLARIS_OK);
    uint64_t op;
    CHECK(solaris_engine_start(e.engine, &op, NULL) == SOLARIS_OK);
    CHECK(solaris_engine_flush(e.engine, 5000, NULL) == SOLARIS_OK);
    e.owner = solaris_runtime_executor(e.engine, 0);
    for (int i = 0; i < 3; ++i) e.outbounds[i] = (solaris_outbound_t){&mock_ops, &e, e.owner};
    CHECK(solaris_test_event_init(&e.done, 0) == 0);
    check_modules(&e);
#if SOLARIS_HAS_RULE_SET && SOLARIS_HAS_DIRECT && SOLARIS_HAS_BLOCK
    check_ruleset(&e);
#endif
    solaris_test_event_destroy(&e.done);
    CHECK(solaris_engine_stop(e.engine, &op, NULL) == SOLARIS_OK);
    CHECK(solaris_engine_flush(e.engine, 5000, NULL) == SOLARIS_OK);
    CHECK(solaris_engine_destroy(e.engine, NULL) == SOLARIS_OK);
    puts("Rule module contracts and RULE-SET tests passed");
    return 0;
}
