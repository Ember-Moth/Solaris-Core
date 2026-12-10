#include "contracts/policy/route.h"
#include "runtime/engine/internal.h"
#include "support/policy/naive.h"
#include "support/runtime/event.h"
#include <inttypes.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <uv.h>

#define CHECK(x) do { if (!(x)) { fprintf(stderr, "%s:%d: %s\n", __FILE__, __LINE__, #x); abort(); } } while (0)

typedef struct { uint64_t s; } rng_t;
static uint64_t rng_u64(rng_t *r)
{
    uint64_t z = (r->s += UINT64_C(0x9e3779b97f4a7c15));
    z = (z ^ (z >> 30)) * UINT64_C(0xbf58476d1ce4e5b9);
    z = (z ^ (z >> 27)) * UINT64_C(0x94d049bb133111eb);
    return z ^ (z >> 31);
}
static uint32_t rng_n(rng_t *r, uint32_t n) { return (uint32_t)(rng_u64(r) % n); }

enum { MAX_WITNESS = 64, MAX_RES = 4, NUM_NODES = 6, REQ_PER_CFG = 80, BASE_CFGS = 120 };
typedef struct {
    char domains[MAX_WITNESS][128];
    size_t domain_count;
    solaris_address_t dst_ips[MAX_WITNESS], src_ips[MAX_WITNESS];
    size_t dst_ip_count, src_ip_count;
    uint16_t src_ports[MAX_WITNESS], dst_ports[MAX_WITNESS];
    size_t src_port_count, dst_port_count;
} witnesses_t;

typedef struct {
    char name[16];
    char body[4096];
    size_t len;
} gen_res_t;

typedef struct diff_case diff_case_t;
typedef struct {
    solaris_outbound_t outbound;
    uint64_t id;
    uint32_t caps;
} mock_node_t;

struct diff_case {
    solaris_executor_t *owner;
    solaris_route_table_t *prod;
    solaris_naive_table_t naive;
    mock_node_t nodes[NUM_NODES];
    solaris_flow_metadata_t reqs[REQ_PER_CFG];
    solaris_address_t dns_answers[3];
    size_t dns_answer_count;
    solaris_status_t dns_status;
    solaris_deferred_t dns_defer;
    solaris_resolve_fn dns_cb;
    void *dns_user;
    unsigned cur_dns_calls;
    size_t req_index, cfg_index;
    solaris_test_event_t done;
    uint64_t comparisons, dns_triggered, dns_skipped, udp_skipped, final_enotsup;
    uint64_t hit_final, hit_non_final, hit_ruleset;
    uint32_t rule_kinds[64];
    int cur_had_udp_skip;
};

static uint32_t node_caps(void *ctx) { return ((mock_node_t *)ctx)->caps; }
static const solaris_outbound_ops_t mock_ops = {.capabilities = node_caps};
static void lease_noop(void *ctx) { (void)ctx; }

static solaris_status_t prod_acquire(void *ctx, solaris_executor_t *owner, uint64_t target,
                                     const solaris_flow_metadata_t *flow, solaris_dial_plan_t *plan, uint32_t *caps)
{
    (void)flow;
    diff_case_t *c = ctx;
    CHECK(owner == c->owner && target >= 1u && target <= NUM_NODES);
    mock_node_t *n = &c->nodes[target - 1u];
    *plan = (solaris_dial_plan_t){.outbound = &n->outbound, .context = n, .release = lease_noop, .node_id = target};
    *caps = n->caps;
    if (c->reqs[c->req_index].network == SOLARIS_NETWORK_UDP && !(n->caps & SOLARIS_OUTBOUND_DATAGRAM))
        c->cur_had_udp_skip = 1;
    return SOLARIS_OK;
}
static solaris_status_t naive_acquire(void *ctx, uint64_t target, uint64_t *node_id, uint32_t *caps)
{
    diff_case_t *c = ctx;
    CHECK(target >= 1u && target <= NUM_NODES);
    *node_id = target; *caps = c->nodes[target - 1u].caps;
    return SOLARIS_OK;
}
static void dns_deliver(void *ctx)
{
    diff_case_t *c = ctx;
    c->dns_cb(c->dns_user, c->dns_status, c->dns_status == SOLARIS_OK ? c->dns_answers : NULL,
              c->dns_status == SOLARIS_OK ? c->dns_answer_count : 0u);
}
static solaris_status_t prod_resolve(void *ctx, solaris_executor_t *owner, const solaris_address_t *target,
                                     uint64_t timeout, solaris_resolve_fn cb, void *user, void **req)
{
    diff_case_t *c = ctx; (void)target; (void)timeout;
    c->cur_dns_calls++; c->dns_cb = cb; c->dns_user = user; *req = c;
    c->dns_defer = (solaris_deferred_t){.run = dns_deliver, .context = c};
    return solaris_executor_defer(owner, &c->dns_defer);
}
static void prod_cancel_resolve(void *ctx, void *req) { (void)ctx; (void)req; }
static solaris_status_t naive_resolve(void *ctx, const solaris_address_t *target,
                                      solaris_address_t *answers, size_t *count)
{
    diff_case_t *c = ctx; (void)target;
    if (c->dns_status != SOLARIS_OK) { *count = 0; return c->dns_status; }
    size_t n = c->dns_answer_count < *count ? c->dns_answer_count : *count;
    for (size_t i = 0; i < n; ++i) answers[i] = c->dns_answers[i];
    *count = n;
    return SOLARIS_OK;
}

static void start_next(diff_case_t *c);
static void on_done(void *ctx, solaris_status_t status, solaris_route_result_t *res)
{
    diff_case_t *c = ctx;
    solaris_naive_env_t nenv = {.context = c, .acquire = naive_acquire, .resolve = naive_resolve};
    solaris_naive_decision_t want = solaris_naive_route(&c->naive, &c->reqs[c->req_index],
                                                        SOLARIS_MODE_RULE, 1u, 1u, &nenv);
    uint64_t got_node = status == SOLARIS_OK ? res->plan.node_id : 0u;
    uint64_t got_rule = status == SOLARIS_OK ? res->rule_index : UINT64_MAX;
    if (status != want.status || c->cur_dns_calls != want.dns_calls ||
        (status == SOLARIS_OK && (got_node != want.node_id || got_rule != want.rule_index ||
                                  !solaris_address_equal(&res->dial_target, &want.dial_target)))) {
        fprintf(stderr,
                "DIFF MISMATCH cfg=%zu req=%zu: prod(status=%d rule=%" PRIu64 " node=%" PRIu64 " dns=%u) "
                "!= naive(status=%d rule=%" PRIu64 " node=%" PRIu64 " dns=%u)\n",
                c->cfg_index, c->req_index, status, got_rule, got_node, c->cur_dns_calls,
                want.status, want.rule_index, want.node_id, want.dns_calls);
        abort();
    }
    c->comparisons++;
    if (c->cur_dns_calls) c->dns_triggered++; else c->dns_skipped++;
    if (c->cur_had_udp_skip && status == SOLARIS_OK) c->udp_skipped++;
    if (status == SOLARIS_ENOTSUP) c->final_enotsup++;
    if (status == SOLARIS_OK) {
        size_t rc = solaris_route_table_rule_count(c->prod);
        if (got_rule == rc - 1u) c->hit_final++;
        else if (got_rule < rc) {
            c->hit_non_final++;
            if (got_rule < 64u && c->rule_kinds[got_rule] == 9u) c->hit_ruleset++;
        }
    }
    if (++c->req_index < REQ_PER_CFG) start_next(c);
    else solaris_test_event_signal(&c->done);
}
static void start_next(diff_case_t *c)
{
    c->cur_dns_calls = 0; c->cur_had_udp_skip = 0;
    solaris_route_options_t opts = {
        .owner = c->owner, .metadata = c->reqs[c->req_index], .mode = SOLARIS_MODE_RULE,
        .table = c->prod, .direct_target = 1u, .global_target = 1u, .timeout_ms = 5000u,
        .context = c, .acquire = prod_acquire, .resolve = prod_resolve,
        .cancel_resolve = prod_cancel_resolve, .done = on_done, .user = c
    };
    solaris_route_job_t *job = NULL;
    CHECK(solaris_route_start(&opts, &job) == SOLARIS_OK && job);
}
static void run_batch(void *ctx, solaris_status_t st)
{
    CHECK(st == SOLARIS_OK);
    start_next((diff_case_t *)ctx);
}

static const char *const labels[] = {"api", "cdn", "www", "app", "gw", "edge", "mail", "a-1", "b_2"};
static const char *const bases[] = {"example.com", "test.org", "demo.net", "svc.io", "corp.local", "x.cn"};

static void gen_domain(rng_t *r, witnesses_t *w, char out[128])
{
    if (w->domain_count && rng_n(r, 4) == 0) {
        (void)snprintf(out, 128, "%s", w->domains[rng_n(r, (uint32_t)w->domain_count)]);
        return;
    }
    const char *base = bases[rng_n(r, sizeof(bases) / sizeof(*bases))];
    if (rng_n(r, 3) == 0) (void)snprintf(out, 128, "%s", base);
    else if (rng_n(r, 2) == 0) (void)snprintf(out, 128, "%s.%s", labels[rng_n(r, 9)], base);
    else (void)snprintf(out, 128, "%s.%s.%s", labels[rng_n(r, 9)], labels[rng_n(r, 9)], base);
}
static void add_domain_w(witnesses_t *w, const char *d)
{
    if (w->domain_count < MAX_WITNESS) (void)snprintf(w->domains[w->domain_count++], 128, "%s", d);
}
static void add_ip_w(solaris_address_t *arr, size_t *cnt, const solaris_address_t *a)
{
    if (*cnt < MAX_WITNESS) arr[(*cnt)++] = *a;
}
static void gen_v4(rng_t *r, uint8_t ip[4])
{
    static const uint8_t pools[4] = {10, 172, 192, 198};
    ip[0] = rng_n(r, 2) ? pools[rng_n(r, 4)] : (uint8_t)(1 + rng_n(r, 220));
    ip[1] = (uint8_t)rng_n(r, 16); ip[2] = (uint8_t)rng_n(r, 16); ip[3] = (uint8_t)(1 + rng_n(r, 250));
}
static void gen_v6(rng_t *r, uint8_t ip[16])
{
    memset(ip, 0, 16);
    ip[0] = 0x20; ip[1] = 0x01; ip[2] = 0x0d; ip[3] = 0xb8;
    ip[4] = (uint8_t)rng_n(r, 4); ip[5] = (uint8_t)rng_n(r, 8); ip[15] = (uint8_t)(1 + rng_n(r, 250));
}
static void format_ip(const solaris_address_t *a, char out[64])
{
    CHECK((a->family == SOLARIS_ADDRESS_IPV4 ? uv_inet_ntop(AF_INET, a->ip, out, 64)
                                             : uv_inet_ntop(AF_INET6, a->ip, out, 64)) == 0);
}
static void gen_single_rule(rng_t *r, witnesses_t *w, unsigned kind_id, char kind_out[32],
                            char val_out[160], int *no_resolve_out)
{
    *no_resolve_out = 0;
    if (kind_id == 0 || kind_id == 1) {
        (void)snprintf(kind_out, 32, "%s", kind_id == 0 ? "DOMAIN" : "DOMAIN-SUFFIX");
        char d[128]; gen_domain(r, w, d);
        (void)snprintf(val_out, 160, "%s%s%s", kind_id == 1 && rng_n(r, 3) == 0 ? "." : "", d,
                       rng_n(r, 3) == 0 ? "." : "");
        add_domain_w(w, d);
        if (kind_id == 1) {
            char sub[sizeof(d) + 4]; (void)snprintf(sub, sizeof(sub), "sub.%s", d); add_domain_w(w, sub);
        }
    } else if (kind_id == 2) {
        static const char *const kws[] = {"api", "cdn", "demo", "corp", "gw", "track"};
        const char *kw = kws[rng_n(r, 6)];
        (void)snprintf(kind_out, 32, "DOMAIN-KEYWORD"); (void)snprintf(val_out, 160, "%s", kw);
        char d[128]; (void)snprintf(d, sizeof(d), "x%sy.test.org", kw); add_domain_w(w, d);
    } else if (kind_id == 3 || kind_id == 4 || kind_id == 5) {
        int is_src = kind_id == 5;
        int v6 = kind_id == 4 || (is_src && rng_n(r, 2));
        (void)snprintf(kind_out, 32, "%s", is_src ? "SRC-IP-CIDR" : v6 ? "IP-CIDR6" : "IP-CIDR");
        solaris_address_t a = {.family = v6 ? SOLARIS_ADDRESS_IPV6 : SOLARIS_ADDRESS_IPV4};
        if (v6) gen_v6(r, a.ip); else gen_v4(r, a.ip);
        if (!is_src && w->dst_ip_count && rng_n(r, 4) == 0) {
            solaris_address_t cand = w->dst_ips[rng_n(r, (uint32_t)w->dst_ip_count)];
            if (cand.family == a.family) a = cand;
        }
        uint32_t pfx = v6 ? (uint32_t[]){0, 32, 48, 64, 128}[rng_n(r, 5)]
                          : (uint32_t[]){0, 8, 16, 24, 32}[rng_n(r, 5)];
        char ip_s[64]; format_ip(&a, ip_s);
        (void)snprintf(val_out, 160, "%s/%u", ip_s, pfx);
        if (!is_src) {
            *no_resolve_out = (int)rng_n(r, 2);
            add_ip_w(w->dst_ips, &w->dst_ip_count, &a);
        } else add_ip_w(w->src_ips, &w->src_ip_count, &a);
    } else if (kind_id == 6 || kind_id == 7) {
        (void)snprintf(kind_out, 32, "%s", kind_id == 6 ? "SRC-PORT" : "DST-PORT");
        static const uint16_t ports[] = {53, 80, 443, 8080, 8443, 50000};
        uint16_t p1 = ports[rng_n(r, 6)];
        if (rng_n(r, 2)) (void)snprintf(val_out, 160, "%u", p1);
        else {
            uint16_t p2 = (uint16_t)(p1 + rng_n(r, 200));
            if (p2 < p1) p2 = 65535u;
            (void)snprintf(val_out, 160, "%u-%u", p1, p2);
        }
        if (kind_id == 6 && w->src_port_count < MAX_WITNESS) w->src_ports[w->src_port_count++] = p1;
        if (kind_id == 7 && w->dst_port_count < MAX_WITNESS) w->dst_ports[w->dst_port_count++] = p1;
    } else {
        (void)snprintf(kind_out, 32, "NETWORK");
        (void)snprintf(val_out, 160, "%s", rng_n(r, 2) ? "tcp" : "UDP");
    }
}
static void gen_resources(rng_t *r, witnesses_t *w, gen_res_t res[MAX_RES], solaris_rule_resource_t out[MAX_RES])
{
    for (size_t i = 0; i < MAX_RES; ++i) {
        (void)snprintf(res[i].name, sizeof(res[i].name), "set-%zu", i);
        size_t pos = 0;
        if (i == 0) { /* domain-only rule-set (must not trigger DNS!) */
            size_t lines = 1 + rng_n(r, 6);
            for (size_t j = 0; j < lines; ++j) {
                char k[32], v[160]; int nr;
                gen_single_rule(r, w, rng_n(r, 3), k, v, &nr);
                pos += (size_t)snprintf(res[i].body + pos, sizeof(res[i].body) - pos, "%s,%s\n", k, v);
            }
        } else if (i == 1) { /* empty / comments-only rule-set */
            pos = (size_t)snprintf(res[i].body, sizeof(res[i].body), "# empty ruleset\n\n; comment\n");
        } else { /* mixed indexed + residual + inner no-resolve */
            size_t lines = 1 + rng_n(r, 8);
            for (size_t j = 0; j < lines; ++j) {
                char k[32], v[160]; int nr;
                gen_single_rule(r, w, rng_n(r, 9), k, v, &nr);
                pos += (size_t)snprintf(res[i].body + pos, sizeof(res[i].body) - pos, "%s,%s%s\n",
                                        k, v, nr ? ",no-resolve" : "");
            }
        }
        res[i].len = pos;
        out[i] = (solaris_rule_resource_t){.name = res[i].name, .data = res[i].body, .length = res[i].len};
    }
}
static void gen_requests(rng_t *r, const witnesses_t *w, solaris_flow_metadata_t out[REQ_PER_CFG])
{
    for (size_t i = 0; i < REQ_PER_CFG; ++i) {
        memset(&out[i], 0, sizeof(out[i]));
        out[i].network = rng_n(r, 2) ? SOLARIS_NETWORK_TCP : SOLARIS_NETWORK_UDP;
        uint16_t dport = (w->dst_port_count && rng_n(r, 2))
                             ? w->dst_ports[rng_n(r, (uint32_t)w->dst_port_count)]
                             : (uint16_t)(1u + rng_n(r, 65534u));
        uint16_t sport = (w->src_port_count && rng_n(r, 2))
                             ? w->src_ports[rng_n(r, (uint32_t)w->src_port_count)]
                             : (uint16_t)(1024u + rng_n(r, 60000u));
        unsigned dst_roll = rng_n(r, 10);
        if (dst_roll < 5) { /* domain destination */
            char d[140];
            if (w->domain_count && rng_n(r, 3) < 2)
                (void)snprintf(d, sizeof(d), "%s", w->domains[rng_n(r, (uint32_t)w->domain_count)]);
            else (void)snprintf(d, sizeof(d), "miss%u.other.invalid", rng_n(r, 100));
            unsigned mut = rng_n(r, 6);
            if (mut == 0) { for (char *p = d; *p; ++p) if (*p >= 'a' && *p <= 'z') *p = (char)(*p - 32); }
            else if (mut == 1) (void)snprintf(d + strlen(d), sizeof(d) - strlen(d), ".");
            else if (mut == 2) { char tmp[sizeof(d) + 3]; (void)snprintf(tmp, sizeof(tmp), "bad%s", d); memcpy(d, tmp, sizeof(d) - 1); d[sizeof(d) - 1] = 0; }
            CHECK(solaris_address_parse(d, dport, &out[i].destination) == SOLARIS_OK);
            if (rng_n(r, 8) == 0 && w->dst_ip_count) { /* pre-resolved domain */
                out[i].resolved = w->dst_ips[rng_n(r, (uint32_t)w->dst_ip_count)];
                out[i].resolved.port = dport;
                out[i].resolved_valid = 1u;
            }
        } else if (dst_roll < 9 && w->dst_ip_count) {
            solaris_address_t a = w->dst_ips[rng_n(r, (uint32_t)w->dst_ip_count)];
            if (a.family == SOLARIS_ADDRESS_IPV4 && rng_n(r, 4) == 0) {
                char mapped[64];
                (void)snprintf(mapped, sizeof(mapped), "::ffff:%u.%u.%u.%u", a.ip[0], a.ip[1], a.ip[2], a.ip[3]);
                CHECK(solaris_address_parse(mapped, dport, &out[i].destination) == SOLARIS_OK);
            } else { out[i].destination = a; out[i].destination.port = dport; }
        } else {
            solaris_address_t a = {.family = rng_n(r, 2) ? SOLARIS_ADDRESS_IPV4 : SOLARIS_ADDRESS_IPV6, .port = dport};
            if (a.family == SOLARIS_ADDRESS_IPV4) gen_v4(r, a.ip); else gen_v6(r, a.ip);
            out[i].destination = a;
        }
        unsigned src_roll = rng_n(r, 5);
        if (src_roll == 0) { out[i].source.family = 0; out[i].source.port = sport; }
        else if (src_roll < 3 && w->src_ip_count) {
            out[i].source = w->src_ips[rng_n(r, (uint32_t)w->src_ip_count)];
            out[i].source.port = sport;
        } else {
            out[i].source.family = rng_n(r, 2) ? SOLARIS_ADDRESS_IPV4 : SOLARIS_ADDRESS_IPV6;
            out[i].source.port = sport;
            if (out[i].source.family == SOLARIS_ADDRESS_IPV4) gen_v4(r, out[i].source.ip);
            else gen_v6(r, out[i].source.ip);
        }
    }
}

int main(void)
{
    unsigned scale = 1u;
    const char *env_scale = getenv("SOLARIS_ROUTE_DIFF_SCALE");
    if (env_scale && atoi(env_scale) > 1) scale = (unsigned)atoi(env_scale);
    size_t config_count = (size_t)BASE_CFGS * scale;
    solaris_engine_options_t eopts; solaris_engine_options_init(&eopts);
    eopts.io_workers = 1;
    solaris_engine_t *engine = NULL;
    CHECK(solaris_engine_create(&eopts, NULL, &engine, NULL) == SOLARIS_OK);
    uint64_t op;
    CHECK(solaris_engine_start(engine, &op, NULL) == SOLARIS_OK);
    CHECK(solaris_engine_flush(engine, 5000, NULL) == SOLARIS_OK);
    solaris_executor_t *owner = solaris_runtime_executor(engine, 0);
    solaris_budget_t *budget = NULL;
    CHECK(solaris_budget_create(32u * 1024u * 1024u, NULL, &budget) == SOLARIS_OK);

    rng_t rng = {.s = UINT64_C(0x20261210)};
    diff_case_t ctx;
    memset(&ctx, 0, sizeof(ctx));
    ctx.owner = owner;
    CHECK(solaris_test_event_init(&ctx.done, 0) == 0);
    const uint32_t caps_table[NUM_NODES] = {
        SOLARIS_OUTBOUND_STREAM | SOLARIS_OUTBOUND_DATAGRAM | SOLARIS_OUTBOUND_LOCAL_RESOLUTION,
        SOLARIS_OUTBOUND_STREAM, /* TCP-only: forces UDP skip! */
        SOLARIS_OUTBOUND_STREAM | SOLARIS_OUTBOUND_DATAGRAM,
        SOLARIS_OUTBOUND_STREAM | SOLARIS_OUTBOUND_LOCAL_RESOLUTION, /* TCP-only + local res */
        SOLARIS_OUTBOUND_STREAM | SOLARIS_OUTBOUND_DATAGRAM | SOLARIS_OUTBOUND_LOCAL_RESOLUTION,
        SOLARIS_OUTBOUND_STREAM | SOLARIS_OUTBOUND_DATAGRAM
    };
    for (size_t i = 0; i < NUM_NODES; ++i)
        ctx.nodes[i] = (mock_node_t){.outbound = {&mock_ops, &ctx.nodes[i], owner}, .id = i + 1u, .caps = caps_table[i]};

    for (size_t cfg = 0; cfg < config_count; ++cfg) {
        witnesses_t w; memset(&w, 0, sizeof(w));
        gen_res_t gen_res[MAX_RES]; solaris_rule_resource_t res_desc[MAX_RES];
        gen_resources(&rng, &w, gen_res, res_desc);
        solaris_route_builder_options_t bopts = {.budget = budget, .resources = res_desc, .resource_count = MAX_RES};
        solaris_rule_builder_t *b = NULL;
        CHECK(solaris_rule_builder_create(&bopts, &b) == SOLARIS_OK);
        solaris_naive_table_init(&ctx.naive);
        size_t nrules = 1u + rng_n(&rng, 40u);
        for (size_t r = 0; r < nrules; ++r) {
            unsigned kid = rng_n(&rng, 10u);
            char kind[32], val[160]; int nr = 0;
            if (kid == 9u) {
                (void)snprintf(kind, sizeof(kind), "RULE-SET");
                (void)snprintf(val, sizeof(val), "%s", res_desc[rng_n(&rng, MAX_RES)].name);
                nr = (int)rng_n(&rng, 2u);
            } else gen_single_rule(&rng, &w, kid, kind, val, &nr);
            uint64_t tid = 1u + rng_n(&rng, NUM_NODES);
            if (r < 64u) ctx.rule_kinds[r] = kid;
            CHECK(solaris_rule_builder_add(b, kind, val, nr, tid, NULL) == SOLARIS_OK);
            CHECK(solaris_naive_table_add(&ctx.naive, kind, val, nr, tid, res_desc, MAX_RES) == SOLARIS_OK);
        }
        uint64_t final_tid = rng_n(&rng, 6u) == 0 ? 2u : (1u + rng_n(&rng, NUM_NODES));
        CHECK(solaris_rule_builder_add_final(b, final_tid) == SOLARIS_OK);
        CHECK(solaris_naive_table_add_final(&ctx.naive, final_tid) == SOLARIS_OK);
        CHECK(solaris_rule_builder_finish(&b, &ctx.prod) == SOLARIS_OK);

        /* Configure resolver outcome for this config. */
        unsigned dns_roll = rng_n(&rng, 10u);
        if (dns_roll == 0) { ctx.dns_status = SOLARIS_EIO; ctx.dns_answer_count = 0; }
        else if (dns_roll == 1) { ctx.dns_status = SOLARIS_ENETWORK_CHANGED; ctx.dns_answer_count = 0; }
        else if (dns_roll == 2) { ctx.dns_status = SOLARIS_OK; ctx.dns_answer_count = 0; }
        else {
            ctx.dns_status = SOLARIS_OK;
            ctx.dns_answer_count = 1u + rng_n(&rng, 3u);
            for (size_t a = 0; a < ctx.dns_answer_count; ++a) {
                if (w.dst_ip_count && rng_n(&rng, 2))
                    ctx.dns_answers[a] = w.dst_ips[rng_n(&rng, (uint32_t)w.dst_ip_count)];
                else {
                    ctx.dns_answers[a] = (solaris_address_t){.family = rng_n(&rng, 2) ? SOLARIS_ADDRESS_IPV4 : SOLARIS_ADDRESS_IPV6};
                    if (ctx.dns_answers[a].family == SOLARIS_ADDRESS_IPV4) gen_v4(&rng, ctx.dns_answers[a].ip);
                    else gen_v6(&rng, ctx.dns_answers[a].ip);
                }
            }
        }
        gen_requests(&rng, &w, ctx.reqs);
        ctx.req_index = 0; ctx.cfg_index = cfg;
        CHECK(solaris_executor_post(owner, run_batch, &ctx) == SOLARIS_OK);
        solaris_test_event_wait(&ctx.done);
        solaris_route_table_destroy(ctx.prod); ctx.prod = NULL;
        solaris_naive_table_free(&ctx.naive);
        CHECK(solaris_budget_used(budget) == 0u);
    }

    CHECK(ctx.comparisons == (uint64_t)config_count * REQ_PER_CFG);
    CHECK(ctx.dns_triggered > 0 && ctx.dns_skipped > 0 && ctx.udp_skipped > 0 &&
          ctx.final_enotsup > 0 && ctx.hit_final > 0 && ctx.hit_non_final > 0 && ctx.hit_ruleset > 0);
    printf("Route differential parity passed: %" PRIu64 " decisions across %zu configs "
           "(dns=%" PRIu64 "/%" PRIu64 ", udp_skip=%" PRIu64 ", ruleset=%" PRIu64 ", final_enotsup=%" PRIu64 ")\n",
           ctx.comparisons, config_count, ctx.dns_triggered, ctx.dns_skipped,
           ctx.udp_skipped, ctx.hit_ruleset, ctx.final_enotsup);
    solaris_test_event_destroy(&ctx.done);
    solaris_budget_release(budget);
    CHECK(solaris_engine_stop(engine, &op, NULL) == SOLARIS_OK);
    CHECK(solaris_engine_flush(engine, 5000, NULL) == SOLARIS_OK);
    CHECK(solaris_engine_destroy(engine, NULL) == SOLARIS_OK);
    return 0;
}
