/* Proxy chaining (underlying-proxy): offline resolution, rejected cycles and
 * targets, hop capability checks, DNS dependency, instance layout and the
 * pruned build's honest refusal. */
#include "config/image/internal.h"
#include "contracts/config/chain.h"
#include "solaris_builtin_modules.h"
#include <solaris/config.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#define CHECK(x)                                                                                                       \
    do {                                                                                                               \
        if (!(x)) {                                                                                                    \
            fprintf(stderr, "%s:%d: %s\n", __FILE__, __LINE__, #x);                                                    \
            abort();                                                                                                   \
        }                                                                                                              \
    } while (0)
#define HEAD "[General]\nconfig-version = 1\nmode = direct\n"

static solaris_status_t compile(const char *text, solaris_config_t **image, solaris_diagnostics_t **d)
{
    solaris_error_t e;
    return solaris_config_compile_bytes(text, strlen(text), NULL, image, d, &e);
}
#if SOLARIS_HAS_PROXY_CHAIN
static solaris_config_t *valid(const char *text)
{
    solaris_config_t *image = NULL;
    solaris_diagnostics_t *d = NULL;
    solaris_status_t rc = compile(text, &image, &d);
    if (rc != SOLARIS_OK)
        for (size_t i = 0; i < solaris_diagnostics_count(d); ++i) {
            solaris_config_diagnostic_t x;
            solaris_diagnostics_get(d, i, &x);
            fprintf(stderr, "%u:%u %s %s\n", x.line, x.column, x.path, x.message);
        }
    CHECK(rc == SOLARIS_OK && image);
    solaris_diagnostics_release(d);
    return image;
}
#endif
/* Expects status with a diagnostic at path whose message contains `message`
 * (NULL: any) and whose column points at `at` on line `line`. */
static void invalid(const char *text, solaris_status_t status, const char *path, const char *message, uint32_t line,
                    const char *at)
{
    solaris_config_t *image = (void *)1;
    solaris_diagnostics_t *d = NULL;
    solaris_status_t rc = compile(text, &image, &d);
    const char *row = text;
    for (uint32_t i = 1; i < line && row; ++i)
        row = strchr(row, '\n') ? strchr(row, '\n') + 1 : NULL;
    const char *anchor = row && at ? strstr(row, at) : NULL;
    uint32_t column = anchor ? (uint32_t)(anchor - row) + 1u : 0u;
    int found = 0;
    for (size_t i = 0; i < solaris_diagnostics_count(d); ++i) {
        solaris_config_diagnostic_t x;
        CHECK(solaris_diagnostics_get(d, i, &x) == SOLARIS_OK);
        found |= x.status == status && !strcmp(x.path, path) && (!message || strstr(x.message, message)) &&
                 x.line == line && (!column || x.column == column);
    }
    if (rc != status || !found) {
        fprintf(stderr, "expected %d at %s %u:%u, got %d\n", status, path, line, column, rc);
        for (size_t i = 0; i < solaris_diagnostics_count(d); ++i) {
            solaris_config_diagnostic_t x;
            solaris_diagnostics_get(d, i, &x);
            fprintf(stderr, "  %s %u:%u %d %s\n", x.path, x.line, x.column, x.status, x.message);
        }
    }
    CHECK(rc == status && found && !image);
    solaris_diagnostics_release(d);
}
#if SOLARIS_HAS_PROXY_CHAIN
static const solaris_config_node_t *node(const solaris_config_t *image, const char *name, size_t *index)
{
    size_t count;
    const solaris_config_node_t *nodes = solaris_config_nodes(image, &count);
    for (size_t i = 0; i < count; ++i)
        if (!strcmp(nodes[i].name, name)) {
            if (index)
                *index = i;
            return &nodes[i];
        }
    CHECK(!"node");
    return NULL;
}
static uint64_t group_id(const solaris_config_t *image, const char *name)
{
    size_t count;
    const solaris_config_group_t *groups = solaris_config_groups(image, &count);
    for (size_t i = 0; i < count; ++i)
        if (!strcmp(groups[i].name, name))
            return groups[i].id;
    CHECK(!"group");
    return 0;
}

static void static_chain(void)
{
    solaris_config_t *image = valid(HEAD "[Proxy]\n"
                                          "A = socks5, 127.0.0.1, 1080, udp-relay=true\n"
                                          "B = socks5, exit.example, 1081, udp-relay=true, underlying-proxy=A\n"
                                          "C = socks5, 192.0.2.1, 1082, underlying-proxy=B\n"
                                          "Lone = socks5, lone.example, 1083\n");
    size_t a, b, c, lone;
    const solaris_config_node_t *na = node(image, "A", &a), *nb = node(image, "B", &b), *nc = node(image, "C", &c),
                                *nl = node(image, "Lone", &lone);
    CHECK(!na->underlying_id && nb->underlying_id == na->id && nc->underlying_id == nb->id && !nl->underlying_id);
    solaris_config_node_info_t info;
    CHECK(solaris_config_get_node(image, b, &info) == SOLARIS_OK && info.underlying_id == na->id);
    CHECK(solaris_config_get_node(image, a, &info) == SOLARIS_OK && !info.underlying_id);
    /* A chained node never resolves its own server: the first hop's needs apply. */
    CHECK(!na->server_lookup && !nb->server_lookup && !nc->server_lookup && nl->server_lookup);
    CHECK(!solaris_config_dns_egress_lookup(image, nb->id) && solaris_config_dns_egress_lookup(image, nl->id));
    const solaris_config_chain_t *chain = solaris_config_chain(image);
    size_t count;
    (void)solaris_config_nodes(image, &count);
    CHECK(chain && chain->slot_count == count);
    const solaris_config_chain_slot_t *sb = &chain->slots[chain->nodes[b].first],
                                      *sc = &chain->slots[chain->nodes[c].first];
    CHECK(chain->nodes[b].count == 1 && chain->nodes[c].count == 1 && chain->nodes[a].count == 1);
    CHECK(sb->node == b && sb->via == chain->nodes[a].first && !sb->physical && sb->hop_count == 1 &&
          sb->hop_ids[0] == na->id);
    CHECK(sc->via == chain->nodes[b].first && sc->hop_count == 2 && sc->hop_ids[0] == na->id &&
          sc->hop_ids[1] == nb->id);
    CHECK(chain->slots[chain->nodes[a].first].via == SIZE_MAX);
    for (size_t i = 0; i < chain->slot_count; ++i)
        CHECK(chain->slots[i].via == SIZE_MAX || chain->slots[i].via < i);
    CHECK(chain->nodes[c].server.family == SOLARIS_ADDRESS_IPV4 && chain->nodes[c].server.port == 1082);
    solaris_config_info_t with, without;
    CHECK(solaris_config_get_info(image, &with) == SOLARIS_OK);
    solaris_config_release(image);
    /* The chain is part of the configuration's identity. */
    image = valid(HEAD "[Proxy]\nA = socks5, 127.0.0.1, 1080, udp-relay=true\n"
                       "B = socks5, exit.example, 1081, udp-relay=true\n"
                       "C = socks5, 192.0.2.1, 1082, underlying-proxy=B\nLone = socks5, lone.example, 1083\n");
    CHECK(solaris_config_get_info(image, &without) == SOLARIS_OK && with.fingerprint != without.fingerprint);
    CHECK(node(image, "C", NULL)->server_lookup && solaris_config_chain(image));
    solaris_config_release(image);
    /* Without any underlying-proxy there is no layout: one instance per node. */
    image = valid(HEAD "[Proxy]\nA = socks5, 127.0.0.1, 1080\n");
    CHECK(!solaris_config_chain(image));
    solaris_config_release(image);
}
#if SOLARIS_HAS_GROUP_SELECT
static void group_chain(void)
{
    solaris_config_t *image = valid(HEAD "[Proxy]\n"
                                          "A = socks5, 127.0.0.1, 1080, udp-relay=true\n"
                                          "C = socks5, 127.0.0.2, 1081, udp-relay=true, underlying-proxy=A\n"
                                          "Named = socks5, relay.example, 1082\n"
                                          "B = socks5, exit.example, 443, underlying-proxy=Hop\n"
                                          "[Proxy Group]\nHop = select, A, Inner, DIRECT, REJECT\n"
                                          "Inner = select, C, A\nUses = select, B\n");
    size_t a, c, b, direct, reject;
    const solaris_config_node_t *na = node(image, "A", &a), *nc = node(image, "C", &c), *nb = node(image, "B", &b);
    const solaris_config_node_t *nd = node(image, "DIRECT", &direct), *nr = node(image, "REJECT", &reject);
    CHECK(nb->underlying_id == group_id(image, "Hop") && nc->underlying_id == na->id);
    const solaris_config_chain_t *chain = solaris_config_chain(image);
    /* Distinct leaves of Hop in order: A, C (via Inner; A again is skipped),
     * DIRECT, REJECT; C has one path itself. */
    CHECK(chain && chain->nodes[b].count == 4);
    const solaris_config_chain_slot_t *s = &chain->slots[chain->nodes[b].first];
    CHECK(s[0].via == chain->nodes[a].first && s[0].hop_count == 1 && s[0].hop_ids[0] == na->id);
    CHECK(s[1].via == chain->nodes[c].first && s[1].hop_count == 2 && s[1].hop_ids[0] == na->id &&
          s[1].hop_ids[1] == nc->id && !s[1].physical);
    CHECK(s[2].via == chain->nodes[direct].first && s[2].physical && s[2].hop_count == 1 && s[2].hop_ids[0] == nd->id);
    CHECK(s[3].via == chain->nodes[reject].first && !s[3].physical && s[3].hop_ids[0] == nr->id);
    /* DNS: a group reaching a chained node needs what the chain's first hops need. */
    CHECK(!nb->server_lookup && !solaris_config_dns_egress_lookup(image, group_id(image, "Uses")));
    solaris_config_release(image);
    /* A named first hop anywhere under the group makes B need proxy-server lookups. */
    image = valid(HEAD "[Proxy]\nA = socks5, 127.0.0.1, 1080\nNamed = socks5, relay.example, 1082\n"
                       "B = socks5, 192.0.2.1, 443, underlying-proxy=Hop\n"
                       "[Proxy Group]\nHop = select, A, Named\nUses = select, B\n");
    CHECK(node(image, "B", NULL)->server_lookup && solaris_config_dns_egress_lookup(image, group_id(image, "Uses")));
    solaris_config_release(image);
}
#endif
static void rejected(void)
{
    /* Unknown names, built-in and local outbounds are not hops. */
    invalid(HEAD "[Proxy]\nB = socks5, x, 1, underlying-proxy=Missing\n", SOLARIS_EINVAL, "Proxy[0].underlying-proxy",
            "unknown underlying proxy", 5, "Missing");
#if SOLARIS_HAS_DIRECT
    invalid(HEAD "[Proxy]\nB = socks5, x, 1, underlying-proxy=DIRECT\n", SOLARIS_EINVAL, "Proxy[0].underlying-proxy",
            "remote proxy node or a policy group", 5, "DIRECT");
    invalid(HEAD "[Proxy]\nLocal = direct\nB = socks5, x, 1, underlying-proxy=Local\n", SOLARIS_EINVAL,
            "Proxy[1].underlying-proxy", "remote proxy node", 6, "Local");
    invalid(HEAD "[Proxy]\nLocal = direct, underlying-proxy=Local\n", SOLARIS_EINVAL, "Proxy[0].underlying-proxy",
            "local outbounds", 5, "Local\n");
#endif
#if SOLARIS_HAS_BLOCK
    invalid(HEAD "[Proxy]\nB = socks5, x, 1, underlying-proxy=REJECT\n", SOLARIS_EINVAL, "Proxy[0].underlying-proxy",
            "remote proxy node", 5, "REJECT");
#endif
    invalid(HEAD "[Proxy]\nB = socks5, x, 1, underlying-proxy=\"\"\n", SOLARIS_EINVAL, "Proxy[0].underlying-proxy",
            "expected a node or group name", 5, "\"\"");
    /* Cycles through nodes, through groups, and through GLOBAL. */
    invalid(HEAD "[Proxy]\nA = socks5, x, 1, underlying-proxy=A\n", SOLARIS_EINVAL, "Proxy[0].underlying-proxy",
            "cyclic proxy chain", 5, "A\n");
    invalid(HEAD "[Proxy]\nA = socks5, x, 1, underlying-proxy=B\nB = socks5, y, 2, underlying-proxy=A\n",
            SOLARIS_EINVAL, "Proxy[0].underlying-proxy", "cyclic proxy chain", 5, "B\n");
#if SOLARIS_HAS_GROUP_SELECT
    invalid(HEAD "[Proxy]\nA = socks5, x, 1, underlying-proxy=G\nZ = socks5, z, 3\n[Proxy Group]\nG = select, Z, Outer\n"
                 "Outer = select, A\n",
            SOLARIS_EINVAL, "Proxy[0].underlying-proxy", "cyclic proxy chain", 5, "G\n");
    invalid(HEAD "[Proxy]\nA = socks5, x, 1, underlying-proxy=GLOBAL\n", SOLARIS_EINVAL, "Proxy[0].underlying-proxy",
            "cyclic proxy chain", 5, "GLOBAL");
    /* A longer cycle reported at its chained node, not at the group. */
    invalid(HEAD "[Proxy]\nA = socks5, x, 1, underlying-proxy=B\nB = socks5, y, 2, underlying-proxy=G\n"
                 "C = socks5, z, 3, underlying-proxy=A\n[Proxy Group]\nG = select, C\n",
            SOLARIS_EINVAL, "Proxy[0].underlying-proxy", "cyclic proxy chain", 5, "B\n");
#endif
    /* Eight nodes in a chain are the limit. */
    char text[2048] = HEAD "[Proxy]\nN0 = socks5, 127.0.0.1, 1000\n";
    for (int i = 1; i < 8; ++i)
        (void)snprintf(text + strlen(text), sizeof(text) - strlen(text),
                       "N%d = socks5, 127.0.0.1, %d, underlying-proxy=N%d\n", i, 1000 + i, i - 1);
    solaris_config_release(valid(text));
    (void)snprintf(text + strlen(text), sizeof(text) - strlen(text), "N8 = socks5, 127.0.0.1, 1008, underlying-proxy=N7\n");
    invalid(text, SOLARIS_EINVAL, "Proxy[8].underlying-proxy", "longer than 8 nodes", 13, "N7");
    /* Native UDP needs UDP-capable hops; a protocol without native UDP does not. */
    invalid(HEAD "[Proxy]\nA = socks5, 127.0.0.1, 1080\nB = socks5, x, 1, udp-relay=true, underlying-proxy=A\n",
            SOLARIS_EINVAL, "Proxy[1].underlying-proxy", "native UDP", 6, "A\n");
    solaris_config_release(valid(HEAD "[Proxy]\nA = socks5, 127.0.0.1, 1080\nB = socks5, x, 1, underlying-proxy=A\n"));
#if SOLARIS_HAS_GROUP_SELECT
    invalid(HEAD "[Proxy]\nA = socks5, 127.0.0.1, 1080, udp-relay=true\nD = socks5, 127.0.0.2, 1080\n"
                 "B = socks5, x, 1, udp-relay=true, underlying-proxy=G\n[Proxy Group]\nG = select, A, D\n",
            SOLARIS_EINVAL, "Proxy[2].underlying-proxy", "native UDP", 7, "G\n");
#if SOLARIS_HAS_DIRECT && SOLARIS_HAS_BLOCK
    /* DIRECT dials physically and REJECT refuses: neither needs udp-relay. */
    solaris_config_release(valid(HEAD "[Proxy]\nA = socks5, 127.0.0.1, 1080, udp-relay=true\n"
                                      "B = socks5, x, 1, udp-relay=true, underlying-proxy=G\n"
                                      "[Proxy Group]\nG = select, A, DIRECT, REJECT\n"));
#endif
#endif
#if SOLARIS_HAS_SHADOWSOCKS
    invalid(HEAD "[Proxy]\nA = socks5, 127.0.0.1, 1080\n"
                 "B = ss, x, 1, encrypt-method=aes-128-gcm, password=p, udp-relay=true, underlying-proxy=A\n",
            SOLARIS_EINVAL, "Proxy[1].underlying-proxy", "native UDP", 6, "A\n");
    solaris_config_release(valid(HEAD "[Proxy]\nA = socks5, 127.0.0.1, 1080\n"
                                      "B = ss, x, 1, encrypt-method=aes-128-gcm, password=p, udp-relay=true, "
                                      "udp-over-tcp=true, udp-over-tcp-version=2, underlying-proxy=A\n"));
#endif
#if SOLARIS_HAS_GROUP_SELECT
    /* Every path is an instance: 40 relays under 30 exits exceed the bound. */
    size_t size = 65536;
    char *big = malloc(size);
    CHECK(big);
    (void)snprintf(big, size, HEAD "[Proxy]\n");
    for (int i = 0; i < 40; ++i)
        (void)snprintf(big + strlen(big), size - strlen(big), "R%d = socks5, 127.0.0.1, %d\n", i, 2000 + i);
    for (int i = 0; i < 30; ++i)
        (void)snprintf(big + strlen(big), size - strlen(big), "E%d = socks5, 127.0.0.1, %d, underlying-proxy=Relays\n",
                       i, 3000 + i);
    (void)snprintf(big + strlen(big), size - strlen(big), "[Proxy Group]\nRelays = select");
    for (int i = 0; i < 40; ++i)
        (void)snprintf(big + strlen(big), size - strlen(big), ", R%d", i);
    (void)snprintf(big + strlen(big), size - strlen(big), "\n");
    invalid(big, SOLARIS_EOVERFLOW, "Proxy[65].underlying-proxy", "1024", 5 + 65, "Relays");
    free(big);
#endif
}
#if SOLARIS_HAS_DIRECT && SOLARIS_HAS_GROUP_SELECT
/* Every allocation of a chained compile can fail: no image, nothing leaked. */
typedef struct allocation {
    size_t calls, fail, live;
} allocation_t;
static void *allocate(void *context, size_t size)
{
    allocation_t *a = context;
    if (++a->calls == a->fail)
        return NULL;
    void *p = malloc(size);
    if (p)
        a->live++;
    return p;
}
static void deallocate(void *context, void *pointer)
{
    allocation_t *a = context;
    CHECK(a->live);
    a->live--;
    free(pointer);
}
static void allocation_failures(void)
{
    static const char text[] = HEAD "[Proxy]\nA = socks5, 127.0.0.1, 1080, udp-relay=true\n"
                                    "B = socks5, exit.example, 1081, udp-relay=true, underlying-proxy=Hop\n"
                                    "C = socks5, far.example, 1082, underlying-proxy=B\n"
                                    "[Proxy Group]\nHop = select, A, DIRECT\n";
    allocation_t a = {0};
    solaris_runtime_services_t services;
    solaris_runtime_services_init(&services);
    services.context = &a;
    services.allocate = allocate;
    services.deallocate = deallocate;
    solaris_config_t *c;
    solaris_diagnostics_t *d;
    CHECK(solaris_config_compile_bytes_services(text, strlen(text), NULL, &services, &c, &d, NULL) == SOLARIS_OK);
    CHECK(solaris_config_chain(c));
    size_t count = a.calls;
    solaris_config_release(c);
    solaris_diagnostics_release(d);
    CHECK(!a.live);
    for (size_t fail = 1; fail <= count; ++fail) {
        a = (allocation_t){.fail = fail};
        CHECK(solaris_config_compile_bytes_services(text, strlen(text), NULL, &services, &c, &d, NULL) != SOLARIS_OK &&
              !c);
        solaris_diagnostics_release(d);
        CHECK(!a.live);
    }
    printf("chained compile: %zu allocation failures rolled back\n", count);
}
#endif
#if SOLARIS_HAS_DNS_SERVICE && SOLARIS_HAS_DNS_TCP && SOLARIS_HAS_GROUP_SELECT
static void dns_dependency(void)
{
    /* A name-addressed exit reached through a numeric first hop may carry
     * proxy-server lookups: nothing on that path resolves a server locally. */
    const char *nodes = "[Proxy]\nHop = socks5, 127.0.0.1, 1080\nExit = socks5, exit.example, 1081, underlying-proxy=Hop\n"
                        "Named = socks5, named.example, 1082\n";
    char text[1024];
    (void)snprintf(text, sizeof(text), HEAD "%s[DNS]\nenabled=true\nupstream=127.0.0.1\n"
                                            "proxy-upstream=tcp://127.0.0.2?egress=Exit\n", nodes);
    solaris_config_release(valid(text));
    (void)snprintf(text, sizeof(text), HEAD "%s[DNS]\nenabled=true\nupstream=127.0.0.1\n"
                                            "proxy-upstream=tcp://127.0.0.2?egress=Named\n", nodes);
    solaris_config_t *image = (void *)1;
    solaris_diagnostics_t *d = NULL;
    CHECK(compile(text, &image, &d) == SOLARIS_EINVAL && !image);
    solaris_diagnostics_release(d);
    /* Behind a named first hop the exit inherits its need. */
    (void)snprintf(text, sizeof(text), HEAD "[Proxy]\nHop = socks5, hop.example, 1080\n"
                                            "Exit = socks5, 127.0.0.3, 1081, underlying-proxy=Hop\n"
                                            "[DNS]\nenabled=true\nupstream=127.0.0.1\n"
                                            "proxy-upstream=tcp://127.0.0.2?egress=Exit\n");
    CHECK(compile(text, &image, &d) == SOLARIS_EINVAL && !image);
    solaris_diagnostics_release(d);
}
#endif
#endif

int main(void)
{
#if SOLARIS_HAS_PROXY_CHAIN
    static_chain();
#if SOLARIS_HAS_GROUP_SELECT
    group_chain();
#endif
    rejected();
#if SOLARIS_HAS_DIRECT && SOLARIS_HAS_GROUP_SELECT
    allocation_failures();
#endif
#if SOLARIS_HAS_DNS_SERVICE && SOLARIS_HAS_DNS_TCP && SOLARIS_HAS_GROUP_SELECT
    dns_dependency();
#endif
#else
    /* Honest trimming: the field is refused like any unknown capability. */
    invalid(HEAD "[Proxy]\nA = socks5, 127.0.0.1, 1080\nB = socks5, x, 1, underlying-proxy=A\n", SOLARIS_ENOTSUP,
            "Proxy[1].underlying-proxy", "unknown or disabled in this build", 6, "A\n");
#endif
    puts("proxy chain config contract passed");
    return 0;
}
