#include "contracts/config/dns.h"
#include "config/image/internal.h"
#include "solaris_builtin_modules.h"
#include <solaris/core.h>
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
#define DIRECT "[General]\nconfig-version=1\nmode=direct\n"
static const char sample[] =
    DIRECT
#if SOLARIS_HAS_DNS_LISTENER
           "[Listener]\nresolver = dns, 127.0.0.1, 5300\n"
#endif
           "[Host]\napi.test = 127.0.0.2, ::1\nalias.test = api.test\n"
           "[DNS]\nenabled=true\nipv6=true\nipv6-wait-ms=75\nuse-hosts=false\nuse-system-hosts=false\n"
           "upstream = 127.0.0.1:5353, tcp://[::1]:5354\nproxy-upstream=udp://127.0.0.3:5355\n"
           "direct-upstream=tcp://127.0.0.4:5356\nbootstrap-upstream=127.0.0.5\nfailover-rcodes=servfail\n"
           "[DNS Policy]\nDOMAIN-SUFFIX,Corp.Test.,tcp://127.0.0.6:5357,[::1]\n";
static solaris_config_t *valid(const char *text) {
    solaris_config_t *image = NULL;
    solaris_diagnostics_t *diagnostics = NULL;
    solaris_error_t error;
    solaris_status_t status = solaris_config_compile_bytes(text, strlen(text), NULL, &image, &diagnostics, &error);
    if (status != SOLARIS_OK)
        fprintf(stderr, "compile: %d %s\n", status, error.message);
    CHECK(status == SOLARIS_OK && image);
    solaris_diagnostics_release(diagnostics);
    return image;
}
static void invalid(const char *text, solaris_status_t expected) {
    solaris_config_t *image = (void *)1;
    solaris_diagnostics_t *diagnostics = NULL;
    solaris_error_t error;
    solaris_status_t status = solaris_config_compile_bytes(text, strlen(text), NULL, &image, &diagnostics, &error);
    if (status != expected)
        fprintf(stderr, "expected %d, got %d (%s) for:\n%s\n", expected, status, error.message, text);
    CHECK(status == expected && !image && error.code == status);
    CHECK(!strstr(error.message, "synthetic-secret"));
    CHECK(solaris_diagnostics_count(diagnostics) > 0);
    for (size_t i = 0; i < solaris_diagnostics_count(diagnostics); ++i) {
        solaris_config_diagnostic_t item;
        CHECK(solaris_diagnostics_get(diagnostics, i, &item) == SOLARIS_OK);
        CHECK(item.line > 0 && item.column > 0 && !strstr(item.message, "synthetic-secret"));
    }
    solaris_diagnostics_release(diagnostics);
}
typedef struct allocation {
    size_t calls, fail, live;
} allocation_t;
static void *allocate(void *context, size_t size) {
    allocation_t *a = context;
    if (++a->calls == a->fail)
        return NULL;
    void *p = malloc(size);
    if (p)
        ++a->live;
    return p;
}
static void deallocate(void *context, void *pointer) {
    allocation_t *a = context;
    CHECK(a->live);
    --a->live;
    free(pointer);
}
static size_t allocation_case(size_t failure) {
    allocation_t a = {.fail = failure};
    solaris_runtime_services_t services;
    solaris_runtime_services_init(&services);
    services.context = &a;
    services.allocate = allocate;
    services.deallocate = deallocate;
    solaris_config_t *image = NULL;
    solaris_diagnostics_t *diagnostics = NULL;
    solaris_error_t error;
    solaris_status_t status =
        solaris_config_compile_bytes_services(sample, strlen(sample), NULL, &services, &image, &diagnostics, &error);
    if (!failure)
        CHECK(status == SOLARIS_OK && image);
    else
        CHECK(status != SOLARIS_OK && !image);
    solaris_config_release(image);
    solaris_diagnostics_release(diagnostics);
    CHECK(!a.live);
    return a.calls;
}
static void listener_contract(void) {
    static const char *disabled[] = {DIRECT, DIRECT "[DNS]\nenabled=false\n",
                                     DIRECT "[DNS]\nenabled=true\nupstream=127.0.0.1:5354\n"};
    for (size_t i = 0; i < sizeof(disabled) / sizeof(*disabled); ++i) {
        solaris_config_t *image = valid(disabled[i]);
        solaris_config_info_t snapshot;
        CHECK(solaris_config_get_info(image, &snapshot) == SOLARIS_OK && !snapshot.listener_count);
        solaris_config_release(image);
    }

    invalid(DIRECT "[DNS]\nlisten=off\n", SOLARIS_ENOTSUP);
    invalid(DIRECT "[DNS]\nlisten=127.0.0.1:53\n", SOLARIS_ENOTSUP);
#if SOLARIS_HAS_DNS_LISTENER
    uint64_t dns_id = 0;
    static const char *addresses[] = {"127.0.0.1", "::1"};
    static const char *inputs[] = {
        DIRECT "[DNS]\nenabled=true\nupstream=127.0.0.1:5354\n[Listener]\nresolver=dns,127.0.0.1,5353\n",
        DIRECT "[DNS]\nenabled=true\nupstream=tcp://[::1]:5354\n[Listener]\nresolver=dns,::1,5353\n"};
    for (size_t i = 0; i < sizeof(inputs) / sizeof(*inputs); ++i) {
        solaris_config_t *image = valid(inputs[i]);
        solaris_config_listener_info_t info;
        solaris_config_info_t snapshot;
        CHECK(solaris_config_get_info(image, &snapshot) == SOLARIS_OK && snapshot.listener_count == 1);
        CHECK(solaris_config_get_listener(image, 0, &info) == SOLARIS_OK && !strcmp(info.type, "dns"));
        CHECK(info.id && !strcmp(info.name, "resolver") && !strcmp(info.address, addresses[i]) && info.port == 5353);
        CHECK(!strcmp(info.configured_address, addresses[i]) && info.configured_port == info.port);
        CHECK(!strcmp(info.requested_address, addresses[i]) && info.requested_port == info.port);
        CHECK(!info.binding_overridden && info.udp_enabled && !info.authentication_required && info.worker_id == UINT32_MAX);
        if (!i)
            dns_id = info.id;
        else
            CHECK(info.id == dns_id);
        solaris_config_release(image);
    }

#define DNS_UPSTREAM DIRECT "[DNS]\nenabled=true\nupstream=127.0.0.1:5454\n"
#define DNS_LISTEN DNS_UPSTREAM "[Listener]\nresolver=dns,"
    static const char *bad[] = {
        DIRECT "[Listener]\nresolver=dns,127.0.0.1,53\n",
        DNS_LISTEN "resolver.test,53", DNS_LISTEN "127.0.0.1", DNS_LISTEN "127.0.0.1,0",
        DNS_LISTEN "127.0.0.1,65536", DNS_LISTEN "::1:53", DNS_LISTEN "::1%test,53",
        DNS_LISTEN "[127.0.0.1],53", DNS_LISTEN "udp://127.0.0.1,53",
        DNS_LISTEN "127.0.0.1,5454", DNS_LISTEN "0.0.0.0,5454",
        DIRECT "[DNS]\nenabled=true\nupstream=[::1]:53\n[Listener]\nresolver=dns,::,53",
        DIRECT "[DNS]\nenabled=true\nupstream=127.0.0.1:5454,tcp://[::ffff:127.0.0.1]:53\n"
               "[Listener]\nresolver=dns,127.0.0.1,53"};
    for (size_t i = 0; i < sizeof(bad) / sizeof(*bad); ++i)
        invalid(bad[i], SOLARIS_EINVAL);
    invalid(DNS_LISTEN "127.0.0.1,5353,udp-relay=false", SOLARIS_ENOTSUP);
    invalid(DNS_LISTEN "127.0.0.1,5353,authentication=missing", SOLARIS_ENOTSUP);
    solaris_config_t *roles = valid(DNS_UPSTREAM "direct-upstream=127.0.0.1:5353\n"
                                                "[Listener]\nresolver=dns,127.0.0.1,5353\nv6=dns,::1,5353\n");
    solaris_config_info_t snapshot;
    CHECK(solaris_config_get_info(roles, &snapshot) == SOLARIS_OK && snapshot.listener_count == 2);
    solaris_config_release(roles);
#if SOLARIS_HAS_PROXY_INBOUND
    invalid(DNS_LISTEN "127.0.0.1,5353\nresolver=socks5,127.0.0.1,5354", SOLARIS_EINVAL);
    invalid(DNS_LISTEN "127.0.0.1,5353\nweb=http,127.0.0.1,5353", SOLARIS_EINVAL);
    invalid(DNS_LISTEN "127.0.0.1,5353\nweb=http,0.0.0.0,5353", SOLARIS_EINVAL);
    invalid(DNS_UPSTREAM "[Listener]\nweb=http,0.0.0.0,5353\nresolver=dns,127.0.0.1,5353", SOLARIS_EINVAL);
#endif
#undef DNS_LISTEN
#undef DNS_UPSTREAM
#else
    invalid(DIRECT "[Listener]\nresolver=dns,127.0.0.1,5353\n", SOLARIS_ENOTSUP);
#endif
}
static void policy_contract(void) {
#define ENABLED DIRECT "[DNS]\nenabled=true\nupstream=127.0.0.1:5353\n"
    solaris_config_t *image = valid(ENABLED "failover-rcodes = servfail, refused, notimp\n[DNS Policy]\n"
                                            "DOMAIN-SUFFIX,Corp.Example.,tcp://127.0.0.2:5354,udp://[::1]:5355\n"
                                            "DOMAIN,api.example,127.0.0.3\nDOMAIN,corp.example,tcp://[::1]\n");
    const solaris_config_dns_t *dns = solaris_config_dns(image);
    CHECK(dns->failover_rcodes == (SOLARIS_DNS_FAILOVER_SERVFAIL | SOLARIS_DNS_FAILOVER_REFUSED | SOLARIS_DNS_FAILOVER_NOTIMP));
    CHECK(dns->policy_count == 3 && dns->policies[0].kind == SOLARIS_DOMAIN_SUFFIX);
    CHECK(!strcmp(dns->policies[0].name, "corp.example") && dns->policies[0].servers.upstream_count == 2);
    CHECK(!strcmp(dns->policies[0].servers.upstreams[0].transport->scheme, "tcp") &&
          dns->policies[0].servers.upstreams[0].address.port == 5354 && !dns->policies[0].servers.upstreams[0].egress_id);
    CHECK(dns->policies[0].servers.upstreams[1].address.family == SOLARIS_ADDRESS_IPV6 &&
          !strcmp(dns->policies[0].servers.upstreams[1].transport->scheme, "udp"));
    CHECK(dns->policies[1].kind == SOLARIS_DOMAIN_EXACT && !strcmp(dns->policies[1].name, "api.example") &&
          dns->policies[1].servers.upstreams[0].address.port == 53);
    CHECK(dns->policies[2].servers.upstreams[0].address.port == 53 && dns->policies[2].kind == SOLARIS_DOMAIN_EXACT);
    for (size_t i = 0; i < dns->policy_count; ++i)
        for (size_t j = 0; j < SOLARIS_DNS_ROLE_COUNT; ++j)
            CHECK(dns->policies[i].servers.upstream_set_id != dns->upstream_set_id[j] && dns->policies[i].servers.policy_id);
    CHECK(dns->policies[0].servers.policy_id != dns->policies[1].servers.policy_id);
    solaris_config_release(image);
    char many[2048] = ENABLED "[DNS Policy]\nDOMAIN,many.example";
    for (int i = 0; i < 17; ++i)
        (void)snprintf(many + strlen(many), sizeof(many) - strlen(many), ",127.0.0.%d", i + 1);
    invalid(many, SOLARIS_EOVERFLOW);
    static const char *unsupported[] = {
        ENABLED "[DNS Policy]\nDOMAIN-KEYWORD,corp,127.0.0.1\n",
        ENABLED "[DNS Policy]\nGEOSITE,cn,127.0.0.1\n",
        DIRECT "[DNS]\nupstream=tcp://127.0.0.1?bootstrap=127.0.0.2\n",
        DIRECT "[DNS]\nupstream=quic://127.0.0.1\n",
        DIRECT "[DNS]\nupstream=tcp://resolver.test\n",
    };
    for (size_t i = 0; i < sizeof(unsupported) / sizeof(*unsupported); ++i)
        invalid(unsupported[i], SOLARIS_ENOTSUP);
    static const char *bad[] = {
        ENABLED "[DNS Policy]\nDOMAIN,*.corp.example,127.0.0.1\n",
        ENABLED "[DNS Policy]\nDOMAIN,corp..example,127.0.0.1\n",
        ENABLED "[DNS Policy]\nDOMAIN,b\xc3\xbc" "cher.example,127.0.0.1\n",
        ENABLED "[DNS Policy]\nDOMAIN,corp.example\n",
        ENABLED "[DNS Policy]\nDOMAIN,a.example,127.0.0.1\nDOMAIN,A.EXAMPLE.,127.0.0.2\n",
        ENABLED "[DNS Policy]\nDOMAIN,a.example,127.0.0.1:0\n",
        DIRECT "[DNS]\nupstream=127.0.0.1\n[DNS Policy]\nDOMAIN,a.example,127.0.0.1\n",
        DIRECT "[DNS Policy]\nDOMAIN,a.example,127.0.0.1\n",
        ENABLED "failover-rcodes=nxdomain\n",
        ENABLED "failover-rcodes=servfail,servfail\n",
        DIRECT "[DNS]\nupstream=tcp://127.0.0.1:53?egress=Missing\n",
        DIRECT "[DNS]\nupstream=tcp://127.0.0.1:53?egress=DIRECT&egress=DIRECT\n",
        DIRECT "[DNS]\nupstream=tcp://127.0.0.1:53?egress\n",
        DIRECT "[DNS]\nupstream=tcp://127.0.0.1:53?egress=\n",
        DIRECT "[DNS]\nupstream=tcp://127.0.0.1#frag\n",
        DIRECT "[DNS]\nupstream=tcp://127.0.0.1/dns-query\n",
        DIRECT "[DNS]\nupstream=tcp://127.0.0.1%25en0\n",
        DIRECT "[DNS]\nupstream=tcp://[::1\n",
        DIRECT "[DNS]\nupstream=tcp://[::1]x\n",
        DIRECT "[DNS]\nupstream=tcp://[fe80::1%en0]:53\n",
        DIRECT "[DNS]\nupstream=127.0.0.1:\n",
        DIRECT "[DNS]\nupstream=127.0.0.1:65536\n",
    };
    for (size_t i = 0; i < sizeof(bad) / sizeof(*bad); ++i)
        invalid(bad[i], SOLARIS_EINVAL);
    invalid(DIRECT "[DNS]\nupstream=tcp://127.0.0.1:53?egress=REJECT\n",
            SOLARIS_HAS_BLOCK ? SOLARIS_EINVAL : SOLARIS_ENOTSUP);
    image = valid(ENABLED "[DNS Policy]\nDOMAIN,a.example,udp://127.0.0.1?egress=DIRECT\n");
    CHECK(!solaris_config_dns(image)->policies[0].servers.upstreams[0].egress_id);
    solaris_config_release(image);
#if SOLARIS_HAS_SOCKS5 && SOLARIS_HAS_GROUP_SELECT
#define NODES "[Proxy]\nNamed=socks5,proxy.test,1080\nNumeric=socks5,127.0.0.9,1080\n" \
              "[Proxy Group]\nMixed=select,Safe,Named\nSafe=select,OnlyNumeric\nOnlyNumeric=select,Numeric\n"
    invalid(DIRECT NODES "[DNS]\nupstream=udp://127.0.0.1?egress=Numeric\n", SOLARIS_ENOTSUP);
    image = valid(DIRECT NODES "[DNS]\nenabled=true\nupstream=tcp://127.0.0.1?egress=Named\n"
                               "proxy-upstream=tcp://127.0.0.2?egress=Safe,tcp://127.0.0.3?egress=Numeric,127.0.0.4\n"
                               "bootstrap-upstream=127.0.0.5\n"
                               "[DNS Policy]\nDOMAIN-SUFFIX,corp.example,tcp://127.0.0.6?egress=Mixed\n");
    dns = solaris_config_dns(image);
    const solaris_dns_upstream_t *client = dns->upstreams[SOLARIS_DNS_CLIENT_QUERY - 1],
                                 *proxy = dns->upstreams[SOLARIS_DNS_PROXY_SERVER - 1],
                                 *policy = dns->policies[0].servers.upstreams;
    CHECK(client[0].egress_id && solaris_config_dns_egress_lookup(image, client[0].egress_id));
    CHECK(proxy[0].egress_id && !solaris_config_dns_egress_lookup(image, proxy[0].egress_id));
    CHECK(proxy[1].egress_id && proxy[1].egress_id != proxy[0].egress_id &&
          !solaris_config_dns_egress_lookup(image, proxy[1].egress_id));
    CHECK(!proxy[2].egress_id && !solaris_config_dns_egress_lookup(image, 0));
    CHECK(policy[0].egress_id && solaris_config_dns_egress_lookup(image, policy[0].egress_id));
    solaris_config_release(image);
    /* A written proxy-server or bootstrap list must never egress through a
     * name-addressed server. */
    static const char *cycles[] = {
        DIRECT NODES "[DNS]\nenabled=true\nupstream=127.0.0.1\nproxy-upstream=tcp://127.0.0.2?egress=Named\n",
        DIRECT NODES "[DNS]\nenabled=true\nupstream=127.0.0.1\nproxy-upstream=tcp://127.0.0.2?egress=Mixed\n",
        DIRECT NODES "[DNS]\nenabled=true\nupstream=127.0.0.1\nproxy-upstream=127.0.0.3\n"
                     "bootstrap-upstream=tcp://127.0.0.2?egress=GLOBAL\n",
        DIRECT NODES "[DNS]\nenabled=true\nupstream=tcp://127.0.0.1?egress=Named\n"
                     "bootstrap-upstream=tcp://127.0.0.2?egress=Named\n",
    };
    for (size_t i = 0; i < sizeof(cycles) / sizeof(*cycles); ++i)
        invalid(cycles[i], SOLARIS_EINVAL);
    /* Unwritten roles never inherit a proxied upstream into direct-target,
     * proxy-server or bootstrap lookups: those take direct-egress upstreams
     * (a written direct-upstream first) or stay empty for the system
     * resolver. Route lookups keep following upstream. */
    enum { ROUTE = SOLARIS_DNS_ROUTE_TARGET - 1, DIRECT_ROLE = SOLARIS_DNS_DIRECT_TARGET - 1,
           PROXY = SOLARIS_DNS_PROXY_SERVER - 1, BOOT = SOLARIS_DNS_BOOTSTRAP - 1, QUERY = SOLARIS_DNS_CLIENT_QUERY - 1 };
    image = valid(DIRECT NODES "[DNS]\nenabled=true\nupstream=tcp://127.0.0.1?egress=Named\n");
    dns = solaris_config_dns(image);
    CHECK(dns->upstream_count[QUERY] == 1 && dns->upstream_count[ROUTE] == 1 &&
          dns->upstreams[ROUTE] == dns->upstreams[QUERY]);
    CHECK(!dns->upstream_count[DIRECT_ROLE] && !dns->upstream_count[PROXY] && !dns->upstream_count[BOOT]);
    solaris_config_release(image);
    image = valid(DIRECT NODES "[DNS]\nenabled=true\nupstream=tcp://127.0.0.1?egress=Named\nproxy-upstream=127.0.0.3\n");
    dns = solaris_config_dns(image);
    CHECK(dns->upstream_count[PROXY] == 1 && dns->upstreams[PROXY][0].address.ip[3] == 3);
    CHECK(!dns->upstream_count[DIRECT_ROLE] && !dns->upstream_count[BOOT]);
    solaris_config_release(image);
    image = valid(DIRECT NODES "[DNS]\nenabled=true\n"
                               "upstream=tcp://127.0.0.1?egress=Named,127.0.0.2,tcp://127.0.0.3?egress=Numeric,"
                               "udp://127.0.0.4?egress=DIRECT\n");
    dns = solaris_config_dns(image);
    CHECK(dns->upstream_count[ROUTE] == 4 && dns->upstreams[ROUTE] == dns->upstreams[QUERY]);
    for (size_t role = DIRECT_ROLE; role <= BOOT; ++role) {
        const solaris_dns_upstream_t *u = dns->upstreams[role];
        CHECK(dns->upstream_count[role] == 2 && u[0].address.ip[3] == 2 && u[1].address.ip[3] == 4);
        CHECK(!u[0].egress_id && !u[1].egress_id && u[0].id == 2 && u[1].id == 4);
        CHECK(dns->upstream_set_id[role] == role + 1);
    }
    solaris_config_release(image);
    image = valid(DIRECT NODES "[DNS]\nenabled=true\nupstream=tcp://127.0.0.1?egress=Named,127.0.0.2\n"
                               "direct-upstream=tcp://127.0.0.5?egress=Numeric,127.0.0.6\n");
    dns = solaris_config_dns(image);
    CHECK(dns->upstream_count[DIRECT_ROLE] == 2 && dns->upstreams[DIRECT_ROLE][0].egress_id);
    for (size_t role = PROXY; role <= BOOT; ++role)
        CHECK(dns->upstream_count[role] == 1 && dns->upstreams[role][0].address.ip[3] == 6);
    solaris_config_release(image);
    image = valid(DIRECT NODES "[DNS]\nenabled=true\nupstream=tcp://127.0.0.1?egress=Named,127.0.0.2\n"
                               "direct-upstream=tcp://127.0.0.5?egress=Numeric\n");
    dns = solaris_config_dns(image);
    for (size_t role = PROXY; role <= BOOT; ++role)
        CHECK(dns->upstream_count[role] == 1 && dns->upstreams[role][0].address.ip[3] == 2);
    solaris_config_release(image);
    /* Without a proxied upstream every unwritten role follows upstream. */
    image = valid(DIRECT NODES "[DNS]\nenabled=true\nupstream=127.0.0.1,udp://127.0.0.2?egress=DIRECT\n"
                               "direct-upstream=tcp://127.0.0.5?egress=Numeric\n");
    dns = solaris_config_dns(image);
    for (size_t role = ROUTE; role <= BOOT; ++role)
        CHECK(role == DIRECT_ROLE || (dns->upstream_count[role] == 2 && dns->upstreams[role] == dns->upstreams[QUERY]));
    solaris_config_release(image);
#undef NODES
#endif
#undef ENABLED
}
static void encrypted_contract(void) {
#define ENC DIRECT "[DNS]\nenabled=true\nupstream="
#if SOLARIS_HAS_DNS_DOT && SOLARIS_HAS_DNS_DOH && SOLARIS_HAS_DNS_UDP && SOLARIS_HAS_DNS_TCP
    solaris_config_t *image = valid(ENC "tls://127.0.0.1?server-name=DNS.Example.,tls://[::1]:8853,"
                                        "https://127.0.0.2/custom/path?method=get&server-name=doh.example,"
                                        "https://[::1]:8443,https://127.0.0.3?method=post&server-name=127.0.0.9\n");
    const solaris_dns_upstream_t *u = solaris_config_dns(image)->upstreams[SOLARIS_DNS_CLIENT_QUERY - 1];
    CHECK(!strcmp(u[0].transport->scheme, "tls") && u[0].address.port == 853 && !strcmp(u[0].server_name, "dns.example"));
    CHECK(!u[0].path && !u[0].method);
    CHECK(!strcmp(u[1].transport->scheme, "tls") && u[1].address.port == 8853 && !strcmp(u[1].server_name, "::1"));
    CHECK(!strcmp(u[2].transport->scheme, "https") && u[2].address.port == 443 && !strcmp(u[2].path, "/custom/path"));
    CHECK(u[2].method == SOLARIS_DNS_HTTPS_GET && !strcmp(u[2].server_name, "doh.example"));
    CHECK(u[3].address.port == 8443 && !strcmp(u[3].path, "/dns-query") && !strcmp(u[3].server_name, "::1"));
    CHECK(u[4].method == SOLARIS_DNS_HTTPS_POST && !strcmp(u[4].server_name, "127.0.0.9"));
    solaris_config_release(image);
    static const char *bad[] = {
        ENC "tls://127.0.0.1?server-name=\n",
        ENC "tls://127.0.0.1?server-name=*.example\n",
        ENC "tls://127.0.0.1?server-name=a.example&server-name=b.example\n",
        ENC "tls://127.0.0.1/dns-query\n",
        ENC "https://127.0.0.1?method=put\n",
        ENC "https://127.0.0.1/a\\b\n",
        ENC "tls://user@127.0.0.1\n",
        ENC "https://127.0.0.1/q#frag\n",
        ENC "tls://[::1]:0\n",
    };
    for (size_t i = 0; i < sizeof(bad) / sizeof(*bad); ++i)
        invalid(bad[i], SOLARIS_EINVAL);
    static const char *unsupported[] = {
        ENC "tls://127.0.0.1?method=get\n",
        ENC "tcp://127.0.0.1?server-name=a.example\n",
        ENC "udp://127.0.0.1?server-name=a.example\n",
        ENC "tls://dns.example\n",
        ENC "https://dns.example/dns-query\n",
    };
    for (size_t i = 0; i < sizeof(unsupported) / sizeof(*unsupported); ++i)
        invalid(unsupported[i], SOLARIS_ENOTSUP);
#else
#if SOLARIS_HAS_DNS_DOT
    solaris_config_release(valid(ENC "tls://127.0.0.1\n"));
#else
    invalid(ENC "tls://127.0.0.1\n", SOLARIS_ENOTSUP);
#endif
#if SOLARIS_HAS_DNS_DOH
    solaris_config_release(valid(ENC "https://127.0.0.1\n"));
#else
    invalid(ENC "https://127.0.0.1\n", SOLARIS_ENOTSUP);
#endif
#endif
#undef ENC
}
static void fakeip_contract(void) {
#define FAKE DIRECT "[DNS]\nenabled=true\nupstream=127.0.0.1:5353\nmode=fake-ip\n"
    solaris_config_t *image = valid(FAKE "fake-ip-range=198.18.0.0/16\nfake-ip6-range=fdfe:dcba:9876::/64\n"
                                         "fake-ip-filter=+.Lan.Example., exact.example\nfake-ip-ttl=30\n");
    const solaris_config_dns_t *dns = solaris_config_dns(image);
    CHECK(dns->fakeip && dns->fakeip_ttl == 30 && dns->fakeip_prefix[0] == 16 && dns->fakeip_prefix[1] == 64);
    CHECK(dns->fakeip_filter_count == 2 && dns->fakeip_filter[0].kind == SOLARIS_DOMAIN_SUFFIX && !strcmp(dns->fakeip_filter[0].name, "lan.example"));
    CHECK(dns->fakeip_filter[1].kind == SOLARIS_DOMAIN_EXACT && !strcmp(dns->fakeip_filter[1].name, "exact.example"));
    solaris_address_t inside, outside, mapped;
    CHECK(solaris_address_parse("198.18.255.254", 0, &inside) == SOLARIS_OK &&
          solaris_address_parse("198.19.0.1", 0, &outside) == SOLARIS_OK &&
          solaris_address_parse("::ffff:198.18.0.9", 0, &mapped) == SOLARIS_OK);
    CHECK(solaris_config_dns_fakeip_contains(dns, &inside) && !solaris_config_dns_fakeip_contains(dns, &outside) &&
          solaris_config_dns_fakeip_contains(dns, &mapped));
    solaris_config_release(image);
    image = valid(FAKE "fake-ip6-range=fdfe::/120\n");
    dns = solaris_config_dns(image);
    CHECK(dns->fakeip && !dns->fakeip_prefix[0] && dns->fakeip_prefix[1] == 120 && dns->fakeip_ttl == 1);
    solaris_config_release(image);
#if SOLARIS_HAS_SOCKS5
    image = valid(FAKE "fake-ip-range=198.18.0.0/16\n[Proxy]\np=socks5,127.0.0.9,1080\n");
    solaris_config_release(image);
#endif
    static const char *bad[] = {
        FAKE,
        DIRECT "[DNS]\nupstream=127.0.0.1\nmode=fake-ip\nfake-ip-range=198.18.0.0/16\n",
        DIRECT "[DNS]\nenabled=true\nupstream=127.0.0.1\nfake-ip-range=198.18.0.0/16\n",
        FAKE "fake-ip-range=198.18.0.1/16\n",
        FAKE "fake-ip-range=198.18.0.0/31\n",
        FAKE "fake-ip-range=198.18.0.0/7\n",
        FAKE "fake-ip-range=198.18.0.0\n",
        FAKE "fake-ip-range=fdfe::/64\n",
        FAKE "fake-ip6-range=fdfe::/63\n",
        FAKE "fake-ip6-range=198.18.0.0/16\n",
        FAKE "fake-ip-range=198.18.0.0/16\nfake-ip-ttl=0\n",
        FAKE "fake-ip-range=198.18.0.0/16\nfake-ip-ttl=3601\n",
        FAKE "fake-ip-range=198.18.0.0/16\nfake-ip-filter=*.example\n",
        FAKE "fake-ip-range=198.18.0.0/16\nfake-ip-filter=a.example,A.EXAMPLE.\n",
        FAKE "fake-ip-range=127.0.0.0/8\n",
        DIRECT "[DNS]\nenabled=true\nupstream=127.0.0.1\nmode=fake-ip\nfake-ip-range=10.0.0.0/8\n"
               "[DNS Policy]\nDOMAIN,corp.example,10.1.2.3\n",
#if SOLARIS_HAS_DNS_LISTENER
        FAKE "fake-ip-range=198.18.0.0/16\n[Listener]\nresolver=dns,198.18.0.53,53\n",
#endif
        FAKE "fake-ip-range=198.18.0.0/16\n[Host]\nfixed.example=198.18.3.4\n",

    };
    for (size_t i = 0; i < sizeof(bad) / sizeof(*bad); ++i)
        invalid(bad[i], SOLARIS_EINVAL);
    invalid(DIRECT "[DNS]\nenabled=true\nupstream=127.0.0.1\nmode=redir-host\n", SOLARIS_ENOTSUP);
#if SOLARIS_HAS_SOCKS5
    invalid(FAKE "fake-ip-range=198.18.0.0/16\n[Proxy]\nNode=socks5,198.18.9.9,1080\n", SOLARIS_EINVAL);
#endif
#undef FAKE
}
int main(void) {
    listener_contract();
    policy_contract();
    encrypted_contract();
    fakeip_contract();
    solaris_config_t *image = valid(DIRECT);
    CHECK(!solaris_config_dns(image));
    solaris_config_release(image);
    image = valid(DIRECT "[DNS]\n[Host]\n");
    const solaris_config_dns_t *dns = solaris_config_dns(image);
    CHECK(dns && !dns->enabled && dns->use_hosts && dns->use_system_hosts && dns->ipv6_wait_ms == 100);
    CHECK(!dns->host_count && !dns->upstream_count[0]);
    solaris_config_release(image);
    char input[sizeof(sample)];
    memcpy(input, sample, sizeof(sample));
    image = valid(input);
    memset(input, 'X', sizeof(input));
    dns = solaris_config_dns(image);
    CHECK(dns->enabled && dns->ipv6 && !dns->use_hosts && !dns->use_system_hosts && dns->ipv6_wait_ms == 75);
    CHECK(dns->host_count == 2 && dns->upstream_count[SOLARIS_DNS_ROUTE_TARGET - 1] == 2);
    CHECK(dns->upstreams[0][0].address.port == 5353 && dns->upstreams[0][1].address.family == SOLARIS_ADDRESS_IPV6);
    CHECK(dns->upstreams[SOLARIS_DNS_PROXY_SERVER - 1][0].address.port == 5355);
    CHECK(!strcmp(dns->upstreams[SOLARIS_DNS_DIRECT_TARGET - 1][0].transport->scheme, "tcp"));
    CHECK(dns->upstreams[SOLARIS_DNS_BOOTSTRAP - 1][0].address.port == 53);
    solaris_hosts_result_t result;
    CHECK(solaris_hosts_lookup(dns->validated_hosts, "ALIAS.TEST.", 0, &result) == SOLARIS_OK &&
          result.address_count == 2);
    solaris_config_release(image);
    image = valid(DIRECT "[DNS]\nenabled=true\nupstream=127.0.0.1:5353\n"
                  "route-upstream=tcp://127.0.0.1:5354,udp://[::1]:5355\n");
    dns = solaris_config_dns(image);
    const solaris_dns_upstream_t *routes = dns->upstreams[SOLARIS_DNS_ROUTE_TARGET - 1];
    CHECK(dns->upstream_count[SOLARIS_DNS_ROUTE_TARGET - 1] == 2);
    CHECK(!strcmp(routes[0].transport->scheme, "tcp") && routes[0].address.port == 5354);
    CHECK(!strcmp(routes[1].transport->scheme, "udp") && routes[1].address.port == 5355);
    CHECK(dns->upstream_count[SOLARIS_DNS_CLIENT_QUERY - 1] == 1 &&
          dns->upstreams[SOLARIS_DNS_CLIENT_QUERY - 1][0].address.port == 5353);
    solaris_config_release(image);
    invalid(DIRECT "[DNS]\nroute-upstream=tcp://unresolved.test:53\n", SOLARIS_ENOTSUP);
    image = valid(DIRECT "[Host]\nexternal.test=other.test\n");
    CHECK(solaris_hosts_lookup(solaris_config_dns(image)->validated_hosts, "external.test", 0, &result) == SOLARIS_OK);
    CHECK(result.kind == SOLARIS_HOSTS_ALIAS && !strcmp(result.terminal_name, "other.test"));
    solaris_config_release(image);
    const char *unsupported[] = {DIRECT "[DNS]\nupstream=dns.example.test\n",
                                 DIRECT "[DNS]\ncache-algorithm=arc\n",
                                 DIRECT "[DNS]\ncache-size=128\n",
                                 DIRECT "[DNS]\npolicy=example.test\n",
                                 DIRECT "[DNS]\nmode=redir-host\n"};
    for (size_t i = 0; i < sizeof(unsupported) / sizeof(*unsupported); ++i)
        invalid(unsupported[i], SOLARIS_ENOTSUP);
    /* Userinfo is invalid; a build without DoH rejects the scheme first. */
    invalid(DIRECT "[DNS]\nenabled=true\nupstream=https://user:synthetic-secret@example.test/dns-query\n",
            SOLARIS_HAS_DNS_DOH ? SOLARIS_EINVAL : SOLARIS_ENOTSUP);
    const char *bad[] = {DIRECT "[DNS]\nenabled=true\n",
                         DIRECT "[Host]\na.test=b.test\nb.test=a.test\n",
                         DIRECT "[Host]\na.test=alias.test,127.0.0.1\n",
                         DIRECT "[DNS]\nipv6-wait-ms=-1\n",
                         DIRECT "[DNS]\nipv6-wait-ms=0x10\n",
                         DIRECT "[DNS]\nenabled=1\n"};
    for (size_t i = 0; i < sizeof(bad) / sizeof(*bad); ++i)
        invalid(bad[i], SOLARIS_EINVAL);
    image = valid(DIRECT "[Host]\ninternal.test=lan\n");
    CHECK(solaris_hosts_lookup(solaris_config_dns(image)->validated_hosts, "internal.test", 0, &result) == SOLARIS_OK);
    CHECK(result.kind == SOLARIS_HOSTS_ALIAS && !strcmp(result.terminal_name, "lan"));
    solaris_config_release(image);
    size_t calls = allocation_case(0);
    for (size_t i = 1; i <= calls; ++i)
        (void)allocation_case(i);
    printf("DNS image: owned roles/hosts, exact supported subset, failures and %zu allocation points passed\n", calls);
    return 0;
}
