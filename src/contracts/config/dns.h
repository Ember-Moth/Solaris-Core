#ifndef SOLARIS_CONFIG_DNS_H
#define SOLARIS_CONFIG_DNS_H
#include <solaris/config.h>
#include "contracts/dns/service.h"

/* Immutable offline image. Roles are indexed by lookup role minus one.
 * Upstream IDs are qualified by the runtime resolver revision, not global
 * identities. Host entries retain original configured layers for composition
 * with an explicit host network snapshot during preparation. */
typedef struct solaris_config_dns {
    uint32_t enabled, ipv6, ipv6_wait_ms, use_hosts, use_system_hosts;
    const solaris_hosts_entry_t *hosts;
    size_t host_count;
    const solaris_hosts_t *validated_hosts;
    const solaris_dns_upstream_t *upstreams[SOLARIS_DNS_ROLE_COUNT];
    size_t upstream_count[SOLARIS_DNS_ROLE_COUNT];
    uint64_t upstream_set_id[SOLARIS_DNS_ROLE_COUNT];
    /* [DNS Policy] in file order; upstream egress_id values are node/group
     * target IDs of this image (0 = protected physical dialer). */
    const solaris_dns_policy_rule_t *policies;
    size_t policy_count;
    uint32_t failover_rcodes;
    /* mode=fake-ip. Index 0 IPv4, 1 IPv6; a zero prefix disables the family.
     * network is the CIDR base address; the allocatable range excludes it
     * (and the IPv4 broadcast address). */
    uint32_t fakeip, fakeip_ttl, fakeip_prefix[2];
    solaris_address_t fakeip_network[2];
    const solaris_dns_name_filter_t *fakeip_filter;
    size_t fakeip_filter_count;
} solaris_config_dns_t;

/* NULL means neither dns nor hosts was supplied: retain the M2 system path.
 * Borrowed while the caller holds its config reference. */
const solaris_config_dns_t *solaris_config_dns(const solaris_config_t *config);
/* A listener dispatches CLIENT_QUERY; other roles may deliberately query it.
 * Also checked after applying the host's bind override. No interface discovery. */
int solaris_config_dns_self_upstream(const solaris_config_dns_t *dns, const solaris_address_t *listener);
/* Pure: whether any leaf behind a node/group egress target resolves its own
 * server name (and therefore depends on the PROXY_SERVER role). */
int solaris_config_dns_egress_lookup(const solaris_config_t *image, uint64_t egress_id);
/* Pure: whether address lies inside the configured Fake-IP CIDR of its family. */
int solaris_config_dns_fakeip_contains(const solaris_config_dns_t *dns, const solaris_address_t *address);
#endif
