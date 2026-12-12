/* The public SDK driver with a host socket policy that counts the outbound
 * sockets it is asked to protect: a proxy chain must present only its first
 * hop's sockets. 'Z' reports the counts; a payload byte sets refusal. With
 * SOLARIS_CHAIN_DNS_PORT the host network is strict DNS through that one
 * loopback server, so every local name lookup is observable. */
#include <solaris/core.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>

static atomic_uint_fast64_t chain_tcp, chain_udp;
static atomic_int chain_refuse;
static solaris_status_t chain_policy(void *context, solaris_socket_token_t *token, uintptr_t handle, uint32_t family,
                                     uint32_t kind)
{
    (void)context; (void)handle; (void)family;
    if (atomic_load(&chain_refuse))
        return SOLARIS_EACCESS;
    atomic_fetch_add(kind == SOLARIS_SOCKET_POLICY_TCP ? &chain_tcp : &chain_udp, 1);
    (void)solaris_socket_policy_complete(token, SOLARIS_OK);
    return SOLARIS_OK;
}
static void chain_cancel(void *context, solaris_socket_token_t *token) { (void)context; (void)token; }
static solaris_status_t chain_create(const solaris_engine_options_t *options, const solaris_host_t *host,
                                     solaris_engine_t **out, solaris_error_t *error)
{
    (void)host;
    solaris_network_options_t network;
    solaris_network_options_init(&network);
    network.revision = network.network_revision = network.resolver_revision = 1;
    network.ipv4_available = network.ipv6_available = 1;
    network.socket_policy = (solaris_socket_policy_t){.start = chain_policy, .cancel = chain_cancel};
    static solaris_network_server_input_t server = {.address = "127.0.0.1"};
    const char *dns = getenv("SOLARIS_CHAIN_DNS_PORT");
    if (dns) {
        server.port = (uint16_t)atoi(dns);
        network.dns_servers = &server;
        network.dns_server_count = 1;
        network.strict_dns = 1;
    }
    solaris_network_snapshot_t *snapshot = NULL;
    solaris_status_t rc = solaris_network_snapshot_create(&network, &snapshot, error);
    if (rc != SOLARIS_OK)
        return rc;
    solaris_host_t chained = {.network = snapshot};
    rc = solaris_engine_create(options, &chained, out, error);
    solaris_network_snapshot_release(snapshot);
    return rc;
}
static int chain_command(solaris_engine_t *engine, unsigned kind, const unsigned char *payload, size_t length)
{
    (void)engine;
    if (kind != 'Z')
        return 0;
    if (length)
        atomic_store(&chain_refuse, payload[0]);
    printf("{\"status\":0,\"tcp\":%llu,\"udp\":%llu}\n", (unsigned long long)atomic_load(&chain_tcp),
           (unsigned long long)atomic_load(&chain_udp));
    return 1;
}
#define SOLARIS_RUNTIME_DRIVER_CREATE chain_create
#define SOLARIS_RUNTIME_DRIVER_COMMAND(engine, kind, payload, length) chain_command(engine, kind, payload, length)
#include "runtime_proxy.c"
