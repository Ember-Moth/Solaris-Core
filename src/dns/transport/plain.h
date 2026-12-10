#ifndef SOLARIS_DNS_PLAIN_TRANSPORT_H
#define SOLARIS_DNS_PLAIN_TRANSPORT_H
#include "contracts/dns/exchange.h"
#include "contracts/dns/transport.h"

/* Shared body of the udp:// and tcp:// modules: a client is the pool-key
 * holder for one-shot exchanges (UDP keeps its TC -> TCP retry). kind is
 * SOLARIS_DNS_TRANSPORT_UDP or TCP. */
solaris_status_t solaris_dns_plain_create(solaris_executor_t *owner, uint32_t kind,
    const solaris_dns_transport_options_t *options, void **client);
solaris_status_t solaris_dns_plain_query(void *client, const solaris_dns_wire_t *query,
    const solaris_dns_transport_query_t *options, solaris_dns_transport_done_fn done, void *context, void **request);
solaris_status_t solaris_dns_plain_cancel(void *request);
solaris_status_t solaris_dns_plain_close(void *client, solaris_status_t reason);
#endif
