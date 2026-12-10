#include "dns/transport/plain.h"

static solaris_status_t create(solaris_executor_t *owner, const solaris_dns_transport_options_t *options, void **client)
{ return solaris_dns_plain_create(owner, SOLARIS_DNS_TRANSPORT_UDP, options, client); }
const solaris_dns_transport_module_t solaris_dns_udp_transport = {
    .scheme = "udp", .default_port = 53, .flags = 0, .create = create,
    .query = solaris_dns_plain_query, .cancel = solaris_dns_plain_cancel, .close = solaris_dns_plain_close};
