#ifndef SOLARIS_DNS_CLIENT_LISTENER_H
#define SOLARIS_DNS_CLIENT_LISTENER_H

#include "contracts/inbound/module.h"

/* The socket listener and encapsulated packet sources share DNS client-side
 * wire handling. Each admitted TCP connection or UDP request uses the DNS
 * binding and lookup view pinned by its own admission lease. */
solaris_status_t solaris_dns_client_listener_create(solaris_scope_t *parent, solaris_inbound_instance_t *instance);

#endif
