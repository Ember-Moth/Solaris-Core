#ifndef SOLARIS_TUN_TCP_BRIDGE_H
#define SOLARIS_TUN_TCP_BRIDGE_H
#include "contracts/flow/tcp.h"

/* Stack owner. The routing template is from SYN admission and belongs to the
 * remote owner; its context must be retainable across the attach task. OUT is
 * the local splice, never the remote relay. on_close waits for both relays. */
solaris_status_t solaris_tun_tcp_bridge_prepare(const solaris_tcp_relay_options_t *options,
    const solaris_route_options_t *route, solaris_stream_callbacks_t *callbacks,
    void **stream_context, solaris_tcp_relay_t **out);
#endif
