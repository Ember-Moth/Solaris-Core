#ifndef SOLARIS_TRANSPORT_H
#define SOLARIS_TRANSPORT_H

#include "contracts/io/outbound.h"
#include "transport/socket/socket.h"

/* A carrier factory has no knowledge of the proxy protocol using it. The
 * factory and its context are borrowed for open. A factory must copy/retain
 * any settings it needs later before open returns.
 * Like I/O, rejection returns a null output and schedules no callbacks.
 * When options.parent_scope is supplied, factories with asynchronous cleanup
 * must honor its same-owner fence even after a rejected open. Accepted on_close
 * alone does not establish that a rejected factory's native resources drained. */
typedef struct solaris_stream_factory {
    void *context;
    solaris_status_t (*open)(void *context, solaris_executor_t *owner,
        const solaris_dialer_options_t *options, const solaris_address_t *peer,
        const solaris_stream_callbacks_t *callbacks, void *callback_context,
        solaris_stream_t **out);
} solaris_stream_factory_t;

/* A null factory selects the standard physical dialer. Wrappers can supply
 * another carrier without changing the engine or any protocol adapter. */
solaris_status_t solaris_carrier_open(const solaris_stream_factory_t *factory,
    solaris_executor_t *owner, const solaris_dialer_options_t *options,
    const solaris_address_t *peer, const solaris_stream_callbacks_t *callbacks,
    void *context, solaris_stream_t **out);

/* The datagram counterpart, for protocols whose UDP leaves as real datagrams.
 * A non-physical factory (proxy chaining) also accepts SOLARIS_ADDRESS_DOMAIN:
 * the protocol then sends to the unresolved name, and replies may carry a
 * source other than the address it sent to. Same rejection/fence rules. */
typedef struct solaris_datagram_factory {
    void *context;
    solaris_status_t (*open)(void *context, solaris_executor_t *owner,
        const solaris_dialer_options_t *options, uint32_t family,
        const solaris_datagram_callbacks_t *callbacks, void *callback_context,
        solaris_datagram_t **out);
} solaris_datagram_factory_t;

/* A null factory selects the physical unconnected UDP socket of family. */
solaris_status_t solaris_datagram_carrier_open(const solaris_datagram_factory_t *factory,
    solaris_executor_t *owner, const solaris_dialer_options_t *options, uint32_t family,
    const solaris_datagram_callbacks_t *callbacks, void *context, solaris_datagram_t **out);

/* Opens a channel of another outbound as a carrier (proxy chaining, DNS
 * egress). Owner-only; the outbound is borrowed for the call. Only
 * options->parent_scope is used: it is retained until the channel's on_close. */
solaris_status_t solaris_outbound_stream_carrier(solaris_outbound_t *outbound, solaris_executor_t *owner,
    const solaris_dialer_options_t *options, const solaris_address_t *peer,
    const solaris_stream_callbacks_t *callbacks, void *context, solaris_stream_t **out);
solaris_status_t solaris_outbound_datagram_carrier(solaris_outbound_t *outbound, solaris_executor_t *owner,
    const solaris_dialer_options_t *options, uint32_t family,
    const solaris_datagram_callbacks_t *callbacks, void *context, solaris_datagram_t **out);

#endif
