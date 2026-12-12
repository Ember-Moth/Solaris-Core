#ifndef SOLARIS_TUN_STACK_H
#define SOLARIS_TUN_STACK_H

#include "contracts/inbound/admission.h"
#include "contracts/io/channel.h"
#include "runtime/executor/executor.h"

typedef struct solaris_tun_stack solaris_tun_stack_t;
struct solaris_ip_packet;
enum { SOLARIS_TUN_STACK_LWIP = 1, SOLARIS_TUN_STACK_SYSTEM = 2, SOLARIS_TUN_DEFAULT_MTU = 9000 };
/* All methods and callbacks are owner-only. Emit borrows a bare IP buffer;
 * on success a sink may retain it for queued output without copying.
 * EAGAIN is bounded output congestion; TCP retransmission remains in stack. */
typedef solaris_status_t (*solaris_tun_emit_fn)(void *context, const solaris_buffer_t *packet);
/* Called for an established client. On success install callbacks/context for
 * a new stream; on_open is deferred and on_close is its release barrier.
 * Accepted streams start with reading disabled. Rejection has no callbacks. */
typedef solaris_status_t (*solaris_tun_accept_fn)(void *context,
    const solaris_address_t *source, const solaris_address_t *destination, solaris_stream_t *stream,
    solaris_stream_callbacks_t *callbacks, void **stream_context, const solaris_inbound_admission_t *admission);
/* Optional; gets one owned lease at the initial SYN, before the handshake.
 * The stack releases it at accept or on early teardown. Must not reenter
 * the stack. Rejection transfers no lease. */
typedef solaris_status_t (*solaris_tun_capture_fn)(void *context, solaris_inbound_admission_t *out);

typedef struct solaris_tun_stack_options {
    solaris_executor_t *owner;
    solaris_scope_t *parent; /* Optional fence, including failed activation. */
    void *context;
    solaris_tun_emit_fn emit;
    solaris_tun_accept_fn accept;
    solaris_tun_capture_fn capture;
    void (*on_close)(void *context, solaris_status_t status);
    /* Addresses assigned to the TUN interface by the host. System needs a
     * distinct adjacent peer address routed back to TUN in each family.
     * Family zero disables that family. No routes are changed here. */
    solaris_address_t address4, peer4, address6, peer6;
    size_t mtu, flow_limit, pending_byte_limit;
    uint64_t idle_timeout_ms;
    /* Apple's includeAllNetworks prevents system TCP reinjection. */
    int include_all_networks;
    /* System stack: nonzero binds its TCP forwarding listeners to this TUN
     * interface index (Apple IP_BOUND_IF), so NetworkExtension sends their
     * replies into utun instead of the physical interface. Apple hosts set it;
     * other platforms reject a nonzero value. lwIP ignores it. */
    uint32_t interface_index;
} solaris_tun_stack_options_t;

typedef struct solaris_tun_stack_ops {
    /* The caller must structurally validate the exact packet and verify its checksums. */
    solaris_status_t (*input)(void *state, const uint8_t *packet, size_t length,
                              const struct solaris_ip_packet *parsed);
    /* Optional. The device made space after rejecting output with EAGAIN. */
    void (*output_writable)(void *state);
    void (*close)(void *state);
} solaris_tun_stack_ops_t;
struct solaris_tun_stack { const solaris_tun_stack_ops_t *ops; void *state; };
/* Constructors perform explicit activation on owner. Rejection sets *out=NULL
 * and has no on_close. Successful close and executor cancellation close all
 * child streams before stack on_close. Handles expire at their close callback. */
typedef struct solaris_tun_backend {
    uint32_t kind;
    solaris_status_t (*create)(const solaris_tun_stack_options_t *options, solaris_tun_stack_t **out);
} solaris_tun_backend_t;
const solaris_tun_backend_t *solaris_tun_backend_find(uint32_t kind);

solaris_status_t solaris_tun_system_create(const solaris_tun_stack_options_t *options,
                                          solaris_tun_stack_t **out);
solaris_status_t solaris_tun_lwip_create(const solaris_tun_stack_options_t *options,
                                        solaris_tun_stack_t **out);
#endif
