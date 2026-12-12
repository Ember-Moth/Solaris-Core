#ifndef SOLARIS_SOCKET_TRANSPORT_H
#define SOLARIS_SOCKET_TRANSPORT_H

#include "contracts/io/channel.h"
#include "runtime/executor/executor.h"
#include "contracts/runtime/traffic.h"
#include "contracts/dns/lookup.h"
#include "contracts/runtime/socket_policy.h"

enum { SOLARIS_SOCKET_TCP = 1, SOLARIS_SOCKET_UDP = 2 };

/* Nonblocking synchronous socket preparation, called before TCP connect,
 * the first UDP send, or TCP listener bind. Rejection prevents network
 * traffic. async_policy below is an optional second stage for outbound I/O. */
typedef solaris_status_t (*solaris_socket_prepare_fn)(void *context, uintptr_t handle,
                                                     uint32_t family, uint32_t kind);

typedef struct solaris_dialer_options {
    solaris_address_t local_bind; /* family 0 means automatic ephemeral binding */
    solaris_socket_prepare_fn prepare_socket;
    /* Optional second asynchronous protect/bind stage; both stages must pass. */
    solaris_socket_policy_t async_policy;
    void *policy_context;
    size_t pending_byte_limit;
    size_t pending_request_limit;
    size_t read_chunk_size;
    /* Nonzero: interface index a TCP listener's socket is bound to before
     * listen (Apple IP_BOUND_IF / IPV6_BOUND_IF; accepted sockets inherit it).
     * Other platforms reject it with ENOTSUP. Outbound protection stays with
     * prepare_socket. */
    uint32_t bound_interface;
    uint64_t open_timeout_ms;
    solaris_traffic_counter_t *traffic;
    solaris_dns_lookup_t lookup;
    solaris_dns_lookup_view_t lookup_view;
    /* Strict domain targets require lookup; numeric bootstrap needs no DNS.
     * Lookup context, like policy_context, outlives all dependent channels. */
    int require_lookup;
    /* Optional host network family restriction: bit 0 IPv4, bit 1 IPv6.
     * A present view with mask zero is disconnected, never an automatic mode. */
    uint32_t network_view_present, allowed_families;
    /* Optional same-owner outbound-open drain barrier. Retained after scope
     * creation, including rejected opens with asynchronous native cleanup.
     * Accepted listener streams do not inherit this outbound-only parent. */
    solaris_scope_t *parent_scope;
} solaris_dialer_options_t;

/* Options are copied. policy_context remains borrowed until every channel
 * opened with these options has delivered its close callback. Preparation may
 * run concurrently on different workers; the policy context must support it.
 * async_policy's paired hooks retain its context for the complete outbound
 * channel lifetime, including retries and rejected-open cleanup. Without the
 * pair, that context is borrowed for the same lifetime. Each preparation also
 * owns its independent context reference until the host ACK has drained. */
/* traffic is borrowed by factories/options and retained by each physical
 * channel. The host keeps its reference while instances can create sockets. */

void solaris_dialer_options_init(solaris_dialer_options_t *options);
solaris_status_t solaris_dialer_options_normalize(const solaris_dialer_options_t *input,
                                                  solaris_dialer_options_t *output);
/* Resolve a domain the way a physical TCP dial does: through the options'
 * DNS lookup (its role, revisions and policy) when present, otherwise the
 * system resolver. Strict options without a lookup return ENOTSUP. Cancel
 * with solaris_dialer_lookup_cancel on the same owner and options; the
 * callback still runs exactly once. */
solaris_status_t solaris_dialer_lookup_start(const solaris_dialer_options_t *options, solaris_executor_t *owner,
    const solaris_address_t *target, uint64_t deadline_ns, solaris_resolve_fn callback, void *user, void **request);
void solaris_dialer_lookup_cancel(const solaris_dialer_options_t *options, void *request);
solaris_status_t solaris_dialer_open_stream(solaris_executor_t *executor,
                                            const solaris_dialer_options_t *options,
                                            const solaris_address_t *destination,
                                            const solaris_stream_callbacks_t *callbacks,
                                            void *context, solaris_stream_t **out);
/* Owner-only query on a connected physical TCP stream. Wrappers need not
 * expose (or even have) a physical peer. */
solaris_status_t solaris_tcp_peer_address(solaris_stream_t *stream, solaris_address_t *out);
/* UDP is unconnected and supports many numeric destinations of this family.
 * Domain-to-endpoint mapping belongs to the resolver/association layer. */
solaris_status_t solaris_dialer_open_datagram(solaris_executor_t *executor,
                                              const solaris_dialer_options_t *options,
                                              uint32_t family,
                                              const solaris_datagram_callbacks_t *callbacks,
                                              void *context, solaris_datagram_t **out);

/* Owner-only paired listener setup. Successful return means bind and receive
 * are ready. No on_open callback. Accepted on_close and rejected native cleanup
 * are both fenced by parent. Replies use the normal bounded datagram API. */
solaris_status_t solaris_udp_listener_open_scoped(solaris_scope_t *parent, const solaris_address_t *local,
    const solaris_datagram_callbacks_t *callbacks, void *context, solaris_datagram_t **out);

#endif
