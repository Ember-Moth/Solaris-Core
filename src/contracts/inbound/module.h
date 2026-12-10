#ifndef SOLARIS_INBOUND_MODULE_H
#define SOLARIS_INBOUND_MODULE_H

#include "contracts/dns/service.h"
#include "contracts/module/config.h"
#include "contracts/policy/route.h"

/* Core-owned sockets: TCP, UDP, or a paired TCP/UDP endpoint. Zero reserves
 * the case where the module owns its packet source (e.g. a host TUN device). */
enum {
    SOLARIS_INBOUND_STREAM = 1u,
    SOLARIS_INBOUND_DATAGRAM = 2u,
    SOLARIS_INBOUND_PAIRED = SOLARIS_INBOUND_STREAM | SOLARIS_INBOUND_DATAGRAM
};
enum { SOLARIS_INBOUND_TCP = 6, SOLARIS_INBOUND_UDP = 17 };
typedef struct solaris_inbound_request {
    uint32_t protocol, network;
    uint64_t inbound_id, connection_id;
    solaris_address_t source, destination;
    /* Authenticated user name, borrowed to callback return; never password. */
    const uint8_t *username;
    size_t username_length;
} solaris_inbound_request_t;

typedef struct solaris_inbound_user { const char *username, *password; } solaris_inbound_user_t;
typedef struct solaris_inbound_auth {
    const char *name;
    const solaris_inbound_user_t *users;
    size_t count;
} solaris_inbound_auth_t;

/* Read-only image-owned references; modules never see parser or image internals.
 * DNS client upstreams are provided only when the resolver is enabled. */
typedef struct solaris_inbound_compile_context {
    solaris_address_t listen;
    const solaris_inbound_auth_t *profiles, *default_auth;
    size_t profile_count;
    const solaris_dns_upstream_t *client_upstreams;
    size_t client_upstream_count;
} solaris_inbound_compile_context_t;

typedef struct solaris_inbound_config_info {
    const solaris_inbound_auth_t *auth;
    int udp_relay; /* May admit routed UDP associations, independent of listening sockets. */
} solaris_inbound_config_info_t;

typedef struct solaris_tracker solaris_tracker_t;
typedef struct solaris_traffic_counter solaris_traffic_counter_t;
typedef struct solaris_inbound_services {
    solaris_executor_t *owner;
    solaris_scope_t *scope;
    solaris_address_t bound;
    uint64_t id;
    solaris_tracker_t *tracker;
    solaris_traffic_counter_t *traffic;
    void *context; /* Authentication context. Routing takes the current admission's context. */
    solaris_status_t (*authenticate)(void *context, const uint8_t *username, size_t username_length,
                                     const uint8_t *password, size_t password_length);
    solaris_status_t (*route)(void *context, solaris_executor_t *owner, const solaris_inbound_request_t *request,
                              solaris_route_options_t *out);
    solaris_dns_binding_t *dns_binding;
    const solaris_dns_lookup_view_t *dns_view;
} solaris_inbound_services_t;

/* Keep the capture for async work by retaining it. A datagram admission also
 * pins the physical reply endpoint; send is valid while that lease is held. */
typedef struct solaris_inbound_admission {
    void *context;
    void (*retain)(void *context);
    void (*release)(void *context);
    uint64_t config_revision, selection_revision;
} solaris_inbound_admission_t;
typedef struct solaris_inbound_sender {
    void *context;
    solaris_status_t (*send)(void *context, const solaris_address_t *peer, const solaris_slice_t *data,
                             solaris_io_done_fn done, void *user);
} solaris_inbound_sender_t;

/* Owner-only. On accept success the module owns the stream and supplies its
 * callbacks; on rejection it retains nothing. Packet data is borrowed. */
typedef struct solaris_inbound_ops {
    solaris_status_t (*accept)(void *state, const solaris_address_t *peer, const solaris_address_t *local,
                               solaris_stream_t *stream, solaris_stream_callbacks_t *callbacks, void **stream_context,
                               const solaris_inbound_admission_t *admission);
    solaris_status_t (*packet)(void *state, const solaris_inbound_sender_t *sender, const solaris_address_t *peer,
                               const solaris_buffer_t *packet, const solaris_inbound_admission_t *admission);
    void (*retire)(void *state);
    void (*close)(void *state);
} solaris_inbound_ops_t;

/* Owned by the listener binding, at a stable address. Its state is owner-only.
 * The module clears state on final drain, including after retirement. */
typedef struct solaris_inbound_instance {
    const solaris_inbound_ops_t *ops;
    void *state;
} solaris_inbound_instance_t;

typedef struct solaris_inbound_module {
    const char *name;
    unsigned transports;
    solaris_status_t (*compile)(const solaris_config_view_t *view, const solaris_inbound_compile_context_t *context,
                                 solaris_budget_t *budget, void **config, solaris_inbound_config_info_t *info,
                                 const solaris_config_sink_t *diag);
    void (*free_config)(void *config); /* Also accepts NULL after a failed compile. */
    /* No admission before publication. Scope fences both failed construction
     * and final drain; services are borrowed only during this call. */
    solaris_status_t (*create)(const void *config, const solaris_inbound_services_t *services,
                                solaris_inbound_instance_t *instance, solaris_error_t *error);
} solaris_inbound_module_t;

const solaris_inbound_module_t *solaris_inbound_module_find(const char *name);
#endif
