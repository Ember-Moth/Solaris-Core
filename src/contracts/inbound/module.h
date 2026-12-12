#ifndef SOLARIS_INBOUND_MODULE_H
#define SOLARIS_INBOUND_MODULE_H

#include "contracts/dns/service.h"
#include "contracts/inbound/admission.h"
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

/* Optional physical socket backend; its static address is part of slot
 * compatibility. A custom packet receiver provides the per-packet local
 * endpoint and the module owns replies. Successful open promises one closed
 * notification; failure promises none. The parent fences all native cleanup.
 * The requested and bound address arguments may alias. */
typedef void (*solaris_inbound_packet_fn)(void *context, const solaris_address_t *peer,
    const solaris_address_t *local, const solaris_buffer_t *packet);
typedef struct solaris_inbound_packet_listener {
    void *state;
    void (*close)(void *state);
} solaris_inbound_packet_listener_t;
typedef struct solaris_inbound_socket_profile {
    solaris_status_t (*prepare_tcp)(void *context, uintptr_t handle, uint32_t family, uint32_t kind);
    solaris_status_t (*open_packet)(solaris_scope_t *parent, const solaris_address_t *local,
        solaris_inbound_packet_fn packet, void (*closed)(void *context), void *context,
        solaris_inbound_packet_listener_t *out, solaris_address_t *bound);
} solaris_inbound_socket_profile_t;

typedef struct solaris_inbound_config_info {
    const solaris_inbound_auth_t *auth;
    const struct solaris_sniff_config *sniff; /* Optional and image-owned. */
    int udp_relay; /* May admit routed UDP associations, independent of listening sockets. */
    /* Optional structural equality for a module-owned packet source. */
    int (*source_equal)(const void *a, const void *b);
    const solaris_inbound_socket_profile_t *socket_profile;
    unsigned transports; /* Nonzero overrides the descriptor's default. */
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
    /* Only for a module-owned packet source. The attachment stays alive until
     * instance drain. Active runs on owner and is false before publication. */
    const solaris_config_packet_source_t *attachment;
    solaris_executor_t *const *workers; /* Array borrowed during create; workers outlive the instance. */
    size_t worker_count;
    uint64_t source_generation;
    int (*active)(void *context);
    solaris_status_t (*capture)(void *context, solaris_inbound_admission_t *out);
    /* Optional, module-owned packet source only: called on the owner when the
     * instance has finished closing, with the status that closed it. */
    void (*closed)(void *context, solaris_status_t status);
} solaris_inbound_services_t;

typedef struct solaris_inbound_sender {
    void *context;
    solaris_status_t (*send)(void *context, const solaris_address_t *local, const solaris_address_t *peer,
                             const solaris_slice_t *data, solaris_io_done_fn done, void *user);
    solaris_address_t local; /* Client-visible source; custom receivers set this and leave send NULL. */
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
    solaris_status_t (*input)(void *state, const uint8_t *packet, size_t length);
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
    int address; /* Whether the record requires numeric address and port positionals. */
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
