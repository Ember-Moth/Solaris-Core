#ifndef SOLARIS_DNS_TRANSPORT_H
#define SOLARIS_DNS_TRANSPORT_H
#include "contracts/dns/lookup.h"
#include "contracts/dns/wire.h"
#include "transport/tls/tls.h"

/* A DNS upstream transport module, registered like outbound modules through
 * modules/builtin.json ("dns_transport") and trimmed with its own option. The
 * resolver service and the configuration compiler use only this descriptor:
 * no code outside a module branches on its scheme.
 *
 * flags declare what an upstream URI of this scheme may carry; the common
 * URI parser enforces them. A client is the module's connection holder for
 * one pool key (peer, identity, path, trust object, egress, resolver/network/
 * selection revisions); the service creates one per key and never shares it. */
enum {
    SOLARIS_DNS_CARRIER = 1u << 0,  /* runs over a stream: accepts an egress carrier */
    SOLARIS_DNS_IDENTITY = 1u << 1, /* TLS: server-name and the shared host trust */
    SOLARIS_DNS_HTTP = 1u << 2      /* request path and method */
};
enum { SOLARIS_DNS_HTTPS_POST = 0, SOLARIS_DNS_HTTPS_GET = 1 };
typedef struct solaris_dns_transport_options {
    solaris_address_t peer;         /* numeric, never an OS lookup */
    solaris_tls_context_t *trust;   /* IDENTITY only; retained by the client */
    const char *identity, *path;    /* IDENTITY / HTTP only; copied */
    solaris_dns_lookup_view_t view; /* resolver/network/selection revisions of the key */
    uint64_t egress_id;
    solaris_dialer_options_t dialer;
    solaris_stream_factory_t carrier; /* CARRIER only; context borrowed until on_close */
    solaris_scope_t *parent_scope;    /* same-owner fence, including rejected create */
    void (*on_close)(void *context);
    void *context;
} solaris_dns_transport_options_t;
typedef struct solaris_dns_transport_query {
    uint32_t method;                /* HTTP only */
    uint64_t deadline_ns;           /* absolute owner-clock deadline */
    solaris_dns_lookup_view_t view; /* revisions equal the client's; role/config per query */
    solaris_scope_t *parent_scope;  /* retained until done returns */
} solaris_dns_transport_query_t;
/* response is borrowed until return (retain to keep). */
typedef void (*solaris_dns_transport_done_fn)(void *context, solaris_status_t status,
    const solaris_dns_wire_t *response);
typedef struct solaris_dns_upstream solaris_dns_upstream_t;
typedef struct solaris_dns_transport_module {
    const char *scheme; /* URI scheme without "://" */
    uint16_t default_port;
    uint32_t flags;
    /* Optional, pure: scheme-specific defaults/validation after the common
     * URI parse (for example the DoH path). Returns a status and message. */
    solaris_status_t (*compile)(solaris_dns_upstream_t *upstream, const char **message);
    /* Owner-only, no I/O. on_close follows full cleanup; rejection has none. */
    solaris_status_t (*create)(solaris_executor_t *owner, const solaris_dns_transport_options_t *options,
        void **client);
    /* Accepted queries complete exactly once, deferred, on the owner. The
     * request handle expires when done returns; cancel ends only that query. */
    solaris_status_t (*query)(void *client, const solaris_dns_wire_t *query, const solaris_dns_transport_query_t *options,
        solaris_dns_transport_done_fn done, void *context, void **request);
    solaris_status_t (*cancel)(void *request);
    /* Completes every accepted query once (reason is terminal), then on_close. */
    solaris_status_t (*close)(void *client, solaris_status_t reason);
} solaris_dns_transport_module_t;

/* Generated registry of the transports enabled in this build; NULL if absent. */
const solaris_dns_transport_module_t *solaris_dns_transport_find(const char *scheme, size_t length);
#endif
