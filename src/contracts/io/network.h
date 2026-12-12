#ifndef SOLARIS_PROXY_NETWORK_H
#define SOLARIS_PROXY_NETWORK_H

#include "contracts/module/module.h"

struct solaris_proxy_transport;

/* A proxy network replaces an outbound's secured byte stream with another
 * stream carrier (e.g. XHTTP over HTTP/2). name is the record's `network`
 * value; fields is its complete schema, validated together with the outbound's
 * own fields. compile runs offline; tls/reality describe the record's secured
 * carrier. Outbounds opt in by accepting the `network` field. */
typedef struct solaris_proxy_network_module {
    const char *name;
    const char *const *fields;
    size_t field_count;
    solaris_status_t (*compile)(const solaris_config_view_t *view, const solaris_config_sink_t *sink,
        int tls, int reality, solaris_budget_t *budget, void **out);
    void (*free_config)(void *config);
    /* Owner-only, once per outbound instance. secure opens the TLS/REALITY
     * stream to the server; create copies and retains what it keeps. The
     * returned state holds one reference. */
    solaris_status_t (*create)(const void *config, const solaris_module_services_t *services,
        const struct solaris_proxy_transport *secure, void **state);
    /* Owner-only. Returns one byte stream with the ordinary channel contract. */
    solaris_status_t (*open)(void *state, const solaris_dialer_options_t *options,
        const solaris_stream_callbacks_t *callbacks, void *context, solaris_stream_t **out);
    void (*retain)(void *state);
    /* Stops new opens and closes idle resources; live streams drain. */
    void (*retire)(void *state);
    void (*release)(void *state);
    /* Optional, owner-only memory-pressure hook, as solaris_outbound_ops_t.trim. */
    size_t (*trim)(void *state, uint32_t level);
} solaris_proxy_network_module_t;

const solaris_proxy_network_module_t *solaris_proxy_network_find(const char *name);

#endif
