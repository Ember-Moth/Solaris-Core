#ifndef SOLARIS_PROXY_CONFIG_H
#define SOLARIS_PROXY_CONFIG_H

#include "contracts/module/module.h"
#include "transport/tls/tls.h"

/* Fields every remote proxy record carries; TLS-capable protocols add
 * SOLARIS_PROXY_TLS_FIELDS (optional TLS) or only "tls-server-name" (always TLS). */
#define SOLARIS_PROXY_CONFIG_FIELDS "server", "port"
#define SOLARIS_PROXY_TLS_FIELDS "tls", "tls-server-name"

typedef enum solaris_proxy_tls_mode {
    SOLARIS_PROXY_TLS_NONE, SOLARIS_PROXY_TLS_OPTIONAL, SOLARIS_PROXY_TLS_ALWAYS
} solaris_proxy_tls_mode_t;

/* Compiled endpoint and TLS intent. Holds no trust material: the certificate
 * identity is recorded here, the shared trust arrives through services->trust. */
typedef struct solaris_proxy_config {
    solaris_address_t server;
    int tls;
    uint16_t tls_minimum_version;
    char identity[256];
} solaris_proxy_config_t;

typedef struct solaris_proxy_transport {
    solaris_address_t server;
    solaris_dialer_options_t dialer;
    solaris_stream_factory_t carrier;
    solaris_tls_context_t *tls;
    uint16_t tls_minimum_version;
    char identity[256];
} solaris_proxy_transport_t;

/* Reads server, port and (per mode) tls and tls-server-name. Reports every
 * problem to the sink; the caller already rejected unknown fields. */
solaris_status_t solaris_proxy_config_compile(const solaris_config_view_t *view,
    const solaris_config_sink_t *sink, solaris_proxy_tls_mode_t mode, solaris_proxy_config_t *config);
/* Normalizes services->dialer and retains services->trust when TLS is on;
 * EINVAL when TLS is on but the host supplied no trust. */
solaris_status_t solaris_proxy_transport_init(const solaris_proxy_config_t *config,
    const solaris_module_services_t *services, solaris_proxy_transport_t *transport);
void solaris_proxy_transport_clear(solaris_proxy_transport_t *transport);
solaris_status_t solaris_proxy_transport_open(void *context, solaris_executor_t *owner,
    const solaris_dialer_options_t *options, const solaris_address_t *peer,
    const solaris_stream_callbacks_t *callbacks, void *callback_context, solaris_stream_t **out);

#endif
