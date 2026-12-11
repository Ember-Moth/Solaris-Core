#ifndef SOLARIS_PROXY_CONFIG_H
#define SOLARIS_PROXY_CONFIG_H

#include "contracts/module/module.h"
#include "transport/tls/security.h"

/* Fields every remote proxy record carries; TLS-capable protocols add
 * SOLARIS_PROXY_TLS_FIELDS (optional TLS) or only "tls-server-name" (always TLS). */
#define SOLARIS_PROXY_CONFIG_FIELDS "server", "port"
#define SOLARIS_PROXY_TLS_FIELDS "tls", "tls-server-name"

typedef enum solaris_proxy_tls_mode {
    SOLARIS_PROXY_TLS_NONE, SOLARIS_PROXY_TLS_OPTIONAL, SOLARIS_PROXY_TLS_ALWAYS
} solaris_proxy_tls_mode_t;

/* Compiled endpoint, TLS identity and optional security parameters. Ordinary
 * TLS gets its shared CA trust from services->trust, not from a node field. */
typedef struct solaris_proxy_config {
    solaris_address_t server;
    int tls;
    uint16_t tls_minimum_version;
    char identity[256];
    const solaris_tls_security_module_t *security;
    solaris_buffer_t *auth_config;
} solaris_proxy_config_t;

typedef struct solaris_proxy_transport {
    solaris_address_t server;
    solaris_dialer_options_t dialer;
    solaris_stream_factory_t carrier;
    solaris_tls_context_t *tls;
    const solaris_tls_security_module_t *security;
    const solaris_buffer_t *auth_config;
    uint16_t tls_minimum_version;
    char identity[256];
} solaris_proxy_transport_t;

/* Reads server, port and (per mode) tls and tls-server-name. Reports every
 * problem to the sink; the caller already rejected unknown fields. */
solaris_status_t solaris_proxy_config_compile(const solaris_config_view_t *view,
    const solaris_config_sink_t *sink, solaris_proxy_tls_mode_t mode, solaris_proxy_config_t *config);
/* TLS-capable outbounds validate the union of protocol and security fields,
 * then compile their own fields and the shared endpoint/security profile.
 * Report all diagnostics even when field validation already failed. */
solaris_status_t solaris_proxy_tls_config_check_fields(const solaris_config_view_t *view,
    const char *const *fields, size_t count, solaris_budget_t *budget, const solaris_config_sink_t *sink,
    const solaris_tls_security_module_t **security);
solaris_status_t solaris_proxy_tls_config_compile(const solaris_config_view_t *view,
    const solaris_config_sink_t *sink, solaris_proxy_tls_mode_t mode, const solaris_tls_security_module_t *security,
    solaris_budget_t *budget, solaris_proxy_config_t *config);
uint32_t solaris_proxy_config_requirements(const solaris_proxy_config_t *config);
void solaris_proxy_config_clear(solaris_proxy_config_t *config);
/* Normalizes services->dialer and retains trust or the compiled security profile. */
solaris_status_t solaris_proxy_transport_init(const solaris_proxy_config_t *config,
    const solaris_module_services_t *services, solaris_proxy_transport_t *transport);
/* Retain TLS/security references when shallow copying a live transport;
 * the dialer options' references are still managed by the caller. */
void solaris_proxy_transport_retain(const solaris_proxy_transport_t *transport);
void solaris_proxy_transport_clear(solaris_proxy_transport_t *transport);
solaris_status_t solaris_proxy_transport_open(void *context, solaris_executor_t *owner,
    const solaris_dialer_options_t *options, const solaris_address_t *peer,
    const solaris_stream_callbacks_t *callbacks, void *callback_context, solaris_stream_t **out);

#endif
