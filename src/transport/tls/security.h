#ifndef SOLARIS_TLS_SECURITY_H
#define SOLARIS_TLS_SECURITY_H

#include "contracts/module/config.h"
#include "transport/tls/tls.h"

/* Exactly one TLS security profile may replace the ordinary CA/identity
 * verifier. The registered field list is its schema; compile runs offline,
 * publishing immutable parameters for the owner-side TLS auth hooks. */
typedef struct solaris_tls_security_module {
    const char *const *fields;
    size_t field_count;
    solaris_status_t (*compile)(const solaris_config_view_t *view, const solaris_config_sink_t *sink,
        solaris_budget_t *budget, solaris_buffer_t **out);
    solaris_tls_auth_t auth;
} solaris_tls_security_module_t;

const solaris_tls_security_module_t *solaris_tls_security_find(const char *field);

#endif
