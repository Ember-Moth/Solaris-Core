#include "adapters/outbound/naive/internal.h"
#include "transport/datagram/uot.h"
#include <openssl/crypto.h>
#include <string.h>

enum { NAIVE_CAPS = SOLARIS_OUTBOUND_STREAM | SOLARIS_OUTBOUND_STREAM_DOMAIN |
    SOLARIS_OUTBOUND_DATAGRAM | SOLARIS_OUTBOUND_DATAGRAM_DOMAIN | SOLARIS_OUTBOUND_DATAGRAM_MULTI };

typedef struct naive_config {
    solaris_proxy_config_t proxy;
    char auth[SOLARIS_NAIVE_AUTH_CAPACITY];
} naive_config_t;
typedef struct naive_outbound {
    solaris_outbound_t outbound;
    solaris_scope_t *scope;
    solaris_proxy_transport_t transport;
    solaris_naive_parameters_t parameters;
    solaris_session_pool_t *pool;
    int retired;
} naive_outbound_t;

typedef struct connect_open {
    solaris_session_pool_t *pool;
    solaris_naive_padding_state_t *negotiated;
} connect_open_t;

static solaris_status_t open_connect(void *state, solaris_executor_t *owner, const solaris_dialer_options_t *options,
    const solaris_address_t *peer, const solaris_stream_callbacks_t *callbacks, void *context, solaris_stream_t **out)
{
    (void)owner;
    connect_open_t *open = state;
    return solaris_session_pool_open_native(open->pool, options, peer, open->negotiated, callbacks, context, out);
}

static solaris_status_t open_padded(void *state, solaris_executor_t *owner, const solaris_dialer_options_t *options,
    const solaris_address_t *peer, int uot, const solaris_stream_callbacks_t *callbacks, void *context, solaris_stream_t **out)
{
    naive_outbound_t *n = state;
    if (n->retired) return SOLARIS_ECLOSED;
    connect_open_t open = {.pool = n->pool};
    solaris_stream_factory_t factory = {.context = &open, .open = open_connect};
    solaris_naive_padding_parameters_t padding = {n->parameters.crypto, &open.negotiated, uot};
    return solaris_filter_open(owner, &factory, options, peer, &solaris_naive_padding_codec, &padding,
        callbacks, context, out);
}
static uint32_t capabilities(void *state) { return ((naive_outbound_t *)state)->retired ? 0u : NAIVE_CAPS; }
static solaris_status_t open_stream(void *state, const solaris_address_t *peer,
    const solaris_stream_callbacks_t *callbacks, void *context, solaris_stream_t **out)
{
    naive_outbound_t *n = state;
    return open_padded(n, n->outbound.owner, &n->transport.dialer, peer, 0, callbacks, context, out);
}
static solaris_status_t open_uot(void *state, solaris_executor_t *owner, const solaris_dialer_options_t *options,
    const solaris_address_t *peer, const solaris_stream_callbacks_t *callbacks, void *context, solaris_stream_t **out)
{ return open_padded(state, owner, options, peer, 1, callbacks, context, out); }
static solaris_status_t open_datagram(void *state, uint32_t family, const solaris_datagram_callbacks_t *callbacks,
    void *context, solaris_datagram_t **out)
{
    naive_outbound_t *n = state;
    if (n->retired) return SOLARIS_ECLOSED;
    if (family != SOLARIS_ADDRESS_IPV4 && family != SOLARIS_ADDRESS_IPV6 && family != SOLARIS_ADDRESS_DOMAIN) return SOLARIS_EINVAL;
    solaris_stream_factory_t factory = {.context = n, .open = open_uot};
    return solaris_uot_open(n->outbound.owner, &factory, &n->transport.dialer, callbacks, context, out);
}
static void retire(void *state)
{
    naive_outbound_t *n = state; n->retired = 1;
    if (n->pool != NULL) solaris_session_pool_retire(n->pool);
}
static size_t trim(void *state, uint32_t level)
{
    naive_outbound_t *n = state;
    return level == SOLARIS_MEMORY_CRITICAL ? solaris_session_pool_close_idle(n->pool) : 0u;
}
static const solaris_outbound_ops_t operations = {capabilities, open_stream, open_datagram, retire, trim};

static int valid_credential(const char *text, int username)
{
    for (const unsigned char *p = (const unsigned char *)text; *p != '\0'; ++p)
        if (*p < 0x20u || *p == 0x7fu || (username && *p == ':')) return 0;
    return 1;
}
static solaris_status_t compile(const solaris_config_view_t *view, const solaris_config_sink_t *sink,
    solaris_budget_t *budget, void **out)
{
    static const char *const fields[] = {SOLARIS_PROXY_CONFIG_FIELDS, "tls-server-name", "username", "password"};
    naive_config_t *config = solaris_memory_allocate(budget, sizeof(*config));
    if (config == NULL) return SOLARIS_ENOMEM;
    memset(config, 0, sizeof(*config)); *out = config;
    solaris_proxy_profile_t profile;
    solaris_status_t rc = solaris_proxy_tls_config_check_fields(view, fields, sizeof(fields) / sizeof(fields[0]), budget, sink, &profile);
    const solaris_config_view_t *user_field = solaris_config_get(view, "username"), *pass_field = solaris_config_get(view, "password");
    char user[SOLARIS_NAIVE_CREDENTIAL_MAX + 1], pass[SOLARIS_NAIVE_CREDENTIAL_MAX + 1];
    rc = solaris_config_first(rc, solaris_config_string(view, "username", pass_field != NULL ? SOLARIS_CONFIG_REQUIRED : 0u,
        user, sizeof(user), sink));
    rc = solaris_config_first(rc, solaris_config_string(view, "password", user_field != NULL ? SOLARIS_CONFIG_REQUIRED : 0u,
        pass, sizeof(pass), sink));
    if (!valid_credential(user, 1)) rc = solaris_config_first(rc, solaris_config_fail(sink, user_field, "username", SOLARIS_EINVAL,
        "username cannot contain a colon or control byte"));
    if (!valid_credential(pass, 0)) rc = solaris_config_first(rc, solaris_config_fail(sink, pass_field, "password", SOLARIS_EINVAL,
        "password cannot contain a control byte"));
    if (rc == SOLARIS_OK && user_field != NULL) solaris_naive_basic_auth(user, pass, config->auth);
    OPENSSL_cleanse(user, sizeof(user)); OPENSSL_cleanse(pass, sizeof(pass));
    return solaris_config_first(rc, solaris_proxy_tls_config_compile(view, sink, SOLARIS_PROXY_TLS_ALWAYS, &profile, budget, &config->proxy));
}
static uint32_t requirements(const void *config)
{ return solaris_proxy_config_requirements(&((const naive_config_t *)config)->proxy); }
static void free_config(void *state)
{
    naive_config_t *config = state; if (config == NULL) return;
    solaris_proxy_config_clear(&config->proxy);
    OPENSSL_cleanse(config->auth, sizeof(config->auth)); solaris_memory_free(config);
}
static void pool_closed(void *context)
{ naive_outbound_t *n = context; n->pool = NULL; solaris_scope_release(n->scope); }
static solaris_status_t create(const void *compiled, const solaris_module_services_t *services,
    void **state, solaris_outbound_t **out, solaris_error_t *error)
{
    (void)error;
    const naive_config_t *config = compiled;
    naive_outbound_t *n = solaris_memory_allocate(solaris_executor_budget(services->owner), sizeof(*n));
    if (n == NULL) return SOLARIS_ENOMEM;
    memset(n, 0, sizeof(*n)); *state = n; n->scope = services->scope;
    solaris_status_t rc = solaris_proxy_transport_init(&config->proxy, services, &n->transport);
    if (rc != SOLARIS_OK) return rc;
    n->parameters.transport = &n->transport; n->parameters.crypto = services->crypto;
    memcpy(n->parameters.auth, config->auth, sizeof(n->parameters.auth));
    solaris_session_pool_options_t options = {
        .dialer = n->transport.dialer, .native = &solaris_naive_session_ops, .parameters = &n->parameters,
        .session_limit = 4u, .streams_per_session = 100u, .idle_timeout_ms = 30000u,
        .on_close = pool_closed, .context = n
    };
    rc = solaris_session_pool_create(services->owner, &options, &n->pool);
    if (rc != SOLARIS_OK) return rc;
    solaris_scope_retain(n->scope);
    n->outbound = (solaris_outbound_t){&operations, n, services->owner}; *out = &n->outbound;
    return SOLARIS_OK;
}
static void destroy(void *state)
{
    naive_outbound_t *n = state; solaris_proxy_transport_clear(&n->transport);
    OPENSSL_cleanse(n->parameters.auth, sizeof(n->parameters.auth)); solaris_memory_free(n);
}
const solaris_outbound_module_t solaris_naive_module = {
    .name = "naive", .address = 1, .udp_default = 0, .capabilities = NAIVE_CAPS,
    .compile = compile, .requirements = requirements, .free_config = free_config,
    .create = create, .retire = retire, .destroy = destroy
};
