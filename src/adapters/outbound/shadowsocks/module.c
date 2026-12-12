#include "adapters/outbound/shadowsocks/internal.h"
#include "config/outbound/proxy.h"
#include "codec/address/socks.h"
#include "contracts/io/plugin.h"
#include "transport/datagram/uot.h"
#include <openssl/crypto.h>
#include <string.h>

enum { SS_CAPS = SOLARIS_OUTBOUND_STREAM | SOLARIS_OUTBOUND_STREAM_DOMAIN | SOLARIS_OUTBOUND_HALF_CLOSE |
    SOLARIS_OUTBOUND_DATAGRAM | SOLARIS_OUTBOUND_DATAGRAM_DOMAIN | SOLARIS_OUTBOUND_DATAGRAM_MULTI };
typedef struct ss_config {
    solaris_proxy_config_t proxy; solaris_ss_key_t key; int uot;
    solaris_stream_plugin_config_t plugin;
} ss_config_t;
typedef struct ss_outbound {
    solaris_outbound_t outbound;
    solaris_proxy_transport_t transport;
    solaris_ss_parameters_t parameters;
    solaris_stream_plugin_config_t plugin;
    solaris_tls_context_t *trust;
    solaris_datagram_factory_t datagram;
    int retired, uot;
} ss_outbound_t;
static uint32_t capabilities(void *state) { return ((ss_outbound_t *)state)->retired ? 0u : SS_CAPS; }
static solaris_status_t open_transport(void *state, solaris_executor_t *owner,
    const solaris_dialer_options_t *options, const solaris_address_t *peer,
    const solaris_stream_callbacks_t *callbacks, void *context, solaris_stream_t **out)
{
    ss_outbound_t *ss = state;
    if (ss->plugin.module)
        return ss->plugin.module->open(ss->plugin.payload, ss->trust, &ss->transport.carrier,
            owner, options, peer, callbacks, context, out);
    return solaris_carrier_open(&ss->transport.carrier, owner, options, peer, callbacks, context, out);
}
static solaris_status_t open_carrier(void *state, solaris_executor_t *owner,
    const solaris_dialer_options_t *options, const solaris_address_t *destination,
    const solaris_stream_callbacks_t *callbacks, void *context, solaris_stream_t **out)
{
    ss_outbound_t *ss = state;
    solaris_ss_parameters_t parameters = ss->parameters; parameters.destination = *destination;
    solaris_stream_factory_t carrier = {.context = ss, .open = open_transport};
    return solaris_filter_open(owner, &carrier, options, &ss->transport.server,
        &solaris_ss_stream_codec, &parameters, callbacks, context, out);
}
static solaris_status_t open_stream(void *state, const solaris_address_t *destination,
    const solaris_stream_callbacks_t *callbacks, void *context, solaris_stream_t **out)
{
    ss_outbound_t *ss = state;
    if (ss->retired) return SOLARIS_ECLOSED;
    uint8_t address[260]; size_t length;
    solaris_status_t rc = solaris_socks_address_write(destination, address, sizeof(address), &length);
    if (rc != SOLARIS_OK) return rc;
    return open_carrier(ss, ss->outbound.owner, &ss->transport.dialer, destination, callbacks, context, out);
}
static solaris_status_t open_datagram(void *state, uint32_t family,
    const solaris_datagram_callbacks_t *callbacks, void *context, solaris_datagram_t **out)
{
    ss_outbound_t *ss = state;
    if (ss->retired) return SOLARIS_ECLOSED;
    if (family != SOLARIS_ADDRESS_IPV4 && family != SOLARIS_ADDRESS_IPV6 && family != SOLARIS_ADDRESS_DOMAIN) return SOLARIS_EINVAL;
    if (ss->uot) {
        solaris_stream_factory_t carrier = {.context = ss, .open = open_carrier};
        return solaris_uot_open(ss->outbound.owner, &carrier, &ss->transport.dialer, callbacks, context, out);
    }
    return solaris_ss_udp_open(ss->outbound.owner, &ss->datagram, &ss->transport.dialer, &ss->transport.server,
        &ss->parameters, callbacks, context, out);
}
static void retire(void *state) { ((ss_outbound_t *)state)->retired = 1; }
static const solaris_outbound_ops_t ops = {capabilities, open_stream, open_datagram, retire, NULL};
static solaris_status_t compile(const solaris_config_view_t *view, const solaris_config_sink_t *sink,
                                solaris_budget_t *budget, void **out)
{
    static const char *const fields[] = {SOLARIS_PROXY_CONFIG_FIELDS, "encrypt-method", "password",
                                         "udp-over-tcp", "udp-over-tcp-version"};
    ss_config_t *config = solaris_memory_allocate(budget, sizeof(*config));
    if (config == NULL) return SOLARIS_ENOMEM;
    memset(config, 0, sizeof(*config)); *out = config;
    solaris_status_t rc = solaris_stream_plugin_compile(view, fields, sizeof(fields) / sizeof(fields[0]),
        budget, &config->plugin, sink);
    char cipher[64], password[1025]; uint64_t version = 0u;
    rc = solaris_config_first(rc, solaris_config_string(view, "encrypt-method", SOLARIS_CONFIG_REQUIRED, cipher, sizeof(cipher), sink));
    rc = solaris_config_first(rc, solaris_config_string(view, "password", SOLARIS_CONFIG_REQUIRED, password, sizeof(password), sink));
    rc = solaris_config_first(rc, solaris_config_bool(view, "udp-over-tcp", 0, &config->uot, sink));
    rc = solaris_config_first(rc, solaris_config_uint(view, "udp-over-tcp-version", 0u, 0u, 2u, &version, sink));
    if (rc == SOLARIS_OK && config->uot && version != 2u)
        rc = solaris_config_fail(sink, solaris_config_get(view, "udp-over-tcp"), "udp-over-tcp-version", SOLARIS_ENOTSUP,
                                 "UoT requires explicit udp-over-tcp-version=2; legacy is unsupported");
    if (rc == SOLARIS_OK) {
        solaris_status_t key = solaris_ss_key_parse(cipher, password, &config->key);
        if (key == SOLARIS_ENOTSUP)
            rc = solaris_config_fail(sink, solaris_config_get(view, "encrypt-method"), "encrypt-method", SOLARIS_EINVAL,
                                     "unsupported Shadowsocks cipher");
        else if (key != SOLARIS_OK)
            rc = solaris_config_fail(sink, solaris_config_get(view, "password"), "password", SOLARIS_EINVAL,
                                     "invalid key: 2022 requires exact-length base64 PSKs; identity chains require AES and at most 8 identity keys");
    }
    OPENSSL_cleanse(password, sizeof(password));
    return solaris_config_first(rc, solaris_proxy_config_compile(view, sink, SOLARIS_PROXY_TLS_NONE, &config->proxy));
}
static uint32_t requirements(const void *compiled)
{
    const ss_config_t *config = compiled;
    return SOLARIS_MODULE_REQUIRES_REPLAY | (config->uot ? 0u : SOLARIS_MODULE_REQUIRES_DATAGRAM) |
        (config->plugin.module ? config->plugin.module->requirements : 0u);
}
static void free_config(void *state)
{
    ss_config_t *config = state; if (config == NULL) return;
    if (config->plugin.module) config->plugin.module->free_config(config->plugin.payload);
    OPENSSL_cleanse(config, sizeof(*config)); solaris_memory_free(config);
}
static solaris_status_t create(const void *compiled, const solaris_module_services_t *services,
    void **state, solaris_outbound_t **out, solaris_error_t *error)
{
    (void)error; const ss_config_t *config = compiled;
    if (!config->key.modern && !solaris_replay_is_persistent(services->replay)) return SOLARIS_EINVAL;
    uint32_t needs_trust = requirements(config) & SOLARIS_MODULE_REQUIRES_TRUST;
    if (needs_trust && !solaris_tls_backend) return SOLARIS_ENOTSUP;
    if (needs_trust && !services->trust) return SOLARIS_EINVAL;
    ss_outbound_t *ss = solaris_memory_allocate(solaris_executor_budget(services->owner), sizeof(*ss));
    if (ss == NULL) return SOLARIS_ENOMEM;
    memset(ss, 0, sizeof(*ss)); *state = ss;
    solaris_status_t rc = solaris_proxy_transport_init(&config->proxy, services, &ss->transport);
    if (rc != SOLARIS_OK) return rc;
    ss->parameters.key = config->key; ss->parameters.replay = services->replay; ss->parameters.source = services->crypto;
    ss->uot = config->uot; ss->plugin = config->plugin; ss->datagram = services->datagram;
    if (needs_trust) {
        ss->trust = services->trust;
        solaris_tls_backend->retain_context(ss->trust);
    }
    solaris_replay_retain(ss->parameters.replay);
    ss->outbound = (solaris_outbound_t){&ops, ss, services->owner}; *out = &ss->outbound; return SOLARIS_OK;
}
static void destroy(void *state)
{
    ss_outbound_t *ss = state; solaris_proxy_transport_clear(&ss->transport); solaris_replay_release(ss->parameters.replay);
    if (ss->trust) solaris_tls_backend->release_context(ss->trust);
    OPENSSL_cleanse(&ss->parameters.key, sizeof(ss->parameters.key)); solaris_memory_free(ss);
}
const solaris_outbound_module_t solaris_shadowsocks_module = {
    .name = "ss", .address = 1, .udp_default = 0, .capabilities = SS_CAPS,
    .compile = compile, .requirements = requirements, .free_config = free_config,
    .create = create, .retire = retire, .destroy = destroy
};
