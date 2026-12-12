#include "transport/grpc/internal.h"
#include <string.h>

/* Xray grpcSettings in Solaris Conf kebab case. initial_windows_size would
 * change the Chrome SETTINGS and permit_without_stream has no HTTP/2 client
 * equivalent here; neither is accepted. */
static const char *const fields[] = {
    "grpc-service-name", "grpc-authority", "grpc-multi-mode", "grpc-user-agent",
    "grpc-idle-timeout", "grpc-health-check-timeout"
};

/* url.PathEscape: unreserved and $&+:=@ stay. */
static size_t escape(const char *text, size_t length, char *out)
{
    static const char digits[] = "0123456789ABCDEF";
    size_t used = 0u;
    for (size_t i = 0u; i < length; ++i) {
        unsigned char ch = (unsigned char)text[i];
        if ((ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z') || (ch >= '0' && ch <= '9') ||
            (ch != '\0' && strchr("-._~$&+:=@", ch) != NULL)) out[used++] = (char)ch;
        else { out[used++] = '%'; out[used++] = digits[ch >> 4]; out[used++] = digits[ch & 15u]; }
    }
    return used;
}
solaris_status_t solaris_grpc_path(const char *service, int multi, char *out, size_t capacity)
{
    size_t length = strlen(service);
    if (length >= GRPC_NAME_MAX || capacity < 3u * length + 16u) return SOLARIS_EOVERFLOW;
    size_t used = 0u;
    out[used++] = '/';
    if (service[0] != '/') {
        used += escape(service, length, out + used);
        memcpy(out + used, multi ? "/TunMulti" : "/Tun", multi ? 10u : 5u);
        return SOLARIS_OK;
    }
    /* Custom form "/a/b/tun|tunMulti": service a/b, segments escaped. */
    const char *last = strrchr(service, '/');
    size_t service_end = last == service ? 1u : (size_t)(last - service);
    for (size_t i = 1u; i < service_end;) {
        const char *slash = memchr(service + i, '/', service_end - i);
        size_t end = slash != NULL ? (size_t)(slash - service) : service_end;
        used += escape(service + i, end - i, out + used);
        if (slash != NULL) out[used++] = '/';
        i = end + 1u;
    }
    out[used++] = '/';
    const char *names = last + 1, *bar = strchr(names, '|');
    const char *name = names;
    size_t name_length = bar != NULL ? (size_t)(bar - names) : strlen(names);
    if (multi && bar != NULL) {
        name = bar + 1;
        const char *second = strchr(name, '|');
        name_length = second != NULL ? (size_t)(second - name) : strlen(name);
    }
    used += escape(name, name_length, out + used);
    out[used] = '\0';
    return SOLARIS_OK;
}

solaris_status_t solaris_grpc_compile(const solaris_config_view_t *view, const solaris_config_sink_t *sink,
    int tls, int reality, solaris_budget_t *budget, void **out)
{
    (void)tls; (void)reality;
    solaris_grpc_config_t *config = solaris_memory_allocate(budget, sizeof(*config));
    if (config == NULL) return SOLARIS_ENOMEM;
    memset(config, 0, sizeof(*config)); *out = config;
    char service[GRPC_NAME_MAX + 1];
    solaris_status_t rc = solaris_config_string(view, "grpc-service-name", SOLARIS_CONFIG_EMPTY, service, sizeof(service), sink);
    rc = solaris_config_first(rc, solaris_config_bool(view, "grpc-multi-mode", 0, &config->multi, sink));
    if (rc == SOLARIS_OK) {
        for (const char *p = service; *p != '\0'; ++p)
            if ((unsigned char)*p < 0x20u || *p == 0x7f) {
                rc = solaris_config_fail(sink, solaris_config_get(view, "grpc-service-name"), "grpc-service-name",
                    SOLARIS_EINVAL, "service name has a control byte");
                break;
            }
        if (rc == SOLARIS_OK) rc = solaris_grpc_path(service, config->multi, config->path, sizeof(config->path));
    }
    rc = solaris_config_first(rc, solaris_config_string(view, "grpc-authority", 0u, config->authority,
        sizeof(config->authority), sink));
    for (const char *p = config->authority; *p != '\0'; ++p)
        if ((unsigned char)*p <= 0x20u || (unsigned char)*p >= 0x7fu) {
            rc = solaris_config_first(rc, solaris_config_fail(sink, solaris_config_get(view, "grpc-authority"),
                "grpc-authority", SOLARIS_EINVAL, "authority must be visible ASCII"));
            break;
        }
    rc = solaris_config_first(rc, solaris_config_string(view, "grpc-user-agent", 0u, config->user_agent,
        sizeof(config->user_agent), sink));
    /* Xray maps chrome (and empty) to its Chrome UA; one profile is kept here. */
    static const char *const browsers[] = {"firefox", "safari", "edge", "curl", "golang"};
    for (size_t i = 0u; i < sizeof(browsers) / sizeof(*browsers); ++i)
        if (!strcmp(config->user_agent, browsers[i]))
            rc = solaris_config_first(rc, solaris_config_fail(sink, solaris_config_get(view, "grpc-user-agent"),
                "grpc-user-agent", SOLARIS_ENOTSUP, "only the pinned Chrome user agent profile is implemented"));
    for (const char *p = config->user_agent; *p != '\0'; ++p)
        if (((unsigned char)*p < 0x20u && *p != '\t') || *p == 0x7f) {
            rc = solaris_config_first(rc, solaris_config_fail(sink, solaris_config_get(view, "grpc-user-agent"),
                "grpc-user-agent", SOLARIS_EINVAL, "user agent has a control byte"));
            break;
        }
    if (!strcmp(config->user_agent, "chrome")) config->user_agent[0] = '\0';
    /* grpc-go keepalive: Time below 10 s becomes 10 s, Timeout 0 is 20 s. */
    uint64_t idle = 0u, check = 0u;
    rc = solaris_config_first(rc, solaris_config_uint(view, "grpc-idle-timeout", 0u, 0u, 86400u * 365u, &idle, sink));
    rc = solaris_config_first(rc, solaris_config_uint(view, "grpc-health-check-timeout", 0u, 0u, 86400u, &check, sink));
    if (idle != 0u || check != 0u) {
        config->keepalive_ms = (idle < 10u ? 10u : idle) * 1000u;
        config->ping_timeout_ms = (check != 0u ? check : 20u) * 1000u;
    }
    return rc;
}

static void free_config(void *config) { solaris_memory_free(config); }
solaris_status_t solaris_grpc_create(const void *config, const solaris_module_services_t *services,
    const solaris_proxy_transport_t *secure, void **state);
solaris_status_t solaris_grpc_open(void *state, const solaris_dialer_options_t *options,
    const solaris_stream_callbacks_t *callbacks, void *context, solaris_stream_t **out);
void solaris_grpc_retain(void *state);
void solaris_grpc_retire(void *state);
void solaris_grpc_release(void *state);
size_t solaris_grpc_trim(void *state, uint32_t level);
const solaris_proxy_network_module_t solaris_proxy_network_grpc = {
    .name = "grpc", .fields = fields, .field_count = sizeof(fields) / sizeof(*fields),
    .compile = solaris_grpc_compile, .free_config = free_config, .create = solaris_grpc_create,
    .open = solaris_grpc_open, .retain = solaris_grpc_retain, .retire = solaris_grpc_retire,
    .release = solaris_grpc_release, .trim = solaris_grpc_trim
};
