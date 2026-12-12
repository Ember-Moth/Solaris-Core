#include "contracts/inbound/tun.h"
#include "api/common/error.h"
#include "contracts/policy/sniff.h"
#include "contracts/dns/module.h"
#include <string.h>

typedef struct tun_config {
    solaris_tun_options_t options;
    solaris_sniff_config_t *sniff;
    uint8_t prefix[2];
    solaris_address_t dns[SOLARIS_TUN_DNS_MAX_TARGETS];
} tun_config_t;

static solaris_status_t invalid(const solaris_config_view_t *view, const char *field,
    solaris_status_t status, const char *message, const solaris_config_sink_t *diag)
{
    const solaris_config_view_t *at = solaris_config_get(view, field);
    return solaris_config_fail(diag, at ? at : view, field, status, message);
}

static int decimal(const char *text, unsigned limit, unsigned *out)
{
    if (!*text) return 0;
    unsigned n = 0;
    for (; *text; ++text) {
        unsigned digit = (unsigned char)*text - (unsigned)'0';
        if (digit > 9 || n * 10u + digit > limit) return 0;
        n = n * 10u + digit;
    }
    *out = n;
    return 1;
}

static int unicast(const solaris_address_t *address)
{
    if (address->family == SOLARIS_ADDRESS_IPV4) return address->ip[0] && address->ip[0] < 224;
    static const uint8_t zero[16] = {0}, mapped[12] = {0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 255, 255};
    return address->family == SOLARIS_ADDRESS_IPV6 && address->ip[0] != 255 &&
        memcmp(address->ip, zero, sizeof(zero)) && memcmp(address->ip, mapped, sizeof(mapped));
}

static solaris_status_t parse_family(const solaris_config_view_t *view, const solaris_config_sink_t *diag,
    solaris_tun_options_t *options, int ipv6, uint8_t *prefix)
{
    const char *inet = ipv6 ? "inet6" : "inet4", *peer_name = ipv6 ? "peer6" : "peer4";
    solaris_address_t *local = ipv6 ? &options->address6 : &options->address4;
    solaris_address_t *peer = ipv6 ? &options->peer6 : &options->peer4;
    uint32_t family = ipv6 ? SOLARIS_ADDRESS_IPV6 : SOLARIS_ADDRESS_IPV4;
    char text[64], peer_text[64];
    solaris_status_t rc = solaris_config_string(view, inet, 0, text, sizeof(text), diag);
    if (rc == SOLARIS_OK) rc = solaris_config_string(view, peer_name, 0, peer_text, sizeof(peer_text), diag);
    if (rc != SOLARIS_OK) return rc;
    if (*peer_text && (!*text || options->stack != SOLARIS_TUN_STACK_SYSTEM))
        return invalid(view, peer_name, SOLARIS_EINVAL, "peer requires the system stack and an address of this family", diag);
    if (!*text) return SOLARIS_OK;
    char *slash = strchr(text, '/');
    unsigned bits = 0;
    if (!slash || !decimal(slash + 1, ipv6 ? 128u : 32u, &bits))
        return invalid(view, inet, SOLARIS_EINVAL, "expected a numeric address with a prefix length", diag);
    *slash = 0;
    if (solaris_address_parse(text, 0, local) != SOLARIS_OK || local->family != family || !unicast(local))
        return invalid(view, inet, SOLARIS_EINVAL, "expected a numeric, unscoped unicast address of this family", diag);
    *prefix = (uint8_t)bits;
    if (options->stack == SOLARIS_TUN_STACK_SYSTEM) {
        if (*peer_text) {
            if (solaris_address_parse(peer_text, 0, peer) != SOLARIS_OK)
                return invalid(view, peer_name, SOLARIS_EINVAL, "expected a numeric peer address", diag);
        } else {
            *peer = *local;
            for (size_t i = ipv6 ? 16u : 4u; i > 0;)
                if (++peer->ip[--i]) break;
        }
        if (peer->family != family || !unicast(peer) || solaris_address_equal(local, peer))
            return invalid(view, peer_name, SOLARIS_EINVAL, "peer must be a distinct unscoped unicast address", diag);
    }
    return SOLARIS_OK;
}

static int endpoint(char *text, solaris_address_t *out)
{
    char *port;
    uint32_t family;
    if (text[0] == '[') {
        char *end = strchr(++text, ']');
        if (!end || end[1] != ':') return 0;
        *end = 0;
        port = end + 2;
        family = SOLARIS_ADDRESS_IPV6;
    } else {
        char *colon = strchr(text, ':');
        if (!colon) return 0;
        *colon = 0;
        port = colon + 1;
        family = SOLARIS_ADDRESS_IPV4;
    }
    unsigned n = 0;
    return decimal(port, UINT16_MAX, &n) && n && solaris_address_parse(text, (uint16_t)n, out) == SOLARIS_OK &&
        out->family == family && unicast(out);
}

static solaris_status_t parse_targets(const solaris_config_view_t *view, const solaris_config_sink_t *diag,
    const solaris_inbound_compile_context_t *context, tun_config_t *config)
{
    char text[SOLARIS_TUN_DNS_MAX_TARGETS * 64];
    solaris_status_t rc = solaris_config_string(view, "dns-hijack", 0, text, sizeof(text), diag);
    if (rc != SOLARIS_OK || !*text) return rc;
    if (!solaris_dns_runtime)
        return invalid(view, "dns-hijack", SOLARIS_ENOTSUP, "DNS service is disabled in this build", diag);
    if (!context->client_upstream_count)
        return invalid(view, "dns-hijack", SOLARIS_EINVAL, "DNS hijack requires enabled DNS with a client upstream", diag);
    char *item = text;
    size_t count = 0;
    for (;;) {
        char *separator = strchr(item, ',');
        if (separator) *separator = 0;
        while (*item == ' ' || *item == '\t') ++item;
        char *end = item + strlen(item);
        while (end > item && (end[-1] == ' ' || end[-1] == '\t')) *--end = 0;
        if (count == SOLARIS_TUN_DNS_MAX_TARGETS || !endpoint(item, &config->dns[count]))
            return invalid(view, "dns-hijack", SOLARIS_EINVAL, "expected up to 16 numeric IP:port endpoints", diag);
        const solaris_address_t *target = &config->dns[count];
        if (!(target->family == SOLARIS_ADDRESS_IPV4 ? config->options.address4.family : config->options.address6.family))
            return invalid(view, "dns-hijack", SOLARIS_EINVAL, "DNS target requires an enabled address family", diag);
        for (size_t i = 0; i < count; ++i)
            if (solaris_address_equal(target, &config->dns[i]))
                return invalid(view, "dns-hijack", SOLARIS_EINVAL, "duplicate DNS target", diag);
        for (size_t i = 0; i < context->client_upstream_count; ++i)
            if (solaris_address_equal(target, &context->client_upstreams[i].address))
                return invalid(view, "dns-hijack", SOLARIS_EINVAL, "DNS target overlaps a client upstream", diag);
        ++count;
        if (!separator) break;
        item = separator + 1;
    }
    config->options.dns_target_count = count;
    return SOLARIS_OK;
}

static int same_address(const solaris_address_t *a, const solaris_address_t *b)
{
    return (!a->family && !b->family) || solaris_address_equal(a, b);
}

static int source_equal(const void *a, const void *b)
{
    const tun_config_t *x = a, *y = b;
    const solaris_tun_options_t *p = &x->options, *q = &y->options;
    if (p->stack != q->stack || p->mtu != q->mtu || p->tcp_flow_limit != q->tcp_flow_limit ||
        p->udp_association_limit != q->udp_association_limit || p->udp_mapping_limit != q->udp_mapping_limit ||
        p->pending_byte_limit != q->pending_byte_limit || p->pending_packet_limit != q->pending_packet_limit ||
        p->idle_timeout_ms != q->idle_timeout_ms || p->open_timeout_ms != q->open_timeout_ms ||
        p->dns_target_count != q->dns_target_count || memcmp(x->prefix, y->prefix, sizeof(x->prefix)) ||
        !same_address(&p->address4, &q->address4) || !same_address(&p->address6, &q->address6) ||
        !same_address(&p->peer4, &q->peer4) || !same_address(&p->peer6, &q->peer6)) return 0;
    for (size_t i = 0; i < p->dns_target_count; ++i) {
        size_t j = 0;
        while (j < q->dns_target_count && !solaris_address_equal(&x->dns[i], &y->dns[j])) ++j;
        if (j == q->dns_target_count) return 0;
    }
    return 1;
}

static solaris_status_t compile(const solaris_config_view_t *view, const solaris_inbound_compile_context_t *context,
    solaris_budget_t *budget, void **out, solaris_inbound_config_info_t *info, const solaris_config_sink_t *diag)
{
    static const char *const fields[] = {"stack", "inet4", "inet6", "peer4", "peer6", "dns-hijack", "mtu",
        "tcp-flow-limit", "udp-association-limit", "udp-mapping-limit", "pending-byte-limit", "pending-packet-limit",
        "idle-timeout-ms", "open-timeout-ms"};
    const solaris_sniff_stage_t *sniff = solaris_sniff_stage;
    size_t field_count = sizeof(fields) / sizeof(*fields);
    solaris_status_t rc = sniff ? sniff->check_fields(view, fields, field_count, diag)
                               : solaris_config_check_fields(view, fields, field_count, diag);
    if (rc != SOLARIS_OK) return rc;
    tun_config_t config = {0};
    solaris_tun_options_init(&config.options);
    solaris_tun_options_t *options = &config.options;
    char stack[16];
    rc = solaris_config_string(view, "stack", 0, stack, sizeof(stack), diag);
    if (rc != SOLARIS_OK) return rc;
    if (!strcmp(stack, "system")) options->stack = SOLARIS_TUN_STACK_SYSTEM;
    else if (*stack && strcmp(stack, "lwip"))
        return invalid(view, "stack", SOLARIS_EINVAL, "expected lwip or system", diag);
    if (!solaris_tun_backend_find(options->stack))
        return invalid(view, "stack", SOLARIS_ENOTSUP, "TUN stack disabled in this build", diag);
    rc = parse_family(view, diag, options, 0, &config.prefix[0]);
    if (rc == SOLARIS_OK) rc = parse_family(view, diag, options, 1, &config.prefix[1]);
    if (rc != SOLARIS_OK) return rc;
    if (!options->address4.family && !options->address6.family)
        return invalid(view, NULL, SOLARIS_EINVAL, "TUN requires inet4 or inet6", diag);
    rc = parse_targets(view, diag, context, &config);
    if (rc != SOLARIS_OK) return rc;
    uint64_t n;
#define LIMIT(member, key, minimum, maximum, type) \
    do { \
        rc = solaris_config_uint(view, key, options->member, (minimum), (maximum), &n, diag); \
        if (rc != SOLARIS_OK) return rc; \
        options->member = (type)n; \
    } while (0)
    int lwip = options->stack == SOLARIS_TUN_STACK_LWIP;
    LIMIT(mtu, "mtu", lwip || options->address6.family ? 1280u : 576u, UINT16_MAX, size_t);
    LIMIT(tcp_flow_limit, "tcp-flow-limit", 1u, lwip ? 60000u : 64512u, size_t);
    LIMIT(udp_association_limit, "udp-association-limit", 1u, 4096u, size_t);
    LIMIT(udp_mapping_limit, "udp-mapping-limit", 1u, 128u, size_t);
    LIMIT(pending_byte_limit, "pending-byte-limit", 65536u, 16777216u, size_t);
    LIMIT(pending_packet_limit, "pending-packet-limit", 1u, 4096u, size_t);
    LIMIT(idle_timeout_ms, "idle-timeout-ms", 1u, 86400000u, uint64_t);
    LIMIT(open_timeout_ms, "open-timeout-ms", 1u, 3600000u, uint64_t);
#undef LIMIT
    tun_config_t *owned = solaris_memory_allocate(budget, sizeof(*owned));
    if (!owned) return SOLARIS_ENOMEM;
    *owned = config;
    if (sniff) {
        rc = sniff->compile(view, budget, &owned->sniff, diag);
        if (rc != SOLARIS_OK) { solaris_memory_free(owned); return rc; }
    }
    info->sniff = owned->sniff;
    info->udp_relay = 1;
    info->source_equal = source_equal;
    *out = owned;
    return SOLARIS_OK;
}

typedef struct tun_module {
    solaris_tun_t *tun;
    solaris_inbound_instance_t *instance;
    const solaris_config_packet_source_t *attachment;
    void *source;
    int (*active)(void *context);
    solaris_tun_capture_fn capture;
    void (*closed)(void *context, solaris_status_t status);
} tun_module_t;

static int active(void *context)
{
    tun_module_t *module = context;
    return module->active(module->source);
}

static solaris_status_t capture(void *context, solaris_inbound_admission_t *out)
{
    tun_module_t *module = context;
    return module->capture(module->source, out);
}

static solaris_status_t emit(void *context, const solaris_buffer_t *packet)
{
    tun_module_t *module = context;
    return module->attachment->emit(module->attachment->context, solaris_buffer_data(packet), solaris_buffer_length(packet));
}

static void closed(void *context, const solaris_tun_snapshot_t *snapshot, solaris_status_t status)
{
    tun_module_t *module = context;
    (void)snapshot;
    module->instance->state = NULL;
    if (module->closed) module->closed(module->source, status);
    solaris_memory_free(module);
}

static void close_tun(void *context)
{
    tun_module_t *module = context;
    (void)solaris_tun_close(module->tun);
}

static solaris_status_t input(void *context, const uint8_t *packet, size_t length)
{
    tun_module_t *module = context;
    return solaris_tun_input(module->tun, packet, length);
}

static solaris_status_t create(const void *config, const solaris_inbound_services_t *services,
    solaris_inbound_instance_t *instance, solaris_error_t *error)
{
    const solaris_config_packet_source_t *attachment = services->attachment;
    if (!attachment) return solaris_error_set(error, SOLARIS_EINVAL, 0, "TUN listener has no host device");
    static const solaris_inbound_ops_t ops = {.retire = close_tun, .close = close_tun, .input = input};
    tun_module_t *module = solaris_memory_allocate(solaris_executor_budget(services->owner), sizeof(*module));
    if (!module) return SOLARIS_ENOMEM;
    *module = (tun_module_t){.instance = instance, .attachment = attachment, .source = services->context,
                            .active = services->active, .capture = services->capture,
                            .closed = services->closed};
    const tun_config_t *definition = config;
    solaris_tun_options_t options = definition->options;
    options.owner = services->owner;
    options.parent = services->scope;
    options.workers = services->workers;
    options.worker_count = services->worker_count;
    options.context = module;
    options.active = active;
    options.capture = capture;
    options.route = services->route;
    options.tracker = services->tracker;
    options.inbound_id = services->id;
    options.generation = services->source_generation;
    options.on_close = closed;
    options.dns_targets = definition->dns;
    options.interface_index = attachment->interface_index;
    if (attachment->kind == SOLARIS_PACKET_SOURCE_IO) options.emit = emit;
    else {
        options.device.kind = SOLARIS_TUN_DEVICE_FD;
        options.device.fd = attachment->fd;
        options.device.framing = attachment->framing == SOLARIS_PACKET_FRAMING_DARWIN ? SOLARIS_TUN_FRAMING_DARWIN :
            SOLARIS_TUN_FRAMING_IP;
    }
    solaris_status_t rc = solaris_tun_create(&options, &module->tun);
    if (rc == SOLARIS_OK) *instance = (solaris_inbound_instance_t){&ops, module};
    else {
        solaris_memory_free(module);
        solaris_error_set(error, rc, 0, "TUN stack or host device preparation failed");
    }
    return rc;
}

static void free_config(void *context)
{
    tun_config_t *config = context;
    if (!config) return;
    solaris_memory_free(config->sniff);
    solaris_memory_free(config);
}

const solaris_inbound_module_t solaris_inbound_tun = {
    "tun", 0, 0, compile, free_config, create
};
