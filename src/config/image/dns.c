#include "config/image/internal.h"
#include "solaris_builtin_modules.h"
#include <stdio.h>
#include <string.h>

static int is_self_endpoint(const solaris_address_t *listener, const solaris_address_t *upstream) {
    static const uint8_t zero[16] = {0};
    static const uint8_t v6_loopback[16] = {0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1};
    static const uint8_t mapped_prefix[12] = {0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff};
    if (listener->port != upstream->port)
        return 0;
    if (solaris_address_equal(listener, upstream))
        return 1;
    if (listener->family == SOLARIS_ADDRESS_IPV4) {
        const uint8_t *ip = upstream->ip;
        if (upstream->family == SOLARIS_ADDRESS_IPV6 && !memcmp(ip, mapped_prefix, sizeof(mapped_prefix)))
            ip += sizeof(mapped_prefix);
        else if (upstream->family != SOLARIS_ADDRESS_IPV4)
            return 0;
        return !memcmp(listener->ip, ip, 4) || (!memcmp(listener->ip, zero, 4) && ip[0] == 127);
    }
    return listener->family == SOLARIS_ADDRESS_IPV6 && upstream->family == SOLARIS_ADDRESS_IPV6 &&
           !memcmp(listener->ip, zero, sizeof(zero)) && !memcmp(upstream->ip, v6_loopback, sizeof(v6_loopback));
}

int solaris_config_dns_self_upstream(const solaris_config_dns_t *dns, const solaris_address_t *listener) {
    if (!dns || !listener || !listener->port)
        return 0;
    const size_t role = SOLARIS_DNS_CLIENT_QUERY - 1;
    for (size_t i = 0; i < dns->upstream_count[role]; ++i)
        if (is_self_endpoint(listener, &dns->upstreams[role][i].address))
            return 1;
    return 0;
}

static const solaris_config_node_t *find_node(const solaris_config_t *image, uint64_t id) {
    for (size_t i = 0; i < image->snapshot.node_count; ++i)
        if (image->nodes[i].id == id)
            return &image->nodes[i];
    return NULL;
}
/* A leaf whose configured server is a name resolves it through the
 * PROXY_SERVER role; numeric servers and local nodes need no lookup. */
static int node_server_lookup(const solaris_config_node_t *node) {
    const solaris_config_view_t *server = node ? solaris_config_get(node->fields, "server") : NULL;
    if (!server || server->kind != SOLARIS_CONFIG_STRING)
        return 0;
    solaris_address_t address;
    return solaris_address_parse(server->value.string.data, 1, &address) != SOLARIS_OK ||
           address.family == SOLARIS_ADDRESS_DOMAIN;
}
int solaris_config_dns_egress_lookup(const solaris_config_t *image, uint64_t egress_id) {
    if (!image || !egress_id)
        return 0;
    for (size_t i = 0; i < image->snapshot.group_count; ++i)
        if (image->groups[i].id == egress_id) {
            for (size_t j = 0; j < image->groups[i].member_count; ++j)
                if (node_server_lookup(find_node(image, image->groups[i].members[j])))
                    return 1;
            return 0;
        }
    return node_server_lookup(find_node(image, egress_id));
}
static uint64_t egress_target(cfg_context_t *c, const char *name) {
    if (!strcmp(name, "DIRECT"))
        return 0;
    if (!strcmp(name, "REJECT"))
        return UINT64_MAX;
    for (size_t i = 0; i < c->image->snapshot.node_count; ++i)
        if (!strcmp(c->image->nodes[i].name, name))
            return c->image->nodes[i].id;
    for (size_t i = 0; i < c->image->snapshot.group_count; ++i)
        if (!strcmp(c->image->groups[i].name, name))
            return c->image->groups[i].id;
    return UINT64_MAX;
}
static int decimal_port(const char *text, size_t size, uint16_t *out) {
    unsigned value = 0;
    if (!size)
        return 0;
    for (size_t i = 0; i < size; ++i) {
        if (text[i] < '0' || text[i] > '9' || value > (65535u - (unsigned)(text[i] - '0')) / 10u)
            return 0;
        value = value * 10u + (unsigned)(text[i] - '0');
    }
    *out = (uint16_t)value;
    return value != 0;
}
static char *policy_name(cfg_context_t *c, const char *text);
/* [scheme://]numeric-address[:port][/path][?key=value&...]. Returns the failure
 * status and sets *message, or SOLARIS_OK. Names never trigger DNS here. */
static solaris_status_t parse_upstream(cfg_context_t *c, const char *text, solaris_dns_upstream_t *out,
                                       const char **message) {
    const char *host = text;
    uint16_t port = 53;
    out->transport = SOLARIS_DNS_TRANSPORT_UDP;
    if (!strncmp(host, "udp://", 6))
        host += 6;
    else if (!strncmp(host, "tcp://", 6)) {
        host += 6;
        out->transport = SOLARIS_DNS_TRANSPORT_TCP;
    } else if (!strncmp(host, "tls://", 6)) {
        host += 6;
        port = 853;
        out->transport = SOLARIS_DNS_TRANSPORT_TLS;
        if (!SOLARIS_HAS_DNS_DOT) {
            *message = "DNS-over-TLS is disabled in this build";
            return SOLARIS_ENOTSUP;
        }
    } else if (!strncmp(host, "https://", 8)) {
        host += 8;
        port = 443;
        out->transport = SOLARIS_DNS_TRANSPORT_HTTPS;
        if (!SOLARIS_HAS_DNS_DOH) {
            *message = "DNS-over-HTTPS is disabled in this build";
            return SOLARIS_ENOTSUP;
        }
    } else if (strstr(host, "://")) {
        *message = "unsupported DNS upstream scheme";
        return SOLARIS_ENOTSUP;
    }
    if (strchr(host, '#') || strchr(host, '@') || strchr(host, '%') || strchr(host, ' ')) {
        *message = "DNS upstream URI must not contain userinfo, fragment, percent-encoding or spaces";
        return SOLARIS_EINVAL;
    }
    const char *query = strchr(host, '?');
    size_t size = query ? (size_t)(query - host) : strlen(host);
    char address[64];
    const char *path = memchr(host, '/', size);
    if (path && out->transport == SOLARIS_DNS_TRANSPORT_HTTPS) {
        size_t length = (size_t)(host + size - path);
        if (length > 1024) {
            *message = "DNS-over-HTTPS path exceeds 1024 bytes";
            return SOLARIS_EINVAL;
        }
        for (size_t i = 0; i < length; ++i)
            if (path[i] <= 0x20 || path[i] >= 0x7f || path[i] == '"' || path[i] == '\\') {
                *message = "DNS-over-HTTPS path requires printable ASCII without quotes";
                return SOLARIS_EINVAL;
            }
        out->path = cfg_string(&c->image->arena, path, length);
        if (!out->path) {
            *message = "configuration memory budget exhausted";
            return SOLARIS_ENOMEM;
        }
        size = (size_t)(path - host);
    }
    if (!size || memchr(host, '/', size)) {
        *message = "DNS upstream requires a numeric address; only https:// accepts a path";
        return SOLARIS_EINVAL;
    }
    const char *authority_end = host + size;
    const char *port_text = NULL;
    size_t address_size = size;
    if (*host == '[') {
        const char *close = memchr(host, ']', size);
        if (!close || (close + 1 != host + size && close[1] != ':')) {
            *message = "invalid bracketed IPv6 DNS upstream";
            return SOLARIS_EINVAL;
        }
        address_size = (size_t)(close - host - 1);
        if (close + 1 != host + size)
            port_text = close + 2;
        ++host;
    } else {
        const char *colon = memchr(host, ':', size);
        if (colon && memchr(colon + 1, ':', size - (size_t)(colon - host) - 1))
            colon = NULL; /* Bare IPv6 without brackets has no port. */
        if (colon) {
            address_size = (size_t)(colon - host);
            port_text = colon + 1;
        }
    }
    if (!address_size || address_size >= sizeof(address)) {
        *message = "DNS upstream requires a numeric address";
        return SOLARIS_EINVAL;
    }
    memcpy(address, host, address_size);
    address[address_size] = 0;
    if (port_text && !decimal_port(port_text, (size_t)(authority_end - port_text), &port)) {
        *message = "DNS upstream port must be 1..65535";
        return SOLARIS_EINVAL;
    }
    if (solaris_address_parse(address, port, &out->address) != SOLARIS_OK) {
        *message = "invalid DNS upstream address";
        return SOLARIS_EINVAL;
    }
    if (out->address.family == SOLARIS_ADDRESS_DOMAIN || out->address.scope_id) {
        *message = "DNS upstream host names need bootstrap resolution, which is not implemented; use an unscoped numeric "
                   "address";
        return out->address.scope_id ? SOLARIS_EINVAL : SOLARIS_ENOTSUP;
    }
    int egress_seen = 0, name_seen = 0, method_seen = 0;
    int secure = out->transport == SOLARIS_DNS_TRANSPORT_TLS || out->transport == SOLARIS_DNS_TRANSPORT_HTTPS;
    for (const char *p = query ? query + 1 : NULL; p;) {
        const char *amp = strchr(p, '&'), *end = amp ? amp : p + strlen(p), *eq = memchr(p, '=', (size_t)(end - p));
        if (!eq || eq == p || eq + 1 == end) {
            *message = "DNS upstream parameters must be key=value pairs";
            return SOLARIS_EINVAL;
        }
        size_t key = (size_t)(eq - p), length = (size_t)(end - eq - 1);
        if (secure && key == 11 && !memcmp(p, "server-name", 11)) {
            char name[256];
            solaris_address_t literal;
            if (name_seen++ || length >= sizeof(name)) {
                *message = name_seen > 1 ? "duplicate DNS upstream parameter" : "invalid DNS upstream server-name";
                return SOLARIS_EINVAL;
            }
            memcpy(name, eq + 1, length);
            name[length] = 0;
            if (solaris_address_parse(name, 1, &literal) == SOLARIS_OK && literal.family != SOLARIS_ADDRESS_DOMAIN &&
                !literal.scope_id && name[0] != '[')
                out->server_name = cfg_string(&c->image->arena, name, length);
            else
                out->server_name = policy_name(c, name);
            if (!out->server_name) {
                *message = "DNS upstream server-name requires a DNS name or an unscoped IP literal";
                return SOLARIS_EINVAL;
            }
        } else if (out->transport == SOLARIS_DNS_TRANSPORT_HTTPS && key == 6 && !memcmp(p, "method", 6)) {
            if (method_seen++) {
                *message = "duplicate DNS upstream parameter";
                return SOLARIS_EINVAL;
            }
            if (length == 4 && !memcmp(eq + 1, "post", 4))
                out->https_method = SOLARIS_DNS_HTTPS_POST;
            else if (length == 3 && !memcmp(eq + 1, "get", 3))
                out->https_method = SOLARIS_DNS_HTTPS_GET;
            else {
                *message = "DNS-over-HTTPS method must be post or get";
                return SOLARIS_EINVAL;
            }
        } else if (key == 6 && !memcmp(p, "egress", 6)) {
            char name[128];
            size_t length = (size_t)(end - eq - 1);
            if (egress_seen++) {
                *message = "duplicate DNS upstream parameter";
                return SOLARIS_EINVAL;
            }
            if (length >= sizeof(name)) {
                *message = "unknown DNS upstream egress";
                return SOLARIS_EINVAL;
            }
            memcpy(name, eq + 1, length);
            name[length] = 0;
            out->egress_id = egress_target(c, name);
            if (out->egress_id == UINT64_MAX) {
                out->egress_id = 0;
                *message = "DNS upstream egress must be DIRECT or a defined proxy node or group (not REJECT)";
                return SOLARIS_EINVAL;
            }
        } else {
            *message = "unknown DNS upstream parameter";
            return SOLARIS_ENOTSUP;
        }
        p = amp ? amp + 1 : NULL;
    }
    if (out->egress_id && out->transport == SOLARIS_DNS_TRANSPORT_UDP) {
        *message = "UDP DNS upstreams cannot use a proxy egress; use tcp://, tls:// or https://";
        return SOLARIS_ENOTSUP;
    }
    if (secure && !out->server_name) {
        /* The numeric address itself is the TLS identity unless named. */
        out->server_name = cfg_string(&c->image->arena, address, strlen(address));
        if (!out->server_name) {
            *message = "configuration memory budget exhausted";
            return SOLARIS_ENOMEM;
        }
    }
    if (out->transport == SOLARIS_DNS_TRANSPORT_HTTPS && !out->path)
        out->path = "/dns-query";
    return SOLARIS_OK;
}
static size_t upstream_list(cfg_context_t *c, cfg_node_t *first, size_t count, const char *base,
                            const solaris_dns_upstream_t **out, cfg_node_t **sources) {
    char path[256];
    if (count > SOLARIS_DNS_MAX_UPSTREAMS) {
        (void)snprintf(path, sizeof(path), "%s", base);
        cfg_fail(c, first, path, SOLARIS_EOVERFLOW, "DNS upstream count exceeds limit");
        return 0;
    }
    if (!count)
        return 0;
    solaris_dns_upstream_t *items = cfg_alloc(&c->image->arena, count * sizeof(*items));
    if (!items) {
        cfg_fail(c, first, base, SOLARIS_ENOMEM, "configuration memory budget exhausted");
        return 0;
    }
    memset(items, 0, count * sizeof(*items));
    *out = items;
    size_t index = 0;
    for (cfg_node_t *item = first; item && index < count; item = item->next, ++index) {
        (void)snprintf(path, sizeof(path), "%s[%zu]", base, index);
        sources[index] = item;
        const char *text = cfg_string_value(c, item, path, 512, 0);
        if (!text)
            continue;
        items[index].id = index + 1;
        const char *message = NULL;
        solaris_status_t status = parse_upstream(c, text, &items[index], &message);
        if (status != SOLARIS_OK)
            cfg_fail(c, item, path, status, message);
    }
    return count;
}
static void upstreams(cfg_context_t *c, cfg_node_t *map, const char *field, const solaris_dns_upstream_t **out,
                      size_t *count, cfg_node_t **sources) {
    cfg_node_t *list = cfg_field(map, field);
    if (!list || cfg_is_null(list))
        return;
    char path[256];
    (void)snprintf(path, sizeof(path), "DNS.%s", field);
    if (list->kind != CFG_SEQUENCE) {
        cfg_fail(c, list, path, SOLARIS_EINVAL, "expected a DNS upstream sequence");
        return;
    }
    *count = upstream_list(c, list->children, list->count, path, out, sources);
}
/* ASCII, one trailing dot removed, lowercase; labels 1..63 of [A-Za-z0-9_-],
 * total <= 253. No wildcard or IDNA conversion. */
static char *policy_name(cfg_context_t *c, const char *text) {
    size_t length = strlen(text);
    if (length && text[length - 1] == '.')
        --length;
    if (!length || length > 253)
        return NULL;
    char *out = cfg_alloc(&c->image->arena, length + 1);
    if (!out)
        return NULL;
    size_t label = 0;
    for (size_t i = 0; i < length; ++i) {
        char ch = text[i];
        if (ch == '.') {
            if (!label)
                return NULL;
            label = 0;
        } else if (((ch >= 'a' && ch <= 'z') || (ch >= '0' && ch <= '9') || ch == '-' || ch == '_') ||
                   (ch >= 'A' && ch <= 'Z')) {
            if (++label > 63)
                return NULL;
            if (ch >= 'A' && ch <= 'Z')
                ch = (char)(ch - 'A' + 'a');
        } else
            return NULL;
        out[i] = ch;
    }
    out[length] = 0;
    return label ? out : NULL;
}
static void policies(cfg_context_t *c, cfg_node_t *section, solaris_config_dns_t *dns) {
    if (!section || cfg_is_null(section) || section->kind != CFG_SEQUENCE || !section->count)
        return;
    if (!dns->enabled) {
        cfg_fail(c, section, "DNS Policy", SOLARIS_EINVAL, "DNS Policy requires [DNS] enabled=true");
        return;
    }
    if (section->count > SOLARIS_DNS_MAX_POLICIES) {
        cfg_fail(c, section, "DNS Policy", SOLARIS_EOVERFLOW, "DNS Policy rule count exceeds limit");
        return;
    }
    solaris_dns_policy_rule_t *rules = cfg_alloc(&c->image->arena, section->count * sizeof(*rules));
    cfg_node_t **sources = cfg_alloc(&c->image->arena, section->count * SOLARIS_DNS_MAX_UPSTREAMS * sizeof(*sources));
    if (!rules || !sources) {
        cfg_fail(c, section, "DNS Policy", SOLARIS_ENOMEM, "configuration memory budget exhausted");
        return;
    }
    memset(rules, 0, section->count * sizeof(*rules));
    memset(sources, 0, section->count * SOLARIS_DNS_MAX_UPSTREAMS * sizeof(*sources));
    size_t index = 0;
    for (cfg_node_t *line = section->children; line; line = line->next, ++index) {
        char path[256];
        (void)snprintf(path, sizeof(path), "DNS Policy[%zu]", index);
        if (line->kind != CFG_SEQUENCE || line->count < 3) {
            cfg_fail(c, line, path, SOLARIS_EINVAL, "expected TYPE,name,upstream[,upstream...]");
            continue;
        }
        cfg_node_t *type = line->children, *name = type->next;
        const char *kind = cfg_string_value(c, type, path, 32, 0), *value = cfg_string_value(c, name, path, 254, 0);
        if (!kind || !value)
            continue;
        solaris_dns_policy_rule_t *rule = &rules[index];
        rule->kind = !strcmp(kind, "DOMAIN")          ? SOLARIS_DNS_POLICY_DOMAIN
                     : !strcmp(kind, "DOMAIN-SUFFIX") ? SOLARIS_DNS_POLICY_SUFFIX
                                                      : 0;
        if (!rule->kind) {
            cfg_fail(c, type, path, SOLARIS_ENOTSUP, "DNS Policy supports DOMAIN and DOMAIN-SUFFIX");
            continue;
        }
        rule->name = policy_name(c, value);
        if (!rule->name) {
            cfg_fail(c, name, path, SOLARIS_EINVAL, "DNS Policy name requires ASCII labels without wildcards");
            continue;
        }
        for (size_t j = 0; j < index; ++j)
            if (rules[j].kind == rule->kind && rules[j].name && !strcmp(rules[j].name, rule->name))
                cfg_fail(c, name, path, SOLARIS_EINVAL, "duplicate DNS Policy rule");
        char base[256];
        (void)snprintf(base, sizeof(base), "DNS Policy[%zu].upstream", index);
        rule->servers.upstream_count = upstream_list(c, name->next, line->count - 2, base, &rule->servers.upstreams,
                                                     &sources[index * SOLARIS_DNS_MAX_UPSTREAMS]);
        rule->servers.policy_id = index + 1;
        rule->servers.upstream_set_id = SOLARIS_DNS_ROLE_COUNT + 1 + index;
    }
    dns->policies = rules;
    dns->policy_count = section->count;
}
static void failover(cfg_context_t *c, cfg_node_t *map, solaris_config_dns_t *dns) {
    cfg_node_t *list = cfg_field(map, "failover-rcodes");
    if (!list || cfg_is_null(list))
        return;
    size_t index = 0;
    for (cfg_node_t *item = list->kind == CFG_SEQUENCE ? list->children : list; item; item = item->next, ++index) {
        char path[256];
        (void)snprintf(path, sizeof(path), "DNS.failover-rcodes[%zu]", index);
        const char *text = cfg_string_value(c, item, path, 16, 0);
        if (!text)
            continue;
        uint32_t bit = !strcmp(text, "servfail")  ? SOLARIS_DNS_FAILOVER_SERVFAIL
                       : !strcmp(text, "refused") ? SOLARIS_DNS_FAILOVER_REFUSED
                       : !strcmp(text, "notimp")  ? SOLARIS_DNS_FAILOVER_NOTIMP
                                                  : 0;
        if (!bit || (dns->failover_rcodes & bit))
            cfg_fail(c, item, path, SOLARIS_EINVAL, "failover-rcodes accepts distinct servfail, refused or notimp");
        dns->failover_rcodes |= bit;
        if (list->kind != CFG_SEQUENCE)
            break;
    }
}
int solaris_config_dns_fakeip_contains(const solaris_config_dns_t *dns, const solaris_address_t *address) {
    if (!dns || !address || !dns->fakeip ||
        (address->family != SOLARIS_ADDRESS_IPV4 && address->family != SOLARIS_ADDRESS_IPV6))
        return 0;
    static const uint8_t mapped[12] = {0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff};
    const uint8_t *ip = address->ip;
    size_t index = address->family == SOLARIS_ADDRESS_IPV4 ? 0 : 1;
    if (index && !memcmp(ip, mapped, sizeof(mapped))) {
        ip += sizeof(mapped);
        index = 0;
    }
    uint32_t prefix = dns->fakeip_prefix[index];
    if (!prefix)
        return 0;
    const uint8_t *base = dns->fakeip_network[index].ip;
    if (prefix / 8 && memcmp(ip, base, prefix / 8))
        return 0;
    return !(prefix % 8) || !((ip[prefix / 8] ^ base[prefix / 8]) & (0xffu << (8 - prefix % 8)));
}
static void fakeip_cidr(cfg_context_t *c, cfg_node_t *map, const char *field, size_t index, solaris_config_dns_t *dns) {
    cfg_node_t *node = cfg_field(map, field);
    char path[64];
    (void)snprintf(path, sizeof(path), "DNS.%s", field);
    const char *text = cfg_text(c, map, field, "DNS", 0, 64, 0);
    if (!text)
        return;
    const char *slash = strchr(text, '/');
    char address[64];
    uint16_t prefix = 0;
    size_t size = slash ? (size_t)(slash - text) : 0;
    unsigned low = index ? 64 : 8, high = index ? 126 : 30;
    if (!slash || !size || size >= sizeof(address) || !decimal_port(slash + 1, strlen(slash + 1), &prefix) ||
        prefix < low || prefix > high) {
        cfg_fail(c, node, path, SOLARIS_EINVAL,
                 index ? "fake-ip6-range requires an IPv6 CIDR with prefix 64..126"
                       : "fake-ip-range requires an IPv4 CIDR with prefix 8..30");
        return;
    }
    memcpy(address, text, size);
    address[size] = 0;
    solaris_address_t *network = &dns->fakeip_network[index];
    if (solaris_address_parse(address, 0, network) != SOLARIS_OK ||
        network->family != (index ? SOLARIS_ADDRESS_IPV6 : SOLARIS_ADDRESS_IPV4) || network->scope_id) {
        cfg_fail(c, node, path, SOLARIS_EINVAL, "Fake-IP range requires a numeric network address of its family");
        return;
    }
    size_t bytes = index ? 16 : 4;
    for (size_t bit = prefix; bit < bytes * 8; ++bit)
        if (network->ip[bit / 8] & (0x80u >> (bit % 8))) {
            cfg_fail(c, node, path, SOLARIS_EINVAL, "Fake-IP range has host bits set; use the network address");
            return;
        }
    dns->fakeip_prefix[index] = prefix;
}
static void fakeip_filter(cfg_context_t *c, cfg_node_t *map, solaris_config_dns_t *dns) {
    cfg_node_t *list = cfg_field(map, "fake-ip-filter");
    if (!list || cfg_is_null(list))
        return;
    size_t count = list->kind == CFG_SEQUENCE ? list->count : 1;
    if (count > SOLARIS_DNS_MAX_FAKEIP_FILTERS) {
        cfg_fail(c, list, "DNS.fake-ip-filter", SOLARIS_EOVERFLOW, "fake-ip-filter exceeds 1024 names");
        return;
    }
    solaris_dns_name_filter_t *items = cfg_alloc(&c->image->arena, count * sizeof(*items));
    if (!items) {
        cfg_fail(c, list, "DNS.fake-ip-filter", SOLARIS_ENOMEM, "configuration memory budget exhausted");
        return;
    }
    size_t index = 0;
    for (cfg_node_t *item = list->kind == CFG_SEQUENCE ? list->children : list; item && index < count;
         item = item->next, ++index) {
        char path[256];
        (void)snprintf(path, sizeof(path), "DNS.fake-ip-filter[%zu]", index);
        const char *text = cfg_string_value(c, item, path, 256, 0);
        if (!text)
            continue;
        items[index].suffix = !strncmp(text, "+.", 2);
        items[index].name = policy_name(c, text + (items[index].suffix ? 2 : 0));
        if (!items[index].name)
            cfg_fail(c, item, path, SOLARIS_EINVAL, "fake-ip-filter requires a name or +.name without wildcards");
        for (size_t j = 0; j < index && items[index].name; ++j)
            if (items[j].name && items[j].suffix == items[index].suffix && !strcmp(items[j].name, items[index].name))
                cfg_fail(c, item, path, SOLARIS_EINVAL, "duplicate fake-ip-filter name");
    }
    dns->fakeip_filter = items;
    dns->fakeip_filter_count = count;
}
/* The synthetic pools must not shadow any address this image dials or binds. */
static void fakeip_conflicts(cfg_context_t *c, cfg_node_t *map, const solaris_config_dns_t *dns) {
    const char *message = "Fake-IP range overlaps a configured upstream, listener, Host or node address";
    for (size_t role = 0; role < SOLARIS_DNS_ROLE_COUNT; ++role)
        for (size_t i = 0; i < dns->upstream_count[role]; ++i)
            if (solaris_config_dns_fakeip_contains(dns, &dns->upstreams[role][i].address)) {
                cfg_fail(c, map, "DNS.fake-ip-range", SOLARIS_EINVAL, message);
                return;
            }
    for (size_t p = 0; p < dns->policy_count; ++p)
        for (size_t i = 0; i < dns->policies[p].servers.upstream_count; ++i)
            if (solaris_config_dns_fakeip_contains(dns, &dns->policies[p].servers.upstreams[i].address)) {
                cfg_fail(c, map, "DNS.fake-ip-range", SOLARIS_EINVAL, message);
                return;
            }
    for (size_t i = 0; i < c->image->snapshot.listener_count; ++i)
        if (solaris_config_dns_fakeip_contains(dns, &c->image->listeners[i].listen)) {
            cfg_fail(c, map, "DNS.fake-ip-range", SOLARIS_EINVAL, message);
            return;
        }
    for (size_t i = 0; i < dns->host_count; ++i)
        for (size_t j = 0; j < dns->hosts[i].address_count; ++j)
            if (solaris_config_dns_fakeip_contains(dns, &dns->hosts[i].addresses[j])) {
                cfg_fail(c, map, "DNS.fake-ip-range", SOLARIS_EINVAL, message);
                return;
            }
    for (size_t i = 0; i < c->image->snapshot.node_count; ++i) {
        const solaris_config_view_t *server = solaris_config_get(c->image->nodes[i].fields, "server");
        solaris_address_t address;
        if (server && server->kind == SOLARIS_CONFIG_STRING &&
            solaris_address_parse(server->value.string.data, 1, &address) == SOLARIS_OK &&
            solaris_config_dns_fakeip_contains(dns, &address)) {
            cfg_fail(c, map, "DNS.fake-ip-range", SOLARIS_EINVAL, message);
            return;
        }
    }
}
/* Proxy-server and bootstrap lookups are the leaf level of the dependency
 * graph: any upstream they use must not egress through a node whose own server
 * name needs proxy-server lookups, including through inherited lists. */
static void cycles(cfg_context_t *c, const solaris_config_dns_t *dns, cfg_node_t *const *roles) {
    static const char *const names[SOLARIS_DNS_ROLE_COUNT] = {"route-upstream", "direct-upstream", "proxy-upstream",
                                                              "bootstrap-upstream", "upstream"};
    for (size_t role = SOLARIS_DNS_PROXY_SERVER - 1; role <= SOLARIS_DNS_BOOTSTRAP - 1; ++role)
        for (size_t i = 0; i < dns->upstream_count[role]; ++i)
            if (solaris_config_dns_egress_lookup(c->image, dns->upstreams[role][i].egress_id)) {
                char path[256];
                (void)snprintf(path, sizeof(path), "DNS.%s[%zu]", names[role], i);
                cfg_fail(c, roles[role * SOLARIS_DNS_MAX_UPSTREAMS + i], path, SOLARIS_EINVAL,
                         "DNS dependency cycle: proxy-server/bootstrap upstream egresses through a node whose server "
                         "name needs proxy-server resolution");
            }
}
static void hosts(cfg_context_t *c, cfg_node_t *map, solaris_config_dns_t *dns) {
    if (!map || cfg_is_null(map))
        return;
    if (map->kind != CFG_MAP) {
        cfg_fail(c, map, "Host", SOLARIS_EINVAL, "expected a hosts map");
        return;
    }
    if (map->count / 2 > SOLARIS_HOSTS_DEFAULT_ENTRIES) {
        cfg_fail(c, map, "Host", SOLARIS_EOVERFLOW, "hosts count exceeds limit");
        return;
    }
    size_t count = map->count / 2;
    solaris_hosts_entry_t *entries = count ? cfg_alloc(&c->image->arena, count * sizeof(*entries)) : NULL;
    if (count && !entries) {
        cfg_fail(c, map, "Host", SOLARIS_ENOMEM, "configuration memory budget exhausted");
        return;
    }
    dns->hosts = entries;
    dns->host_count = count;
    size_t index = 0;
    for (cfg_node_t *key = map->children; key && key->next; key = key->next->next, ++index) {
        char path[256];
        (void)snprintf(path, sizeof(path), "Host[%zu]", index);
        entries[index].name = cfg_string_value(c, key, path, 253, 0);
        cfg_node_t *value = key->next;
        size_t n = value->kind == CFG_SEQUENCE ? value->count : 1;
        if (!n || n > SOLARIS_HOSTS_MAX_ADDRESSES) {
            cfg_fail(c, value, path, SOLARIS_EOVERFLOW, "host address count exceeds limit");
            continue;
        }
        solaris_address_t *addresses = cfg_alloc(&c->image->arena, n * sizeof(*addresses));
        if (!addresses) {
            cfg_fail(c, value, path, SOLARIS_ENOMEM, "configuration memory budget exhausted");
            continue;
        }
        entries[index].kind = SOLARIS_HOSTS_ADDRESSES;
        entries[index].addresses = addresses;
        entries[index].address_count = n;
        cfg_node_t *item = value->kind == CFG_SEQUENCE ? value->children : value;
        for (size_t i = 0; i < n; ++i, item = item->next) {
            const char *text = cfg_string_value(c, item, path, 253, 0);
            if (!text)
                continue;
            solaris_status_t status = solaris_address_parse(text, 0, &addresses[i]);
            if (status == SOLARIS_OK && addresses[i].family != SOLARIS_ADDRESS_DOMAIN && !addresses[i].scope_id)
                continue;
            if (value->kind != CFG_SEQUENCE && status == SOLARIS_OK && addresses[i].family == SOLARIS_ADDRESS_DOMAIN) {
                entries[index].kind = SOLARIS_HOSTS_ALIAS;
                entries[index].alias = text;
                entries[index].addresses = NULL;
                entries[index].address_count = 0;
            } else
                cfg_fail(c, item, path, SOLARIS_EINVAL, "hosts list requires numeric unscoped addresses");
        }
    }
}
void cfg_dns_compile(cfg_context_t *c, cfg_node_t *root) {
    cfg_node_t *map = cfg_field(root, "DNS"), *host_map = cfg_field(root, "Host"),
               *policy_section = cfg_field(root, "DNS Policy");
    if (!map && !host_map && !policy_section)
        return;
    cfg_node_t *role_sources[SOLARIS_DNS_ROLE_COUNT * SOLARIS_DNS_MAX_UPSTREAMS] = {0};
    solaris_config_dns_t *dns = cfg_alloc(&c->image->arena, sizeof(*dns));
    if (!dns) {
        cfg_fail(c, root, "DNS", SOLARIS_ENOMEM, "configuration memory budget exhausted");
        return;
    }
    c->image->dns = dns;
    dns->use_hosts = dns->use_system_hosts = 1;
    dns->ipv6_wait_ms = 100;
    hosts(c, host_map, dns);
    if (map && !cfg_is_null(map)) {
        const char *fields[] = {"enabled",
                                "ipv6",
                                "ipv6-wait-ms",
                                "use-hosts",
                                "use-system-hosts",
                                "upstream",
                                "route-upstream",
                                "bootstrap-upstream",
                                "proxy-upstream",
                                "direct-upstream",
                                "listen",
                                "mode",
                                "cache-algorithm",
                                "cache-size",
                                "failover-rcodes",
                                "fake-ip-range",
                                "fake-ip6-range",
                                "fake-ip-filter",
                                "fake-ip-ttl"};
        cfg_fields(c, map, "DNS", fields, sizeof(fields) / sizeof(*fields));
        if (map->kind != CFG_MAP)
            return;
        dns->enabled = (uint32_t)cfg_bool(c, map, "enabled", "DNS", 0);
        dns->ipv6 = (uint32_t)cfg_bool(c, map, "ipv6", "DNS", 0);
        dns->use_hosts = (uint32_t)cfg_bool(c, map, "use-hosts", "DNS", 1);
        dns->use_system_hosts = (uint32_t)cfg_bool(c, map, "use-system-hosts", "DNS", 1);
        dns->ipv6_wait_ms = (uint32_t)cfg_uint(c, map, "ipv6-wait-ms", "DNS", 100, 0, 10000, 0);
        const char *listen = cfg_text(c, map, "listen", "DNS", 0, 512, 1);
        const char *mode = cfg_text(c, map, "mode", "DNS", 0, 32, 0);
        const char *algorithm = cfg_text(c, map, "cache-algorithm", "DNS", 0, 32, 0);
        uint64_t cache_size = cfg_uint(c, map, "cache-size", "DNS", 0, 0, 65536, 0);
        dns->fakeip = mode && !strcmp(mode, "fake-ip");
        if (mode && strcmp(mode, "normal") && !dns->fakeip)
            cfg_fail(c, cfg_field(map, "mode"), "DNS.mode", SOLARIS_ENOTSUP, "DNS mode supports normal or fake-ip");
        dns->fakeip_ttl = (uint32_t)cfg_uint(c, map, "fake-ip-ttl", "DNS", 1, 1, 3600, 0);
        fakeip_cidr(c, map, "fake-ip-range", 0, dns);
        fakeip_cidr(c, map, "fake-ip6-range", 1, dns);
        fakeip_filter(c, map, dns);
        if (!dns->fakeip && (cfg_field(map, "fake-ip-range") || cfg_field(map, "fake-ip6-range") ||
                             cfg_field(map, "fake-ip-filter") || cfg_field(map, "fake-ip-ttl")))
            cfg_fail(c, map, "DNS.mode", SOLARIS_EINVAL, "Fake-IP fields require mode=fake-ip");
        if (dns->fakeip && !dns->enabled)
            cfg_fail(c, cfg_field(map, "mode"), "DNS.mode", SOLARIS_EINVAL, "mode=fake-ip requires enabled=true");
        if (dns->fakeip && !c->errors && !dns->fakeip_prefix[0] && !dns->fakeip_prefix[1])
            cfg_fail(c, cfg_field(map, "mode"), "DNS.mode", SOLARIS_EINVAL,
                     "mode=fake-ip requires fake-ip-range or fake-ip6-range");
        if (algorithm && strcmp(algorithm, "lru"))
            cfg_fail(c, cfg_field(map, "cache-algorithm"), "DNS.cache-algorithm", SOLARIS_ENOTSUP,
                     "only LRU DNS cache is implemented");
        if (cache_size && cache_size != 4096)
            cfg_fail(c, cfg_field(map, "cache-size"), "DNS.cache-size", SOLARIS_ENOTSUP,
                     "DNS cache currently uses the bounded 4096-entry service default");
        static const char *const role_fields[SOLARIS_DNS_ROLE_COUNT] = {
            "route-upstream", "direct-upstream", "proxy-upstream", "bootstrap-upstream", "upstream"};
        for (size_t role = 0; role < SOLARIS_DNS_ROLE_COUNT; ++role)
            upstreams(c, map, role_fields[role], &dns->upstreams[role], &dns->upstream_count[role],
                      &role_sources[role * SOLARIS_DNS_MAX_UPSTREAMS]);
        failover(c, map, dns);
        if (dns->enabled && !dns->upstream_count[SOLARIS_DNS_CLIENT_QUERY - 1])
            cfg_fail(c, map, "DNS.upstream", SOLARIS_EINVAL,
                     "enabled DNS requires explicit numeric upstreams; no implicit public resolvers");
        for (size_t role = 0; role < SOLARIS_DNS_ROLE_COUNT; ++role) {
            if (!dns->upstream_count[role]) {
                dns->upstreams[role] = dns->upstreams[SOLARIS_DNS_CLIENT_QUERY - 1];
                dns->upstream_count[role] = dns->upstream_count[SOLARIS_DNS_CLIENT_QUERY - 1];
                memcpy(&role_sources[role * SOLARIS_DNS_MAX_UPSTREAMS],
                       &role_sources[(SOLARIS_DNS_CLIENT_QUERY - 1) * SOLARIS_DNS_MAX_UPSTREAMS],
                       SOLARIS_DNS_MAX_UPSTREAMS * sizeof(*role_sources));
            }
            dns->upstream_set_id[role] = role + 1;
        }
        if (!c->errors)
            cycles(c, dns, role_sources);
        if (!c->errors && listen && *listen && strcmp(listen, "off")) {
            cfg_node_t *location = cfg_field(map, "listen");
            if (!dns->enabled)
                cfg_fail(c, location, "DNS.listen", SOLARIS_EINVAL, "DNS listener requires enabled=true");
            else
                cfg_add_dns_listener(c, location, listen);
        }
        if (dns->upstream_count[SOLARIS_DNS_CLIENT_QUERY - 1] > 1)
            cfg_diagnostic(c, map, "DNS.upstream", SOLARIS_DIAGNOSTIC_WARNING, SOLARIS_CONFIG_NORMALIZE, SOLARIS_OK,
                           "DNS upstreams currently use ordered transport failover, not parallel racing");
    }
    if (policy_section && !c->errors)
        policies(c, policy_section, dns);
    if (dns->fakeip && !c->errors)
        fakeip_conflicts(c, map, dns);
    if (c->errors)
        return;
    solaris_hosts_t *compiled = NULL;
    solaris_hosts_diagnostic_t diagnostic;
    solaris_status_t rc =
        solaris_hosts_build(c->budget, dns->hosts, dns->host_count, NULL, 0, NULL, &compiled, &diagnostic);
    if (rc != SOLARIS_OK) {
        char path[256];
        (void)snprintf(path, sizeof(path), "Host[%zu]", diagnostic.entry_index);
        cfg_node_t *location = host_map ? host_map : root;
        if (host_map && diagnostic.entry_index < host_map->count / 2) {
            location = host_map->children;
            for (size_t i = 0; i < diagnostic.entry_index; ++i)
                location = location->next->next;
        }
        cfg_fail(c, location, path, rc, diagnostic.message);
    } else
        dns->validated_hosts = compiled;
}
