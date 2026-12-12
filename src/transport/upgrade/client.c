#include "transport/upgrade/internal.h"
#include <openssl/rand.h>
#include <openssl/sha.h>
#include <stdio.h>
#include <string.h>
#include <uv.h>

/* ---- Offline compile: Xray wsSettings / httpupgradeSettings. */
typedef struct compiler {
    const solaris_config_view_t *view;
    const solaris_config_sink_t *sink;
    solaris_status_t rc;
} compiler_t;
static void fail(compiler_t *c, const char *field, solaris_status_t status, const char *message)
{
    const solaris_config_view_t *at = solaris_config_get(c->view, field);
    c->rc = solaris_config_first(c->rc, solaris_config_fail(c->sink, at != NULL ? at : c->view, field, status, message));
}
static int text(compiler_t *c, const char *field, char *out, size_t capacity)
{
    solaris_status_t rc = solaris_config_string(c->view, field, SOLARIS_CONFIG_EMPTY, out, capacity, c->sink);
    c->rc = solaris_config_first(c->rc, rc);
    return rc == SOLARIS_OK && solaris_config_get(c->view, field) != NULL;
}
static char lower(char ch) { return ch >= 'A' && ch <= 'Z' ? (char)(ch - 'A' + 'a') : ch; }
static int same(const char *a, const char *b)
{
    for (; *a != '\0' && lower(*a) == lower(*b); ++a, ++b) {}
    return *a == '\0' && *b == '\0';
}
static int tchar(char ch)
{
    return (ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z') || (ch >= '0' && ch <= '9') ||
        (ch != '\0' && strchr("!#$%&'*+-.^_`|~", ch) != NULL);
}
static int unreserved(char ch)
{ return (ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z') || (ch >= '0' && ch <= '9') || (ch != '\0' && strchr("-._~", ch) != NULL); }
static int hex(char ch)
{ return ch >= '0' && ch <= '9' ? ch - '0' : ch >= 'a' && ch <= 'f' ? ch - 'a' + 10 : ch >= 'A' && ch <= 'F' ? ch - 'A' + 10 : -1; }

/* Chrome 159 template fields a user header replaces in place. */
static const char *const template_names[] = {"Pragma", "Cache-Control", "User-Agent", "Origin", "Accept-Encoding", "Accept-Language"};
enum { TEMPLATE_FIELDS = sizeof(template_names) / sizeof(*template_names) };
static int template_index(const char *name)
{
    for (int i = 0; i < TEMPLATE_FIELDS; ++i) if (same(name, template_names[i])) return i;
    return -1;
}
static int controlled(const char *name)
{
    static const char *const names[] = {"host", "connection", "upgrade", "keep-alive", "proxy-connection",
        "transfer-encoding", "te", "trailer", "content-length"};
    for (size_t i = 0u; i < sizeof(names) / sizeof(*names); ++i) if (same(name, names[i])) return 1;
    const char *prefix = "sec-websocket-";
    for (; *prefix != '\0' && lower(*name) == *prefix; ++name, ++prefix) {}
    return *prefix == '\0';
}

/* headers: "Name: value|Name: value", names case-insensitive and unique. */
static void headers(compiler_t *c, const char *field, solaris_upgrade_config_t *config)
{
    char value[UPGRADE_HEADER_BYTES];
    if (!text(c, field, value, sizeof(value)) || value[0] == '\0') return;
    size_t used = 0u;
    for (char *entry = value; entry != NULL;) {
        char *next = strchr(entry, '|');
        if (next != NULL) *next++ = '\0';
        char *colon = strchr(entry, ':');
        if (colon == NULL) { fail(c, field, SOLARIS_EINVAL, "expected Name: value entries separated by |"); return; }
        *colon = '\0';
        char *name = entry, *data = colon + 1;
        while (*data == ' ' || *data == '\t') ++data;
        size_t vlen = strlen(data);
        while (vlen != 0u && (data[vlen - 1u] == ' ' || data[vlen - 1u] == '\t')) data[--vlen] = '\0';
        size_t nlen = strlen(name);
        int valid = nlen != 0u;
        for (size_t i = 0u; i < nlen; ++i) valid &= tchar(name[i]);
        if (!valid) { fail(c, field, SOLARIS_EINVAL, "header name must be an HTTP token"); return; }
        for (const char *p = data; *p != '\0'; ++p)
            if (((unsigned char)*p < 0x20u && *p != '\t') || *p == 0x7f) {
                fail(c, field, SOLARIS_EINVAL, "header value has a control byte"); return;
            }
        if (same(name, "host")) { fail(c, field, SOLARIS_EINVAL, "headers cannot contain host; use the host field"); return; }
        if (controlled(name)) { fail(c, field, SOLARIS_EINVAL, "header is controlled by the WebSocket handshake"); return; }
        if (same(name, "user-agent")) {
            static const char *const browsers[] = {"firefox", "safari", "edge", "curl", "golang"};
            for (size_t i = 0u; i < sizeof(browsers) / sizeof(*browsers); ++i)
                if (!strcmp(data, browsers[i])) {
                    fail(c, field, SOLARIS_ENOTSUP, "only the pinned Chrome header profile is implemented"); return;
                }
            if (!strcmp(data, "chrome")) { entry = next; continue; }
        }
        for (size_t i = 0u; i < config->header_count; ++i)
            if (same(config->header_text + config->headers[i].name, name)) { fail(c, field, SOLARIS_EINVAL, "duplicate header"); return; }
        if (config->header_count == UPGRADE_HEADERS || used + nlen + vlen + 2u > sizeof(config->header_text)) {
            fail(c, field, SOLARIS_EOVERFLOW, "too many header bytes"); return;
        }
        config->headers[config->header_count].name = (uint16_t)used;
        memcpy(config->header_text + used, name, nlen + 1u); used += nlen + 1u;
        config->headers[config->header_count].value = (uint16_t)used;
        memcpy(config->header_text + used, data, vlen + 1u); used += vlen + 1u;
        config->header_count++;
        entry = next;
    }
}

/* Go url shouldEscape(c, encodePath). */
static size_t escape(const char *text, size_t length, char *out, size_t used)
{
    static const char digits[] = "0123456789ABCDEF";
    for (size_t i = 0u; i < length; ++i) {
        unsigned char ch = (unsigned char)text[i];
        if (unreserved((char)ch) || (ch != '\0' && strchr("$&+,/:;=@", ch) != NULL)) out[used++] = (char)ch;
        else { out[used++] = '%'; out[used++] = digits[ch >> 4]; out[used++] = digits[ch & 15u]; }
    }
    out[used] = '\0';
    return used;
}
/* Go url.Parse + EscapedPath: a validly encoded path is kept, otherwise its
 * decoded form is escaped. Returns 0 for a malformed percent escape. */
static int ws_path(const char *path, size_t length, char *out)
{
    int keep = 1;
    char decoded[UPGRADE_PATH_MAX];
    size_t n = 0u;
    for (size_t i = 0u; i < length; ++i) {
        char ch = path[i];
        if (ch == '%') {
            if (i + 2u >= length || hex(path[i + 1u]) < 0 || hex(path[i + 2u]) < 0) return 0;
            decoded[n++] = (char)(hex(path[i + 1u]) << 4 | hex(path[i + 2u])); i += 2u;
            continue;
        }
        if (!unreserved(ch) && strchr("!$&'()*+,;=:@/", ch) == NULL) keep = 0;
        decoded[n++] = ch;
    }
    if (keep) { memcpy(out, path, length); out[length] = '\0'; }
    else (void)escape(decoded, n, out, 0u);
    return 1;
}
/* path: like Xray's Build, every ed query parameter is removed (both ends
 * strip it, so paths still match; no early data is sent) and the rest is
 * normalized to start with '/'. */
static void path(compiler_t *c, const char *field, solaris_upgrade_config_t *config)
{
    char raw[UPGRADE_PATH_MAX];
    if (!text(c, field, raw, sizeof(raw))) raw[0] = '\0';
    for (const char *p = raw; *p != '\0'; ++p)
        if ((unsigned char)*p < 0x20u || *p == 0x7f || *p == '#') {
            fail(c, field, SOLARIS_EINVAL, "path has a control byte or '#'"); return;
        }
    char *question = strchr(raw, '?');
    char query[UPGRADE_PATH_MAX] = "";
    size_t kept = 0u;
    if (question != NULL) {
        *question = '\0';
        for (char *pair = question + 1; pair != NULL;) {
            char *next = strchr(pair, '&');
            if (next != NULL) *next++ = '\0';
            for (const char *p = pair; *p != '\0'; ++p)
                if ((unsigned char)*p <= 0x20u || (unsigned char)*p >= 0x7fu) {
                    fail(c, field, SOLARIS_EINVAL, "query must be visible ASCII"); return;
                }
            if (*pair != '\0' && strncmp(pair, "ed=", 3u) != 0 && strcmp(pair, "ed") != 0) {
                size_t n = strlen(pair);
                if (kept != 0u) query[kept++] = '&';
                memcpy(query + kept, pair, n + 1u); kept += n;
            }
            pair = next;
        }
    }
    char normalized[UPGRADE_PATH_MAX + 1];
    size_t length = strlen(raw), used = 0u;
    if (length == 0u || raw[0] != '/') normalized[used++] = '/';
    memcpy(normalized + used, raw, length + 1u); used += length;
    if (config->websocket) {
        if (!ws_path(normalized, used, config->target)) { fail(c, field, SOLARIS_EINVAL, "path has an invalid percent escape"); return; }
        if (kept != 0u) {
            size_t n = strlen(config->target);
            config->target[n] = '?'; memcpy(config->target + n + 1u, query, kept + 1u);
        }
    } else {
        /* httpupgrade sets URL.Path to the whole string: '?' and '%' are escaped. */
        size_t n = escape(normalized, used, config->target, 0u);
        if (kept != 0u) { n = escape("?", 1u, config->target, n); (void)escape(query, kept, config->target, n); }
    }
}
static void host(compiler_t *c, const char *field, solaris_upgrade_config_t *config)
{
    if (!text(c, field, config->host, sizeof(config->host))) return;
    for (const char *p = config->host; *p != '\0'; ++p)
        if (!unreserved(*p) && *p != ':' && *p != '[' && *p != ']') {
            fail(c, field, SOLARIS_EINVAL, "expected a host name, address or host:port"); return;
        }
}

solaris_status_t solaris_upgrade_compile(const solaris_config_view_t *view, const solaris_config_sink_t *sink,
    const char *const names[3], int websocket, int tls, int reality, solaris_budget_t *budget, void **out)
{
    solaris_upgrade_config_t *config = solaris_memory_allocate(budget, sizeof(*config));
    if (config == NULL) return SOLARIS_ENOMEM;
    memset(config, 0, sizeof(*config)); *out = config;
    config->websocket = websocket; config->tls = tls;
    compiler_t compiler = {view, sink, SOLARIS_OK}, *c = &compiler;
    /* Xray: "REALITY only supports TCP, H2, gRPC and DomainSocket". */
    if (reality) fail(c, "network", SOLARIS_ENOTSUP, "REALITY is not available over HTTP/1.1 upgrade networks");
    host(c, names[0], config);
    path(c, names[1], config);
    headers(c, names[2], config);
    return c->rc;
}
void solaris_upgrade_free_config(void *config) { solaris_memory_free(config); }

/* ---- Instance */
static int ipv6_literal(const char *text)
{
    unsigned char ip[16];
    return uv_inet_pton(AF_INET6, text, ip) == 0;
}
solaris_status_t solaris_upgrade_host(const solaris_upgrade_config_t *config, const solaris_proxy_transport_t *secure,
    char *out, size_t capacity)
{
    char name[UPGRADE_HOST_MAX + 2];
    int explicit_port = 0;
    if (config->host[0] != '\0') {
        memcpy(name, config->host, strlen(config->host) + 1u);
        explicit_port = name[0] == '[' ? strstr(name, "]:") != NULL : strchr(name, ':') != NULL && !ipv6_literal(name);
    } else if (config->tls) memcpy(name, secure->identity, strlen(secure->identity) + 1u);
    else if (secure->server.family == SOLARIS_ADDRESS_DOMAIN) memcpy(name, secure->server.host, strlen(secure->server.host) + 1u);
    else if (uv_inet_ntop(secure->server.family == SOLARIS_ADDRESS_IPV6 ? AF_INET6 : AF_INET, secure->server.ip,
        name, sizeof(name)) != 0) return SOLARIS_EINVAL;
    int bracket = name[0] != '[' && ipv6_literal(name);
    unsigned port = secure->server.port;
    char suffix[8] = "";
    if (!explicit_port && port != (config->tls ? 443u : 80u)) (void)snprintf(suffix, sizeof(suffix), ":%u", port);
    int written = snprintf(out, capacity, "%s%s%s%s", bracket ? "[" : "", name, bracket ? "]" : "", suffix);
    return written > 0 && (size_t)written < capacity ? SOLARIS_OK : SOLARIS_EINVAL;
}
solaris_status_t solaris_upgrade_create(const void *compiled, const solaris_module_services_t *services,
    const solaris_proxy_transport_t *secure, const solaris_stream_codec_ops_t *codec, void **state)
{
    static const uint8_t http11[] = {8u, 'h', 't', 't', 'p', '/', '1', '.', '1'};
    const solaris_upgrade_config_t *config = compiled;
    *state = NULL;
    if (!solaris_executor_is_owner(services->owner)) return SOLARIS_ETHREAD;
    solaris_upgrade_network_t *n = solaris_memory_allocate(solaris_executor_budget(services->owner), sizeof(*n));
    if (n == NULL) return SOLARIS_ENOMEM;
    memset(n, 0, sizeof(*n));
    n->config = *config; n->owner = services->owner; n->codec = codec; n->crypto = services->crypto;
    n->secure = *secure; n->secure.network = NULL; n->secure.network_state = NULL;
    /* Chrome offers only HTTP/1.1 on a fresh WebSocket connection. */
    n->secure.alpn = http11; n->secure.alpn_length = sizeof(http11);
    solaris_status_t rc = solaris_upgrade_host(config, secure, n->host, sizeof(n->host));
    /* A serialized origin never carries its scheme's default port. */
    const char *suffix = config->tls ? ":443" : ":80";
    size_t length = strlen(n->host), cut = strlen(suffix);
    if (length > cut && !strcmp(n->host + length - cut, suffix)) length -= cut;
    if (rc == SOLARIS_OK && snprintf(n->origin, sizeof(n->origin), "%s://%.*s", config->tls ? "https" : "http",
        (int)length, n->host) <= 0) rc = SOLARIS_EINVAL;
    if (rc != SOLARIS_OK) { solaris_memory_free(n); return rc; }
    solaris_proxy_transport_retain(&n->secure);
    n->references = 1u;
    *state = n; return SOLARIS_OK;
}
solaris_status_t solaris_upgrade_open(void *state, const solaris_dialer_options_t *options,
    const solaris_stream_callbacks_t *callbacks, void *context, solaris_stream_t **out)
{
    solaris_upgrade_network_t *n = state;
    if (out == NULL) return SOLARIS_EINVAL;
    *out = NULL;
    if (!solaris_executor_is_owner(n->owner)) return SOLARIS_ETHREAD;
    if (n->retired) return SOLARIS_ECLOSED;
    solaris_stream_factory_t carrier = {.context = &n->secure, .open = solaris_proxy_transport_open};
    return solaris_filter_open(n->owner, &carrier, options != NULL ? options : &n->secure.dialer,
        &n->secure.server, n->codec, n, callbacks, context, out);
}
void solaris_upgrade_retain(void *state) { ((solaris_upgrade_network_t *)state)->references++; }
void solaris_upgrade_retire(void *state) { ((solaris_upgrade_network_t *)state)->retired = 1; }
void solaris_upgrade_release(void *state)
{
    solaris_upgrade_network_t *n = state;
    if (--n->references != 0u) return;
    solaris_proxy_transport_clear(&n->secure);
    solaris_memory_free(n);
}

/* ---- Opening handshake */
size_t solaris_upgrade_base64(const uint8_t *data, size_t size, char *out)
{
    static const char alphabet[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    size_t used = 0u;
    for (size_t i = 0u; i < size; i += 3u) {
        uint32_t v = (uint32_t)data[i] << 16 | (i + 1u < size ? (uint32_t)data[i + 1u] << 8 : 0u) |
            (i + 2u < size ? data[i + 2u] : 0u);
        size_t count = size - i >= 3u ? 4u : size - i + 1u;
        for (size_t k = 0u; k < 4u; ++k) out[used++] = k < count ? alphabet[(v >> (18u - 6u * k)) & 63u] : '=';
    }
    out[used] = '\0';
    return used;
}

typedef struct writer { char *data; size_t used; } writer_t;
static void put(writer_t *w, const char *a, const char *b, const char *c)
{
    const char *parts[] = {a, b, c};
    for (size_t i = 0u; i < 3u; ++i) {
        if (parts[i] == NULL) continue;
        size_t n = strlen(parts[i]);
        if (w->data != NULL) memcpy(w->data + w->used, parts[i], n);
        w->used += n;
    }
}
/* Chrome 159 order: HttpNetworkTransaction (Host, Connection, Pragma,
 * Cache-Control), then extra headers: Blink's User-Agent, WebSocketStream's
 * Upgrade/Origin/Version, URLRequestHttpJob's Accept-Encoding/-Language and
 * cookies, then the handshake stream's Key and Extensions. */
static void request(writer_t *w, const solaris_upgrade_network_t *n, const char *key)
{
    const solaris_upgrade_config_t *config = &n->config;
    const char *values[TEMPLATE_FIELDS] = {"no-cache", "no-cache",
        "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/159.0.0.0 Safari/537.36",
        n->origin, config->tls ? "gzip, deflate, br, zstd" : "gzip, deflate", "en-US,en;q=0.9"};
    for (size_t i = 0u; i < config->header_count; ++i) {
        int index = template_index(config->header_text + config->headers[i].name);
        if (index >= 0) values[index] = config->header_text + config->headers[i].value;
    }
#define FIELD(index) do { if (values[index][0] != '\0') { put(w, template_names[index], ": ", values[index]); put(w, "\r\n", NULL, NULL); } } while (0)
    put(w, "GET ", config->target, " HTTP/1.1\r\n");
    put(w, "Host: ", n->host, "\r\n");
    put(w, "Connection: Upgrade\r\n", NULL, NULL);
    FIELD(0); FIELD(1); FIELD(2);
    put(w, "Upgrade: websocket\r\n", NULL, NULL);
    FIELD(3);
    put(w, "Sec-WebSocket-Version: 13\r\n", NULL, NULL);
    FIELD(4); FIELD(5);
#undef FIELD
    for (size_t i = 0u; i < config->header_count; ++i) {
        const char *name = config->header_text + config->headers[i].name;
        if (template_index(name) >= 0) continue;
        put(w, name, ": ", config->header_text + config->headers[i].value);
        put(w, "\r\n", NULL, NULL);
    }
    put(w, "Sec-WebSocket-Key: ", key, "\r\n");
    put(w, "Sec-WebSocket-Extensions: permessage-deflate; client_max_window_bits\r\n", NULL, NULL);
    put(w, "\r\n", NULL, NULL);
}
solaris_status_t solaris_upgrade_request(const solaris_upgrade_network_t *network, const char *key,
    solaris_budget_t *budget, solaris_buffer_t **out)
{
    writer_t size = {0};
    request(&size, network, key);
    solaris_status_t rc = solaris_buffer_allocate(budget, size.used, out);
    if (rc != SOLARIS_OK) return rc;
    writer_t w = {(char *)solaris_buffer_mutable_data(*out), 0u};
    request(&w, network, key);
    return solaris_buffer_set_length(*out, w.used);
}

static int bytes_equal(const uint8_t *s, size_t n, const char *text, int fold)
{
    if (n != strlen(text)) return 0;
    for (size_t i = 0u; i < n; ++i)
        if ((fold ? lower((char)s[i]) : (char)s[i]) != (fold ? lower(text[i]) : text[i])) return 0;
    return 1;
}
static int has_token(const uint8_t *value, size_t n, const char *token)
{
    for (size_t i = 0u; i < n;) {
        size_t start = i;
        while (i < n && value[i] != ',') ++i;
        size_t end = i++;
        while (start < end && (value[start] == ' ' || value[start] == '\t')) ++start;
        while (end > start && (value[end - 1u] == ' ' || value[end - 1u] == '\t')) --end;
        if (bytes_equal(value + start, end - start, token, 1)) return 1;
    }
    return 0;
}
solaris_status_t solaris_upgrade_response(const uint8_t *head, size_t size, const char *accept)
{
    if (size < 16u || memcmp(head + size - 4u, "\r\n\r\n", 4u) != 0 || memcmp(head, "HTTP/1.1 ", 9u) != 0)
        return SOLARIS_EIO;
    const uint8_t *line = head, *end = head + size - 2u;
    const uint8_t *eol = memchr(line, '\r', (size_t)(end - line));
    size_t length = (size_t)(eol - line);
    if (length < 12u || (length > 12u && line[12] != ' ') || line[9] < '1' || line[9] > '5' ||
        line[10] < '0' || line[10] > '9' || line[11] < '0' || line[11] > '9') return SOLARIS_EIO;
    /* Anything but 101 (404 for a wrong path, 401, a redirect) refuses the tunnel. */
    if (memcmp(line + 9, "101", 3u) != 0) return SOLARIS_EIO;
    unsigned upgrade = 0u, accepts = 0u;
    int upgrade_ok = 1, connection = 0, accept_ok = 0, protocol = 0, extensions = 0;
    for (line = eol + 2; line < end; line = eol + 2) {
        eol = memchr(line, '\r', (size_t)(end - line));
        if (eol == NULL || eol[1] != '\n') return SOLARIS_EIO;
        const uint8_t *colon = memchr(line, ':', (size_t)(eol - line));
        if (colon == NULL || colon == line) return SOLARIS_EIO;
        for (const uint8_t *p = line; p < colon; ++p) if (!tchar((char)*p)) return SOLARIS_EIO;
        const uint8_t *value = colon + 1, *stop = eol;
        for (const uint8_t *p = value; p < stop; ++p) if ((*p < 0x20u && *p != '\t') || *p == 0x7fu) return SOLARIS_EIO;
        while (value < stop && (*value == ' ' || *value == '\t')) ++value;
        while (stop > value && (stop[-1] == ' ' || stop[-1] == '\t')) --stop;
        size_t name_length = (size_t)(colon - line), value_length = (size_t)(stop - value);
        if (bytes_equal(line, name_length, "upgrade", 1)) {
            upgrade++; upgrade_ok &= bytes_equal(value, value_length, "websocket", 1);
        } else if (bytes_equal(line, name_length, "connection", 1)) connection |= has_token(value, value_length, "upgrade");
        else if (bytes_equal(line, name_length, "sec-websocket-accept", 1)) {
            accepts++; accept_ok = accept != NULL && bytes_equal(value, value_length, accept, 0);
        } else if (bytes_equal(line, name_length, "sec-websocket-protocol", 1)) protocol = 1;
        else if (bytes_equal(line, name_length, "sec-websocket-extensions", 1)) extensions |= value_length != 0u;
    }
    if (upgrade != 1u || !upgrade_ok || !connection) return SOLARIS_EIO;
    if (accept != NULL && (accepts != 1u || !accept_ok)) return SOLARIS_EIO;
    /* No subprotocol was offered (RFC 6455 4.1, item 6). */
    if (protocol) return SOLARIS_EIO;
    /* permessage-deflate was offered for the fingerprint only. */
    if (extensions) return SOLARIS_ENOTSUP;
    return SOLARIS_OK;
}

/* ---- Codec handshake halves */
solaris_status_t solaris_upgrade_random(const solaris_upgrade_network_t *network, uint8_t *out, size_t size)
{
    const solaris_crypto_source_t *crypto = &network->crypto;
    if (crypto->random != NULL) return crypto->random(crypto->context, out, size);
    return RAND_bytes(out, size) == 1 ? SOLARIS_OK : SOLARIS_EIO;
}
solaris_status_t solaris_upgrade_codec_create(const void *parameters, solaris_budget_t *budget, void **state)
{
    solaris_upgrade_codec_t *codec = solaris_memory_allocate(budget, sizeof(*codec));
    if (codec == NULL) return SOLARIS_ENOMEM;
    memset(codec, 0, sizeof(*codec));
    codec->network = (solaris_upgrade_network_t *)parameters; codec->budget = budget;
    solaris_upgrade_retain(codec->network);
    *state = codec; return SOLARIS_OK;
}
solaris_status_t solaris_upgrade_codec_start(void *state, solaris_buffer_t **preface)
{
    solaris_upgrade_codec_t *codec = state;
    solaris_upgrade_network_t *n = codec->network;
    uint8_t nonce[16], digest[SHA_DIGEST_LENGTH];
    char key[32], challenge[64];
    solaris_status_t rc = solaris_upgrade_random(n, nonce, sizeof(nonce));
    if (rc != SOLARIS_OK) return rc;
    (void)solaris_upgrade_base64(nonce, sizeof(nonce), key);
    memcpy(challenge, key, 24u); memcpy(challenge + 24u, "258EAFA5-E914-47DA-95CA-C5AB0DC85B11", 36u);
    SHA1((const uint8_t *)challenge, 60u, digest);
    (void)solaris_upgrade_base64(digest, sizeof(digest), codec->accept);
    return solaris_upgrade_request(n, key, codec->budget, preface);
}
solaris_status_t solaris_upgrade_codec_handshake(solaris_upgrade_codec_t *codec, const uint8_t *wire, size_t size,
    size_t *consumed)
{
    for (size_t i = 3u; i < size; ++i)
        if (wire[i] == '\n' && wire[i - 1u] == '\r' && wire[i - 2u] == '\n' && wire[i - 3u] == '\r') {
            solaris_status_t rc = solaris_upgrade_response(wire, i + 1u,
                codec->network->config.websocket ? codec->accept : NULL);
            if (rc != SOLARIS_OK) return rc;
            *consumed = i + 1u; codec->ready = 1;
            return SOLARIS_OK;
        }
    return size >= UPGRADE_RESPONSE_MAX ? SOLARIS_EMSGSIZE : SOLARIS_EAGAIN;
}
int solaris_upgrade_codec_ready(void *state) { return ((solaris_upgrade_codec_t *)state)->ready; }
void solaris_upgrade_codec_destroy(void *state)
{
    solaris_upgrade_codec_t *codec = state;
    solaris_upgrade_release(codec->network);
    solaris_memory_free(codec);
}
