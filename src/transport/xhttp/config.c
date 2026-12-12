#include "transport/xhttp/internal.h"
#include <limits.h>
#include <string.h>

/* Field names map Xray's splithttp JSON names to Solaris Conf kebab case.
 * Server-only fields, downloadSettings and extra are not accepted. */
static const char *const fields[] = {
    "xhttp-host", "xhttp-path", "xhttp-mode", "xhttp-headers",
    "xhttp-padding-bytes", "xhttp-padding-obfs-mode", "xhttp-padding-key", "xhttp-padding-header",
    "xhttp-padding-placement", "xhttp-padding-method", "xhttp-uplink-http-method",
    "xhttp-session-id-placement", "xhttp-session-id-key", "xhttp-session-id-table", "xhttp-session-id-length",
    "xhttp-seq-placement", "xhttp-seq-key", "xhttp-uplink-data-placement", "xhttp-uplink-data-key",
    "xhttp-uplink-chunk-size", "xhttp-no-grpc-header", "xhttp-sc-max-each-post-bytes",
    "xhttp-sc-min-posts-interval-ms", "xhttp-xmux-max-concurrency", "xhttp-xmux-max-connections",
    "xhttp-xmux-c-max-reuse-times", "xhttp-xmux-h-max-request-times", "xhttp-xmux-h-max-reusable-secs",
    "xhttp-xmux-h-keep-alive-period"
};
static const char *const xmux_fields[] = {
    "xhttp-xmux-max-concurrency", "xhttp-xmux-max-connections", "xhttp-xmux-c-max-reuse-times",
    "xhttp-xmux-h-max-request-times", "xhttp-xmux-h-max-reusable-secs", "xhttp-xmux-h-keep-alive-period"
};

static int parse_int(const char *text, size_t length, int64_t minimum, int64_t maximum, int64_t *out)
{
    size_t i = 0u; int negative = 0; int64_t value = 0;
    if (length != 0u && text[0] == '-') { negative = 1; i = 1u; }
    if (i == length) return 0;
    for (; i < length; ++i) {
        if (text[i] < '0' || text[i] > '9') return 0;
        if (value > (INT64_MAX - (text[i] - '0')) / 10) return 0;
        value = value * 10 + (text[i] - '0');
    }
    if (negative) value = -value;
    if (value < minimum || value > maximum) return 0;
    *out = value; return 1;
}
/* Xray ParseRangeString/Int32Range: "n", "a-b", negative sentinels such as
 * "-1919--810", "" as zero; reversed bounds are swapped. */
solaris_status_t solaris_xhttp_parse_range(const char *text, solaris_xhttp_range_t *out)
{
    size_t length = strlen(text);
    int64_t left = 0, right = 0;
    *out = (solaris_xhttp_range_t){0, 0};
    if (length == 0u) return SOLARIS_OK;
    if (parse_int(text, length, INT32_MIN, INT32_MAX, &left)) right = left;
    else {
        const char *dash = memchr(text + (text[0] == '-'), '-', length - (text[0] == '-'));
        if (dash == NULL || !parse_int(text, (size_t)(dash - text), INT32_MIN, INT32_MAX, &left) ||
            !parse_int(dash + 1, length - (size_t)(dash - text) - 1u, INT32_MIN, INT32_MAX, &right)) return SOLARIS_EINVAL;
    }
    out->from = (int32_t)(left < right ? left : right);
    out->to = (int32_t)(left < right ? right : left);
    return SOLARIS_OK;
}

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
static solaris_xhttp_range_t range(compiler_t *c, const char *field, int *present)
{
    char value[32]; solaris_xhttp_range_t out = {0, 0};
    if (text(c, field, value, sizeof(value))) {
        if (present != NULL) *present = 1;
        if (solaris_xhttp_parse_range(value, &out) != SOLARIS_OK)
            fail(c, field, SOLARIS_EINVAL, "expected an integer or an integer range such as 16-32");
    }
    return out;
}
static uint32_t choice(compiler_t *c, const char *field, const char *const *names, const uint32_t *values,
    size_t count, uint32_t fallback, int *present)
{
    char value[32];
    if (!text(c, field, value, sizeof(value)) || value[0] == '\0') return fallback;
    if (present != NULL) *present = 1;
    for (size_t i = 0u; i < count; ++i)
        if (!strcmp(value, names[i])) return values[i];
    fail(c, field, SOLARIS_ENOTSUP, "unsupported value");
    return fallback;
}

static int tchar(char ch)
{
    return (ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z') || (ch >= '0' && ch <= '9') ||
        (ch != '\0' && strchr("!#$%&'*+-.^_`|~", ch) != NULL);
}
static int token(const char *value)
{
    if (*value == '\0') return 0;
    for (; *value != '\0'; ++value) if (!tchar(*value)) return 0;
    return 1;
}
static int unreserved(char ch)
{ return (ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z') || (ch >= '0' && ch <= '9') || ch == '-' || ch == '.' || ch == '_' || ch == '~'; }
static int key(compiler_t *c, const char *field, char *out, const char *fallback)
{
    if (!text(c, field, out, XHTTP_KEY_MAX) || out[0] == '\0') {
        memcpy(out, fallback, strlen(fallback) + 1u); return 0;
    }
    if (!token(out)) fail(c, field, SOLARIS_EINVAL, "expected an HTTP token");
    return 1;
}
static int connection_header(const char *name)
{
    static const char *const forbidden[] = {"connection", "keep-alive", "proxy-connection", "transfer-encoding",
        "upgrade", "te", "host", "content-length"};
    for (size_t i = 0u; i < sizeof(forbidden) / sizeof(*forbidden); ++i)
        if (!strcmp(name, forbidden[i])) return 1;
    return 0;
}

/* xhttp-headers: "Name: value|Name: value". Names are case-insensitive. */
static void headers(compiler_t *c, solaris_xhttp_config_t *config)
{
    static const char *const field = "xhttp-headers";
    char value[XHTTP_USER_HEADER_BYTES];
    config->masquerade = 1;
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
        for (char *p = name; *p != '\0'; ++p) if (*p >= 'A' && *p <= 'Z') *p = (char)(*p - 'A' + 'a');
        if (!token(name)) { fail(c, field, SOLARIS_EINVAL, "header name must be an HTTP token"); return; }
        for (const char *p = data; *p != '\0'; ++p)
            if ((unsigned char)*p < 0x20u || *p == 0x7f) { fail(c, field, SOLARIS_EINVAL, "header value has a control byte"); return; }
        if (!strcmp(name, "host")) { fail(c, field, SOLARIS_EINVAL, "headers cannot contain host; use xhttp-host"); return; }
        if (connection_header(name)) { fail(c, field, SOLARIS_EINVAL, "header is controlled by HTTP/2 or XHTTP"); return; }
        if (!strcmp(name, "user-agent")) {
            static const char *const browsers[] = {"firefox", "safari", "edge", "curl", "golang"};
            for (size_t i = 0u; i < sizeof(browsers) / sizeof(*browsers); ++i)
                if (!strcmp(data, browsers[i])) {
                    fail(c, field, SOLARIS_ENOTSUP, "only the pinned Chrome header profile is implemented"); return;
                }
            if (!strcmp(data, "chrome")) { entry = next; continue; }
            config->masquerade = 0;
        }
        for (size_t i = 0u; i < config->header_count; ++i)
            if (!strcmp(config->header_text + config->headers[i].name, name)) {
                fail(c, field, SOLARIS_EINVAL, "duplicate header"); return;
            }
        size_t nlen = strlen(name);
        if (config->header_count == XHTTP_USER_HEADERS || used + nlen + vlen + 2u > sizeof(config->header_text)) {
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

/* Go url.URL.EscapedPath for a path without RawPath. */
static int escape_path(const char *path, size_t length, char *out, size_t capacity)
{
    static const char hex[] = "0123456789ABCDEF";
    size_t used = 0u;
    for (size_t i = 0u; i < length; ++i) {
        unsigned char ch = (unsigned char)path[i];
        int keep = unreserved((char)ch) || (ch != '\0' && strchr("$&+,/:;=@", ch) != NULL);
        if (used + (keep ? 1u : 3u) >= capacity) return 0;
        if (keep) out[used++] = (char)ch;
        else { out[used++] = '%'; out[used++] = hex[ch >> 4]; out[used++] = hex[ch & 15u]; }
    }
    out[used] = '\0'; return 1;
}
static void path(compiler_t *c, solaris_xhttp_config_t *config)
{
    char raw[XHTTP_PATH_MAX];
    if (!text(c, "xhttp-path", raw, sizeof(raw))) raw[0] = '\0';
    char *question = strchr(raw, '?');
    size_t length = question != NULL ? (size_t)(question - raw) : strlen(raw);
    if (question != NULL) {
        for (const char *p = question + 1; *p != '\0'; ++p)
            if ((unsigned char)*p <= 0x20u || (unsigned char)*p >= 0x7fu || *p == '#') {
                fail(c, "xhttp-path", SOLARIS_EINVAL, "query must be visible ASCII without '#'"); return;
            }
        memcpy(config->query, question + 1, strlen(question + 1) + 1u);
    }
    char decoded[XHTTP_PATH_MAX + 2];
    size_t used = 0u;
    if (length == 0u || raw[0] != '/') decoded[used++] = '/';
    memcpy(decoded + used, raw, length); used += length;
    if ((config->session_placement == XHTTP_PATH || config->seq_placement == XHTTP_PATH) && decoded[used - 1u] != '/')
        decoded[used++] = '/';
    for (size_t i = 0u; i < used; ++i)
        if ((unsigned char)decoded[i] < 0x20u || decoded[i] == 0x7f) { fail(c, "xhttp-path", SOLARIS_EINVAL, "path has a control byte"); return; }
    if (!escape_path(decoded, used, config->path, sizeof(config->path)))
        fail(c, "xhttp-path", SOLARIS_EOVERFLOW, "path is too long");
}
static void host(compiler_t *c, solaris_xhttp_config_t *config)
{
    if (!text(c, "xhttp-host", config->host, sizeof(config->host))) return;
    for (const char *p = config->host; *p != '\0'; ++p)
        if (!unreserved(*p) && *p != ':' && *p != '[' && *p != ']') {
            fail(c, "xhttp-host", SOLARIS_EINVAL, "expected a host name, address or host:port"); return;
        }
}

static const char *predefined(const char *name)
{
    static const char *const tables[][2] = {
        {"ALPHABET", "ABCDEFGHIJKLMNOPQRSTUVWXYZ"},
        {"Alphabet", "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"},
        {"BASE36", "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ"},
        {"Base62", "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"},
        {"HEX", "0123456789ABCDEF"}, {"alphabet", "abcdefghijklmnopqrstuvwxyz"},
        {"base36", "0123456789abcdefghijklmnopqrstuvwxyz"}, {"hex", "0123456789abcdef"}, {"number", "0123456789"}
    };
    for (size_t i = 0u; i < sizeof(tables) / sizeof(*tables); ++i)
        if (!strcmp(name, tables[i][0])) return tables[i][1];
    return name;
}
/* roomSize >= 2^31, with saturation instead of big integers. */
static int room(size_t table, int32_t from, int32_t to)
{
    const double limit = 2147483648.0;
    double sum = 0.0;
    for (int64_t k = from; k <= to && sum < limit; ++k) {
        double term = 1.0;
        for (int64_t i = 0; i < k && term < limit; ++i) term *= (double)table;
        sum += term;
    }
    return sum >= limit;
}
static void session(compiler_t *c, solaris_xhttp_config_t *config)
{
    char table[XHTTP_TABLE_MAX];
    config->session_length = range(c, "xhttp-session-id-length", NULL);
    if (!text(c, "xhttp-session-id-table", table, sizeof(table)) || table[0] == '\0') return;
    const char *resolved = predefined(table);
    size_t length = strlen(resolved);
    if (length >= sizeof(config->session_table)) { fail(c, "xhttp-session-id-table", SOLARIS_EOVERFLOW, "table is too long"); return; }
    for (size_t i = 0u; i < length; ++i)
        if (!unreserved(resolved[i])) {
            fail(c, "xhttp-session-id-table", SOLARIS_EINVAL, "table characters must be letters, digits, '-', '.', '_' or '~'");
            return;
        }
    memcpy(config->session_table, resolved, length + 1u);
    if (config->session_length.to >= XHTTP_TABLE_MAX)
        fail(c, "xhttp-session-id-length", SOLARIS_EOVERFLOW, "session ID length must be below 128");
    else if (config->session_length.from <= 0)
        fail(c, "xhttp-session-id-length", SOLARIS_EINVAL, "session ID length must start above 0");
    else if (!room(length, config->session_length.from, config->session_length.to))
        fail(c, "xhttp-session-id-table", SOLARIS_EINVAL, "sessionIDTable or sessionIDLength is too small");
}

/* Every request keeps its header block in one HEADERS frame (Chrome
 * profile). Xray would send any size and leave the limit to the server's
 * serverMaxHeaderBytes, so bound the largest request this record can build. */
static void fits(compiler_t *c, const solaris_xhttp_config_t *config)
{
    size_t count = 4u + XHTTP_MASQUERADE_FIELDS + config->header_count + 7u, bytes = XHTTP_MASQUERADE_BYTES + 64u;
    for (size_t i = 0u; i < config->header_count; ++i)
        bytes += strlen(config->header_text + config->headers[i].name) + strlen(config->header_text + config->headers[i].value);
    size_t padding = (size_t)config->padding.to;
    if (config->padding_method == XHTTP_TOKENISH) padding = padding * 5u / 4u + 151u;
    size_t session = config->session_table[0] != '\0' ? (size_t)config->session_length.to : 36u;
    size_t url = 8u + XHTTP_HOST_MAX + strlen(config->path) + 2u * strlen(config->query);
    bytes += XHTTP_HOST_MAX + url + 3u * (session + 24u + 3u * XHTTP_KEY_MAX) + padding + 2u * XHTTP_KEY_MAX;
    if (config->data_placement == XHTTP_COOKIE || config->data_placement == XHTTP_HEADER) {
        size_t encoded = ((size_t)config->max_post.to * 4u + 2u) / 3u;
        size_t pieces = (encoded + (size_t)config->chunk.from - 1u) / (size_t)config->chunk.from;
        bytes += encoded + pieces * (XHTTP_KEY_MAX + 8u);
        if (config->data_placement == XHTTP_HEADER) count += pieces;
    }
    if (count > 64u || bytes > XHTTP_HEADER_BLOCK - 16u * 64u)
        fail(c, config->data_placement == XHTTP_COOKIE || config->data_placement == XHTTP_HEADER ?
            "xhttp-sc-max-each-post-bytes" : "xhttp-padding-bytes", SOLARIS_EOVERFLOW,
            "largest request headers would not fit one HTTP/2 HEADERS frame");
}

solaris_status_t solaris_xhttp_compile(const solaris_config_view_t *view, const solaris_config_sink_t *sink,
    int tls, int reality, solaris_budget_t *budget, void **out)
{
    (void)reality;
    solaris_xhttp_config_t *config = solaris_memory_allocate(budget, sizeof(*config));
    if (config == NULL) return SOLARIS_ENOMEM;
    memset(config, 0, sizeof(*config)); *out = config;
    compiler_t compiler = {view, sink, SOLARIS_OK}, *c = &compiler;
    /* XHTTP over TLS/REALITY negotiates HTTP/2; plaintext would be HTTP/1.1. */
    if (!tls) fail(c, "network", SOLARIS_ENOTSUP, "XHTTP requires TLS or REALITY (HTTP/2 only)");
    static const char *const modes[] = {"auto", "packet-up", "stream-up", "stream-one"};
    static const uint32_t mode_values[] = {XHTTP_AUTO, XHTTP_PACKET_UP, XHTTP_STREAM_UP, XHTTP_STREAM_ONE};
    config->mode = choice(c, "xhttp-mode", modes, mode_values, 4u, XHTTP_AUTO, NULL);
    headers(c, config);
    int padding_present = 0;
    config->padding = range(c, "xhttp-padding-bytes", &padding_present);
    if (padding_present && (config->padding.from != 0 || config->padding.to != 0) &&
        (config->padding.from <= 0 || config->padding.to <= 0))
        fail(c, "xhttp-padding-bytes", SOLARIS_EINVAL, "padding cannot be disabled");
    if (config->padding.to == 0) config->padding = (solaris_xhttp_range_t){100, 1000};
    /* Padding rides in one request header; keep it below one HEADERS frame. */
    if (config->padding.to > 4096) fail(c, "xhttp-padding-bytes", SOLARIS_EOVERFLOW, "padding above 4096 bytes is not supported");
    c->rc = solaris_config_first(c->rc, solaris_config_bool(view, "xhttp-padding-obfs-mode", 0, &config->obfs, sink));
    (void)key(c, "xhttp-padding-key", config->padding_key, "x_padding");
    (void)key(c, "xhttp-padding-header", config->padding_header, "X-Padding");
    static const char *const places[] = {"queryInHeader", "header", "cookie", "query"};
    static const uint32_t place_values[] = {XHTTP_QUERY_IN_HEADER, XHTTP_HEADER, XHTTP_COOKIE, XHTTP_QUERY};
    config->padding_placement = choice(c, "xhttp-padding-placement", places, place_values, 4u, XHTTP_QUERY_IN_HEADER, NULL);
    static const char *const methods[] = {"repeat-x", "tokenish"};
    static const uint32_t method_values[] = {XHTTP_REPEAT_X, XHTTP_TOKENISH};
    config->padding_method = choice(c, "xhttp-padding-method", methods, method_values, 2u, XHTTP_REPEAT_X, NULL);

    static const char *const data_places[] = {"auto", "body", "cookie", "header"};
    static const uint32_t data_values[] = {XHTTP_DATA_AUTO, XHTTP_BODY, XHTTP_COOKIE, XHTTP_HEADER};
    config->data_placement = choice(c, "xhttp-uplink-data-placement", data_places, data_values, 4u, XHTTP_DATA_AUTO, NULL);
    if ((config->data_placement == XHTTP_COOKIE || config->data_placement == XHTTP_HEADER) && config->mode != XHTTP_PACKET_UP)
        fail(c, "xhttp-uplink-data-placement", SOLARIS_EINVAL, "cookie and header uplink data need xhttp-mode=packet-up");
    if (!text(c, "xhttp-uplink-http-method", config->method, sizeof(config->method)) || config->method[0] == '\0')
        memcpy(config->method, "POST", 5u);
    for (char *p = config->method; *p != '\0'; ++p) if (*p >= 'a' && *p <= 'z') *p = (char)(*p - 'a' + 'A');
    if (!token(config->method)) fail(c, "xhttp-uplink-http-method", SOLARIS_EINVAL, "expected an HTTP method token");
    else if (!strcmp(config->method, "GET") && config->mode != XHTTP_PACKET_UP)
        fail(c, "xhttp-uplink-http-method", SOLARIS_EINVAL, "GET uplink needs xhttp-mode=packet-up");

    static const char *const meta[] = {"path", "cookie", "header", "query"};
    static const uint32_t meta_values[] = {XHTTP_PATH, XHTTP_COOKIE, XHTTP_HEADER, XHTTP_QUERY};
    config->session_placement = choice(c, "xhttp-session-id-placement", meta, meta_values, 4u, XHTTP_PATH, NULL);
    config->seq_placement = choice(c, "xhttp-seq-placement", meta, meta_values, 4u, XHTTP_PATH, NULL);
    (void)key(c, "xhttp-session-id-key", config->session_key,
        config->session_placement == XHTTP_HEADER ? "X-Session" : config->session_placement == XHTTP_PATH ? "" : "x_session");
    (void)key(c, "xhttp-seq-key", config->seq_key,
        config->seq_placement == XHTTP_HEADER ? "X-Seq" : config->seq_placement == XHTTP_PATH ? "" : "x_seq");
    (void)key(c, "xhttp-uplink-data-key", config->data_key,
        config->data_placement == XHTTP_COOKIE ? "x_data" : config->data_placement == XHTTP_BODY ? "" : "X-Data");
    session(c, config);
    path(c, config);
    host(c, config);
    c->rc = solaris_config_first(c->rc, solaris_config_bool(view, "xhttp-no-grpc-header", 0, &config->no_grpc, sink));

    config->max_post = range(c, "xhttp-sc-max-each-post-bytes", NULL);
    if (config->max_post.to == 0) config->max_post = (solaris_xhttp_range_t){1000000, 1000000};
    else if (config->max_post.from <= 0)
        fail(c, "xhttp-sc-max-each-post-bytes", SOLARIS_EINVAL, "scMaxEachPostBytes must be above 0");
    config->min_interval = range(c, "xhttp-sc-min-posts-interval-ms", NULL);
    if (config->min_interval.to == 0) config->min_interval = (solaris_xhttp_range_t){30, 30};
    config->chunk = range(c, "xhttp-uplink-chunk-size", NULL);
    if (config->chunk.to == 0) {
        if (config->data_placement == XHTTP_COOKIE) config->chunk = (solaris_xhttp_range_t){2048, 3072};
        else if (config->data_placement == XHTTP_HEADER) config->chunk = (solaris_xhttp_range_t){3000, 4000};
        else config->chunk = config->max_post;
    } else if (config->chunk.from < 64) config->chunk = (solaris_xhttp_range_t){64, config->chunk.to > 64 ? config->chunk.to : 64};

    int xmux = 0;
    for (size_t i = 0u; i < sizeof(xmux_fields) / sizeof(*xmux_fields); ++i)
        xmux |= solaris_config_get(view, xmux_fields[i]) != NULL;
    config->concurrency = range(c, "xhttp-xmux-max-concurrency", NULL);
    config->connections = range(c, "xhttp-xmux-max-connections", NULL);
    config->reuse = range(c, "xhttp-xmux-c-max-reuse-times", NULL);
    config->requests = range(c, "xhttp-xmux-h-max-request-times", NULL);
    config->reusable = range(c, "xhttp-xmux-h-max-reusable-secs", NULL);
    char keepalive[24];
    if (text(c, "xhttp-xmux-h-keep-alive-period", keepalive, sizeof(keepalive)) && keepalive[0] != '\0' &&
        !parse_int(keepalive, strlen(keepalive), -86400 * 365, 86400 * 365, &config->keepalive_seconds))
        fail(c, "xhttp-xmux-h-keep-alive-period", SOLARIS_EINVAL, "expected seconds; negative disables keepalive");
    if (config->connections.to > 0 && config->concurrency.to > 0)
        fail(c, "xhttp-xmux-max-connections", SOLARIS_EINVAL, "maxConnections cannot be used with maxConcurrency");
    if (!xmux) {
        config->connections = (solaris_xhttp_range_t){3, 3};
        config->requests = (solaris_xhttp_range_t){600, 900};
        config->reusable = (solaris_xhttp_range_t){1800, 3000};
    }
    if (c->rc == SOLARIS_OK) fits(c, config);
    return c->rc;
}

static void free_config(void *config) { solaris_memory_free(config); }
solaris_status_t solaris_xhttp_create(const void *config, const solaris_module_services_t *services,
    const solaris_proxy_transport_t *secure, void **state);
solaris_status_t solaris_xhttp_open(void *state, const solaris_dialer_options_t *options,
    const solaris_stream_callbacks_t *callbacks, void *context, solaris_stream_t **out);
void solaris_xhttp_retain(void *state);
void solaris_xhttp_retire(void *state);
void solaris_xhttp_release(void *state);
size_t solaris_xhttp_trim(void *state, uint32_t level);
const solaris_proxy_network_module_t solaris_proxy_network_xhttp = {
    .name = "xhttp", .fields = fields, .field_count = sizeof(fields) / sizeof(*fields),
    .compile = solaris_xhttp_compile, .free_config = free_config, .create = solaris_xhttp_create,
    .open = solaris_xhttp_open, .retain = solaris_xhttp_retain, .retire = solaris_xhttp_retire,
    .release = solaris_xhttp_release, .trim = solaris_xhttp_trim
};
