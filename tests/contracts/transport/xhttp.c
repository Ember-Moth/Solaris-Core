#include "transport/xhttp/internal.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* nghttp2's HPACK Huffman size, an independent reference (lib/nghttp2_hd.h). */
size_t nghttp2_hd_huff_encode_count(const uint8_t *src, size_t len);

#define CHECK(x) do { if (!(x)) { fprintf(stderr, "%s:%d: %s\n", __FILE__, __LINE__, #x); abort(); } } while (0)

/* Deterministic, well-mixed test entropy (splitmix64). */
static uint64_t state = 0x9e3779b97f4a7c15u;
static solaris_status_t random_bytes(void *context, uint8_t *out, size_t size)
{
    (void)context;
    for (size_t i = 0u; i < size; ++i) {
        uint64_t z = (state += 0x9e3779b97f4a7c15u);
        z = (z ^ (z >> 30)) * 0xbf58476d1ce4e5b9u; z = (z ^ (z >> 27)) * 0x94d049bb133111ebu;
        out[i] = (uint8_t)(z ^ (z >> 31));
    }
    return SOLARIS_OK;
}
static const solaris_crypto_source_t crypto = {NULL, random_bytes, NULL};
static solaris_budget_t *budget;

static solaris_xhttp_config_t *compile(const char *const (*pairs)[2], size_t count, solaris_status_t expected)
{
    solaris_config_field_t fields[32];
    CHECK(count <= 32u);
    for (size_t i = 0u; i < count; ++i)
        fields[i] = (solaris_config_field_t){.name = pairs[i][0], .line = 1u, .column = 1u,
            .value = {.kind = SOLARIS_CONFIG_STRING, .line = 1u, .column = 1u,
                      .value.string = {pairs[i][1], strlen(pairs[i][1])}}};
    solaris_config_view_t view = {.kind = SOLARIS_CONFIG_MAP, .line = 1u, .column = 1u};
    view.value.map.fields = fields; view.value.map.count = count;
    void *out = NULL;
    solaris_status_t rc = solaris_xhttp_compile(&view, NULL, 1, 0, budget, &out);
    if (rc != expected) fprintf(stderr, "compile returned %d, expected %d\n", rc, expected);
    CHECK(rc == expected);
    if (rc != SOLARIS_OK) { solaris_memory_free(out); return NULL; }
    return out;
}
static const char *field(const solaris_xhttp_request_t *r, const char *name)
{
    for (size_t i = 0u; i < r->count; ++i)
        if (!strcmp(r->fields[i].name, name)) return r->fields[i].value;
    return NULL;
}
static size_t index_of(const solaris_xhttp_request_t *r, const char *name)
{
    for (size_t i = 0u; i < r->count; ++i)
        if (!strcmp(r->fields[i].name, name)) return i;
    return SIZE_MAX;
}
static solaris_xhttp_request_t *build(const solaris_xhttp_config_t *config, const solaris_xhttp_target_t *target)
{
    solaris_xhttp_request_t *r = solaris_memory_allocate(budget, sizeof(*r));
    CHECK(r != NULL);
    CHECK(solaris_xhttp_request_build(config, "edge.example", &crypto, target, r) == SOLARIS_OK);
    return r;
}

static void ranges(void)
{
    const struct { const char *text; int32_t from, to; solaris_status_t rc; } cases[] = {
        {"16-32", 16, 32, SOLARIS_OK}, {"32-16", 16, 32, SOLARIS_OK}, {"7", 7, 7, SOLARIS_OK}, {"", 0, 0, SOLARIS_OK},
        {"-1", -1, -1, SOLARIS_OK}, {"-5--1", -5, -1, SOLARIS_OK}, {"-1-5", -1, 5, SOLARIS_OK},
        {"a", 0, 0, SOLARIS_EINVAL}, {"1-", 0, 0, SOLARIS_EINVAL}, {"1-2-3", 0, 0, SOLARIS_EINVAL},
        {"2147483648", 0, 0, SOLARIS_EINVAL}, {"+1", 0, 0, SOLARIS_EINVAL}
    };
    for (size_t i = 0u; i < sizeof(cases) / sizeof(*cases); ++i) {
        solaris_xhttp_range_t r;
        CHECK(solaris_xhttp_parse_range(cases[i].text, &r) == cases[i].rc);
        if (cases[i].rc == SOLARIS_OK) CHECK(r.from == cases[i].from && r.to == cases[i].to);
    }
    /* RandBetween is [from, to) when to - from > 1, otherwise from. */
    int32_t value;
    CHECK(solaris_xhttp_between(&crypto, (solaris_xhttp_range_t){5, 5}, &value) == SOLARIS_OK && value == 5);
    CHECK(solaris_xhttp_between(&crypto, (solaris_xhttp_range_t){5, 6}, &value) == SOLARIS_OK && value == 5);
    unsigned seen[10] = {0};
    for (int i = 0; i < 5000; ++i) {
        CHECK(solaris_xhttp_between(&crypto, (solaris_xhttp_range_t){0, 10}, &value) == SOLARIS_OK);
        CHECK(value >= 0 && value < 10); seen[value]++;
    }
    for (int i = 0; i < 10; ++i) CHECK(seen[i] > 350u);
    for (int i = 0; i < 1000; ++i) {
        CHECK(solaris_xhttp_between(&crypto, (solaris_xhttp_range_t){-3, 3}, &value) == SOLARIS_OK);
        CHECK(value >= -3 && value < 3);
    }
}

static void padding(void)
{
    char out[8192];
    CHECK(solaris_xhttp_padding(&crypto, XHTTP_REPEAT_X, 37, out, sizeof(out)) == SOLARIS_OK);
    CHECK(strlen(out) == 37u && strspn(out, "X") == 37u);
    CHECK(solaris_xhttp_padding(&crypto, XHTTP_REPEAT_X, 0, out, sizeof(out)) == SOLARIS_OK && out[0] == '\0');
    CHECK(solaris_xhttp_padding(&crypto, XHTTP_REPEAT_X, 10, out, 10u) == SOLARIS_EMSGSIZE);
    static const char base62[] = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz";
    /* The Huffman length agrees with nghttp2's HPACK encoder. */
    for (size_t length = 1u; length < 600u; length += 7u) {
        uint8_t bytes[600];
        CHECK(random_bytes(NULL, bytes, length) == SOLARIS_OK);
        for (size_t i = 0u; i < length; ++i) out[i] = base62[bytes[i] % 62u];
        CHECK(solaris_xhttp_huffman_length(out, length) == nghttp2_hd_huff_encode_count((const uint8_t *)out, length));
    }
    /* tokenish: base62 (plus X/Z adjustments) within 2 bytes of the target. */
    for (int32_t target = 1; target <= 4096; target += target < 200 ? 1 : 97) {
        CHECK(solaris_xhttp_padding(&crypto, XHTTP_TOKENISH, target, out, sizeof(out)) == SOLARIS_OK);
        size_t length = strlen(out);
        CHECK(length > 0u && strspn(out, base62) == length);
        long huffman = (long)nghttp2_hd_huff_encode_count((const uint8_t *)out, length);
        CHECK(huffman >= target - 2 && huffman <= target + 2);
    }
}

static void sessions(void)
{
    const char *const none[][2] = {{"xhttp-mode", "auto"}};
    solaris_xhttp_config_t *config = compile(none, 1u, SOLARIS_OK);
    char id[64];
    CHECK(solaris_xhttp_session_id(config, &crypto, id, sizeof(id)) == SOLARIS_OK);
    CHECK(strlen(id) == 36u && id[8] == '-' && id[13] == '-' && id[14] == '4' && id[18] == '-' && id[23] == '-');
    CHECK(strchr("89ab", id[19]) != NULL && strspn(id, "0123456789abcdef-") == 36u);
    solaris_memory_free(config);
    const char *const table[][2] = {{"xhttp-session-id-table", "number"}, {"xhttp-session-id-length", "12-14"}};
    config = compile(table, 2u, SOLARIS_OK);
    for (int i = 0; i < 200; ++i) {
        CHECK(solaris_xhttp_session_id(config, &crypto, id, sizeof(id)) == SOLARIS_OK);
        CHECK((strlen(id) == 12u || strlen(id) == 13u) && strspn(id, "0123456789") == strlen(id));
    }
    solaris_memory_free(config);
    /* 10^9 + 10^10 > 2^31, but 16^4..16^5 is not enough room. */
    const char *const small[][2] = {{"xhttp-session-id-table", "hex"}, {"xhttp-session-id-length", "4-5"}};
    CHECK(compile(small, 2u, SOLARIS_EINVAL) == NULL);
    const char *const spaced[][2] = {{"xhttp-session-id-table", "ab cd"}, {"xhttp-session-id-length", "20"}};
    CHECK(compile(spaced, 2u, SOLARIS_EINVAL) == NULL);
}

static void defaults(void)
{
    solaris_xhttp_config_t *config = compile(NULL, 0u, SOLARIS_OK);
    CHECK(config->mode == XHTTP_AUTO && !strcmp(config->path, "/") && config->query[0] == '\0');
    CHECK(config->padding.from == 100 && config->padding.to == 1000 && !config->obfs);
    CHECK(!strcmp(config->padding_key, "x_padding") && !strcmp(config->padding_header, "X-Padding"));
    CHECK(config->padding_placement == XHTTP_QUERY_IN_HEADER && config->padding_method == XHTTP_REPEAT_X);
    CHECK(!strcmp(config->method, "POST") && config->data_placement == XHTTP_DATA_AUTO && !strcmp(config->data_key, "X-Data"));
    CHECK(config->max_post.from == 1000000 && config->max_post.to == 1000000);
    CHECK(config->min_interval.from == 30 && config->min_interval.to == 30);
    CHECK(config->chunk.from == 1000000 && config->chunk.to == 1000000);
    /* Xray's XMUX defaults apply only when no xmux field is present. */
    CHECK(config->connections.from == 3 && config->connections.to == 3 && config->concurrency.to == 0);
    CHECK(config->requests.from == 600 && config->requests.to == 900);
    CHECK(config->reusable.from == 1800 && config->reusable.to == 3000 && config->reuse.to == 0 && config->keepalive_seconds == 0);
    solaris_memory_free(config);
    const char *const keepalive[][2] = {{"xhttp-xmux-h-keep-alive-period", "-1"}};
    config = compile(keepalive, 1u, SOLARIS_OK);
    CHECK(config->keepalive_seconds == -1 && config->connections.to == 0 && config->requests.to == 0 && config->reusable.to == 0);
    solaris_memory_free(config);
    const char *const chunks[][2] = {{"xhttp-uplink-chunk-size", "10-20"}, {"xhttp-sc-min-posts-interval-ms", "0"},
        {"xhttp-padding-bytes", "0"}};
    config = compile(chunks, 3u, SOLARIS_OK);
    CHECK(config->chunk.from == 64 && config->chunk.to == 64);
    CHECK(config->min_interval.from == 30 && config->padding.from == 100);
    solaris_memory_free(config);
    const char *const cookie[][2] = {{"xhttp-mode", "packet-up"}, {"xhttp-uplink-data-placement", "cookie"},
        {"xhttp-sc-max-each-post-bytes", "2000"}};
    config = compile(cookie, 3u, SOLARIS_OK);
    CHECK(config->chunk.from == 2048 && config->chunk.to == 3072 && !strcmp(config->data_key, "x_data"));
    solaris_memory_free(config);
}

static void stream_requests(void)
{
    solaris_xhttp_config_t *config = compile(NULL, 0u, SOLARIS_OK);
    /* stream-one: sessionless POST, gRPC type, no length, Chrome fetch headers. */
    solaris_xhttp_target_t one = {.method = "POST", .content_length = -1, .grpc = 1};
    solaris_xhttp_request_t *r = build(config, &one);
    CHECK(!strcmp(r->fields[0].name, ":method") && !strcmp(r->fields[0].value, "POST"));
    CHECK(!strcmp(field(r, ":authority"), "edge.example") && !strcmp(field(r, ":scheme"), "https"));
    CHECK(!strcmp(field(r, ":path"), "/") && !strcmp(field(r, "content-type"), "application/grpc"));
    CHECK(field(r, "content-length") == NULL && field(r, "cookie") == NULL);
    CHECK(strstr(field(r, "user-agent"), "Chrome/159.0.0.0") != NULL && !strcmp(field(r, "sec-fetch-mode"), "cors"));
    CHECK(!strcmp(field(r, "sec-ch-ua"), "\"Google Chrome\";v=\"159\", \"Not/A)Brand\";v=\"8\", \"Chromium\";v=\"159\""));
    CHECK(!strcmp(field(r, "accept"), "*/*") && !strcmp(field(r, "priority"), "u=1, i"));
    /* The default padding rides in Referer's x_padding of the bare URL. */
    const char *referer = field(r, "referer");
    CHECK(!strncmp(referer, "https://edge.example/?x_padding=", 32u));
    size_t pad = strlen(referer + 32);
    CHECK(pad >= 100u && pad < 1000u && strspn(referer + 32, "X") == pad);
    CHECK(index_of(r, "content-type") < index_of(r, "referer") && index_of(r, "priority") == r->count - 1u);
    solaris_memory_free(r);
    /* stream-up/packet-up download: GET with the session in the path. */
    solaris_xhttp_target_t get = {.session = "S1", .content_length = 0};
    r = build(config, &get);
    CHECK(!strcmp(field(r, ":method"), "GET") && !strcmp(field(r, ":path"), "/S1"));
    CHECK(field(r, "content-type") == NULL && field(r, "content-length") == NULL);
    solaris_memory_free(r);
    /* packet-up upload: seq after the session; Go sends the body length. */
    solaris_xhttp_target_t post = {.method = "POST", .session = "S1", .seq = "7", .content_length = 10};
    r = build(config, &post);
    CHECK(!strcmp(field(r, ":path"), "/S1/7") && !strcmp(field(r, "content-length"), "10") && field(r, "content-type") == NULL);
    solaris_memory_free(r);
    solaris_memory_free(config);

    /* Paths are escaped like Go's url.URL.EscapedPath; the raw query is kept. */
    const char *const escaped[][2] = {{"xhttp-path", "a b/\xc3\xbc!?k=v&x=%41"}};
    config = compile(escaped, 1u, SOLARIS_OK);
    CHECK(!strcmp(config->path, "/a%20b/%C3%BC%21/") && !strcmp(config->query, "k=v&x=%41"));
    r = build(config, &get);
    CHECK(!strcmp(field(r, ":path"), "/a%20b/%C3%BC%21/S1?k=v&x=%41"));
    CHECK(!strncmp(field(r, "referer"), "https://edge.example/a%20b/%C3%BC%21/?x_padding=", 48u));
    solaris_memory_free(r);
    solaris_memory_free(config);

    /* Configured headers, then the masquerade: Set overrides, defaults fill gaps. */
    const char *const headers[][2] = {{"xhttp-headers", "X-Custom: one|Accept: text/plain|Accept-Language: zh|Cookie: a=b"}};
    config = compile(headers, 1u, SOLARIS_OK);
    r = build(config, &one);
    CHECK(!strcmp(field(r, "x-custom"), "one") && !strcmp(field(r, "accept"), "text/plain"));
    CHECK(!strcmp(field(r, "accept-language"), "en-US,en;q=0.9") && !strcmp(field(r, "cookie"), "a=b"));
    solaris_memory_free(r);
    solaris_memory_free(config);
    const char *const agent[][2] = {{"xhttp-headers", "User-Agent: probe/1"}};
    config = compile(agent, 1u, SOLARIS_OK);
    r = build(config, &one);
    CHECK(!strcmp(field(r, "user-agent"), "probe/1") && field(r, "sec-ch-ua") == NULL && field(r, "accept") == NULL);
    solaris_memory_free(r);
    solaris_memory_free(config);
    const char *const grpc[][2] = {{"xhttp-no-grpc-header", "true"}};
    config = compile(grpc, 1u, SOLARIS_OK);
    r = build(config, &one);
    CHECK(field(r, "content-type") == NULL);
    solaris_memory_free(r);
    solaris_memory_free(config);
}

static void placements(void)
{
    /* Obfuscated header padding, session header, seq query merged and sorted. */
    const char *const a[][2] = {{"xhttp-mode", "packet-up"}, {"xhttp-path", "/h?z=2&keep=1"},
        {"xhttp-padding-obfs-mode", "true"}, {"xhttp-padding-header", "X-Pad"}, {"xhttp-padding-placement", "header"},
        {"xhttp-padding-method", "tokenish"}, {"xhttp-padding-bytes", "64-128"}, {"xhttp-session-id-placement", "header"},
        {"xhttp-seq-placement", "query"}, {"xhttp-uplink-data-placement", "header"}, {"xhttp-uplink-http-method", "get"},
        {"xhttp-sc-max-each-post-bytes", "3000"}, {"xhttp-uplink-chunk-size", "300-700"}};
    solaris_xhttp_config_t *config = compile(a, sizeof(a) / sizeof(*a), SOLARIS_OK);
    CHECK(!strcmp(config->path, "/h") && !strcmp(config->method, "GET") && !strcmp(config->session_key, "X-Session"));
    uint8_t data[2000];
    CHECK(random_bytes(NULL, data, sizeof(data)) == SOLARIS_OK);
    solaris_xhttp_target_t post = {.method = "GET", .session = "SID", .seq = "3", .data = data, .data_length = sizeof(data),
        .content_length = 0};
    solaris_xhttp_request_t *r = build(config, &post);
    CHECK(!strcmp(field(r, ":path"), "/h?keep=1&x_seq=3&z=2") && !strcmp(field(r, "x-session"), "SID"));
    CHECK(field(r, "referer") == NULL && field(r, "content-length") == NULL);
    long huffman = (long)nghttp2_hd_huff_encode_count((const uint8_t *)field(r, "x-pad"), strlen(field(r, "x-pad")));
    CHECK(huffman >= 62 && huffman <= 129);
    /* X-Data-<i> chunks, each 300..699 except the last, rebuild base64url. */
    char joined[4096] = "";
    size_t pieces = 0u, used = 0u;
    for (;; ++pieces) {
        char name[32];
        (void)snprintf(name, sizeof(name), "x-data-%zu", pieces);
        const char *value = field(r, name);
        if (value == NULL) break;
        size_t length = strlen(value);
        CHECK(length < 700u);
        (void)snprintf(name, sizeof(name), "x-data-%zu", pieces + 1u);
        if (field(r, name) != NULL) CHECK(length >= 300u);
        CHECK(used + length < sizeof(joined));
        memcpy(joined + used, value, length + 1u); used += length;
    }
    CHECK(pieces >= 3u && strlen(joined) == (sizeof(data) * 4u + 2u) / 3u && strspn(joined,
        "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_") == strlen(joined));
    solaris_memory_free(r);
    solaris_memory_free(config);

    /* Cookies in Xray's order: data, padding, session, seq. A bodyless POST
     * still sends content-length 0. */
    const char *const b[][2] = {{"xhttp-mode", "packet-up"}, {"xhttp-padding-obfs-mode", "true"},
        {"xhttp-padding-key", "pad"}, {"xhttp-padding-placement", "cookie"}, {"xhttp-session-id-placement", "cookie"},
        {"xhttp-session-id-key", "sid"}, {"xhttp-seq-placement", "cookie"}, {"xhttp-uplink-data-placement", "cookie"},
        {"xhttp-sc-max-each-post-bytes", "100"}, {"xhttp-padding-bytes", "5"}};
    config = compile(b, sizeof(b) / sizeof(*b), SOLARIS_OK);
    const uint8_t small[] = {0xfb, 0xff, 0x00};
    solaris_xhttp_target_t cookie = {.method = "POST", .session = "S", .seq = "0", .data = small, .data_length = 3u,
        .content_length = 0};
    r = build(config, &cookie);
    CHECK(!strcmp(field(r, "cookie"), "x_data_0=-_8A; pad=XXXXX; sid=S; x_seq=0"));
    CHECK(!strcmp(field(r, "content-length"), "0") && !strcmp(field(r, ":path"), "/"));
    solaris_memory_free(r);
    solaris_memory_free(config);

    /* Query padding re-encodes the configured query (url.Values.Encode). */
    const char *const c[][2] = {{"xhttp-mode", "stream-up"}, {"xhttp-path", "/q?a=b+c&b=%2F"},
        {"xhttp-padding-obfs-mode", "true"}, {"xhttp-padding-key", "qp"}, {"xhttp-padding-placement", "query"},
        {"xhttp-padding-bytes", "3"}, {"xhttp-session-id-placement", "query"}};
    config = compile(c, sizeof(c) / sizeof(*c), SOLARIS_OK);
    solaris_xhttp_target_t get = {.session = "S", .content_length = 0};
    r = build(config, &get);
    CHECK(!strcmp(field(r, ":path"), "/q/?a=b+c&b=%2F&qp=XXX&x_session=S"));
    solaris_memory_free(r);
    solaris_memory_free(config);

    /* queryInHeader under obfs uses the configured header and key. */
    const char *const d[][2] = {{"xhttp-padding-obfs-mode", "true"}, {"xhttp-padding-key", "k"},
        {"xhttp-padding-header", "Origin-Ref"}, {"xhttp-padding-bytes", "4"}, {"xhttp-path", "/qi"}};
    config = compile(d, sizeof(d) / sizeof(*d), SOLARIS_OK);
    r = build(config, &get);
    CHECK(!strcmp(field(r, "origin-ref"), "https://edge.example/qi/?k=XXXX") && field(r, "referer") == NULL);
    solaris_memory_free(r);
    solaris_memory_free(config);
}

static void errors(void)
{
    const char *const cases[][2] = {
        {"xhttp-mode", "stream-down"}, {"xhttp-padding-bytes", "0-10"}, {"xhttp-padding-bytes", "5000"},
        {"xhttp-padding-placement", "body"}, {"xhttp-padding-method", "zeros"}, {"xhttp-uplink-data-placement", "header"},
        {"xhttp-uplink-http-method", "GET"}, {"xhttp-uplink-http-method", "PO ST"}, {"xhttp-sc-max-each-post-bytes", "0-9"},
        {"xhttp-headers", "Host: x"}, {"xhttp-headers", "novalue"}, {"xhttp-headers", "User-Agent: firefox"},
        {"xhttp-headers", "Connection: close"}, {"xhttp-headers", "A: 1|a: 2"}, {"xhttp-headers", "Content-Length: 1"},
        {"xhttp-host", "bad host"}, {"xhttp-path", "/a?b#c"}, {"xhttp-xmux-h-keep-alive-period", "soon"},
        {"xhttp-xmux-max-concurrency", "x"}, {"xhttp-padding-key", "a b"}
    };
    for (size_t i = 0u; i < sizeof(cases) / sizeof(*cases); ++i) {
        const char *const one[][2] = {{cases[i][0], cases[i][1]}};
        solaris_config_field_t fields[1] = {{.name = one[0][0], .line = 1u, .column = 1u,
            .value = {.kind = SOLARIS_CONFIG_STRING, .line = 1u, .column = 1u, .value.string = {one[0][1], strlen(one[0][1])}}}};
        solaris_config_view_t view = {.kind = SOLARIS_CONFIG_MAP, .line = 1u, .column = 1u};
        view.value.map.fields = fields; view.value.map.count = 1u;
        void *out = NULL;
        solaris_status_t rc = solaris_xhttp_compile(&view, NULL, 1, 0, budget, &out);
        if (rc == SOLARIS_OK) fprintf(stderr, "accepted %s=%s\n", cases[i][0], cases[i][1]);
        CHECK(rc != SOLARIS_OK);
        solaris_memory_free(out);
    }
    const char *const both[][2] = {{"xhttp-xmux-max-connections", "2"}, {"xhttp-xmux-max-concurrency", "4"}};
    CHECK(compile(both, 2u, SOLARIS_EINVAL) == NULL);
    const char *const big[][2] = {{"xhttp-mode", "packet-up"}, {"xhttp-uplink-data-placement", "header"}};
    CHECK(compile(big, 2u, SOLARIS_EOVERFLOW) == NULL);
    void *out = NULL;
    CHECK(solaris_xhttp_compile(&(solaris_config_view_t){.kind = SOLARIS_CONFIG_MAP}, NULL, 0, 0, budget, &out) == SOLARIS_ENOTSUP);
    solaris_memory_free(out);
}

int main(void)
{
    CHECK(solaris_budget_create(64u * 1024u * 1024u, NULL, &budget) == SOLARIS_OK);
    ranges();
    padding();
    sessions();
    defaults();
    stream_requests();
    placements();
    errors();
    CHECK(solaris_budget_used(budget) == 0u);
    solaris_budget_release(budget);
    return 0;
}
