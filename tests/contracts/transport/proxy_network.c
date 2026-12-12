#include "solaris_builtin_modules.h"
#if SOLARIS_HAS_HTTP1_UPGRADE
#include "transport/upgrade/internal.h"
#endif
#if SOLARIS_HAS_GRPC
#include "transport/grpc/internal.h"
#endif
#include "contracts/io/buffer.h"
#include "contracts/io/network.h"
#include <openssl/sha.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define CHECK(x) do { if (!(x)) { fprintf(stderr, "%s:%d: %s\n", __FILE__, __LINE__, #x); abort(); } } while (0)

static solaris_budget_t *budget;
static uint64_t seed = 0x9e3779b97f4a7c15u;
static solaris_status_t random_bytes(void *context, uint8_t *out, size_t size)
{
    (void)context;
    for (size_t i = 0u; i < size; ++i) {
        uint64_t z = (seed += 0x9e3779b97f4a7c15u);
        z = (z ^ (z >> 30)) * 0xbf58476d1ce4e5b9u; z = (z ^ (z >> 27)) * 0x94d049bb133111ebu;
        out[i] = (uint8_t)(z ^ (z >> 31));
    }
    return SOLARIS_OK;
}
static solaris_config_view_t view_of(const char *const (*pairs)[2], size_t count, solaris_config_field_t *fields)
{
    for (size_t i = 0u; i < count; ++i)
        fields[i] = (solaris_config_field_t){.name = pairs[i][0], .line = 1u, .column = 1u,
            .value = {.kind = SOLARIS_CONFIG_STRING, .line = 1u, .column = 1u,
                      .value.string = {pairs[i][1], strlen(pairs[i][1])}}};
    solaris_config_view_t view = {.kind = SOLARIS_CONFIG_MAP, .line = 1u, .column = 1u};
    view.value.map.fields = fields; view.value.map.count = count;
    return view;
}
static solaris_buffer_t *bytes(const void *data, size_t size)
{
    solaris_buffer_t *out = NULL;
    CHECK(solaris_buffer_copy(budget, data, size, &out) == SOLARIS_OK);
    return out;
}

#if SOLARIS_HAS_HTTP1_UPGRADE
/* Buffers are not NUL-terminated; text checks use a bounded copy. */
static const char *text_of(const solaris_buffer_t *buffer)
{
    static char text[UPGRADE_RESPONSE_MAX];
    size_t length = solaris_buffer_length(buffer);
    CHECK(length < sizeof(text));
    memcpy(text, solaris_buffer_data(buffer), length); text[length] = '\0';
    return text;
}
static const char *const ws_names[] = {"ws-host", "ws-path", "ws-headers"};
static const char *const hu_names[] = {"httpupgrade-host", "httpupgrade-path", "httpupgrade-headers"};

static solaris_upgrade_config_t *upgrade(int websocket, int reality, const char *host, const char *path,
    const char *headers, solaris_status_t expected)
{
    const char *const *names = websocket ? ws_names : hu_names;
    const char *pairs[3][2];
    size_t count = 0u;
    if (host) { pairs[count][0] = names[0]; pairs[count++][1] = host; }
    if (path) { pairs[count][0] = names[1]; pairs[count++][1] = path; }
    if (headers) { pairs[count][0] = names[2]; pairs[count++][1] = headers; }
    solaris_config_field_t fields[3];
    solaris_config_view_t view = view_of((const char *const (*)[2])pairs, count, fields);
    void *out = NULL;
    solaris_status_t rc = solaris_upgrade_compile(&view, NULL, names, websocket, 1, reality, budget, &out);
    if (rc != expected) fprintf(stderr, "upgrade compile %s returned %d, expected %d\n", path ? path : "", rc, expected);
    CHECK(rc == expected);
    if (rc != SOLARIS_OK) { solaris_memory_free(out); return NULL; }
    return out;
}
static void upgrade_compile(void)
{
    static const struct { int websocket; const char *path, *target; } paths[] = {
        {1, NULL, "/"}, {1, "", "/"}, {1, "p", "/p"}, {1, "/a b/%41?x=1&ed=2048", "/a%20b/A?x=1"},
        {1, "/e?ed=2048", "/e"}, {1, "/a(b)!*;=@:", "/a(b)!*;=@:"}, {1, "/%2Fx?q=%20", "/%2Fx?q=%20"},
        {1, "/\xe8\xb7\xaf", "/%E8%B7%AF"},
        {0, "/u", "/u"}, {0, "/q?a=1&ed=9&b", "/q%3Fa=1&b"}, {0, "/a%20b", "/a%2520b"}, {0, "x(y)", "/x%28y%29"},
    };
    for (size_t i = 0u; i < sizeof(paths) / sizeof(*paths); ++i) {
        solaris_upgrade_config_t *c = upgrade(paths[i].websocket, 0, NULL, paths[i].path, NULL, SOLARIS_OK);
        if (strcmp(c->target, paths[i].target) != 0) fprintf(stderr, "%s -> %s\n", paths[i].path, c->target);
        CHECK(!strcmp(c->target, paths[i].target));
        solaris_memory_free(c);
    }
    CHECK(upgrade(1, 0, NULL, "/%zz", NULL, SOLARIS_EINVAL) == NULL);
    CHECK(upgrade(1, 0, NULL, "/a#b", NULL, SOLARIS_EINVAL) == NULL);
    CHECK(upgrade(1, 0, NULL, "/a?b c", NULL, SOLARIS_EINVAL) == NULL);
    CHECK(upgrade(1, 0, "bad host", NULL, NULL, SOLARIS_EINVAL) == NULL);
    /* Xray: REALITY carries only TCP, XHTTP and gRPC. */
    CHECK(upgrade(1, 1, NULL, NULL, NULL, SOLARIS_ENOTSUP) == NULL);
    CHECK(upgrade(0, 1, NULL, NULL, NULL, SOLARIS_ENOTSUP) == NULL);
    static const char *const refused[] = {"Host: a", "host: a", "Connection: close", "Upgrade: h2c",
        "Sec-WebSocket-Protocol: x", "sec-websocket-key: x", "Content-Length: 1", "TE: trailers", "X: 1|x: 2",
        "Bad Name: 1", "NoColon", "X: a\x01"};
    for (size_t i = 0u; i < sizeof(refused) / sizeof(*refused); ++i) CHECK(upgrade(1, 0, NULL, NULL, refused[i], SOLARIS_EINVAL) == NULL);
    CHECK(upgrade(1, 0, NULL, NULL, "User-Agent: firefox", SOLARIS_ENOTSUP) == NULL);
    solaris_upgrade_config_t *c = upgrade(0, 0, NULL, NULL, "User-Agent: chrome| X-A :b|Origin: https://o.example", SOLARIS_EINVAL);
    CHECK(c == NULL);
    c = upgrade(0, 0, NULL, NULL, "User-Agent: chrome|X-A: b c |Origin: https://o.example", SOLARIS_OK);
    CHECK(c->header_count == 2u && !strcmp(c->header_text + c->headers[0].value, "b c"));
    solaris_memory_free(c);
}

static void upgrade_host(void)
{
    static const struct { int tls; const char *host, *identity, *server; unsigned port; const char *expected; } cases[] = {
        {1, "", "edge.example", "192.0.2.1", 443u, "edge.example"},
        {1, "", "edge.example", "192.0.2.1", 8443u, "edge.example:8443"},
        {1, "cdn.example", "edge.example", "192.0.2.1", 8443u, "cdn.example:8443"},
        {1, "cdn.example:443", "edge.example", "192.0.2.1", 8443u, "cdn.example:443"},
        {1, "", "2001:db8::1", "2001:db8::1", 443u, "[2001:db8::1]"},
        {1, "2001:db8::2", "x", "192.0.2.1", 8443u, "[2001:db8::2]:8443"},
        {1, "[2001:db8::2]:9", "x", "192.0.2.1", 8443u, "[2001:db8::2]:9"},
        {0, "", "", "2001:db8::1", 80u, "[2001:db8::1]"},
        {0, "", "", "198.51.100.7", 8080u, "198.51.100.7:8080"},
        {0, "", "", "plain.example", 80u, "plain.example"},
    };
    for (size_t i = 0u; i < sizeof(cases) / sizeof(*cases); ++i) {
        solaris_upgrade_config_t config = {.tls = cases[i].tls, .websocket = 1};
        memcpy(config.host, cases[i].host, strlen(cases[i].host) + 1u);
        solaris_proxy_transport_t secure = {0};
        memcpy(secure.identity, cases[i].identity, strlen(cases[i].identity) + 1u);
        CHECK(solaris_address_parse(cases[i].server, (uint16_t)cases[i].port, &secure.server) == SOLARIS_OK);
        char out[UPGRADE_HOST_MAX + 8];
        CHECK(solaris_upgrade_host(&config, &secure, out, sizeof(out)) == SOLARIS_OK);
        if (strcmp(out, cases[i].expected) != 0) fprintf(stderr, "host %zu: %s\n", i, out);
        CHECK(!strcmp(out, cases[i].expected));
    }
}

static solaris_upgrade_network_t *network(solaris_upgrade_config_t *config, int tls, const char *host)
{
    solaris_upgrade_network_t *n = calloc(1u, sizeof(*n));
    CHECK(n != NULL);
    n->references = 1u; n->config = *config; n->config.tls = tls;
    n->crypto = (solaris_crypto_source_t){NULL, random_bytes, NULL};
    memcpy(n->host, host, strlen(host) + 1u);
    (void)snprintf(n->origin, sizeof(n->origin), "%s://%s", tls ? "https" : "http", host);
    return n;
}
/* Exact Chrome 159 opening handshake bytes. */
static void upgrade_request(void)
{
    solaris_upgrade_config_t *config = upgrade(1, 0, NULL, "/chat?x=1",
        "X-Forwarded-For: 192.0.2.1|Accept-Language: de-DE|Pragma:", SOLARIS_OK);
    solaris_upgrade_network_t *n = network(config, 1, "edge.example:8443");
    solaris_buffer_t *out = NULL;
    CHECK(solaris_upgrade_request(n, "dGhlIHNhbXBsZSBub25jZQ==", budget, &out) == SOLARIS_OK);
    const char *expected =
        "GET /chat?x=1 HTTP/1.1\r\n"
        "Host: edge.example:8443\r\n"
        "Connection: Upgrade\r\n"
        "Cache-Control: no-cache\r\n"
        "User-Agent: Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/159.0.0.0 Safari/537.36\r\n"
        "Upgrade: websocket\r\n"
        "Origin: https://edge.example:8443\r\n"
        "Sec-WebSocket-Version: 13\r\n"
        "Accept-Encoding: gzip, deflate, br, zstd\r\n"
        "Accept-Language: de-DE\r\n"
        "X-Forwarded-For: 192.0.2.1\r\n"
        "Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n"
        "Sec-WebSocket-Extensions: permessage-deflate; client_max_window_bits\r\n"
        "\r\n";
    if (solaris_buffer_length(out) != strlen(expected) || memcmp(solaris_buffer_data(out), expected, strlen(expected)))
        fprintf(stderr, "%.*s", (int)solaris_buffer_length(out), (const char *)solaris_buffer_data(out));
    CHECK(solaris_buffer_length(out) == strlen(expected) && !memcmp(solaris_buffer_data(out), expected, strlen(expected)));
    solaris_buffer_release(out);
    free(n); solaris_memory_free(config);
    /* Plain HTTP advertises neither br nor zstd. */
    config = upgrade(0, 0, NULL, NULL, NULL, SOLARIS_OK);
    n = network(config, 0, "plain.example");
    CHECK(solaris_upgrade_request(n, "dGhlIHNhbXBsZSBub25jZQ==", budget, &out) == SOLARIS_OK);
    const char *plain = text_of(out);
    CHECK(strstr(plain, "\r\nOrigin: http://plain.example\r\n") != NULL);
    CHECK(strstr(plain, "\r\nAccept-Encoding: gzip, deflate\r\nAccept-Language: en-US,en;q=0.9\r\n") != NULL);
    CHECK(strstr(plain, "\r\nPragma: no-cache\r\nCache-Control: no-cache\r\n") != NULL);
    solaris_buffer_release(out);
    free(n); solaris_memory_free(config);
}

static solaris_status_t response(const char *head, const char *accept)
{ return solaris_upgrade_response((const uint8_t *)head, strlen(head), accept); }
static void upgrade_response(void)
{
    /* RFC 6455 1.3 sample key and accept. */
    const char *accept = "s3pPLMBiTxaQ9kYGzzhZRbK+xOo=";
#define OK101 "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n"
    CHECK(response(OK101 "Sec-WebSocket-Accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo=\r\n\r\n", accept) == SOLARIS_OK);
    CHECK(response("HTTP/1.1 101 \r\nupgrade:WebSocket\r\nconnection: keep-alive, upgrade\r\nSec-WebSocket-Accept:  s3pPLMBiTxaQ9kYGzzhZRbK+xOo= \r\n\r\n", accept) == SOLARIS_OK);
    CHECK(response("HTTP/1.1 101\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo=\r\n\r\n", accept) == SOLARIS_OK);
    CHECK(response(OK101 "Sec-WebSocket-Accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOx=\r\n\r\n", accept) == SOLARIS_EIO);
    CHECK(response(OK101 "\r\n", accept) == SOLARIS_EIO);
    CHECK(response(OK101 "\r\n", NULL) == SOLARIS_OK);
    CHECK(response(OK101 "Sec-WebSocket-Accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo=\r\nSec-WebSocket-Accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo=\r\n\r\n", accept) == SOLARIS_EIO);
    /* The deflate offer is fingerprint only; acceptance cannot be honoured. */
    CHECK(response(OK101 "Sec-WebSocket-Accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo=\r\nSec-WebSocket-Extensions: permessage-deflate\r\n\r\n", accept) == SOLARIS_ENOTSUP);
    CHECK(response(OK101 "Sec-WebSocket-Extensions: permessage-deflate\r\n\r\n", NULL) == SOLARIS_ENOTSUP);
    CHECK(response(OK101 "Sec-WebSocket-Accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo=\r\nSec-WebSocket-Protocol: chat\r\n\r\n", accept) == SOLARIS_EIO);
    CHECK(response("HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n\r\n", NULL) == SOLARIS_EIO);
    CHECK(response("HTTP/1.1 200 OK\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n", NULL) == SOLARIS_EIO);
    CHECK(response("HTTP/1.0 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n", NULL) == SOLARIS_EIO);
    CHECK(response("HTTP/1.1 101 Switching Protocols\r\nUpgrade: h2c\r\nConnection: Upgrade\r\n\r\n", NULL) == SOLARIS_EIO);
    CHECK(response("HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n", NULL) == SOLARIS_EIO);
    CHECK(response("HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: keep-alive\r\n\r\n", NULL) == SOLARIS_EIO);
    CHECK(response("HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n folded\r\n\r\n", NULL) == SOLARIS_EIO);
    CHECK(response("HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nNoColon\r\n\r\n", NULL) == SOLARIS_EIO);
    CHECK(response("HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\nConnection: Upgrade\r\n\r\n", NULL) == SOLARIS_EIO);
#undef OK101
}

typedef struct codec_run { const solaris_stream_codec_ops_t *ops; void *state; } codec_run_t;
static codec_run_t start(const solaris_stream_codec_ops_t *ops, solaris_upgrade_network_t *n, char key[32])
{
    codec_run_t run = {ops, NULL};
    CHECK(ops->create(n, budget, &run.state) == SOLARIS_OK && n->references == 2u);
    solaris_buffer_t *preface = NULL;
    CHECK(ops->start(run.state, &preface) == SOLARIS_OK && preface != NULL);
    const char *text = text_of(preface), *at = strstr(text, "Sec-WebSocket-Key: ");
    CHECK(at != NULL && strlen(at) > 19u + 24u);
    memcpy(key, at + 19, 24u); key[24] = '\0';
    solaris_buffer_release(preface);
    CHECK(!ops->ready(run.state));
    return run;
}
/* Feeds wire bytes as the filter does: whole remainder each step. */
static solaris_status_t feed(codec_run_t *run, const uint8_t *wire, size_t size, uint8_t *plain, size_t *plain_length)
{
    size_t at = 0u;
    while (at < size) {
        size_t used = 0u;
        solaris_buffer_t *out = NULL;
        solaris_status_t rc = run->ops->decode(run->state, wire + at, size - at, &used, &out);
        if (rc != SOLARIS_OK) { CHECK(out == NULL || rc != SOLARIS_EAGAIN); solaris_buffer_release(out); return rc; }
        CHECK(used != 0u || out != NULL);
        if (out != NULL) {
            memcpy(plain + *plain_length, solaris_buffer_data(out), solaris_buffer_length(out));
            *plain_length += solaris_buffer_length(out);
            solaris_buffer_release(out);
        }
        at += used;
    }
    return SOLARIS_OK;
}
static void handshake(codec_run_t *run, const char *key, int websocket)
{
    static const char guid[] = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11";
    char challenge[64], accept[32], head[256];
    uint8_t digest[SHA_DIGEST_LENGTH];
    memcpy(challenge, key, 24u); memcpy(challenge + 24u, guid, 36u);
    SHA1((const uint8_t *)challenge, 60u, digest);
    (void)solaris_upgrade_base64(digest, sizeof(digest), accept);
    int n = snprintf(head, sizeof(head), "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\n"
        "Connection: Upgrade\r\n%s%s%s\r\n", websocket ? "Sec-WebSocket-Accept: " : "", websocket ? accept : "",
        websocket ? "\r\n" : "");
    size_t used = 0u;
    solaris_buffer_t *out = NULL;
    /* Partial heads wait; the head ends one decode step without output. */
    CHECK(run->ops->decode(run->state, (const uint8_t *)head, (size_t)n - 1u, &used, &out) == SOLARIS_EAGAIN && out == NULL);
    CHECK(run->ops->decode(run->state, (const uint8_t *)head, (size_t)n, &used, &out) == SOLARIS_OK);
    CHECK(used == (size_t)n && out == NULL && run->ops->ready(run->state));
}
#if SOLARIS_HAS_WS
static void unmask(const uint8_t *frame, size_t size, uint8_t opcode, const void *payload, size_t length)
{
    size_t header = length > 65535u ? 10u : length > 125u ? 4u : 2u;
    CHECK(size == header + 4u + length && frame[0] == (0x80u | opcode) && (frame[1] & 0x80u) != 0u);
    if (length <= 125u) CHECK((frame[1] & 0x7fu) == length);
    else if (length <= 65535u) CHECK((frame[1] & 0x7fu) == 126u && ((size_t)frame[2] << 8 | frame[3]) == length);
    else {
        CHECK((frame[1] & 0x7fu) == 127u);
        uint64_t value = 0u;
        for (unsigned i = 0u; i < 8u; ++i) value = value << 8 | frame[2u + i];
        CHECK(value == length);
    }
    const uint8_t *mask = frame + header, *data = frame + header + 4u;
    for (size_t i = 0u; i < length; ++i) CHECK((uint8_t)(data[i] ^ mask[i & 3u]) == ((const uint8_t *)payload)[i]);
}
static void ws_codec(void)
{
    solaris_upgrade_config_t *config = upgrade(1, 0, NULL, NULL, NULL, SOLARIS_OK);
    solaris_upgrade_network_t *n = network(config, 1, "edge.example");
    char key[32];
    codec_run_t run = start(&solaris_upgrade_ws_codec, n, key);
    handshake(&run, key, 1);
    const solaris_stream_codec_ops_t *ops = run.ops;
    CHECK(ops->local_shutdown && ops->control != NULL);
    /* Client frames: one masked binary frame per write, fresh masks. */
    static uint8_t payload[70000], plain[140000];
    for (size_t i = 0u; i < sizeof(payload); ++i) payload[i] = (uint8_t)(i * 7u + 3u);
    static const size_t sizes[] = {0u, 1u, 125u, 126u, 65535u, 65536u, 70000u};
    uint8_t first_mask[4] = {0};
    for (size_t i = 0u; i < sizeof(sizes) / sizeof(*sizes); ++i) {
        solaris_buffer_t *in = bytes(payload, sizes[i]), *wire = NULL;
        solaris_slice_t slice = {in, 0u, sizes[i]};
        CHECK(ops->encode(run.state, &slice, &wire) == SOLARIS_OK);
        unmask(solaris_buffer_data(wire), solaris_buffer_length(wire), 2u, payload, sizes[i]);
        size_t header = sizes[i] > 65535u ? 10u : sizes[i] > 125u ? 4u : 2u;
        if (i == 1u) memcpy(first_mask, solaris_buffer_data(wire) + header, 4u);
        if (i == 2u) CHECK(memcmp(first_mask, solaris_buffer_data(wire) + header, 4u) != 0);
        solaris_buffer_release(wire); solaris_buffer_release(in);
    }
    /* Server frames: 7-, 16- and 64-bit lengths, a fragmented text message,
     * a ping between fragments; payload streams across arbitrary splits. */
    static uint8_t wire[140000];
    size_t used = 0u, expected = 0u;
    wire[used++] = 0x82u; wire[used++] = 5u; memcpy(wire + used, payload, 5u); used += 5u; expected += 5u;
    wire[used++] = 0x82u; wire[used++] = 126u; wire[used++] = 0x01u; wire[used++] = 0x00u;
    memcpy(wire + used, payload + 5u, 256u); used += 256u; expected += 256u;
    wire[used++] = 0x02u; wire[used++] = 127u;
    for (unsigned i = 0u; i < 8u; ++i) wire[used++] = (uint8_t)((uint64_t)66000u >> (56u - 8u * i));
    memcpy(wire + used, payload + 261u, 66000u); used += 66000u; expected += 66000u;
    wire[used++] = 0x89u; wire[used++] = 3u; memcpy(wire + used, "abc", 3u); used += 3u;
    wire[used++] = 0x80u; wire[used++] = 4u; memcpy(wire + used, payload + 66261u, 4u); used += 4u; expected += 4u;
    wire[used++] = 0x81u; wire[used++] = 0u;
    wire[used++] = 0x8au; wire[used++] = 0u;
    size_t got = 0u;
    for (size_t at = 0u, step = 1u; at < used; at += step, step = step * 3u % 4093u + 1u) {
        size_t end = at + step < used ? at + step : used;
        /* The filter keeps unconsumed bytes; emulate it with whole-prefix retries. */
        static uint8_t pending[140000];
        static size_t pending_length;
        memcpy(pending + pending_length, wire + at, end - at); pending_length += end - at;
        size_t offset = 0u;
        for (;;) {
            size_t consumed = 0u;
            solaris_buffer_t *out = NULL;
            if (offset == pending_length) break;
            solaris_status_t rc = ops->decode(run.state, pending + offset, pending_length - offset, &consumed, &out);
            if (rc == SOLARIS_EAGAIN) { CHECK(out == NULL); break; }
            CHECK(rc == SOLARIS_OK && (consumed != 0u || out != NULL));
            if (out != NULL) {
                memcpy(plain + got, solaris_buffer_data(out), solaris_buffer_length(out)); got += solaris_buffer_length(out);
                solaris_buffer_release(out);
            }
            offset += consumed;
        }
        memmove(pending, pending + offset, pending_length - offset); pending_length -= offset;
        if (end == used) CHECK(pending_length == 0u);
    }
    CHECK(got == expected && !memcmp(plain, payload, expected));
    CHECK(ops->finish(run.state) == SOLARIS_OK);
    /* The ping is answered by one masked pong, then nothing is pending. */
    solaris_buffer_t *control = NULL;
    CHECK(ops->control(run.state, &control) == SOLARIS_OK && control != NULL);
    unmask(solaris_buffer_data(control), solaris_buffer_length(control), 10u, "abc", 3u);
    solaris_buffer_release(control);
    CHECK(ops->control(run.state, &control) == SOLARIS_OK && control == NULL);
    /* A truncated frame fails at EOF. */
    static const uint8_t partial[] = {0x82u, 10u, 1u, 2u};
    size_t length = 0u;
    CHECK(feed(&run, partial, sizeof(partial), plain, &length) == SOLARIS_OK && length == 2u);
    CHECK(ops->finish(run.state) == SOLARIS_EIO);
    static const uint8_t rest[] = {3u, 4u, 5u, 6u, 7u, 8u, 9u, 10u};
    CHECK(feed(&run, rest, sizeof(rest), plain, &length) == SOLARIS_OK && ops->finish(run.state) == SOLARIS_OK);
    /* Close: echo the status code, no data afterwards either way. */
    static const uint8_t close_frame[] = {0x88u, 2u, 0x03u, 0xe8u};
    CHECK(feed(&run, close_frame, sizeof(close_frame), plain, &length) == SOLARIS_OK);
    CHECK(ops->control(run.state, &control) == SOLARIS_OK && control != NULL);
    unmask(solaris_buffer_data(control), solaris_buffer_length(control), 8u, "\x03\xe8", 2u);
    solaris_buffer_release(control);
    CHECK(ops->control(run.state, &control) == SOLARIS_OK && control == NULL);
    solaris_buffer_t *in = bytes("x", 1u), *out = NULL;
    solaris_slice_t slice = {in, 0u, 1u};
    CHECK(ops->encode(run.state, &slice, &out) == SOLARIS_ECLOSED && out == NULL);
    solaris_buffer_release(in);
    static const uint8_t after[] = {0x82u, 0u};
    CHECK(feed(&run, after, sizeof(after), plain, &length) == SOLARIS_EIO);
    ops->destroy(run.state);
    CHECK(n->references == 1u);
    /* Protocol errors from the server. */
    static const struct { uint8_t frame[4]; size_t size; } errors[] = {
        {{0x82u, 0x81u, 0u, 0u}, 2u},  /* masked */
        {{0xc2u, 0u}, 2u},             /* RSV1 without an extension */
        {{0x80u, 0u}, 2u},             /* continuation without a message */
        {{0x83u, 0u}, 2u},             /* reserved opcode */
        {{0x09u, 0u}, 2u},             /* fragmented control */
        {{0x89u, 126u, 0u, 126u}, 4u}, /* control above 125 bytes */
        {{0x88u, 1u, 3u}, 3u},         /* one-byte close payload */
        {{0x01u, 0u, 0x82u, 0u}, 4u},  /* new message inside a fragmented one */
    };
    for (size_t i = 0u; i < sizeof(errors) / sizeof(*errors); ++i) {
        run = start(&solaris_upgrade_ws_codec, n, key);
        handshake(&run, key, 1);
        length = 0u;
        CHECK(feed(&run, errors[i].frame, errors[i].size, plain, &length) == SOLARIS_EIO);
        run.ops->destroy(run.state);
    }
    /* Handshake failures. */
    run = start(&solaris_upgrade_ws_codec, n, key);
    static const char wrong[] = "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n"
        "Sec-WebSocket-Accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo=\r\n\r\n";
    size_t consumed = 0u;
    CHECK(run.ops->decode(run.state, (const uint8_t *)wrong, strlen(wrong), &consumed, &out) == SOLARIS_EIO);
    run.ops->destroy(run.state);
    run = start(&solaris_upgrade_ws_codec, n, key);
    static uint8_t huge[UPGRADE_RESPONSE_MAX];
    memset(huge, 'a', sizeof(huge));
    CHECK(run.ops->decode(run.state, huge, sizeof(huge), &consumed, &out) == SOLARIS_EMSGSIZE);
    run.ops->destroy(run.state);
    CHECK(n->references == 1u);
    free(n); solaris_memory_free(config);
}
#endif
#if SOLARIS_HAS_HTTPUPGRADE
static void httpupgrade_codec(void)
{
    solaris_upgrade_config_t *config = upgrade(0, 0, NULL, NULL, NULL, SOLARIS_OK);
    solaris_upgrade_network_t *n = network(config, 1, "edge.example");
    char key[32];
    codec_run_t run = start(&solaris_upgrade_httpupgrade_codec, n, key);
    CHECK(!run.ops->local_shutdown && run.ops->control == NULL);
    handshake(&run, key, 0);
    /* After the 101 the stream is raw in both directions. */
    uint8_t plain[16];
    size_t length = 0u;
    CHECK(feed(&run, (const uint8_t *)"\x82\x00raw", 5u, plain, &length) == SOLARIS_OK);
    CHECK(length == 5u && !memcmp(plain, "\x82\x00raw", 5u));
    solaris_buffer_t *in = bytes("upload", 6u), *out = NULL;
    solaris_slice_t slice = {in, 1u, 4u};
    CHECK(run.ops->encode(run.state, &slice, &out) == SOLARIS_OK);
    CHECK(solaris_buffer_length(out) == 4u && !memcmp(solaris_buffer_data(out), "ploa", 4u));
    solaris_buffer_release(out); solaris_buffer_release(in);
    CHECK(run.ops->finish(run.state) == SOLARIS_OK);
    run.ops->destroy(run.state);
    free(n); solaris_memory_free(config);
}
#endif
#endif

#if SOLARIS_HAS_GRPC
static void grpc_paths(void)
{
    static const struct { const char *service; int multi; const char *path; } cases[] = {
        {"", 0, "//Tun"}, {"svc", 0, "/svc/Tun"}, {"svc", 1, "/svc/TunMulti"}, {"a/b c", 0, "/a%2Fb%20c/Tun"},
        {"x$&+:=@~", 0, "/x$&+:=@~/Tun"}, {"/my/sample/t1|t2", 0, "/my/sample/t1"}, {"/my/sample/t1|t2", 1, "/my/sample/t2"},
        {"/my/sample/t1", 1, "/my/sample/t1"}, {"/x|y", 0, "//x"}, {"/a b/c;d/t", 0, "/a%20b/c%3Bd/t"}, {"/", 0, "//"},
    };
    for (size_t i = 0u; i < sizeof(cases) / sizeof(*cases); ++i) {
        char path[GRPC_PATH_MAX];
        CHECK(solaris_grpc_path(cases[i].service, cases[i].multi, path, sizeof(path)) == SOLARIS_OK);
        if (strcmp(path, cases[i].path) != 0) fprintf(stderr, "%s -> %s\n", cases[i].service, path);
        CHECK(!strcmp(path, cases[i].path));
    }
}
static solaris_grpc_config_t *grpc(const char *const (*pairs)[2], size_t count, solaris_status_t expected)
{
    solaris_config_field_t fields[8];
    solaris_config_view_t view = view_of(pairs, count, fields);
    void *out = NULL;
    solaris_status_t rc = solaris_grpc_compile(&view, NULL, 1, 0, budget, &out);
    CHECK(rc == expected);
    if (rc != SOLARIS_OK) { solaris_memory_free(out); return NULL; }
    return out;
}
static void grpc_compile(void)
{
    solaris_grpc_config_t *c = grpc(NULL, 0u, SOLARIS_OK);
    CHECK(!strcmp(c->path, "//Tun") && c->authority[0] == '\0' && c->user_agent[0] == '\0' && c->keepalive_ms == 0u);
    solaris_memory_free(c);
    const char *const keepalive[][2] = {{"grpc-idle-timeout", "5"}, {"grpc-user-agent", "chrome"}};
    c = grpc(keepalive, 2u, SOLARIS_OK);
    CHECK(c->keepalive_ms == 10000u && c->ping_timeout_ms == 20000u && c->user_agent[0] == '\0');
    solaris_memory_free(c);
    const char *const health[][2] = {{"grpc-health-check-timeout", "3"}, {"grpc-multi-mode", "true"},
        {"grpc-service-name", "s"}, {"grpc-authority", "a.example:8443"}, {"grpc-user-agent", "custom/1"}};
    c = grpc(health, 5u, SOLARIS_OK);
    CHECK(c->keepalive_ms == 10000u && c->ping_timeout_ms == 3000u && !strcmp(c->path, "/s/TunMulti") &&
        !strcmp(c->authority, "a.example:8443") && !strcmp(c->user_agent, "custom/1"));
    solaris_memory_free(c);
    const char *const firefox[][2] = {{"grpc-user-agent", "firefox"}};
    CHECK(grpc(firefox, 1u, SOLARIS_ENOTSUP) == NULL);
    const char *const authority[][2] = {{"grpc-authority", "a b"}};
    CHECK(grpc(authority, 1u, SOLARIS_EINVAL) == NULL);
    const char *const control[][2] = {{"grpc-service-name", "a\x01"}};
    CHECK(grpc(control, 1u, SOLARIS_EINVAL) == NULL);
    const char *const multi[][2] = {{"grpc-multi-mode", "yes"}};
    CHECK(grpc(multi, 1u, SOLARIS_EINVAL) == NULL);
}
static void grpc_codec(void)
{
    const solaris_stream_codec_ops_t *ops = &solaris_grpc_codec;
    CHECK(ops->ready == NULL && ops->control == NULL && !ops->local_shutdown);
    void *state = NULL;
    CHECK(ops->create(NULL, budget, &state) == SOLARIS_OK);
    solaris_buffer_t *preface = (solaris_buffer_t *)1;
    CHECK(ops->start(state, &preface) == SOLARIS_OK && preface == NULL);
    /* Hunk framing: 5-byte prefix, tag 0x0a, varint length. */
    static uint8_t payload[GRPC_CHUNK + 300u];
    for (size_t i = 0u; i < sizeof(payload); ++i) payload[i] = (uint8_t)(i * 13u + 1u);
    solaris_buffer_t *in = bytes(payload, sizeof(payload)), *wire = NULL;
    solaris_slice_t empty = {in, 0u, 0u}, small = {in, 0u, 300u}, large = {in, 0u, sizeof(payload)};
    CHECK(ops->encode(state, &empty, &wire) == SOLARIS_OK);
    CHECK(solaris_buffer_length(wire) == 7u && !memcmp(solaris_buffer_data(wire), "\0\0\0\0\x02\x0a\x00", 7u));
    solaris_buffer_release(wire);
    CHECK(ops->encode(state, &small, &wire) == SOLARIS_OK);
    const uint8_t *w = solaris_buffer_data(wire);
    CHECK(solaris_buffer_length(wire) == 5u + 3u + 300u && !memcmp(w, "\0\0\0\x01\x2f\x0a\xac\x02", 8u) &&
        !memcmp(w + 8u, payload, 300u));
    solaris_buffer_release(wire);
    /* A write above one chunk becomes several messages. */
    CHECK(ops->encode(state, &large, &wire) == SOLARIS_OK);
    w = solaris_buffer_data(wire);
    CHECK(solaris_buffer_length(wire) == (5u + 1u + 3u + GRPC_CHUNK) + (5u + 1u + 2u + 300u));
    CHECK(w[0] == 0u && ((uint32_t)w[1] << 24 | (uint32_t)w[2] << 16 | (uint32_t)w[3] << 8 | w[4]) == 1u + 3u + GRPC_CHUNK);
    /* Decoding Solaris' own output in uneven pieces, plus a MultiHunk. */
    static uint8_t stream[2u * (GRPC_CHUNK + 400u)], plain[2u * (GRPC_CHUNK + 400u)];
    size_t used = solaris_buffer_length(wire);
    memcpy(stream, w, used);
    solaris_buffer_release(wire);
    static const uint8_t multi[] = {0, 0, 0, 0, 9, 0x0a, 3, 'a', 'b', 'c', 0x0a, 2, 'd', 'e', 0, 0, 0, 0, 0};
    memcpy(stream + used, multi, sizeof(multi)); used += sizeof(multi);
    size_t got = 0u, offset = 0u, available = 0u;
    for (size_t step = 1u; offset < used; step = step * 5u % 7919u + 1u) {
        available = available + step < used ? available + step : used;
        while (offset < available) {
            size_t consumed = 0u;
            solaris_buffer_t *out = NULL;
            solaris_status_t rc = ops->decode(state, stream + offset, available - offset, &consumed, &out);
            if (rc == SOLARIS_EAGAIN) { CHECK(out == NULL && consumed == 0u); break; }
            CHECK(rc == SOLARIS_OK && (consumed != 0u || out != NULL));
            if (out != NULL) {
                memcpy(plain + got, solaris_buffer_data(out), solaris_buffer_length(out)); got += solaris_buffer_length(out);
                solaris_buffer_release(out);
            }
            offset += consumed;
        }
    }
    CHECK(got == sizeof(payload) + 5u && !memcmp(plain, payload, sizeof(payload)) && !memcmp(plain + sizeof(payload), "abcde", 5u));
    CHECK(ops->finish(state) == SOLARIS_OK);
    /* Truncation and malformed messages. */
    size_t consumed = 0u;
    solaris_buffer_t *out = NULL;
    CHECK(ops->decode(state, (const uint8_t *)"\0\0\0\0\x05", 5u, &consumed, &out) == SOLARIS_OK && consumed == 5u);
    CHECK(ops->finish(state) == SOLARIS_EIO);
    ops->destroy(state);
    static const struct { uint8_t data[12]; size_t size; solaris_status_t status; } bad[] = {
        {{1, 0, 0, 0, 2, 0x0a, 0}, 7u, SOLARIS_EIO},                  /* compressed */
        {{0, 0, 0, 0, 2, 0x12, 0}, 7u, SOLARIS_EIO},                  /* field 2 */
        {{0, 0, 0, 0, 2, 0x0a, 5}, 7u, SOLARIS_EIO},                  /* field beyond the message */
        {{0, 0, 0, 0, 2, 0x0a, 0x80}, 7u, SOLARIS_EIO},               /* varint beyond the message */
        {{0, 0x00, 0x40, 0x00, 0x01}, 5u, SOLARIS_EMSGSIZE},          /* above 4 MiB */
    };
    for (size_t i = 0u; i < sizeof(bad) / sizeof(*bad); ++i) {
        CHECK(ops->create(NULL, budget, &state) == SOLARIS_OK);
        solaris_status_t rc = SOLARIS_OK;
        for (size_t at = 0u; at < bad[i].size && rc == SOLARIS_OK; at += consumed) {
            consumed = 0u; out = NULL;
            rc = ops->decode(state, bad[i].data + at, bad[i].size - at, &consumed, &out);
            solaris_buffer_release(out);
        }
        CHECK(rc == bad[i].status);
        ops->destroy(state);
    }
    solaris_buffer_release(in);
}
#endif

int main(int argc, char **argv)
{
    CHECK(solaris_budget_create(256u * 1024u * 1024u, NULL, &budget) == SOLARIS_OK);
    /* The build's enabled networks are the arguments; each must be linked. */
    for (int i = 1; i < argc; ++i) {
        CHECK((!strcmp(argv[i], "ws") && SOLARIS_HAS_WS) || (!strcmp(argv[i], "httpupgrade") && SOLARIS_HAS_HTTPUPGRADE) ||
            (!strcmp(argv[i], "grpc") && SOLARIS_HAS_GRPC));
        CHECK(solaris_proxy_network_find(argv[i]) != NULL);
    }
    CHECK((solaris_proxy_network_find("ws") != NULL) == SOLARIS_HAS_WS);
    CHECK((solaris_proxy_network_find("httpupgrade") != NULL) == SOLARIS_HAS_HTTPUPGRADE);
    CHECK((solaris_proxy_network_find("grpc") != NULL) == SOLARIS_HAS_GRPC);
    CHECK(SOLARIS_HAS_HTTP1_UPGRADE == (SOLARIS_HAS_WS || SOLARIS_HAS_HTTPUPGRADE));
#if SOLARIS_HAS_HTTP1_UPGRADE
    upgrade_compile();
    upgrade_host();
    upgrade_request();
    upgrade_response();
#if SOLARIS_HAS_WS
    ws_codec();
#endif
#if SOLARIS_HAS_HTTPUPGRADE
    httpupgrade_codec();
#endif
#endif
#if SOLARIS_HAS_GRPC
    grpc_paths();
    grpc_compile();
    grpc_codec();
#endif
    solaris_budget_release(budget);
    return 0;
}
