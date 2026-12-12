#include "adapters/outbound/naive/protocol.h"
#include "transport/http2/profile.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define CHECK(x) do { if (!(x)) { fprintf(stderr, "%s:%d: %s\n", __FILE__, __LINE__, #x); abort(); } } while (0)

static solaris_status_t random_bytes(void *context, uint8_t *out, size_t size)
{
    const uint8_t *bytes = context;
    for (size_t i = 0; i < size; ++i) out[i] = bytes[i % 9u];
    return SOLARIS_OK;
}
static int equal(const uint8_t *actual, size_t size, const char *expected)
{ return size == strlen(expected) && !memcmp(actual, expected, size); }
static void padding(solaris_budget_t *budget)
{
    const solaris_stream_codec_ops_t *codec = &solaris_naive_padding_codec;
    uint8_t random[9] = {0, 255, 1, 2, 3, 4, 5, 254, 0};
    solaris_naive_padding_state_t *mode = NULL;
    solaris_naive_padding_parameters_t parameters = {{random, random_bytes, NULL}, &mode, 0};
    void *state = NULL;
    CHECK(codec->create(&parameters, budget, &state) == SOLARIS_OK);
    CHECK(mode != NULL && mode->enabled == 0 && mode->encoded == 0);
    solaris_buffer_t *source = NULL, *wire = NULL, *decoded = NULL;
    size_t length = 8u * 65535u + 1u;
    CHECK(solaris_buffer_allocate(budget, length, &source) == SOLARIS_OK);
    memset(solaris_buffer_mutable_data(source), 'a', length);
    CHECK(solaris_buffer_set_length(source, length) == SOLARIS_OK);
    solaris_slice_t slice = {source, 0, length};
    CHECK(codec->encode(state, &slice, &wire) == SOLARIS_OK && mode->encoded == 1);
    CHECK(solaris_buffer_length(wire) == length && memcmp(solaris_buffer_data(wire), solaris_buffer_data(source), length) == 0);
    solaris_buffer_release(wire); wire = NULL;
    size_t consumed = 0u;
    CHECK(codec->decode(state, (const uint8_t *)"raw", 3u, &consumed, &decoded) == SOLARIS_OK);
    CHECK(consumed == 3u && equal(solaris_buffer_data(decoded), solaris_buffer_length(decoded), "raw"));
    solaris_buffer_release(decoded); decoded = NULL;
    mode->enabled = 1;
    slice.length = 0u;
    CHECK(codec->encode(state, &slice, &wire) == SOLARIS_OK && wire == NULL);
    slice.length = length;
    CHECK(codec->encode(state, &slice, &wire) == SOLARIS_OK);
    size_t left = solaris_buffer_length(wire);
    const uint8_t *cursor = solaris_buffer_data(wire);
    for (size_t i = 0u; i < 8u; ++i) {
        size_t frame_length = 3u + 65535u + random[i];
        CHECK(cursor[0] == 255u && cursor[1] == 255u && cursor[2] == random[i]);
        for (size_t pad = 0u; pad < random[i]; ++pad) CHECK(cursor[3u + 65535u + pad] == 0u);
        CHECK(codec->decode(state, cursor, 2u, &consumed, &decoded) == SOLARIS_EAGAIN && consumed == 0u && decoded == NULL);
        CHECK(codec->decode(state, cursor, frame_length - 1u, &consumed, &decoded) == SOLARIS_EAGAIN && consumed == 0u && decoded == NULL);
        CHECK(codec->decode(state, cursor, left, &consumed, &decoded) == SOLARIS_OK && consumed == frame_length);
        CHECK(solaris_buffer_length(decoded) == 65535u && memcmp(solaris_buffer_data(decoded), solaris_buffer_data(source), 65535u) == 0);
        solaris_buffer_release(decoded); decoded = NULL;
        cursor += frame_length; left -= frame_length;
    }
    CHECK(left == 1u && codec->decode(state, cursor, left, &consumed, &decoded) == SOLARIS_OK && consumed == 1u);
    CHECK(equal(solaris_buffer_data(decoded), solaris_buffer_length(decoded), "a"));
    solaris_buffer_release(decoded); solaris_buffer_release(wire);
    CHECK(codec->encode(state, &slice, &wire) == SOLARIS_OK);
    CHECK(solaris_buffer_length(wire) == length && memcmp(solaris_buffer_data(wire), solaris_buffer_data(source), length) == 0);
    solaris_buffer_release(wire); solaris_buffer_release(source);
    CHECK(codec->finish(state) == SOLARIS_OK); codec->destroy(state);

    CHECK(codec->create(&parameters, budget, &state) == SOLARIS_OK);
    mode->enabled = 1;
    const uint8_t only_padding[] = {0, 0, 1, 0xff};
    CHECK(codec->decode(state, only_padding, sizeof(only_padding), &consumed, &decoded) == SOLARIS_OK);
    CHECK(consumed == sizeof(only_padding) && decoded == NULL);
    codec->destroy(state);
    parameters.sing_uot = 1;
    CHECK(codec->create(&parameters, budget, &state) == SOLARIS_OK && mode->omit_reply_padding);
    mode->enabled = 1;
    const uint8_t sing_frame[] = {0, 2, 255, 'o', 'k'};
    CHECK(codec->decode(state, sing_frame, sizeof(sing_frame) - 1u, &consumed, &decoded) == SOLARIS_EAGAIN);
    CHECK(codec->decode(state, sing_frame, sizeof(sing_frame), &consumed, &decoded) == SOLARIS_OK && consumed == sizeof(sing_frame));
    CHECK(equal(solaris_buffer_data(decoded), solaris_buffer_length(decoded), "ok"));
    solaris_buffer_release(decoded);
    codec->destroy(state);
}

static void headers_and_preface(solaris_budget_t *budget)
{
    uint8_t random[9] = {0x10, 0x32, 0x54, 0x76, 0x98, 0xba, 0xdc, 0xfe, 31};
    solaris_crypto_source_t crypto = {random, random_bytes, NULL};
    solaris_address_t peer;
    CHECK(solaris_address_parse("2001:db8::1", 443, &peer) == SOLARIS_OK);
    solaris_naive_headers_t headers;
    char auth[SOLARIS_NAIVE_AUTH_CAPACITY];
    solaris_naive_basic_auth("user", "pass", auth);
    CHECK(strcmp(auth, "Basic dXNlcjpwYXNz") == 0);
    CHECK(solaris_naive_headers(&peer, auth, &crypto, &headers) == SOLARIS_OK && headers.count == 5u);
    const char *const names[] = {":method", ":authority", "user-agent", "proxy-authorization", "padding"};
    for (size_t i = 0u; i < headers.count; ++i)
        CHECK(strcmp(headers.fields[i].name, names[i]) == 0);
    CHECK(strcmp(headers.fields[0].value, "CONNECT") == 0);
    CHECK(strcmp(headers.fields[1].value, "[2001:db8::1]:443") == 0);
    CHECK(strcmp(headers.fields[3].value, auth) == 0);
    CHECK(headers.fields[3].sensitive && headers.fields[4].sensitive);
    CHECK(strlen(headers.fields[4].value) == 61u && memcmp(headers.fields[4].value, "!#$()+<>?@[]^`{}", 16u) == 0);
    for (size_t i = 16u; i < 61u; ++i) CHECK(headers.fields[4].value[i] == '~');
    random[8] = 0u;
    CHECK(solaris_address_parse("sp.v2.udp-over-tcp.arpa", 0, &peer) == SOLARIS_OK);
    CHECK(solaris_naive_headers(&peer, "", &crypto, &headers) == SOLARIS_OK && headers.count == 4u);
    CHECK(strcmp(headers.fields[1].value, "sp.v2.udp-over-tcp.arpa:0") == 0);
    CHECK(strcmp(headers.fields[3].value, "!#$()+<>?@[]^`{}~~~~~~~~~~~~~~") == 0);
    CHECK(solaris_address_parse("bad@name", 443, &peer) == SOLARIS_OK);
    CHECK(solaris_naive_headers(&peer, "", &crypto, &headers) == SOLARIS_EINVAL);
    int enabled = -1;
    CHECK(solaris_naive_padding_mode(0, NULL, 0u, &enabled) == SOLARIS_OK && enabled == 0);
    CHECK(solaris_naive_padding_mode(1, NULL, 0u, &enabled) == SOLARIS_OK && enabled == 1);
    CHECK(solaris_naive_padding_mode(1, (const uint8_t *)"0", 1u, &enabled) == SOLARIS_OK && enabled == 0);
    CHECK(solaris_naive_padding_mode(0, (const uint8_t *)"1", 1u, &enabled) == SOLARIS_OK && enabled == 1);
    CHECK(solaris_naive_padding_mode(1, (const uint8_t *)"1, 0", 4u, &enabled) == SOLARIS_EIO);

    nghttp2_session *client = NULL;
    nghttp2_session_callbacks *callbacks = NULL;
    CHECK(nghttp2_session_callbacks_new(&callbacks) == 0);
    CHECK(nghttp2_session_client_new3(&client, callbacks, NULL, NULL, NULL) == 0);
    nghttp2_session_callbacks_del(callbacks);
    CHECK(solaris_http2_profile_preface(client, SOLARIS_HTTP2_CHROME_159) == SOLARIS_OK);
    const uint8_t *wire = NULL;
    nghttp2_ssize n = nghttp2_session_mem_send2(client, &wire);
    CHECK(n == 24 && !memcmp(wire, "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n", 24));
    const uint8_t settings[] = {0, 0, 24, 4, 0, 0, 0, 0, 0, 0, 1, 0, 1, 0, 0, 0, 2, 0, 0, 0, 0,
        0, 4, 0, 96, 0, 0, 0, 6, 0, 4, 0, 0};
    n = nghttp2_session_mem_send2(client, &wire);
    CHECK(n == (nghttp2_ssize)sizeof(settings) && !memcmp(wire, settings, sizeof(settings)));
    const uint8_t window[] = {0, 0, 4, 8, 0, 0, 0, 0, 0, 0, 239, 0, 1};
    n = nghttp2_session_mem_send2(client, &wire);
    CHECK(n == (nghttp2_ssize)sizeof(window) && !memcmp(wire, window, sizeof(window)));
    CHECK(solaris_address_parse("target.example", 443, &peer) == SOLARIS_OK);
    CHECK(solaris_naive_headers(&peer, auth, &crypto, &headers) == SOLARIS_OK);
    nghttp2_nv fields_nv[SOLARIS_HTTP2_HEADER_COUNT];
    solaris_http2_request_t request = {.headers = headers.fields, .header_count = headers.count};
    CHECK(solaris_http2_profile_headers(SOLARIS_HTTP2_CHROME_159, SOLARIS_HTTP2_HEADER_BLOCK, &request, fields_nv) == SOLARIS_OK);
    CHECK(nghttp2_submit_request2(client, NULL, fields_nv, headers.count, NULL, NULL) == 1);
    n = nghttp2_session_mem_send2(client, &wire);
    CHECK(n > 9);
    solaris_buffer_t *priority = NULL;
    CHECK(solaris_http2_chrome_priority(budget, wire, (size_t)n, 0u, &priority) == SOLARIS_OK);
    const uint8_t *prioritized = solaris_buffer_data(priority);
    const uint8_t fields[] = {0x80, 0, 0, 0, 146};
    CHECK(solaris_buffer_length(priority) == (size_t)n + 5u && prioritized[4] & NGHTTP2_FLAG_PRIORITY);
    CHECK(!memcmp(prioritized + 9u, fields, sizeof(fields)));
    nghttp2_hd_inflater *inflater = NULL;
    CHECK(nghttp2_hd_inflate_new(&inflater) == 0);
    size_t length = solaris_buffer_length(priority) - 14u;
    const uint8_t *data = prioritized + 14u;
    size_t index = 0u;
    for (;;) {
        nghttp2_nv field; int flags = 0;
        n = nghttp2_hd_inflate_hd3(inflater, &field, &flags, data, length, 1);
        CHECK(n >= 0 && (size_t)n <= length);
        data += (size_t)n; length -= (size_t)n;
        if ((flags & NGHTTP2_HD_INFLATE_EMIT) != 0) {
            CHECK(index < headers.count && equal(field.name, field.namelen, names[index++]));
        }
        if ((flags & NGHTTP2_HD_INFLATE_FINAL) != 0) break;
        CHECK(n > 0 || (flags & NGHTTP2_HD_INFLATE_EMIT) != 0);
    }
    CHECK(index == headers.count && length == 0u);
    nghttp2_hd_inflate_del(inflater);
    solaris_buffer_release(priority); nghttp2_session_del(client);
}

int main(void)
{
    solaris_budget_t *budget = NULL;
    CHECK(solaris_budget_create(4u * 1024u * 1024u, NULL, &budget) == SOLARIS_OK);
    padding(budget);
    headers_and_preface(budget);
    CHECK(solaris_budget_used(budget) == 0u);
    solaris_budget_release(budget);
    return 0;
}
