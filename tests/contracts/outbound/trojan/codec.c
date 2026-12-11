#include "adapters/outbound/trojan/internal.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define CHECK(x) do { if (!(x)) { fprintf(stderr, "%s:%d: %s\n", __FILE__, __LINE__, #x); abort(); } } while (0)
#define AUTH "23097d223405d8228642a477bda255b32aadbce4bda0b3f7e36c9da7"

static const solaris_stream_codec_ops_t *const tcp = &solaris_trojan_stream_codec;
static const solaris_datagram_codec_ops_t *const udp = &solaris_trojan_datagram_codec;
static const uint8_t ipv4[] = {1, 127, 0, 0, 7, 0x01, 0xbb};
static const uint8_t ipv6[] = {4, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0x01, 0xbb};
static const uint8_t domain[] = "\x03\x0b" "example.com\x01\xbb";

static void request(const uint8_t *wire, size_t size, uint8_t cmd, const uint8_t *address, size_t length)
{
    CHECK(size >= 61u + length);
    CHECK(memcmp(wire, AUTH "\r\n", 58u) == 0 && wire[58] == cmd);
    CHECK(memcmp(wire + 59u, address, length) == 0 && memcmp(wire + 59u + length, "\r\n", 2u) == 0);
}
static void stream_case(solaris_budget_t *budget, const solaris_address_t *destination, const uint8_t *address, size_t length)
{
    solaris_trojan_stream_parameters_t parameters = {(const uint8_t *)AUTH, destination};
    void *state = NULL; solaris_buffer_t *buffer = NULL;
    CHECK(tcp->create(&parameters, budget, &state) == SOLARIS_OK);
    CHECK(tcp->start(state, &buffer) == SOLARIS_OK && solaris_buffer_length(buffer) == 61u + length);
    request(solaris_buffer_data(buffer), solaris_buffer_length(buffer), 1u, address, length);
    solaris_buffer_release(buffer); buffer = NULL;
    static const uint8_t reply[] = {0x00, 0xff, 0x0a};
    size_t consumed = 0u;
    CHECK(tcp->decode(state, reply, sizeof(reply), &consumed, &buffer) == SOLARIS_OK);
    CHECK(consumed == sizeof(reply) && solaris_buffer_length(buffer) == sizeof(reply));
    CHECK(memcmp(solaris_buffer_data(buffer), reply, sizeof(reply)) == 0);
    CHECK(tcp->finish(state) == SOLARIS_OK);
    solaris_buffer_release(buffer); tcp->destroy(state);
}
static void datagram_case(void *state, const solaris_address_t *destination, const uint8_t *address, size_t length,
    const solaris_slice_t *plain, int first)
{
    solaris_buffer_t *packet = NULL, *decoded = NULL;
    CHECK(udp->encode(state, destination, plain, &packet) == SOLARIS_OK);
    const uint8_t *wire = solaris_buffer_data(packet); size_t size = solaris_buffer_length(packet);
    if (first) {
        request(wire, size, 3u, address, length);
        wire += 61u + length; size -= 61u + length;
    }
    CHECK(size == length + 4u + plain->length && memcmp(wire, address, length) == 0);
    CHECK(wire[length] == (uint8_t)(plain->length >> 8) && wire[length + 1u] == (uint8_t)plain->length);
    CHECK(memcmp(wire + length + 2u, "\r\n", 2u) == 0);
    if (plain->length != 0u)
        CHECK(memcmp(wire + length + 4u, solaris_buffer_data(plain->buffer) + plain->offset, plain->length) == 0);
    solaris_address_t source = {0}; size_t consumed = 0u;
    for (size_t n = 0u; n < size; ++n) {
        CHECK(udp->decode(state, wire, n, &consumed, &source, &decoded) == SOLARIS_EAGAIN);
        CHECK(consumed == 0u && decoded == NULL && source.family == 0u);
    }
    CHECK(udp->decode(state, wire, size, &consumed, &source, &decoded) == SOLARIS_OK);
    CHECK(consumed == size && solaris_address_equal(&source, destination) && solaris_buffer_length(decoded) == plain->length);
    if (plain->length != 0u)
        CHECK(memcmp(solaris_buffer_data(decoded), solaris_buffer_data(plain->buffer) + plain->offset, plain->length) == 0);
    solaris_buffer_release(decoded); solaris_buffer_release(packet);
}
static void malformed(void *state, const uint8_t *wire, size_t size, solaris_status_t status)
{
    solaris_buffer_t *decoded = NULL;
    solaris_address_t source = {0}; size_t consumed = 1u;
    CHECK(udp->decode(state, wire, size, &consumed, &source, &decoded) == status);
    CHECK(consumed == 0u && decoded == NULL && source.family == 0u);
}
int main(void)
{
    solaris_budget_t *budget = NULL;
    CHECK(solaris_budget_create(512u * 1024u, NULL, &budget) == SOLARIS_OK);
    solaris_address_t a4, a6, host;
    CHECK(solaris_address_parse("127.0.0.7", 443u, &a4) == SOLARIS_OK);
    CHECK(solaris_address_parse("::1", 443u, &a6) == SOLARIS_OK);
    CHECK(solaris_address_parse("example.com", 443u, &host) == SOLARIS_OK);
    stream_case(budget, &a4, ipv4, sizeof(ipv4));
    stream_case(budget, &a6, ipv6, sizeof(ipv6));
    stream_case(budget, &host, domain, sizeof(domain) - 1u);

    void *state = NULL; solaris_buffer_t *buffer = NULL, *packet = NULL;
    CHECK(udp->create(AUTH, budget, &state) == SOLARIS_OK);
    CHECK(udp->start(state, &packet) == SOLARIS_OK && packet == NULL);
    CHECK(solaris_buffer_allocate(budget, (size_t)UINT16_MAX + 1u, &buffer) == SOLARIS_OK);
    memset(solaris_buffer_mutable_data(buffer), 0xac, (size_t)UINT16_MAX + 1u);
    CHECK(solaris_buffer_set_length(buffer, (size_t)UINT16_MAX + 1u) == SOLARIS_OK);
    solaris_slice_t plain = {buffer, 0u, (size_t)UINT16_MAX + 1u};
    CHECK(udp->encode(state, &a4, &plain, &packet) == SOLARIS_EMSGSIZE && packet == NULL);
    solaris_address_t invalid = a4; invalid.port = 0u; plain.length = 1u;
    CHECK(udp->encode(state, &invalid, &plain, &packet) == SOLARIS_EINVAL && packet == NULL);

    plain.length = UINT16_MAX;
    solaris_address_t longest = {.family = SOLARIS_ADDRESS_DOMAIN, .port = 443u};
    uint8_t longest_wire[259] = {3, 255};
    memset(longest.host, 'a', 255u); memset(longest_wire + 2u, 'a', 255u);
    longest_wire[257] = 0x01; longest_wire[258] = 0xbb;
    datagram_case(state, &longest, longest_wire, sizeof(longest_wire), &plain, 1);
    plain.offset = 9u; plain.length = 363u;
    datagram_case(state, &a4, ipv4, sizeof(ipv4), &plain, 0);
    datagram_case(state, &host, domain, sizeof(domain) - 1u, &plain, 0);
    plain.length = 0u;
    datagram_case(state, &a6, ipv6, sizeof(ipv6), &plain, 0);

    static const uint8_t mixed[] = "\x01\x7f\x00\x00\x07\x01\xbb\x00\x01\r\n" "x" "\x07";
    solaris_address_t source; size_t consumed = 0u;
    CHECK(udp->decode(state, mixed, sizeof(mixed) - 1u, &consumed, &source, &packet) == SOLARIS_OK);
    CHECK(consumed == 12u && solaris_address_equal(&source, &a4) && solaris_buffer_length(packet) == 1u);
    CHECK(solaris_buffer_data(packet)[0] == 'x');
    solaris_buffer_release(packet);
    malformed(state, mixed + consumed, sizeof(mixed) - 1u - consumed, SOLARIS_EIO);
    malformed(state, (const uint8_t *)"\x03\x00", 2u, SOLARIS_EIO);
    malformed(state, (const uint8_t *)"\x03\x02\0x\x01\xbb", 6u, SOLARIS_EIO);
    malformed(state, (const uint8_t *)"\x01\x7f\x00\x00\x07\0\0", 7u, SOLARIS_EIO);
    malformed(state, (const uint8_t *)"\x01\x7f\x00\x00\x07\x01\xbb\xff\xff\n\n", 11u, SOLARIS_EIO);
    malformed(state, (const uint8_t *)"\x01\x7f\x00\x00\x07\x01\xbb\xff\xff\r\r", 11u, SOLARIS_EIO);
    CHECK(udp->finish(state) == SOLARIS_OK);
    solaris_buffer_release(buffer); udp->destroy(state);
    CHECK(solaris_budget_used(budget) == 0u); solaris_budget_release(budget);
    return 0;
}
