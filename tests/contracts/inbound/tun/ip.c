#include "support/runtime/files.h"
#include "codec/ip/packet.h"
#include "codec/ip/checksum.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#define CHECK(x) do { if (!(x)) { fprintf(stderr, "%s:%d: %s\n", __FILE__, __LINE__, #x); abort(); } } while (0)
static uint32_t get32(FILE *file)
{
    uint8_t p[4]; CHECK(fread(p, 1, 4, file) == 4);
    return (uint32_t)p[0] << 24u | (uint32_t)p[1] << 16u | (uint32_t)p[2] << 8u | p[3];
}
static uint16_t reference_checksum(const uint8_t *p, size_t n)
{
    uint32_t sum = 0;
    while (n > 1u) { sum += ((uint32_t)p[0] << 8u) | p[1]; p += 2; n -= 2; }
    if (n) sum += (uint32_t)p[0] << 8u;
    while (sum >> 16u) sum = (sum & 65535u) + (sum >> 16u);
    return (uint16_t)~sum;
}
static void checksum_vectors(void)
{
    size_t lengths[] = {0, 1, 2, 3, 7, 8, 9, 17, 1199, 1200, 8959, 9000, 65535, 65536, 65537, 131073};
    uint8_t *bytes = malloc(131080u); CHECK(bytes);
    for (size_t i = 0; i < 131080u; ++i) bytes[i] = (uint8_t)(i * 29u + (i >> 8u));
    for (size_t pattern = 0; pattern < 2u; ++pattern) {
        for (size_t off = 0; off < 8u; ++off) {
            for (size_t i = 0; i < sizeof(lengths) / sizeof(lengths[0]); ++i)
                CHECK(solaris_ip_checksum(bytes + off, lengths[i]) == reference_checksum(bytes + off, lengths[i]));
        }
        memset(bytes, 255, 131080u);
    }
    uint8_t *copy = malloc(65544u); CHECK(copy);
    for (size_t pattern = 0u; pattern < 2u; ++pattern) {
        for (size_t len = 0u; len <= 65535u; len += len < 32u ? 1u : 257u) {
            size_t in = len % 8u, out = 7u - in;
            memset(copy, 0, len + 8u);
            uint16_t actual = (uint16_t)~solaris_checksum_order(solaris_checksum_copy(copy + out, bytes + in, (uint16_t)len));
            CHECK(actual == reference_checksum(bytes + in, len));
            CHECK(memcmp(copy + out, bytes + in, len) == 0 && copy[len + out] == 0u && (!out || copy[out - 1u] == 0u));
        }
        for (size_t i = 0; i < 65544u; ++i) bytes[i] = (uint8_t)(i * 29u + (i >> 8u));
    }
    free(copy); free(bytes);
}
static uint32_t random_word(void)
{
    static uint32_t state = UINT32_C(0x32ab456f);
    state ^= state << 13u; state ^= state >> 17u; state ^= state << 5u;
    return state;
}
static void put16(uint8_t *p, size_t value) { p[0] = (uint8_t)(value >> 8u); p[1] = (uint8_t)value; }
static unsigned int get16(const uint8_t *p) { return (unsigned int)p[0] << 8u | p[1]; }
static solaris_address_t random_endpoint(uint32_t family)
{
    solaris_address_t address = {.family = family, .port = (uint16_t)random_word()};
    for (size_t i = 0; i < sizeof(address.ip); ++i) address.ip[i] = (uint8_t)random_word();
    return address;
}
static void rewrite_vectors(void)
{
    uint8_t packet[9003], full[9003];
    for (size_t i = 0u; i < 2048u; ++i) {
        int v4 = (i & 1u) == 0u, udp = (i & 2u) != 0u, options = (i & 4u) != 0u;
        uint32_t family = v4 ? SOLARIS_ADDRESS_IPV4 : SOLARIS_ADDRESS_IPV6;
        uint8_t protocol = udp ? SOLARIS_IP_UDP : SOLARIS_IP_TCP;
        solaris_address_t source = random_endpoint(family), destination = random_endpoint(family);
        solaris_address_t next_source = random_endpoint(family), next_destination = random_endpoint(family);
        size_t ip_header = v4 ? (options ? 24u : 20u) : (options ? 48u : 40u);
        size_t tcp_header = udp ? 8u : (options ? 24u : 20u);
        size_t checksum = ip_header + (udp ? 6u : 16u);
        size_t payload = i < 8u ? 0u : random_word() % (sizeof(packet) - 1u - ip_header - tcp_header);
        size_t length = ip_header + tcp_header + payload;
        uint8_t *p = packet + 1; /* Also exercise unaligned headers. */
        memset(p, 0, ip_header + tcp_header);
        if (v4) {
            p[0] = (uint8_t)(0x40u | ip_header / 4u); p[8] = 64u; p[9] = protocol;
            put16(p + 2, length);
        } else {
            p[0] = 0x60u; p[6] = options ? 60u : protocol; p[7] = 64u;
            if (options) p[40] = protocol;
            put16(p + 4, length - 40u);
        }
        if (udp) { put16(p + ip_header + 4u, tcp_header + payload); put16(p + checksum, UINT16_MAX); }
        else { p[ip_header + 12u] = (uint8_t)(tcp_header / 4u << 4u); p[ip_header + 13u] = 0x18u; }
        for (size_t pos = ip_header + tcp_header; pos < length; ++pos) p[pos] = (uint8_t)random_word();
        CHECK(solaris_ip_rewrite(p, length, &source, &destination) == SOLARIS_OK);
        if (i < 8u) {
            /* Force positive zero after rewriting TCP or UDP's canonical
             * FFFF representation. Also force IPv4 header checksum zero. */
            next_source.port = 0u;
            memcpy(full, p, length);
            CHECK(solaris_ip_rewrite(full, length, &next_source, &next_destination) == SOLARIS_OK);
            next_source.port = (uint16_t)get16(full + checksum);
            if (v4) {
                put16(p + 4, get16(full + 10));
                CHECK(solaris_ip_rewrite(p, length, &source, &destination) == SOLARIS_OK);
            }
        }
        solaris_ip_packet_t parsed;
        CHECK(solaris_ip_parse(p, length, 1, &parsed) == SOLARIS_OK);
        memcpy(full, p, length);
        CHECK(solaris_ip_rewrite(full, length, &next_source, &next_destination) == SOLARIS_OK);
        solaris_ip_rewrite_incremental(p, &parsed, &next_source, &next_destination);
        CHECK(memcmp(p, full, length) == 0);
        if (i < 8u) {
            CHECK(get16(p + checksum) == (udp ? UINT16_MAX : 0u));
            if (v4) CHECK(get16(p + 10) == 0u);
        }
        CHECK(solaris_ip_parse(p, length, 1, &parsed) == SOLARIS_OK);
        /* Reverse the rewrite starting from the zero/FFFF edge as well. */
        CHECK(solaris_ip_rewrite(full, length, &source, &destination) == SOLARIS_OK);
        solaris_ip_rewrite_incremental(p, &parsed, &source, &destination);
        CHECK(memcmp(p, full, length) == 0);
        if (v4 && udp) {
            put16(p + checksum, 0u);
            CHECK(solaris_ip_parse(p, length, 1, &parsed) == SOLARIS_OK);
            solaris_ip_rewrite_incremental(p, &parsed, &next_source, &next_destination);
            CHECK(get16(p + checksum) == 0u && solaris_ip_parse(p, length, 1, &parsed) == SOLARIS_OK);
        }
    }
}
int main(int argc, char **argv)
{
    checksum_vectors(); rewrite_vectors();
    CHECK(argc == 2); FILE *file = solaris_test_fopen(argv[1], "rb"); CHECK(file);
    uint32_t count = get32(file);
    solaris_budget_t *budget; CHECK(solaris_budget_create(300000, NULL, &budget) == SOLARIS_OK);
    for (uint32_t i = 0; i < count; ++i) {
        uint32_t mode = get32(file), n = get32(file), expected_length = get32(file);
        solaris_status_t expected_status = (int32_t)get32(file);
        CHECK(n <= 65575 && expected_length <= 65575);
        uint8_t *input = malloc(n ? n : 1), *expected = malloc(expected_length ? expected_length : 1);
        CHECK(input && expected); CHECK(fread(input, 1, n, file) == n);
        CHECK(fread(expected, 1, expected_length, file) == expected_length);
        solaris_ip_packet_t ip;
        solaris_status_t rc = solaris_ip_parse(input, n, 1, &ip);
        if (rc != expected_status) fprintf(stderr, "case %u mode %u: %d != %d\n", i, mode, rc, expected_status);
        CHECK(rc == expected_status);
        if (rc == SOLARIS_OK && mode == 1) {
            solaris_address_t source, destination;
            CHECK(solaris_address_parse(ip.source.family == 4 ? "10.89.0.11" : "fd00:89::11", 5011, &source) == SOLARIS_OK);
            CHECK(solaris_address_parse(ip.source.family == 4 ? "10.89.0.12" : "fd00:89::12", 5012, &destination) == SOLARIS_OK);
            CHECK(solaris_ip_rewrite(input, n, &source, &destination) == SOLARIS_OK);
            CHECK(n == expected_length && !memcmp(input, expected, n));
            CHECK(solaris_ip_parse(input, n, 1, &ip) == SOLARIS_OK);
        } else if (rc == SOLARIS_OK && mode == 2) {
            solaris_buffer_t *output;
            CHECK(solaris_ip_udp(budget, &ip.source, &ip.destination, input + ip.payload_offset,
                ip.payload_length, &output) == SOLARIS_OK);
            CHECK(solaris_buffer_length(output) == expected_length);
            CHECK(!memcmp(solaris_buffer_data(output), expected, expected_length));
            solaris_buffer_release(output);
        }
        free(expected); free(input);
    }
    CHECK(fgetc(file) == EOF); fclose(file);
    CHECK(solaris_budget_used(budget) == 0); solaris_budget_release(budget);
    printf("%u independent IP packet fixtures passed\n", count); return 0;
}
