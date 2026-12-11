#include "contracts/policy/sniff.h"
#include "solaris_builtin_modules.h"
#include "support/runtime/files.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#define CHECK(x) do { if (!(x)) { fprintf(stderr, "%s:%d: %s\n", __FILE__, __LINE__, #x); abort(); } } while (0)

static const solaris_sniff_module_t *module(const char *field)
{
    for (size_t i = 0; solaris_sniff_module_at(i); ++i)
        if (!strcmp(solaris_sniff_module_at(i)->ports_field, field)) return solaris_sniff_module_at(i);
    return NULL;
}

static void http(const solaris_sniff_module_t *m)
{
    static const uint8_t request[] = "GET / HTTP/1.1\r\nx-a: 1\r\nhOST: Outer.Example.:123\t\r\n\r\n";
    char name[256];
    for (size_t i = 0; i < sizeof(request) - 1u; ++i)
        CHECK(m->parse(request, i, NULL, name) == SOLARIS_SNIFF_MORE);
    CHECK(m->parse(request, sizeof(request) - 1u, NULL, name) == SOLARIS_SNIFF_DOMAIN);
    CHECK(!strcmp(name, "Outer.Example."));
    static const char *const bad[] = {
        "GET / HTTP/1.1\nHost: example.test\n\n", "GET / HTTP/2.0\r\nHost: example.test\r\n\r\n",
        "GET / HTTP/1.1\r\nHost: example.test:65536\r\n\r\n", "GET / HTTP/1.1\r\nHost: example.test\r\nHost: other\r\n\r\n",
        "GET / HTTP/1.1\r\n Host: example.test\r\n\r\n", "GET / HTTP/1.1\r\n\r\n"
    };
    for (size_t i = 0; i < sizeof(bad) / sizeof(*bad); ++i)
        CHECK(m->parse((const uint8_t *)bad[i], strlen(bad[i]), NULL, name) == SOLARIS_SNIFF_NO);
}

static size_t tls_record(uint8_t *out, const uint8_t *input, size_t length)
{
    out[0] = 22; out[1] = 3; out[2] = 3;
    out[3] = (uint8_t)(length >> 8u); out[4] = (uint8_t)length;
    memcpy(out + 5, input, length); return length + 5u;
}

static void tls(const solaris_sniff_module_t *m)
{
    /* Independently encoded ClientHello: record 1 ends inside the length;
     * record 2 ends inside the name. */
    static const uint8_t hello[] = {
        1, 0, 0, 64, 3, 3, /* type, body length, version */
        0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
        0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
        0, 0, 2, 0x13, 1, 1, 0, /* session, suites, compression */
        0, 21, 0, 0, 0, 17, 0, 15, 0, 0, 12, /* extensions, names */
        'E','x','a','m','p','l','e','.','T','e','s','t'
    };
    uint8_t wire[sizeof(hello) + 15];
    size_t size = tls_record(wire, hello, 2);
    size += tls_record(wire + size, hello + 2, sizeof(hello) - 6u);
    size += tls_record(wire + size, hello + sizeof(hello) - 4u, 4);
    char name[256];
    CHECK(size == sizeof(wire));
    for (size_t i = 0; i < size; ++i) CHECK(m->parse(wire, i, NULL, name) == SOLARIS_SNIFF_MORE);
    CHECK(m->parse(wire, size, NULL, name) == SOLARIS_SNIFF_DOMAIN && !strcmp(name, "Example.Test"));
    wire[size - 1u] = 0;
    CHECK(m->parse(wire, size, NULL, name) == SOLARIS_SNIFF_NO);
    wire[3] = 0x80;
    CHECK(m->parse(wire, size, NULL, name) == SOLARIS_SNIFF_NO);
    wire[0] = 21;
    CHECK(m->parse(wire, 1, NULL, name) == SOLARIS_SNIFF_NO);
}

static unsigned hex_digit(int ch)
{
    if (ch >= '0' && ch <= '9') return (unsigned)(ch - '0');
    CHECK(ch >= 'a' && ch <= 'f');
    return (unsigned)(ch - 'a') + 10u;
}

static void load_vector(uint8_t out[1200], const char *directory, const char *name)
{
    char path[4096];
    int length = snprintf(path, sizeof(path), "%s/%s.hex", directory, name);
    CHECK(length > 0 && (size_t)length < sizeof(path));
    FILE *file = solaris_test_fopen(path, "rb");
    CHECK(file);
    size_t size = 0;
    for (int ch = fgetc(file); ch != EOF; ch = fgetc(file)) {
        if (ch == '\n' || ch == '\r') continue;
        CHECK(size < 1200u);
        unsigned high = hex_digit(ch);
        out[size++] = (uint8_t)(high * 16u + hex_digit(fgetc(file)));
    }
    CHECK(!ferror(file) && size == 1200u && fclose(file) == 0);
}

static void quic(const solaris_sniff_module_t *m, const char *directory)
{
    static uint8_t wire[65528];
    static const char *const cases[] = {"v1", "v2", "split", "overflow", "overlap"};
    solaris_budget_t *budget, *empty;
    CHECK(solaris_budget_create(1u << 20u, NULL, &budget) == SOLARIS_OK);
    CHECK(solaris_budget_create(1, NULL, &empty) == SOLARIS_OK);
    char name[256];
    for (size_t i = 0; i < sizeof(cases) / sizeof(*cases); ++i) {
        load_vector(wire, directory, cases[i]);
        solaris_sniff_result_t expected = i < 3u ? SOLARIS_SNIFF_DOMAIN : SOLARIS_SNIFF_NO;
        CHECK(m->parse(wire, 1200u, budget, name) == expected);
        if (expected == SOLARIS_SNIFF_DOMAIN) CHECK(!strcmp(name, "example.com"));
        CHECK(m->parse(wire, 1200u, empty, name) == SOLARIS_SNIFF_NO);
        for (size_t j = 0; j < 1200u; ++j) CHECK(m->parse(wire, j, budget, name) == SOLARIS_SNIFF_NO);
        CHECK(m->parse(wire, sizeof(wire), budget, name) == SOLARIS_SNIFF_NO);
        wire[1199] ^= 1u;
        CHECK(m->parse(wire, 1200u, budget, name) == SOLARIS_SNIFF_NO);
        CHECK(!solaris_budget_used(budget) && !solaris_budget_used(empty));
    }
    load_vector(wire, directory, "v1");
    wire[5] = 255u; /* DCID length. */
    CHECK(m->parse(wire, 1200u, budget, name) == SOLARIS_SNIFF_NO);
    load_vector(wire, directory, "v2");
    wire[16] = 0x7fu; /* Packet Length extends beyond supplied bytes. */
    CHECK(m->parse(wire, 1200u, budget, name) == SOLARIS_SNIFF_NO);
    solaris_budget_release(empty);
    solaris_budget_release(budget);
}

int main(int argc, char **argv)
{
    CHECK(argc == 2);
    const solaris_sniff_module_t *h = module("sniff-http-ports"), *t = module("sniff-tls-ports");
    const solaris_sniff_module_t *q = module("sniff-quic-ports");
    CHECK((h != NULL) == SOLARIS_HAS_SNIFF_HTTP && (t != NULL) == SOLARIS_HAS_SNIFF_TLS &&
          (q != NULL) == SOLARIS_HAS_SNIFF_QUIC);
    if (h) http(h);
    if (t) tls(t);
    if (q) quic(q, argv[1]);
    return 0;
}
