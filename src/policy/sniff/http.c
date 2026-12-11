#include "contracts/policy/sniff.h"
#include <string.h>

static int token(uint8_t b)
{
    return (b >= 'A' && b <= 'Z') || (b >= 'a' && b <= 'z') || (b >= '0' && b <= '9') ||
        (b && strchr("!#$%&'*+-.^_`|~", b) != NULL);
}

static int host_field(const uint8_t *p, size_t size)
{
    static const uint8_t host[] = "host";
    if (size != 4u) return 0;
    for (size_t i = 0; i < size; ++i)
        if ((p[i] | 0x20u) != host[i]) return 0;
    return 1;
}

static int parse_host(const uint8_t *p, const uint8_t *end, char domain[256])
{
    while (p < end && (*p == ' ' || *p == '\t')) ++p;
    while (end > p && (end[-1] == ' ' || end[-1] == '\t')) --end;
    const uint8_t *colon = memchr(p, ':', (size_t)(end - p));
    size_t length = (size_t)((colon ? colon : end) - p);
    if (!length || length >= 256u) return 0;
    if (colon) {
        unsigned port = 0;
        for (const uint8_t *q = colon + 1; q < end; ++q) {
            unsigned digit = (unsigned)*q - (unsigned)'0';
            if (digit > 9u || port * 10u + digit > UINT16_MAX) return 0;
            port = port * 10u + digit;
        }
        if (!port) return 0;
    }
    memcpy(domain, p, length); domain[length] = '\0';
    return memchr(domain, '\0', length) == NULL;
}

static solaris_sniff_result_t parse(const uint8_t *data, size_t size, solaris_budget_t *budget, char domain[256])
{
    (void)budget;
    if (!size) return SOLARIS_SNIFF_MORE;
    const uint8_t *p = data, *end = data + size;
    while (p < end && token(*p)) ++p;
    if (p == end) return SOLARIS_SNIFF_MORE;
    if (p == data || *p++ != ' ') return SOLARIS_SNIFF_NO;
    const uint8_t *target = p;
    while (p < end && *p > ' ' && *p != 0x7fu) ++p;
    if (p == end) return SOLARIS_SNIFF_MORE;
    if (p == target || *p++ != ' ') return SOLARIS_SNIFF_NO;
    static const char version[] = "HTTP/1.";
    for (size_t i = 0; i + 1u < sizeof(version); ++i) {
        if (p == end) return SOLARIS_SNIFF_MORE;
        if (*p++ != (uint8_t)version[i]) return SOLARIS_SNIFF_NO;
    }
    if (p == end) return SOLARIS_SNIFF_MORE;
    if (*p != '1' && *p != '0') return SOLARIS_SNIFF_NO;
    ++p;
    int have_host = 0;
    for (;;) {
        if (p == end) return SOLARIS_SNIFF_MORE;
        if (*p++ != '\r') return SOLARIS_SNIFF_NO;
        if (p == end) return SOLARIS_SNIFF_MORE;
        if (*p++ != '\n') return SOLARIS_SNIFF_NO;
        if (p == end) return SOLARIS_SNIFF_MORE;
        if (*p == '\r') {
            if (end - p == 1) return SOLARIS_SNIFF_MORE;
            return p[1] == '\n' && have_host ? SOLARIS_SNIFF_DOMAIN : SOLARIS_SNIFF_NO;
        }
        const uint8_t *name = p;
        while (p < end && token(*p)) ++p;
        if (p == end) return SOLARIS_SNIFF_MORE;
        if (name == p || *p != ':') return SOLARIS_SNIFF_NO;
        int host = host_field(name, (size_t)(p - name));
        const uint8_t *value = ++p;
        while (p < end && (*p >= ' ' || *p == '\t') && *p != 0x7fu) ++p;
        if (p == end) return SOLARIS_SNIFF_MORE;
        if (*p != '\r' || (host && (have_host || !parse_host(value, p, domain)))) return SOLARIS_SNIFF_NO;
        if (host) have_host = 1;
    }
}

const solaris_sniff_module_t solaris_sniff_http = {"sniff-http-ports", SOLARIS_NETWORK_TCP, 80, parse};
