#include "policy/sniff/client_hello.h"
#include <string.h>

typedef struct hello_reader {
    const uint8_t *p, *end;
    size_t record_left;
    int records;
} hello_reader_t;

static solaris_sniff_result_t read_bytes(hello_reader_t *r, uint8_t *out, size_t length)
{
    while (length) {
        size_t available = (size_t)(r->end - r->p);
        if (!available) return SOLARIS_SNIFF_MORE;
        if (r->records && !r->record_left) {
            if (r->p[0] != 22u || (available >= 2u && r->p[1] != 3u) ||
                (available >= 3u && r->p[2] > 3u)) return SOLARIS_SNIFF_NO;
            if (available < 5u) return SOLARIS_SNIFF_MORE;
            r->record_left = (size_t)r->p[3] * 256u + r->p[4];
            if (!r->record_left || r->record_left > 16384u) return SOLARIS_SNIFF_NO;
            r->p += 5; available -= 5u;
        }
        if (r->records && available > r->record_left) available = r->record_left;
        size_t count = available < length ? available : length;
        if (!count) return SOLARIS_SNIFF_MORE;
        if (out) { memcpy(out, r->p, count); out += count; }
        r->p += count; length -= count;
        if (r->records) r->record_left -= count;
    }
    return SOLARIS_SNIFF_DOMAIN; /* Successful read, not yet a parsed domain. */
}

static int take(hello_reader_t *r, size_t *left, void *out, size_t n)
{
    if (n > *left || read_bytes(r, out, n) != SOLARIS_SNIFF_DOMAIN) return 0;
    *left -= n;
    return 1;
}

static int length_field(hello_reader_t *r, size_t *left, size_t width, size_t *value)
{
    uint8_t bytes[2] = {0};
    if (!take(r, left, bytes + 2u - width, width)) return 0;
    *value = (size_t)bytes[0] * 256u + bytes[1];
    return 1;
}

static int server_names(hello_reader_t *r, size_t left, char domain[256])
{
    size_t length;
    if (!length_field(r, &left, 2u, &length) || !length || length != left) return 0;
    int found = 0;
    /* RFC 6066 permits at most one name per name type. Only host_name is
     * defined; an unknown name type has no known length encoding. */
    while (left) {
        uint8_t type;
        if (!take(r, &left, &type, 1u) || type != 0u || found ||
            !length_field(r, &left, 2u, &length) || !length || length >= 256u ||
            !take(r, &left, domain, length) || memchr(domain, 0, length)) return 0;
        domain[length] = 0;
        found = 1;
    }
    return found;
}

solaris_sniff_result_t solaris_sniff_client_hello(const uint8_t *data, size_t length, int records, char domain[256])
{
    if (!length) return SOLARIS_SNIFF_MORE;
    hello_reader_t r = {.p = data, .end = data + length, .records = records};
    uint8_t type, header[3];
    solaris_sniff_result_t rc = read_bytes(&r, &type, 1u);
    if (rc != SOLARIS_SNIFF_DOMAIN) return rc;
    if (type != 1u) return SOLARIS_SNIFF_NO;
    rc = read_bytes(&r, header, sizeof(header));
    if (rc != SOLARIS_SNIFF_DOMAIN) return rc;
    size_t left = ((size_t)header[0] << 16u) | ((size_t)header[1] << 8u) | header[2];
    if (left < 41u || left > SOLARIS_SNIFF_PREFIX_MAX - 4u) return SOLARIS_SNIFF_NO;
    /* Check all body bytes are available before parsing nested lengths. This
     * makes truncated vs. malformed unambiguous, without copying records. */
    hello_reader_t complete = r;
    rc = read_bytes(&complete, NULL, left);
    if (rc != SOLARIS_SNIFF_DOMAIN) return rc;
    uint8_t version[2];
    size_t n;
    if (!take(&r, &left, version, sizeof(version)) || version[0] != 3u || version[1] > 3u ||
        !take(&r, &left, NULL, 32u) ||
        !length_field(&r, &left, 1u, &n) || n > 32u || !take(&r, &left, NULL, n) ||
        !length_field(&r, &left, 2u, &n) || n < 2u || (n & 1u) || !take(&r, &left, NULL, n) ||
        !length_field(&r, &left, 1u, &n) || !n || !take(&r, &left, NULL, n) ||
        !length_field(&r, &left, 2u, &n) || n != left) return SOLARIS_SNIFF_NO;
    int found = 0;
    while (left) {
        size_t extension, bytes;
        if (!length_field(&r, &left, 2u, &extension) || !length_field(&r, &left, 2u, &bytes) || bytes > left)
            return SOLARIS_SNIFF_NO;
        if (extension == 0u) {
            if (found || !server_names(&r, bytes, domain)) return SOLARIS_SNIFF_NO;
            found = 1; left -= bytes;
        } else if (!take(&r, &left, NULL, bytes)) return SOLARIS_SNIFF_NO;
    }
    return found ? SOLARIS_SNIFF_DOMAIN : SOLARIS_SNIFF_NO;
}
