#include "dns/doh/parse.h"

static int ows(char c) { return c == ' ' || c == '\t'; }
static void trim(const char **value, size_t *length)
{
    while (*length && ows((*value)[0])) { ++*value; --*length; }
    while (*length && ows((*value)[*length - 1])) --*length;
}
static int digit(char c) { return c >= '0' && c <= '9'; }
static char lower(char c) { return c >= 'A' && c <= 'Z' ? (char)(c + 32) : c; }

solaris_status_t doh_parse_age(const char *value, size_t length, uint32_t *out)
{
    if (out) *out = 0;
    if (!out || (!value && length)) return SOLARIS_EINVAL;
    trim(&value, &length);
    if (!length) return SOLARIS_EINVAL;
    uint64_t age = 0; int saturated = 0;
    for (size_t i = 0; i < length; ++i) {
        if (!digit(value[i])) return SOLARIS_EINVAL;
        if (!saturated) {
            age = age * 10u + (uint64_t)(value[i] - '0');
            if (age > UINT32_MAX) saturated = 1;
        }
    }
    *out = saturated ? UINT32_MAX : (uint32_t)age; return SOLARIS_OK;
}
solaris_status_t doh_parse_length(const char *value, size_t length, uint64_t *out)
{
    if (out) *out = 0;
    if (!out || (!value && length)) return SOLARIS_EINVAL;
    trim(&value, &length);
    if (!length) return SOLARIS_EINVAL;
    uint64_t result = 0;
    for (size_t i = 0; i < length; ++i) {
        if (!digit(value[i])) return SOLARIS_EINVAL;
        uint64_t next = (uint64_t)(value[i] - '0');
        if (result > (UINT64_MAX - next) / 10u) return SOLARIS_EOVERFLOW;
        result = result * 10u + next;
    }
    *out = result; return SOLARIS_OK;
}
int doh_media_type_valid(const char *value, size_t length)
{
    static const char expected[] = SOLARIS_DOH_MEDIA_TYPE;
    if (!value && length) return 0;
    trim(&value, &length);
    if (length != sizeof(expected) - 1u) return 0;
    for (size_t i = 0; i < length; ++i) if (lower(value[i]) != expected[i]) return 0;
    return 1;
}
static int hex(char c) { return digit(c) || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F'); }
static int alpha(char c) { return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z'); }
static int path_character(char c)
{
    /* unreserved / sub-delims / ":" / "@"; '/' and '%' are handled by the caller. */
    return alpha(c) || digit(c) || c == '-' || c == '.' || c == '_' || c == '~' || c == '!' || c == '$' ||
        c == '&' || c == '\'' || c == '(' || c == ')' || c == '*' || c == '+' || c == ',' || c == ';' ||
        c == '=' || c == ':' || c == '@';
}
int doh_path_valid(const char *path, size_t length)
{
    if (!path || !length || length > SOLARIS_DOH_MAX_PATH || path[0] != '/' || (length > 1 && path[1] == '/')) return 0;
    size_t segment = 1;
    for (size_t i = 1; i <= length; ++i) {
        if (i == length || path[i] == '/') {
            size_t size = i - segment;
            if ((size == 1 && path[segment] == '.') || (size == 2 && path[segment] == '.' && path[segment + 1] == '.')) return 0;
            segment = i + 1; continue;
        }
        if (path[i] == '%') {
            if (length - i < 3 || !hex(path[i + 1]) || !hex(path[i + 2])) return 0;
            i += 2;
        } else if (!path_character(path[i])) return 0;
    }
    return 1;
}
static int port_valid(const char *port, size_t length)
{
    if (!length || length > 5) return 0;
    unsigned value = 0;
    for (size_t i = 0; i < length; ++i) { if (!digit(port[i])) return 0; value = value * 10u + (unsigned)(port[i] - '0'); }
    return value >= 1u && value <= 65535u;
}
int doh_authority_valid(const char *authority, size_t length)
{
    if (!authority || !length || length > SOLARIS_DOH_MAX_AUTHORITY) return 0;
    size_t host_end;
    if (authority[0] == '[') {
        size_t colons = 0; host_end = 1;
        while (host_end < length && authority[host_end] != ']') {
            char c = authority[host_end++];
            if (c == ':') ++colons; else if (!hex(c) && c != '.') return 0;
        }
        if (host_end == length || host_end == 1 || colons < 2) return 0;
        ++host_end; /* closing bracket */
        if (host_end == length) return 1;
        return authority[host_end] == ':' && port_valid(authority + host_end + 1, length - host_end - 1);
    }
    host_end = 0;
    while (host_end < length && authority[host_end] != ':') {
        char c = authority[host_end];
        if (!alpha(c) && !digit(c) && c != '-' && c != '_' && c != '.') return 0;
        if (c == '.' && (host_end == 0 || authority[host_end - 1] == '.')) return 0;
        ++host_end;
    }
    if (!host_end) return 0;
    if (host_end == length) return 1;
    return port_valid(authority + host_end + 1, length - host_end - 1);
}
static const char alphabet[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
size_t doh_base64url_length(size_t bytes) { return bytes / 3u * 4u + (bytes % 3u ? bytes % 3u + 1u : 0u); }
size_t doh_base64url_encode(const uint8_t *input, size_t length, char *out)
{
    size_t position = 0;
    for (size_t i = 0; i < length; i += 3) {
        uint32_t chunk = (uint32_t)input[i] << 16;
        if (i + 1 < length) chunk |= (uint32_t)input[i + 1] << 8;
        if (i + 2 < length) chunk |= input[i + 2];
        out[position++] = alphabet[chunk >> 18 & 63u]; out[position++] = alphabet[chunk >> 12 & 63u];
        if (i + 1 < length) out[position++] = alphabet[chunk >> 6 & 63u];
        if (i + 2 < length) out[position++] = alphabet[chunk & 63u];
    }
    return position;
}
static int sextet(char c)
{
    if (c >= 'A' && c <= 'Z') return c - 'A';
    if (c >= 'a' && c <= 'z') return c - 'a' + 26;
    if (digit(c)) return c - '0' + 52;
    return c == '-' ? 62 : c == '_' ? 63 : -1;
}
solaris_status_t doh_base64url_decode(const char *text, size_t length, uint8_t *out, size_t capacity, size_t *written)
{
    if (written) *written = 0;
    if (!written || (!text && length) || (!out && capacity) || length % 4u == 1u) return SOLARIS_EINVAL;
    size_t bytes = length / 4u * 3u + (length % 4u ? length % 4u - 1u : 0u);
    for (size_t i = 0; i < length; ++i) if (sextet(text[i]) < 0) return SOLARIS_EINVAL;
    if (bytes > capacity) return SOLARIS_EMSGSIZE;
    size_t position = 0;
    for (size_t i = 0; i < length; i += 4) {
        size_t count = length - i < 4 ? length - i : 4;
        uint32_t chunk = 0;
        for (size_t j = 0; j < 4; ++j) chunk = chunk << 6 | (j < count ? (uint32_t)sextet(text[i + j]) : 0u);
        if ((count == 2 && (chunk & 0xffffu)) || (count == 3 && (chunk & 0xffu))) return SOLARIS_EINVAL;
        out[position++] = (uint8_t)(chunk >> 16);
        if (count > 2) out[position++] = (uint8_t)(chunk >> 8);
        if (count > 3) out[position++] = (uint8_t)chunk;
    }
    *written = position; return SOLARIS_OK;
}
