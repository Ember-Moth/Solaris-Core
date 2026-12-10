#include "core/domain/domain.h"
#include <string.h>

solaris_status_t solaris_domain_normalize(uint32_t kind, const char *text, size_t length, char out[256])
{
    int keyword = kind == SOLARIS_DOMAIN_KEYWORD;
    if (!text || !out || kind < SOLARIS_DOMAIN_EXACT || kind > SOLARIS_DOMAIN_KEYWORD) return SOLARIS_EINVAL;
    if (kind == SOLARIS_DOMAIN_SUFFIX && length && text[0] == '.') { ++text; --length; }
    if (!keyword && length && text[length - 1] == '.') --length;
    if (!length || length > 255) return SOLARIS_EINVAL;
    for (size_t i = 0; i < length; ++i) {
        unsigned char value = (unsigned char)text[i];
        if (!((value >= 'a' && value <= 'z') || (value >= 'A' && value <= 'Z') ||
            (value >= '0' && value <= '9') || value == '-' || value == '_' || value == '.')) return SOLARIS_EINVAL;
        if (!keyword && value == '.' && (!i || i + 1 == length || text[i - 1] == '.')) return SOLARIS_EINVAL;
        out[i] = value >= 'A' && value <= 'Z' ? (char)(value + ('a' - 'A')) : (char)value;
    }
    out[length] = 0;
    return SOLARIS_OK;
}
int solaris_domain_match(uint32_t kind, const char *pattern, const char *name)
{
    if (!pattern || !name || !name[0]) return 0;
    size_t size = strlen(pattern), length = strlen(name);
    switch (kind) {
    case SOLARIS_DOMAIN_EXACT: return !strcmp(pattern, name);
    case SOLARIS_DOMAIN_SUFFIX:
        return length >= size && !memcmp(name + length - size, pattern, size) &&
            (length == size || name[length - size - 1] == '.');
    case SOLARIS_DOMAIN_KEYWORD: return strstr(name, pattern) != NULL;
    default: return 0;
    }
}
