#ifndef SOLARIS_DOMAIN_H
#define SOLARIS_DOMAIN_H
#include <stddef.h>
#include <stdint.h>
#include <solaris/error.h>

/* Plain ASCII domain names and patterns, shared by routing and DNS. No IDNA,
 * wildcard or partial-label syntax. Normalized text is lowercase, has no
 * trailing dot and is at most 255 bytes plus its terminator. */
enum { SOLARIS_DOMAIN_EXACT = 1, SOLARIS_DOMAIN_SUFFIX = 2, SOLARIS_DOMAIN_KEYWORD = 3 };

/* EXACT/SUFFIX: [A-Za-z0-9_-] labels separated by single dots, one trailing
 * dot removed; SUFFIX also drops one leading dot. KEYWORD: the same bytes,
 * dots anywhere, nothing removed. Pure. */
solaris_status_t solaris_domain_normalize(uint32_t kind, const char *text, size_t length, char out[256]);
/* Both arguments normalized. EXACT: equal; SUFFIX: equal or a label-aligned
 * subdomain; KEYWORD: substring. Pure. */
int solaris_domain_match(uint32_t kind, const char *pattern, const char *name);
#endif
