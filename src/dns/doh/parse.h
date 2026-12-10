#ifndef SOLARIS_DOH_PARSE_H
#define SOLARIS_DOH_PARSE_H
#include <stddef.h>
#include <stdint.h>
#include <solaris/error.h>

/* Pure RFC 8484 text helpers: no allocation, no I/O, no global state. Inputs
 * are binary-safe (length-delimited, never NUL-terminated by contract) so the
 * parsers can be driven directly by a fuzzer. */
#define SOLARIS_DOH_DEFAULT_PATH "/dns-query"
#define SOLARIS_DOH_MEDIA_TYPE "application/dns-message"
#define SOLARIS_DOH_MAX_PATH 1024u
#define SOLARIS_DOH_MAX_AUTHORITY 255u

/* RFC 9111 Age = delta-seconds = 1*DIGIT, optionally surrounded by SP/HTAB.
 * Empty values, signs, decimals, lists, hexadecimal or any other byte are
 * EINVAL. Values above UINT32_MAX saturate; they are valid and mean "older
 * than any DNS TTL". Duplicate-field policy belongs to the caller. */
solaris_status_t doh_parse_age(const char *value, size_t length, uint32_t *out);
/* RFC 9110 content-length = 1*DIGIT, optional SP/HTAB. Unlike Age, a value that
 * does not fit uint64_t is EOVERFLOW because the exact length matters. */
solaris_status_t doh_parse_length(const char *value, size_t length, uint64_t *out);
/* Exactly "application/dns-message", ASCII case-insensitive, with optional
 * SP/HTAB around it. Any parameter (";..."), list, wildcard or suffix is
 * rejected: RFC 8484 defines no parameter, and an unknown one is not "harmless"
 * for a media type that selects a binary codec. */
int doh_media_type_valid(const char *value, size_t length);
/* RFC 3986 path-absolute without query/fragment: leading '/', non-empty first
 * segment, only unreserved/sub-delims/":"/"@"/"/" or well-formed %HH, no "."
 * or ".." segment, at most SOLARIS_DOH_MAX_PATH bytes. */
int doh_path_valid(const char *path, size_t length);
/* HTTP/2 :authority = host [":" port] with no userinfo. host is a DNS-style
 * reg-name (letters, digits, '-', '_', '.') or "[IPv6]" without a zone; port is
 * 1..65535 decimal digits. At most SOLARIS_DOH_MAX_AUTHORITY bytes. */
int doh_authority_valid(const char *authority, size_t length);
/* RFC 4648 section 5, no padding. Length is ceil(4n/3). Encode writes exactly
 * doh_base64url_length(n) bytes and no NUL. Decode is canonical: padding, the
 * '+' and '/' alphabet, whitespace, impossible lengths and non-zero trailing
 * bits are EINVAL; capacity overflow is EMSGSIZE. */
size_t doh_base64url_length(size_t bytes);
size_t doh_base64url_encode(const uint8_t *input, size_t length, char *out);
solaris_status_t doh_base64url_decode(const char *text, size_t length,
    uint8_t *out, size_t capacity, size_t *written);
#endif
