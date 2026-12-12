#ifndef SOLARIS_HTTP2_PROFILE_H
#define SOLARIS_HTTP2_PROFILE_H

#include "transport/http2/client.h"
#include <nghttp2/nghttp2.h>

enum { SOLARIS_HTTP2_HEADER_COUNT = 64, SOLARIS_HTTP2_HEADER_BLOCK = 4096,
    /* One HEADERS frame of the minimum frame size, with room for priority. */
    SOLARIS_HTTP2_HEADER_BLOCK_MAX = 16384 - 5, SOLARIS_HTTP2_CHROME_DATA = 16384 - 9 };

/* Internal helpers; profile choice never affects carrier/TLS settings. */
solaris_status_t solaris_http2_profile_preface(nghttp2_session *session, uint32_t profile);
solaris_status_t solaris_http2_profile_headers(uint32_t profile, size_t block, const solaris_http2_request_t *request,
    nghttp2_nv fields[SOLARIS_HTTP2_HEADER_COUNT]);
/* The output must have room for size + 5 bytes. */
solaris_status_t solaris_http2_chrome_priority(uint8_t *out, const uint8_t *wire, size_t size, uint32_t parent);

#endif
