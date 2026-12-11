#ifndef SOLARIS_HTTP2_PROFILE_H
#define SOLARIS_HTTP2_PROFILE_H

#include "transport/http2/client.h"
#include <nghttp2/nghttp2.h>

enum { SOLARIS_HTTP2_HEADER_COUNT = 32, SOLARIS_HTTP2_HEADER_BLOCK = 4096,
    SOLARIS_HTTP2_CHROME_DATA = 16384 - 9 };

/* Internal helpers; profile choice never affects carrier/TLS settings. */
solaris_status_t solaris_http2_profile_preface(nghttp2_session *session, uint32_t profile);
solaris_status_t solaris_http2_profile_headers(uint32_t profile, const solaris_http2_request_t *request,
    nghttp2_nv fields[SOLARIS_HTTP2_HEADER_COUNT]);
solaris_status_t solaris_http2_chrome_priority(solaris_budget_t *budget,
    const uint8_t *wire, size_t size, uint32_t parent, solaris_buffer_t **out);

#endif
