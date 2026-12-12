#include "transport/http2/profile.h"
#include <string.h>

solaris_status_t solaris_http2_profile_preface(nghttp2_session *session, uint32_t profile)
{
    const nghttp2_settings_entry settings[] = {
        {NGHTTP2_SETTINGS_HEADER_TABLE_SIZE, 65536}, {NGHTTP2_SETTINGS_ENABLE_PUSH, 0},
        {NGHTTP2_SETTINGS_INITIAL_WINDOW_SIZE, 6291456}, {NGHTTP2_SETTINGS_MAX_HEADER_LIST_SIZE, 262144}
    };
    const nghttp2_settings_entry ordinary[] = {{NGHTTP2_SETTINGS_ENABLE_PUSH, 0}, {NGHTTP2_SETTINGS_MAX_HEADER_LIST_SIZE, 262144}};
    int rc;
    if (profile == SOLARIS_HTTP2_CHROME_159) {
        rc = nghttp2_submit_settings(session, NGHTTP2_FLAG_NONE, settings, sizeof(settings) / sizeof(settings[0]));
        if (rc == 0) rc = nghttp2_submit_window_update(session, NGHTTP2_FLAG_NONE, 0, 15663105);
    } else rc = nghttp2_submit_settings(session, NGHTTP2_FLAG_NONE, ordinary, sizeof(ordinary) / sizeof(ordinary[0]));
    return rc == 0 ? SOLARIS_OK : (rc == NGHTTP2_ERR_NOMEM ? SOLARIS_ENOMEM : SOLARIS_EIO);
}

static unsigned chrome_rank(const char *name)
{
    static const char *const pseudo[] = {":method", ":authority", ":scheme", ":path", ":protocol"};
    for (unsigned i = 0u; i < (unsigned)(sizeof(pseudo) / sizeof(*pseudo)); ++i)
        if (strcmp(name, pseudo[i]) == 0) return i;
    return name[0] == ':' ? 5u : 6u;
}

static size_t bounded_length(const char *text, size_t maximum)
{
    size_t n = 0u;
    while (n < maximum && text[n] != '\0') ++n;
    return n;
}

solaris_status_t solaris_http2_profile_headers(uint32_t profile, size_t block, const solaris_http2_request_t *request,
    nghttp2_nv fields[SOLARIS_HTTP2_HEADER_COUNT])
{
    if (request->headers == NULL || request->header_count == 0u || block < 16u * SOLARIS_HTTP2_HEADER_COUNT ||
        block > SOLARIS_HTTP2_HEADER_BLOCK_MAX) return SOLARIS_EINVAL;
    if (request->header_count > SOLARIS_HTTP2_HEADER_COUNT) return SOLARIS_EMSGSIZE;
    /* Leave room for HPACK representation overhead even if all names/values
     * are new, so any Chrome HEADERS fits in one fixed-size frame. */
    size_t remaining = block - 16u * request->header_count;
    int regular = 0;
    for (size_t i = 0u; i < request->header_count; ++i) {
        const solaris_http2_header_t *f = &request->headers[i];
        if (f->name == NULL || f->value == NULL || (regular && f->name[0] == ':')) return SOLARIS_EINVAL;
        if (f->name[0] != ':') regular = 1;
        size_t namelen = bounded_length(f->name, remaining + 1u);
        if (namelen > remaining) return SOLARIS_EMSGSIZE;
        remaining -= namelen;
        size_t valuelen = bounded_length(f->value, remaining + 1u);
        if (valuelen > remaining) return SOLARIS_EMSGSIZE;
        remaining -= valuelen;
        if (!nghttp2_check_header_name((const uint8_t *)f->name, namelen) ||
            !nghttp2_check_header_value_rfc9113((const uint8_t *)f->value, valuelen)) return SOLARIS_EINVAL;
        fields[i] = (nghttp2_nv){(uint8_t *)f->name, (uint8_t *)f->value, namelen, valuelen,
            f->sensitive ? NGHTTP2_NV_FLAG_NO_INDEX : NGHTTP2_NV_FLAG_NONE};
    }
    if (profile == SOLARIS_HTTP2_CHROME_159) {
        for (size_t i = 1u; i < request->header_count && fields[i].name[0] == ':'; ++i) {
            nghttp2_nv field = fields[i];
            unsigned rank = chrome_rank((const char *)field.name);
            size_t j = i;
            while (j != 0u && chrome_rank((const char *)fields[j - 1u].name) > rank) {
                fields[j] = fields[j - 1u]; --j;
            }
            fields[j] = field;
        }
    }
    return SOLARIS_OK;
}

solaris_status_t solaris_http2_chrome_priority(solaris_budget_t *budget, const uint8_t *wire, size_t size,
    uint32_t parent, solaris_buffer_t **out)
{
    /* Pinned nghttp2 ignores pri_spec. Add legacy priority ahead of HPACK
     * bytes in the bounded HEADERS frame without altering its stream state. */
    if (size < 9u || size > 16384u + 9u - 5u || wire[3] != NGHTTP2_HEADERS ||
        (wire[4] & (NGHTTP2_FLAG_PADDED | NGHTTP2_FLAG_PRIORITY)) != 0u ||
        (wire[4] & NGHTTP2_FLAG_END_HEADERS) == 0u ||
        ((size_t)wire[0] << 16 | (size_t)wire[1] << 8 | wire[2]) != size - 9u)
        return SOLARIS_EIO;
    solaris_status_t rc = solaris_buffer_allocate(budget, size + 5u, out);
    if (rc != SOLARIS_OK) return rc;
    uint8_t *p = solaris_buffer_mutable_data(*out);
    memcpy(p, wire, 9u);
    size_t length = size - 4u;
    p[0] = (uint8_t)(length >> 16); p[1] = (uint8_t)(length >> 8); p[2] = (uint8_t)length;
    p[4] |= NGHTTP2_FLAG_PRIORITY;
    p[9] = (uint8_t)(0x80u | (parent >> 24)); p[10] = (uint8_t)(parent >> 16);
    p[11] = (uint8_t)(parent >> 8); p[12] = (uint8_t)parent;
    /* Choose Chrome's default tunnel priority. Higher-layer request
     * priorities and Chromium-specific scheduling are not simulated. */
    p[13] = 146u;
    memcpy(p + 14u, wire + 9u, size - 9u);
    (void)solaris_buffer_set_length(*out, size + 5u);
    return SOLARIS_OK;
}
