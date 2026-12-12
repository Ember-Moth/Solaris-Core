#include "transport/upgrade/internal.h"
#include <string.h>

/* Xray websocket: one binary message per write, any data message read.
 * Client frames carry a fresh random mask (RFC 6455 5.3); server frames are
 * streamed without buffering a whole message. */
static const char *const fields[] = {"ws-host", "ws-path", "ws-headers"};
enum { WS_CONTINUATION = 0, WS_TEXT = 1, WS_BINARY = 2, WS_CLOSE = 8, WS_PING = 9, WS_PONG = 10 };

static solaris_status_t compile(const solaris_config_view_t *view, const solaris_config_sink_t *sink,
    int tls, int reality, solaris_budget_t *budget, void **out)
{ return solaris_upgrade_compile(view, sink, fields, 1, tls, reality, budget, out); }

static solaris_status_t frame(solaris_upgrade_codec_t *codec, uint8_t opcode, const uint8_t *payload, size_t length,
    solaris_buffer_t **wire)
{
    const solaris_upgrade_network_t *n = codec->network;
    size_t header = 2u + (length > 65535u ? 8u : length > 125u ? 2u : 0u) + 4u;
    if (length > SIZE_MAX - header) return SOLARIS_EMSGSIZE;
    uint8_t mask[8];
    solaris_status_t rc = solaris_upgrade_random(n, mask, 4u);
    if (rc == SOLARIS_OK) rc = solaris_buffer_allocate(codec->budget, header + length, wire);
    if (rc != SOLARIS_OK) return rc;
    uint8_t *p = solaris_buffer_mutable_data(*wire);
    size_t used = 2u;
    p[0] = (uint8_t)(0x80u | opcode);
    if (length <= 125u) p[1] = (uint8_t)(0x80u | length);
    else if (length <= 65535u) { p[1] = 0x80u | 126u; p[2] = (uint8_t)(length >> 8); p[3] = (uint8_t)length; used = 4u; }
    else {
        p[1] = 0x80u | 127u;
        for (unsigned i = 0u; i < 8u; ++i) p[2u + i] = (uint8_t)((uint64_t)length >> (56u - 8u * i));
        used = 10u;
    }
    memcpy(p + used, mask, 4u); used += 4u;
    memcpy(mask + 4u, mask, 4u);
    uint64_t word;
    memcpy(&word, mask, 8u);
    size_t i = 0u;
    for (; i + 8u <= length; i += 8u) {
        uint64_t v;
        memcpy(&v, payload + i, 8u); v ^= word; memcpy(p + used + i, &v, 8u);
    }
    for (; i < length; ++i) p[used + i] = payload[i] ^ mask[i & 3u];
    return solaris_buffer_set_length(*wire, header + length);
}
static solaris_status_t encode(void *state, const solaris_slice_t *plain, solaris_buffer_t **wire)
{
    solaris_upgrade_codec_t *codec = state;
    if (codec->close_sent) return SOLARIS_ECLOSED;
    return frame(codec, WS_BINARY, solaris_buffer_data(plain->buffer) + plain->offset, plain->length, wire);
}
static solaris_status_t decode(void *state, const uint8_t *wire, size_t size, size_t *consumed, solaris_buffer_t **plain)
{
    solaris_upgrade_codec_t *codec = state;
    if (!codec->ready) return solaris_upgrade_codec_handshake(codec, wire, size, consumed);
    if (codec->close_received) return SOLARIS_EIO;
    if (codec->frame_active) {
        size_t n = size < codec->payload_left ? size : (size_t)codec->payload_left;
        solaris_status_t rc = solaris_buffer_copy(codec->budget, wire, n, plain);
        if (rc != SOLARIS_OK) return rc;
        *consumed = n; codec->payload_left -= n; codec->frame_active = codec->payload_left != 0u;
        return SOLARIS_OK;
    }
    if (size < 2u) return SOLARIS_EAGAIN;
    int fin = (wire[0] & 0x80u) != 0u;
    unsigned opcode = wire[0] & 0x0fu;
    /* No extension was accepted, and a server never masks. */
    if ((wire[0] & 0x70u) != 0u || (wire[1] & 0x80u) != 0u) return SOLARIS_EIO;
    size_t header = 2u;
    uint64_t length = wire[1] & 0x7fu;
    if (length == 126u) {
        if (size < 4u) return SOLARIS_EAGAIN;
        length = (uint64_t)wire[2] << 8 | wire[3]; header = 4u;
    } else if (length == 127u) {
        if (size < 10u) return SOLARIS_EAGAIN;
        length = 0u;
        for (unsigned i = 0u; i < 8u; ++i) length = length << 8 | wire[2u + i];
        if (length >> 63) return SOLARIS_EIO;
        header = 10u;
    }
    if (opcode >= WS_CLOSE) {
        if (!fin || length > 125u || opcode > WS_PONG) return SOLARIS_EIO;
        if (size - header < length) return SOLARIS_EAGAIN;
        const uint8_t *body = wire + header;
        if (opcode == WS_PING) {
            /* Answer the most recent ping (RFC 6455 5.5.3). */
            memcpy(codec->ping, body, (size_t)length);
            codec->ping_length = (size_t)length; codec->ping_pending = 1;
        } else if (opcode == WS_CLOSE) {
            if (length == 1u) return SOLARIS_EIO;
            /* Echo the status code; data cannot follow either close. */
            codec->close_length = length != 0u ? 2u : 0u;
            if (length != 0u) memcpy(codec->close_code, body, 2u);
            codec->close_received = 1;
        }
        *consumed = header + (size_t)length;
        return SOLARIS_OK;
    }
    if (opcode == WS_CONTINUATION ? !codec->fragmented : (opcode != WS_TEXT && opcode != WS_BINARY) || codec->fragmented)
        return SOLARIS_EIO;
    codec->fragmented = !fin;
    codec->payload_left = length; codec->frame_active = length != 0u;
    *consumed = header;
    return SOLARIS_OK;
}
static solaris_status_t control(void *state, solaris_buffer_t **wire)
{
    solaris_upgrade_codec_t *codec = state;
    *wire = NULL;
    if (codec->close_sent) return SOLARIS_OK;
    if (codec->close_received) {
        codec->close_sent = 1;
        return frame(codec, WS_CLOSE, codec->close_code, codec->close_length, wire);
    }
    if (!codec->ping_pending) return SOLARIS_OK;
    codec->ping_pending = 0;
    return frame(codec, WS_PONG, codec->ping, codec->ping_length, wire);
}
/* A FIN at a message boundary ends the byte stream like a close frame. */
static solaris_status_t finish(void *state)
{
    solaris_upgrade_codec_t *codec = state;
    return codec->frame_active || codec->fragmented ? SOLARIS_EIO : SOLARIS_OK;
}

const solaris_stream_codec_ops_t solaris_upgrade_ws_codec = {
    .receive_limit = UPGRADE_RECEIVE, .create = solaris_upgrade_codec_create, .start = solaris_upgrade_codec_start,
    .encode = encode, .decode = decode, .finish = finish, .destroy = solaris_upgrade_codec_destroy,
    .ready = solaris_upgrade_codec_ready, .control = control,
    /* WebSocket has no half-close; Xray's client never sends one either. */
    .local_shutdown = 1
};
static solaris_status_t create(const void *config, const solaris_module_services_t *services,
    const solaris_proxy_transport_t *secure, void **state)
{ return solaris_upgrade_create(config, services, secure, &solaris_upgrade_ws_codec, state); }

const solaris_proxy_network_module_t solaris_proxy_network_ws = {
    .name = "ws", .fields = fields, .field_count = sizeof(fields) / sizeof(*fields),
    .compile = compile, .free_config = solaris_upgrade_free_config, .create = create,
    .open = solaris_upgrade_open, .retain = solaris_upgrade_retain, .retire = solaris_upgrade_retire,
    .release = solaris_upgrade_release
};
