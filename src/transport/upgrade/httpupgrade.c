#include "transport/upgrade/internal.h"
#include <string.h>

/* Xray httpupgrade: the WebSocket opening handshake, then raw bytes. Like
 * Xray's ConnRF, the 101 is checked for Upgrade/Connection only; a
 * Sec-WebSocket-Accept is not required. */
static const char *const fields[] = {"httpupgrade-host", "httpupgrade-path", "httpupgrade-headers"};

static solaris_status_t compile(const solaris_config_view_t *view, const solaris_config_sink_t *sink,
    int tls, int reality, solaris_budget_t *budget, void **out)
{ return solaris_upgrade_compile(view, sink, fields, 0, tls, reality, budget, out); }

static solaris_budget_t *budget(void *state) { return ((solaris_upgrade_codec_t *)state)->budget; }
static solaris_status_t encode(void *state, const solaris_slice_t *plain, solaris_buffer_t **wire)
{ return solaris_buffer_copy(budget(state), solaris_buffer_data(plain->buffer) + plain->offset, plain->length, wire); }
static solaris_status_t decode(void *state, const uint8_t *wire, size_t size, size_t *consumed, solaris_buffer_t **plain)
{
    solaris_upgrade_codec_t *codec = state;
    if (!codec->ready) return solaris_upgrade_codec_handshake(codec, wire, size, consumed);
    solaris_status_t rc = solaris_buffer_copy(budget(state), wire, size, plain);
    if (rc == SOLARIS_OK) *consumed = size;
    return rc;
}
static solaris_status_t finish(void *state) { (void)state; return SOLARIS_OK; }

const solaris_stream_codec_ops_t solaris_upgrade_httpupgrade_codec = {
    .receive_limit = UPGRADE_RECEIVE, .create = solaris_upgrade_codec_create, .start = solaris_upgrade_codec_start,
    .encode = encode, .decode = decode, .finish = finish, .destroy = solaris_upgrade_codec_destroy,
    .ready = solaris_upgrade_codec_ready
};
static solaris_status_t create(const void *config, const solaris_module_services_t *services,
    const solaris_proxy_transport_t *secure, void **state)
{ return solaris_upgrade_create(config, services, secure, &solaris_upgrade_httpupgrade_codec, state); }

const solaris_proxy_network_module_t solaris_proxy_network_httpupgrade = {
    .name = "httpupgrade", .fields = fields, .field_count = sizeof(fields) / sizeof(*fields),
    .compile = compile, .free_config = solaris_upgrade_free_config, .create = create,
    .open = solaris_upgrade_open, .retain = solaris_upgrade_retain, .retire = solaris_upgrade_retire,
    .release = solaris_upgrade_release
};
