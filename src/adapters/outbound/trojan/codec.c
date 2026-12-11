#include "adapters/outbound/trojan/internal.h"
#include "codec/address/socks.h"
#include <openssl/crypto.h>
#include <string.h>

#define SOCKS_ADDRESS_MAX (1u + 1u + 255u + 2u)
#define REQUEST_FIXED (SOLARIS_TROJAN_AUTH_SIZE + 5u)
#define PACKET_FIXED 4u

static void write_request(uint8_t *wire, const uint8_t *auth, uint8_t command,
    const uint8_t *address, size_t length)
{
    memcpy(wire, auth, SOLARIS_TROJAN_AUTH_SIZE);
    wire += SOLARIS_TROJAN_AUTH_SIZE;
    *wire++ = '\r'; *wire++ = '\n'; *wire++ = command;
    memcpy(wire, address, length);
    wire[length] = '\r'; wire[length + 1u] = '\n';
}

static solaris_status_t buffer_allocate(solaris_budget_t *budget, size_t length, solaris_buffer_t **out)
{
    solaris_status_t rc = solaris_buffer_allocate(budget, length, out);
    if (rc != SOLARIS_OK) return rc;
    rc = solaris_buffer_set_length(*out, length);
    if (rc != SOLARIS_OK) { solaris_buffer_release(*out); *out = NULL; }
    return rc;
}

typedef struct trojan_stream_codec {
    solaris_budget_t *budget;
    solaris_buffer_t *request;
} trojan_stream_codec_t;

static solaris_status_t stream_create(const void *parameters, solaris_budget_t *budget, void **out)
{
    const solaris_trojan_stream_parameters_t *p = parameters;
    if (p == NULL || p->auth == NULL || p->destination == NULL) return SOLARIS_EINVAL;
    uint8_t address[SOCKS_ADDRESS_MAX]; size_t length;
    solaris_status_t rc = solaris_socks_address_write(p->destination, address, sizeof(address), &length);
    if (rc != SOLARIS_OK) return rc;
    trojan_stream_codec_t *codec = solaris_memory_allocate(budget, sizeof(*codec));
    if (codec == NULL) return SOLARIS_ENOMEM;
    codec->budget = budget;
    rc = buffer_allocate(budget, REQUEST_FIXED + length, &codec->request);
    if (rc != SOLARIS_OK) { solaris_memory_free(codec); return rc; }
    write_request(solaris_buffer_mutable_data(codec->request), p->auth, SOLARIS_TROJAN_CONNECT, address, length);
    *out = codec; return SOLARIS_OK;
}
static solaris_status_t stream_start(void *state, solaris_buffer_t **out)
{
    trojan_stream_codec_t *codec = state;
    /* Send CONNECT without waiting for a write: server-speaks-first streams
     * and shutdown without payload must also reach the destination. */
    *out = codec->request; codec->request = NULL; return SOLARIS_OK;
}
static solaris_status_t stream_encode(void *state, const solaris_slice_t *plain, solaris_buffer_t **out)
{
    trojan_stream_codec_t *codec = state;
    if (plain->length == 0u) { *out = NULL; return SOLARIS_OK; }
    return solaris_buffer_copy(codec->budget, solaris_buffer_data(plain->buffer) + plain->offset, plain->length, out);
}
static solaris_status_t stream_decode(void *state, const uint8_t *wire, size_t size, size_t *consumed, solaris_buffer_t **out)
{
    trojan_stream_codec_t *codec = state;
    solaris_status_t rc = solaris_buffer_copy(codec->budget, wire, size, out);
    *consumed = rc == SOLARIS_OK ? size : 0u; return rc;
}
static solaris_status_t finish(void *state) { (void)state; return SOLARIS_OK; }
static void stream_destroy(void *state)
{
    trojan_stream_codec_t *codec = state;
    solaris_buffer_release(codec->request); solaris_memory_free(codec);
}
const solaris_stream_codec_ops_t solaris_trojan_stream_codec = {
    .receive_limit = 32768u, .create = stream_create, .start = stream_start,
    .encode = stream_encode, .decode = stream_decode, .finish = finish, .destroy = stream_destroy
};

typedef struct trojan_datagram_codec {
    solaris_budget_t *budget;
    uint8_t auth[SOLARIS_TROJAN_AUTH_SIZE];
    int requested;
} trojan_datagram_codec_t;

static solaris_status_t datagram_create(const void *parameters, solaris_budget_t *budget, void **out)
{
    if (parameters == NULL) return SOLARIS_EINVAL;
    trojan_datagram_codec_t *codec = solaris_memory_allocate(budget, sizeof(*codec));
    if (codec == NULL) return SOLARIS_ENOMEM;
    codec->budget = budget; codec->requested = 0;
    memcpy(codec->auth, parameters, sizeof(codec->auth));
    *out = codec; return SOLARIS_OK;
}
static solaris_status_t datagram_start(void *state, solaris_buffer_t **out)
{ (void)state; *out = NULL; return SOLARIS_OK; }
static solaris_status_t datagram_encode(void *state, const solaris_address_t *destination,
    const solaris_slice_t *plain, solaris_buffer_t **out)
{
    trojan_datagram_codec_t *codec = state; *out = NULL;
    if (plain->length > (size_t)UINT16_MAX) return SOLARIS_EMSGSIZE;
    uint8_t address[SOCKS_ADDRESS_MAX]; size_t length;
    solaris_status_t rc = solaris_socks_address_write(destination, address, sizeof(address), &length);
    if (rc != SOLARIS_OK) return rc;
    size_t request = codec->requested ? 0u : REQUEST_FIXED + length;
    rc = buffer_allocate(codec->budget, request + length + PACKET_FIXED + plain->length, out);
    if (rc != SOLARIS_OK) return rc;
    uint8_t *wire = solaris_buffer_mutable_data(*out);
    /* The first destination is also the association request's address. The
     * backend queues this header and the first packet as one atomic write. */
    if (request != 0u) {
        write_request(wire, codec->auth, SOLARIS_TROJAN_UDP_ASSOCIATE, address, length);
        OPENSSL_cleanse(codec->auth, sizeof(codec->auth)); codec->requested = 1;
    }
    wire += request;
    memcpy(wire, address, length); wire += length;
    wire[0] = (uint8_t)(plain->length >> 8); wire[1] = (uint8_t)plain->length;
    wire[2] = '\r'; wire[3] = '\n';
    if (plain->length != 0u)
        memcpy(wire + PACKET_FIXED, solaris_buffer_data(plain->buffer) + plain->offset, plain->length);
    return SOLARIS_OK;
}
static solaris_status_t datagram_decode(void *state, const uint8_t *wire, size_t size, size_t *consumed,
    solaris_address_t *source, solaris_buffer_t **out)
{
    trojan_datagram_codec_t *codec = state;
    *consumed = 0u; *out = NULL;
    solaris_address_t address; size_t length;
    solaris_status_t rc = solaris_socks_address_read(wire, size, &address, &length);
    if (rc != SOLARIS_OK) return rc;
    if (size - length < PACKET_FIXED) return SOLARIS_EAGAIN;
    const uint8_t *packet = wire + length;
    if (packet[2] != '\r' || packet[3] != '\n') return SOLARIS_EIO;
    size_t count = ((size_t)packet[0] << 8) | packet[1];
    if (size - length - PACKET_FIXED < count) return SOLARIS_EAGAIN;
    rc = solaris_buffer_copy(codec->budget, packet + PACKET_FIXED, count, out);
    if (rc == SOLARIS_OK) { *source = address; *consumed = length + PACKET_FIXED + count; }
    return rc;
}
static void datagram_destroy(void *state)
{
    trojan_datagram_codec_t *codec = state;
    OPENSSL_cleanse(codec->auth, sizeof(codec->auth)); solaris_memory_free(codec);
}
const solaris_datagram_codec_ops_t solaris_trojan_datagram_codec = {
    .frame_limit = REQUEST_FIXED + 2u * SOCKS_ADDRESS_MAX + PACKET_FIXED + UINT16_MAX,
    .message_limit = UINT16_MAX, .create = datagram_create, .start = datagram_start, .encode = datagram_encode,
    .decode = datagram_decode, .finish = finish, .destroy = datagram_destroy
};
