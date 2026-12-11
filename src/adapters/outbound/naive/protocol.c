#include "adapters/outbound/naive/protocol.h"
#include <openssl/crypto.h>
#include <openssl/evp.h>
#include <openssl/rand.h>
#include <stdio.h>
#include <string.h>
#include <uv.h>

#define PADDING_PAYLOAD_MAX 65535u
#define PADDING_FRAME_MAX (3u + PADDING_PAYLOAD_MAX + 255u)

static solaris_status_t random_bytes(const solaris_crypto_source_t *source, uint8_t *out, size_t size)
{
    if (source->random != NULL) return source->random(source->context, out, size);
    return RAND_bytes(out, size) == 1 ? SOLARIS_OK : SOLARIS_EIO;
}

void solaris_naive_basic_auth(const char *username, const char *password, char out[SOLARIS_NAIVE_AUTH_CAPACITY])
{
    uint8_t credentials[2 * SOLARIS_NAIVE_CREDENTIAL_MAX + 1];
    size_t user_length = strlen(username), pass_length = strlen(password);
    memcpy(credentials, username, user_length);
    credentials[user_length] = ':';
    memcpy(credentials + user_length + 1u, password, pass_length);
    memcpy(out, "Basic ", 6u);
    (void)EVP_EncodeBlock((uint8_t *)out + 6u, credentials, user_length + 1u + pass_length);
    OPENSSL_cleanse(credentials, sizeof(credentials));
}

static solaris_status_t authority(const solaris_address_t *peer, char *out, size_t capacity)
{
    char ip[46]; const char *host = ip;
    if (peer->family == SOLARIS_ADDRESS_DOMAIN) {
        const char *end = memchr(peer->host, '\0', sizeof(peer->host));
        if (end == NULL || end == peer->host) return SOLARIS_EINVAL;
        for (const char *p = peer->host; p != end; ++p) {
            const char c = *p;
            if (!((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') ||
                  c == '-' || c == '.' || c == '_')) return SOLARIS_EINVAL;
        }
        host = peer->host;
    } else if (peer->family == SOLARIS_ADDRESS_IPV4 || peer->family == SOLARIS_ADDRESS_IPV6) {
        if (peer->scope_id != 0u || uv_inet_ntop(peer->family == SOLARIS_ADDRESS_IPV4 ? AF_INET : AF_INET6,
                peer->ip, ip, sizeof(ip)) != 0) return SOLARIS_EINVAL;
    } else return SOLARIS_EINVAL;
    int n = snprintf(out, capacity, peer->family == SOLARIS_ADDRESS_IPV6 ? "[%s]:%u" : "%s:%u", host, (unsigned)peer->port);
    return n > 0 && (size_t)n < capacity ? SOLARIS_OK : SOLARIS_EMSGSIZE;
}

static void header(solaris_naive_headers_t *h, const char *name, const char *value, int sensitive)
{ h->fields[h->count++] = (solaris_http2_header_t){name, value, sensitive}; }

solaris_status_t solaris_naive_headers(const solaris_address_t *peer, const char *auth,
    const solaris_crypto_source_t *crypto, solaris_naive_headers_t *out)
{
    out->count = 0u;
    solaris_status_t rc = authority(peer, out->authority, sizeof(out->authority));
    if (rc != SOLARIS_OK) return rc;
    /* sing-box's cronet-go Naive client uses the same 30..61 range as
     * the sing-box inbound, rather than NaiveProxy's client-side 16..32. */
    uint8_t random[9];
    rc = random_bytes(crypto, random, sizeof(random));
    if (rc != SOLARIS_OK) return rc;
    static const char alphabet[] = "!#$()+<>?@[]^`{}";
    size_t length = 30u + (random[8] & 31u);
    for (size_t i = 0u; i < 16u; ++i) out->padding[i] = alphabet[(random[i / 2u] >> (4u * (i % 2u))) & 15u];
    memset(out->padding + 16u, '~', length - 16u);
    out->padding[length] = '\0';
    header(out, ":method", "CONNECT", 0);
    header(out, ":authority", out->authority, 0);
    header(out, "user-agent", "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/159.0.0.0 Safari/537.36", 0);
    if (*auth != '\0') header(out, "proxy-authorization", auth, 1);
    header(out, "padding", out->padding, 1);
    return SOLARIS_OK;
}

solaris_status_t solaris_naive_padding_mode(int padding_present, const uint8_t *reply, size_t size, int *enabled)
{
    if (reply == NULL) { *enabled = padding_present; return SOLARIS_OK; }
    if (size != 1u || (*reply != '0' && *reply != '1')) return SOLARIS_EIO;
    *enabled = *reply == '1'; return SOLARIS_OK;
}

typedef struct padding_codec {
    solaris_budget_t *budget;
    solaris_crypto_source_t crypto;
    size_t received, written;
    solaris_naive_padding_state_t negotiation;
} padding_codec_t;

static solaris_status_t padding_create(const void *parameters, solaris_budget_t *budget, void **out)
{
    /* The filter API borrows its parameters. Publish the owner-only handoff
     * before filter_open synchronously invokes the carrier factory. */
    const solaris_naive_padding_parameters_t *handoff = parameters;
    padding_codec_t *p = solaris_memory_allocate(budget, sizeof(*p));
    if (p == NULL) return SOLARIS_ENOMEM;
    *p = (padding_codec_t){.budget = budget, .crypto = handoff->crypto,
        .negotiation = {.omit_reply_padding = handoff->sing_uot}};
    *handoff->negotiated = &p->negotiation; *out = p;
    return SOLARIS_OK;
}
static solaris_status_t padding_start(void *state, solaris_buffer_t **preface)
{ (void)state; *preface = NULL; return SOLARIS_OK; }

static solaris_status_t padding_encode(void *state, const solaris_slice_t *plain, solaris_buffer_t **wire)
{
    padding_codec_t *p = state; *wire = NULL;
    if (plain->length == 0u) return SOLARIS_OK;
    if (!p->negotiation.enabled || p->written == SOLARIS_NAIVE_PADDING_FRAMES) {
        solaris_status_t copy = solaris_buffer_copy(p->budget, solaris_buffer_data(plain->buffer) + plain->offset, plain->length, wire);
        if (copy == SOLARIS_OK) p->negotiation.encoded = 1;
        return copy;
    }
    uint8_t pad[SOLARIS_NAIVE_PADDING_FRAMES];
    size_t frames = 1u + (plain->length - 1u) / PADDING_PAYLOAD_MAX;
    if (frames > SOLARIS_NAIVE_PADDING_FRAMES - p->written) frames = SOLARIS_NAIVE_PADDING_FRAMES - p->written;
    solaris_status_t rc = random_bytes(&p->crypto, pad, frames);
    if (rc != SOLARIS_OK) return rc;
    size_t overhead = 0u;
    for (size_t i = 0u; i < frames; ++i) overhead += 3u + pad[i];
    if (plain->length > SIZE_MAX - overhead) return SOLARIS_EOVERFLOW;
    rc = solaris_buffer_allocate(p->budget, plain->length + overhead, wire);
    if (rc != SOLARIS_OK) return rc;
    uint8_t *out = solaris_buffer_mutable_data(*wire);
    const uint8_t *input = solaris_buffer_data(plain->buffer) + plain->offset;
    size_t left = plain->length;
    for (size_t i = 0u; i < frames; ++i) {
        size_t part = left < PADDING_PAYLOAD_MAX ? left : PADDING_PAYLOAD_MAX;
        out[0] = (uint8_t)(part >> 8); out[1] = (uint8_t)part; out[2] = pad[i];
        memcpy(out + 3u, input, part); memset(out + 3u + part, 0, pad[i]);
        input += part; left -= part; out += 3u + part + pad[i];
    }
    if (left != 0u) memcpy(out, input, left);
    (void)solaris_buffer_set_length(*wire, plain->length + overhead);
    p->written += frames; p->negotiation.encoded = 1;
    return SOLARIS_OK;
}

static solaris_status_t padding_decode(void *state, const uint8_t *wire, size_t size,
    size_t *consumed, solaris_buffer_t **plain)
{
    padding_codec_t *p = state; *consumed = 0u; *plain = NULL;
    if (!p->negotiation.enabled || p->received == SOLARIS_NAIVE_PADDING_FRAMES) {
        if (size == 0u) return SOLARIS_EAGAIN;
        *consumed = size; return solaris_buffer_copy(p->budget, wire, size, plain);
    }
    if (size < 3u) return SOLARIS_EAGAIN;
    size_t payload = (size_t)wire[0] << 8 | wire[1];
    /* sing-box v1.12.12 UoT uses naiveH2Conn.Write, whose first eight
     * records advertise a length but omit the padding bytes. Do not guess
     * from record or DATA boundaries. TCP and outgoing DATA follow variant 1. */
    size_t frame = 3u + payload + (p->negotiation.omit_reply_padding ? 0u : wire[2]);
    if (size < frame) return SOLARIS_EAGAIN;
    /* Padding is ignored (including nonzero bytes); zero-length payload is
     * legal. The filter rejects EOF if this parser has left any bytes. */
    solaris_status_t rc = payload == 0u ? SOLARIS_OK : solaris_buffer_copy(p->budget, wire + 3u, payload, plain);
    if (rc == SOLARIS_OK) { *consumed = frame; ++p->received; }
    return rc;
}
static solaris_status_t padding_finish(void *state) { (void)state; return SOLARIS_OK; }
static void padding_destroy(void *state) { solaris_memory_free(state); }
const solaris_stream_codec_ops_t solaris_naive_padding_codec = {
    .receive_limit = PADDING_FRAME_MAX + 16384u, .create = padding_create,
    .start = padding_start, .encode = padding_encode, .decode = padding_decode,
    .finish = padding_finish, .destroy = padding_destroy
};
