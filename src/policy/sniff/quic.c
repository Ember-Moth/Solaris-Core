#include "policy/sniff/client_hello.h"
#include <openssl/aead.h>
#include <openssl/aes.h>
#include <openssl/hkdf.h>
#include <openssl/digest.h>
#include <string.h>

/* RFC 9001 §5 and RFC 9369 §3: Initial protection only, using the public
 * client DCID. This does not derive handshake/application keys. */
enum { MIN_DATAGRAM = 1200, MAX_DATAGRAM = 65527, MAX_CRYPTO = 16384, MAX_PACKETS = 32, CID_LIMIT = 20 };
#define PN_LIMIT (UINT64_C(1) << 62u)

typedef struct quic_version {
    uint32_t wire;
    uint8_t initial, retry;
    uint8_t salt[20];
    const char *key, *iv, *hp;
} quic_version_t;
static const quic_version_t versions[] = {
    {1u, 0u, 3u, {0x38,0x76,0x2c,0xf7,0xf5,0x59,0x34,0xb3,0x4d,0x17,0x9a,0xe6,0xa4,0xc8,0x0c,0xad,0xcc,0xbb,0x7f,0x0a},
        "quic key", "quic iv", "quic hp"},
    {UINT32_C(0x6b3343cf), 1u, 0u, {0x0d,0xed,0xe3,0xde,0xf7,0x00,0xa6,0xdb,0x81,0x93,0x81,0xbe,0x6e,0x26,0x9d,0xcb,0xf9,0xbd,0x2e,0xd9},
        "quicv2 key", "quicv2 iv", "quicv2 hp"}
};

typedef struct bytes { const uint8_t *p; size_t length; } bytes_t;
typedef struct quic_packet {
    const quic_version_t *version;
    bytes_t dcid;
    size_t pn_offset, length;
    int initial;
} quic_packet_t;
typedef struct quic_initial {
    EVP_AEAD_CTX aead;
    AES_KEY hp;
    uint8_t iv[12];
    uint64_t expected;
    size_t limit, contiguous;
    uint8_t *crypto, *present, *scratch;
} quic_initial_t;

static int varint(bytes_t *in, uint64_t *out)
{
    if (!in->length) return 0;
    const uint8_t *p = in->p;
    size_t width = (size_t)1u << (p[0] >> 6u);
    if (width > in->length) return 0;
    uint64_t value = p[0] & 63u;
    for (size_t i = 1; i < width; ++i) value = (value << 8u) | p[i];
    in->p += width; in->length -= width; *out = value;
    return 1;
}

static int skip(bytes_t *in, uint64_t n)
{
    if (n > in->length) return 0;
    in->p += (size_t)n; in->length -= (size_t)n;
    return 1;
}

static int cid(bytes_t *in, bytes_t *out)
{
    if (!in->length || *in->p > CID_LIMIT) return 0;
    size_t length = *in->p;
    if (!skip(in, 1u) || length > in->length) return 0;
    if (out) *out = (bytes_t){in->p, length};
    return skip(in, length);
}

static int packet_header(bytes_t wire, quic_packet_t *out)
{
    if (wire.length < 7u || (wire.p[0] & 0xc0u) != 0xc0u) return 0;
    const uint8_t *p = wire.p;
    uint32_t version = (uint32_t)p[1] << 24u | (uint32_t)p[2] << 16u | (uint32_t)p[3] << 8u | p[4];
    const quic_version_t *v = NULL;
    for (size_t i = 0; i < sizeof(versions) / sizeof(*versions); ++i)
        if (versions[i].wire == version) v = &versions[i];
    if (!v) return 0;
    unsigned type = (p[0] >> 4u) & 3u;
    if (type == v->retry || !skip(&wire, 5u) || !cid(&wire, &out->dcid) || !cid(&wire, NULL)) return 0;
    out->version = v;
    out->initial = type == v->initial;
    uint64_t length;
    if (out->initial && (!varint(&wire, &length) || !skip(&wire, length))) return 0;
    if (!varint(&wire, &length) || length < 4u + AES_BLOCK_SIZE || length > wire.length) return 0;
    out->pn_offset = (size_t)(wire.p - p);
    out->length = out->pn_offset + (size_t)length;
    return 1;
}

static int expand(uint8_t *out, size_t size, const uint8_t secret[32], const char *label)
{
    static const char prefix[] = "tls13 ";
    uint8_t info[32] = {0};
    size_t length = sizeof(prefix) - 1u + strlen(label);
    if (length > sizeof(info) - 4u) return 0;
    info[1] = (uint8_t)size;
    info[2] = (uint8_t)length;
    memcpy(info + 3, prefix, sizeof(prefix) - 1u);
    memcpy(info + 3u + sizeof(prefix) - 1u, label, strlen(label));
    return HKDF_expand(out, size, EVP_sha256(), secret, 32u, info, length + 4u);
}

static int initial_keys(quic_initial_t *state, const quic_packet_t *packet)
{
    uint8_t secret[32], client[32], key[16], hp[16];
    size_t size;
    const quic_version_t *v = packet->version;
    return HKDF_extract(secret, &size, EVP_sha256(), packet->dcid.p, packet->dcid.length, v->salt, sizeof(v->salt)) &&
           size == sizeof(secret) && expand(client, sizeof(client), secret, "client in") &&
           expand(key, sizeof(key), client, v->key) && expand(state->iv, sizeof(state->iv), client, v->iv) &&
           expand(hp, sizeof(hp), client, v->hp) && AES_set_encrypt_key(hp, 128, &state->hp) == 0 &&
           EVP_AEAD_CTX_init(&state->aead, EVP_aead_aes_128_gcm(), key, sizeof(key), 16u, NULL);
}

static int crypto_fragment(quic_initial_t *state, bytes_t *in)
{
    uint64_t offset, length;
    if (!varint(in, &offset) || !varint(in, &length) || offset > state->limit ||
        length > state->limit - (size_t)offset || length > in->length) return 0;
    for (size_t i = 0; i < (size_t)length; ++i) {
        size_t at = (size_t)offset + i;
        uint8_t bit = (uint8_t)(1u << (at & 7u));
        if ((state->present[at / 8u] & bit) && state->crypto[at] != in->p[i]) return 0;
        state->crypto[at] = in->p[i];
        state->present[at / 8u] |= bit;
    }
    while (state->contiguous < state->limit &&
           (state->present[state->contiguous / 8u] & (1u << (state->contiguous & 7u)))) ++state->contiguous;
    return skip(in, length);
}

static int ack_frame(bytes_t *in, int ecn)
{
    uint64_t largest, delay, count, range;
    if (!varint(in, &largest) || !varint(in, &delay) || !varint(in, &count) || !varint(in, &range) ||
        range > largest || count > in->length / 2u) return 0;
    largest -= range;
    for (uint64_t i = 0; i < count; ++i) {
        uint64_t gap;
        if (!varint(in, &gap) || largest < 2u || gap > largest - 2u) return 0;
        largest -= gap + 2u;
        if (!varint(in, &range) || range > largest) return 0;
        largest -= range;
    }
    return !ecn || (varint(in, &range) && varint(in, &range) && varint(in, &range));
}

static int frames(quic_initial_t *state, bytes_t in)
{
    while (in.length) {
        if (*in.p == 0u) {
            do { ++in.p; --in.length; } while (in.length && *in.p == 0u);
            continue;
        }
        /* QUIC frame type values themselves require shortest encoding. */
        switch (*in.p++) {
            case 1u: --in.length; break;
            case 2u: case 3u: {
                int ecn = in.p[-1] == 3u;
                --in.length;
                if (!ack_frame(&in, ecn)) return 0;
                break;
            }
            case 6u:
                --in.length;
                if (!crypto_fragment(state, &in)) return 0;
                break;
            case 0x1cu: {
                uint64_t value;
                --in.length;
                if (!varint(&in, &value) || !varint(&in, &value) || !varint(&in, &value) || !skip(&in, value)) return 0;
                break;
            }
            default: return 0; /* Other frame types are not valid at Initial level. */
        }
    }
    return 1;
}

static int open_initial(quic_initial_t *state, const uint8_t *wire, const quic_packet_t *packet)
{
    uint8_t mask[AES_BLOCK_SIZE], nonce[12];
    AES_encrypt(wire + packet->pn_offset + 4u, mask, &state->hp);
    uint8_t *p = state->scratch;
    memcpy(p, wire, packet->length);
    p[0] ^= mask[0] & 0x0fu;
    if ((p[0] & 0x0cu) || state->expected >= PN_LIMIT) return 0;
    size_t width = (p[0] & 3u) + 1u;
    uint64_t truncated = 0;
    for (size_t i = 0; i < width; ++i) {
        p[packet->pn_offset + i] ^= mask[i + 1u];
        truncated = truncated << 8u | p[packet->pn_offset + i];
    }
    /* RFC 9000 A.3, relative to the largest authenticated packet so far. */
    uint64_t window = UINT64_C(1) << (8u * width), half = window / 2u;
    uint64_t number = (state->expected & ~(window - 1u)) | truncated;
    if (number + half <= state->expected && number < PN_LIMIT - window) number += window;
    else if (number > state->expected + half && number >= window) number -= window;
    memcpy(nonce, state->iv, sizeof(nonce));
    for (size_t i = 0; i < 8u; ++i) nonce[sizeof(nonce) - 1u - i] ^= (uint8_t)(number >> (i * 8u));
    size_t header = packet->pn_offset + width, written;
    size_t ciphertext = packet->length - header;
    if (!EVP_AEAD_CTX_open(&state->aead, p + header, &written, ciphertext, nonce, sizeof(nonce),
                           p + header, ciphertext, p, header)) return 0;
    if (number >= state->expected) state->expected = number + 1u;
    return frames(state, (bytes_t){p + header, written});
}

static solaris_sniff_result_t parse(const uint8_t *data, size_t length, solaris_budget_t *budget, char domain[256])
{
    quic_packet_t first;
    if (length < MIN_DATAGRAM || length > MAX_DATAGRAM || !packet_header((bytes_t){data, length}, &first) ||
        !first.initial || first.dcid.length < 8u) return SOLARIS_SNIFF_NO;
    quic_initial_t state = {0};
    state.limit = length < MAX_CRYPTO ? length : MAX_CRYPTO;
    size_t presence = (state.limit + 7u) / 8u;
    state.scratch = solaris_memory_allocate(budget, length + state.limit + presence);
    if (!state.scratch) return SOLARIS_SNIFF_NO;
    state.crypto = state.scratch + length; state.present = state.crypto + state.limit;
    memset(state.present, 0, presence);
    solaris_sniff_result_t result = SOLARIS_SNIFF_NO;
    if (initial_keys(&state, &first)) {
        size_t offset = 0;
        unsigned count = 0;
        while (offset < length && ++count <= MAX_PACKETS) {
            bytes_t wire = {data + offset, length - offset};
            if (!(wire.p[0] & 0x80u)) { /* A short packet consumes the remaining datagram. */
                if ((wire.p[0] & 0x40u) && wire.length >= 1u + first.dcid.length + 17u &&
                    !memcmp(wire.p + 1u, first.dcid.p, first.dcid.length)) offset = length;
                break;
            }
            quic_packet_t packet;
            if (!packet_header(wire, &packet) || packet.version != first.version ||
                packet.dcid.length != first.dcid.length || memcmp(packet.dcid.p, first.dcid.p, first.dcid.length) ||
                (packet.initial && !open_initial(&state, wire.p, &packet))) break;
            offset += packet.length;
        }
        if (offset == length && solaris_sniff_client_hello(state.crypto, state.contiguous, 0, domain) == SOLARIS_SNIFF_DOMAIN)
            result = SOLARIS_SNIFF_DOMAIN;
        EVP_AEAD_CTX_cleanup(&state.aead);
    }
    solaris_memory_free(state.scratch);
    return result;
}

const solaris_sniff_module_t solaris_sniff_quic = {"sniff-quic-ports", SOLARIS_NETWORK_UDP, 443, parse};
