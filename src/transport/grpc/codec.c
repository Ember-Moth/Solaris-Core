#include "transport/grpc/internal.h"
#include <string.h>

/* Length-prefixed messages (compression flag 0, 4-byte length) each carrying
 * field 1, wire type 2. Payload bytes are streamed as they arrive. */
typedef struct grpc_codec {
    solaris_budget_t *budget;
    uint64_t message_left, field_left;
} grpc_codec_t;

static size_t varint_size(uint64_t value)
{
    size_t n = 1u;
    while (value >= 0x80u) { value >>= 7; ++n; }
    return n;
}
static solaris_status_t create(const void *parameters, solaris_budget_t *budget, void **state)
{
    (void)parameters;
    grpc_codec_t *codec = solaris_memory_allocate(budget, sizeof(*codec));
    if (codec == NULL) return SOLARIS_ENOMEM;
    memset(codec, 0, sizeof(*codec)); codec->budget = budget;
    *state = codec; return SOLARIS_OK;
}
static solaris_status_t start(void *state, solaris_buffer_t **preface) { (void)state; *preface = NULL; return SOLARIS_OK; }
static solaris_status_t encode(void *state, const solaris_slice_t *plain, solaris_buffer_t **wire)
{
    grpc_codec_t *codec = state;
    const uint8_t *data = solaris_buffer_data(plain->buffer) + plain->offset;
    size_t total = 0u;
    for (size_t at = 0u; at < plain->length || at == 0u; at += GRPC_CHUNK) {
        size_t n = plain->length - at < GRPC_CHUNK ? plain->length - at : GRPC_CHUNK;
        total += 6u + varint_size(n) + n;
        if (n == 0u) break;
    }
    solaris_status_t rc = solaris_buffer_allocate(codec->budget, total, wire);
    if (rc != SOLARIS_OK) return rc;
    uint8_t *p = solaris_buffer_mutable_data(*wire);
    size_t used = 0u;
    for (size_t at = 0u; at < plain->length || at == 0u; at += GRPC_CHUNK) {
        size_t n = plain->length - at < GRPC_CHUNK ? plain->length - at : GRPC_CHUNK;
        uint32_t message = (uint32_t)(1u + varint_size(n) + n);
        p[used++] = 0u;
        p[used++] = (uint8_t)(message >> 24); p[used++] = (uint8_t)(message >> 16);
        p[used++] = (uint8_t)(message >> 8); p[used++] = (uint8_t)message;
        p[used++] = 0x0au;
        for (uint64_t v = n; ; v >>= 7) {
            if (v < 0x80u) { p[used++] = (uint8_t)v; break; }
            p[used++] = (uint8_t)(v | 0x80u);
        }
        memcpy(p + used, data + at, n); used += n;
        if (n == 0u) break;
    }
    return solaris_buffer_set_length(*wire, used);
}
static solaris_status_t decode(void *state, const uint8_t *wire, size_t size, size_t *consumed, solaris_buffer_t **plain)
{
    grpc_codec_t *codec = state;
    if (codec->field_left != 0u) {
        size_t n = size < codec->field_left ? size : (size_t)codec->field_left;
        solaris_status_t rc = solaris_buffer_copy(codec->budget, wire, n, plain);
        if (rc != SOLARIS_OK) return rc;
        codec->field_left -= n; codec->message_left -= n; *consumed = n;
        return SOLARIS_OK;
    }
    if (codec->message_left == 0u) {
        if (size < 5u) return SOLARIS_EAGAIN;
        /* No compression is advertised, so a compressed message is invalid. */
        if (wire[0] != 0u) return SOLARIS_EIO;
        uint32_t length = (uint32_t)wire[1] << 24 | (uint32_t)wire[2] << 16 | (uint32_t)wire[3] << 8 | wire[4];
        if (length > GRPC_MESSAGE_MAX) return SOLARIS_EMSGSIZE;
        codec->message_left = length; *consumed = 5u;
        return SOLARIS_OK;
    }
    /* Only field 1 (bytes) exists in Hunk and MultiHunk. */
    if (wire[0] != 0x0au) return SOLARIS_EIO;
    uint64_t length = 0u;
    for (size_t i = 1u; ; ++i) {
        if (i >= codec->message_left || i > 10u) return SOLARIS_EIO;
        if (i >= size) return SOLARIS_EAGAIN;
        length |= (uint64_t)(wire[i] & 0x7fu) << (7u * (i - 1u));
        if ((wire[i] & 0x80u) == 0u) {
            if (length > codec->message_left - i - 1u) return SOLARIS_EIO;
            codec->message_left -= i + 1u; codec->field_left = length; *consumed = i + 1u;
            return SOLARIS_OK;
        }
    }
}
static solaris_status_t finish(void *state)
{
    grpc_codec_t *codec = state;
    return codec->message_left != 0u ? SOLARIS_EIO : SOLARIS_OK;
}
static void destroy(void *state) { solaris_memory_free(state); }

const solaris_stream_codec_ops_t solaris_grpc_codec = {
    .receive_limit = 65536u, .create = create, .start = start, .encode = encode, .decode = decode,
    .finish = finish, .destroy = destroy
};
