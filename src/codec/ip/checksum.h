#ifndef SOLARIS_IP_CHECKSUM_H
#define SOLARIS_IP_CHECKSUM_H

#include <stddef.h>
#include <stdint.h>
#include <string.h>

static inline uint16_t solaris_checksum_fold(uint64_t sum)
{
    sum = (sum & UINT32_MAX) + (sum >> 32u);
    sum = (sum & UINT16_MAX) + (sum >> 16u);
    sum = (sum & UINT16_MAX) + (sum >> 16u);
    return (uint16_t)((sum & UINT16_MAX) + (sum >> 16u));
}

/* Non-inverted Internet sum in native byte order (as used by lwIP).
 * memcpy permits any alignment; pairs are relative to bytes, not its address. */
static inline uint16_t solaris_checksum_native(const void *bytes, size_t length)
{
    const uint8_t *p = bytes;
    uint64_t sum = 0;
    while (length >= 8u) {
        /* Bound the wide accumulator even if the caller supplies more than an IP packet. */
        size_t count = length < 65536u ? length / 8u : 8192u;
        length -= count * 8u;
        do {
            uint64_t word;
            memcpy(&word, p, sizeof(word));
            sum += (uint32_t)word + (word >> 32u);
            p += 8u;
        } while (--count);
        if (length >= 8u) sum = solaris_checksum_fold(sum);
    }
    if (length) {
        uint64_t word = 0;
        memcpy(&word, p, length); /* Zero-pad an odd trailing octet. */
        sum += (uint32_t)word + (word >> 32u);
    }
    return solaris_checksum_fold(sum);
}

/* lwIP tcp_write copies a non-overlapping range of at most UINT16_MAX
 * bytes. Sum the same words as we copy, including unaligned/odd ranges. */
static inline uint16_t solaris_checksum_copy(void *dest, const void *src, uint16_t length)
{
    uint8_t *out = dest;
    const uint8_t *in = src;
    uint64_t sum = 0;
    while (length >= 8u) {
        uint64_t word;
        memcpy(&word, in, sizeof(word));
        memcpy(out, &word, sizeof(word));
        sum += (uint32_t)word + (word >> 32u);
        in += 8u; out += 8u; length -= 8u;
    }
    if (length) {
        uint64_t word = 0;
        memcpy(&word, in, length);
        memcpy(out, &word, length);
        sum += (uint32_t)word + (word >> 32u);
    }
    return solaris_checksum_fold(sum);
}

/* Convert between native byte order and the network-order numeric sum. */
static inline uint16_t solaris_checksum_order(uint16_t sum)
{
    const uint16_t one = 1;
    return *(const unsigned char *)&one ? (uint16_t)((sum >> 8u) | (sum << 8u)) : sum;
}

#endif
