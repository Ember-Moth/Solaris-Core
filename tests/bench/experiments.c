/* Synthetic A/B estimates; not alternative implementations of the data path.
 * Both variants run in the same process, alternating order on each repetition. */
#include "codec/ip/packet.h"
#include "contracts/io/buffer.h"
#include <arpa/inet.h>
#include <inttypes.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/uio.h>
#include <unistd.h>
#include <uv.h>
#ifdef __linux__
#include <errno.h>
#include <netinet/udp.h>
#endif

#define CHECK(x) do { if (!(x)) { fprintf(stderr, "%s:%d: %s\n", __FILE__, __LINE__, #x); exit(1); } } while (0)
#define REPEATS 9u
#define SLOTS 64u
#define PAYLOAD 1200u
static uint8_t payload[PAYLOAD + 1];
static volatile uint64_t sink;
static unsigned work_divisor = 1;

union block {
    size_t size;
    max_align_t alignment;
};
struct arena {
    uint64_t calls;
    size_t count, block_size;
    void *slots[SLOTS];
};

/* Single owner, one exact size class. Leaves production budget operations
 * unchanged. Cache retention is reported separately; this benchmark does
 * not implement production eviction, cross-owner returns or ASan poisoning. */
static void *allocate(void *context, size_t size)
{
    struct arena *arena = context;
    if (size == arena->block_size && arena->count) return arena->slots[--arena->count];
    ++arena->calls;
    union block *p = malloc(sizeof(*p) + size);
    if (!p) return NULL;
    p->size = size;
    return p + 1;
}

static void release(void *context, void *pointer)
{
    struct arena *arena = context;
    union block *p = (union block *)pointer - 1;
    if (p->size == arena->block_size && arena->count < SLOTS) {
        arena->slots[arena->count++] = pointer;
    } else free(p);
}

static void touch(solaris_buffer_t **buffers, solaris_budget_t *budget, size_t size)
{
    for (size_t i = 0; i < SLOTS; ++i) {
        CHECK(solaris_buffer_allocate(budget, size, &buffers[i]) == SOLARIS_OK);
        uint8_t *p = solaris_buffer_mutable_data(buffers[i]);
        CHECK(p);
        /* Model the allocator path, not kernel writes to every byte. */
        p[0] = (uint8_t)i;
        CHECK(solaris_buffer_set_length(buffers[i], 1) == SOLARIS_OK);
        solaris_buffer_publish(buffers[i]);
    }
    for (size_t i = 0; i < SLOTS; ++i) {
        sink += solaris_buffer_data(buffers[i])[0];
        solaris_buffer_release(buffers[i]);
    }
}

static void pool(unsigned repeat, int variant, size_t size)
{
    struct arena arena = {0};
    solaris_runtime_services_t services = {.context = &arena, .allocate = allocate, .deallocate = release};
    solaris_budget_t *budget = NULL;
    CHECK(solaris_budget_create(16u * 1024u * 1024u, &services, &budget) == SOLARIS_OK);
    solaris_buffer_t *buffers[SLOTS];
    touch(buffers, budget, size);
    size_t live_peak = solaris_budget_peak(budget);
    if (variant) arena.block_size = live_peak / SLOTS;
    touch(buffers, budget, size);
    arena.calls = 0;
    const unsigned batches = 2048 / work_divisor;
    uint64_t start = uv_hrtime();
    for (unsigned i = 0; i < batches; ++i) touch(buffers, budget, size);
    uint64_t elapsed = uv_hrtime() - start;
    CHECK(solaris_budget_used(budget) == 0 && arena.calls == (variant ? 0 : batches * SLOTS));
    printf("pool-%zu,%u,%d,%.3f,%" PRIu64 ",%zu\n", size, repeat, variant, (double)elapsed / (batches * SLOTS),
           arena.calls, arena.count * (arena.block_size + sizeof(union block)));
    solaris_budget_release(budget);
    while (arena.count) free((union block *)arena.slots[--arena.count] - 1);
}

static void slices(unsigned repeat, int variant)
{
    struct arena arena = {0};
    solaris_runtime_services_t services = {.context = &arena, .allocate = allocate, .deallocate = release};
    solaris_budget_t *budget = NULL;
    solaris_buffer_t *source;
    CHECK(solaris_budget_create(1024u * 1024u, &services, &budget) == SOLARIS_OK);
    CHECK(solaris_buffer_copy(budget, payload, PAYLOAD + 1, &source) == SOLARIS_OK);
    arena.calls = 0;
    const unsigned iterations = 1000000 / work_divisor;
    uint64_t start = uv_hrtime();
    for (unsigned i = 0; i < iterations; ++i) {
        solaris_slice_t slice = {source, 1, PAYLOAD};
        solaris_buffer_t *copy = NULL;
        if (variant) solaris_buffer_retain(source);
        else {
            CHECK(solaris_buffer_copy(budget, solaris_buffer_data(source) + 1, PAYLOAD, &copy) == SOLARIS_OK);
            slice = (solaris_slice_t){copy, 0, PAYLOAD};
        }
        CHECK(solaris_slice_valid(&slice));
        sink += solaris_buffer_data(slice.buffer)[slice.offset + (i % PAYLOAD)];
        solaris_buffer_release(slice.buffer);
    }
    uint64_t elapsed = uv_hrtime() - start;
    CHECK(arena.calls == (variant ? 0 : iterations));
    printf("slice,%u,%d,%.3f,%" PRIu64 ",%u\n", repeat, variant, (double)elapsed / iterations,
           arena.calls, variant ? 0 : iterations * PAYLOAD);
    solaris_buffer_release(source);
    solaris_budget_release(budget);
}

static void socket_io(unsigned repeat, int variant, int datagram)
{
    int fd[2];
    CHECK(socketpair(AF_UNIX, datagram ? SOCK_DGRAM : SOCK_STREAM, 0, fd) == 0);
    uint8_t prefix[10] = {0, 0, 0, 1, 127, 0, 0, 1, 0x12, 0x34};
    uint8_t received[4 * PAYLOAD], framed[sizeof(prefix) + PAYLOAD];
    struct iovec v[4];
    for (size_t i = 0; i < 4; ++i) v[i] = (struct iovec){payload, PAYLOAD};
    if (datagram) v[0] = (struct iovec){prefix, sizeof(prefix)};
    size_t bytes = datagram ? sizeof(framed) : sizeof(received);
    const unsigned iterations = 50000 / work_divisor;
    uint64_t kernel_writes = 0, kernel_reads = 0;
    uint64_t start = uv_hrtime();
    for (unsigned i = 0; i < iterations; ++i) {
        if (datagram && !variant) {
            memcpy(framed, prefix, sizeof(prefix));
            memcpy(framed + sizeof(prefix), payload, PAYLOAD);
            CHECK(write(fd[0], framed, bytes) == (ssize_t)bytes);
            ++kernel_writes;
        } else if (variant) {
            CHECK(writev(fd[0], v, datagram ? 2 : 4) == (ssize_t)bytes);
            ++kernel_writes;
        } else {
            for (unsigned j = 0; j < 4; ++j) CHECK(write(fd[0], payload, PAYLOAD) == PAYLOAD);
            kernel_writes += 4;
        }
        size_t offset = 0;
        do {
            ssize_t n = read(fd[1], received + offset, bytes - offset);
            CHECK(n > 0);
            offset += (size_t)n;
            ++kernel_reads;
            if (datagram) CHECK(offset == bytes);
        } while (offset < bytes);
        sink += received[i % bytes];
    }
    uint64_t elapsed = uv_hrtime() - start;
    if (datagram) {
        CHECK(memcmp(received, prefix, sizeof(prefix)) == 0);
        CHECK(memcmp(received + sizeof(prefix), payload, PAYLOAD) == 0);
    } else for (unsigned i = 0; i < 4; ++i) CHECK(memcmp(received + i * PAYLOAD, payload, PAYLOAD) == 0);
    CHECK(close(fd[0]) == 0 && close(fd[1]) == 0);
    printf("%s,%u,%d,%.3f,%" PRIu64 ",%" PRIu64 "\n", datagram ? "gather-dgram" : "gather-stream", repeat,
           variant, (double)elapsed / iterations, kernel_writes, kernel_reads);
}

/* Portable, unaligned-safe RFC 1071 sum in wider words. htons handles
 * native byte order; memcpy avoids an effective-type/alignment violation. */
static uint16_t checksum_wide(const uint8_t *p, size_t n)
{
    uint64_t sum = 0;
    while (n >= 4u) {
        uint32_t word;
        memcpy(&word, p, sizeof(word));
        sum += word;
        p += 4;
        n -= 4;
    }
    sum = (sum & UINT32_MAX) + (sum >> 32u);
    while (sum >> 16u) sum = (sum & UINT16_MAX) + (sum >> 16u);
    uint32_t rest = htons((uint16_t)sum);
    if (n >= 2u) { rest += (uint32_t)p[0] << 8u | p[1]; p += 2; n -= 2; }
    if (n) rest += (uint32_t)*p << 8u;
    while (rest >> 16u) rest = (rest & UINT16_MAX) + (rest >> 16u);
    return (uint16_t)~rest;
}

static void checksum(unsigned repeat, int variant)
{
    uint16_t (*fn)(const uint8_t *, size_t) = variant ? checksum_wide : solaris_ip_checksum;
    const unsigned iterations = 1000000 / work_divisor;
    uint64_t start = uv_hrtime();
    for (unsigned i = 0; i < iterations; ++i) {
        size_t offset = i & 1u, size = PAYLOAD - ((i >> 1) & 7u);
        sink += fn(payload + offset, size);
    }
    uint64_t elapsed = uv_hrtime() - start;
    printf("checksum,%u,%d,%.3f,0,0\n", repeat, variant, (double)elapsed / iterations);
}

#ifdef __linux__
/* Four equal datagrams to one destination, already queued, no intentional
 * batching delay. GSO here is transmit segmentation only, without GRO. */
static void udp_batch(unsigned repeat, int variant, int gso)
{
#ifndef UDP_SEGMENT
    if (gso) return;
#endif
    const int tx = socket(AF_INET, SOCK_DGRAM, 0), rx = socket(AF_INET, SOCK_DGRAM, 0);
    CHECK(tx >= 0 && rx >= 0);
    struct sockaddr_in endpoint = {.sin_family = AF_INET, .sin_addr.s_addr = htonl(INADDR_LOOPBACK)};
    socklen_t len = sizeof(endpoint);
    CHECK(bind(rx, (struct sockaddr *)&endpoint, sizeof(endpoint)) == 0);
    CHECK(getsockname(rx, (struct sockaddr *)&endpoint, &len) == 0);
    CHECK(connect(tx, (struct sockaddr *)&endpoint, len) == 0);
#ifdef UDP_SEGMENT
    if (gso && variant) {
        int segment = PAYLOAD;
        if (setsockopt(tx, IPPROTO_UDP, UDP_SEGMENT, &segment, sizeof(segment)) != 0) {
            CHECK(errno == ENOPROTOOPT || errno == EOPNOTSUPP || errno == EINVAL);
            fprintf(stderr, "SKIP UDP_SEGMENT: %s\n", strerror(errno));
            CHECK(close(tx) == 0 && close(rx) == 0);
            return;
        }
    }
#endif
    uint8_t combined[4 * PAYLOAD], received[4][PAYLOAD];
    struct mmsghdr send[4] = {0}, receive[4] = {0};
    struct iovec out[4], in[4];
    for (unsigned j = 0; j < 4; ++j) {
        memcpy(combined + j * PAYLOAD, payload + (j & 1u), PAYLOAD);
        out[j] = (struct iovec){combined + j * PAYLOAD, PAYLOAD};
        in[j] = (struct iovec){received[j], PAYLOAD};
        send[j].msg_hdr.msg_iov = &out[j]; send[j].msg_hdr.msg_iovlen = 1;
        receive[j].msg_hdr.msg_iov = &in[j]; receive[j].msg_hdr.msg_iovlen = 1;
    }
    const unsigned iterations = 25000 / work_divisor;
    uint64_t start = uv_hrtime();
    for (unsigned i = 0; i < iterations; ++i) {
        if (!variant) {
            for (unsigned j = 0; j < 4; ++j) CHECK(write(tx, out[j].iov_base, PAYLOAD) == PAYLOAD);
        } else if (gso) CHECK(write(tx, combined, sizeof(combined)) == sizeof(combined));
        else CHECK(sendmmsg(tx, send, 4, 0) == 4);
        if (!variant || gso) {
            for (unsigned j = 0; j < 4; ++j) CHECK(read(rx, received[j], PAYLOAD) == PAYLOAD);
        } else CHECK(recvmmsg(rx, receive, 4, MSG_DONTWAIT, NULL) == 4);
        for (unsigned j = 0; j < 4; ++j) sink += received[j][i % PAYLOAD];
    }
    uint64_t elapsed = uv_hrtime() - start;
    CHECK(memcmp(received, combined, sizeof(combined)) == 0);
    CHECK(close(tx) == 0 && close(rx) == 0);
    printf("%s,%u,%d,%.3f,%u,%u\n", gso ? "udp-gso" : "udp-mmsg", repeat, variant,
           (double)elapsed / iterations, iterations * (variant ? 1u : 4u), iterations * (variant && !gso ? 1u : 4u));
}
#endif

static void check_checksums(void)
{
    for (size_t i = 0; i <= PAYLOAD; ++i) {
        CHECK(checksum_wide(payload, i) == solaris_ip_checksum(payload, i));
        CHECK(checksum_wide(payload + 1, i) == solaris_ip_checksum(payload + 1, i));
    }
}

int main(int argc, char **argv)
{
    CHECK(argc == 1 || (argc == 2 && strcmp(argv[1], "--smoke") == 0));
    const unsigned repeats = argc == 1 ? REPEATS : 2u;
    if (argc == 2) work_divisor = 128;
    check_checksums();
    memset(payload, 255, sizeof(payload));
    check_checksums();
    for (size_t i = 0; i < sizeof(payload); ++i) payload[i] = (uint8_t)(i * 29 + 31);
    check_checksums();
    puts("case,repeat,variant,ns_per_op,counter1,counter2");
    for (unsigned i = 0; i < repeats; ++i) for (unsigned j = 0; j < 2; ++j) {
        int variant = (int)((i + j) & 1u);
        pool(i, variant, PAYLOAD);
        pool(i, variant, 65536);
        slices(i, variant);
        socket_io(i, variant, 0);
        socket_io(i, variant, 1);
        checksum(i, variant);
#ifdef __linux__
        udp_batch(i, variant, 0);
        udp_batch(i, variant, 1);
#endif
    }
    return 0;
}
