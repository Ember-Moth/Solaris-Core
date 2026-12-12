/* Benchmark process: all Solaris entry points are from the public SDK. */
#include <solaris/core.h>
#include <dlfcn.h>
#include <inttypes.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/resource.h>
#include <unistd.h>

#define CHECK(x) do { if (!(x)) { fprintf(stderr, "%s:%d: %s\n", __FILE__, __LINE__, #x); exit(1); } } while (0)
#define OK(x) do { solaris_status_t s_ = (x); if (s_ != SOLARIS_OK) { \
    fprintf(stderr, "%s:%d: %s: %d (%s)\n", __FILE__, __LINE__, #x, s_, error.message); exit(1); } } while (0)

static void frame(char kind, const void *payload, size_t length)
{
    uint8_t data[5 + 65535];
    CHECK(length <= sizeof(data) - 5);
    data[0] = (uint8_t)kind;
    data[1] = (uint8_t)(length >> 24); data[2] = (uint8_t)(length >> 16);
    data[3] = (uint8_t)(length >> 8); data[4] = (uint8_t)length;
    if (length) memcpy(data + 5, payload, length);
    CHECK(fwrite(data, 1, length + 5, stdout) == length + 5 && fflush(stdout) == 0);
}

static solaris_status_t emit(void *context, const uint8_t *data, size_t length)
{
    (void)context;
    frame('P', data, length);
    return SOLARIS_OK;
}

struct completion {
    solaris_status_t status;
    solaris_error_t error;
    solaris_prepared_config_t *prepared;
    uint64_t revision;
};

static void prepared(void *context, solaris_status_t status, solaris_prepared_config_t *out,
                     const solaris_error_t *error)
{
    struct completion *completion = context;
    completion->status = status;
    completion->prepared = out;
    if (error) completion->error = *error;
}

static void committed(void *context, solaris_status_t status, const solaris_config_commit_result_t *result,
                      const solaris_error_t *error)
{
    uint64_t revision = result ? result->config_revision : 0;
    struct completion *completion = context;
    completion->status = status;
    completion->revision = revision;
    if (error) completion->error = *error;
}

static uint64_t micros(struct timeval t)
{
    return (uint64_t)t.tv_sec * 1000000 + (uint64_t)t.tv_usec;
}

static void measure(solaris_engine_t *engine, uint64_t packet_posts, uint64_t packets)
{
    solaris_error_t error = {0};
    solaris_engine_info_t snapshot;
    struct rusage usage;
    uint64_t counts[6] = {0};
    typedef void (*counter_fn)(uint64_t *);
    void *symbol = dlsym(RTLD_DEFAULT, "solaris_bench_read_counts");
    if (symbol) {
        counter_fn counter;
        _Static_assert(sizeof(counter) == sizeof(symbol), "POSIX dlsym pointer size");
        memcpy(&counter, &symbol, sizeof(counter));
        counter(counts);
    }
    CHECK(getrusage(RUSAGE_SELF, &usage) == 0);
    OK(solaris_engine_get_info(engine, &snapshot, &error));
    uint64_t rss = (uint64_t)usage.ru_maxrss;
#ifndef __APPLE__
    rss *= 1024;
#endif
    char text[256];
    int n = snprintf(text, sizeof(text), "%" PRIu64 ",%" PRIu64 ",%" PRIu64 ",%" PRIu64 ",%d,"
                     "%" PRIu64 ",%" PRIu64 ",%" PRIu64 ",%" PRIu64 ",%" PRIu64 ",%" PRIu64 ",%" PRIu64 ",%" PRIu64,
                     micros(usage.ru_utime), micros(usage.ru_stime), rss, snapshot.io_buffer_peak_bytes, symbol != NULL,
                     counts[0], counts[1], counts[2], counts[3], counts[4], counts[5], packet_posts, packets);
    CHECK(n > 0 && (size_t)n < sizeof(text));
    frame('M', text, (size_t)n);
}

static size_t trust_file(const char *path, unsigned char *buffer, size_t limit)
{
    if (!path) return 0;
    FILE *file = fopen(path, "rb");
    CHECK(file);
    size_t n = fread(buffer, 1, limit, file);
    CHECK(n && feof(file) && !ferror(file) && fclose(file) == 0);
    return n;
}

int main(int argc, char **argv)
{
    CHECK(argc == 3 || argc == 4);
    int workers = atoi(argv[1]);
    CHECK(workers == 1 || workers == 2 || workers == 4);
    solaris_engine_t *engine = NULL;
    solaris_engine_options_t opts;
    solaris_engine_options_init(&opts);
    opts.io_workers = (uint32_t)workers;
    opts.io_resource_limit = 8192;
    opts.buffer_limit_bytes = 128u * 1024u * 1024u;
    solaris_error_t error = {0};
    uint64_t op;
    OK(solaris_engine_create(&opts, NULL, &engine, &error));
    OK(solaris_engine_start(engine, &op, &error));
    OK(solaris_engine_flush(engine, 10000, &error));

    solaris_config_t *image = NULL;
    OK(solaris_config_compile_file(argv[2], NULL, &image, NULL, &error));
    solaris_config_info_t snapshot;
    OK(solaris_config_get_info(image, &snapshot));
    solaris_config_bind_override_t binds[4];
    solaris_config_packet_source_t device = {.kind = SOLARIS_PACKET_SOURCE_IO, .emit = emit};
    const char *fd_text = getenv("SOLARIS_BENCH_TUN_FD");
    if (fd_text) {
        char *end = NULL;
        long fd = strtol(fd_text, &end, 10);
        CHECK(end != fd_text && !*end && fd >= 0 && fd <= INT_MAX);
        device = (solaris_config_packet_source_t){.kind = SOLARIS_PACKET_SOURCE_FD, .fd = (int)fd};
    }
    size_t bind_count = 0, tun_index = 0;
    for (size_t i = 0; i < snapshot.listener_count; ++i) {
        solaris_config_listener_info_t info;
        OK(solaris_config_get_listener(image, i, &info));
        if (strcmp(info.type, "tun") == 0) {
            CHECK(!device.listener_id);
            device.listener_id = info.id;
            tun_index = i;
        } else {
            CHECK(bind_count < sizeof(binds) / sizeof(*binds));
            binds[bind_count++] = (solaris_config_bind_override_t){.listener_id = info.id, .port = 0};
        }
    }
    unsigned char trust[256u * 1024u];
    solaris_config_prepare_options_t prepare;
    solaris_config_prepare_options_init(&prepare);
    prepare.bindings = binds;
    prepare.binding_count = bind_count;
    prepare.packet_sources = &device;
    prepare.packet_source_count = device.listener_id ? 1u : 0u;
    prepare.trust_pem = argc == 4 ? trust : NULL;
    prepare.trust_length = trust_file(argc == 4 ? argv[3] : NULL, trust, sizeof(trust));
    struct completion completion = {0};
    OK(solaris_engine_prepare_config(engine, image, &prepare, prepared, &completion, &op, &error));
    if (fd_text) CHECK(device.listener_id && close(device.fd) == 0);
    solaris_config_release(image);
    OK(solaris_engine_flush(engine, 10000, &error));
    error = completion.error;
    OK(completion.status);
    CHECK(completion.prepared);
    OK(solaris_engine_commit_config(engine, completion.prepared, committed, &completion, &op, &error));
    solaris_prepared_config_release(completion.prepared);
    OK(solaris_engine_flush(engine, 10000, &error));
    error = completion.error;
    OK(completion.status);
    uint64_t generation = 0;
    solaris_control_snapshot_t *active = NULL;
    OK(solaris_engine_get_control_snapshot(engine, &active, &error));
    for (size_t i = 0; i < snapshot.listener_count; ++i) {
        solaris_config_listener_info_t info;
        OK(solaris_control_snapshot_get_listener(active, i, &info));
        if (device.listener_id && i == tun_index) generation = info.source_generation;
        char text[64];
        int n = snprintf(text, sizeof(text), "%u,%u", (unsigned)info.port, (unsigned)info.worker_id);
        CHECK(n > 0 && (size_t)n < sizeof(text));
        frame('L', text, (size_t)n);
    }
    solaris_control_snapshot_release(active);
    frame('R', NULL, 0);

    uint64_t packet_posts = 0, packets = 0;
    uint8_t header[5], input[65535];
    while (fread(header, 1, sizeof(header), stdin) == sizeof(header)) {
        size_t n = (size_t)header[1] << 24 | (size_t)header[2] << 16 | (size_t)header[3] << 8 | header[4];
        CHECK(n <= sizeof(input) && fread(input, 1, n, stdin) == n);
        if (header[0] == 'Q') break;
        if (header[0] == 'M') measure(engine, packet_posts, packets);
        else {
            CHECK(generation && n);
            solaris_packet_view_t views[SOLARIS_PACKET_INPUT_MAX];
            size_t count = 0, accepted = 0;
            if (header[0] == 'P') views[count++] = (solaris_packet_view_t){input, n};
            else {
                CHECK(header[0] == 'B');
                for (size_t offset = 0; offset < n;) {
                    CHECK(n - offset >= 2 && count < SOLARIS_PACKET_INPUT_MAX);
                    size_t length = ((size_t)input[offset] << 8) | input[offset + 1];
                    offset += 2;
                    CHECK(length && length <= n - offset);
                    views[count++] = (solaris_packet_view_t){input + offset, length};
                    offset += length;
                }
            }
            OK(solaris_engine_input_packets(engine, device.listener_id, generation, views, count, &accepted));
            CHECK(accepted == count);
            ++packet_posts; /* This host is never on the source owner. */
            packets += accepted;
        }
    }
    OK(solaris_engine_destroy(engine, &error));
    frame('Z', NULL, 0);
    return 0;
}
