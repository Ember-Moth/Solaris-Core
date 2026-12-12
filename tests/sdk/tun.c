#include <solaris/config.h>
#include <solaris/control.h>
#include <solaris/observe.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#ifdef _WIN32
#include <fcntl.h>
#include <io.h>
#else
#include <fcntl.h>
#include <unistd.h>
#endif

#define CHECK(x) do { if (!(x)) { fprintf(stderr, "%s:%d: %s\n", __FILE__, __LINE__, #x); abort(); } } while (0)

typedef struct fixture {
    solaris_engine_t *engine;
    solaris_prepared_config_t *prepared, *saved;
    solaris_error_t error;
    uint64_t id, generation, revision;
    solaris_status_t status;
    int fd, checked_reentry;
    uint32_t framing, stack_worker;
} fixture_t;

static uint32_t get32(const uint8_t *p)
{
    return (uint32_t)p[0] << 24u | (uint32_t)p[1] << 16u | (uint32_t)p[2] << 8u | p[3];
}

static void put32(uint8_t *p, uint32_t n)
{
    p[0] = (uint8_t)(n >> 24u); p[1] = (uint8_t)(n >> 16u); p[2] = (uint8_t)(n >> 8u); p[3] = (uint8_t)n;
}

static void event(uint8_t kind, const void *payload, size_t length)
{
    uint8_t frame[5 + UINT16_MAX];
    CHECK(length <= UINT16_MAX);
    frame[0] = kind;
    put32(frame + 1, (uint32_t)length);
    if (length) memcpy(frame + 5, payload, length);
    /* One stdio operation per frame; emit can run on the I/O thread. */
    CHECK(fwrite(frame, 1, length + 5, stdout) == length + 5);
    CHECK(fflush(stdout) == 0);
}

/* The active record of the only listener; ECLOSED when nothing is active. */
static solaris_status_t active_listener(solaris_engine_t *engine, uint64_t *revision,
                                        solaris_config_listener_info_t *out)
{
    solaris_control_snapshot_t *snapshot = NULL;
    solaris_control_info_t info = {0};
    solaris_status_t rc = solaris_engine_get_control_snapshot(engine, &snapshot, NULL);
    if (rc == SOLARIS_OK) rc = solaris_control_snapshot_get_info(snapshot, &info);
    if (rc == SOLARIS_OK && revision) *revision = info.config_revision;
    if (rc == SOLARIS_OK && out) rc = solaris_control_snapshot_get_listener(snapshot, 0, out);
    solaris_control_snapshot_release(snapshot);
    return rc;
}

static solaris_status_t emit(void *context, const uint8_t *packet, size_t length)
{
    fixture_t *f = context;
    if (!f->checked_reentry) {
        /* The host can call input from the owner, but not recursively while
         * output is being emitted. The first packet precedes any reload. */
        solaris_config_listener_info_t listener;
        CHECK(active_listener(f->engine, NULL, &listener) == SOLARIS_OK);
        CHECK(listener.state == SOLARIS_LISTENER_ACTIVE);
        solaris_packet_view_t views[2] = {{packet, length}, {packet, length}};
        size_t accepted = 2;
        CHECK(solaris_engine_input_packets(f->engine, listener.id, listener.source_generation, views, 2, &accepted) ==
              SOLARIS_EBUSY && accepted == 0);
        f->checked_reentry = 1;
    }
    /* One test-only ICMP echo ID makes synchronous packet output congested. */
    if (length == 28 && packet[0] == 0x45 && packet[9] == 1 && packet[24] == 0xca && packet[25] == 0xfe)
        return SOLARIS_EAGAIN;
    event('P', packet, length);
    return SOLARIS_OK;
}

static void prepared(void *context, solaris_status_t status, solaris_prepared_config_t *out, const solaris_error_t *error)
{
    fixture_t *f = context;
    f->prepared = out;
    f->status = status;
    f->error = error ? *error : (solaris_error_t){0};
    /* An API that can wait on an I/O worker cannot run on a control callback. */
    uint8_t byte = 0;
    solaris_packet_view_t view = {&byte, 1};
    size_t accepted = 1;
    CHECK(solaris_engine_input_packets(f->engine, f->id, 1, &view, 1, &accepted) == SOLARIS_EDEADLOCK &&
          accepted == 0);
}

static void query_routes(fixture_t *f)
{
    solaris_connection_snapshot_t *list = NULL;
    CHECK(solaris_engine_get_connections(f->engine, 0, &list, NULL) == SOLARIS_OK);
    unsigned streams = 0, associations = 0;
    unsigned remote_streams = 0, remote_associations = 0;
    size_t count = solaris_connection_snapshot_count(list);
    for (size_t i = 0; i < count; ++i) {
        solaris_connection_info_t info;
        CHECK(solaris_connection_snapshot_get_connection(list, i, &info) == SOLARIS_OK);
        if (info.inbound_id != f->id || strcmp(info.logical_target.host, "echo.test") != 0) continue;
        CHECK(info.rule_index == 0 && info.config_revision == 1);
        if (info.kind == SOLARIS_FLOW_STREAM) {
            ++streams;
            if (info.worker_id != f->stack_worker) ++remote_streams;
        } else if (info.kind == SOLARIS_FLOW_DATAGRAM) {
            ++associations;
            if (info.worker_id != f->stack_worker) ++remote_associations;
        }
    }
    solaris_connection_snapshot_release(list);
    uint8_t counts[16];
    put32(counts, streams); put32(counts + 4, associations);
    put32(counts + 8, remote_streams); put32(counts + 12, remote_associations);
    event('Q', counts, sizeof(counts));
}

static void query_metadata(fixture_t *f, uint32_t port)
{
    solaris_connection_snapshot_t *list = NULL;
    CHECK(solaris_engine_get_connections(f->engine, 0, &list, NULL) == SOLARIS_OK);
    uint8_t wire[8 + 4 * 256] = {0};
    int found = 0;
    for (size_t i = 0; i < solaris_connection_snapshot_count(list); ++i) {
        solaris_connection_info_t info;
        CHECK(solaris_connection_snapshot_get_connection(list, i, &info) == SOLARIS_OK);
        if (info.inbound_id != f->id || info.source.port != port) continue;
        CHECK(!found);
        found = 1;
        put32(wire, info.domain_source); put32(wire + 4, (uint32_t)info.rule_index);
        memcpy(wire + 8, info.original_target.host, 256);
        memcpy(wire + 8 + 256, info.logical_target.host, 256);
        memcpy(wire + 8 + 512, info.sniffed_target.host, 256);
        memcpy(wire + 8 + 768, info.dial_target.host, 256);
    }
    solaris_connection_snapshot_release(list);
    event('M', wire, found ? sizeof(wire) : 0);
}

static void query_rejection(fixture_t *f, uint32_t port)
{
    solaris_connection_snapshot_t *list = NULL;
    CHECK(solaris_engine_get_connections(f->engine, 1, &list, NULL) == SOLARIS_OK);
    uint8_t rejected = 0;
    for (size_t i = 0; i < solaris_connection_snapshot_count(list); ++i) {
        solaris_connection_info_t info;
        CHECK(solaris_connection_snapshot_get_connection(list, i, &info) == SOLARIS_OK);
        if (info.inbound_id != f->id || info.source.port != port || info.state != SOLARIS_CONNECTION_CLOSED) continue;
        CHECK(info.status == SOLARIS_EACCESS && info.node_id == 0);
        rejected = 1;
    }
    solaris_connection_snapshot_release(list);
    event('X', &rejected, 1);
}

static void committed(void *context, solaris_status_t status, const solaris_config_commit_result_t *result,
                      const solaris_error_t *error)
{
    uint64_t revision = result ? result->config_revision : 0;
    fixture_t *f = context;
    f->status = status;
    f->error = error ? *error : (solaris_error_t){0};
    if (status == SOLARIS_OK) f->revision = revision;
}

static void listener_event(uint8_t type, const solaris_config_listener_info_t *info, uint64_t revision)
{
    uint8_t meta[20];
    put32(meta, (uint32_t)(info->source_generation >> 32)); put32(meta + 4, (uint32_t)info->source_generation);
    put32(meta + 8, (uint32_t)(revision >> 32)); put32(meta + 12, (uint32_t)revision);
    put32(meta + 16, info->source_interrupted);
    event(type, meta, sizeof(meta));
}

static solaris_status_t prepare(fixture_t *f, const char *text, size_t length, int supply_device)
{
    solaris_config_t *image = NULL;
    solaris_status_t rc = solaris_config_compile_bytes(text, length, NULL, &image, NULL, &f->error);
    if (rc != SOLARIS_OK) return rc;
    solaris_config_listener_info_t info;
    CHECK(solaris_config_get_listener(image, 0, &info) == SOLARIS_OK);
    CHECK(strcmp(info.type, "tun") == 0 && info.id && !info.port && !info.address[0] && info.udp_enabled);
    f->id = info.id;
    solaris_config_packet_source_t device = {.listener_id = info.id, .kind = SOLARIS_PACKET_SOURCE_IO,
                                             .context = f, .emit = emit};
    if (f->fd >= 0) device = (solaris_config_packet_source_t){.listener_id = info.id, .kind = SOLARIS_PACKET_SOURCE_FD,
                                                           .fd = f->fd, .framing = f->framing};
    solaris_config_prepare_options_t options;
    solaris_config_prepare_options_init(&options);
    options.fakeip_flags = SOLARIS_FAKEIP_HOST_DIRTY_RECORDED | SOLARIS_FAKEIP_HOST_FRESH_POOL;
    if (supply_device) {
        options.packet_sources = &device;
        options.packet_source_count = 1;
    }
    uint64_t op;
    solaris_error_t submit_error = {0};
    rc = solaris_engine_prepare_config(f->engine, image, &options, prepared, f, &op, &submit_error);
    solaris_config_release(image);
    if (rc != SOLARIS_OK) { f->error = submit_error; return rc; }
#ifndef _WIN32
    /* Acceptance must already own a duplicate, even before the callback. */
    if (supply_device && f->fd >= 0) {
        CHECK(fcntl(f->fd, F_GETFD) >= 0 && close(f->fd) == 0);
        f->fd = -1;
    }
#endif
    CHECK(solaris_engine_flush(f->engine, 5000, NULL) == SOLARIS_OK);
    if (f->status != SOLARIS_OK) {
        CHECK(!f->prepared);
        return f->status;
    }
    CHECK(f->prepared);
    return SOLARIS_OK;
}

static solaris_status_t commit(fixture_t *f, solaris_prepared_config_t *candidate)
{
    solaris_config_listener_info_t plan, bound;
    uint64_t op;
    CHECK(solaris_prepared_config_get_listener(candidate, 0, &plan) == SOLARIS_OK && plan.source_generation);
    /* The callback can set f->error before submission returns. */
    solaris_error_t submit_error = {0};
    solaris_status_t rc = solaris_engine_commit_config(f->engine, candidate, committed, f, &op, &submit_error);
    solaris_prepared_config_release(candidate);
    if (rc != SOLARIS_OK) { f->error = submit_error; return rc; }
    CHECK(solaris_engine_flush(f->engine, 5000, NULL) == SOLARIS_OK);
    if (f->status != SOLARIS_OK) return f->status;
    uint64_t active = 0;
    CHECK(active_listener(f->engine, &active, &bound) == SOLARIS_OK && active == f->revision);
    CHECK(bound.source_generation == plan.source_generation && bound.source_interrupted == plan.source_interrupted);
    f->generation = bound.source_generation;
    f->stack_worker = bound.worker_id;
    listener_event('G', &bound, f->revision);
    return SOLARIS_OK;
}

static solaris_status_t batch(fixture_t *f, const uint8_t *input, size_t n, size_t *accepted, size_t *count)
{
    CHECK(n >= 8);
    uint64_t generation = (uint64_t)get32(input) << 32u | get32(input + 4);
    solaris_packet_view_t views[SOLARIS_PACKET_INPUT_MAX];
    size_t offset = 8;
    *count = 0;
    while (offset < n) {
        CHECK(*count < SOLARIS_PACKET_INPUT_MAX && n - offset >= 4);
        size_t length = get32(input + offset);
        offset += 4;
        CHECK(length <= n - offset);
        views[(*count)++] = (solaris_packet_view_t){input + offset, length};
        offset += length;
    }
    return solaris_engine_input_packets(f->engine, f->id, generation, views, *count, accepted);
}

static void prefix_event(size_t accepted)
{
    uint8_t prefix[4];
    put32(prefix, (uint32_t)accepted);
    event('V', prefix, sizeof(prefix));
}

int main(int argc, char **argv)
{
    fixture_t f = {.fd = -1};
#ifdef _WIN32
    (void)argv;
    CHECK(argc == 1 && _setmode(_fileno(stdin), _O_BINARY) != -1);
    CHECK(_setmode(_fileno(stdout), _O_BINARY) != -1);
#else
    CHECK(argc == 1 || argc == 3);
    if (argc == 3) {
        char *end = NULL;
        long long fd = strtoll(argv[1], &end, 10);
        CHECK(end != argv[1] && !*end && fd >= 0 && fd <= INT_MAX);
        CHECK(strcmp(argv[2], "ip") == 0 || strcmp(argv[2], "darwin") == 0);
        f.fd = (int)fd;
        f.framing = strcmp(argv[2], "ip") == 0 ? SOLARIS_PACKET_FRAMING_IP : SOLARIS_PACKET_FRAMING_DARWIN;
    }
#endif
    solaris_engine_options_t options;
    solaris_engine_options_init(&options);
    options.io_workers = 2;
    CHECK(solaris_engine_create(&options, NULL, &f.engine, NULL) == SOLARIS_OK);
    uint64_t op;
    CHECK(solaris_engine_start(f.engine, &op, NULL) == SOLARIS_OK);
    CHECK(solaris_engine_flush(f.engine, 5000, NULL) == SOLARIS_OK);
    uint8_t header[5], input[UINT16_MAX];
    while (fread(header, 1, sizeof(header), stdin) == sizeof(header)) {
        size_t n = get32(header + 1);
        CHECK(n <= sizeof(input) && fread(input, 1, n, stdin) == n);
        if (header[0] == 'T') break;
        solaris_status_t rc;
        if (header[0] == 'Q') {
            query_routes(&f);
            rc = SOLARIS_OK;
        } else if (header[0] == 'M') {
            CHECK(n == 4);
            query_metadata(&f, get32(input));
            rc = SOLARIS_OK;
        } else if (header[0] == 'X') {
            CHECK(n == 4);
            query_rejection(&f, get32(input));
            rc = SOLARIS_OK;
        } else if (header[0] == 'P' || header[0] == 'p') {
            uint64_t generation = f.generation;
            size_t offset = 0;
            if (header[0] == 'p') {
                CHECK(n > 8);
                generation = (uint64_t)get32(input) << 32u | get32(input + 4);
                offset = 8;
            }
            solaris_packet_view_t view = {input + offset, n - offset};
            size_t accepted = 1;
            rc = solaris_engine_input_packets(f.engine, f.id, generation, &view, 1, &accepted);
            CHECK(accepted == (size_t)(rc == SOLARIS_OK));
        } else if (header[0] == 'V') {
            size_t count = 0, accepted = 0;
            rc = batch(&f, input, n, &accepted, &count);
            prefix_event(accepted);
        } else if (header[0] == 'K') {
            CHECK(f.saved);
            rc = commit(&f, f.saved);
            f.saved = NULL;
        } else if (header[0] == 'D') {
            CHECK(f.saved);
            solaris_prepared_config_release(f.saved);
            f.saved = NULL;
            rc = SOLARIS_OK;
        } else if (header[0] == 'J') {
            CHECK(f.saved);
            CHECK(solaris_engine_commit_config(f.engine, f.saved, committed, &f, &op, NULL) == SOLARIS_OK);
            solaris_prepared_config_release(f.saved);
            f.saved = NULL;
            CHECK(solaris_engine_stop(f.engine, &op, NULL) == SOLARIS_OK);
            size_t count = 0, accepted = 0;
            rc = batch(&f, input, n, &accepted, &count);
            if (rc == SOLARIS_OK) CHECK(accepted == count);
            else CHECK(accepted < count && (rc == SOLARIS_EAGAIN || rc == SOLARIS_ECLOSED || rc == SOLARIS_ECANCELLED));
            prefix_event(accepted);
            CHECK(solaris_engine_flush(f.engine, 5000, NULL) == SOLARIS_OK);
            CHECK(f.status == SOLARIS_OK || f.status == SOLARIS_ECANCELLED || f.status == SOLARIS_ECLOSED);
            CHECK(active_listener(f.engine, NULL, NULL) == SOLARIS_ECLOSED);
            rc = SOLARIS_OK;
        } else {
            CHECK(header[0] == 'N' || header[0] == 'B' || header[0] == 'S');
            CHECK(!f.prepared);
            rc = prepare(&f, (const char *)input, n, header[0] != 'B');
            if (rc == SOLARIS_OK && header[0] == 'S') {
                CHECK(!f.saved);
                f.saved = f.prepared;
                solaris_config_listener_info_t plan;
                CHECK(solaris_prepared_config_get_listener(f.saved, 0, &plan) == SOLARIS_OK);
                listener_event('S', &plan, f.revision);
            } else if (rc == SOLARIS_OK) rc = commit(&f, f.prepared);
            f.prepared = NULL;
        }
        if (rc != SOLARIS_OK && header[0] != 'P' && header[0] != 'p' && header[0] != 'V')
            event('E', f.error.message, strlen(f.error.message));
        uint8_t status[8];
        put32(status, header[0]); put32(status + 4, (uint32_t)rc);
        event('A', status, sizeof(status));
    }
    CHECK(solaris_engine_stop(f.engine, &op, NULL) == SOLARIS_OK);
    CHECK(solaris_engine_flush(f.engine, 5000, NULL) == SOLARIS_OK);
    solaris_prepared_config_release(f.saved);
    CHECK(solaris_engine_destroy(f.engine, NULL) == SOLARIS_OK);
    event('Z', NULL, 0);
    return 0;
}
