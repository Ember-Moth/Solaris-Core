#include <solaris/config.h>
#include <solaris/control.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#ifdef _WIN32
#include <winsock2.h>
typedef SOCKET test_socket_t;
#define INVALID_TEST_SOCKET INVALID_SOCKET
#define CLOSE_SOCKET closesocket
#else
#include <netinet/in.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <unistd.h>
typedef int test_socket_t;
#define INVALID_TEST_SOCKET (-1)
#define CLOSE_SOCKET close
#endif

#define CHECK(x) do { if (!(x)) { fprintf(stderr, "%s:%d: %s\n", __FILE__, __LINE__, #x); abort(); } } while (0)
#define DIRTY SOLARIS_FAKEIP_HOST_DIRTY_RECORDED
#define FRESH SOLARIS_FAKEIP_HOST_FRESH_POOL

typedef struct fixture {
    solaris_engine_t *engine;
    solaris_prepared_config_t *prepared;
    solaris_fakeip_checkpoint_t *output;
    solaris_status_t status;
    solaris_error_t error;
    uint64_t revision;
    uint16_t port;
} fixture_t;

static void flush(fixture_t *f) { CHECK(solaris_engine_flush(f->engine, 5000, NULL) == SOLARIS_OK); }
static void start(fixture_t *f)
{
    uint64_t op;
    CHECK(solaris_engine_start(f->engine, &op, NULL) == SOLARIS_OK && op);
    flush(f);
}
static void stop(fixture_t *f)
{
    uint64_t op;
    CHECK(solaris_engine_stop(f->engine, &op, NULL) == SOLARIS_OK && op);
    flush(f);
}
static void create(fixture_t *f)
{
    *f = (fixture_t){0};
    const solaris_engine_options_t options = {.io_workers = 2};
    CHECK(solaris_engine_create(&options, NULL, &f->engine, NULL) == SOLARIS_OK);
}
static void prepared(void *context, solaris_status_t status, solaris_prepared_config_t *image, const solaris_error_t *error)
{
    fixture_t *f = context;
    CHECK(!f->prepared && (image != NULL) == (status == SOLARIS_OK));
    f->status = status; f->prepared = image; f->error = error ? *error : (solaris_error_t){0};
}
static void committed(void *context, solaris_status_t status, const solaris_config_commit_result_t *result,
                      const solaris_error_t *error)
{
    uint64_t revision = result ? result->config_revision : 0;
    fixture_t *f = context;
    CHECK(status == SOLARIS_OK && revision && !error);
    f->revision = revision;
}
static void prepare(fixture_t *f, const char *range, uint32_t flags, const solaris_fakeip_checkpoint_input_t *input,
                    solaris_status_t expected, int publish, void *poison)
{
    char conf[512];
    int n = snprintf(conf, sizeof(conf), "[General]\nconfig-version=1\nmode=direct\n"
        "[Listener]\nd=dns,127.0.0.1,5300\n[DNS]\nenabled=true\nuse-system-hosts=false\n"
        "use-hosts=false\nipv6=true\nupstream=udp://127.0.0.1:9\nmode=fake-ip\nfake-ip-ttl=120\n"
        "fake-ip-range=%s\nfake-ip6-range=fd84::/126\n", range);
    CHECK(n > 0 && (size_t)n < sizeof(conf));
    solaris_config_t *image = NULL;
    CHECK(solaris_config_compile_bytes(conf, (size_t)n, NULL, &image, NULL, NULL) == SOLARIS_OK);
    solaris_config_listener_info_t listener;
    CHECK(solaris_config_get_listener(image, 0, &listener) == SOLARIS_OK);
    const solaris_config_bind_override_t binding = {.listener_id = listener.id};
    const solaris_config_prepare_options_t options = {.bindings = &binding, .binding_count = 1,
        .fakeip_flags = flags, .fakeip_checkpoint = input};
    uint64_t op;
    /* Submission and completion may write concurrently; give them separate outputs. */
    solaris_error_t submit_error = {0};
    solaris_status_t rc = solaris_engine_prepare_config(f->engine, image, &options, prepared, f, &op, &submit_error);
    solaris_config_release(image);
    if (rc == SOLARIS_OK) {
        CHECK(op && submit_error.code == SOLARIS_OK);
        if (poison) memset(poison, 0, input->length);
        flush(f);
        rc = f->status;
    } else {
        CHECK(!op);
        f->error = submit_error;
    }
    if (rc != expected) fprintf(stderr, "prepare %d vs %d: %s\n", rc, expected, f->error.message);
    CHECK(rc == expected && f->error.code == rc);
    if (rc != SOLARIS_OK) { CHECK(!f->prepared && f->error.message[0]); return; }
    if (publish) {
        CHECK(solaris_engine_commit_config(f->engine, f->prepared, committed, f, &op, NULL) == SOLARIS_OK);
        flush(f);
        solaris_control_snapshot_t *active = NULL;
        CHECK(solaris_engine_get_control_snapshot(f->engine, &active, NULL) == SOLARIS_OK);
        CHECK(solaris_control_snapshot_get_listener(active, 0, &listener) == SOLARIS_OK);
        solaris_control_snapshot_release(active);
        f->port = listener.port;
    }
    solaris_prepared_config_release(f->prepared); f->prepared = NULL;
}

static void exported(void *context, solaris_status_t status, solaris_fakeip_checkpoint_t *output,
                     const solaris_error_t *error)
{
    fixture_t *f = context;
    CHECK(!f->output && (output != NULL) == (status == SOLARIS_OK) && (status == SOLARIS_OK ? !error : error->code == status));
    f->status = status; f->output = output;
}
static void export_start(fixture_t *f, uint64_t seal)
{
    uint64_t op;
    CHECK(solaris_engine_export_fakeip_checkpoint(f->engine, seal, exported, f, &op, NULL) == SOLARIS_OK && op);
}
static solaris_fakeip_checkpoint_t *export_state(fixture_t *f, uint64_t seal, solaris_status_t expected)
{
    export_start(f, seal);
    flush(f);
    CHECK(f->status == expected);
    solaris_fakeip_checkpoint_t *output = f->output;
    f->output = NULL;
    return output;
}

static void ask(uint16_t port, uint8_t label, uint8_t kind, unsigned rcode, uint8_t *answer)
{
    test_socket_t fd = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
    CHECK(fd != INVALID_TEST_SOCKET);
#ifdef _WIN32
    DWORD timeout = 2500;
    CHECK(setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, (const char *)&timeout, (int)sizeof(timeout)) == 0);
#else
    struct timeval timeout = {.tv_sec = 2};
    CHECK(setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &timeout, sizeof(timeout)) == 0);
#endif
    struct sockaddr_in peer = {0};
    peer.sin_family = AF_INET; peer.sin_port = htons(port); peer.sin_addr.s_addr = htonl(UINT32_C(0x7f000001));
    CHECK(connect(fd, (struct sockaddr *)&peer, sizeof(peer)) == 0);
    const uint8_t q[] = {0x12,0x57,1,0,0,1,0,0,0,0,0,0,1,label,4,'t','e','s','t',0,0,kind,0,1};
    CHECK((int)send(fd, (const char *)q, sizeof(q), 0) == (int)sizeof(q));
    uint8_t response[256];
    int size = (int)recv(fd, (char *)response, sizeof(response), 0);
    CHECK(CLOSE_SOCKET(fd) == 0);
    CHECK(size >= 24 && response[0] == q[0] && response[1] == q[1] && (response[2] & 0x80u) &&
          (response[3] & 0x0fu) == rcode && response[7] == (rcode ? 0 : 1));
    if (!rcode) {
        int length = kind == 1u ? 4 : 16;
        CHECK(answer && size >= 24 + 12 + length && response[size - length - 1] == (uint8_t)length);
        memcpy(answer, response + size - length, (size_t)length);
    }
}

static void checksum(uint8_t *bytes, size_t length)
{
    memset(bytes + 120, 0, 8);
    uint64_t hash = UINT64_C(14695981039346656037);
    for (size_t i = 0; i < length; ++i) { hash ^= bytes[i]; hash *= UINT64_C(1099511628211); }
    for (size_t i = 0; i < 8u; ++i) bytes[120 + i] = (uint8_t)(hash >> (56u - i * 8u));
}

int main(void)
{
#ifdef _WIN32
    WSADATA wsa;
    CHECK(WSAStartup(MAKEWORD(2, 2), &wsa) == 0);
#endif
    const char *range = "198.18.31.0/30", *other_range = "198.18.32.0/30";
    fixture_t f;
    create(&f);
    CHECK(!export_state(&f, 7, SOLARIS_ECLOSED));
    start(&f);
    prepare(&f, other_range, DIRTY | FRESH, NULL, SOLARIS_OK, 0, NULL); /* Abandoned privately prepared pool. */
    stop(&f);
    CHECK(!export_state(&f, 7, SOLARIS_ECLOSED));
    start(&f);
    prepare(&f, range, DIRTY | FRESH, NULL, SOLARIS_OK, 1, NULL);
    CHECK(!export_state(&f, 7, SOLARIS_EBUSY));
    uint8_t a[4], b[4], a6[16], same[16];
    ask(f.port, 'a', 1, 0, a); ask(f.port, 'b', 1, 0, b); ask(f.port, 'a', 28, 0, a6);
    CHECK(memcmp(a, b, sizeof(a)) && a[2] == 31 && b[2] == 31 && a6[0] == 0xfdu);
    stop(&f);
    solaris_fakeip_checkpoint_t *old = export_state(&f, 7, SOLARIS_OK);
    CHECK(!export_state(&f, 7, SOLARIS_EACCESS));
    /* Export and START issued back to back: serialization cannot expose the
       mutable pool or advance an I/O generation just to get a checkpoint. */
    export_start(&f, 8);
    start(&f);
    CHECK(f.status == SOLARIS_OK && f.output);
    solaris_fakeip_checkpoint_t *latest = f.output; f.output = NULL;
    prepare(&f, range, 0, NULL, SOLARIS_EACCESS, 0, NULL);
    prepare(&f, range, DIRTY, NULL, SOLARIS_OK, 1, NULL);
    ask(f.port, 'c', 1, 2, NULL); ask(f.port, 'a', 1, 0, same);
    CHECK(!memcmp(same, a, sizeof(a)));
    stop(&f);
    CHECK(solaris_engine_destroy(f.engine, NULL) == SOLARIS_OK);

    solaris_fakeip_checkpoint_input_t input = {0};
    input.bytes = solaris_fakeip_checkpoint_bytes(latest, &input.length, &input.manifest);
    CHECK(input.bytes && input.length == 128u + 3u * 288u && input.manifest.pool_epoch &&
        input.manifest.seal_id == 8 && input.manifest.latest_seal_id == 8 && input.manifest.clean == 1);
    uint8_t *copy = malloc(input.length);
    CHECK(copy);
    create(&f); start(&f);
    prepare(&f, range, DIRTY, NULL, SOLARIS_EACCESS, 0, NULL);
    prepare(&f, range, 0, &input, SOLARIS_EACCESS, 0, NULL);
    prepare(&f, range, DIRTY | FRESH, &input, SOLARIS_EINVAL, 0, NULL);
    prepare(&f, other_range, DIRTY, &input, SOLARIS_EACCESS, 0, NULL);
    solaris_fakeip_checkpoint_input_t bad = input;
    bad.manifest.clean = 0;
    prepare(&f, range, DIRTY, &bad, SOLARIS_EACCESS, 0, NULL);
    bad = input; bad.manifest.pool_epoch ^= 2u;
    prepare(&f, range, DIRTY, &bad, SOLARIS_EACCESS, 0, NULL);
    bad = input; bad.bytes = solaris_fakeip_checkpoint_bytes(old, &bad.length, NULL);
    prepare(&f, range, DIRTY, &bad, SOLARIS_EACCESS, 0, NULL);
    bad = input; bad.length = SOLARIS_FAKEIP_CHECKPOINT_MAX_BYTES + 1u;
    prepare(&f, range, DIRTY, &bad, SOLARIS_EOVERFLOW, 0, NULL);
    bad = input; bad.bytes = NULL;
    prepare(&f, range, DIRTY, &bad, SOLARIS_EINVAL, 0, NULL);
    bad = input; bad.length--;
    prepare(&f, range, DIRTY, &bad, SOLARIS_EINVAL, 0, NULL);
    bad = input; bad.bytes = copy;
    memcpy(copy, input.bytes, input.length); copy[input.length - 1u] ^= 1u;
    prepare(&f, range, DIRTY, &bad, SOLARIS_EINVAL, 0, NULL);
    memcpy(copy, input.bytes, input.length); copy[11] = 2; checksum(copy, input.length);
    prepare(&f, range, DIRTY, &bad, SOLARIS_EINVAL, 0, NULL);
    memcpy(copy, input.bytes, input.length); memcpy(copy + 416, copy + 128, 288); checksum(copy, input.length);
    prepare(&f, range, DIRTY, &bad, SOLARIS_EINVAL, 0, NULL);
    prepare(&f, range, DIRTY, &input, SOLARIS_OK, 0, NULL); /* Discarding import does not consume its store. */
    /* Fence closure of the discarded candidate's paired listener before
     * preparing on that listener key again. */
    stop(&f);
    CHECK(!export_state(&f, 9, SOLARIS_ECLOSED));
    start(&f);
    memcpy(copy, input.bytes, input.length);
    prepare(&f, range, DIRTY, &bad, SOLARIS_OK, 1, copy); /* Bytes copied before acceptance. */
    free(copy);
    prepare(&f, range, DIRTY, &input, SOLARIS_EBUSY, 0, NULL);
    ask(f.port, 'c', 1, 2, NULL);
    ask(f.port, 'a', 1, 0, same); CHECK(!memcmp(same, a, sizeof(a)));
    ask(f.port, 'b', 1, 0, same); CHECK(!memcmp(same, b, sizeof(b)));
    ask(f.port, 'a', 28, 0, same); CHECK(!memcmp(same, a6, sizeof(a6)));
    stop(&f);
    CHECK(!export_state(&f, 8, SOLARIS_EACCESS));
    solaris_fakeip_checkpoint_t *next = export_state(&f, 9, SOLARIS_OK);
    solaris_fakeip_checkpoint_manifest_t manifest;
    CHECK(solaris_fakeip_checkpoint_bytes(next, NULL, &manifest) && manifest.pool_epoch == input.manifest.pool_epoch);
    CHECK(solaris_engine_destroy(f.engine, NULL) == SOLARIS_OK);
    solaris_fakeip_checkpoint_release(next); solaris_fakeip_checkpoint_release(latest); solaris_fakeip_checkpoint_release(old);
#ifdef _WIN32
    CHECK(WSACleanup() == 0);
#endif
    return 0;
}
