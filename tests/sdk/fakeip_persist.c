/* Built-in Fake-IP checkpoint file (solaris_engine_options_t
 * fakeip_checkpoint_path): a new engine with the same path restores the
 * mappings without host attestations, new mappings reach the file while the
 * engine runs, and a missing or corrupt file starts the pool empty with a log
 * record instead of failing the prepare. */
#include <solaris/config.h>
#include <solaris/control.h>
#include <solaris/log.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#ifdef _WIN32
#include <winsock2.h>
typedef SOCKET test_socket_t;
#define INVALID_TEST_SOCKET INVALID_SOCKET
#define CLOSE_SOCKET closesocket
static void pause_briefly(void) { Sleep(100); }
#else
#include <netinet/in.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <unistd.h>
typedef int test_socket_t;
#define INVALID_TEST_SOCKET (-1)
#define CLOSE_SOCKET close
static void pause_briefly(void) { nanosleep(&(struct timespec){.tv_nsec = 100000000}, NULL); }
#endif

#define CHECK(x) do { if (!(x)) { fprintf(stderr, "%s:%d: %s\n", __FILE__, __LINE__, #x); abort(); } } while (0)
#define PATH "solaris_fakeip_persist.bin"

typedef struct fixture {
    solaris_engine_t *engine;
    uint64_t listener;
    uint16_t port;
} fixture_t;

static void flush(fixture_t *f) { CHECK(solaris_engine_flush(f->engine, 5000, NULL) == SOLARIS_OK); }
static void committed(void *context, solaris_status_t status, const solaris_config_commit_result_t *result,
                      const solaris_error_t *error)
{
    (void)context;
    if (status != SOLARIS_OK) fprintf(stderr, "apply: %s\n", error ? error->message : "");
    CHECK(status == SOLARIS_OK && result && result->config_revision && !error);
}
/* Engine with the checkpoint path, running a Fake-IP resolver. No Fake-IP
 * attestation flags: the engine keeps the durable state itself. */
static void open_engine(fixture_t *f)
{
    *f = (fixture_t){0};
    const solaris_engine_options_t options = {.io_workers = 2, .fakeip_checkpoint_path = PATH};
    CHECK(solaris_engine_create(&options, NULL, &f->engine, NULL) == SOLARIS_OK);
    uint64_t op = 0;
    CHECK(solaris_engine_start(f->engine, &op, NULL) == SOLARIS_OK && op);
    flush(f);
    static const char conf[] = "[General]\nconfig-version=1\nmode=direct\n[Listener]\nd=dns,127.0.0.1,5300\n"
        "[DNS]\nenabled=true\nuse-system-hosts=false\nuse-hosts=false\nupstream=udp://127.0.0.1:9\n"
        "mode=fake-ip\nfake-ip-ttl=120\nfake-ip-range=198.18.41.0/29\n";
    solaris_config_t *image = NULL;
    CHECK(solaris_config_compile_bytes(conf, sizeof(conf) - 1u, NULL, &image, NULL, NULL) == SOLARIS_OK);
    solaris_config_listener_info_t listener;
    CHECK(solaris_config_get_listener(image, 0, &listener) == SOLARIS_OK);
    const solaris_config_bind_override_t binding = {.listener_id = listener.id};
    const solaris_config_prepare_options_t prepare = {.bindings = &binding, .binding_count = 1};
    CHECK(solaris_engine_apply_config(f->engine, image, &prepare, committed, f, &op, NULL) == SOLARIS_OK && op);
    solaris_config_release(image);
    flush(f);
    solaris_control_snapshot_t *active = NULL;
    CHECK(solaris_engine_get_control_snapshot(f->engine, &active, NULL) == SOLARIS_OK);
    CHECK(solaris_control_snapshot_get_listener(active, 0, &listener) == SOLARIS_OK);
    solaris_control_snapshot_release(active);
    f->port = listener.port;
}
static void close_engine(fixture_t *f)
{
    uint64_t op = 0;
    CHECK(solaris_engine_stop(f->engine, &op, NULL) == SOLARIS_OK && op);
    flush(f); /* Stop completes after the final write. */
    CHECK(solaris_engine_destroy(f->engine, NULL) == SOLARIS_OK);
}
/* The checkpoint record this engine logged when its pool was created. */
static solaris_log_record_t checkpoint_record(fixture_t *f)
{
    solaris_log_snapshot_t *logs = NULL;
    solaris_log_info_t info;
    solaris_log_record_t record, found = {0};
    CHECK(solaris_engine_get_logs(f->engine, 0, 0, &logs, NULL) == SOLARIS_OK);
    CHECK(solaris_log_snapshot_get_info(logs, &info) == SOLARIS_OK);
    for (size_t i = 0; i < info.count; ++i) {
        CHECK(solaris_log_snapshot_get_record(logs, i, &record) == SOLARIS_OK);
        if (record.event == SOLARIS_LOG_FAKEIP_CHECKPOINT) {
            CHECK(!found.sequence && !strcmp(record.component, "fakeip"));
            found = record;
        }
    }
    solaris_log_snapshot_release(logs);
    CHECK(found.sequence);
    return found;
}

static void ask(uint16_t port, uint8_t label, uint8_t *answer)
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
    struct sockaddr_in peer;
    memset(&peer, 0, sizeof(peer));
    peer.sin_family = AF_INET; peer.sin_port = htons(port); peer.sin_addr.s_addr = htonl(UINT32_C(0x7f000001));
    CHECK(connect(fd, (struct sockaddr *)&peer, sizeof(peer)) == 0);
    const uint8_t q[] = {0x12,0x58,1,0,0,1,0,0,0,0,0,0,1,label,4,'t','e','s','t',0,0,1,0,1};
    CHECK((int)send(fd, (const char *)q, sizeof(q), 0) == (int)sizeof(q));
    uint8_t response[256];
    int size = (int)recv(fd, (char *)response, sizeof(response), 0);
    CHECK(CLOSE_SOCKET(fd) == 0);
    CHECK(size >= 24 + 16 && response[0] == q[0] && response[1] == q[1] && (response[2] & 0x80u) &&
          (response[3] & 0x0fu) == 0 && response[7] == 1 && response[size - 5] == 4);
    memcpy(answer, response + size - 4, 4);
    CHECK(answer[0] == 198 && answer[1] == 18 && answer[2] == 41);
}

/* Mapping count in the file header, or -1 while it is missing or short. */
static long file_records(void)
{
    uint8_t header[128];
    FILE *file = fopen(PATH, "rb");
    if (!file) return -1;
    size_t n = fread(header, 1, sizeof(header), file);
    CHECK(fclose(file) == 0);
    if (n != sizeof(header)) return -1;
    CHECK(!memcmp(header, "SLRFIP01", 8));
    return ((long)header[52] << 24) | ((long)header[53] << 16) | ((long)header[54] << 8) | (long)header[55];
}
static int file_exists(const char *path)
{
    FILE *file = fopen(path, "rb");
    if (file) CHECK(fclose(file) == 0);
    return file != NULL;
}

int main(void)
{
#ifdef _WIN32
    WSADATA wsa;
    CHECK(WSAStartup(MAKEWORD(2, 2), &wsa) == 0);
#endif
    (void)remove(PATH);
    (void)remove(PATH ".tmp");
    fixture_t f;
    uint8_t a[4], b[4], c[4], again[4];

    /* No file yet: the pool starts empty, with an INFO record. */
    open_engine(&f);
    solaris_log_record_t record = checkpoint_record(&f);
    CHECK(record.level == SOLARIS_LOG_INFO && record.status == SOLARIS_ECLOSED);
    ask(f.port, 'a', a); ask(f.port, 'b', b);
    CHECK(memcmp(a, b, 4));
    close_engine(&f);
    CHECK(file_records() == 2 && !file_exists(PATH ".tmp"));

    /* Restart with the same path: the mappings come back. A new mapping
     * reaches the file while the engine runs (debounced write). */
    open_engine(&f);
    record = checkpoint_record(&f);
    CHECK(record.level == SOLARIS_LOG_INFO && record.status == SOLARIS_OK);
    ask(f.port, 'b', again); CHECK(!memcmp(again, b, 4));
    ask(f.port, 'a', again); CHECK(!memcmp(again, a, 4));
    ask(f.port, 'c', c);
    CHECK(memcmp(c, a, 4) && memcmp(c, b, 4));
    /* Read only after the ~2 s debounce: no other write follows, so a read
     * never races the rename (Windows cannot replace a file open elsewhere). */
    for (int i = 0; i < 40; ++i) pause_briefly();
    long records = file_records();
    for (int i = 0; i < 60 && records != 3; ++i) {
        pause_briefly();
        records = file_records();
    }
    CHECK(records == 3);
    close_engine(&f);
    CHECK(file_records() == 3);

    /* A corrupt file never fails the prepare: the pool starts empty, so 'b'
     * now takes the first address, which was 'a''s. */
    FILE *file = fopen(PATH, "wb");
    CHECK(file);
    for (int i = 0; i < 300; ++i) CHECK(fputc(0x5a, file) == 0x5a);
    CHECK(fclose(file) == 0);
    open_engine(&f);
    record = checkpoint_record(&f);
    CHECK(record.level == SOLARIS_LOG_WARNING && record.status == SOLARIS_EINVAL);
    ask(f.port, 'b', again);
    CHECK(!memcmp(again, a, 4));
    close_engine(&f);
    CHECK(file_records() == 1);

    CHECK(remove(PATH) == 0);
#ifdef _WIN32
    CHECK(WSACleanup() == 0);
#endif
    puts("Fake-IP checkpoint file: restart restores mappings, running writes, missing and corrupt files start empty");
    return 0;
}
