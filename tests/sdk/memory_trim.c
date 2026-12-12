/* solaris_engine_trim_memory contract: MODERATE keeps fresh DNS answers,
 * CRITICAL drops them (the next query reaches the upstream again), and a
 * proxied TCP connection keeps working across both. The DNS upstream and the
 * TCP target are sockets of this single-threaded test. */
#include <solaris/config.h>
#include <solaris/control.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#ifdef _WIN32
#include <winsock2.h>
typedef SOCKET test_socket_t;
typedef int test_socklen_t;
#define INVALID_TEST_SOCKET INVALID_SOCKET
#define CLOSE_SOCKET closesocket
#else
#include <netinet/in.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <unistd.h>
typedef int test_socket_t;
typedef socklen_t test_socklen_t;
#define INVALID_TEST_SOCKET (-1)
#define CLOSE_SOCKET close
#endif

#define CHECK(x) do { if (!(x)) { fprintf(stderr, "%s:%d: %s\n", __FILE__, __LINE__, #x); abort(); } } while (0)

typedef struct fixture {
    solaris_engine_t *engine;
    solaris_memory_trim_result_t trim;
    unsigned trims;
} fixture_t;

static void flush(fixture_t *f) { CHECK(solaris_engine_flush(f->engine, 5000, NULL) == SOLARIS_OK); }
static void lifecycle(fixture_t *f, int start)
{
    uint64_t op = 0;
    CHECK((start ? solaris_engine_start(f->engine, &op, NULL) : solaris_engine_stop(f->engine, &op, NULL)) ==
          SOLARIS_OK && op);
    flush(f);
}
static void committed(void *context, solaris_status_t status, const solaris_config_commit_result_t *result,
                      const solaris_error_t *error)
{
    (void)context;
    if (status != SOLARIS_OK) fprintf(stderr, "apply: %s\n", error ? error->message : "");
    CHECK(status == SOLARIS_OK && result && result->config_revision && !error);
}
static void trimmed(void *context, solaris_status_t status, const solaris_memory_trim_result_t *result,
                    const solaris_error_t *error)
{
    fixture_t *f = context;
    CHECK(status == SOLARIS_OK && result && !error);
    f->trim = *result;
    f->trims++;
}
static solaris_memory_trim_result_t trim(fixture_t *f, solaris_memory_level_t level)
{
    uint64_t op = 0;
    unsigned before = f->trims;
    CHECK(solaris_engine_trim_memory(f->engine, level, trimmed, f, &op, NULL) == SOLARIS_OK && op);
    flush(f);
    CHECK(f->trims == before + 1 && f->trim.level == level);
    return f->trim;
}

static void timeout(test_socket_t fd)
{
#ifdef _WIN32
    DWORD value = 3000;
    CHECK(setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, (const char *)&value, (int)sizeof(value)) == 0);
#else
    struct timeval value = {.tv_sec = 3};
    CHECK(setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &value, sizeof(value)) == 0);
#endif
}
static struct sockaddr_in loopback(uint16_t port)
{
    struct sockaddr_in address;
    memset(&address, 0, sizeof(address));
    address.sin_family = AF_INET;
    address.sin_port = htons(port);
    address.sin_addr.s_addr = htonl(UINT32_C(0x7f000001));
    return address;
}
static test_socket_t bound(int type, uint16_t *port)
{
    test_socket_t fd = socket(AF_INET, type, type == SOCK_DGRAM ? IPPROTO_UDP : IPPROTO_TCP);
    CHECK(fd != INVALID_TEST_SOCKET);
    struct sockaddr_in address = loopback(0);
    CHECK(bind(fd, (struct sockaddr *)&address, sizeof(address)) == 0);
    test_socklen_t length = sizeof(address);
    CHECK(getsockname(fd, (struct sockaddr *)&address, &length) == 0);
    *port = ntohs(address.sin_port);
    timeout(fd);
    return fd;
}
static void receive_all(test_socket_t fd, void *bytes, size_t length)
{
    for (size_t done = 0; done < length;) {
        int n = (int)recv(fd, (char *)bytes + done, (int)(length - done), 0);
        CHECK(n > 0);
        done += (size_t)n;
    }
}
static void send_all(test_socket_t fd, const void *bytes, size_t length)
{
    CHECK((int)send(fd, (const char *)bytes, (int)length, 0) == (int)length);
}

/* ---- DNS: the test answers the engine's upstream query itself ------------- */

static const uint8_t query_a[] = {0x12, 0x57, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0, 1, 'a', 4, 't', 'e', 's', 't', 0, 0, 1, 0, 1};

static test_socket_t ask(uint16_t port)
{
    test_socket_t fd = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
    CHECK(fd != INVALID_TEST_SOCKET);
    timeout(fd);
    struct sockaddr_in peer = loopback(port);
    CHECK(connect(fd, (struct sockaddr *)&peer, sizeof(peer)) == 0);
    send_all(fd, query_a, sizeof(query_a));
    return fd;
}
static void answered(test_socket_t fd)
{
    uint8_t response[512];
    int size = (int)recv(fd, (char *)response, sizeof(response), 0);
    CHECK(CLOSE_SOCKET(fd) == 0);
    CHECK(size >= (int)sizeof(query_a) + 16 && response[0] == query_a[0] && response[1] == query_a[1] &&
          (response[2] & 0x80u) && (response[3] & 0x0fu) == 0 && response[7] == 1);
    static const uint8_t address[] = {0, 4, 127, 0, 0, 2}; /* RDLENGTH and RDATA of the answer */
    int found = 0;
    for (int i = (int)sizeof(query_a); !found && i + (int)sizeof(address) <= size; ++i)
        found = !memcmp(response + i, address, sizeof(address));
    CHECK(found);
}
/* Receives one upstream query and answers it: A 127.0.0.2, TTL 300 s. */
static void serve(test_socket_t upstream)
{
    uint8_t query[512], reply[600];
    struct sockaddr_in peer;
    test_socklen_t peer_length = sizeof(peer);
    int size = (int)recvfrom(upstream, (char *)query, sizeof(query), 0, (struct sockaddr *)&peer, &peer_length);
    CHECK(size > 12 && query[4] == 0 && query[5] == 1);
    size_t end = 12;
    while (end < (size_t)size && query[end]) end += 1u + query[end];
    end += 5u; /* root label, type, class */
    CHECK(end <= (size_t)size);
    memcpy(reply, query, end);
    reply[2] = (uint8_t)(0x80u | (query[2] & 0x79u)); /* QR, same opcode and RD */
    reply[3] = 0x80u;                                  /* RA, NOERROR */
    reply[6] = 0; reply[7] = 1; reply[8] = reply[9] = reply[10] = reply[11] = 0;
    static const uint8_t answer[] = {0xc0, 0x0c, 0, 1, 0, 1, 0, 0, 0x01, 0x2c, 0, 4, 127, 0, 0, 2};
    memcpy(reply + end, answer, sizeof(answer));
    CHECK((int)sendto(upstream, (const char *)reply, (int)(end + sizeof(answer)), 0, (struct sockaddr *)&peer,
                      peer_length) == (int)(end + sizeof(answer)));
}

/* ---- A proxied TCP connection: SOCKS5 to the engine, DIRECT to us --------- */

static test_socket_t socks_connect(uint16_t socks, uint16_t target)
{
    test_socket_t fd = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    CHECK(fd != INVALID_TEST_SOCKET);
    timeout(fd);
    struct sockaddr_in peer = loopback(socks);
    CHECK(connect(fd, (struct sockaddr *)&peer, sizeof(peer)) == 0);
    uint8_t reply[10];
    send_all(fd, "\x05\x01\x00", 3);
    receive_all(fd, reply, 2);
    CHECK(reply[0] == 5 && reply[1] == 0);
    const uint8_t request[] = {5, 1, 0, 1, 127, 0, 0, 1, (uint8_t)(target >> 8), (uint8_t)target};
    send_all(fd, request, sizeof(request));
    receive_all(fd, reply, sizeof(reply));
    CHECK(reply[0] == 5 && reply[1] == 0 && reply[3] == 1);
    return fd;
}
static void exchange(test_socket_t client, test_socket_t server, const char *up, const char *down)
{
    char buffer[16];
    size_t n = strlen(up), m = strlen(down);
    send_all(client, up, n);
    receive_all(server, buffer, n);
    CHECK(!memcmp(buffer, up, n));
    send_all(server, down, m);
    receive_all(client, buffer, m);
    CHECK(!memcmp(buffer, down, m));
}

static uint16_t active_port(solaris_engine_t *engine, uint64_t id)
{
    solaris_control_snapshot_t *active = NULL;
    solaris_control_info_t info;
    solaris_config_listener_info_t listener;
    uint16_t port = 0;
    CHECK(solaris_engine_get_control_snapshot(engine, &active, NULL) == SOLARIS_OK);
    CHECK(solaris_control_snapshot_get_info(active, &info) == SOLARIS_OK);
    for (size_t i = 0; i < info.listener_count; ++i) {
        CHECK(solaris_control_snapshot_get_listener(active, i, &listener) == SOLARIS_OK);
        if (listener.id == id) port = listener.port;
    }
    solaris_control_snapshot_release(active);
    CHECK(port);
    return port;
}

int main(void)
{
#ifdef _WIN32
    WSADATA wsa;
    CHECK(WSAStartup(MAKEWORD(2, 2), &wsa) == 0);
#endif
    uint16_t upstream_port, target_port;
    test_socket_t upstream = bound(SOCK_DGRAM, &upstream_port);
    test_socket_t target = bound(SOCK_STREAM, &target_port);
    CHECK(listen(target, 4) == 0);

    fixture_t f = {0};
    const solaris_engine_options_t options = {.io_workers = 2};
    CHECK(solaris_engine_create(&options, NULL, &f.engine, NULL) == SOLARIS_OK);
    uint64_t op = 9;
    CHECK(solaris_engine_trim_memory(f.engine, 3, trimmed, &f, &op, NULL) == SOLARIS_EINVAL && op == 0);
    CHECK(trim(&f, SOLARIS_MEMORY_CRITICAL).cache_entries == 0); /* Never started: nothing to trim. */
    lifecycle(&f, 1);

    char conf[512];
    int n = snprintf(conf, sizeof(conf), "[General]\nconfig-version=1\nmode=direct\n"
        "[Listener]\nd=dns,127.0.0.1,5300\ns=socks5,127.0.0.1,7890,udp-relay=false\n"
        "[DNS]\nenabled=true\nuse-system-hosts=false\nuse-hosts=false\nupstream=udp://127.0.0.1:%u\n",
        (unsigned)upstream_port);
    CHECK(n > 0 && (size_t)n < sizeof(conf));
    solaris_config_t *image = NULL;
    CHECK(solaris_config_compile_bytes(conf, (size_t)n, NULL, &image, NULL, NULL) == SOLARIS_OK);
    solaris_config_listener_info_t dns_listener, socks_listener;
    CHECK(solaris_config_get_listener(image, 0, &dns_listener) == SOLARIS_OK);
    CHECK(solaris_config_get_listener(image, 1, &socks_listener) == SOLARIS_OK);
    if (strcmp(dns_listener.type, "dns")) {
        solaris_config_listener_info_t swap = dns_listener;
        dns_listener = socks_listener;
        socks_listener = swap;
    }
    const solaris_config_bind_override_t bindings[] = {{.listener_id = dns_listener.id},
                                                       {.listener_id = socks_listener.id}};
    const solaris_config_prepare_options_t prepare = {.bindings = bindings, .binding_count = 2};
    CHECK(solaris_engine_apply_config(f.engine, image, &prepare, committed, &f, &op, NULL) == SOLARIS_OK && op);
    solaris_config_release(image);
    flush(&f);
    uint16_t dns_port = active_port(f.engine, dns_listener.id), socks_port = active_port(f.engine, socks_listener.id);

    /* Warm the DNS cache: the first query reaches the upstream, the second
     * is answered from the cache (the upstream does not answer it). */
    test_socket_t client = ask(dns_port);
    serve(upstream);
    answered(client);
    answered(ask(dns_port));

    test_socket_t proxied = socks_connect(socks_port, target_port);
    test_socket_t accepted = accept(target, NULL, NULL);
    CHECK(accepted != INVALID_TEST_SOCKET);
    timeout(accepted);
    exchange(proxied, accepted, "ping", "pong");

    /* Nothing is stale yet: MODERATE keeps the fresh answer. */
    solaris_memory_trim_result_t result = trim(&f, SOLARIS_MEMORY_MODERATE);
    CHECK(result.cache_entries == 0 && result.idle_connections == 0);
    answered(ask(dns_port));
    exchange(proxied, accepted, "again", "still");

    /* CRITICAL drops the answer but not the live connection, even with data
     * on its way through the engine while it runs. */
    char buffer[8];
    send_all(proxied, "after", 5);
    result = trim(&f, SOLARIS_MEMORY_CRITICAL);
    CHECK(result.cache_entries >= 1);
    receive_all(accepted, buffer, 5);
    CHECK(!memcmp(buffer, "after", 5));
    send_all(accepted, "trim!", 5);
    receive_all(proxied, buffer, 5);
    CHECK(!memcmp(buffer, "trim!", 5));
    client = ask(dns_port);
    serve(upstream); /* The cache shrank: this query reaches the upstream again. */
    answered(client);
    exchange(proxied, accepted, "last", "word");

    CHECK(CLOSE_SOCKET(proxied) == 0);
    CHECK(CLOSE_SOCKET(accepted) == 0);
    lifecycle(&f, 0);
    result = trim(&f, SOLARIS_MEMORY_MODERATE); /* Stopped: accepted, engine-wide caches only. */
    CHECK(result.idle_connections == 0);
    CHECK(solaris_engine_destroy(f.engine, NULL) == SOLARIS_OK);
    CHECK(CLOSE_SOCKET(upstream) == 0);
    CHECK(CLOSE_SOCKET(target) == 0);
#ifdef _WIN32
    CHECK(WSACleanup() == 0);
#endif
    puts("memory trim: moderate keeps fresh answers, critical drops cached answers, live connection survives");
    return 0;
}
