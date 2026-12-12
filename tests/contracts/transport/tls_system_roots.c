/* The operating system's trust store (module tls_system_roots) next to host
 * PEM roots: the platform store is not empty, a host PEM joins it, PEM-only
 * contexts ignore it, and PEM bundles may exceed the former 256 KiB limit.
 * argv: an ephemeral CA (PEM) and the port of a TLS server whose localhost
 * certificate that CA issued. No public network access. */
#if defined(__APPLE__) && !defined(_DARWIN_C_SOURCE)
#define _DARWIN_C_SOURCE 1
#endif
#if defined(_WIN32) && !defined(WIN32_LEAN_AND_MEAN)
#define WIN32_LEAN_AND_MEAN /* libuv's windows.h would pull in wincrypt.h, whose
                             * X509_NAME/PKCS7_* macros break BoringSSL headers */
#endif
#include "support/runtime/event.h"
#include "support/runtime/files.h"
#include "transport/tls/roots.h"
#include "solaris_builtin_modules.h"
#include <openssl/bio.h>
#include <openssl/mem.h>
#include <openssl/pem.h>
#include <openssl/pool.h>
#include <openssl/x509.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#if defined(__APPLE__) && SOLARIS_HAS_TLS_SYSTEM_ROOTS
#include <TargetConditionals.h>
#include <Security/Security.h>
#endif

#define CHECK(x) do { if (!(x)) { fprintf(stderr, "%s:%d: %s\n", __FILE__, __LINE__, #x); abort(); } } while (0)

typedef struct handshake {
    solaris_executor_t *owner;
    solaris_tls_context_t *trust;
    solaris_address_t peer;
    solaris_stream_t *stream;
    solaris_status_t status;
    unsigned int opens;
    solaris_test_event_t done;
} handshake_t;

static void opened(void *context, solaris_stream_t *stream, solaris_status_t status)
{
    handshake_t *h = context;
    CHECK(stream == h->stream && ++h->opens == 1u);
    h->status = status;
    if (status == SOLARIS_OK) CHECK(solaris_stream_close(stream) == SOLARIS_OK);
}
static void data(void *context, solaris_stream_t *stream, const solaris_buffer_t *buffer)
{ (void)context; (void)stream; (void)buffer; }
static void closed(void *context, solaris_stream_t *stream, solaris_status_t status)
{
    handshake_t *h = context;
    (void)status;
    CHECK(stream == h->stream && h->opens == 1u);
    solaris_test_event_signal(&h->done);
}
static const solaris_stream_callbacks_t callbacks = {opened, data, NULL, NULL, closed};

static void start(void *context, solaris_status_t status)
{
    handshake_t *h = context;
    CHECK(status == SOLARIS_OK);
    solaris_dialer_options_t options;
    solaris_dialer_options_init(&options);
    options.open_timeout_ms = 10000u;
    CHECK(solaris_tls_open(h->owner, h->trust, "localhost", SOLARIS_TLS_1_2, NULL, &options, &h->peer, &callbacks, h,
        &h->stream) == SOLARIS_OK);
}

/* One TLS handshake with the test server; the stream's open status. */
static solaris_status_t handshake(solaris_budget_t *budget, solaris_tls_context_t *trust, uint16_t port)
{
    handshake_t h = {.trust = trust, .status = SOLARIS_EIO};
    CHECK(solaris_test_event_init(&h.done, 0u) == 0);
    solaris_executor_options_t options = {.id = 2u, .queue_capacity = 16u, .resource_limit = 64u, .budget = budget};
    CHECK(solaris_executor_create(&options, &h.owner) == SOLARIS_OK);
    CHECK(solaris_executor_activate(h.owner, 1u) == SOLARIS_OK);
    CHECK(solaris_address_parse("127.0.0.1", port, &h.peer) == SOLARIS_OK);
    CHECK(solaris_executor_post(h.owner, start, &h) == SOLARIS_OK);
    solaris_test_event_wait(&h.done);
    CHECK(solaris_executor_quiesce(h.owner) == SOLARIS_OK);
    CHECK(solaris_executor_destroy(h.owner) == SOLARIS_OK);
    solaris_test_event_destroy(&h.done);
    return h.status;
}

static void platform_store(const char *pem, size_t size)
{
#if SOLARIS_HAS_TLS_SYSTEM_ROOTS
    CHECK(solaris_tls_roots && !solaris_tls_roots->load != !solaris_tls_roots->evaluate);
    if (solaris_tls_roots->load) {
        /* Listed roots: read once per process, the same set for every store. */
        X509_STORE *store = X509_STORE_new(), *again = X509_STORE_new();
        CHECK(store && again);
        int count = solaris_tls_roots->load(store);
        CHECK(count > 0 && solaris_tls_roots->load(again) == count);
        printf("platform store: %d server-authentication roots\n", count);
        X509_STORE_free(store);
        X509_STORE_free(again);
        (void)pem; (void)size;
        return;
    }
    /* Evaluating store (Apple): a chain anchored only in the host PEM is
     * not trusted by the operating system. */
    BIO *input = BIO_new_mem_buf(pem, (int)size);
    X509 *ca = input ? PEM_read_bio_X509(input, NULL, NULL, NULL) : NULL;
    uint8_t *der = NULL;
    int length = ca ? i2d_X509(ca, &der) : -1;
    CHECK(length > 0);
    CRYPTO_BUFFER *chain = CRYPTO_BUFFER_new(der, (size_t)length, NULL);
    CHECK(chain);
    CHECK(solaris_tls_roots->evaluate(&chain, 1u, "localhost") == SOLARIS_EACCESS);
    CRYPTO_BUFFER_free(chain);
    OPENSSL_free(der);
    X509_free(ca);
    BIO_free(input);
#if defined(__APPLE__) && TARGET_OS_OSX
#pragma clang diagnostic push
#pragma clang diagnostic ignored "-Wdeprecated-declarations"
    CFArrayRef anchors = NULL;
    CHECK(SecTrustCopyAnchorCertificates(&anchors) == errSecSuccess && anchors && CFArrayGetCount(anchors) > 0);
#pragma clang diagnostic pop
    printf("platform store: %ld system anchors, evaluated by Security.framework\n", (long)CFArrayGetCount(anchors));
    CFRelease(anchors);
#endif
#else
    (void)pem; (void)size;
    CHECK(solaris_tls_roots == NULL && solaris_tls_trust_flags(0) == 0u);
    puts("platform store: module pruned, PEM-only trust");
#endif
}

int main(int argc, char **argv)
{
    CHECK(argc == 3);
    FILE *file = solaris_test_fopen(argv[1], "rb");
    CHECK(file != NULL);
    static char pem[65536];
    size_t size = fread(pem, 1u, sizeof(pem), file);
    CHECK(size > 0u && size < sizeof(pem));
    fclose(file);
    uint16_t port = (uint16_t)atoi(argv[2]);
    platform_store(pem, size);

    solaris_budget_t *budget;
    CHECK(solaris_budget_create(32u * 1024u * 1024u, NULL, &budget) == SOLARIS_OK);
    const uint32_t os_flags = solaris_tls_trust_flags(0);
    solaris_tls_context_t *trust = NULL;
    CHECK(solaris_tls_context_create_ex(budget, NULL, 0u, 0u, &trust) == SOLARIS_EINVAL && trust == NULL);
    CHECK(solaris_tls_context_create_ex(budget, pem, size, 2u, &trust) == SOLARIS_EINVAL && trust == NULL);
    /* One shared limit, far above a complete system bundle. */
    char *limit = malloc(SOLARIS_TRUST_PEM_MAX_BYTES + 1u);
    CHECK(limit);
    memset(limit, 'A', SOLARIS_TRUST_PEM_MAX_BYTES + 1u);
    CHECK(solaris_tls_context_create_ex(budget, limit, SOLARIS_TRUST_PEM_MAX_BYTES + 1u, os_flags, &trust) ==
          SOLARIS_EINVAL && trust == NULL);
    size_t large_size = 0u;
    while (large_size <= 262144u) { /* duplicates of one root are ignored */
        memcpy(limit + large_size, pem, size);
        large_size += size;
    }
    CHECK(large_size > 262144u && large_size <= SOLARIS_TRUST_PEM_MAX_BYTES);
    size_t baseline = solaris_budget_used(budget);

    solaris_tls_context_t *pem_only = NULL, *joined = NULL, *large = NULL;
    CHECK(solaris_tls_context_create(budget, pem, size, &pem_only) == SOLARIS_OK);
    CHECK(solaris_tls_context_create_ex(budget, pem, size, os_flags, &joined) == SOLARIS_OK);
    CHECK(solaris_tls_context_create(budget, limit, large_size, &large) == SOLARIS_OK);
    free(limit);
    size_t contexts = solaris_budget_used(budget);
    CHECK(handshake(budget, pem_only, port) == SOLARIS_OK);
    CHECK(solaris_budget_used(budget) == contexts);
    /* The host PEM joins the operating system's store instead of replacing it. */
    CHECK(handshake(budget, joined, port) == SOLARIS_OK);
    CHECK(solaris_budget_used(budget) == contexts);
    CHECK(handshake(budget, large, port) == SOLARIS_OK);
    CHECK(solaris_budget_used(budget) == contexts);
    puts("host PEM: PEM-only, joined and over-256-KiB bundles verified the ephemeral CA");

    solaris_tls_context_t *os = NULL;
    solaris_status_t rc = solaris_tls_context_create_ex(budget, NULL, 0u, SOLARIS_TLS_TRUST_SYSTEM, &os);
    if (os_flags) {
        /* The store alone does not trust the ephemeral CA, on Apple after an
         * evaluation on the thread pool. */
        CHECK(rc == SOLARIS_OK && os);
        CHECK(handshake(budget, os, port) == SOLARIS_EACCESS);
        solaris_tls_context_release(os);
        puts("operating-system store alone rejected the ephemeral CA");
    } else
        CHECK(rc == SOLARIS_ENOTSUP && os == NULL);
    CHECK(solaris_budget_used(budget) == contexts);

    solaris_tls_context_release(pem_only);
    solaris_tls_context_release(joined);
    solaris_tls_context_release(large);
    CHECK(solaris_budget_used(budget) == baseline && baseline == 0u);
    solaris_budget_release(budget);
    return 0;
}
