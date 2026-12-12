/* Module tls_system_roots: the operating system's TLS trust store (roots.h).
 * Apple evaluates each chain with Security.framework, which also honours
 * user- and MDM-installed roots. Windows, Android and other POSIX systems
 * list their roots once per process into a shared copy that every trust
 * context adds to its BoringSSL store. */
#if defined(__APPLE__) && !defined(_DARWIN_C_SOURCE)
#define _DARWIN_C_SOURCE 1 /* Security.framework headers */
#endif
#include "transport/tls/roots.h"
#include <limits.h>
#include <openssl/err.h>
#include <openssl/pool.h>
#include <openssl/x509.h>

#if defined(__APPLE__)
#include <CoreFoundation/CoreFoundation.h>
#include <Security/Security.h>

static solaris_status_t evaluate(CRYPTO_BUFFER *const *chain, size_t count, const char *identity)
{
    CFMutableArrayRef certificates = CFArrayCreateMutable(NULL, (CFIndex)count, &kCFTypeArrayCallBacks);
    CFStringRef host = CFStringCreateWithCString(NULL, identity, kCFStringEncodingUTF8);
    SecPolicyRef policy = host ? SecPolicyCreateSSL(1, host) : NULL;
    SecTrustRef trust = NULL;
    solaris_status_t status = certificates && policy ? SOLARIS_OK : SOLARIS_ENOMEM;
    for (size_t i = 0; status == SOLARIS_OK && i < count; ++i) {
        CFDataRef der = CFDataCreate(NULL, CRYPTO_BUFFER_data(chain[i]), (CFIndex)CRYPTO_BUFFER_len(chain[i]));
        SecCertificateRef certificate = der ? SecCertificateCreateWithData(NULL, der) : NULL;
        if (!certificate) status = der ? SOLARIS_EACCESS : SOLARIS_ENOMEM; /* not a certificate */
        else {
            CFArrayAppendValue(certificates, certificate);
            CFRelease(certificate);
        }
        if (der) CFRelease(der);
    }
    if (status == SOLARIS_OK && SecTrustCreateWithCertificates(certificates, policy, &trust) != errSecSuccess)
        status = SOLARIS_ENOMEM;
    /* Blocking: may fetch missing intermediates or revocation data. */
    if (status == SOLARIS_OK && !SecTrustEvaluateWithError(trust, NULL)) status = SOLARIS_EACCESS;
    if (trust) CFRelease(trust);
    if (policy) CFRelease(policy);
    if (host) CFRelease(host);
    if (certificates) CFRelease(certificates);
    return status;
}

const solaris_tls_roots_t solaris_system_tls_roots = {.evaluate = evaluate};

#else
#include <uv.h>

static uv_once_t roots_once = UV_ONCE_INIT;
static STACK_OF(X509) *roots;

static void keep(X509 *cert)
{
    if (cert && !sk_X509_push(roots, cert)) X509_free(cert);
}

#if defined(_WIN32)
#include <stdlib.h>
#include <string.h>
#include <windows.h>
#include <wincrypt.h>

/* Enhanced key usage of the certificate and its store properties: every use,
 * or server authentication among them. */
static int server_auth(PCCERT_CONTEXT cert)
{
    DWORD size = 0;
    if (!CertGetEnhancedKeyUsage(cert, 0, NULL, &size) || !size) return 0;
    CERT_ENHKEY_USAGE *usage = malloc(size);
    SetLastError(0);
    int ok = usage && CertGetEnhancedKeyUsage(cert, 0, usage, &size);
    if (ok && !usage->cUsageIdentifier) ok = GetLastError() == (DWORD)CRYPT_E_NOT_FOUND;
    else if (ok) {
        ok = 0;
        for (DWORD i = 0; !ok && i < usage->cUsageIdentifier; ++i)
            ok = !strcmp(usage->rgpszUsageIdentifier[i], szOID_PKIX_KP_SERVER_AUTH);
    }
    free(usage);
    return ok;
}

/* The current user's ROOT view, which includes the machine, group policy and
 * enterprise roots. Windows downloads some roots only when its own chain
 * engine first needs them; this list holds the roots present now. */
static void collect(void)
{
    roots = sk_X509_new_null();
    HCERTSTORE store = roots ? CertOpenSystemStoreW(0, L"ROOT") : NULL;
    if (!store) return;
    for (PCCERT_CONTEXT cert = NULL; (cert = CertEnumCertificatesInStore(store, cert)) != NULL;) {
        const uint8_t *der = cert->pbCertEncoded;
        if (server_auth(cert)) keep(d2i_X509(NULL, &der, (long)cert->cbCertEncoded));
    }
    CertCloseStore(store, 0);
}

#else
#include <dirent.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <openssl/bio.h>
#include <openssl/pem.h>

static size_t load_file(const char *path)
{
    BIO *input = BIO_new_file(path, "rb");
    size_t count = 0;
    for (X509 *cert; input && (cert = PEM_read_bio_X509(input, NULL, NULL, NULL)) != NULL; ++count) keep(cert);
    BIO_free(input);
    return count;
}

/* Every visible entry, as OpenSSL-style hashed or plain PEM files. */
static size_t load_directory(const char *path)
{
    DIR *directory = opendir(path);
    size_t count = 0;
    for (struct dirent *entry; directory && (entry = readdir(directory)) != NULL;) {
        char file[4352];
        int length = snprintf(file, sizeof(file), "%s/%s", path, entry->d_name);
        if (entry->d_name[0] != '.' && length > 0 && (size_t)length < sizeof(file)) count += load_file(file);
    }
    if (directory) closedir(directory);
    return count;
}

/* SSL_CERT_FILE replaces the bundle search and SSL_CERT_DIR (':'-separated)
 * the directory search; the default directories are read only when no bundle
 * was found. Android has no bundle: the updatable Conscrypt APEX directory
 * (Android 14+), else the system image's. */
static void collect(void)
{
#if defined(__ANDROID__)
    static const char *const files[] = {NULL};
    static const char *const directories[] = {
        "/apex/com.android.conscrypt/cacerts", "/system/etc/security/cacerts", NULL};
#else
    static const char *const files[] = {"/etc/ssl/certs/ca-certificates.crt", "/etc/pki/tls/certs/ca-bundle.crt",
        "/etc/ssl/ca-bundle.pem", "/etc/pki/tls/cacert.pem", "/etc/pki/ca-trust/extracted/pem/tls-ca-bundle.pem",
        "/etc/ssl/cert.pem", NULL};
    static const char *const directories[] = {"/etc/ssl/certs", "/etc/pki/tls/certs", NULL};
#endif
    roots = sk_X509_new_null();
    if (!roots) return;
    const char *file = getenv("SSL_CERT_FILE"), *directory = getenv("SSL_CERT_DIR");
    size_t count = 0;
    if (file && *file) count = load_file(file);
    else
        for (size_t i = 0; !count && files[i]; ++i) count = load_file(files[i]);
    if (directory && *directory) {
        while (directory) {
            const char *end = strchr(directory, ':');
            size_t length = end ? (size_t)(end - directory) : strlen(directory);
            char path[4096];
            if (length && length < sizeof(path)) {
                memcpy(path, directory, length);
                path[length] = '\0';
                count += load_directory(path);
            }
            directory = end ? end + 1 : NULL;
        }
    } else
        for (size_t i = 0; !count && directories[i]; ++i) count = load_directory(directories[i]);
}
#endif

static void collect_once(void)
{
    collect();
    ERR_clear_error();
}

static int load(X509_STORE *store)
{
    uv_once(&roots_once, collect_once);
    size_t count = roots ? sk_X509_num(roots) : 0u;
    for (size_t i = 0; i < count; ++i)
        if (!X509_STORE_add_cert(store, sk_X509_value(roots, i))) return -1;
    return count > (size_t)INT_MAX ? INT_MAX : (int)count;
}

const solaris_tls_roots_t solaris_system_tls_roots = {.load = load};
#endif
