#include <solaris/core.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define CHECK(x) do { if (!(x)) { fprintf(stderr, "%s:%d: %s\n", __FILE__, __LINE__, #x); abort(); } } while (0)
#define HEAD "[General]\nconfig-version=1\nmode=direct\n[Proxy]\n"
#define VLESS HEAD "edge = vless, proxy.example.com, 443, uuid=00112233-4455-6677-8899-aabbccddeeff, tls=true, network=xhttp"
#define TROJAN HEAD "edge = trojan, proxy.example.com, 443, password=\"xhttp-secret\", network=xhttp"
#define REALITY ", tls-server-name=www.example.com, reality-public-key=hSDwCYkwp1R0i33ctD73Wg2_Og0mOBr066SpjqqbTmo"

static void check(const char *text, solaris_status_t expected, const char *path)
{
    solaris_config_t *image = NULL;
    solaris_diagnostics_t *diagnostics = NULL;
    solaris_error_t error;
    solaris_status_t rc = solaris_config_compile_bytes(text, strlen(text), NULL, &image, &diagnostics, &error);
    if (rc != expected) fprintf(stderr, "%s\nexpected %d, got %d: %s\n", text, expected, rc, error.message);
    CHECK(rc == expected);
    if (path != NULL) {
        solaris_config_diagnostic_t diag = {0};
        CHECK(image == NULL && solaris_diagnostics_get(diagnostics, 0, &diag) == SOLARIS_OK);
        if (strcmp(diag.path, path) != 0) fprintf(stderr, "%s\npath %s, expected %s\n", text, diag.path, path);
        CHECK(diag.status == expected && diag.line == 5u && diag.column > 0u && strcmp(diag.path, path) == 0);
        /* Diagnostics never echo configured values. */
        CHECK(strstr(diag.message, "xhttp-secret") == NULL && strstr(diag.message, "Opaque") == NULL);
    }
    solaris_config_release(image);
    solaris_diagnostics_release(diagnostics);
}

int main(int argc, char **argv)
{
    int reality = argc > 1 && strcmp(argv[1], "reality") == 0;
    check(VLESS "\n", SOLARIS_OK, NULL);
    check(TROJAN "\n", SOLARIS_OK, NULL);
    check(HEAD "edge = vless, proxy.example.com, 443, uuid=00112233-4455-6677-8899-aabbccddeeff, network=tcp\n", SOLARIS_OK, NULL);
    check(VLESS ", xhttp-host=cdn.example.com:8443, xhttp-path=\"/a b?x=1\", xhttp-mode=stream-up, "
        "xhttp-headers=\"X-Forwarded-For: 192.0.2.1|User-Agent: chrome\", xhttp-padding-bytes=64-200, "
        "xhttp-padding-obfs-mode=true, xhttp-padding-key=pk, xhttp-padding-header=X-P, xhttp-padding-placement=cookie, "
        "xhttp-padding-method=tokenish, xhttp-uplink-http-method=put, xhttp-session-id-placement=header, "
        "xhttp-session-id-key=X-S, xhttp-session-id-table=Base62, xhttp-session-id-length=12-20, xhttp-seq-placement=query, "
        "xhttp-seq-key=n, xhttp-no-grpc-header=true, xhttp-sc-max-each-post-bytes=1000-2000, "
        "xhttp-sc-min-posts-interval-ms=10-50, xhttp-xmux-max-concurrency=16-32, xhttp-xmux-c-max-reuse-times=64, "
        "xhttp-xmux-h-max-request-times=600-900, xhttp-xmux-h-max-reusable-secs=1800-3000, "
        "xhttp-xmux-h-keep-alive-period=-1\n", SOLARIS_OK, NULL);
    check(VLESS ", xhttp-mode=packet-up, xhttp-uplink-data-placement=header, xhttp-uplink-http-method=GET, "
        "xhttp-sc-max-each-post-bytes=4096, xhttp-uplink-chunk-size=1000-2000\n", SOLARIS_OK, NULL);
    /* Vision over XHTTP is a valid record; Xray needs encryption to use it. */
    check(VLESS ", flow=xtls-rprx-vision\n", SOLARIS_OK, NULL);
    if (reality) {
        check(HEAD "edge = vless, proxy.example.com, 443, uuid=00112233-4455-6677-8899-aabbccddeeff, network=xhttp" REALITY "\n",
            SOLARIS_OK, NULL);
        check(TROJAN REALITY ", xhttp-mode=stream-one\n", SOLARIS_OK, NULL);
    }

    /* The carrier selector and the network's own fields. */
    check(HEAD "edge = vless, proxy.example.com, 443, uuid=00112233-4455-6677-8899-aabbccddeeff, network=xhttp\n",
        SOLARIS_ENOTSUP, "Proxy[0].network");
    check(HEAD "edge = vless, proxy.example.com, 443, uuid=00112233-4455-6677-8899-aabbccddeeff, tls=true, xhttp-mode=auto\n",
        SOLARIS_ENOTSUP, "Proxy[0].unknown-field");
    check(HEAD "edge = naive, proxy.example.com, 443, network=xhttp\n", SOLARIS_ENOTSUP, "Proxy[0].network");
    check(HEAD "edge = anytls, proxy.example.com, 443, password=x, network=xhttp\n", SOLARIS_ENOTSUP, "Proxy[0].network");
    check(HEAD "edge = socks5, proxy.example.com, 1080, network=xhttp\n", SOLARIS_ENOTSUP, "Proxy[0].unknown-field");
    check(HEAD "edge = direct, network=xhttp\n", SOLARIS_ENOTSUP, "Proxy[0].network");
    check(HEAD "edge = vless, proxy.example.com, 443, uuid=00112233-4455-6677-8899-aabbccddeeff, tls=true, network=quic\n",
        SOLARIS_ENOTSUP, "Proxy[0].network");
    check(VLESS ", xhttp-mode=stream-down\n", SOLARIS_ENOTSUP, "Proxy[0].xhttp-mode");
    check(VLESS ", xhttp-padding-bytes=0-100\n", SOLARIS_EINVAL, "Proxy[0].xhttp-padding-bytes");
    check(VLESS ", xhttp-padding-bytes=4097\n", SOLARIS_EOVERFLOW, "Proxy[0].xhttp-padding-bytes");
    check(VLESS ", xhttp-padding-bytes=many\n", SOLARIS_EINVAL, "Proxy[0].xhttp-padding-bytes");
    check(VLESS ", xhttp-padding-placement=body\n", SOLARIS_ENOTSUP, "Proxy[0].xhttp-padding-placement");
    check(VLESS ", xhttp-padding-method=zeros\n", SOLARIS_ENOTSUP, "Proxy[0].xhttp-padding-method");
    check(VLESS ", xhttp-padding-obfs-mode=yes\n", SOLARIS_EINVAL, "Proxy[0].xhttp-padding-obfs-mode");
    check(VLESS ", xhttp-uplink-data-placement=cookie\n", SOLARIS_EINVAL, "Proxy[0].xhttp-uplink-data-placement");
    check(VLESS ", xhttp-mode=packet-up, xhttp-uplink-data-placement=header\n", SOLARIS_EOVERFLOW,
        "Proxy[0].xhttp-sc-max-each-post-bytes");
    /* Each uplink header piece is one field; 86 pieces exceed the 64-field request. */
    check(VLESS ", xhttp-mode=packet-up, xhttp-uplink-data-placement=header, xhttp-sc-max-each-post-bytes=4096, "
        "xhttp-uplink-chunk-size=64\n", SOLARIS_EOVERFLOW, "Proxy[0].xhttp-sc-max-each-post-bytes");
    check(VLESS ", xhttp-uplink-http-method=GET\n", SOLARIS_EINVAL, "Proxy[0].xhttp-uplink-http-method");
    check(VLESS ", xhttp-session-id-table=hex, xhttp-session-id-length=4-5\n", SOLARIS_EINVAL, "Proxy[0].xhttp-session-id-table");
    check(VLESS ", xhttp-session-id-table=Base62, xhttp-session-id-length=0-8\n", SOLARIS_EINVAL, "Proxy[0].xhttp-session-id-length");
    check(VLESS ", xhttp-xmux-max-connections=2, xhttp-xmux-max-concurrency=4\n", SOLARIS_EINVAL, "Proxy[0].xhttp-xmux-max-connections");
    check(VLESS ", xhttp-sc-max-each-post-bytes=0-100\n", SOLARIS_EINVAL, "Proxy[0].xhttp-sc-max-each-post-bytes");
    check(VLESS ", xhttp-xmux-h-keep-alive-period=soon\n", SOLARIS_EINVAL, "Proxy[0].xhttp-xmux-h-keep-alive-period");
    check(VLESS ", xhttp-headers=\"Host: Opaque\"\n", SOLARIS_EINVAL, "Proxy[0].xhttp-headers");
    check(VLESS ", xhttp-headers=\"User-Agent: firefox\"\n", SOLARIS_ENOTSUP, "Proxy[0].xhttp-headers");
    check(VLESS ", xhttp-headers=\"Opaque\"\n", SOLARIS_EINVAL, "Proxy[0].xhttp-headers");
    check(VLESS ", xhttp-host=\"Opaque host\"\n", SOLARIS_EINVAL, "Proxy[0].xhttp-host");
    check(VLESS ", xhttp-path=\"/a?b#Opaque\"\n", SOLARIS_EINVAL, "Proxy[0].xhttp-path");
    check(VLESS ", xhttp-downloadSettings=x\n", SOLARIS_ENOTSUP, "Proxy[0].unknown-field");
    check(VLESS ", xhttp-sc-max-buffered-posts=30\n", SOLARIS_ENOTSUP, "Proxy[0].unknown-field");
    return 0;
}
