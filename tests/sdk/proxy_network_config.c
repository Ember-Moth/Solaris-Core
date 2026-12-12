#include <solaris/core.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define CHECK(x) do { if (!(x)) { fprintf(stderr, "%s:%d: %s\n", __FILE__, __LINE__, #x); abort(); } } while (0)
#define HEAD "[General]\nconfig-version=1\nmode=direct\n[Proxy]\n"
#define UUID "uuid=00112233-4455-6677-8899-aabbccddeeff"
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
        CHECK(strstr(diag.message, "Opaque") == NULL && strstr(diag.message, "network-secret") == NULL);
    }
    solaris_config_release(image);
    solaris_diagnostics_release(diagnostics);
}
static void line(char *out, size_t size, const char *protocol, const char *network, const char *rest)
{
    int n = !strcmp(protocol, "vless") ?
        snprintf(out, size, HEAD "edge = vless, proxy.example.com, 443, " UUID ", tls=true, network=%s%s\n", network, rest) :
        snprintf(out, size, HEAD "edge = trojan, proxy.example.com, 443, password=\"network-secret\", network=%s%s\n", network, rest);
    CHECK(n > 0 && (size_t)n < size);
}

int main(int argc, char **argv)
{
    int ws = 0, httpupgrade = 0, grpc = 0, reality = 0, naive = 0, anytls = 0;
    for (int i = 1; i < argc; ++i) {
        ws |= !strcmp(argv[i], "ws"); httpupgrade |= !strcmp(argv[i], "httpupgrade");
        grpc |= !strcmp(argv[i], "grpc"); reality |= !strcmp(argv[i], "reality");
        naive |= !strcmp(argv[i], "naive"); anytls |= !strcmp(argv[i], "anytls");
    }
    static const char *const networks[] = {"ws", "httpupgrade", "grpc"};
    const int enabled[] = {ws, httpupgrade, grpc};
    char text[2048];
    for (size_t i = 0u; i < 3u; ++i) {
        /* A pruned network is reported at the selector like any unknown carrier. */
        solaris_status_t selected = enabled[i] ? SOLARIS_OK : SOLARIS_ENOTSUP;
        const char *at = enabled[i] ? NULL : "Proxy[0].network";
        line(text, sizeof(text), "vless", networks[i], ""); check(text, selected, at);
        line(text, sizeof(text), "trojan", networks[i], ""); check(text, selected, at);
        /* Outbounds without a network field reject it; skip ones pruned from this build. */
        if (naive) {
            snprintf(text, sizeof(text), HEAD "edge = naive, proxy.example.com, 443, network=%s\n", networks[i]);
            check(text, SOLARIS_ENOTSUP, "Proxy[0].network");
        }
        if (anytls) {
            snprintf(text, sizeof(text), HEAD "edge = anytls, proxy.example.com, 443, password=x, network=%s\n", networks[i]);
            check(text, SOLARIS_ENOTSUP, "Proxy[0].network");
        }
        if (!enabled[i]) continue;
        /* Vision still needs TLS or VLESS encryption below the network. */
        snprintf(text, sizeof(text), HEAD "edge = vless, 192.0.2.1, 80, " UUID ", network=%s, flow=xtls-rprx-vision\n", networks[i]);
        check(text, SOLARIS_EINVAL, "Proxy[0].flow");
        /* Plain VLESS (no TLS) and Vision as a valid record. */
        snprintf(text, sizeof(text), HEAD "edge = vless, 192.0.2.1, 80, " UUID ", network=%s\n", networks[i]);
        check(text, SOLARIS_OK, NULL);
        line(text, sizeof(text), "vless", networks[i], ", flow=xtls-rprx-vision"); check(text, SOLARIS_OK, NULL);
        if (reality) {
            snprintf(text, sizeof(text), HEAD "edge = vless, proxy.example.com, 443, " UUID ", network=%s" REALITY "\n", networks[i]);
            check(text, i == 2u ? SOLARIS_OK : SOLARIS_ENOTSUP, i == 2u ? NULL : "Proxy[0].network");
        }
    }
    if (ws) {
        line(text, sizeof(text), "vless", "ws", ", ws-host=cdn.example:8443, ws-path=\"/a b?x=1&ed=2048\", "
            "ws-headers=\"X-Forwarded-For: 192.0.2.1|User-Agent: chrome|Accept-Language: de\"");
        check(text, SOLARIS_OK, NULL);
        line(text, sizeof(text), "trojan", "ws", ", ws-path=/w"); check(text, SOLARIS_OK, NULL);
        line(text, sizeof(text), "vless", "ws", ", ws-headers=\"Host: Opaque\""); check(text, SOLARIS_EINVAL, "Proxy[0].ws-headers");
        line(text, sizeof(text), "vless", "ws", ", ws-headers=\"Sec-WebSocket-Protocol: Opaque\"");
        check(text, SOLARIS_EINVAL, "Proxy[0].ws-headers");
        line(text, sizeof(text), "vless", "ws", ", ws-headers=\"User-Agent: safari\""); check(text, SOLARIS_ENOTSUP, "Proxy[0].ws-headers");
        line(text, sizeof(text), "vless", "ws", ", ws-path=\"/a#Opaque\""); check(text, SOLARIS_EINVAL, "Proxy[0].ws-path");
        line(text, sizeof(text), "vless", "ws", ", ws-path=\"/%zz\""); check(text, SOLARIS_EINVAL, "Proxy[0].ws-path");
        line(text, sizeof(text), "vless", "ws", ", ws-host=\"Opaque host\""); check(text, SOLARIS_EINVAL, "Proxy[0].ws-host");
        line(text, sizeof(text), "vless", "ws", ", ws-heartbeat-period=10"); check(text, SOLARIS_ENOTSUP, "Proxy[0].unknown-field");
        line(text, sizeof(text), "vless", "ws", ", httpupgrade-path=/x"); check(text, SOLARIS_ENOTSUP, "Proxy[0].unknown-field");
    }
    if (httpupgrade) {
        line(text, sizeof(text), "vless", "httpupgrade", ", httpupgrade-host=cdn.example, httpupgrade-path=\"/u?ed=2048\", "
            "httpupgrade-headers=\"X-A: b\"");
        check(text, SOLARIS_OK, NULL);
        line(text, sizeof(text), "trojan", "httpupgrade", ", httpupgrade-headers=\"host: Opaque\"");
        check(text, SOLARIS_EINVAL, "Proxy[0].httpupgrade-headers");
        line(text, sizeof(text), "vless", "httpupgrade", ", ws-path=/x"); check(text, SOLARIS_ENOTSUP, "Proxy[0].unknown-field");
    }
    if (grpc) {
        line(text, sizeof(text), "vless", "grpc", ", grpc-service-name=\"/my/sample/t1|t2\", grpc-multi-mode=true, "
            "grpc-authority=cdn.example, grpc-user-agent=chrome, grpc-idle-timeout=60, grpc-health-check-timeout=20");
        check(text, SOLARIS_OK, NULL);
        line(text, sizeof(text), "trojan", "grpc", ", grpc-service-name=svc"); check(text, SOLARIS_OK, NULL);
        line(text, sizeof(text), "vless", "grpc", ", grpc-user-agent=firefox"); check(text, SOLARIS_ENOTSUP, "Proxy[0].grpc-user-agent");
        line(text, sizeof(text), "vless", "grpc", ", grpc-authority=\"Opaque authority\"");
        check(text, SOLARIS_EINVAL, "Proxy[0].grpc-authority");
        line(text, sizeof(text), "vless", "grpc", ", grpc-multi-mode=yes"); check(text, SOLARIS_EINVAL, "Proxy[0].grpc-multi-mode");
        line(text, sizeof(text), "vless", "grpc", ", grpc-idle-timeout=-1"); check(text, SOLARIS_EINVAL, "Proxy[0].grpc-idle-timeout");
        line(text, sizeof(text), "vless", "grpc", ", grpc-initial-windows-size=65536");
        check(text, SOLARIS_ENOTSUP, "Proxy[0].unknown-field");
        line(text, sizeof(text), "vless", "grpc", ", grpc-permit-without-stream=true");
        check(text, SOLARIS_ENOTSUP, "Proxy[0].unknown-field");
        if (reality) {
            check(HEAD "edge = trojan, proxy.example.com, 443, password=x, network=grpc" REALITY "\n", SOLARIS_OK, NULL);
        }
    }
    return 0;
}
