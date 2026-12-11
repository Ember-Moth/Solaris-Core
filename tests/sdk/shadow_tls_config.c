#include <solaris/core.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define CHECK(x) do { if (!(x)) { fprintf(stderr, "%s:%d: %s\n", __FILE__, __LINE__, #x); abort(); } } while (0)
#define SS "[General]\nconfig-version=1\nmode=rule\n[Proxy]\n" \
           "edge = ss, 127.0.0.1, 443, encrypt-method=2022-blake3-aes-128-gcm, password=SUlJSUlJSUlJSUlJSUlJSQ=="
#define PASSWORD ", shadow-tls-password=integration-key"
#define SNI ", shadow-tls-sni=www.example.com"

static void check(const char *text, solaris_status_t expected, const char *path, const char *message)
{
    solaris_config_t *image = NULL;
    solaris_diagnostics_t *diagnostics = NULL;
    solaris_error_t error;
    char conf[1024];
    int length = snprintf(conf, sizeof(conf), "%s[Rule]\nFINAL,edge\n", text);
    CHECK(length > 0 && (size_t)length < sizeof(conf));
    solaris_status_t rc = solaris_config_compile_bytes(conf, (size_t)length, NULL, &image, &diagnostics, &error);
    if (rc != expected) fprintf(stderr, "expected %d, got %d: %s\n", expected, rc, error.message);
    CHECK(rc == expected);
    if (path) {
        solaris_config_diagnostic_t diag = {0};
        CHECK(!image && solaris_diagnostics_get(diagnostics, 0, &diag) == SOLARIS_OK);
        CHECK(diag.status == expected && diag.line == 5u && diag.column > 0u && !strcmp(diag.path, path));
        CHECK(strstr(diag.message, message) && !strstr(diag.message, "integration-key"));
    } else {
        CHECK(image);
    }
    solaris_config_release(image);
    solaris_diagnostics_release(diagnostics);
}

int main(int argc, char **argv)
{
    CHECK(argc == 2);
    check(SS "\n", SOLARIS_OK, NULL, NULL);
    check(SS ", plugin=shadow-tls\n", SOLARIS_ENOTSUP, "Proxy[0].unknown-field", "unknown outbound field");
    if (!strcmp(argv[1], "trimmed")) {
        check(SS PASSWORD SNI ", shadow-tls-version=3\n", SOLARIS_ENOTSUP,
            "Proxy[0].unknown-field", "stream plugin not enabled in this build");
        return 0;
    }
    check(SS PASSWORD SNI "\n", SOLARIS_OK, NULL, NULL);
    check(SS PASSWORD SNI ", shadow-tls-version=3, shadow-tls-strict=true, udp-over-tcp=true, udp-over-tcp-version=2\n",
        SOLARIS_OK, NULL, NULL);
    check(SS SNI "\n", SOLARIS_EINVAL, "Proxy[0].shadow-tls-password", "missing");
    check(SS PASSWORD "\n", SOLARIS_EINVAL, "Proxy[0].shadow-tls-sni", "missing");
    check(SS SNI ", shadow-tls-password=\"\"\n", SOLARIS_EINVAL, "Proxy[0].shadow-tls-password", "bounded text");
    check(SS PASSWORD ", shadow-tls-sni=127.0.0.1\n", SOLARIS_EINVAL, "Proxy[0].shadow-tls-sni", "DNS hostname");
    check(SS PASSWORD ", shadow-tls-sni=*.example.com\n", SOLARIS_EINVAL, "Proxy[0].shadow-tls-sni", "DNS hostname");
    check(SS PASSWORD SNI ", shadow-tls-version=1\n", SOLARIS_ENOTSUP, "Proxy[0].shadow-tls-version", "version 3");
    check(SS PASSWORD SNI ", shadow-tls-version=2\n", SOLARIS_ENOTSUP, "Proxy[0].shadow-tls-version", "version 3");
    check(SS PASSWORD SNI ", shadow-tls-version=bad\n", SOLARIS_EINVAL, "Proxy[0].shadow-tls-version", "decimal");
    check(SS PASSWORD SNI ", shadow-tls-strict=false\n", SOLARIS_ENOTSUP, "Proxy[0].shadow-tls-strict", "strict mode");
    check(SS PASSWORD SNI ", shadow-tls-extra=value\n", SOLARIS_ENOTSUP, "Proxy[0].unknown-field", "unknown");
    return 0;
}
