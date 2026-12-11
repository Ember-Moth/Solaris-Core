#include <solaris/core.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define CHECK(x) do { if (!(x)) { fprintf(stderr, "%s:%d: %s\n", __FILE__, __LINE__, #x); abort(); } } while (0)
#define PREFIX "[General]\nconfig-version=1\nmode=rule\n[Proxy]\nedge = "
#define VLESS PREFIX "vless, 127.0.0.1, 443, uuid=00112233-4455-6677-8899-aabbccddeeff"
#define ANYTLS PREFIX "anytls, 127.0.0.1, 443, password=integration-password"
#define SOCKS PREFIX "socks5, 127.0.0.1, 443"
#define KEY ", reality-public-key=hSDwCYkwp1R0i33ctD73Wg2_Og0mOBr066SpjqqbTmo"
#define SNI ", tls-server-name=localhost"

static void check(const char *node, const char *params, solaris_status_t expected, const char *path, const char *message)
{
    char text[1024];
    int length = snprintf(text, sizeof(text), "%s%s\n[Rule]\nFINAL,edge\n", node, params);
    CHECK(length > 0 && (size_t)length < sizeof(text));
    solaris_config_t *image = NULL;
    solaris_diagnostics_t *diagnostics = NULL;
    solaris_error_t error;
    solaris_status_t rc = solaris_config_compile_bytes(text, (size_t)length, NULL, &image, &diagnostics, &error);
    if (rc != expected) fprintf(stderr, "expected %d, got %d: %s\n", expected, rc, error.message);
    CHECK(rc == expected);
    if (path) {
        solaris_config_diagnostic_t diag = {0};
        CHECK(!image && solaris_diagnostics_get(diagnostics, 0, &diag) == SOLARIS_OK);
        if (strcmp(diag.path, path)) fprintf(stderr, "expected %s, got %s: %s\n", path, diag.path, diag.message);
        CHECK(diag.status == expected && diag.line == 5u && diag.column > 0u && !strcmp(diag.path, path));
        CHECK(strstr(diag.message, message) && !strstr(diag.message, "integration-password"));
    } else CHECK(image);
    solaris_config_release(image);
    solaris_diagnostics_release(diagnostics);
}

int main(int argc, char **argv)
{
    CHECK(argc == 3);
    if (!strcmp(argv[1], "socks5")) {
        check(SOCKS, "", SOLARIS_OK, NULL, NULL);
        check(SOCKS, KEY, SOLARIS_ENOTSUP, "Proxy[0].unknown-field", "unsupported field");
        return 0;
    }
    int vless = !strcmp(argv[1], "vless");
    const char *node = vless ? VLESS : ANYTLS;
    check(node, "", SOLARIS_OK, NULL, NULL);
    if (!strcmp(argv[2], "trimmed")) {
        check(node, SNI KEY, SOLARIS_ENOTSUP, "Proxy[0].unknown-field", "unsupported field");
        return 0;
    }
    check(node, SNI KEY, SOLARIS_OK, NULL, NULL);
    check(node, KEY SNI ", reality-short-id=\"\", reality-key-share=hybrid", SOLARIS_OK, NULL, NULL);
    check(node, KEY SNI ", reality-short-id=0123456789aBCdEf, reality-key-share=hybrid+x25519", SOLARIS_OK, NULL, NULL);
    check(node, KEY SNI ", reality-short-id=abcd, reality-key-share=x25519", SOLARIS_OK, NULL, NULL);
    if (vless) {
        check(node, KEY SNI ", flow=xtls-rprx-vision", SOLARIS_OK, NULL, NULL);
        check(node, KEY SNI ", tls=false", SOLARIS_EINVAL, "Proxy[0].tls", "tls=false");
    }
    check(node, KEY, SOLARIS_EINVAL, "Proxy[0].tls-server-name", "DNS server name");
    check(node, KEY ", tls-server-name=127.0.0.1", SOLARIS_EINVAL, "Proxy[0].tls-server-name", "DNS server name");
    check(node, KEY ", tls-server-name=*.example.com", SOLARIS_EINVAL, "Proxy[0].tls-server-name", "DNS server name");
    check(node, SNI ", reality-short-id=0a", SOLARIS_EINVAL, "Proxy[0].reality-public-key", "required");
    check(node, SNI ", reality-public-key=abcd", SOLARIS_EINVAL, "Proxy[0].reality-public-key", "base64url");
    check(node, SNI ", reality-public-key=\"hSDwCYkwp1R0i33ctD73Wg2_Og0mOBr066SpjqqbTmo=\"",
        SOLARIS_EINVAL, "Proxy[0].reality-public-key", "bounded text");
    check(node, SNI ", reality-public-key=hSDwCYkwp1R0i33ctD73Wg2/Og0mOBr066SpjqqbTmo",
        SOLARIS_EINVAL, "Proxy[0].reality-public-key", "base64url");
    check(node, SNI ", reality-public-key=hSDwCYkwp1R0i33ctD73Wg2_Og0mOBr066SpjqqbTmp",
        SOLARIS_EINVAL, "Proxy[0].reality-public-key", "base64url");
    check(node, SNI ", reality-public-key=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
        SOLARIS_EINVAL, "Proxy[0].reality-public-key", "X25519");
    check(node, SNI KEY ", reality-short-id=abc", SOLARIS_EINVAL, "Proxy[0].reality-short-id", "hexadecimal");
    check(node, SNI KEY ", reality-short-id=ag", SOLARIS_EINVAL, "Proxy[0].reality-short-id", "hexadecimal");
    check(node, SNI KEY ", reality-short-id=0123456789abcdef00", SOLARIS_EINVAL, "Proxy[0].reality-short-id", "bounded text");
    check(node, SNI KEY ", reality-key-share=unknown", SOLARIS_EINVAL, "Proxy[0].reality-key-share", "hybrid");
    check(node, SNI KEY KEY, SOLARIS_EINVAL, "Proxy", "duplicate");
    check(node, SNI KEY ", reality-extra=1", SOLARIS_ENOTSUP, "Proxy[0].unknown-field", "unsupported field");
    return 0;
}
