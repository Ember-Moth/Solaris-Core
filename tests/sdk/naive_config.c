#include <solaris/core.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define CHECK(x) do { if (!(x)) { fprintf(stderr, "%s:%d: %s\n", __FILE__, __LINE__, #x); abort(); } } while (0)
#define EDGE "[General]\nconfig-version=1\nmode=direct\n[Proxy]\nedge = naive, proxy.example.com, 443"
#define LOGIN ", username=user, password=\"naive-loopback, test\""

static void check(const char *text, solaris_status_t expected, const char *path, uint32_t udp)
{
    solaris_config_t *image = NULL;
    solaris_diagnostics_t *diagnostics = NULL;
    solaris_error_t error;
    solaris_status_t rc = solaris_config_compile_bytes(text, strlen(text), NULL, &image, &diagnostics, &error);
    if (rc != expected) fprintf(stderr, "expected %d, got %d: %s\n", expected, rc, error.message);
    CHECK(rc == expected);
    if (path != NULL) {
        solaris_config_diagnostic_t diag = {0};
        CHECK(image == NULL && solaris_diagnostics_get(diagnostics, 0, &diag) == SOLARIS_OK);
        CHECK(diag.status == expected && diag.line == 5u && diag.column > 0u && strcmp(diag.path, path) == 0);
        CHECK(strstr(diag.message, "naive-loopback") == NULL);
    } else {
        solaris_config_snapshot_t snapshot = {0};
        CHECK(solaris_config_get_snapshot(image, &snapshot) == SOLARIS_OK);
        int found = 0;
        for (size_t i = 0; i < snapshot.node_count; ++i) {
            solaris_config_node_info_t node = {0};
            CHECK(solaris_config_get_node(image, i, &node) == SOLARIS_OK);
            if (strcmp(node.name, "edge") == 0) {
                CHECK(strcmp(node.type, "naive") == 0 && node.udp_enabled == udp);
                found = 1;
            }
        }
        CHECK(found);
    }
    solaris_config_release(image);
    solaris_diagnostics_release(diagnostics);
}

int main(int argc, char **argv)
{
    if (argc > 1 && strcmp(argv[1], "reality") == 0)
        check(EDGE LOGIN ", tls-server-name=localhost, reality-public-key=hSDwCYkwp1R0i33ctD73Wg2_Og0mOBr066SpjqqbTmo, reality-short-id=0123456789abcdef\n",
            SOLARIS_OK, NULL, 0u);
    check(EDGE "\n", SOLARIS_OK, NULL, 0u);
    check(EDGE LOGIN ", tls-server-name=localhost, udp-relay=true\n", SOLARIS_OK, NULL, 1u);
    check(EDGE ", username=user\n", SOLARIS_EINVAL, "Proxy[0].password", 0u);
    check(EDGE ", password=pass\n", SOLARIS_EINVAL, "Proxy[0].username", 0u);
    check(EDGE ", username=bad:username, password=pass\n", SOLARIS_EINVAL, "Proxy[0].username", 0u);
    check(EDGE ", username=user, password=\"\"\n", SOLARIS_EINVAL, "Proxy[0].password", 0u);
    check(EDGE LOGIN ", tls-server-name=bad/name\n", SOLARIS_EINVAL, "Proxy[0].tls-server-name", 0u);
    check(EDGE LOGIN ", tls=false\n", SOLARIS_ENOTSUP, "Proxy[0].unknown-field", 0u);
    check(EDGE LOGIN ", unknown=true\n", SOLARIS_ENOTSUP, "Proxy[0].unknown-field", 0u);
    check(EDGE LOGIN ", udp-relay=maybe\n", SOLARIS_EINVAL, "Proxy[0].udp-relay", 0u);
    const char prefix[] = EDGE ", username=user, password=";
    char text[sizeof(prefix) + 257u];
    size_t length = sizeof(prefix) - 1u;
    memcpy(text, prefix, length);
    memset(text + length, 'a', 256u);
    text[length + 256u] = '\n'; text[length + 257u] = '\0';
    check(text, SOLARIS_EINVAL, "Proxy[0].password", 0u);
    text[length + 255u] = '\n'; text[length + 256u] = '\0';
    check(text, SOLARIS_OK, NULL, 0u);
    return 0;
}
