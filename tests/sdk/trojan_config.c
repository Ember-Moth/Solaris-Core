#include <solaris/core.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define CHECK(x) do { if (!(x)) { fprintf(stderr, "%s:%d: %s\n", __FILE__, __LINE__, #x); abort(); } } while (0)
#define CONF "[General]\nconfig-version=1\nmode=rule\n[Proxy]\n"
#define EDGE CONF "edge = trojan, 127.0.0.1, 443"
#define PASSWORD ", password=trojan-loopback-test"

static void check(const char *text, solaris_status_t expected, const char *path, uint32_t udp)
{
    solaris_config_t *image = NULL;
    solaris_diagnostics_t *diagnostics = NULL;
    solaris_error_t error;
    char conf[2048];
    int length = snprintf(conf, sizeof(conf), "%s[Rule]\nFINAL,edge\n", text);
    CHECK(length > 0 && (size_t)length < sizeof(conf));
    solaris_status_t rc = solaris_config_compile_bytes(conf, (size_t)length, NULL, &image, &diagnostics, &error);
    if (rc != expected) fprintf(stderr, "expected %d, got %d: %s\n", expected, rc, error.message);
    CHECK(rc == expected);
    if (path != NULL) {
        solaris_config_diagnostic_t diag = {0};
        CHECK(image == NULL && solaris_diagnostics_get(diagnostics, 0, &diag) == SOLARIS_OK);
        CHECK(diag.status == expected && diag.line == 5u && diag.column > 0u && strcmp(diag.path, path) == 0);
        CHECK(strstr(diag.message, "trojan-loopback-test") == NULL);
    } else {
        solaris_config_snapshot_t snapshot = {0};
        CHECK(solaris_config_get_snapshot(image, &snapshot) == SOLARIS_OK);
        int found = 0;
        for (size_t i = 0; i < snapshot.node_count; ++i) {
            solaris_config_node_info_t node = {0};
            CHECK(solaris_config_get_node(image, i, &node) == SOLARIS_OK);
            if (strcmp(node.name, "edge") == 0) {
                CHECK(strcmp(node.type, "trojan") == 0 && node.udp_enabled == udp);
                found = 1;
            }
        }
        CHECK(found);
    }
    solaris_config_release(image);
    solaris_diagnostics_release(diagnostics);
}

int main(void)
{
    check(EDGE PASSWORD "\n", SOLARIS_OK, NULL, 0u);
    check(EDGE PASSWORD ", tls-server-name=localhost, udp-relay=true, network=tcp\n", SOLARIS_OK, NULL, 1u);
    check(CONF "edge = trojan, proxy.example.com, 443, password=\"comma, and spaces\", udp-relay=false\n", SOLARIS_OK, NULL, 0u);
    check(EDGE "\n", SOLARIS_EINVAL, "Proxy[0].password", 0u);
    check(EDGE ", password=\"\"\n", SOLARIS_EINVAL, "Proxy[0].password", 0u);
    check(EDGE PASSWORD ", tls-server-name=bad/name\n", SOLARIS_EINVAL, "Proxy[0].tls-server-name", 0u);
    check(EDGE PASSWORD ", tls=false\n", SOLARIS_ENOTSUP, "Proxy[0].unknown-field", 0u);
    check(EDGE PASSWORD ", unknown=true\n", SOLARIS_ENOTSUP, "Proxy[0].unknown-field", 0u);
    check(EDGE PASSWORD ", udp-relay=maybe\n", SOLARIS_EINVAL, "Proxy[0].udp-relay", 0u);
    char text[sizeof(EDGE ", password=") + 1025u + 1u];
    const size_t prefix = sizeof(EDGE ", password=") - 1u;
    memcpy(text, EDGE ", password=", prefix);
    memset(text + prefix, 'a', 1025u);
    text[prefix + 1025u] = '\n'; text[prefix + 1026u] = '\0';
    check(text, SOLARIS_EINVAL, "Proxy[0].password", 0u);
    text[prefix + 1024u] = '\n'; text[prefix + 1025u] = '\0';
    check(text, SOLARIS_OK, NULL, 0u);
    return 0;
}
