#include <solaris/config.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define CHECK(x) do { if (!(x)) { fprintf(stderr, "%s:%d: %s\n", __FILE__, __LINE__, #x); abort(); } } while (0)

static void compile(const char *listeners, solaris_status_t expected, const char *diagnostic)
{
    char text[512];
    int size = snprintf(text, sizeof(text), "[General]\nconfig-version=1\nmode=direct\n[Listener]\n%s", listeners);
    CHECK(size > 0 && (size_t)size < sizeof(text));
    solaris_config_t *config = NULL;
    solaris_diagnostics_t *diagnostics = NULL;
    CHECK(solaris_config_compile_bytes(text, (size_t)size, NULL, &config, &diagnostics, NULL) == expected);
    if (expected == SOLARIS_OK) {
        solaris_config_listener_info_t info;
        CHECK(solaris_config_get_listener(config, 0, &info) == SOLARIS_OK);
        CHECK(strcmp(info.type, "tproxy") == 0 && strcmp(info.address, "0.0.0.0") == 0 && info.port == 7893);
        CHECK(!info.udp_enabled && !info.authentication_required);
        CHECK(solaris_config_get_listener(config, 1, &info) == SOLARIS_OK);
        CHECK(strcmp(info.type, "tproxy") == 0 && strcmp(info.address, "::") == 0 && info.port == 7893);
        CHECK(info.udp_enabled && !info.authentication_required);
        solaris_config_release(config);
    } else {
        CHECK(!config);
        int found = 0;
        size_t count = solaris_diagnostics_count(diagnostics);
        for (size_t i = 0; i < count; ++i) {
            solaris_config_diagnostic_t item;
            CHECK(solaris_diagnostics_get(diagnostics, i, &item) == SOLARIS_OK);
            if (item.status == expected && strstr(item.message, diagnostic)) found = 1;
        }
        CHECK(found);
    }
    solaris_diagnostics_release(diagnostics);
}

int main(void)
{
    const char *config = "Tp4 = tproxy, 0.0.0.0, 7893\nTp6 = tproxy, ::, 7893, udp-relay=true\n";
#if defined(SOLARIS_TEST_TPROXY_DISABLED)
    compile(config, SOLARIS_ENOTSUP, "unknown or disabled in this build");
#elif !defined(__linux__) || defined(__ANDROID__)
    compile(config, SOLARIS_ENOTSUP, "TPROXY is not supported on this platform");
#else
    compile(config, SOLARIS_OK, NULL);
    compile("Tp = tproxy, localhost, 7893\n", SOLARIS_EINVAL, "numeric");
    compile("Tp = tproxy, ::, 7893, udp-relay=on\n", SOLARIS_EINVAL, "true or false");
    compile("Tp = tproxy, ::, 7893, authentication=foo\n", SOLARIS_ENOTSUP, "unknown");
#ifdef SOLARIS_TEST_TPROXY_SNIFF
    compile("Tp4 = tproxy, 0.0.0.0, 7893, sniff=true\n"
            "Tp6 = tproxy, ::, 7893, udp-relay=true, sniff=true, sniff-override-destination=true\n", SOLARIS_OK, NULL);
    compile("Tp = tproxy, ::, 7893, sniff=on\n", SOLARIS_EINVAL, "true or false");
#endif
#endif
    puts("TPROXY Solaris Conf contract passed");
    return 0;
}
