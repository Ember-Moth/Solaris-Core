#include "solaris_builtin_modules.h"
#include <solaris/core.h>
#include <stdio.h>
#include <string.h>

static int module_capabilities(void) {
    static const struct {
        const char *type, *fields;
        int enabled;
    } cases[] = {{"direct", "", SOLARIS_HAS_DIRECT},
                 {"reject", "", SOLARIS_HAS_BLOCK},
                 {"socks5", ", 127.0.0.1, 1080, udp-relay=true", SOLARIS_HAS_SOCKS5},
                 {"ss",
                  ", 127.0.0.1, 1080, encrypt-method=aes-128-gcm, "
                  "password=fixture",
                  SOLARIS_HAS_SHADOWSOCKS},
                 {"vless",
                  ", 127.0.0.1, 1080, uuid="
                  "00112233-4455-6677-8899-aabbccddeeff",
                  SOLARIS_HAS_VLESS},
                 {"anytls", ", 127.0.0.1, 1080, password=fixture", SOLARIS_HAS_ANYTLS}};
    for (size_t i = 0; i < sizeof(cases) / sizeof(*cases); ++i) {
        char input[512];
        int length =
            snprintf(input, sizeof(input), "[General]\nconfig-version=1\nmode=direct\n[Proxy]\ncapability = %s%s\n",
                     cases[i].type, cases[i].fields);
        if (length < 0 || (size_t)length >= sizeof(input))
            return 1;
        solaris_config_t *image = NULL;
        solaris_diagnostics_t *diagnostics = NULL;
        solaris_error_t error;
        solaris_status_t status =
            solaris_config_compile_bytes(input, (size_t)length, NULL, &image, &diagnostics, &error);
        int supported = SOLARIS_HAS_DIRECT && SOLARIS_HAS_BLOCK && cases[i].enabled;
        int failed = status != (supported ? SOLARIS_OK : SOLARIS_ENOTSUP) || error.code != status ||
                     (image != NULL) != supported || (!supported && !solaris_diagnostics_count(diagnostics));
        solaris_config_release(image);
        solaris_diagnostics_release(diagnostics);
        if (failed) {
            fprintf(stderr, "Public Conf capability rejection failed for %s: %d\n", cases[i].type, status);
            return 1;
        }
    }
    return 0;
}

static int rule_capabilities(void) {
    static const struct {
        const char *line;
        int enabled;
    } cases[] = {
        {"DOMAIN,example.com,DIRECT", SOLARIS_HAS_RULE_DOMAIN},
        {"DOMAIN-SUFFIX,example.com,DIRECT", SOLARIS_HAS_RULE_DOMAIN},
        {"DOMAIN-KEYWORD,example,DIRECT", SOLARIS_HAS_RULE_DOMAIN},
        {"IP-CIDR,10.0.0.0/8,DIRECT,no-resolve", SOLARIS_HAS_RULE_CIDR},
        {"IP-CIDR6,2001:db8::/32,DIRECT", SOLARIS_HAS_RULE_CIDR},
        {"SRC-IP-CIDR,127.0.0.0/8,DIRECT", SOLARIS_HAS_RULE_CIDR},
        {"SRC-PORT,1000-2000,DIRECT", SOLARIS_HAS_RULE_PORT},
        {"DST-PORT,443,DIRECT", SOLARIS_HAS_RULE_PORT},
        {"NETWORK,tcp,DIRECT", SOLARIS_HAS_RULE_NETWORK},
        {"RULE-SET,rs,DIRECT", SOLARIS_HAS_RULE_SET},
    };
    const char *rs_body = "# empty\n";
    solaris_config_resource_t res = {.name = "rs", .data = rs_body, .length = strlen(rs_body)};
    solaris_config_options_t opts;
    solaris_config_options_init(&opts);
    opts.resources = &res;
    opts.resource_count = 1u;
    /* FINAL-only rule mode config must always compile when DIRECT and REJECT exist,
     * even if every rule module is trimmed out of this build. */
    {
        const char *final_only = "[General]\nconfig-version=1\nmode=rule\n[Rule]\nFINAL,DIRECT\n";
        solaris_config_t *image = NULL;
        solaris_diagnostics_t *diag = NULL;
        solaris_error_t error;
        solaris_status_t st = solaris_config_compile_bytes(final_only, strlen(final_only), &opts, &image, &diag, &error);
        int avail = SOLARIS_HAS_DIRECT && SOLARIS_HAS_BLOCK;
        solaris_config_snapshot_t snap = {0};
        int bad = st != (avail ? SOLARIS_OK : SOLARIS_ENOTSUP) || (image != NULL) != avail ||
                  (avail && (solaris_config_get_snapshot(image, &snap) != SOLARIS_OK || snap.rule_count != 1u));
        solaris_config_release(image);
        solaris_diagnostics_release(diag);
        if (bad) {
            fprintf(stderr, "FINAL-only rule config failed: %d\n", st);
            return 1;
        }
    }
    for (size_t i = 0; i < sizeof(cases) / sizeof(*cases); ++i) {
        char input[512];
        int length = snprintf(input, sizeof(input), "[General]\nconfig-version=1\nmode=rule\n[Rule]\n%s\nFINAL,DIRECT\n",
                              cases[i].line);
        if (length < 0 || (size_t)length >= sizeof(input))
            return 1;
        solaris_config_t *image = NULL;
        solaris_diagnostics_t *diag = NULL;
        solaris_error_t error;
        solaris_status_t st = solaris_config_compile_bytes(input, (size_t)length, &opts, &image, &diag, &error);
        int supported = SOLARIS_HAS_DIRECT && SOLARIS_HAS_BLOCK && cases[i].enabled;
        int bad = st != (supported ? SOLARIS_OK : SOLARIS_ENOTSUP) || error.code != st ||
                  (image != NULL) != supported || (!supported && !solaris_diagnostics_count(diag));
        solaris_config_release(image);
        solaris_diagnostics_release(diag);
        if (bad) {
            fprintf(stderr, "Public Conf rule capability rejection failed for %s: %d\n", cases[i].line, st);
            return 1;
        }
    }
    return 0;
}

int main(void) {
    if (module_capabilities() || rule_capabilities())
        return 1;
    solaris_config_t *config = NULL;
    solaris_diagnostics_t *diagnostics = NULL;
    solaris_error_t error;
    solaris_status_t status = solaris_config_compile_bytes("[General]\nconfig-version=1\nmode=direct\n",
                                                           sizeof("[General]\nconfig-version=1\nmode=direct\n") - 1,
                                                           NULL, &config, &diagnostics, &error);
    int available = SOLARIS_HAS_DIRECT && SOLARIS_HAS_BLOCK;
    int failed = status != (available ? SOLARIS_OK : SOLARIS_ENOTSUP) || error.code != status;
    if (available) {
        solaris_config_snapshot_t snapshot = {0};
        solaris_config_node_info_t node;
        failed |= !config || solaris_config_get_snapshot(config, &snapshot) != SOLARIS_OK;
        if (!failed)
            failed |= snapshot.node_count != 2 || snapshot.listener_count != 0;
        solaris_config_retain(config);
        solaris_config_release(config);
        failed |= solaris_config_get_node(config, 0, &node) != SOLARIS_OK;
        if (!failed)
            failed |= strcmp(node.name, "DIRECT") != 0 || node.id == 0;
    } else
        failed |= config != NULL || solaris_diagnostics_count(diagnostics) == 0;
    solaris_config_release(config);
    solaris_diagnostics_release(diagnostics);
    if (failed)
        fprintf(stderr, "Public Conf compiler/default-module capability contract failed\n");
    return failed;
}
