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
                 {"anytls", ", 127.0.0.1, 1080, password=fixture", SOLARIS_HAS_ANYTLS},
                 {"trojan", ", 127.0.0.1, 1080, password=fixture", SOLARIS_HAS_TROJAN}};
    for (size_t i = 0; i < sizeof(cases) / sizeof(*cases); ++i) {
        char input[512];
        int length =
            snprintf(input, sizeof(input), "[General]\nconfig-version=1\n[Proxy]\ncapability = %s%s\n"
                     "[Rule]\nFINAL,capability\n",
                     cases[i].type, cases[i].fields);
        if (length < 0 || (size_t)length >= sizeof(input))
            return 1;
        solaris_config_t *image = NULL;
        solaris_diagnostics_t *diagnostics = NULL;
        solaris_error_t error;
        solaris_status_t status =
            solaris_config_compile_bytes(input, (size_t)length, NULL, &image, &diagnostics, &error);
        int supported = cases[i].enabled;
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
        {"DOMAIN,example.com,%s", SOLARIS_HAS_RULE_DOMAIN},
        {"DOMAIN-SUFFIX,example.com,%s", SOLARIS_HAS_RULE_DOMAIN},
        {"DOMAIN-KEYWORD,example,%s", SOLARIS_HAS_RULE_DOMAIN},
        {"IP-CIDR,10.0.0.0/8,%s,no-resolve", SOLARIS_HAS_RULE_CIDR},
        {"IP-CIDR6,2001:db8::/32,%s", SOLARIS_HAS_RULE_CIDR},
        {"SRC-IP-CIDR,127.0.0.0/8,%s", SOLARIS_HAS_RULE_CIDR},
        {"SRC-PORT,1000-2000,%s", SOLARIS_HAS_RULE_PORT},
        {"DST-PORT,443,%s", SOLARIS_HAS_RULE_PORT},
        {"NETWORK,tcp,%s", SOLARIS_HAS_RULE_NETWORK},
        {"RULE-SET,rs,%s", SOLARIS_HAS_RULE_SET},
    };
    const char *rs_body = "# empty\n";
    solaris_config_resource_t res = {.name = "rs", .data = rs_body, .length = strlen(rs_body)};
    solaris_config_options_t opts;
    solaris_config_options_init(&opts);
    opts.resources = &res;
    opts.resource_count = 1u;
    const char *target = SOLARIS_HAS_DIRECT ? "DIRECT" : SOLARIS_HAS_BLOCK ? "REJECT" : NULL;
    if (!target)
        return 0;
    for (size_t i = 0; i < sizeof(cases) / sizeof(*cases); ++i) {
        char input[512], line[128];
        int line_length = snprintf(line, sizeof(line), cases[i].line, target);
        if (line_length < 0 || (size_t)line_length >= sizeof(line))
            return 1;
        int length = snprintf(input, sizeof(input), "[General]\nconfig-version=1\n[Rule]\n%s\nFINAL,%s\n", line, target);
        if (length < 0 || (size_t)length >= sizeof(input))
            return 1;
        solaris_config_t *image = NULL;
        solaris_diagnostics_t *diag = NULL;
        solaris_error_t error;
        solaris_status_t st = solaris_config_compile_bytes(input, (size_t)length, &opts, &image, &diag, &error);
        int supported = cases[i].enabled;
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

#define GENERAL "[General]\nconfig-version=1\n"
#define RULES "[Rule]\n"

static int builtin_references(void) {
    static const struct {
        const char *text, *path, *name;
        solaris_status_t expected;
        uint32_t line;
        size_t rules;
    } cases[] = {
        {GENERAL RULES "FINAL,DIRECT\n", "Rule[0].target", "DIRECT",
         SOLARIS_HAS_DIRECT ? SOLARIS_OK : SOLARIS_ENOTSUP, 4, 1},
        {GENERAL RULES "FINAL,REJECT\n", "Rule[0].target", "REJECT",
         SOLARIS_HAS_BLOCK ? SOLARIS_OK : SOLARIS_ENOTSUP, 4, 1},
        {GENERAL "mode=direct\n", "General.mode", "DIRECT", SOLARIS_HAS_DIRECT ? SOLARIS_OK : SOLARIS_ENOTSUP, 3, 0},
#if SOLARIS_HAS_BLOCK && !SOLARIS_HAS_DIRECT
#if SOLARIS_HAS_GROUP_SELECT
        {GENERAL "[Proxy Group]\nChoice=select,DIRECT\n" RULES "FINAL,Choice\n",
         "Proxy Group[0].members[0]", "DIRECT", SOLARIS_ENOTSUP, 4, 0},
        {GENERAL "mode=global\n", "General.mode", "GLOBAL", SOLARIS_OK, 3, 0},
#endif
#if SOLARIS_HAS_RULE_DOMAIN
        {GENERAL RULES "DOMAIN,example.com,DIRECT\nFINAL,REJECT\n",
         "Rule[0].target", "DIRECT", SOLARIS_ENOTSUP, 4, 0},
#endif
#if SOLARIS_HAS_DNS_UDP
        {GENERAL RULES "FINAL,REJECT\n[DNS]\nenabled=true\nupstream=127.0.0.1:53?egress=DIRECT\n",
         "DNS.upstream[0]", "DIRECT", SOLARIS_ENOTSUP, 7, 0},
        {GENERAL RULES "FINAL,REJECT\n[DNS]\nenabled=true\nupstream=127.0.0.1:53\n",
         "DNS.upstream[0]", "DIRECT", SOLARIS_OK, 7, 1},
#endif
#endif
#if SOLARIS_HAS_DIRECT && !SOLARIS_HAS_BLOCK && SOLARIS_HAS_GROUP_SELECT
        {GENERAL "[Proxy Group]\nChoice=select,REJECT\n" RULES "FINAL,Choice\n",
         "Proxy Group[0].members[0]", "REJECT", SOLARIS_ENOTSUP, 4, 0},
#endif
    };
    for (size_t i = 0; i < sizeof(cases) / sizeof(*cases); ++i) {
        solaris_config_t *image = NULL;
        solaris_diagnostics_t *diag = NULL;
        solaris_status_t rc = solaris_config_compile_bytes(cases[i].text, strlen(cases[i].text), NULL, &image, &diag, NULL);
        int ok = rc == cases[i].expected;
        if (rc == SOLARIS_OK) {
            solaris_config_snapshot_t snap = {0};
            ok &= solaris_config_get_snapshot(image, &snap) == SOLARIS_OK &&
                  snap.node_count == (size_t)SOLARIS_HAS_DIRECT + (size_t)SOLARIS_HAS_BLOCK &&
                  snap.rule_count == cases[i].rules;
        } else {
            solaris_config_diagnostic_t item = {0};
            ok &= !image && solaris_diagnostics_get(diag, 0, &item) == SOLARIS_OK &&
                  item.status == rc && item.line == cases[i].line && item.column > 0 &&
                  !strcmp(item.path, cases[i].path) && strstr(item.message, cases[i].name);
        }
        solaris_config_release(image);
        solaris_diagnostics_release(diag);
        if (!ok) {
            fprintf(stderr, "Public Conf builtin reference failed at %s: %d\n", cases[i].path, rc);
            return 1;
        }
    }
    return 0;
}

static int dns_trimmed(void) {
    if (SOLARIS_HAS_DNS_SERVICE || !SOLARIS_HAS_DIRECT)
        return 0;
    static const struct {
        const char *text, *path;
    } cases[] = {
        {"[DNS]\nenabled=false\n", "DNS"},
        {"[DNS Policy]\nDOMAIN,a.test,127.0.0.1\n", "DNS Policy"},
        {"[Host]\na.test=127.0.0.1\n", "Host"},
        {"[Listener]\nd=dns,127.0.0.1,5353\n", "Listener[0]"},
#if SOLARIS_HAS_TUN_LWIP
        {"[Listener]\nt=tun,inet4=192.168.200.1/30,dns-hijack=192.168.200.2:53\n", "Listener[0].dns-hijack"},
#endif
    };
    for (size_t i = 0; i < sizeof(cases) / sizeof(*cases); ++i) {
        char input[256];
        int length = snprintf(input, sizeof(input), GENERAL "mode=direct\n%s", cases[i].text);
        if (length < 0 || (size_t)length >= sizeof(input))
            return 1;
        solaris_config_t *image = NULL;
        solaris_diagnostics_t *diag = NULL;
        solaris_config_diagnostic_t item = {0};
        solaris_status_t rc = solaris_config_compile_bytes(input, (size_t)length, NULL, &image, &diag, NULL);
        int ok = rc == SOLARIS_ENOTSUP && !image && solaris_diagnostics_get(diag, 0, &item) == SOLARIS_OK &&
                 item.status == rc && item.line > 0 && !strcmp(item.path, cases[i].path);
        solaris_config_release(image);
        solaris_diagnostics_release(diag);
        if (!ok) {
            fprintf(stderr, "DNS-disabled Conf contract failed at %s: %d (%s)\n", cases[i].path, rc, item.message);
            return 1;
        }
    }
#if SOLARIS_HAS_TUN_LWIP
    static const char plain_tun[] = GENERAL "mode=direct\n[Listener]\nt=tun,inet4=192.168.200.1/30\n";
    solaris_config_t *image = NULL;
    solaris_status_t rc = solaris_config_compile_bytes(plain_tun, sizeof(plain_tun) - 1, NULL, &image, NULL, NULL);
    solaris_config_release(image);
    if (rc != SOLARIS_OK) {
        fprintf(stderr, "DNS-disabled Conf rejected plain TUN: %d\n", rc);
        return 1;
    }
#endif
    return 0;
}

int main(void) {
    if (module_capabilities() || rule_capabilities() || builtin_references() || dns_trimmed())
        return 1;
    solaris_config_t *config = NULL;
    solaris_diagnostics_t *diagnostics = NULL;
    solaris_error_t error;
    solaris_status_t status = solaris_config_compile_bytes("[General]\nconfig-version=1\nmode=direct\n",
                                                           sizeof("[General]\nconfig-version=1\nmode=direct\n") - 1,
                                                           NULL, &config, &diagnostics, &error);
    int available = SOLARIS_HAS_DIRECT;
    int failed = status != (available ? SOLARIS_OK : SOLARIS_ENOTSUP) || error.code != status;
    if (available) {
        solaris_config_snapshot_t snapshot = {0};
        solaris_config_node_info_t node;
        failed |= !config || solaris_config_get_snapshot(config, &snapshot) != SOLARIS_OK;
        if (!failed)
            failed |= snapshot.node_count != 1u + (size_t)SOLARIS_HAS_BLOCK || snapshot.listener_count != 0;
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
