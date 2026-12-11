#include "contracts/io/plugin.h"
#include "support/runtime/event.h"
#include "support/runtime/files.h"
#include "transport/tls/security.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define CHECK(x) do { if (!(x)) { fprintf(stderr, "%s:%d: %s\n", __FILE__, __LINE__, #x); abort(); } } while (0)
#define IDENTITY "capture.example"

typedef struct capture {
    solaris_test_event_t done;
    solaris_address_t peer;
    solaris_tls_context_t *trust;
    const char *mode;
} capture_t;

static void opened(void *context, solaris_stream_t *stream, solaris_status_t status)
{ (void)context; (void)stream; CHECK(status != SOLARIS_OK); }
static void data(void *context, solaris_stream_t *stream, const solaris_buffer_t *buffer)
{ (void)context; (void)stream; (void)buffer; CHECK(0); }
static void closed(void *context, solaris_stream_t *stream, solaris_status_t status)
{ (void)stream; (void)status; solaris_test_event_signal(&((capture_t *)context)->done); }
static const solaris_stream_callbacks_t callbacks = {opened, data, NULL, NULL, closed};

static solaris_config_view_t field_value(const char *text)
{
    const solaris_config_view_t value = {.kind = SOLARIS_CONFIG_STRING, .value.string = {text, strlen(text)}};
    return value;
}

static void start(void *context, solaris_status_t status)
{
    capture_t *capture = context;
    CHECK(status == SOLARIS_OK);
    solaris_executor_t *owner = solaris_executor_current();
    solaris_budget_t *budget = solaris_executor_budget(owner);
    solaris_dialer_options_t dialer;
    solaris_dialer_options_init(&dialer);
    dialer.open_timeout_ms = 3000u;
    solaris_stream_t *stream = NULL;
    if (!strcmp(capture->mode, "shadow")) {
        const solaris_stream_plugin_module_t *plugin = solaris_stream_plugin_find("shadow-tls-password");
        const solaris_config_field_t fields[] = {
            {.name = "shadow-tls-password", .value = field_value("capture-test-key")},
            {.name = "shadow-tls-sni", .value = field_value(IDENTITY)}};
        const solaris_config_view_t config = {.kind = SOLARIS_CONFIG_MAP, .value.map = {fields, 2u}};
        void *compiled = NULL;
        CHECK(plugin && plugin->compile(&config, NULL, budget, &compiled) == SOLARIS_OK);
        CHECK(plugin->open(compiled, capture->trust, NULL, owner, &dialer, &capture->peer,
            &callbacks, capture, &stream) == SOLARIS_OK);
        plugin->free_config(compiled);
    } else if (!strcmp(capture->mode, "http1")) {
        CHECK(solaris_tls_open(owner, capture->trust, IDENTITY, SOLARIS_TLS_1_2, NULL, &dialer,
            &capture->peer, &callbacks, capture, &stream) == SOLARIS_OK);
    } else {
        static const uint8_t dot[] = {3u, 'd', 'o', 't'}, doh[] = {2u, 'h', '2'};
        solaris_tls_open_options_t tls = {0};
        solaris_buffer_t *auth = NULL;
        if (!strncmp(capture->mode, "reality-", 8u)) {
            const solaris_tls_security_module_t *security = solaris_tls_security_find("reality-public-key");
            /* RFC 7748 section 6.1 example public key, not a deployed key. */
            const solaris_config_field_t fields[] = {
                {.name = "reality-public-key", .value = field_value("hSDwCYkwp1R0i33ctD73Wg2_Og0mOBr066SpjqqbTmo")},
                {.name = "reality-key-share", .value = field_value(capture->mode + 8u)}};
            size_t count = !strcmp(capture->mode, "reality-hybrid+x25519") ? 1u : 2u;
            const solaris_config_view_t config = {.kind = SOLARIS_CONFIG_MAP, .value.map = {fields, count}};
            CHECK(security && security->compile(&config, NULL, budget, &auth) == SOLARIS_OK);
            tls.auth = &security->auth; tls.auth_config = auth;
        } else if (!strcmp(capture->mode, "dot")) {
            tls.alpn = dot; tls.alpn_length = sizeof(dot);
        } else if (!strcmp(capture->mode, "doh")) {
            tls.alpn = doh; tls.alpn_length = sizeof(doh); tls.require_alpn = 1;
            tls.cipher_profile = SOLARIS_TLS_CIPHERS_HTTP2;
        } else CHECK(!strcmp(capture->mode, "chrome"));
        CHECK(solaris_tls_open_ex(owner, auth ? NULL : capture->trust, IDENTITY, SOLARIS_TLS_1_2, &tls,
            NULL, &dialer, &capture->peer, &callbacks, capture, &stream) == SOLARIS_OK);
        solaris_buffer_release(auth);
    }
    CHECK(stream);
}

int main(int argc, char **argv)
{
    CHECK(argc == 4);
    unsigned long port = strtoul(argv[2], NULL, 10);
    CHECK(port > 0ul && port <= (unsigned long)UINT16_MAX);
    FILE *file = solaris_test_fopen(argv[3], "rb"); CHECK(file);
    char pem[8192]; size_t length = fread(pem, 1u, sizeof(pem), file);
    CHECK(length > 0u && length < sizeof(pem)); fclose(file);
    capture_t capture = {.mode = argv[1]};
    CHECK(solaris_address_parse("127.0.0.1", (uint16_t)port, &capture.peer) == SOLARIS_OK);
    CHECK(solaris_test_event_init(&capture.done, 0u) == 0);
    solaris_budget_t *budget = NULL;
    CHECK(solaris_budget_create(1024u * 1024u, NULL, &budget) == SOLARIS_OK);
    CHECK(solaris_tls_context_create(budget, pem, length, &capture.trust) == SOLARIS_OK);
    solaris_executor_t *owner = NULL;
    const solaris_executor_options_t options = {.id = 2u, .queue_capacity = 16u, .resource_limit = 32u, .budget = budget};
    CHECK(solaris_executor_create(&options, &owner) == SOLARIS_OK);
    CHECK(solaris_executor_activate(owner, 1u) == SOLARIS_OK);
    CHECK(solaris_executor_post(owner, start, &capture) == SOLARIS_OK);
    solaris_test_event_wait(&capture.done);
    CHECK(solaris_executor_quiesce(owner) == SOLARIS_OK);
    CHECK(solaris_executor_destroy(owner) == SOLARIS_OK);
    solaris_tls_context_release(capture.trust);
    CHECK(solaris_budget_used(budget) == 0u); solaris_budget_release(budget);
    solaris_test_event_destroy(&capture.done);
    return 0;
}
