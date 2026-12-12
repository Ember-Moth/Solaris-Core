#include <solaris/core.h>
#include "solaris_builtin_modules.h"
#include <stdio.h>
#include <string.h>

static unsigned int completed;
static int invalid_event;

static void event_cb(void *context, const solaris_event_t *event)
{
    (void)context;
    completed++;
    if (event->kind != SOLARIS_EVENT_OPERATION || event->operation_id != completed || event->status != SOLARIS_OK) {
        invalid_event = 1;
    }
}

#if !SOLARIS_HAS_PROBE || !SOLARIS_HAS_TLS
static void unexpected_probe(void *context, solaris_status_t status, const solaris_probe_result_t *result,
                             const solaris_error_t *error)
{
    (void)context;
    (void)status;
    (void)result;
    (void)error;
    invalid_event = 1;
}
#endif

#if !SOLARIS_HAS_DNS_SERVICE
static void unexpected_checkpoint(void *context, solaris_status_t status, solaris_fakeip_checkpoint_t *result,
                                  const solaris_error_t *error)
{
    (void)context;
    (void)status;
    (void)error;
    solaris_fakeip_checkpoint_release(result);
    invalid_event = 1;
}
#endif

/* Progress lines locate a hang: ctest prints them when the test times out. */
static int failed;
static const char *current = "start";

static void step(const char *name)
{
    current = name;
    printf("sdk_smoke: %s\n", name);
    fflush(stdout);
}

static void check(int ok, const solaris_error_t *error)
{
    if (!ok && !failed) {
        failed = 1;
        fprintf(stderr, "sdk_smoke: %s failed%s%s\n", current, error ? ": " : "", error ? error->message : "");
    }
}

int main(void)
{
    solaris_engine_t *engine = NULL;
    solaris_error_t error;
    memset(&error, 0, sizeof(error));
    solaris_host_t host = {.on_event = event_cb};
    solaris_engine_info_t snapshot;
    uint64_t id = 0;
    step("version");
    check(strlen(solaris_version_string()) != 0u, NULL);
    step("create");
    check(solaris_engine_create(NULL, &host, &engine, &error) == SOLARIS_OK, &error);
    if (failed) return 1;
    step("snapshot idle");
    check(solaris_engine_get_info(engine, &snapshot, &error) == SOLARIS_OK &&
          snapshot.state == SOLARIS_ENGINE_IDLE && snapshot.io_workers == 1u, &error);
    if (!failed) {
        step("start");
        check(solaris_engine_start(engine, &id, &error) == SOLARIS_OK && id == 1u, &error);
    }
    if (!failed) {
        step("flush after start");
        check(solaris_engine_flush(engine, 5000u, &error) == SOLARIS_OK, &error);
    }
    if (!failed) {
        step("snapshot running");
        check(solaris_engine_get_info(engine, &snapshot, &error) == SOLARIS_OK &&
              snapshot.state == SOLARIS_ENGINE_RUNNING, &error);
    }
    if (!failed) {
        step("stop");
        check(solaris_engine_stop(engine, &id, &error) == SOLARIS_OK && id == 2u, &error);
    }
    if (!failed) {
        step("flush after stop");
        check(solaris_engine_flush(engine, 5000u, &error) == SOLARIS_OK, &error);
    }
    if (!failed) {
        step("snapshot stopped");
        check(solaris_engine_get_info(engine, &snapshot, &error) == SOLARIS_OK &&
              snapshot.state == SOLARIS_ENGINE_STOPPED && snapshot.pending_operations == 0u &&
              completed == 2u && !invalid_event, &error);
    }
#if !SOLARIS_HAS_PROBE || !SOLARIS_HAS_TLS
    step("trimmed probe");
    solaris_probe_options_t probe;
    solaris_probe_options_init(&probe);
    probe.target_id = 1;
    if (SOLARIS_HAS_PROBE) {
        /* Reject HTTPS at submission when TLS is trimmed; never dial HTTP. */
        static const char trust[] = "fixture";
        probe.url = "https://127.0.0.1:1/";
        probe.trust_pem = trust;
        probe.trust_length = sizeof(trust) - 1;
    } else
        probe.url = "http://127.0.0.1:1/";
    check(solaris_engine_probe(engine, &probe, unexpected_probe, NULL, &id, &error) == SOLARIS_ENOTSUP &&
          error.code == SOLARIS_ENOTSUP && id == 0, &error);
#endif
#if !SOLARIS_HAS_GROUP_HEALTH
    step("trimmed check_now");
    check(solaris_engine_check_now(engine, 1, 1, NULL, NULL, &id, &error) == SOLARIS_ENOTSUP &&
          error.code == SOLARIS_ENOTSUP && id == 0, &error);
#endif
#if !SOLARIS_HAS_DNS_SERVICE
    step("trimmed fakeip export");
    check(solaris_engine_export_fakeip_checkpoint(engine, 1, unexpected_checkpoint, NULL, &id, &error) ==
              SOLARIS_ENOTSUP && error.code == SOLARIS_ENOTSUP && id == 0, &error);
#endif
    step("destroy");
    check(solaris_engine_destroy(engine, &error) == SOLARIS_OK, &error);
    step(failed ? "failed" : "done");
    if (failed) fprintf(stderr, "Solaris SDK lifecycle smoke failed\n");
    return failed;
}
