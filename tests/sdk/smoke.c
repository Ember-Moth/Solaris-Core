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
    if (event->operation_id != completed || event->status != SOLARIS_OK) {
        invalid_event = 1;
    }
}

#if !SOLARIS_HAS_PROBE || !SOLARIS_HAS_TLS
static void unexpected_probe(void *context, const solaris_probe_result_t *result)
{
    (void)context;
    (void)result;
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

int main(void)
{
    solaris_engine_t *engine = NULL;
    solaris_error_t error;
    solaris_host_t host = {.on_event = event_cb};
    solaris_engine_snapshot_t snapshot;
    uint64_t id;
    if (strlen(solaris_version_string()) == 0u ||
        solaris_engine_create(NULL, &host, &engine, &error) != SOLARIS_OK) return 1;
    int failed =
        solaris_engine_get_snapshot(engine, &snapshot, &error) != SOLARIS_OK ||
        snapshot.state != SOLARIS_ENGINE_IDLE || snapshot.io_workers != 1u ||
        solaris_engine_start(engine, &id, &error) != SOLARIS_OK || id != 1u ||
        solaris_engine_flush(engine, 5000u, &error) != SOLARIS_OK ||
        solaris_engine_get_snapshot(engine, &snapshot, &error) != SOLARIS_OK ||
        snapshot.state != SOLARIS_ENGINE_RUNNING ||
        solaris_engine_stop(engine, &id, &error) != SOLARIS_OK || id != 2u ||
        solaris_engine_flush(engine, 5000u, &error) != SOLARIS_OK ||
        solaris_engine_get_snapshot(engine, &snapshot, &error) != SOLARIS_OK ||
        snapshot.state != SOLARIS_ENGINE_STOPPED || snapshot.pending_operations != 0u ||
        completed != 2u || invalid_event;
#if !SOLARIS_HAS_PROBE || !SOLARIS_HAS_TLS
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
    failed |= solaris_engine_probe(engine, &probe, unexpected_probe, NULL, &id, &error) != SOLARIS_ENOTSUP ||
              error.code != SOLARIS_ENOTSUP || id != 0;
#endif
#if !SOLARIS_HAS_GROUP_HEALTH
    failed |= solaris_engine_check_now(engine, 1, 1, NULL, NULL, &id, &error) != SOLARIS_ENOTSUP ||
              error.code != SOLARIS_ENOTSUP || id != 0;
#endif
#if !SOLARIS_HAS_DNS_SERVICE
    failed |= solaris_engine_export_fakeip_checkpoint(engine, 1, unexpected_checkpoint, NULL, &id, &error) != SOLARIS_ENOTSUP ||
              error.code != SOLARIS_ENOTSUP || id != 0;
#endif
    if (solaris_engine_destroy(engine, &error) != SOLARIS_OK) failed = 1;
    if (failed) fprintf(stderr, "Solaris SDK lifecycle smoke failed\n");
    return failed;
}
