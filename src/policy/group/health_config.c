#include "policy/group/health_config.h"
#include "observe/probe/http_codec.h"
#include "solaris_builtin_modules.h"

solaris_status_t solaris_group_health_compile(const solaris_config_view_t *view, solaris_budget_t *budget,
                                              solaris_group_options_t *options, const solaris_config_sink_t *diag)
{
    uint64_t interval;
    solaris_status_t rc = solaris_config_uint(view, "interval", 300, 1, 86400, &interval, diag);
    options->interval_ms = interval * 1000u;
    rc = solaris_config_first(rc, solaris_config_uint(view, "timeout", 5000, 1, 60000, &options->timeout_ms, diag));
    solaris_status_t url = solaris_config_string(view, "url", SOLARIS_CONFIG_REQUIRED, options->url,
                                                 sizeof(options->url), diag);
    if (url == SOLARIS_OK) {
        solaris_http_probe_target_t target;
        solaris_buffer_t *request = NULL;
        url = solaris_http_probe_request(budget, options->url, &target, &request);
        solaris_buffer_release(request);
        options->tls = target.tls;
        if (url == SOLARIS_OK && options->tls && !SOLARIS_HAS_TLS)
            url = SOLARIS_ENOTSUP;
        if (url != SOLARIS_OK)
            solaris_config_fail(diag, solaris_config_get(view, "url"), "url", url, "invalid or unsupported probe URL");
    }
    return solaris_config_first(rc, url);
}
