#include <solaris/version.h>
#include "api/common/build.h"
#include "solaris_build_config.h"

#include <stdio.h>
#include <string.h>

const char *solaris_version_string(void)
{
    return SOLARIS_VERSION_STRING;
}

size_t solaris_build_module_count(void)
{
    size_t count = 0;
    while (solaris_builtin_module_at(count, NULL))
        ++count;
    return count;
}

solaris_status_t solaris_build_get_module(size_t index, solaris_module_info_t *out)
{
    uint32_t kind = 0;
    const char *name = out ? solaris_builtin_module_at(index, &kind) : NULL;
    if (!name)
        return SOLARIS_EINVAL;
    memset(out, 0, sizeof(*out));
    out->kind = kind;
    (void)snprintf(out->name, sizeof(out->name), "%s", name);
    return SOLARIS_OK;
}
