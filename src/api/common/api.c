#include <solaris/api.h>
#include "solaris_api_members.h"

/* Every export except solaris_get_api, generated from modules/builtin.json.
 * The assertion rejects a struct member that the exports list does not have;
 * a missing member is a compile error in the initializer below. */
_Static_assert(sizeof(solaris_api_t) == SOLARIS_API_MEMBER_COUNT * sizeof(void (*)(void)),
               "solaris_api_t must hold exactly one pointer per export");

static const solaris_api_t api = {
#define SOLARIS_API_MEMBER(name) .name = solaris_##name,
#include "solaris_api_members.h"
#undef SOLARIS_API_MEMBER
};

uint32_t solaris_abi_version(void)
{
    return SOLARIS_ABI_VERSION;
}

const solaris_api_t *solaris_get_api(uint32_t abi_version)
{
    return abi_version == SOLARIS_ABI_VERSION ? &api : NULL;
}
