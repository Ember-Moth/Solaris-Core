/* A host that loads the shared SDK at run time: one dlsym for solaris_get_api,
 * an exact ABI check, and a table that matches the exported symbols one to one.
 * This program does not link the library; it only uses the public headers. */
#include <solaris/api.h>
#include "solaris_api_members.h"
#include <dlfcn.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define CHECK(x)                                                                \
    do {                                                                        \
        if (!(x)) {                                                             \
            fprintf(stderr, "%s:%d: %s\n", __FILE__, __LINE__, #x);             \
            abort();                                                            \
        }                                                                       \
    } while (0)

typedef void (*any_function_t)(void);

int main(int argc, char **argv)
{
    CHECK(argc == 2);
    /* Hosts keep the library loaded for the life of the process. */
    void *library = dlopen(argv[1], RTLD_NOW | RTLD_LOCAL);
    if (!library)
        fprintf(stderr, "dlopen: %s\n", dlerror());
    CHECK(library);
    solaris_get_api_fn get_api;
    void *symbol = dlsym(library, "solaris_get_api");
    CHECK(symbol);
    memcpy(&get_api, &symbol, sizeof(get_api));
    CHECK(!get_api(SOLARIS_ABI_VERSION + 1u) && !get_api(0));
    const solaris_api_t *api = get_api(SOLARIS_ABI_VERSION);
    CHECK(api && get_api(SOLARIS_ABI_VERSION) == api);
    CHECK(api->abi_version() == SOLARIS_ABI_VERSION);

    /* Every member is the exported function of the same name, and the table
     * holds nothing else. */
    CHECK(sizeof(*api) == SOLARIS_API_MEMBER_COUNT * sizeof(any_function_t));
    size_t members = 0;
#define SOLARIS_API_MEMBER(name)                                                \
    do {                                                                        \
        void *exported = dlsym(library, "solaris_" #name);                      \
        any_function_t member, resolved;                                        \
        memcpy(&member, &api->name, sizeof(member));                            \
        memcpy(&resolved, &exported, sizeof(resolved));                         \
        if (!exported || member != resolved)                                    \
            fprintf(stderr, "table entry %s differs from its export\n", #name); \
        CHECK(exported && member == resolved);                                  \
        ++members;                                                              \
    } while (0);
#include "solaris_api_members.h"
#undef SOLARIS_API_MEMBER
    CHECK(members == SOLARIS_API_MEMBER_COUNT);

    /* The table is the whole API: run a lifecycle and a build query through it. */
    CHECK(api->version_string()[0] && api->build_module_count() > 0);
    solaris_engine_t *engine = NULL;
    uint64_t id = 0;
    solaris_engine_info_t info;
    CHECK(api->engine_create(NULL, NULL, &engine, NULL) == SOLARIS_OK);
    CHECK(api->engine_start(engine, &id, NULL) == SOLARIS_OK && id);
    CHECK(api->engine_flush(engine, 5000, NULL) == SOLARIS_OK);
    CHECK(api->engine_get_info(engine, &info, NULL) == SOLARIS_OK && info.state == SOLARIS_ENGINE_RUNNING);
    CHECK(api->engine_stop(engine, &id, NULL) == SOLARIS_OK);
    CHECK(api->engine_flush(engine, 5000, NULL) == SOLARIS_OK);
    CHECK(api->engine_destroy(engine, NULL) == SOLARIS_OK);
    CHECK(!strcmp(api->status_string(SOLARIS_ECLOSED), "engine is closing"));
    puts("dlopen API table contract passed");
    return 0;
}
