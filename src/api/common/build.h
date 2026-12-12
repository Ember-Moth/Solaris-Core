#ifndef SOLARIS_API_BUILD_H
#define SOLARIS_API_BUILD_H
#include <solaris/version.h>

/* Generated from modules/builtin.json and the module registries: the name of
 * the index-th build entry and its SOLARIS_MODULE_* kind, or NULL past the
 * end. Names are static strings. */
const char *solaris_builtin_module_at(size_t index, uint32_t *kind);
#endif
