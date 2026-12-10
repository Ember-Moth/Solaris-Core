#include "runtime/config/modules.h"
#include "api/common/error.h"
#include "solaris_builtin_modules.h"
#if SOLARIS_HAS_TLS
#include "transport/tls/tls.h"
#endif
#include <stdatomic.h>
#include <stdio.h>
#include <string.h>

enum { TRUST_LIMIT = 256u * 1024u };
struct solaris_config_module_set {
    atomic_size_t references;
    solaris_config_t *image;
    struct solaris_tls_context *trust;
};
static void trust_release(struct solaris_tls_context *trust)
{
#if SOLARIS_HAS_TLS
    solaris_tls_context_release(trust);
#else
    (void)trust;
#endif
}
void solaris_config_module_set_retain(solaris_config_module_set_t *set)
{
    if (set)
        (void)atomic_fetch_add_explicit(&set->references, 1, memory_order_relaxed);
}
void solaris_config_module_set_release(solaris_config_module_set_t *set)
{
    if (!set || atomic_fetch_sub_explicit(&set->references, 1, memory_order_acq_rel) != 1)
        return;
    trust_release(set->trust);
    solaris_config_release(set->image);
    solaris_memory_free(set);
}
solaris_config_t *solaris_config_module_set_image(const solaris_config_module_set_t *set)
{
    return set ? set->image : NULL;
}
size_t solaris_config_module_set_count(const solaris_config_module_set_t *set)
{
    size_t count = 0;
    if (set)
        (void)solaris_config_nodes(set->image, &count);
    return count;
}
solaris_module_config_t *solaris_config_module_set_at(const solaris_config_module_set_t *set, size_t index)
{
    size_t count = 0;
    const solaris_config_node_t *nodes = set ? solaris_config_nodes(set->image, &count) : NULL;
    return nodes && index < count ? nodes[index].module : NULL;
}
struct solaris_tls_context *solaris_config_module_set_trust(const solaris_config_module_set_t *set)
{
    return set ? set->trust : NULL;
}
solaris_status_t solaris_config_module_set_create(solaris_budget_t *budget, solaris_config_t *image,
                                                  const void *trust_pem, size_t trust_length,
                                                  solaris_config_module_set_t **out, solaris_error_t *error)
{
    if (!out)
        return solaris_error_set(error, SOLARIS_EINVAL, 0, "module set output is required");
    *out = NULL;
    if (!budget || !image || (trust_length && !trust_pem))
        return solaris_error_set(error, SOLARIS_EINVAL, 0, "invalid module set inputs");
    size_t count;
    const solaris_config_node_t *nodes = solaris_config_nodes(image, &count), *needs_trust = NULL;
    if (count && !nodes)
        return solaris_error_set(error, SOLARIS_EINVAL, 0, "invalid module set node count");
    for (size_t i = 0; i < count; ++i) {
        if (!nodes[i].module)
            return solaris_error_set(error, SOLARIS_EINVAL, 0, "configuration image has an uncompiled node");
        if (!needs_trust && (nodes[i].requirements & SOLARIS_MODULE_REQUIRES_TRUST))
            needs_trust = &nodes[i];
    }
    const solaris_config_group_t *groups = solaris_config_groups(image, &count);
    int probe_trust = 0;
    for (size_t i = 0; i < count; ++i)
        if ((groups[i].module->needs & SOLARIS_GROUP_HEALTH) && groups[i].config->tls)
            probe_trust = 1;
    struct solaris_tls_context *trust = NULL;
    if (needs_trust || probe_trust) {
        char message[SOLARIS_ERROR_MESSAGE_CAPACITY];
        if (!trust_length) {
            if (!needs_trust)
                return solaris_error_set(error, SOLARIS_EINVAL, 0, "HTTPS health probes require a host TLS trust bundle");
            (void)snprintf(message, sizeof(message), "node %.63s at %u:%u: host TLS trust bundle is required",
                           needs_trust->name, needs_trust->line, needs_trust->column);
            return solaris_error_set(error, SOLARIS_EINVAL, 0, message);
        }
        if (trust_length > TRUST_LIMIT)
            return solaris_error_set(error, SOLARIS_EMSGSIZE, 0, "host TLS trust bundle exceeds its limit");
#if SOLARIS_HAS_TLS
        solaris_status_t rc = solaris_tls_context_create(budget, trust_pem, trust_length, &trust);
        if (rc != SOLARIS_OK)
            return solaris_error_set(error, rc, 0,
                                     rc == SOLARIS_EINVAL ? "host TLS trust bundle is invalid" : NULL);
#else
        return solaris_error_set(error, SOLARIS_ENOTSUP, 0, "TLS is disabled in this build");
#endif
    }
    solaris_config_module_set_t *set = solaris_memory_allocate(budget, sizeof(*set));
    if (!set) {
        trust_release(trust);
        return solaris_error_set(error, SOLARIS_ENOMEM, 0, NULL);
    }
    atomic_init(&set->references, 1);
    set->image = image;
    set->trust = trust;
    solaris_config_retain(image);
    *out = set;
    return solaris_error_set(error, SOLARIS_OK, 0, NULL);
}
