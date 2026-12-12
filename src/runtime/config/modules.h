#ifndef SOLARIS_CONFIG_MODULES_H
#define SOLARIS_CONFIG_MODULES_H
#include "contracts/config/image.h"
#include "contracts/module/module.h"

typedef struct solaris_config_module_set solaris_config_module_set_t;
/* Synchronous prepare stage, run off owner loops, with no resolver/socket/
 * listener operations and no module compile: every node was compiled once,
 * offline, into the image, which is retained. If any node requires trust, the
 * host PEM bytes (borrowed until return) and, with SOLARIS_TLS_TRUST_SYSTEM in
 * trust_flags, the operating system's store become one immutable TLS trust
 * object shared by all nodes; missing trust is the only node-dependent failure
 * left for prepare. Failure leaves out=NULL and allocates nothing. */
solaris_status_t solaris_config_module_set_create(solaris_budget_t *budget, solaris_config_t *image,
                                                  const void *trust_pem, size_t trust_length, uint32_t trust_flags,
                                                  solaris_config_module_set_t **out, solaris_error_t *error);
void solaris_config_module_set_retain(solaris_config_module_set_t *set);
void solaris_config_module_set_release(solaris_config_module_set_t *set);
/* Borrowed immutable records require a retained set. at(i) is the compiled
 * configuration of image node i; trust is NULL when no node needs it. */
solaris_config_t *solaris_config_module_set_image(const solaris_config_module_set_t *set);
size_t solaris_config_module_set_count(const solaris_config_module_set_t *set);
solaris_module_config_t *solaris_config_module_set_at(const solaris_config_module_set_t *set, size_t index);
struct solaris_tls_context *solaris_config_module_set_trust(const solaris_config_module_set_t *set);
#endif
