#ifndef SOLARIS_TLS_ROOTS_H
#define SOLARIS_TLS_ROOTS_H

#include <solaris/engine.h>
#include "transport/tls/tls.h"

struct x509_store_st;
struct crypto_buffer_st;

/* The operating system's trust store (module tls_system_roots); NULL when the
 * module is pruned. A platform provides exactly one of the two forms, and
 * both may block, so neither runs on an owner loop:
 * - load adds the OS server-authentication roots to store, from a process-wide
 *   copy read once on first use. Called while a trust context is created
 *   (prepare or probe setup work). Returns how many roots it added, or -1
 *   when memory ran out.
 * - evaluate checks a DER chain (leaf first) and the DNS name or IP literal
 *   against the OS store, as the platform's own TLS stack does. Called on the
 *   owner loop's thread pool. SOLARIS_OK when trusted, SOLARIS_EACCESS when
 *   not, another status when evaluation itself failed. */
typedef struct solaris_tls_roots {
    int (*load)(struct x509_store_st *store);
    solaris_status_t (*evaluate)(struct crypto_buffer_st *const *chain, size_t count, const char *identity);
} solaris_tls_roots_t;
extern const solaris_tls_roots_t *const solaris_tls_roots;

/* Backend context flags for host trust_flags (SOLARIS_TRUST_*): the OS store
 * joins the host PEM unless the host asked for its PEM only or the build has
 * no OS store. Zero means the PEM is the only trust and must be present. */
static inline uint32_t solaris_tls_trust_flags(uint32_t host_flags)
{
    return solaris_tls_roots && !(host_flags & SOLARIS_TRUST_PEM_ONLY) ? SOLARIS_TLS_TRUST_SYSTEM : 0u;
}

#endif
