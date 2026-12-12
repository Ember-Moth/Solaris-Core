#ifndef SOLARIS_VERSION_H
#define SOLARIS_VERSION_H

#include <stddef.h>
#include <stdint.h>
#include <solaris/error.h>

#ifdef __cplusplus
extern "C" {
#endif

/* Product version, not an ABI or schema negotiation protocol. Static storage. */
SOLARIS_API const char *solaris_version_string(void);

/* Exact-match ABI guard. It changes with ANY change to a public struct, enum,
 * constant, callback or function signature, and scripts/verify/abi.py fails
 * until it does. A host compares the value its headers define with the loaded
 * library's solaris_abi_version() and rejects any mismatch; there is no
 * compatibility range and no struct-size negotiation. */
#define SOLARIS_ABI_VERSION 2u
SOLARIS_API uint32_t solaris_abi_version(void);

/* What this build contains. FEATURE entries name every enabled prunable
 * module of modules/builtin.json (its SOLARIS_ENABLE_* option); the other
 * kinds list the Solaris Conf words those modules register. */
typedef uint32_t solaris_module_kind_t;
enum {
    SOLARIS_MODULE_FEATURE = 1,       /* Prunable build module, e.g. "tls", "probe", "tun_lwip". */
    SOLARIS_MODULE_OUTBOUND = 2,      /* [Proxy] type, e.g. "vless". */
    SOLARIS_MODULE_LISTENER = 3,      /* [Listener] type, e.g. "tun". */
    SOLARIS_MODULE_NETWORK = 4,       /* Proxy network= value, e.g. "ws". */
    SOLARIS_MODULE_GROUP = 5,         /* [Proxy Group] type, e.g. "url-test". */
    SOLARIS_MODULE_RULE = 6,          /* [Rule] type, e.g. "DOMAIN-SUFFIX". */
    SOLARIS_MODULE_DNS_TRANSPORT = 7, /* DNS upstream scheme, e.g. "https". */
    SOLARIS_MODULE_PLUGIN = 8         /* Stream plugin, e.g. "shadow-tls". */
};

typedef struct solaris_module_info {
    solaris_module_kind_t kind;
    char name[32];
} solaris_module_info_t;

/* Thread-safe, constant for the process. Entries are grouped by kind. */
SOLARIS_API size_t solaris_build_module_count(void);
SOLARIS_API solaris_status_t solaris_build_get_module(size_t index, solaris_module_info_t *out);

#ifdef __cplusplus
}
#endif

#endif
