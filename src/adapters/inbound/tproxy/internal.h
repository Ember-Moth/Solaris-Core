#ifndef SOLARIS_TPROXY_INTERNAL_H
#define SOLARIS_TPROXY_INTERNAL_H

#include "contracts/inbound/module.h"

#if defined(__linux__) && !defined(__ANDROID__)
#define SOLARIS_TPROXY_SUPPORTED 1
extern const solaris_inbound_socket_profile_t solaris_tproxy_socket_profile;
struct msghdr;
solaris_status_t solaris_tproxy_original_dst(const struct msghdr *message, uint32_t family, solaris_address_t *out);
solaris_status_t solaris_tproxy_open_reply(const solaris_address_t *local, int *fd);
void solaris_tproxy_close_reply(int fd);
solaris_status_t solaris_tproxy_send_reply(int fd, const solaris_address_t *peer, const solaris_buffer_t *buffer);
#endif

/* Decode the sockaddr payload of an original-destination control message. */
solaris_status_t solaris_tproxy_decode_endpoint(const void *data, size_t size, uint32_t family, solaris_address_t *out);

/* Owner-only socket LRU. Entries are scoped to a client association and the
 * total number of open reply fds is bounded per inbound, not per client. */
typedef struct solaris_tproxy_cache_entry solaris_tproxy_cache_entry_t;
typedef struct solaris_tproxy_cache {
    solaris_budget_t *budget;
    size_t count, limit;
    solaris_status_t (*open)(const solaris_address_t *local, int *fd);
    void (*close)(int fd);
    solaris_tproxy_cache_entry_t *head;
} solaris_tproxy_cache_t;
solaris_status_t solaris_tproxy_cache_get(solaris_tproxy_cache_t *cache, const solaris_address_t *client,
    const solaris_address_t *local, int *fd);
void solaris_tproxy_cache_remove(solaris_tproxy_cache_t *cache, const solaris_address_t *client);

#endif
