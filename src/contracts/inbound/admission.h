#ifndef SOLARIS_INBOUND_ADMISSION_H
#define SOLARIS_INBOUND_ADMISSION_H

#include <stdint.h>

/* Keep the immutable capture across asynchronous work by retaining it. A
 * datagram admission also pins the physical reply endpoint where applicable. */
typedef struct solaris_inbound_admission {
    void *context;
    void (*retain)(void *context);
    void (*release)(void *context);
    uint64_t config_revision, selection_revision;
    /* Borrowed for the life of this lease; NULL if client DNS is unavailable. */
    struct solaris_dns_binding *dns_binding;
    const struct solaris_dns_lookup_view *dns_view;
} solaris_inbound_admission_t;

#endif
