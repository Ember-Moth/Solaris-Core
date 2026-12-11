#include "adapters/inbound/tproxy/internal.h"

struct solaris_tproxy_cache_entry {
    solaris_tproxy_cache_entry_t *next;
    solaris_address_t client, local;
    int fd;
};

static void remove_entry(solaris_tproxy_cache_t *cache, solaris_tproxy_cache_entry_t **link)
{
    solaris_tproxy_cache_entry_t *entry = *link;
    *link = entry->next;
    cache->count--;
    cache->close(entry->fd);
    solaris_memory_free(entry);
}

solaris_status_t solaris_tproxy_cache_get(solaris_tproxy_cache_t *cache, const solaris_address_t *client,
    const solaris_address_t *local, int *fd)
{
    if (!cache->limit) return SOLARIS_EAGAIN;
    solaris_tproxy_cache_entry_t **link = &cache->head;
    while (*link) {
        solaris_tproxy_cache_entry_t *entry = *link;
        if (solaris_address_equal(&entry->client, client) && solaris_address_equal(&entry->local, local)) {
            *link = entry->next;
            entry->next = cache->head;
            cache->head = entry;
            *fd = entry->fd;
            return SOLARIS_OK;
        }
        if (!entry->next && cache->count == cache->limit) {
            remove_entry(cache, link);
            break;
        }
        link = &entry->next;
    }
    solaris_tproxy_cache_entry_t *entry = solaris_memory_allocate(cache->budget, sizeof(*entry));
    if (!entry) return SOLARIS_ENOMEM;
    solaris_status_t rc = cache->open(local, &entry->fd);
    if (rc != SOLARIS_OK) {
        solaris_memory_free(entry);
        return rc;
    }
    entry->local = *local;
    entry->client = *client;
    entry->next = cache->head;
    cache->head = entry;
    cache->count++;
    *fd = entry->fd;
    return SOLARIS_OK;
}

void solaris_tproxy_cache_remove(solaris_tproxy_cache_t *cache, const solaris_address_t *client)
{
    solaris_tproxy_cache_entry_t **link = &cache->head;
    while (*link) {
        if (!client || solaris_address_equal(client, &(*link)->client)) remove_entry(cache, link);
        else link = &(*link)->next;
    }
}
