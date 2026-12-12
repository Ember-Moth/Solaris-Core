#include "transport/tls/session_cache.h"
#include <openssl/crypto.h>
#include <openssl/err.h>
#include <string.h>
#include <time.h>
#include <uv.h>

#define CACHE_KEYS 1024u
#define CACHE_EXPIRY_INTERVAL 256u
#define CACHE_MAX_BYTES (8u * 1024u * 1024u)
#define CACHE_MAX_TICKET_BYTES (384u * 1024u)

typedef struct tls_ticket {
    uint64_t issued;
    uint32_t lifetime;
    int single_use;
    size_t length;
    uint8_t der[];
} tls_ticket_t;

typedef struct tls_cache_entry {
    struct tls_cache_entry *prev, *next;
    solaris_tls_session_key_t key;
    solaris_address_t rsa_peer;
    tls_ticket_t *tickets[2];
} tls_cache_entry_t;

struct solaris_tls_session_cache {
    uv_mutex_t lock;
    solaris_budget_t *budget;
    tls_cache_entry_t *head, *tail;
    size_t count, bytes, byte_limit, lookups;
    uint64_t generation, network_revision;
};

static size_t ticket_size(const tls_ticket_t *ticket) { return sizeof(*ticket) + ticket->length; }
static void drop_ticket(solaris_tls_session_cache_t *cache, tls_ticket_t *ticket)
{
    if (!ticket) return;
    cache->bytes -= ticket_size(ticket);
    OPENSSL_cleanse(ticket->der, ticket->length);
    solaris_memory_free(ticket);
}
static void unlink_entry(solaris_tls_session_cache_t *cache, tls_cache_entry_t *entry)
{
    if (entry->prev) entry->prev->next = entry->next;
    else cache->head = entry->next;
    if (entry->next) entry->next->prev = entry->prev;
    else cache->tail = entry->prev;
}
static void prepend(solaris_tls_session_cache_t *cache, tls_cache_entry_t *entry)
{
    entry->prev = NULL; entry->next = cache->head;
    if (cache->head) cache->head->prev = entry;
    else cache->tail = entry;
    cache->head = entry;
}
static void remove_entry(solaris_tls_session_cache_t *cache, tls_cache_entry_t *entry)
{
    unlink_entry(cache, entry);
    drop_ticket(cache, entry->tickets[0]); drop_ticket(cache, entry->tickets[1]);
    cache->count--; cache->bytes -= sizeof(*entry);
    solaris_memory_free(entry);
}
static int expired(const tls_ticket_t *ticket, time_t wall_time)
{
    if (wall_time < 0) return 1;
    uint64_t now = (uint64_t)wall_time;
    /* Same one-second tolerance as Chromium for a slightly lagging clock. */
    return now < ticket->issued ? ticket->issued - now > 1u : now - ticket->issued >= ticket->lifetime;
}
static void expire_entry(solaris_tls_session_cache_t *cache, tls_cache_entry_t *entry, time_t now)
{
    if (!entry->tickets[0] || expired(entry->tickets[0], now)) remove_entry(cache, entry);
    else if (entry->tickets[1] && expired(entry->tickets[1], now)) {
        drop_ticket(cache, entry->tickets[1]); entry->tickets[1] = NULL;
    }
}
static tls_cache_entry_t *find_entry(const solaris_tls_session_cache_t *cache,
    const solaris_tls_session_key_t *key, const solaris_address_t *rsa_peer)
{
    for (tls_cache_entry_t *e = cache->head; e; e = e->next)
        if (key->trust_id == e->key.trust_id && key->minimum_version == e->key.minimum_version &&
            key->cipher_profile == e->key.cipher_profile && !strcmp(key->identity, e->key.identity) &&
            !memcmp(key->alpn_hash, e->key.alpn_hash, sizeof(key->alpn_hash)) &&
            solaris_address_equal(&key->endpoint, &e->key.endpoint) &&
            (rsa_peer ? solaris_address_equal(rsa_peer, &e->rsa_peer) : !e->rsa_peer.family)) return e;
    return NULL;
}

solaris_status_t solaris_tls_cache_create(solaris_budget_t *control, solaris_budget_t *budget,
    size_t buffer_limit, uint64_t network_revision, solaris_tls_session_cache_t **out)
{
    *out = NULL;
    solaris_tls_session_cache_t *cache = solaris_memory_allocate(control, sizeof(*cache));
    if (!cache) return SOLARIS_ENOMEM;
    memset(cache, 0, sizeof(*cache));
    int rc = uv_mutex_init(&cache->lock);
    if (rc != 0) { solaris_memory_free(cache); return rc == UV_ENOMEM ? SOLARIS_ENOMEM : SOLARIS_EIO; }
    cache->budget = budget;
    cache->byte_limit = buffer_limit / 8u;
    if (cache->byte_limit > CACHE_MAX_BYTES) cache->byte_limit = CACHE_MAX_BYTES;
    cache->network_revision = network_revision; cache->generation = 1u;
    *out = cache;
    return SOLARIS_OK;
}
void solaris_tls_cache_invalidate(solaris_tls_session_cache_t *cache, uint64_t network_revision)
{
    if (!cache) return;
    uv_mutex_lock(&cache->lock);
    if (!network_revision || network_revision != cache->network_revision) {
        if (network_revision) cache->network_revision = network_revision;
        if (cache->generation) cache->generation++;
        while (cache->tail) remove_entry(cache, cache->tail);
        cache->lookups = 0u;
    }
    uv_mutex_unlock(&cache->lock);
}
size_t solaris_tls_cache_trim(solaris_tls_session_cache_t *cache, int all)
{
    if (!cache) return 0u;
    uv_mutex_lock(&cache->lock);
    size_t before = cache->count;
    /* Keep the generation: unlike a network change, live handshakes may
     * still insert valid tickets for the current network. */
    if (all) while (cache->tail) remove_entry(cache, cache->tail);
    else {
        time_t now = time(NULL);
        for (tls_cache_entry_t *entry = cache->head, *next; entry; entry = next) {
            next = entry->next;
            expire_entry(cache, entry, now);
        }
    }
    size_t removed = before - cache->count;
    uv_mutex_unlock(&cache->lock);
    return removed;
}
void solaris_tls_cache_destroy(solaris_tls_session_cache_t *cache)
{
    if (!cache) return;
    solaris_tls_cache_invalidate(cache, 0u);
    uv_mutex_destroy(&cache->lock);
    solaris_memory_free(cache);
}
uint64_t solaris_tls_cache_generation(solaris_tls_session_cache_t *cache, uint64_t view)
{
    if (!cache) return 0u;
    uv_mutex_lock(&cache->lock);
    uint64_t generation = !view || view == cache->network_revision ? cache->generation : 0u;
    uv_mutex_unlock(&cache->lock);
    return generation;
}

static SSL_SESSION *lookup(solaris_tls_session_cache_t *cache, const solaris_tls_session_key_t *key,
    const solaris_address_t *rsa_peer, SSL_CTX *ctx, time_t now)
{
    if (++cache->lookups == CACHE_EXPIRY_INTERVAL) {
        cache->lookups = 0u;
        for (tls_cache_entry_t *e = cache->head, *next; e; e = next) {
            next = e->next; expire_entry(cache, e, now);
        }
    }
    tls_cache_entry_t *entry = find_entry(cache, key, rsa_peer);
    if (!entry) return NULL;
    unlink_entry(cache, entry); prepend(cache, entry);
    tls_ticket_t *ticket = entry->tickets[0];
    SSL_SESSION *session = NULL;
    if (!expired(ticket, now))
        session = SSL_SESSION_from_bytes(ticket->der, ticket->length, ctx);
    if (ticket->single_use) {
        entry->tickets[0] = entry->tickets[1]; entry->tickets[1] = NULL;
        drop_ticket(cache, ticket);
    }
    expire_entry(cache, entry, now);
    return session;
}
SSL_SESSION *solaris_tls_cache_lookup(solaris_tls_session_cache_t *cache, uint64_t generation,
    const solaris_tls_session_key_t *key, const solaris_address_t *peer, SSL_CTX *ctx)
{
    if (!generation) return NULL;
    time_t now = time(NULL);
    uv_mutex_lock(&cache->lock);
    SSL_SESSION *session = NULL;
    if (generation == cache->generation) {
        session = lookup(cache, key, NULL, ctx, now);
        if (!session && peer->family) session = lookup(cache, key, peer, ctx, now);
    }
    uv_mutex_unlock(&cache->lock);
    return session;
}

static void insert(solaris_tls_session_cache_t *cache, const solaris_tls_session_key_t *key,
    const solaris_address_t *rsa_peer, const SSL_SESSION *session, const uint8_t *der, size_t length)
{
    const size_t size = sizeof(tls_ticket_t) + length;
    if (size + sizeof(tls_cache_entry_t) > cache->byte_limit) return;
    tls_cache_entry_t *entry = find_entry(cache, key, rsa_peer);
    size_t slot = 0u;
    if (entry) {
        unlink_entry(cache, entry); prepend(cache, entry);
        if (entry->tickets[0]->single_use) slot = 1u;
        drop_ticket(cache, entry->tickets[slot]); entry->tickets[slot] = NULL;
    }
    const size_t needed = size + (entry ? 0u : sizeof(tls_cache_entry_t));
    while (cache->tail != entry && (needed > cache->byte_limit - cache->bytes || (!entry && cache->count == CACHE_KEYS)))
        remove_entry(cache, cache->tail);
    tls_ticket_t *ticket = needed <= cache->byte_limit - cache->bytes ?
        solaris_memory_allocate(cache->budget, size) : NULL;
    if (!ticket) {
        /* A reusable session in slot 0 has already been dropped. */
        if (entry && !slot) remove_entry(cache, entry);
        return;
    }
    ticket->issued = SSL_SESSION_get_time(session); ticket->lifetime = SSL_SESSION_get_timeout(session);
    ticket->single_use = SSL_SESSION_should_be_single_use(session); ticket->length = length;
    memcpy(ticket->der, der, length); cache->bytes += size;
    if (!entry) {
        entry = solaris_memory_allocate(cache->budget, sizeof(*entry));
        if (!entry) { drop_ticket(cache, ticket); return; }
        *entry = (tls_cache_entry_t){.key = *key};
        if (rsa_peer) entry->rsa_peer = *rsa_peer;
        cache->count++; cache->bytes += sizeof(*entry); prepend(cache, entry);
    } else if (slot) entry->tickets[1] = entry->tickets[0];
    entry->tickets[0] = ticket;
}
void solaris_tls_cache_insert(solaris_tls_session_cache_t *cache, uint64_t generation,
    const solaris_tls_session_key_t *key, const solaris_address_t *peer, const SSL_SESSION *session)
{
    if (!generation) return;
    const solaris_address_t *rsa_peer = NULL;
    if (SSL_CIPHER_get_kx_nid(SSL_SESSION_get0_cipher(session)) == NID_kx_rsa) {
        if (!peer->family) return;
        rsa_peer = peer;
    }
    uint8_t *der = NULL; size_t length = 0u;
    /* A cache miss must not leave an SSL error in the handshake/read callback. */
    int marked = ERR_set_mark();
    int encoded = SSL_SESSION_to_bytes(session, &der, &length);
    if (marked) (void)ERR_pop_to_mark();
    else if (!encoded) ERR_clear_error();
    if (!encoded) return;
    if (length <= CACHE_MAX_TICKET_BYTES) {
        uv_mutex_lock(&cache->lock);
        if (generation == cache->generation) insert(cache, key, rsa_peer, session, der, length);
        uv_mutex_unlock(&cache->lock);
    }
    OPENSSL_clear_free(der, length);
}
