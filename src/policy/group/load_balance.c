#include "policy/group/health_config.h"
#include <string.h>

typedef enum balance_strategy { CONSISTENT_HASHING, STICKY_SESSIONS, ROUND_ROBIN } balance_strategy_t;
typedef struct balance_options {
    solaris_group_options_t base;
    balance_strategy_t strategy;
} balance_options_t;

static solaris_status_t compile(const solaris_config_view_t *view, solaris_budget_t *budget,
                                solaris_group_options_t **out, const solaris_config_sink_t *diag)
{
    *out = NULL;
    balance_options_t parsed = {0};
    const char *const fields[] = {"url", "interval", "timeout", "strategy"};
    const char *const strategies[] = {"consistent-hashing", "sticky-sessions", "round-robin"};
    solaris_status_t rc = solaris_config_check_fields(view, fields, sizeof(fields) / sizeof(*fields), diag);
    rc = solaris_config_first(rc, solaris_group_health_compile(view, budget, &parsed.base, diag));
    char strategy[32];
    solaris_status_t sr = solaris_config_string(view, "strategy", 0, strategy, sizeof(strategy), diag);
    if (sr == SOLARIS_OK && *strategy) {
        size_t i = 0;
        while (i < sizeof(strategies) / sizeof(*strategies) && strcmp(strategies[i], strategy))
            ++i;
        if (i == sizeof(strategies) / sizeof(*strategies))
            sr = solaris_config_fail(diag, solaris_config_get(view, "strategy"), "strategy", SOLARIS_EINVAL,
                                     "unsupported balance strategy");
        else
            parsed.strategy = (balance_strategy_t)i;
    }
    rc = solaris_config_first(rc, sr);
    if (rc == SOLARIS_OK) {
        balance_options_t *options = solaris_memory_allocate(budget, sizeof(parsed));
        if (!options)
            return SOLARIS_ENOMEM;
        parsed.base.strategy = strategies[parsed.strategy];
        *options = parsed;
        *out = &options->base;
    }
    return rc;
}
static uint64_t hash_byte(uint64_t h, unsigned byte) { return (h ^ byte) * UINT64_C(1099511628211); }
static uint64_t hash_address(uint64_t h, const solaris_address_t *address, int include_port)
{
    if (!address)
        return hash_byte(h, 0);
    h = hash_byte(h, address->family);
    if (address->family == SOLARIS_ADDRESS_DOMAIN) {
        size_t length = strlen(address->host);
        if (length && address->host[length - 1] == '.')
            --length;
        for (size_t i = 0; i < length; ++i) {
            unsigned ch = (unsigned char)address->host[i];
            h = hash_byte(h, ch >= 'A' && ch <= 'Z' ? ch + ('a' - 'A') : ch);
        }
        h = hash_byte(h, 0);
    } else {
        size_t length = address->family == SOLARIS_ADDRESS_IPV4 ? 4u : 16u;
        for (size_t i = 0; i < length; ++i)
            h = hash_byte(h, address->ip[i]);
    }
    if (include_port) {
        h = hash_byte(h, address->port >> 8u);
        h = hash_byte(h, address->port & 255u);
    }
    return h;
}
static uint64_t score(uint64_t key, uint64_t member)
{
    uint64_t h = key ^ member;
    h = (h ^ (h >> 30u)) * UINT64_C(0xbf58476d1ce4e5b9);
    h = (h ^ (h >> 27u)) * UINT64_C(0x94d049bb133111eb);
    return h ^ (h >> 31u);
}
static size_t choose(const solaris_group_options_t *config, const solaris_group_input_t *input)
{
    const balance_options_t *options = (const balance_options_t *)config;
    const uint8_t *alive = input->alive;
    size_t usable = 0;
    if (alive)
        for (size_t i = 0; i < input->count; ++i)
            usable += alive[i] != 0;
    if (!usable) {
        usable = input->count;
        alive = NULL;
    }
    if (options->strategy == ROUND_ROBIN) {
        size_t index = (size_t)(input->sequence % usable);
        if (!alive)
            return index;
        for (size_t i = 0; i < input->count; ++i)
            if (alive[i] && index-- == 0)
                return i;
        return 0;
    }
    uint64_t key = UINT64_C(14695981039346656037);
    if (options->strategy == STICKY_SESSIONS)
        key = hash_address(key, input->source, 0);
    key = hash_address(key, input->destination, 1);
    size_t best = SIZE_MAX;
    uint64_t highest = 0;
    for (size_t i = 0; i < input->count; ++i) {
        if (alive && !alive[i])
            continue;
        uint64_t weight = score(key, input->members[i]);
        if (best == SIZE_MAX || weight > highest || (weight == highest && input->members[i] < input->members[best])) {
            best = i;
            highest = weight;
        }
    }
    return best;
}
static void free_config(solaris_group_options_t *config) { solaris_memory_free(config); }
const solaris_group_module_t solaris_group_load_balance = {
    "load-balance", SOLARIS_GROUP_HEALTH | SOLARIS_GROUP_FLOW, compile, choose, free_config};
