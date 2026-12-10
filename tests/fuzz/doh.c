/* libFuzzer target for the hand-written DoH parsing helpers: the Age, length,
 * media-type, path and authority grammars, the canonical base64url codec, and
 * the response-aging rewrite that consumes an attacker-controlled DNS body.
 * Corpus prefix: mode, allocation failure index (zero disables). The target
 * owns no network/thread/process state and returns to a zero budget. */
#include "dns/doh/parse.h"
#include "contracts/dns/wire.h"
#include "solaris_builtin_modules.h"
#include <assert.h>
#include <ctype.h>
#include <stdlib.h>
#include <string.h>

typedef struct fuzz_environment { unsigned allocations, failure; } fuzz_environment_t;
static void *allocate(void *context, size_t size)
{
    fuzz_environment_t *env = context;
    if (++env->allocations == env->failure) return NULL;
    return malloc(size);
}
static void deallocate(void *context, void *pointer) { (void)context; free(pointer); }

static int is_space(char c) { return c == ' ' || c == '\t'; }

static void text_fuzz(const uint8_t *data, size_t size)
{
    const char *text = (const char *)data;
    uint32_t age = 1; uint64_t length = 1;
    solaris_status_t rc = doh_parse_age(text, size, &age);
    if (rc == SOLARIS_OK) {
        /* Valid Age = optional SP/HTAB, one or more digits, optional SP/HTAB; nothing else. */
        size_t begin = 0, end = size;
        while (begin < end && is_space(text[begin])) begin++;
        while (end > begin && is_space(text[end - 1])) end--;
        assert(end > begin);
        uint64_t exact = 0; int saturated = 0;
        for (size_t i = begin; i < end; ++i) {
            assert(text[i] >= '0' && text[i] <= '9');
            if (!saturated) { exact = exact * 10u + (uint64_t)(text[i] - '0'); if (exact > UINT32_MAX) saturated = 1; }
        }
        assert(age == (saturated ? UINT32_MAX : (uint32_t)exact));
    } else assert(age == 0); /* failure never leaves a usable value behind */
    rc = doh_parse_length(text, size, &length);
    if (rc == SOLARIS_OK) {
        uint32_t as_age = 0;
        if (doh_parse_age(text, size, &as_age) == SOLARIS_OK && as_age != UINT32_MAX) assert(length == as_age);
    }
    if (doh_media_type_valid(text, size)) {
        static const char media[] = SOLARIS_DOH_MEDIA_TYPE;
        size_t begin = 0, end = size;
        while (begin < end && is_space(text[begin])) begin++;
        while (end > begin && is_space(text[end - 1])) end--;
        assert(end - begin == sizeof(media) - 1);
        for (size_t i = 0; i < sizeof(media) - 1; ++i) assert(tolower((unsigned char)text[begin + i]) == media[i]);
    }
    if (doh_path_valid(text, size)) {
        assert(size >= 1 && size <= SOLARIS_DOH_MAX_PATH && text[0] == '/');
        for (size_t i = 0; i < size; ++i) assert(text[i] != '?' && text[i] != '#' && (unsigned char)text[i] > 0x20 && text[i] != 0x7f);
    }
    if (doh_authority_valid(text, size)) {
        assert(size >= 1 && size <= SOLARIS_DOH_MAX_AUTHORITY);
        for (size_t i = 0; i < size; ++i) assert(text[i] != '@' && text[i] != '/' && (unsigned char)text[i] > 0x20);
    }
    /* base64url: decode accepts only canonical text, so decode+encode reproduces the input exactly. */
    if (size <= 4096) {
        uint8_t decoded[3100]; size_t written = 0;
        if (doh_base64url_decode(text, size, decoded, sizeof(decoded), &written) == SOLARIS_OK) {
            char again[4200];
            assert(doh_base64url_length(written) == size && size <= sizeof(again));
            assert(doh_base64url_encode(decoded, written, again) == size);
            assert(memcmp(again, text, size) == 0);
        }
        char encoded[4200]; uint8_t round[3100]; size_t used = 0;
        size_t take = size > 3000u ? 3000u : size;
        size_t n = doh_base64url_encode(data, take, encoded);
        assert(n == doh_base64url_length(take));
        for (size_t i = 0; i < n; ++i) assert(isalnum((unsigned char)encoded[i]) || encoded[i] == '-' || encoded[i] == '_');
        assert(doh_base64url_decode(encoded, n, round, sizeof(round), &used) == SOLARIS_OK);
        assert(used == take && memcmp(round, data, take) == 0);
        if (n) assert(doh_base64url_decode(encoded, n, round, take ? take - 1u : 0u, &used) == SOLARIS_EMSGSIZE || take == 0);
    }
}

static void wire_fuzz(solaris_budget_t *budget, fuzz_environment_t *environment, const uint8_t *data, size_t size, unsigned int mode)
{
    solaris_dns_wire_t *message = NULL;
    if (solaris_dns_wire_parse(budget, data, size, NULL, &message, NULL) != SOLARIS_OK) return;
    uint32_t elapsed = mode & 1u ? (uint32_t)(mode * 0x01010101u) : (uint32_t)(mode & 0x3fu);
    uint16_t id = (uint16_t)(mode << 8 | mode);
    solaris_buffer_t *aged = NULL, *plain = NULL;
    if (solaris_dns_wire_rewrite_aged(message, budget, id, elapsed, &aged) == SOLARIS_OK) {
        /* Aging edits the ID and TTL words only; the result is a valid message of identical length. */
        assert(solaris_buffer_length(aged) == size);
        environment->failure = 0; /* injection covers the rewrite; verification allocations must succeed */
        solaris_dns_wire_t *again = NULL;
        assert(solaris_dns_wire_parse(budget, solaris_buffer_data(aged), solaris_buffer_length(aged), NULL, &again, NULL) == SOLARIS_OK);
        assert(solaris_dns_wire_header(again)->id == id);
        assert(solaris_dns_wire_record_count(again) == solaris_dns_wire_record_count(message));
        for (size_t i = 0; i < solaris_dns_wire_record_count(message); ++i) {
            const solaris_dns_record_t *before = solaris_dns_wire_record(message, i), *after = solaris_dns_wire_record(again, i);
            assert(before->type == after->type && before->section == after->section && before->rdata_length == after->rdata_length);
            if (before->type != 41u) assert(after->ttl <= before->ttl); /* OPT's TTL word is flags, not a lifetime */
        }
        solaris_dns_wire_release(again);
    }
    solaris_buffer_release(aged);
    environment->failure = 0;
    if (solaris_dns_wire_rewrite_aged(message, budget, id, 0, &aged) == SOLARIS_OK &&
        solaris_dns_wire_rewrite(message, budget, id, 0, &plain) == SOLARIS_OK) {
        /* Zero elapsed time is exactly rewrite(): the SOA clamp only applies once time has passed. */
        assert(solaris_buffer_length(aged) == solaris_buffer_length(plain));
        assert(memcmp(solaris_buffer_data(aged), solaris_buffer_data(plain), solaris_buffer_length(aged)) == 0);
    }
    solaris_buffer_release(aged); solaris_buffer_release(plain);
    solaris_dns_wire_release(message);
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    if (size < 2u || size > 65547u) return 0;
    unsigned int mode = data[0];
    fuzz_environment_t environment = {.failure = data[1] & 63u};
    data += 2u; size -= 2u;
    solaris_runtime_services_t services; solaris_runtime_services_init(&services);
    services.context = &environment; services.allocate = allocate; services.deallocate = deallocate;
    solaris_budget_t *budget = NULL;
    if (solaris_budget_create(8u * 1024u * 1024u, &services, &budget) != SOLARIS_OK) return 0;
    if (mode & 0x80u) text_fuzz(data, size); else wire_fuzz(budget, &environment, data, size, mode);
    assert(solaris_budget_used(budget) == 0);
    solaris_budget_release(budget);
    return 0;
}
