#include "transport/xhttp/internal.h"
#include <openssl/rand.h>
#include <stdio.h>
#include <string.h>

solaris_status_t solaris_xhttp_random(const solaris_crypto_source_t *crypto, uint8_t *out, size_t size)
{
    if (crypto != NULL && crypto->random != NULL) return crypto->random(crypto->context, out, size);
    return RAND_bytes(out, size) == 1 ? SOLARIS_OK : SOLARIS_EIO;
}
static solaris_status_t uniform(const solaris_crypto_source_t *crypto, uint64_t bound, uint64_t *out)
{
    /* Rejection sampling, like crypto/rand.Int. */
    uint64_t limit = UINT64_MAX - (UINT64_MAX % bound + 1u) % bound;
    for (unsigned attempt = 0u; attempt < 64u; ++attempt) {
        uint8_t bytes[8];
        solaris_status_t rc = solaris_xhttp_random(crypto, bytes, sizeof(bytes));
        if (rc != SOLARIS_OK) return rc;
        uint64_t value = 0u;
        for (size_t i = 0u; i < 8u; ++i) value = value << 8 | bytes[i];
        if (value <= limit) { *out = value % bound; return SOLARIS_OK; }
    }
    return SOLARIS_EIO;
}
/* Xray common/crypto.RandBetween: [from, to), or from when to - from <= 1. */
solaris_status_t solaris_xhttp_between(const solaris_crypto_source_t *crypto, solaris_xhttp_range_t range, int32_t *out)
{
    int64_t from = range.from, to = range.to;
    if (from > to) { int64_t t = from; from = to; to = t; }
    if (to - from <= 1) { *out = (int32_t)from; return SOLARIS_OK; }
    uint64_t pick = 0u;
    solaris_status_t rc = uniform(crypto, (uint64_t)(to - from), &pick);
    if (rc == SOLARIS_OK) *out = (int32_t)(from + (int64_t)pick);
    return rc;
}

/* RFC 7541 Appendix B code lengths of the base62 alphabet, 'X' and 'Z'. */
static const char base62[] = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz";
static const uint8_t huffman_bits[62] = {
    5, 5, 5, 6, 6, 6, 6, 6, 6, 6, 6, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 8, 7, 8,
    5, 6, 5, 6, 5, 6, 6, 6, 5, 7, 7, 6, 6, 6, 5, 6, 7, 6, 5, 5, 6, 7, 7, 7, 7, 7
};
size_t solaris_xhttp_huffman_length(const char *text, size_t length)
{
    size_t bits = 0u;
    for (size_t i = 0u; i < length; ++i) {
        const char *at = strchr(base62, text[i]);
        bits += at != NULL && text[i] != '\0' ? huffman_bits[at - base62] : 30u;
    }
    return (bits + 7u) / 8u;
}

/* GeneratePadding: repeat-x, or tokenish base62 whose HPACK Huffman length
 * is within 2 bytes of length (GenerateTokenishPaddingBase62). */
solaris_status_t solaris_xhttp_padding(const solaris_crypto_source_t *crypto, uint32_t method, int32_t length,
    char *out, size_t capacity)
{
    if (length <= 0) { if (capacity == 0u) return SOLARIS_EMSGSIZE; out[0] = '\0'; return SOLARIS_OK; }
    size_t target = (size_t)length;
    if (method != XHTTP_TOKENISH) {
        if (target >= capacity) return SOLARIS_EMSGSIZE;
        memset(out, 'X', target); out[target] = '\0'; return SOLARIS_OK;
    }
    size_t n = (target * 5u + 3u) / 4u; /* ceil(target / 0.8) */
    if (n < 1u) n = 1u;
    if (n + 151u > capacity) return SOLARIS_EMSGSIZE;
    /* randStringFromCharset: bytes below 248 map uniformly to base62. */
    for (size_t i = 0u; i < n;) {
        uint8_t bytes[64];
        solaris_status_t rc = solaris_xhttp_random(crypto, bytes, sizeof(bytes));
        if (rc != SOLARIS_OK) return rc;
        for (size_t j = 0u; j < sizeof(bytes) && i < n; ++j)
            if (bytes[j] < 248u) out[i++] = base62[bytes[j] % 62u];
    }
    char adjust = 'X';
    for (unsigned iteration = 0u; iteration < 150u; ++iteration) {
        size_t current = solaris_xhttp_huffman_length(out, n);
        long diff = (long)current - (long)target;
        if (diff >= -2 && diff <= 2) break;
        if (diff < 0) { out[n++] = adjust; adjust = adjust == 'X' ? 'Z' : 'X'; }
        else if (n <= 1u) break;
        else --n;
    }
    out[n] = '\0'; return SOLARIS_OK;
}

solaris_status_t solaris_xhttp_session_id(const solaris_xhttp_config_t *config, const solaris_crypto_source_t *crypto,
    char *out, size_t capacity)
{
    int32_t length = 0;
    solaris_status_t rc = solaris_xhttp_between(crypto, config->session_length, &length);
    if (rc != SOLARIS_OK) return rc;
    size_t table = strlen(config->session_table);
    if (table != 0u && length > 0) {
        if ((size_t)length >= capacity) return SOLARIS_EMSGSIZE;
        for (int32_t i = 0; i < length; ++i) {
            uint64_t pick = 0u;
            rc = uniform(crypto, table, &pick);
            if (rc != SOLARIS_OK) return rc;
            out[i] = config->session_table[pick];
        }
        out[length] = '\0'; return SOLARIS_OK;
    }
    uint8_t uuid[16];
    if (capacity < 37u) return SOLARIS_EMSGSIZE;
    rc = solaris_xhttp_random(crypto, uuid, sizeof(uuid));
    if (rc != SOLARIS_OK) return rc;
    uuid[6] = (uint8_t)((uuid[6] & 0x0fu) | 0x40u); uuid[8] = (uint8_t)((uuid[8] & 0x3fu) | 0x80u);
    static const char hex[] = "0123456789abcdef";
    size_t used = 0u;
    for (size_t i = 0u; i < 16u; ++i) {
        if (i == 4u || i == 6u || i == 8u || i == 10u) out[used++] = '-';
        out[used++] = hex[uuid[i] >> 4]; out[used++] = hex[uuid[i] & 15u];
    }
    out[used] = '\0'; return SOLARIS_OK;
}

/* ---- Request builder: http.Header with Set/Add, then Chrome field order. */
typedef struct builder {
    solaris_xhttp_request_t *r;
    solaris_status_t rc;
} builder_t;
static char *store(builder_t *b, const char *text, size_t length)
{
    solaris_xhttp_request_t *r = b->r;
    if (b->rc != SOLARIS_OK) return NULL;
    if (length >= sizeof(r->text) - r->text_used) { b->rc = SOLARIS_EMSGSIZE; return NULL; }
    char *at = r->text + r->text_used;
    memcpy(at, text, length); at[length] = '\0'; r->text_used += length + 1u;
    return at;
}
static unsigned rank(const char *name)
{
    static const char *const order[] = {"content-length", "pragma", "cache-control", "sec-ch-ua-platform",
        "user-agent", "sec-ch-ua", "content-type", "dnt", "sec-ch-ua-mobile", "accept", "sec-fetch-site",
        "sec-fetch-mode", "sec-fetch-dest", "referer", "accept-language"};
    for (unsigned i = 0u; i < sizeof(order) / sizeof(*order); ++i)
        if (!strcmp(order[i], name)) return i;
    if (!strcmp(name, "cookie")) return 90u;
    if (!strcmp(name, "priority")) return 91u;
    return 50u;
}
/* Names are HTTP tokens; HTTP/2 carries them in lowercase. */
static void set(builder_t *b, const char *name, const char *value, int replace)
{
    solaris_xhttp_request_t *r = b->r;
    char lower[XHTTP_KEY_MAX + 8];
    size_t length = strlen(name);
    if (length >= sizeof(lower)) { b->rc = SOLARIS_EMSGSIZE; return; }
    for (size_t i = 0u; i <= length; ++i) lower[i] = (char)(name[i] >= 'A' && name[i] <= 'Z' ? name[i] - 'A' + 'a' : name[i]);
    for (size_t i = 0u; i < r->entry_count; ++i)
        if (!strcmp(r->entries[i].name, lower)) {
            if (replace) { char *v = store(b, value, strlen(value)); if (v != NULL) r->entries[i].value = v; }
            return;
        }
    if (r->entry_count == sizeof(r->entries) / sizeof(*r->entries)) { b->rc = SOLARIS_EMSGSIZE; return; }
    const char *stored = store(b, lower, length);
    char *data = store(b, value, strlen(value));
    if (stored == NULL || data == NULL) return;
    r->entries[r->entry_count].name = stored; r->entries[r->entry_count].value = data;
    r->entries[r->entry_count].rank = rank(stored);
    r->entry_count++;
}
/* req.AddCookie: name=value appended to one Cookie field with "; ". */
static void cookie(builder_t *b, const char *name, const char *value)
{
    solaris_xhttp_request_t *r = b->r;
    size_t n = strlen(name), v = strlen(value), need = (r->cookie_length ? 2u : 0u) + n + 1u + v;
    if (need >= sizeof(r->cookie) - r->cookie_length) { b->rc = SOLARIS_EMSGSIZE; return; }
    char *at = r->cookie + r->cookie_length;
    if (r->cookie_length) { *at++ = ';'; *at++ = ' '; }
    memcpy(at, name, n); at[n] = '='; memcpy(at + n + 1u, value, v);
    r->cookie_length += need; r->cookie[r->cookie_length] = '\0';
}

/* utils.TryDefaultHeadersWith(header, "fetch") for the pinned Chrome 159:
 * the Windows UA and GREASE brand list Xray derives for major version 159. */
static void masquerade(builder_t *b)
{
    set(b, "sec-ch-ua", "\"Google Chrome\";v=\"159\", \"Not/A)Brand\";v=\"8\", \"Chromium\";v=\"159\"", 1);
    set(b, "sec-ch-ua-mobile", "?0", 1);
    set(b, "sec-ch-ua-platform", "\"Windows\"", 1);
    set(b, "dnt", "1", 1);
    set(b, "user-agent", "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/159.0.0.0 Safari/537.36", 1);
    set(b, "accept-language", "en-US,en;q=0.9", 1);
    set(b, "sec-fetch-mode", "cors", 1);
    set(b, "sec-fetch-dest", "empty", 1);
    set(b, "sec-fetch-site", "same-origin", 1);
    set(b, "priority", "u=1, i", 0);
    set(b, "cache-control", "no-cache", 0);
    set(b, "pragma", "no-cache", 0);
    set(b, "accept", "*/*", 0);
}

/* url.Values: ParseQuery (invalid pairs skipped), Set, Encode (sorted). */
static int hexval(char c)
{ return c >= '0' && c <= '9' ? c - '0' : c >= 'a' && c <= 'f' ? c - 'a' + 10 : c >= 'A' && c <= 'F' ? c - 'A' + 10 : -1; }
static int unescape(const char *text, size_t length, char *out, size_t capacity)
{
    size_t used = 0u;
    for (size_t i = 0u; i < length; ++i) {
        char c = text[i];
        if (c == '%') {
            if (length - i < 3u || hexval(text[i + 1u]) < 0 || hexval(text[i + 2u]) < 0) return 0;
            c = (char)(hexval(text[i + 1u]) << 4 | hexval(text[i + 2u])); i += 2u;
        } else if (c == '+') c = ' ';
        if (used + 1u >= capacity) return 0;
        out[used++] = c;
    }
    out[used] = '\0'; return 1;
}
static size_t escape(const char *text, char *out, size_t capacity)
{
    static const char hex[] = "0123456789ABCDEF";
    size_t used = 0u;
    for (const unsigned char *p = (const unsigned char *)text; *p != '\0'; ++p) {
        int keep = (*p >= 'a' && *p <= 'z') || (*p >= 'A' && *p <= 'Z') || (*p >= '0' && *p <= '9') ||
            *p == '-' || *p == '_' || *p == '.' || *p == '~';
        if (used + 4u >= capacity) return SIZE_MAX;
        if (keep) out[used++] = (char)*p;
        else if (*p == ' ') out[used++] = '+';
        else { out[used++] = '%'; out[used++] = hex[*p >> 4]; out[used++] = hex[*p & 15u]; }
    }
    out[used] = '\0'; return used;
}
static void query_parse(solaris_xhttp_request_t *r, const char *raw)
{
    r->query_count = 0u;
    while (*raw != '\0' && r->query_count < 16u) {
        const char *end = strchr(raw, '&');
        size_t length = end != NULL ? (size_t)(end - raw) : strlen(raw);
        const char *equals = memchr(raw, '=', length);
        size_t klen = equals != NULL ? (size_t)(equals - raw) : length;
        if (length != 0u && memchr(raw, ';', length) == NULL &&
            unescape(raw, klen, r->query[r->query_count].key, sizeof(r->query[0].key)) &&
            unescape(equals != NULL ? equals + 1 : raw + length, equals != NULL ? length - klen - 1u : 0u,
                r->query[r->query_count].value, sizeof(r->query[0].value))) r->query_count++;
        if (end == NULL) break;
        raw = end + 1;
    }
}
static void query_set(builder_t *b, const char *key, const char *value)
{
    solaris_xhttp_request_t *r = b->r;
    size_t kept = 0u;
    for (size_t i = 0u; i < r->query_count; ++i)
        if (strcmp(r->query[i].key, key)) {
            if (kept != i) r->query[kept] = r->query[i];
            kept++;
        }
    r->query_count = kept;
    if (r->query_count == 16u || strlen(key) >= sizeof(r->query[0].key) || strlen(value) >= sizeof(r->query[0].value)) {
        b->rc = SOLARIS_EMSGSIZE; return;
    }
    memcpy(r->query[r->query_count].key, key, strlen(key) + 1u);
    memcpy(r->query[r->query_count].value, value, strlen(value) + 1u);
    r->query_count++;
}
static size_t query_encode(solaris_xhttp_request_t *r, char *out, size_t capacity)
{
    /* Encode sorts keys; one key's values keep their order. */
    size_t order[16];
    for (size_t i = 0u; i < r->query_count; ++i) {
        size_t j = i;
        while (j != 0u && strcmp(r->query[order[j - 1u]].key, r->query[i].key) > 0) { order[j] = order[j - 1u]; --j; }
        order[j] = i;
    }
    size_t used = 0u;
    out[0] = '\0';
    for (size_t k = 0u; k < r->query_count; ++k) {
        size_t i = order[k];
        if (used != 0u) { if (used + 1u >= capacity) return SIZE_MAX; out[used++] = '&'; }
        size_t n = escape(r->query[i].key, out + used, capacity - used);
        if (n == SIZE_MAX || used + n + 1u >= capacity) return SIZE_MAX;
        used += n; out[used++] = '=';
        n = escape(r->query[i].value, out + used, capacity - used);
        if (n == SIZE_MAX) return SIZE_MAX;
        used += n;
    }
    out[used] = '\0'; return used;
}

static size_t base64url(const uint8_t *data, size_t length, char *out, size_t capacity)
{
    static const char alphabet[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    if (length > (capacity - 1u) / 4u * 3u) return SIZE_MAX;
    size_t used = 0u;
    for (size_t i = 0u; i < length; i += 3u) {
        uint32_t v = (uint32_t)data[i] << 16;
        if (i + 1u < length) v |= (uint32_t)data[i + 1u] << 8;
        if (i + 2u < length) v |= data[i + 2u];
        out[used++] = alphabet[v >> 18 & 63u]; out[used++] = alphabet[v >> 12 & 63u];
        if (i + 1u < length) out[used++] = alphabet[v >> 6 & 63u];
        if (i + 2u < length) out[used++] = alphabet[v & 63u];
    }
    out[used] = '\0'; return used;
}
static void append_path(char *path, size_t capacity, const char *value, builder_t *b)
{
    /* appendToPath */
    size_t length = strlen(path), extra = strlen(value) + (length != 0u && path[length - 1u] == '/' ? 0u : 1u);
    if (extra >= capacity - length) { b->rc = SOLARIS_EMSGSIZE; return; }
    if (length == 0u || path[length - 1u] != '/') path[length++] = '/';
    memcpy(path + length, value, strlen(value) + 1u);
}
/* ApplyMetaToRequest for one value. */
static void meta(builder_t *b, uint32_t placement, const char *key, const char *value, char *path, size_t capacity, int *query)
{
    if (value == NULL || value[0] == '\0') return;
    if (placement == XHTTP_PATH) append_path(path, capacity, value, b);
    else if (placement == XHTTP_QUERY) { query_set(b, key, value); *query = 1; }
    else if (placement == XHTTP_HEADER) set(b, key, value, 1);
    else if (placement == XHTTP_COOKIE) cookie(b, key, value);
}
static void data(builder_t *b, const solaris_xhttp_config_t *config, const solaris_crypto_source_t *crypto,
    const solaris_xhttp_target_t *target)
{
    solaris_xhttp_request_t *r = b->r;
    size_t encoded = base64url(target->data, target->data_length, r->encoded, sizeof(r->encoded));
    if (encoded == SIZE_MAX) { b->rc = SOLARIS_EMSGSIZE; return; }
    for (size_t offset = 0u, index = 0u; offset < encoded && b->rc == SOLARIS_OK; ++index) {
        int32_t size = 0;
        solaris_status_t rc = solaris_xhttp_between(crypto, config->chunk, &size);
        if (rc != SOLARIS_OK) { b->rc = rc; return; }
        size_t piece = size <= 0 ? 1u : (size_t)size;
        if (piece > encoded - offset) piece = encoded - offset;
        char name[XHTTP_KEY_MAX + 24];
        (void)snprintf(name, sizeof(name), config->data_placement == XHTTP_HEADER ? "%s-%zu" : "%s_%zu", config->data_key, index);
        char saved = r->encoded[offset + piece];
        r->encoded[offset + piece] = '\0';
        if (config->data_placement == XHTTP_HEADER) set(b, name, r->encoded + offset, 1);
        else cookie(b, name, r->encoded + offset);
        r->encoded[offset + piece] = saved;
        offset += piece;
    }
}

solaris_status_t solaris_xhttp_request_build(const solaris_xhttp_config_t *config, const char *authority,
    const solaris_crypto_source_t *crypto, const solaris_xhttp_target_t *target, solaris_xhttp_request_t *r)
{
    builder_t builder = {r, SOLARIS_OK}, *b = &builder;
    r->count = r->entry_count = r->text_used = r->cookie_length = r->query_count = 0u;
    r->cookie[0] = '\0';
    /* GetRequestHeader: configured headers, then the masquerade. */
    for (size_t i = 0u; i < config->header_count; ++i) {
        const char *name = config->header_text + config->headers[i].name, *value = config->header_text + config->headers[i].value;
        size_t length = strlen(value);
        if (strcmp(name, "cookie")) set(b, name, value, 1);
        else if (length >= sizeof(r->cookie)) return SOLARIS_EMSGSIZE;
        else { memcpy(r->cookie, value, length + 1u); r->cookie_length = length; }
    }
    if (config->masquerade) masquerade(b);
    if (target->data != NULL && (config->data_placement == XHTTP_HEADER || config->data_placement == XHTTP_COOKIE))
        data(b, config, crypto, target);
    /* ApplyXPaddingToRequest; the URL still lacks session/seq metadata. */
    enum { PATH_CAPACITY = XHTTP_PATH_MAX + 128, URL_CAPACITY = XHTTP_PATH_MAX + XHTTP_HOST_MAX + 32 };
    char *path = r->scratch, *url = r->scratch + PATH_CAPACITY, *pad = url + URL_CAPACITY;
    size_t pad_capacity = sizeof(r->scratch) - PATH_CAPACITY - URL_CAPACITY;
    int32_t length = 0;
    solaris_status_t rc = solaris_xhttp_between(crypto, config->padding, &length);
    if (rc == SOLARIS_OK) rc = solaris_xhttp_padding(crypto, config->padding_method, length, pad, pad_capacity);
    if (rc != SOLARIS_OK) return rc;
    (void)snprintf(url, URL_CAPACITY, "https://%s%s?", authority, config->path);
    int query = 0;
    if (config->query[0] != '\0') query_parse(r, config->query);
    char *referer = r->encoded; /* free again after the uplink data pieces */
    if (!config->obfs || config->padding_placement == XHTTP_QUERY_IN_HEADER) {
        const char *k = config->obfs ? config->padding_key : "x_padding";
        int n = snprintf(referer, sizeof(r->encoded), "%s%s=%s", url, k, pad);
        if (n < 0 || (size_t)n >= sizeof(r->encoded)) return SOLARIS_EMSGSIZE;
        set(b, config->obfs ? config->padding_header : "Referer", referer, 1);
    } else if (config->padding_placement == XHTTP_HEADER) set(b, config->padding_header, pad, 1);
    else if (config->padding_placement == XHTTP_COOKIE) cookie(b, config->padding_key, pad);
    else { query_set(b, config->padding_key, pad); query = 1; }
    memcpy(path, config->path, strlen(config->path) + 1u);
    meta(b, config->session_placement, config->session_key, target->session, path, PATH_CAPACITY, &query);
    meta(b, config->seq_placement, config->seq_key, target->seq, path, PATH_CAPACITY, &query);
    if (target->grpc && !config->no_grpc) set(b, "Content-Type", "application/grpc", 1);
    const char *method = target->method != NULL ? target->method : "GET";
    if (target->content_length > 0 || (target->content_length == 0 &&
        (!strcmp(method, "POST") || !strcmp(method, "PUT") || !strcmp(method, "PATCH")))) {
        char number[24];
        (void)snprintf(number, sizeof(number), "%lld", (long long)target->content_length);
        set(b, "content-length", number, 1);
    }
    if (r->cookie_length != 0u) set(b, "cookie", r->cookie, 1);
    /* :path is the escaped path and the raw or re-encoded query. */
    char *full = r->encoded; /* the Referer value is already stored */
    size_t used = strlen(path);
    memcpy(full, path, used + 1u);
    if (query) {
        full[used] = '?';
        if (query_encode(r, full + used + 1u, sizeof(r->encoded) - used - 1u) == SIZE_MAX) return SOLARIS_EMSGSIZE;
        if (full[used + 1u] == '\0') full[used] = '\0';
    } else if (config->query[0] != '\0') {
        if (used + 1u + strlen(config->query) >= sizeof(r->encoded)) return SOLARIS_EMSGSIZE;
        full[used] = '?'; memcpy(full + used + 1u, config->query, strlen(config->query) + 1u);
    }
    const char *pseudo[4][2] = {{":method", method}, {":authority", authority}, {":scheme", "https"}, {":path", full}};
    for (size_t i = 0u; i < 4u; ++i) {
        const char *name = store(b, pseudo[i][0], strlen(pseudo[i][0]));
        const char *value = store(b, pseudo[i][1], strlen(pseudo[i][1]));
        if (name == NULL || value == NULL) return b->rc;
        r->fields[r->count++] = (solaris_http2_header_t){name, value, 0};
    }
    if (b->rc != SOLARIS_OK) return b->rc;
    /* Stable order by Chrome rank; unknown names keep insertion order. */
    for (unsigned level = 0u; level <= 91u; ++level)
        for (size_t i = 0u; i < r->entry_count; ++i)
            if (r->entries[i].rank == level) {
                if (r->count == sizeof(r->fields) / sizeof(*r->fields)) return SOLARIS_EMSGSIZE;
                r->fields[r->count++] = (solaris_http2_header_t){r->entries[i].name, r->entries[i].value, 0};
            }
    return SOLARIS_OK;
}
