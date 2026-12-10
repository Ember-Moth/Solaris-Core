#include "dns/doh/internal.h"
#include <assert.h>
#include <stdio.h>
#include <string.h>

static void decide(solaris_doh_query_t *query, solaris_status_t status)
{
    if (query->settled) return;
    uint64_t now = solaris_executor_now_ns(query->scope.owner);
    query->settled = 1; query->result.status = status; query->result.completed_ns = now;
    query->result.duration_ns = now >= query->result.started_ns ? now - query->result.started_ns : 0;
}
void doh_query_settle(solaris_doh_query_t *query, solaris_status_t status, uint32_t reset_code)
{
    if (query->settled) return;
    decide(query, status); query->reset_code = reset_code; solaris_scope_cancel(&query->scope);
}
static void cancelled(void *context)
{
    solaris_doh_query_t *query = context;
    decide(query, SOLARIS_ECANCELLED);
    doh_connection_detach(query, query->reset_code ? query->reset_code : NGHTTP2_CANCEL);
    doh_client_unlink(query);
    if (query->deadline) solaris_deadline_cancel(query->deadline);
}
static void destroyed(void *context)
{
    solaris_doh_query_t *query = context;
    assert(!query->stream && !query->deadline && !query->linked);
    if (query->result.status == SOLARIS_OK && query->accepted &&
        (!solaris_executor_accepting(query->scope.owner) ||
         solaris_executor_generation(query->scope.owner) != query->scope.generation))
        query->result.status = SOLARIS_ECANCELLED;
    query->result.response = query->result.status == SOLARIS_OK ? query->response : NULL;
    query->delivering = 1;
    if (query->accepted) query->done(query->context, query, &query->result);
    solaris_scope_t *parent = query->parent, *client_scope = query->held ? &query->client->scope : NULL;
    solaris_dns_wire_release(query->query); solaris_dns_wire_release(query->response);
    solaris_buffer_release(query->request); solaris_memory_free(query->target); solaris_memory_free(query->body);
    solaris_memory_free(query);
    if (parent) solaris_scope_release(parent);
    if (client_scope) solaris_scope_release(client_scope);
}
static void deadline(void *context, solaris_status_t status)
{
    solaris_doh_query_t *query = context; query->deadline = NULL;
    if (status == SOLARIS_OK) doh_query_settle(query, SOLARIS_ETIMEDOUT, NGHTTP2_CANCEL);
    solaris_scope_release(&query->scope);
}
static uint64_t delay_ms(uint64_t now, uint64_t deadline_ns) { return (deadline_ns - now - 1) / UINT64_C(1000000) + 1; }

solaris_status_t solaris_doh_query_start(solaris_doh_client_t *client, const solaris_dns_wire_t *wire,
    const solaris_doh_query_options_t *options, solaris_doh_done_fn done, void *context, solaris_doh_query_t **out)
{
    if (out) *out = NULL;
    if (!out || !client || !wire || !options || !done || (options->method != SOLARIS_DOH_POST && options->method != SOLARIS_DOH_GET) ||
        (solaris_dns_wire_header(wire)->flags & SOLARIS_DNS_QR) || options->view.role < SOLARIS_DNS_ROUTE_TARGET ||
        options->view.role > SOLARIS_DNS_CLIENT_QUERY) return SOLARIS_EINVAL;
    solaris_executor_t *owner = client->scope.owner;
    if (!solaris_executor_is_owner(owner) || (options->parent_scope && options->parent_scope->owner != owner)) return SOLARIS_ETHREAD;
    if (client->closing) return SOLARIS_ECLOSED;
    if (options->parent_scope && (options->parent_scope->cancelled || options->parent_scope->finishing)) return SOLARIS_ECLOSED;
    const solaris_dns_lookup_view_t *view = &client->options.view;
    if (options->view.resolver_revision != view->resolver_revision || options->view.network_revision != view->network_revision ||
        options->view.selection_revision != view->selection_revision) return SOLARIS_EINVAL;
    uint64_t now = solaris_executor_now_ns(owner);
    if (!options->deadline_ns || options->deadline_ns <= now) return SOLARIS_ETIMEDOUT;
    uint64_t delay = delay_ms(now, options->deadline_ns);
    if (delay > UINT64_MAX / UINT64_C(1000000) || now > UINT64_MAX - delay * UINT64_C(1000000)) return SOLARIS_EOVERFLOW;
    size_t size = solaris_buffer_length(solaris_dns_wire_buffer(wire)), path_size = strlen(client->path);
    if (size > client->options.wire_limits.message_bytes) return SOLARIS_EMSGSIZE;
    size_t target_size = options->method == SOLARIS_DOH_GET ? path_size + 5u + doh_base64url_length(size) : path_size;
    /* Request header block: name/value octets plus HPACK's 32-byte entry allowance. */
    if (target_size + strlen(client->authority) + 256u > client->options.header_bytes_limit) return SOLARIS_EMSGSIZE;
    size_t charge = options->method == SOLARIS_DOH_GET ? target_size + 1u : size;
    if (client->query_count >= client->options.stream_limit ||
        charge > client->options.queued_bytes_limit - client->queued_bytes) return SOLARIS_EAGAIN;
    solaris_budget_t *budget = solaris_executor_budget(owner);
    solaris_doh_query_t *query = solaris_memory_allocate(budget, sizeof(*query));
    if (!query) return SOLARIS_ENOMEM;
    memset(query, 0, sizeof(*query));
    query->client = client; query->method = options->method; query->deadline_ns = options->deadline_ns;
    query->done = done; query->context = context; query->charge = charge; query->query = wire; solaris_dns_wire_retain(wire);
    query->result = (solaris_doh_result_t){.status = SOLARIS_ECANCELLED, .started_ns = now, .view = options->view};
    solaris_status_t rc = SOLARIS_OK;
    if (options->method == SOLARIS_DOH_POST) {
        rc = solaris_buffer_allocate(budget, size, &query->request);
        if (rc == SOLARIS_OK) {
            uint8_t *bytes = solaris_buffer_mutable_data(query->request);
            memcpy(bytes, solaris_buffer_data(solaris_dns_wire_buffer(wire)), size);
            bytes[0] = bytes[1] = 0; /* RFC 8484 section 4.1: cache-friendly zero ID upstream */
            rc = solaris_buffer_set_length(query->request, size);
            solaris_buffer_publish(query->request);
        }
    } else {
        /* GET: base64url(query with ID zero) in the target; two header octets are overridden. */
        uint8_t first[2] = {0, 0}, *copy = solaris_memory_allocate(budget, size);
        if (!copy) rc = SOLARIS_ENOMEM;
        else {
            memcpy(copy, solaris_buffer_data(solaris_dns_wire_buffer(wire)), size); memcpy(copy, first, 2);
            query->target = solaris_memory_allocate(budget, target_size + 1u);
            if (!query->target) rc = SOLARIS_ENOMEM;
            else {
                memcpy(query->target, client->path, path_size); memcpy(query->target + path_size, "?dns=", 5);
                size_t encoded = doh_base64url_encode(copy, size, query->target + path_size + 5u);
                query->target[path_size + 5u + encoded] = '\0';
            }
            solaris_memory_free(copy);
        }
    }
    if (rc == SOLARIS_OK) rc = solaris_scope_init(&query->scope, owner, cancelled, destroyed, query);
    if (rc != SOLARIS_OK) {
        /* The scope was never initialized: release by hand, no callback. */
        solaris_dns_wire_release(query->query); solaris_buffer_release(query->request);
        solaris_memory_free(query->target); solaris_memory_free(query); return rc;
    }
    solaris_scope_retain(&client->scope); query->held = 1;
    if (options->parent_scope) { query->parent = options->parent_scope; solaris_scope_retain(query->parent); }
    /* Preserve admission order: append at the tail (at most stream_limit entries). */
    query->linked = 1;
    if (!client->queries) client->queries = query;
    else {
        solaris_doh_query_t *tail = client->queries;
        while (tail->next) tail = tail->next;
        tail->next = query; query->previous = tail;
    }
    ++client->query_count; client->queued_bytes += charge;
    solaris_scope_retain(&query->scope);
    rc = solaris_deadline_start(owner, delay, deadline, query, &query->deadline);
    if (rc != SOLARIS_OK) { solaris_scope_release(&query->scope); doh_query_settle(query, rc, NGHTTP2_CANCEL); return rc; }
    query->accepted = 1; *out = query;
    doh_schedule(client);
    return SOLARIS_OK;
}
solaris_status_t solaris_doh_query_cancel(solaris_doh_query_t *query)
{
    if (!query) return SOLARIS_EINVAL;
    if (!solaris_executor_is_owner(query->scope.owner)) return SOLARIS_ETHREAD;
    if (query->delivering) return SOLARIS_ECLOSED;
    if (query->settled && query->result.status == SOLARIS_OK) {
        query->result.status = SOLARIS_ECANCELLED;
        query->result.completed_ns = solaris_executor_now_ns(query->scope.owner);
        query->result.duration_ns = query->result.completed_ns >= query->result.started_ns ?
            query->result.completed_ns - query->result.started_ns : 0;
    }
    doh_query_settle(query, SOLARIS_ECANCELLED, NGHTTP2_CANCEL); return SOLARIS_OK;
}
void doh_client_unlink(solaris_doh_query_t *query)
{
    if (!query->linked) return;
    solaris_doh_client_t *client = query->client;
    if (query->previous) query->previous->next = query->next; else client->queries = query->next;
    if (query->next) query->next->previous = query->previous;
    query->previous = query->next = NULL; query->linked = 0;
    --client->query_count; client->queued_bytes -= query->charge;
}

static void reset_response(solaris_doh_query_t *query)
{
    query->header_bytes = query->header_count = 0; query->status_code = 0; query->age = 0; query->content_length = 0;
    query->status_seen = query->type_seen = query->media_valid = query->age_seen = query->length_seen = query->encoding_seen = 0;
}
void doh_query_requeue(solaris_doh_query_t *query)
{
    reset_response(query); query->final_headers = 0; query->informational = 0; query->body_size = 0;
    query->result.http_status = 0; query->result.http_age = 0;
    query->state = DOH_QUERY_WAITING; doh_schedule(query->client);
}
size_t doh_query_request(solaris_doh_query_t *query, nghttp2_nv *headers, char length_text[24])
{
    solaris_doh_client_t *client = query->client; size_t n = 0;
    const char *method = query->method == SOLARIS_DOH_GET ? "GET" : "POST", *target = query->target ? query->target : client->path;
#define DOH_NV(name, value) headers[n++] = (nghttp2_nv){(uint8_t *)(name), (uint8_t *)(value), sizeof(name) - 1u, strlen(value), NGHTTP2_NV_FLAG_NONE}
    DOH_NV(":method", method); DOH_NV(":scheme", "https"); DOH_NV(":authority", client->authority);
    DOH_NV(":path", target); DOH_NV("accept", SOLARIS_DOH_MEDIA_TYPE);
    if (query->method == SOLARIS_DOH_POST) {
        (void)snprintf(length_text, 24, "%zu", solaris_buffer_length(query->request));
        DOH_NV("content-type", SOLARIS_DOH_MEDIA_TYPE); DOH_NV("content-length", length_text);
    }
#undef DOH_NV
    return n;
}

/* Header-block events. Each returns nonzero after it has settled the query. */
static int fail(solaris_doh_query_t *query, solaris_status_t status, uint32_t code)
{ doh_query_settle(query, status, code); return -1; }
static int named(const uint8_t *name, size_t length, const char *expected)
{ return length == strlen(expected) && !memcmp(name, expected, length); }
int doh_query_begin_block(solaris_doh_query_t *query)
{
    /* RFC 8484 defines no trailer semantics; refusing them keeps one fixed message shape. */
    if (query->final_headers) return fail(query, SOLARIS_EIO, NGHTTP2_PROTOCOL_ERROR);
    reset_response(query); return 0;
}
int doh_query_header(solaris_doh_query_t *query, const uint8_t *name, size_t name_length,
    const uint8_t *value, size_t value_length)
{
    const solaris_doh_options_t *options = &query->client->options;
    if (++query->header_count > options->header_count_limit || name_length > options->header_bytes_limit ||
        value_length > options->header_bytes_limit ||
        query->header_bytes + name_length + value_length + 32u > options->header_bytes_limit)
        return fail(query, SOLARIS_EMSGSIZE, NGHTTP2_ENHANCE_YOUR_CALM);
    query->header_bytes += name_length + value_length + 32u;
    if (named(name, name_length, ":status")) {
        if (query->status_seen || value_length != 3 || value[0] < '1' || value[0] > '5' ||
            value[1] < '0' || value[1] > '9' || value[2] < '0' || value[2] > '9') return fail(query, SOLARIS_EIO, NGHTTP2_PROTOCOL_ERROR);
        query->status_seen = 1; query->status_code = (unsigned)(value[0] - '0') * 100u + (unsigned)(value[1] - '0') * 10u + (unsigned)(value[2] - '0');
    } else if (named(name, name_length, "content-type")) {
        if (query->type_seen) return fail(query, SOLARIS_EIO, NGHTTP2_PROTOCOL_ERROR);
        query->type_seen = 1; query->media_valid = doh_media_type_valid((const char *)value, value_length);
    } else if (named(name, name_length, "content-length")) {
        if (query->length_seen || doh_parse_length((const char *)value, value_length, &query->content_length) != SOLARIS_OK)
            return fail(query, SOLARIS_EIO, NGHTTP2_PROTOCOL_ERROR);
        query->length_seen = 1;
    } else if (named(name, name_length, "age")) {
        if (query->age_seen || doh_parse_age((const char *)value, value_length, &query->age) != SOLARIS_OK)
            return fail(query, SOLARIS_EIO, NGHTTP2_PROTOCOL_ERROR);
        query->age_seen = 1;
    } else if (named(name, name_length, "content-encoding")) {
        /* No Accept-Encoding is ever sent; a coded body is not a DNS message. */
        query->encoding_seen = 1;
    }
    return 0;
}
int doh_query_end_block(solaris_doh_query_t *query, int end_stream)
{
    if (!query->status_seen) return fail(query, SOLARIS_EIO, NGHTTP2_PROTOCOL_ERROR);
    if (query->status_code / 100u == 1u) {
        if (end_stream || query->status_code == 101u || ++query->informational > DOH_MAX_INFORMATIONAL)
            return fail(query, SOLARIS_EIO, NGHTTP2_PROTOCOL_ERROR);
        reset_response(query); return 0; /* interim response: wait for the final status */
    }
    query->final_headers = 1; query->result.http_status = (uint16_t)query->status_code;
    query->result.http_age = query->age_seen ? query->age : 0;
    /* Redirects (3xx), 204, 4xx and 5xx all fail: nothing is followed or retried. */
    if (query->status_code != 200u) return fail(query, SOLARIS_EIO, NGHTTP2_CANCEL);
    if (!query->type_seen || !query->media_valid || query->encoding_seen) return fail(query, SOLARIS_EIO, NGHTTP2_CANCEL);
    if (query->length_seen && query->content_length > query->client->options.wire_limits.message_bytes)
        return fail(query, SOLARIS_EMSGSIZE, NGHTTP2_CANCEL);
    if (end_stream) { doh_query_end_stream(query); return query->settled ? -1 : 0; }
    return 0;
}
int doh_query_data(solaris_doh_query_t *query, const uint8_t *data, size_t length)
{
    size_t limit = query->client->options.wire_limits.message_bytes;
    if (!query->final_headers) return fail(query, SOLARIS_EIO, NGHTTP2_PROTOCOL_ERROR);
    if (length > limit - query->body_size) return fail(query, SOLARIS_EMSGSIZE, NGHTTP2_CANCEL);
    size_t needed = query->body_size + length;
    if (needed > query->body_capacity) {
        size_t capacity = query->body_capacity ? query->body_capacity * 2u : 1024u;
        if (query->length_seen && query->content_length >= needed) capacity = (size_t)query->content_length;
        if (capacity < needed) capacity = needed;
        if (capacity > limit) capacity = limit;
        uint8_t *body = solaris_memory_allocate(solaris_executor_budget(query->scope.owner), capacity);
        if (!body) return fail(query, SOLARIS_ENOMEM, NGHTTP2_CANCEL);
        if (query->body_size) memcpy(body, query->body, query->body_size);
        solaris_memory_free(query->body); query->body = body; query->body_capacity = capacity;
    }
    if (length) memcpy(query->body + query->body_size, data, length);
    query->body_size += length; return 0;
}
void doh_query_end_stream(solaris_doh_query_t *query)
{
    solaris_budget_t *budget = solaris_executor_budget(query->scope.owner);
    const solaris_doh_options_t *options = &query->client->options;
    if (!query->final_headers || (query->length_seen && query->content_length != query->body_size)) {
        doh_query_settle(query, SOLARIS_EIO, NGHTTP2_PROTOCOL_ERROR); return;
    }
    solaris_dns_wire_t *parsed = NULL, *final = NULL; solaris_buffer_t *aged = NULL;
    solaris_status_t rc = query->body_size ? solaris_dns_wire_parse(budget, query->body, query->body_size,
        &options->wire_limits, &parsed, NULL) : SOLARIS_EIO;
    /* The request carried ID zero, so only ID zero can answer it. */
    if (rc == SOLARIS_OK && solaris_dns_wire_header(parsed)->id != 0) rc = SOLARIS_EINVAL;
    if (rc == SOLARIS_OK && (solaris_dns_wire_header(parsed)->flags & SOLARIS_DNS_TC)) rc = SOLARIS_EIO;
    if (rc == SOLARIS_OK)
        rc = solaris_dns_wire_rewrite_aged(parsed, budget, solaris_dns_wire_header(query->query)->id, query->result.http_age, &aged);
    if (rc == SOLARIS_OK)
        rc = solaris_dns_wire_parse(budget, solaris_buffer_data(aged), solaris_buffer_length(aged), &options->wire_limits, &final, NULL);
    if (rc == SOLARIS_OK) rc = solaris_dns_wire_validate_reply(query->query, final);
    solaris_dns_wire_release(parsed); solaris_buffer_release(aged);
    if (rc != SOLARIS_OK) { solaris_dns_wire_release(final); doh_query_settle(query, rc, NGHTTP2_CANCEL); return; }
    query->response = final; doh_query_settle(query, SOLARIS_OK, NGHTTP2_CANCEL);
}
