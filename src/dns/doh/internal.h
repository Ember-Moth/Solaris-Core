#ifndef SOLARIS_DOH_INTERNAL_H
#define SOLARIS_DOH_INTERNAL_H
#include "dns/doh/client.h"
#include <nghttp2/nghttp2.h>

typedef struct doh_connection doh_connection_t;
struct solaris_doh_client {
    solaris_scope_t scope;
    solaris_scope_t *parent;
    solaris_deferred_t pump;
    solaris_doh_options_t options;
    char identity[254], authority[512], path[1025];
    solaris_doh_query_t *queries;
    doh_connection_t *connections, *active;
    size_t query_count, queued_bytes, connection_count;
    solaris_status_t close_status;
    int closing;
};
struct solaris_doh_query {
    solaris_scope_t scope;
    solaris_scope_t *parent;
    solaris_doh_client_t *client;
    solaris_doh_query_t *next;
    doh_connection_t *connection;
    solaris_deadline_t *deadline;
    const solaris_dns_wire_t *query;
    solaris_dns_wire_t *response;
    solaris_buffer_t *request, *body;
    char *path;
    char content_length_text[24];
    size_t charge, request_offset, body_size, header_bytes, header_count;
    uint64_t deadline_ns, content_length;
    int32_t stream_id;
    uint32_t method, informational;
    int settled, delivering, accepted, final_headers, trailers, status_seen,
        type_seen, age_seen, length_seen, media_valid;
    solaris_doh_result_t result;
    solaris_doh_done_fn done;
    void *context;
};
struct doh_connection {
    solaris_scope_t scope;
    solaris_doh_client_t *client;
    doh_connection_t *next;
    solaris_stream_t *wire;
    solaris_buffer_t *output;
    nghttp2_session *session;
    size_t codec_used, streams;
    int ready, closing, goaway, write_pending;
    int32_t last_stream_id;
    solaris_status_t status;
};

void doh_schedule(solaris_doh_client_t *client);
void doh_query_settle(solaris_doh_query_t *query, solaris_status_t status);
void doh_query_reset(solaris_doh_query_t *query);
void doh_query_complete_body(solaris_doh_query_t *query);
void doh_connection_close(doh_connection_t *connection, solaris_status_t status);
solaris_status_t doh_connection_create(solaris_doh_client_t *client, doh_connection_t **out);
solaris_status_t doh_connection_submit(doh_connection_t *connection, solaris_doh_query_t *query);
void doh_connection_pump(doh_connection_t *connection);
int doh_view_equal(const solaris_dns_lookup_view_t *a, const solaris_dns_lookup_view_t *b);
#endif
