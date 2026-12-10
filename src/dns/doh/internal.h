#ifndef SOLARIS_DOH_INTERNAL_H
#define SOLARIS_DOH_INTERNAL_H
#include "dns/doh/client.h"
#include "dns/doh/parse.h"
#include <nghttp2/nghttp2.h>

/* Everything below belongs to one owner executor. nghttp2 sessions are touched
 * only by that thread: nghttp2_session_mem_recv2 runs from the TLS on_data
 * callback, nghttp2_session_mem_send2 only from the connection's deferred flush
 * node, never from inside an nghttp2 callback. A session is deleted only by the
 * connection scope's deferred done, after TLS and every timer have finished. */
#define DOH_MAX_CONNECTIONS 2u   /* active + one draining after GOAWAY */
#define DOH_MAX_INFORMATIONAL 8u /* 1xx blocks tolerated before the final status */
#define DOH_MAX_PUSH 8u          /* refused PUSH_PROMISEs tolerated per connection */
#define DOH_MAX_ATTEMPTS 2u      /* original + one GOAWAY-proven-unprocessed retry */
#define DOH_MIN_PENDING_WRITE (32u * 1024u)
#define DOH_MIN_CODEC_BYTES (128u * 1024u)

typedef struct doh_connection doh_connection_t;
typedef struct doh_stream doh_stream_t;
enum { DOH_QUERY_WAITING = 0, DOH_QUERY_SUBMITTED = 1 };

struct solaris_doh_client {
    solaris_scope_t scope;
    solaris_scope_t *parent;
    solaris_deferred_t pump;
    solaris_doh_options_t options; /* owned copy; strings below, trust retained */
    char identity[254], authority[SOLARIS_DOH_MAX_AUTHORITY + 1u], path[SOLARIS_DOH_MAX_PATH + 1u];
    solaris_doh_query_t *queries; /* accepted and unsettled, in admission order */
    doh_connection_t *connections;
    size_t query_count, queued_bytes, connection_count;
    solaris_status_t close_status;
    int closing;
};
struct solaris_doh_query {
    solaris_scope_t scope;
    solaris_scope_t *parent;
    solaris_doh_client_t *client;
    solaris_doh_query_t *next, *previous;
    doh_stream_t *stream;
    solaris_deadline_t *deadline;
    const solaris_dns_wire_t *query;
    solaris_dns_wire_t *response;
    solaris_buffer_t *request; /* POST body: the query octets with DNS ID zero */
    char *target;              /* :path value, GET carries ?dns= */
    uint8_t *body;
    size_t charge, body_size, body_capacity, header_bytes, header_count;
    uint64_t content_length, deadline_ns;
    uint32_t method, informational, age, state, reset_code;
    unsigned status_code;
    int settled, delivering, accepted, linked, held, final_headers, status_seen, type_seen,
        media_valid, age_seen, length_seen, encoding_seen;
    solaris_doh_result_t result;
    solaris_doh_done_fn done;
    void *context;
};
/* Connection-owned nghttp2 stream record. nghttp2 retains it as stream user data
 * and data-provider source until on_stream_close, which may be later than the
 * query it served; query is NULL once the query detached or was retried. */
struct doh_stream {
    doh_stream_t *next;
    doh_connection_t *connection;
    solaris_doh_query_t *query;
    const solaris_buffer_t *body;
    size_t offset;
    int32_t id;
    int remote_ended, unprocessed;
};
struct doh_connection {
    solaris_scope_t scope;
    solaris_doh_client_t *client;
    doh_connection_t *next;
    solaris_stream_t *wire;
    nghttp2_session *session;
    nghttp2_mem mem;
    solaris_buffer_t *output; /* serialized octets awaiting stream admission */
    solaris_deadline_t *tick;
    solaris_deferred_t flush;
    doh_stream_t *streams;
    size_t codec_used, stream_count, pushes;
    uint64_t last_receive_ns, idle_since_ns, ping_sent_ns, ping_counter, tick_ms, opened_ns;
    solaris_status_t status;
    int ready, peer_settings, closing, goaway, ping_outstanding, in_flush;
};

/* client.c */
void doh_schedule(solaris_doh_client_t *client);
void doh_client_fail_waiting(solaris_doh_client_t *client, solaris_status_t status);
/* query.c */
void doh_client_unlink(solaris_doh_query_t *query);
void doh_query_settle(solaris_doh_query_t *query, solaris_status_t status, uint32_t reset_code);
void doh_query_requeue(solaris_doh_query_t *query);
int doh_query_begin_block(solaris_doh_query_t *query);
int doh_query_header(solaris_doh_query_t *query, const uint8_t *name, size_t name_length,
    const uint8_t *value, size_t value_length);
int doh_query_end_block(solaris_doh_query_t *query, int end_stream);
int doh_query_data(solaris_doh_query_t *query, const uint8_t *data, size_t length);
void doh_query_end_stream(solaris_doh_query_t *query);
size_t doh_query_request(solaris_doh_query_t *query, nghttp2_nv *headers, char length_text[24]);
/* connection.c */
solaris_status_t doh_connection_create(solaris_doh_client_t *client);
solaris_status_t doh_connection_submit(doh_connection_t *connection, solaris_doh_query_t *query);
int doh_connection_usable(const doh_connection_t *connection);
void doh_connection_fail(doh_connection_t *connection, solaris_status_t status);
void doh_connection_detach(solaris_doh_query_t *query, uint32_t reset_code);
#endif
