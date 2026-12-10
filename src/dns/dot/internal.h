#ifndef SOLARIS_DOT_INTERNAL_H
#define SOLARIS_DOT_INTERNAL_H
#include "dns/dot/client.h"

enum { DOT_ENTRY_UNSUBMITTED = 0, DOT_ENTRY_WRITING = 1, DOT_ENTRY_SENT = 2 };
enum { DOT_DEFAULT_PIPELINE = 16, DOT_MAX_PIPELINE = 128, DOT_DEFAULT_QUEUE = 256, DOT_MAX_QUEUE = 4096,
       DOT_MAX_CONNECTIONS = 2, DOT_MAX_ATTEMPTS = 2 };
#define DOT_DEFAULT_CONNECT_MS UINT64_C(5000)
#define DOT_DEFAULT_IDLE_MS UINT64_C(30000)

typedef struct dot_connection dot_connection_t;
typedef struct dot_entry dot_entry_t;
/* One wire query outstanding on a connection. The query link is dropped when
 * the query ends (abandoned); the entry remains until its response, the
 * connection's end, and its write completion. */
struct dot_entry {
    dot_entry_t *next; /* connection order = write order */
    dot_connection_t *connection;
    solaris_dot_query_t *query; /* NULL once abandoned */
    solaris_buffer_t *frame;    /* length prefix + upstream ID + caller's query; dropped on submit */
    size_t size;                /* frame length */
    uint16_t id;                /* upstream ID, unique on the connection */
    int state, write_pending, retired; /* retired: unlinked while the write completion is outstanding */
};
struct solaris_dot_client {
    solaris_scope_t scope;
    solaris_scope_t *parent;
    solaris_deferred_t pump;
    solaris_dot_options_t options;
    solaris_tls_context_t *trust;
    char identity[254];
    solaris_dot_query_t *queries, *tail; /* oldest first = dispatch order */
    dot_connection_t *connections, *active, *draining;
    size_t query_count, connection_count;
    solaris_dot_statistics_t stats;
    solaris_status_t close_status;
    int closing;
};
struct solaris_dot_query {
    solaris_scope_t scope;
    solaris_scope_t *parent;
    solaris_dot_client_t *client;
    solaris_dot_query_t *next, *previous;
    dot_connection_t *bound; /* connection of the current attempt */
    dot_entry_t *entry;
    solaris_deadline_t *deadline;
    const solaris_dns_wire_t *query;
    solaris_dns_wire_t *response;
    uint64_t deadline_ns;
    solaris_dot_result_t result;
    solaris_dot_done_fn done;
    void *context;
    int accepted, linked, settled, delivering;
};
struct dot_connection {
    solaris_scope_t scope;
    solaris_dot_client_t *client;
    dot_connection_t *next;
    solaris_stream_t *stream;
    solaris_deadline_t *idle;
    dot_entry_t *entries;
    uint8_t *frame;  /* reassembly buffer, sized to the largest frame seen */
    uint8_t prefix[2], alpn[3];
    size_t frame_capacity, frame_size, frame_have, prefix_have, alpn_length;
    uint64_t deadline_ns; /* bounds connect + handshake */
    uint32_t live, abandoned;
    uint16_t next_id;
    solaris_status_t status;
    int clamped, retry_ok, ready, draining, failed, idle_cancelled;
};

void dot_schedule(solaris_dot_client_t *client);
/* Owner-only; ends the query once. Delivery is deferred through its scope. */
void dot_query_settle(solaris_dot_query_t *query, solaris_status_t status);
int dot_waiters(const solaris_dot_client_t *client, uint64_t *earliest);
solaris_status_t dot_connection_new(solaris_dot_client_t *client, uint64_t deadline_ns, int clamped,
    dot_connection_t **out);
void dot_connection_open(dot_connection_t *connection);
/* Idempotent. retry_ok marks a loss that is not the queries' fault: unwritten
 * queries may move to another connection. Never frees inline. */
void dot_connection_fail(dot_connection_t *connection, solaris_status_t status, int retry_ok);
/* Binds the query to the ready connection and starts its write. EAGAIN: full. */
solaris_status_t dot_connection_assign(dot_connection_t *connection, solaris_dot_query_t *query);
void dot_connection_abandon(dot_entry_t *entry);
/* Ready connections only. maintain retires an active connection that holds too
 * many abandoned entries and closes a drained one; idle arms or cancels the
 * idle timer once assignments are done. */
void dot_connection_maintain(dot_connection_t *connection);
/* Submits unwritten entries in order; stops at stream back-pressure. */
void dot_connection_flush(dot_connection_t *connection);
void dot_connection_idle(dot_connection_t *connection, int waiters);
#endif
