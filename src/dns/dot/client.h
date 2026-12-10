#ifndef SOLARIS_DOT_CLIENT_H
#define SOLARIS_DOT_CLIENT_H
#include "contracts/dns/wire.h"
#include "transport/tls/tls.h"

typedef struct solaris_dot_client solaris_dot_client_t;
typedef struct solaris_dot_query solaris_dot_query_t;
/* Zero in any limit selects its default. */
typedef struct solaris_dot_options {
    solaris_address_t peer; /* numeric TLS connect address, no OS lookup */
    solaris_tls_context_t *trust;
    const char *identity;   /* DNS name or IP verified against the chain; independent of peer */
    /* Only resolver/network/selection revisions are part of the client key. The
     * connection is role independent, so role and config_revision are not. */
    solaris_dns_lookup_view_t view;
    uint64_t egress_id; /* opaque identity of the egress plan; part of the key */
    solaris_dialer_options_t dialer;
    solaris_stream_factory_t carrier; /* optional scoped egress, context until close */
    solaris_dns_wire_limits_t wire_limits;
    uint32_t pipeline_limit;     /* per connection, includes abandoned: default 16, hard max 128 */
    uint32_t abandoned_limit;    /* abandoned wire queries tolerated before the connection retires:
                                  * default pipeline_limit / 2, must stay below pipeline_limit */
    uint32_t queue_limit;        /* accepted unfinished queries, including waiting: default 256, hard max 4096 */
    uint32_t connection_limit;   /* default 2 (one active, one draining), hard max 2 */
    uint64_t connect_timeout_ms; /* default 5s; waiters keep their own deadline */
    uint64_t idle_timeout_ms;    /* default 30s without a live query */
    solaris_scope_t *parent_scope;
    void (*on_close)(void *context);
    void *context;
} solaris_dot_options_t;
typedef struct solaris_dot_query_options {
    uint64_t deadline_ns; /* absolute requesting-owner monotonic deadline */
    /* resolver/network/selection revisions must exactly match the client's view.
     * Role and config_revision belong to the query and are echoed in the result. */
    solaris_dns_lookup_view_t view;
    solaris_scope_t *parent_scope;
} solaris_dot_query_options_t;
typedef struct solaris_dot_result {
    solaris_status_t status;
    const solaris_dns_wire_t *response; /* borrowed until done returns; may retain */
    /* Connections this query was bound to (a retry on a new connection is 2).
     * new_connection: the query waited for its connection to be established;
     * reused_connection: the query found an established connection. */
    uint32_t attempts, new_connection, reused_connection;
    uint8_t selected_alpn[3]; /* binary "dot", or length zero */
    size_t selected_alpn_length;
    uint64_t started_ns, completed_ns, duration_ns;
    uint64_t bytes_read, bytes_written; /* length-prefixed frames of the matched exchange */
    solaris_dns_lookup_view_t view;
} solaris_dot_result_t;
typedef void (*solaris_dot_done_fn)(void *context, solaris_dot_query_t *query,
    const solaris_dot_result_t *result);
/* Counters only grow; connections and pending_queries are instantaneous. */
typedef struct solaris_dot_statistics {
    uint64_t connections_opened;   /* completed TLS handshakes */
    uint64_t connection_failures;  /* setup attempts that failed */
    uint64_t connection_reuses;    /* queries that found an established connection */
    uint64_t queries;              /* accepted */
    uint64_t retries;              /* unwritten queries moved to a new connection */
    uint64_t abandoned;            /* queries that ended while their wire query was outstanding */
    uint64_t discarded_frames;     /* unrelated, late, duplicate or invalid frames */
    uint64_t idle_closes, retired; /* idle timeouts; connections retired for abandoned entries */
    uint32_t connections, pending_queries;
} solaris_dot_statistics_t;

void solaris_dot_options_init(solaris_dot_options_t *options);
/* Owner-only, no I/O during create (nothing is resolved, connected or armed).
 * The key is peer, trust object, TLS identity, egress_id/carrier, the dialer's
 * socket policy and the view's resolver/network/selection revisions. Trust is
 * retained and identity is copied; every other context (dialer, carrier,
 * on_close) is borrowed until on_close. TLS >= 1.2, chain and identity
 * verification are mandatory and ALPN "dot" is offered but not required, like
 * the one-shot exchange. There is never a plaintext fallback.
 * One client owns at most two connections, one active and one draining, and
 * multiplexes pipelined queries over the active one. It never shares a
 * connection with another client, whatever their keys. */
solaris_status_t solaris_dot_client_create(solaris_executor_t *owner,
    const solaris_dot_options_t *options, solaris_dot_client_t **out);
int solaris_dot_client_key_matches(const solaris_dot_client_t *client,
    const solaris_dot_options_t *options);
/* Owner-only. Closes admission and completes every accepted query once,
 * deferred, with reason; then closes all connections. on_close follows full TLS,
 * frame, timer and query cleanup. The pointer expires when on_close returns.
 * reason is CANCELLED/CLOSED/NETWORK_CHANGED/ACCESS, never a soft cache miss.
 * A second call returns ECLOSED. Engine stop reaches the same path with CANCELLED. */
solaris_status_t solaris_dot_client_close(solaris_dot_client_t *client, solaris_status_t reason);
solaris_status_t solaris_dot_client_statistics(const solaris_dot_client_t *client,
    solaris_dot_statistics_t *out);

/* Rejection returns out=NULL, a status and no callback. The query is retained
 * on acceptance and never consumed; each accepted query completes once, deferred,
 * on the owner, after its timer and wire bookkeeping are cleaned up.
 * The caller's ID is replaced by a client-chosen upstream ID that is unique on
 * the connection and restored on the response, whose complete question must
 * match. TC over a stream is an error. Unrelated, late and duplicate frames are
 * counted and discarded; a malformed length closes the connection and fails
 * only the queries it carries. Queries whose frame had not completed its write
 * when the connection failed are retried once on a new connection under the
 * original deadline; written ones fail. A view whose resolver/network/selection
 * revisions differ from the client's is EINVAL.
 *
 * Cancel and deadline expiry only end that query: its wire query stays
 * outstanding as an abandoned entry whose late response is discarded, and it
 * keeps counting against the pipeline limit. More abandoned entries than
 * abandoned_limit retire the connection (it drains, or closes if idle) and later
 * queries use a new one. Cancel can revoke success until done starts.
 * Each query has its own deadline. Connect and handshake are bounded by the
 * smaller of connect_timeout_ms and the earliest waiting deadline; a setup
 * failure fails exactly the queries waiting for it. The last query finishing
 * leaves no detached work: an idle connection closes after idle_timeout_ms
 * through a timer owned by the connection scope. The query pointer expires
 * after done returns. */
solaris_status_t solaris_dot_query_start(solaris_dot_client_t *client,
    const solaris_dns_wire_t *query, const solaris_dot_query_options_t *options,
    solaris_dot_done_fn done, void *context, solaris_dot_query_t **out);
solaris_status_t solaris_dot_query_cancel(solaris_dot_query_t *query);
#endif
