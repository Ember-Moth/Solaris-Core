#ifndef SOLARIS_DOH_CLIENT_H
#define SOLARIS_DOH_CLIENT_H
#include "contracts/dns/wire.h"
#include "transport/tls/tls.h"

enum { SOLARIS_DOH_POST = 0, SOLARIS_DOH_GET = 1 };
typedef struct solaris_doh_client solaris_doh_client_t;
typedef struct solaris_doh_query solaris_doh_query_t;
typedef struct solaris_doh_options {
    solaris_address_t peer; /* numeric TLS connect address, no OS lookup */
    solaris_tls_context_t *trust;
    const char *identity, *authority, *path;
    solaris_dns_lookup_view_t view;
    uint64_t egress_id;
    solaris_dialer_options_t dialer;
    solaris_stream_factory_t carrier; /* optional scoped egress, context until close */
    solaris_dns_wire_limits_t wire_limits;
    uint32_t stream_limit;       /* default 16, hard max 128, includes queued */
    uint32_t header_count_limit; /* default 64, hard max 256 */
    size_t header_bytes_limit;   /* default 16 KiB, hard max 64 KiB */
    size_t queued_bytes_limit;   /* default 512 KiB, hard max 8 MiB */
    size_t codec_bytes_limit;    /* per connection: default 512 KiB, max 8 MiB */
    uint64_t connect_timeout_ms; /* default 5s; waiters keep their own deadline */
    solaris_scope_t *parent_scope;
    void (*on_close)(void *context);
    void *context;
} solaris_doh_options_t;
typedef struct solaris_doh_query_options {
    uint32_t method;
    uint64_t deadline_ns;
    solaris_dns_lookup_view_t view; /* must exactly match the client's view */
    solaris_scope_t *parent_scope;
} solaris_doh_query_options_t;
typedef struct solaris_doh_result {
    solaris_status_t status;
    const solaris_dns_wire_t *response; /* borrowed; retain to keep it */
    uint16_t http_status;
    uint32_t http_age, attempts;
    uint64_t started_ns, completed_ns, duration_ns;
    solaris_dns_lookup_view_t view;
} solaris_doh_result_t;
typedef void (*solaris_doh_done_fn)(void *context, solaris_doh_query_t *query,
    const solaris_doh_result_t *result);

void solaris_doh_options_init(solaris_doh_options_t *options);
/* Owner-only, no I/O during create. The immutable key includes peer, trust
 * object, TLS identity, HTTP authority/path, egress/view and socket policy.
 * Contexts are borrowed until on_close. Strings and trust are owned. NULL path
 * selects /dns-query; NULL authority derives identity:port. No query/fragment,
 * userinfo, redirect, HTTP/1 or cleartext fallback. H2 requires ALPN h2 and the
 * opt-in TLS ECDHE+AEAD profile. Each client reuses its own bounded connections;
 * it never shares a connection with a different client/key. */
solaris_status_t solaris_doh_client_create(solaris_executor_t *owner,
    const solaris_doh_options_t *options, solaris_doh_client_t **out);
int solaris_doh_client_key_matches(const solaris_doh_client_t *client,
    const solaris_doh_options_t *options);
/* Closes admission and all queries/connections; on_close follows full TLS,
 * codec, queued-frame and query cleanup. Pointer expires on callback return.
 * reason is CANCELLED/CLOSED/NETWORK_CHANGED/ACCESS, never a soft cache miss. */
solaris_status_t solaris_doh_client_close(solaris_doh_client_t *client, solaris_status_t reason);

/* Rejects with out=NULL/no callback. Accepted queries retain the wire and
 * complete deferred exactly once on owner. ID is zero upstream and restored
 * downstream; HTTP Age saturating-subtracts RR TTLs. Only final HTTP 200 with
 * DNS media type and a complete matching DNS response succeeds.
 *
 * Query cleanup detaches the nghttp2 stream/data provider and drains its timer.
 * Connection-owned serialized frames may continue for other queries; their
 * lifetime is fenced by client close. Cancel sends RST_STREAM for that stream,
 * never cancels an unrelated stream, and can revoke success until done starts.
 * GOAWAY may retry one proven-unprocessed stream on a new connection, preserving
 * the original deadline. At most two connections exist while the old one drains.
 * The query pointer expires after done returns. */
solaris_status_t solaris_doh_query_start(solaris_doh_client_t *client,
    const solaris_dns_wire_t *query, const solaris_doh_query_options_t *options,
    solaris_doh_done_fn done, void *context, solaris_doh_query_t **out);
solaris_status_t solaris_doh_query_cancel(solaris_doh_query_t *query);
#endif
