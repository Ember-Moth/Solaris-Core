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
    uint64_t idle_timeout_ms;    /* default 30s without streams, then the connection closes */
    uint64_t ping_interval_ms;   /* default 10s of silence with streams in flight sends PING */
    uint64_t ping_timeout_ms;    /* default 5s from PING without any peer bytes fails the connection */
    solaris_scope_t *parent_scope;
    void (*on_close)(void *context);
    void *context;
} solaris_doh_options_t;
typedef struct solaris_doh_query_options {
    uint32_t method;
    uint64_t deadline_ns;
    /* Role and config revision are per query (they are not part of the pool
     * key); resolver/network/selection revisions must equal the client's. */
    solaris_dns_lookup_view_t view;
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
 * object, TLS identity, HTTP authority/path, egress id, resolver/network/
 * selection revisions, the carrier factory and the socket policy hooks (not
 * role/config revision, limits or timeouts). Contexts are borrowed until
 * on_close. Strings and trust are owned. NULL path selects /dns-query; NULL
 * authority derives identity[:port] (the default port 443 is omitted, an IPv6
 * identity is bracketed). No query/fragment, userinfo, redirect, HTTP/1 or
 * cleartext fallback. H2 requires ALPN h2 and the opt-in TLS ECDHE+AEAD profile. Each client reuses its own bounded
 * connections; it never shares a connection with a different client/key. Zero
 * limit fields use the documented defaults; dialer.open_timeout_ms is replaced
 * by connect_timeout_ms and no OS lookup is possible. */
solaris_status_t solaris_doh_client_create(solaris_executor_t *owner,
    const solaris_doh_options_t *options, solaris_doh_client_t **out);
/* Owner-only. Nonzero when options describe exactly this client's pool key. */
int solaris_doh_client_key_matches(const solaris_doh_client_t *client,
    const solaris_doh_options_t *options);
/* Closes admission and all queries/connections; on_close follows full TLS,
 * codec, queued-frame and query cleanup. Pointer expires on callback return.
 * reason is CANCELLED/CLOSED/NETWORK_CHANGED/ACCESS, never a soft cache miss.
 * Every accepted query completes once, deferred, with reason. A second close
 * returns ECLOSED. */
solaris_status_t solaris_doh_client_close(solaris_doh_client_t *client, solaris_status_t reason);

/* Rejects with out=NULL/no callback. Accepted queries retain the wire and
 * complete deferred exactly once on owner. ID is zero upstream and restored
 * downstream; HTTP Age saturating-subtracts RR TTLs (authority SOA RRs first
 * take min(TTL, MINIMUM), see solaris_dns_wire_rewrite_aged). Only final HTTP
 * 200 with DNS media type and a complete matching DNS response succeeds.
 *
 * Query cleanup detaches the nghttp2 stream/data provider and drains its timer.
 * Connection-owned serialized frames may continue for other queries; their
 * lifetime is fenced by client close. Cancel sends RST_STREAM for that stream,
 * never cancels an unrelated stream, and can revoke success until done starts.
 * GOAWAY may retry one proven-unprocessed stream on a new connection, preserving
 * the original deadline. At most two connections exist while the old one drains.
 * The query pointer expires after done returns.
 *
 * Response policy (every violation completes the query with SOLARIS_EIO, or
 * EMSGSIZE when a size bound is hit; nothing is partially delivered):
 *  - 1xx interim responses are skipped, at most eight per stream; 101 is a
 *    failure. 3xx is a failure and is never followed; any status other than a
 *    final 200 is a failure that reports http_status.
 *  - Content-Type must be exactly application/dns-message, ASCII
 *    case-insensitive, with no parameter, list or duplicate (RFC 8484 defines
 *    none, and an unknown parameter on a binary codec is not ignorable). Any
 *    Content-Encoding is a failure.
 *  - Age is one field of 1*DIGIT (optional SP/HTAB); empty, signed, decimal,
 *    list, repeated or non-ASCII values fail the query. Values above UINT32_MAX
 *    saturate. The Age is subtracted from every RR TTL with saturation at zero
 *    and, because a negative answer lives min(SOA TTL, SOA MINIMUM) (RFC 2308
 *    section 5), authority SOA records take that minimum before ageing.
 *  - A header the HTTP/2 layer would silently discard as malformed is a failure
 *    rather than a missing field, so a mangled Age cannot become Age 0.
 *  - Trailers are a failure (a DNS answer is complete only with its headers and
 *    body; a late field could carry Age or change the status semantics).
 *  - Content-Length, when present, must equal the body; the body is bounded by
 *    the wire limits. The DNS ID must be zero (RFC 8484 section 4.1) and is
 *    replaced by the original; TC is a failure (DoH never truncates); the
 *    reply must pass solaris_dns_wire_validate_reply against the query.
 *  - SETTINGS_ENABLE_PUSH is 0. A PUSH_PROMISE that races the acknowledgement
 *    is reset; one after it is a connection error for the whole connection.
 *  - Requests wait for the server's first SETTINGS frame, so MAX_CONCURRENT_
 *    STREAMS is honored without refusals; the connect timeout also bounds it.
 *  - RST_STREAM and connection loss fail only the streams they cover and are
 *    never replayed, since the server may have processed them. Only a stream
 *    above the GOAWAY last_stream_id is proven unprocessed, and it is retried
 *    once (attempts == 2) on a new connection. */
solaris_status_t solaris_doh_query_start(solaris_doh_client_t *client,
    const solaris_dns_wire_t *query, const solaris_doh_query_options_t *options,
    solaris_doh_done_fn done, void *context, solaris_doh_query_t **out);
solaris_status_t solaris_doh_query_cancel(solaris_doh_query_t *query);
#endif
