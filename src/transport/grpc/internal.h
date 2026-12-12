#ifndef SOLARIS_GRPC_INTERNAL_H
#define SOLARIS_GRPC_INTERNAL_H

#include "config/outbound/proxy.h"
#include "transport/http2/client.h"
#include "transport/stream/filter.h"

/* Xray gRPC ("gun") client, v26.10.31 transport/internet/grpc: one HTTP/2
 * POST per stream, each direction a sequence of gRPC messages holding
 * protobuf field 1 bytes (Hunk; MultiHunk repeats the field). */
enum {
    GRPC_NAME_MAX = 1024, GRPC_PATH_MAX = 3 * GRPC_NAME_MAX + 16, GRPC_AUTHORITY_MAX = 272, GRPC_AGENT_MAX = 512,
    /* grpc-go's default receive limit bounds one message either way. */
    GRPC_MESSAGE_MAX = 4 * 1024 * 1024, GRPC_CHUNK = 1024 * 1024,
    GRPC_STREAMS = 1024,
    /* One request HEADERS frame even for the longest custom service path. */
    GRPC_HEADER_BLOCK = 16384 - 5
};

typedef struct solaris_grpc_config {
    char path[GRPC_PATH_MAX];            /* /<service>/<Tun|TunMulti> */
    char authority[GRPC_AUTHORITY_MAX];  /* empty: derived like Xray */
    char user_agent[GRPC_AGENT_MAX];     /* empty: pinned Chrome 159 */
    uint64_t keepalive_ms, ping_timeout_ms;
    int multi;
} solaris_grpc_config_t;

solaris_status_t solaris_grpc_compile(const solaris_config_view_t *view, const solaris_config_sink_t *sink,
    int tls, int reality, solaris_budget_t *budget, void **out);
/* Xray Config.getServiceName + getTun(Multi)StreamName joined as a path. */
solaris_status_t solaris_grpc_path(const char *service, int multi, char *out, size_t capacity);

/* Gun framing over one HTTP/2 request stream; parameters is a budget. */
extern const solaris_stream_codec_ops_t solaris_grpc_codec;

#endif
