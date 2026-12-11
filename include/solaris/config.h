#ifndef SOLARIS_CONFIG_H
#define SOLARIS_CONFIG_H
#include <stddef.h>
#include <stdint.h>
#include <solaris/error.h>
#include <solaris/engine.h>
#ifdef __cplusplus
extern "C" {
#endif

typedef struct solaris_config solaris_config_t;
typedef struct solaris_diagnostics solaris_diagnostics_t;
typedef uint32_t solaris_mode_t;
enum { SOLARIS_MODE_RULE = 1, SOLARIS_MODE_GLOBAL = 2, SOLARIS_MODE_DIRECT = 3 };
enum { SOLARIS_DIAGNOSTIC_ERROR = 1, SOLARIS_DIAGNOSTIC_WARNING = 2 };
enum { SOLARIS_CONFIG_PARSE = 1, SOLARIS_CONFIG_NORMALIZE = 2, SOLARIS_CONFIG_VALIDATE = 3,
       SOLARIS_CONFIG_PREPARE = 4, SOLARIS_CONFIG_COMMIT = 5 };
typedef struct solaris_config_resource {
    /* Named byte blob supplied by the host at offline compile (e.g. RULE-SET).
     * Name must be 1..127 valid UTF-8 bytes and unique within options.
     * Both name and data are borrowed only until the compile call returns. */
    const char *name;
    const void *data;
    size_t length;
} solaris_config_resource_t;
typedef struct solaris_config_options {
    /* Optional source metadata and host-supplied compile resources. Conf v1
     * never reads external rule files or the network.
     * All pointers are borrowed only until the compile call returns. */
    const char *base_directory, *source_name;
    size_t input_limit_bytes, memory_limit_bytes, string_limit_bytes;
    uint32_t line_limit_bytes, node_limit, entry_limit, diagnostic_limit;
    const solaris_config_resource_t *resources;
    size_t resource_count;
    size_t resource_limit_bytes;
} solaris_config_options_t;
typedef struct solaris_config_diagnostic {
    uint32_t severity, stage, line, column, related_line, related_column;
    solaris_status_t status;
    char source[512], path[256], message[192];
} solaris_config_diagnostic_t;
typedef struct solaris_config_snapshot {
    solaris_mode_t mode;
    size_t node_count, group_count, rule_count, listener_count;
    /* Non-cryptographic structural summary; excludes credentials. Never use
     * equality here to skip config/auth updates or as a security identity. */
    uint64_t fingerprint;
} solaris_config_snapshot_t;
typedef struct solaris_config_node_info {
    uint64_t id;
    /* type is the Solaris Conf protocol word: direct, reject, socks5, ss, vless, anytls. */
    char name[128], type[32];
    uint32_t udp_enabled;
} solaris_config_node_info_t;

typedef struct solaris_prepared_config solaris_prepared_config_t;
typedef struct solaris_config_listener_info {
    uint64_t id;
    /* type is the Solaris Conf [Listener] module name. */
    char name[128], type[32], address[256];
    uint16_t port;
    /* Configured value, host-requested value, and actual address/port above. */
    char configured_address[256], requested_address[256];
    uint16_t configured_port, requested_port;
    uint32_t binding_overridden;
    /* UDP is available either on this endpoint or through a relay association. */
    uint32_t udp_enabled, authentication_required;
    /* UINT32_MAX for a compiled listener not assigned to a runtime owner. */
    uint32_t worker_id;
    /* Nonzero for prepared/active packet sources. Stable across reuse. */
    uint64_t source_generation;
    /* Prepared: commit requires source restart. Active: that commit
     * interrupted any flows on the previous source. */
    uint32_t source_interrupted;
} solaris_config_listener_info_t;
typedef struct solaris_config_bind_override {
    uint64_t listener_id;
    /* Numeric address, or NULL to preserve the compiled address. A zero port
     * explicitly requests a host ephemeral port; it does not disable the listener. */
    const char *address;
    uint16_t port;
} solaris_config_bind_override_t;
enum { SOLARIS_PACKET_SOURCE_FD = 1, SOLARIS_PACKET_SOURCE_IO = 2 };
enum { SOLARIS_PACKET_FRAMING_IP = 0, SOLARIS_PACKET_FRAMING_DARWIN = 1 };
typedef struct solaris_config_packet_source {
    uint64_t listener_id;
    /* Change if replacing the device with a new one whose fd number or
     * callback identity is the same. Zero is valid for first attachment. */
    uint64_t device_revision;
    uint32_t kind, framing, interface_index;
    /* FD mode: borrowed nonblocking packet fd. The core duplicates it before
     * prepare returns acceptance, and the host owns the original. */
    int fd;
    /* I/O mode: emit is called promptly on the listener's I/O owner; packet
     * bytes are borrowed to return. EAGAIN drops the emission (no UDP replay).
     * Optional paired, thread-safe retain/release protect context through
     * candidate and active lifetime. Without them the host owns that fence. */
    void *context;
    void (*retain)(void *context);
    void (*release)(void *context);
    solaris_status_t (*emit)(void *context, const uint8_t *packet, size_t length);
} solaris_config_packet_source_t;

typedef struct solaris_fakeip_checkpoint solaris_fakeip_checkpoint_t;
#define SOLARIS_FAKEIP_CHECKPOINT_MAX_BYTES (128u + 65536u * 288u)
typedef struct solaris_fakeip_checkpoint_manifest {
    uint64_t pool_epoch, seal_id, latest_seal_id;
    uint32_t clean;
} solaris_fakeip_checkpoint_manifest_t;
typedef struct solaris_fakeip_checkpoint_input {
    const void *bytes;
    size_t length;
    /* From independent, latest committed clean host metadata, not the bytes.
     * An old valid blob and its old manifest cannot prove freshness. */
    solaris_fakeip_checkpoint_manifest_t manifest;
} solaris_fakeip_checkpoint_input_t;

typedef struct solaris_config_prepare_options {
    /* Copied before acceptance, bounded to 256 KiB. No implicit system trust. */
    const void *trust_pem;
    size_t trust_length;
    const solaris_config_bind_override_t *bindings;
    size_t binding_count;
    const solaris_config_packet_source_t *packet_sources;
    size_t packet_source_count;
    /* Host attestations (SOLARIS_FAKEIP_HOST_*), consulted only when this
     * configuration enables Fake-IP and the engine pool must (re)start. */
    uint32_t fakeip_flags;
    /* Optional cold-start import, copied before acceptance. Only a new,
     * not-yet-published pool accepts an import. Mutually exclusive with FRESH. */
    const solaris_fakeip_checkpoint_input_t *fakeip_checkpoint;
    /* Optional replacement network view, retained on acceptance. NULL uses
     * the active configuration's view, or the host's initial view if inactive. */
    solaris_network_snapshot_t *network;
} solaris_config_prepare_options_t;
/* DIRTY: the host durably recorded a dirty marker before running. FRESH: the
 * host confirms no client may still use a previous mapping of this numeric
 * range; required for the first start unless importing a clean checkpoint. */
enum { SOLARIS_FAKEIP_HOST_DIRTY_RECORDED = 1, SOLARIS_FAKEIP_HOST_FRESH_POOL = 2 };
/* COMMITTED records a historical successful application, not current active
 * state. It remains readable after stop/destroy; query the engine for activity. */
enum { SOLARIS_PREPARED_READY = 1, SOLARIS_PREPARED_COMMITTING = 2,
       SOLARIS_PREPARED_COMMITTED = 3, SOLARIS_PREPARED_CLOSED = 4 };
typedef struct solaris_prepared_config_snapshot {
    uint64_t base_revision, runtime_generation, applied_revision;
    uint32_t state;
    size_t listener_count;
} solaris_prepared_config_snapshot_t;
typedef struct solaris_active_config_snapshot {
    /* publication_revision also advances when stop publishes an empty view.
     * active_revision is zero whenever no proxy configuration is active. */
    uint64_t publication_revision, active_revision, runtime_generation;
    solaris_mode_t mode;
    size_t listener_count, node_count, group_count;
} solaris_active_config_snapshot_t;
/* Typed callbacks execute on the control owner before the generic event.
 * error is borrowed until return. Success transfers one OWNED prepared ref;
 * failure returns prepared=NULL only after candidate resources have drained. */
typedef void (*solaris_config_prepare_callback_t)(void *context, solaris_status_t status,
    solaris_prepared_config_t *prepared, const solaris_error_t *error);
typedef void (*solaris_config_commit_callback_t)(void *context, solaris_status_t status,
    uint64_t applied_revision, const solaris_error_t *error);
/* The typed result precedes SOLARIS_OPERATION_FAKEIP_EXPORT. Success transfers
 * one owned immutable checkpoint; failure gives NULL and a borrowed error. */
typedef void (*solaris_fakeip_export_callback_t)(void *context, solaris_status_t status,
    solaris_fakeip_checkpoint_t *checkpoint, const solaris_error_t *error);
/* Queued on the control owner. Must execute after successful engine stop and
 * before restart; EBUSY if running, ECLOSED if no committed pool. seal_id must
 * exceed the last imported/exported ID. Core never writes storage. */
SOLARIS_API solaris_status_t solaris_engine_export_fakeip_checkpoint(solaris_engine_t *engine, uint64_t seal_id,
    solaris_fakeip_export_callback_t callback, void *context, uint64_t *operation_id, solaris_error_t *error);
/* Borrowed bytes, valid until checkpoint release, even after engine destroy.
 * The manifest output describes this seal, not whether the host persisted it. */
SOLARIS_API const void *solaris_fakeip_checkpoint_bytes(const solaris_fakeip_checkpoint_t *checkpoint,
    size_t *length, solaris_fakeip_checkpoint_manifest_t *manifest);
SOLARIS_API void solaris_fakeip_checkpoint_release(solaris_fakeip_checkpoint_t *checkpoint);

SOLARIS_API void solaris_config_prepare_options_init(solaris_config_prepare_options_t *options);
/* Thread-safe asynchronous prepare; requires a running runtime. The image
 * and optional network snapshot are retained on acceptance; options, PEM and
 * override strings are copied. Rejection sets operation_id=0, retains nothing,
 * and has no callback. callback required.
 * Only one prepare runs per engine; an accepted overlapping operation may
 * complete with EBUSY. Base revision is pinned when preparation starts.
 * Preparing may bind candidate ports or duplicate a packet fd. Admission
 * begins at commit. A structural packet-source replacement is staged without
 * closing the active attachment; its restart is done during commit. */
SOLARIS_API solaris_status_t solaris_engine_prepare_config(solaris_engine_t *engine,
    solaris_config_t *image, const solaris_config_prepare_options_t *options,
    solaris_config_prepare_callback_t callback, void *context,
    uint64_t *operation_id, solaris_error_t *error);
/* Acceptance retains prepared without consuming the caller's reference.
 * Cancellation before start leaves it reusable; after start it is single-use.
 * A stale base revision fails with EAGAIN and drains the claimed candidate.
 * Publication and cancellation linearize together; an applied revision is
 * never reported as an unapplied cancellation. A staged source rebuild waits
 * for old flows to drain, then activates the new source before publication.
 * On failure the core attempts to restore the old device, not its flows, and
 * reports the interruption. A competing prepare/commit may complete EBUSY
 * without consuming its candidate while a rebuild runs. callback may be NULL. */
SOLARIS_API solaris_status_t solaris_engine_commit_config(solaris_engine_t *engine,
    solaris_prepared_config_t *prepared, solaris_config_commit_callback_t callback,
    void *context, uint64_t *operation_id, solaris_error_t *error);
SOLARIS_API void solaris_prepared_config_retain(solaris_prepared_config_t *prepared);
/* Thread-safe. Last external release abandons an unclaimed candidate and
 * requests asynchronous cleanup. stop/destroy wait for all such cleanup.
 * Committed handles never own active I/O. Metadata remains readable after
 * engine destruction while the caller retains the handle. */
SOLARIS_API void solaris_prepared_config_release(solaris_prepared_config_t *prepared);
SOLARIS_API solaris_status_t solaris_prepared_config_get_snapshot(
    const solaris_prepared_config_t *prepared, solaris_prepared_config_snapshot_t *out);
SOLARIS_API solaris_status_t solaris_prepared_config_get_listener(
    const solaris_prepared_config_t *prepared, size_t index, solaris_config_listener_info_t *out);
SOLARIS_API solaris_status_t solaris_engine_get_config_snapshot(solaris_engine_t *engine,
    solaris_active_config_snapshot_t *out, solaris_error_t *error);
/* Copies metadata only. EAGAIN means active_revision changed; ECLOSED means
 * there is no active configuration. No borrowed runtime pointers are exposed. */
SOLARIS_API solaris_status_t solaris_engine_get_bound_listener(solaris_engine_t *engine,
    uint64_t active_revision, size_t index, solaris_config_listener_info_t *out,
    solaris_error_t *error);
SOLARIS_API solaris_status_t solaris_config_get_listener(const solaris_config_t *config,
    size_t index, solaris_config_listener_info_t *out);
typedef struct solaris_packet_view {
    const uint8_t *data;
    size_t length;
} solaris_packet_view_t;

#define SOLARIS_PACKET_INPUT_MAX 32u
/* Synchronous input of 1..SOLARIS_PACKET_INPUT_MAX already-arrived packets
 * to one active I/O-mode packet source. Use its source_generation from
 * get_bound_listener; stale submission returns EAGAIN. Descriptors and bytes
 * are borrowed until return. *accepted (required) is set to the number of
 * consecutive successful submissions; the return value is OK if all succeeded,
 * otherwise the first failure, and no later packets are submitted. This is
 * admission, not a guarantee of transmission. On a call-level failure the
 * count is zero. Returns EBUSY for reentrancy, a full owner queue or a foreign
 * I/O owner, and EDEADLOCK on the control thread. */
SOLARIS_API solaris_status_t solaris_engine_input_packets(solaris_engine_t *engine, uint64_t listener_id,
    uint64_t source_generation, const solaris_packet_view_t *packets, size_t count, size_t *accepted);

/* These entry points accept Solaris Conf v1 only, with config-version = 1
 * in [General]. Syntax/static checks perform no network or resource I/O.
 * compile_file reads only the explicitly requested file; no format fallback. */
SOLARIS_API void solaris_config_options_init(solaris_config_options_t *options);
/* Offline and synchronous; do not call on I/O/control callbacks. No resolver,
 * socket, TLS handshake or listener activation. Input is copied into owned,
 * immutable records, independent of the caller buffer and parser lifetime.
 * On failure out_config=NULL; diagnostics may still be returned and must be
 * released. A successful image does not imply runtime resources are prepared.
 * Trust PEM is supplied explicitly to prepare by the host. */
SOLARIS_API solaris_status_t solaris_config_compile_bytes(const void *bytes, size_t length,
    const solaris_config_options_t *options, solaris_config_t **out_config,
    solaris_diagnostics_t **out_diagnostics, solaris_error_t *error);
/* Reads only this bounded configuration file. If base_directory is NULL, use
 * its parent as source metadata. Never recursively includes other files. */
SOLARIS_API solaris_status_t solaris_config_compile_file(const char *path,
    const solaris_config_options_t *options, solaris_config_t **out_config,
    solaris_diagnostics_t **out_diagnostics, solaris_error_t *error);
SOLARIS_API void solaris_config_retain(solaris_config_t *config);
SOLARIS_API void solaris_config_release(solaris_config_t *config);
SOLARIS_API solaris_status_t solaris_config_get_snapshot(const solaris_config_t *config, solaris_config_snapshot_t *out);
SOLARIS_API solaris_status_t solaris_config_get_node(const solaris_config_t *config, size_t index, solaris_config_node_info_t *out);
SOLARIS_API void solaris_diagnostics_retain(solaris_diagnostics_t *diagnostics);
SOLARIS_API void solaris_diagnostics_release(solaris_diagnostics_t *diagnostics);
SOLARIS_API size_t solaris_diagnostics_count(const solaris_diagnostics_t *diagnostics);
SOLARIS_API solaris_status_t solaris_diagnostics_get(const solaris_diagnostics_t *diagnostics,
    size_t index, solaris_config_diagnostic_t *out);
#ifdef __cplusplus
}
#endif
#endif
