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
typedef struct solaris_prepared_config solaris_prepared_config_t;
typedef struct solaris_fakeip_checkpoint solaris_fakeip_checkpoint_t;

typedef uint32_t solaris_mode_t;
enum { SOLARIS_MODE_RULE = 1, SOLARIS_MODE_GLOBAL = 2, SOLARIS_MODE_DIRECT = 3 };

/* ---- Offline compilation ---------------------------------------------- */

enum { SOLARIS_DIAGNOSTIC_ERROR = 1, SOLARIS_DIAGNOSTIC_WARNING = 2 };
enum {
    SOLARIS_CONFIG_PARSE = 1,
    SOLARIS_CONFIG_NORMALIZE = 2,
    SOLARIS_CONFIG_VALIDATE = 3,
    SOLARIS_CONFIG_PREPARE = 4,
    SOLARIS_CONFIG_COMMIT = 5
};

typedef struct solaris_config_resource {
    /* Named byte blob supplied by the host at offline compile (e.g. RULE-SET).
     * The name is 1..127 valid UTF-8 bytes and unique within the options.
     * Both name and data are borrowed only until the compile call returns. */
    const char *name;
    const void *data;
    size_t length;
} solaris_config_resource_t;

typedef struct solaris_config_options {
    /* Optional source metadata and host-supplied compile resources. Conf v1
     * never reads external rule files or the network. All pointers are
     * borrowed only until the compile call returns. */
    const char *base_directory;
    const char *source_name;
    size_t input_limit_bytes;
    size_t memory_limit_bytes;
    size_t string_limit_bytes;
    uint32_t line_limit_bytes;
    uint32_t node_limit;
    uint32_t entry_limit;
    uint32_t diagnostic_limit;
    const solaris_config_resource_t *resources;
    size_t resource_count;
    size_t resource_limit_bytes;
} solaris_config_options_t;

typedef struct solaris_config_diagnostic {
    uint32_t severity;
    uint32_t stage;
    uint32_t line;
    uint32_t column;
    uint32_t related_line;
    uint32_t related_column;
    solaris_status_t status;
    char source[512];
    char path[256];
    char message[192];
} solaris_config_diagnostic_t;

/* These entry points accept Solaris Conf v1 only, with config-version = 1 in
 * [General]. Syntax and static checks perform no network or resource I/O. */
SOLARIS_API void solaris_config_options_init(solaris_config_options_t *options);

/* Offline and synchronous; do not call from I/O or control callbacks. No
 * resolver, socket, TLS handshake or listener activation. Input is copied into
 * owned, immutable records, independent of the caller buffer. On failure
 * *out_config is NULL; diagnostics may still be returned and must be released.
 * A successful image does not imply runtime resources are prepared; TLS trust
 * is supplied to prepare by the host. */
SOLARIS_API solaris_status_t solaris_config_compile_bytes(const void *bytes, size_t length,
    const solaris_config_options_t *options, solaris_config_t **out_config,
    solaris_diagnostics_t **out_diagnostics, solaris_error_t *error);

/* Reads only this bounded configuration file and never includes other files.
 * A NULL base_directory uses the file's parent as source metadata. */
SOLARIS_API solaris_status_t solaris_config_compile_file(const char *path,
    const solaris_config_options_t *options, solaris_config_t **out_config,
    solaris_diagnostics_t **out_diagnostics, solaris_error_t *error);

SOLARIS_API void solaris_config_retain(solaris_config_t *config);
SOLARIS_API void solaris_config_release(solaris_config_t *config);

SOLARIS_API void solaris_diagnostics_retain(solaris_diagnostics_t *diagnostics);
SOLARIS_API void solaris_diagnostics_release(solaris_diagnostics_t *diagnostics);
SOLARIS_API size_t solaris_diagnostics_count(const solaris_diagnostics_t *diagnostics);
SOLARIS_API solaris_status_t solaris_diagnostics_get(const solaris_diagnostics_t *diagnostics, size_t index,
    solaris_config_diagnostic_t *out);

/* ---- Compiled image ---------------------------------------------------- */

typedef struct solaris_config_info {
    solaris_mode_t mode;
    size_t node_count;
    size_t group_count;
    size_t rule_count;
    size_t listener_count;
    /* Non-cryptographic structural summary; excludes credentials. Never use
     * equality here to skip config/auth updates or as a security identity. */
    uint64_t fingerprint;
} solaris_config_info_t;

typedef struct solaris_config_node_info {
    uint64_t id;
    char name[128];
    /* The [Proxy] type word of the node's outbound module, as listed by
     * solaris_build_get_module with SOLARIS_MODULE_OUTBOUND. */
    char type[32];
    uint32_t udp_enabled;
    /* The node or group named by `underlying-proxy`; zero: dials physically. */
    uint64_t underlying_id;
} solaris_config_node_info_t;

/* A compiled or prepared listener is INACTIVE. An active one is ACTIVE until
 * its socket or packet source closes on its own, which makes it FAILED (and
 * raises SOLARIS_EVENT_LISTENER) until a commit replaces it. */
enum { SOLARIS_LISTENER_INACTIVE = 0, SOLARIS_LISTENER_ACTIVE = 1, SOLARIS_LISTENER_FAILED = 2 };

/* One record type for the compiled image, a prepared candidate and the
 * active configuration (control snapshot). */
typedef struct solaris_config_listener_info {
    uint64_t id;
    char name[128];
    /* The [Listener] type word, as listed with SOLARIS_MODULE_LISTENER. */
    char type[32];
    /* Actual address and port; compiled records repeat the configured ones. */
    char address[256];
    uint16_t port;
    /* Configured value and host-requested value. */
    char configured_address[256];
    char requested_address[256];
    uint16_t configured_port;
    uint16_t requested_port;
    uint32_t binding_overridden;
    /* UDP is available either on this endpoint or through a relay association. */
    uint32_t udp_enabled;
    uint32_t authentication_required;
    /* UINT32_MAX for a compiled listener not assigned to a runtime owner. */
    uint32_t worker_id;
    /* Nonzero for prepared and active packet sources. Stable across reuse. */
    uint64_t source_generation;
    /* Prepared: commit requires a source restart. Active: that commit
     * interrupted any flows on the previous source. */
    uint32_t source_interrupted;
    uint32_t state;
    /* FAILED: the status that closed it. Otherwise SOLARIS_OK. */
    solaris_status_t last_error;
} solaris_config_listener_info_t;

SOLARIS_API solaris_status_t solaris_config_get_info(const solaris_config_t *config, solaris_config_info_t *out);
SOLARIS_API solaris_status_t solaris_config_get_node(const solaris_config_t *config, size_t index,
    solaris_config_node_info_t *out);
/* The listener ID is what bindings and packet sources refer to; a compiled
 * record is not assigned to a worker (worker_id is UINT32_MAX). */
SOLARIS_API solaris_status_t solaris_config_get_listener(const solaris_config_t *config, size_t index,
    solaris_config_listener_info_t *out);

/* ---- Prepare options ---------------------------------------------------- */

typedef struct solaris_config_bind_override {
    uint64_t listener_id;
    /* Numeric address, or NULL to keep the compiled address. A zero port
     * explicitly requests a host ephemeral port; it does not disable the
     * listener. */
    const char *address;
    uint16_t port;
} solaris_config_bind_override_t;

enum { SOLARIS_PACKET_SOURCE_FD = 1, SOLARIS_PACKET_SOURCE_IO = 2 };
enum { SOLARIS_PACKET_FRAMING_IP = 0, SOLARIS_PACKET_FRAMING_DARWIN = 1 };

typedef struct solaris_config_packet_source {
    uint64_t listener_id;
    /* Change it when replacing the device with a new one whose fd number or
     * callback identity is the same. Zero is valid for the first attachment. */
    uint64_t device_revision;
    uint32_t kind;
    uint32_t framing;
    uint32_t interface_index;
    /* FD mode: borrowed nonblocking packet fd. The core duplicates it before
     * prepare returns acceptance; the host owns the original. */
    int fd;
    /* I/O mode: emit is called promptly on the listener's I/O owner; packet
     * bytes are borrowed until return. EAGAIN drops the emission (no UDP
     * replay). Optional paired, thread-safe retain/release protect context
     * through candidate and active lifetime; without them the host owns that
     * fence. */
    void *context;
    void (*retain)(void *context);
    void (*release)(void *context);
    solaris_status_t (*emit)(void *context, const uint8_t *packet, size_t length);
} solaris_config_packet_source_t;

#define SOLARIS_FAKEIP_CHECKPOINT_MAX_BYTES (128u + 65536u * 288u)

typedef struct solaris_fakeip_checkpoint_manifest {
    uint64_t pool_epoch;
    uint64_t seal_id;
    uint64_t latest_seal_id;
    uint32_t clean;
} solaris_fakeip_checkpoint_manifest_t;

typedef struct solaris_fakeip_checkpoint_input {
    const void *bytes;
    size_t length;
    /* From independent, latest committed clean host metadata, not the bytes.
     * An old valid blob and its old manifest cannot prove freshness. */
    solaris_fakeip_checkpoint_manifest_t manifest;
} solaris_fakeip_checkpoint_input_t;

/* DIRTY: the host durably recorded a dirty marker before running. FRESH: the
 * host confirms no client may still use a previous mapping of this numeric
 * range; required for the first start unless importing a clean checkpoint.
 * With an engine fakeip_checkpoint_path the engine keeps the pool itself and
 * neither flag is required: see "Fake-IP checkpoint" below. */
enum { SOLARIS_FAKEIP_HOST_DIRTY_RECORDED = 1, SOLARIS_FAKEIP_HOST_FRESH_POOL = 2 };

typedef struct solaris_config_prepare_options {
    /* Copied before acceptance; see SOLARIS_TRUST_PEM_MAX_BYTES (engine.h)
     * for the limit, the operating system's store and trust_flags. */
    const void *trust_pem;
    size_t trust_length;
    uint32_t trust_flags;
    const solaris_config_bind_override_t *bindings;
    size_t binding_count;
    const solaris_config_packet_source_t *packet_sources;
    size_t packet_source_count;
    /* Host attestations (SOLARIS_FAKEIP_HOST_*), consulted only when this
     * configuration enables Fake-IP and the engine pool must (re)start. */
    uint32_t fakeip_flags;
    /* Optional cold-start import, copied before acceptance. Only a new, not
     * yet published pool accepts an import. Mutually exclusive with FRESH. */
    const solaris_fakeip_checkpoint_input_t *fakeip_checkpoint;
    /* Optional replacement network view, retained on acceptance. NULL uses
     * the active configuration's view, or the host's initial view if none. */
    solaris_network_snapshot_t *network;
} solaris_config_prepare_options_t;

SOLARIS_API void solaris_config_prepare_options_init(solaris_config_prepare_options_t *options);

/* ---- Prepare, commit and apply ------------------------------------------ */

typedef struct solaris_config_commit_result {
    uint64_t config_revision; /* The committed, now active, revision. */
} solaris_config_commit_result_t;

/* Success transfers one OWNED prepared reference (released by the core when
 * there is no callback). Failure gives NULL only after candidate resources
 * have drained. */
typedef void (*solaris_config_prepare_callback_t)(void *context, solaris_status_t status,
    solaris_prepared_config_t *prepared, const solaris_error_t *error);
/* Shared by commit and apply. */
typedef void (*solaris_config_commit_callback_t)(void *context, solaris_status_t status,
    const solaris_config_commit_result_t *result, const solaris_error_t *error);

/*
 * Thread-safe asynchronous prepare; requires a running engine. The image and
 * optional network snapshot are retained on acceptance; options, PEM and
 * override strings are copied. Only one prepare runs per engine; an accepted
 * overlapping prepare may complete with EBUSY. The base revision is pinned
 * when preparation starts. Preparing may bind candidate ports or duplicate a
 * packet fd; admission begins at commit. A structural packet-source
 * replacement is staged without closing the active attachment and restarted
 * during commit.
 */
SOLARIS_API solaris_status_t solaris_engine_prepare_config(solaris_engine_t *engine, solaris_config_t *image,
    const solaris_config_prepare_options_t *options, solaris_config_prepare_callback_t callback, void *context,
    uint64_t *operation_id, solaris_error_t *error);

/*
 * Acceptance retains prepared without consuming the caller's reference.
 * Cancellation before start leaves it reusable; after start it is single-use.
 * A stale base revision fails with EAGAIN and drains the claimed candidate.
 * Publication and cancellation linearize together; a committed revision is
 * never reported as an uncommitted cancellation. A staged source rebuild
 * waits for old flows to drain, then activates the new source before
 * publication. On failure the core attempts to restore the old device, not
 * its flows, and reports the interruption. A competing prepare/commit may
 * complete EBUSY without consuming its candidate while a rebuild runs.
 */
SOLARIS_API solaris_status_t solaris_engine_commit_config(solaris_engine_t *engine,
    solaris_prepared_config_t *prepared, solaris_config_commit_callback_t callback, void *context,
    uint64_t *operation_id, solaris_error_t *error);

/*
 * Prepare and commit in one operation (SOLARIS_OPERATION_CONFIG_APPLY), with
 * the inputs and failure behaviour of both: a failed or cancelled apply leaves
 * the active configuration unchanged unless it has already committed, in
 * which case it reports the committed revision. Use prepare and commit
 * separately to inspect a candidate (bound ports, source_interrupted) first.
 */
SOLARIS_API solaris_status_t solaris_engine_apply_config(solaris_engine_t *engine, solaris_config_t *image,
    const solaris_config_prepare_options_t *options, solaris_config_commit_callback_t callback, void *context,
    uint64_t *operation_id, solaris_error_t *error);

/* ---- Prepared candidate ------------------------------------------------- */

/* COMMITTED records a historical successful commit, not the current active
 * state. It remains readable after stop/destroy; read the control snapshot
 * for the active configuration. */
enum {
    SOLARIS_PREPARED_READY = 1,
    SOLARIS_PREPARED_COMMITTING = 2,
    SOLARIS_PREPARED_COMMITTED = 3,
    SOLARIS_PREPARED_CLOSED = 4
};

typedef struct solaris_prepared_config_info {
    uint64_t base_revision;
    uint64_t runtime_generation;
    uint64_t committed_revision;
    uint32_t state;
    size_t listener_count;
} solaris_prepared_config_info_t;

SOLARIS_API void solaris_prepared_config_retain(solaris_prepared_config_t *prepared);
/* Thread-safe. The last external release abandons an unclaimed candidate and
 * requests asynchronous cleanup; stop/destroy wait for all such cleanup.
 * Committed handles never own active I/O. Metadata remains readable after
 * engine destruction while the caller retains the handle. */
SOLARIS_API void solaris_prepared_config_release(solaris_prepared_config_t *prepared);
SOLARIS_API solaris_status_t solaris_prepared_config_get_info(const solaris_prepared_config_t *prepared,
    solaris_prepared_config_info_t *out);
/* Candidate listeners with their actual bound addresses. */
SOLARIS_API solaris_status_t solaris_prepared_config_get_listener(const solaris_prepared_config_t *prepared,
    size_t index, solaris_config_listener_info_t *out);

/* ---- Packet input for I/O-mode sources ---------------------------------- */

typedef struct solaris_packet_view {
    const uint8_t *data;
    size_t length;
} solaris_packet_view_t;

#define SOLARIS_PACKET_INPUT_MAX 32u

/* Synchronous input of 1..SOLARIS_PACKET_INPUT_MAX already-arrived packets to
 * one active I/O-mode packet source. Use the source_generation of its active
 * listener record (control snapshot); a stale submission returns EAGAIN.
 * Descriptors and bytes are borrowed until return. *accepted (required) is
 * the number of consecutive successful submissions; the return value is OK if
 * all succeeded, otherwise the first failure, and no later packets are
 * submitted. This is admission, not a guarantee of transmission. On a
 * call-level failure the count is zero. Returns EBUSY for reentrancy, a full
 * owner queue or a foreign I/O owner, and EDEADLOCK on the control thread. */
SOLARIS_API solaris_status_t solaris_engine_input_packets(solaris_engine_t *engine, uint64_t listener_id,
    uint64_t source_generation, const solaris_packet_view_t *packets, size_t count, size_t *accepted);

/* ---- Fake-IP checkpoint ------------------------------------------------- */

/*
 * Built-in persistence (engine.h fakeip_checkpoint_path). When a prepare
 * creates the engine's pool and the host gave neither fakeip_checkpoint nor
 * SOLARIS_FAKEIP_HOST_FRESH_POOL, the engine imports the file; a missing,
 * unreadable, corrupt or mismatched file starts the pool empty with a
 * SOLARIS_LOG_FAKEIP_CHECKPOINT record and never fails the prepare. The
 * engine then writes the pool to the file (temporary file, flush, rename) on
 * a background thread: within about two seconds after new mappings and once
 * more when the engine stops or is destroyed; stop completes after that
 * write. Best effort: a crash loses mappings made since the last write, and
 * the file is not a clean manifest for solaris_config_prepare_options_t. The
 * export below keeps working alongside it.
 */

/* Success transfers one owned immutable checkpoint (released by the core when
 * there is no callback); failure gives NULL. */
typedef void (*solaris_fakeip_export_callback_t)(void *context, solaris_status_t status,
    solaris_fakeip_checkpoint_t *checkpoint, const solaris_error_t *error);

/* Queued on the control owner. Must execute after a successful engine stop
 * and before restart: EBUSY if running, ECLOSED if no committed pool. seal_id
 * must exceed the last imported or exported ID. The core never writes
 * storage. */
SOLARIS_API solaris_status_t solaris_engine_export_fakeip_checkpoint(solaris_engine_t *engine, uint64_t seal_id,
    solaris_fakeip_export_callback_t callback, void *context, uint64_t *operation_id, solaris_error_t *error);
/* Borrowed bytes, valid until checkpoint release, even after engine destroy.
 * The manifest describes this seal, not whether the host persisted it. */
SOLARIS_API const void *solaris_fakeip_checkpoint_bytes(const solaris_fakeip_checkpoint_t *checkpoint,
    size_t *length, solaris_fakeip_checkpoint_manifest_t *manifest);
SOLARIS_API void solaris_fakeip_checkpoint_release(solaris_fakeip_checkpoint_t *checkpoint);

#ifdef __cplusplus
}
#endif

#endif
