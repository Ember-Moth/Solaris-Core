#ifndef SOLARIS_API_H
#define SOLARIS_API_H

#include <stddef.h>
#include <stdint.h>
#include <solaris/error.h>
#include <solaris/version.h>
#include <solaris/platform.h>
#include <solaris/engine.h>
#include <solaris/config.h>
#include <solaris/control.h>
#include <solaris/observe.h>
#include <solaris/probe.h>
#include <solaris/log.h>

#ifdef __cplusplus
extern "C" {
#endif

/*
 * The whole public API as one table, for hosts that load the library with
 * dlopen/LoadLibrary and resolve a single symbol. Member X is the exported
 * function solaris_X with the same signature. The table holds function
 * pointers only; its layout is part of SOLARIS_ABI_VERSION. The library builds
 * it from the exports list in modules/builtin.json, so every export except
 * solaris_get_api is in it and nothing else is.
 */
typedef struct solaris_api {
    /* version.h, error.h */
    const char *(*version_string)(void);
    uint32_t (*abi_version)(void);
    size_t (*build_module_count)(void);
    solaris_status_t (*build_get_module)(size_t index, solaris_module_info_t *out);
    const char *(*status_string)(solaris_status_t status);

    /* engine.h */
    void (*engine_options_init)(solaris_engine_options_t *options);
    solaris_status_t (*engine_create)(const solaris_engine_options_t *options, const solaris_host_t *host,
        solaris_engine_t **out_engine, solaris_error_t *error);
    solaris_status_t (*engine_start)(solaris_engine_t *engine, uint64_t *operation_id, solaris_error_t *error);
    solaris_status_t (*engine_stop)(solaris_engine_t *engine, uint64_t *operation_id, solaris_error_t *error);
    solaris_status_t (*engine_cancel)(solaris_engine_t *engine, uint64_t operation_id, solaris_error_t *error);
    solaris_status_t (*engine_get_info)(solaris_engine_t *engine, solaris_engine_info_t *out, solaris_error_t *error);
    solaris_status_t (*engine_flush)(solaris_engine_t *engine, uint64_t timeout_ms, solaris_error_t *error);
    solaris_status_t (*engine_destroy)(solaris_engine_t *engine, solaris_error_t *error);
    solaris_status_t (*engine_trim_memory)(solaris_engine_t *engine, solaris_memory_level_t level,
        solaris_memory_trim_callback_t callback, void *context, uint64_t *operation_id, solaris_error_t *error);

    /* config.h: offline compilation and the compiled image */
    void (*config_options_init)(solaris_config_options_t *options);
    solaris_status_t (*config_compile_bytes)(const void *bytes, size_t length, const solaris_config_options_t *options,
        solaris_config_t **out_config, solaris_diagnostics_t **out_diagnostics, solaris_error_t *error);
    solaris_status_t (*config_compile_file)(const char *path, const solaris_config_options_t *options,
        solaris_config_t **out_config, solaris_diagnostics_t **out_diagnostics, solaris_error_t *error);
    void (*config_retain)(solaris_config_t *config);
    void (*config_release)(solaris_config_t *config);
    void (*diagnostics_retain)(solaris_diagnostics_t *diagnostics);
    void (*diagnostics_release)(solaris_diagnostics_t *diagnostics);
    size_t (*diagnostics_count)(const solaris_diagnostics_t *diagnostics);
    solaris_status_t (*diagnostics_get)(const solaris_diagnostics_t *diagnostics, size_t index,
        solaris_config_diagnostic_t *out);
    solaris_status_t (*config_get_info)(const solaris_config_t *config, solaris_config_info_t *out);
    solaris_status_t (*config_get_node)(const solaris_config_t *config, size_t index, solaris_config_node_info_t *out);
    solaris_status_t (*config_get_listener)(const solaris_config_t *config, size_t index,
        solaris_config_listener_info_t *out);

    /* config.h: prepare, commit, apply, packet input, Fake-IP */
    void (*config_prepare_options_init)(solaris_config_prepare_options_t *options);
    solaris_status_t (*engine_prepare_config)(solaris_engine_t *engine, solaris_config_t *image,
        const solaris_config_prepare_options_t *options, solaris_config_prepare_callback_t callback, void *context,
        uint64_t *operation_id, solaris_error_t *error);
    solaris_status_t (*engine_commit_config)(solaris_engine_t *engine, solaris_prepared_config_t *prepared,
        solaris_config_commit_callback_t callback, void *context, uint64_t *operation_id, solaris_error_t *error);
    solaris_status_t (*engine_apply_config)(solaris_engine_t *engine, solaris_config_t *image,
        const solaris_config_prepare_options_t *options, solaris_config_commit_callback_t callback, void *context,
        uint64_t *operation_id, solaris_error_t *error);
    void (*prepared_config_retain)(solaris_prepared_config_t *prepared);
    void (*prepared_config_release)(solaris_prepared_config_t *prepared);
    solaris_status_t (*prepared_config_get_info)(const solaris_prepared_config_t *prepared,
        solaris_prepared_config_info_t *out);
    solaris_status_t (*prepared_config_get_listener)(const solaris_prepared_config_t *prepared, size_t index,
        solaris_config_listener_info_t *out);
    solaris_status_t (*engine_input_packets)(solaris_engine_t *engine, uint64_t listener_id,
        uint64_t source_generation, const solaris_packet_view_t *packets, size_t count, size_t *accepted);
    solaris_status_t (*engine_export_fakeip_checkpoint)(solaris_engine_t *engine, uint64_t seal_id,
        solaris_fakeip_export_callback_t callback, void *context, uint64_t *operation_id, solaris_error_t *error);
    const void *(*fakeip_checkpoint_bytes)(const solaris_fakeip_checkpoint_t *checkpoint, size_t *length,
        solaris_fakeip_checkpoint_manifest_t *manifest);
    void (*fakeip_checkpoint_release)(solaris_fakeip_checkpoint_t *checkpoint);

    /* control.h */
    solaris_status_t (*engine_get_control_snapshot)(solaris_engine_t *engine, solaris_control_snapshot_t **out,
        solaris_error_t *error);
    void (*control_snapshot_retain)(solaris_control_snapshot_t *snapshot);
    void (*control_snapshot_release)(solaris_control_snapshot_t *snapshot);
    solaris_status_t (*control_snapshot_get_info)(const solaris_control_snapshot_t *snapshot,
        solaris_control_info_t *out);
    solaris_status_t (*control_snapshot_get_listener)(const solaris_control_snapshot_t *snapshot, size_t index,
        solaris_config_listener_info_t *out);
    solaris_status_t (*control_snapshot_get_node)(const solaris_control_snapshot_t *snapshot, size_t index,
        solaris_config_node_info_t *out);
    solaris_status_t (*control_snapshot_get_group)(const solaris_control_snapshot_t *snapshot, size_t index,
        solaris_group_info_t *out);
    solaris_status_t (*control_snapshot_get_group_member)(const solaris_control_snapshot_t *snapshot,
        size_t group_index, size_t member_index, solaris_group_member_info_t *out);
    solaris_status_t (*engine_set_mode)(solaris_engine_t *engine, uint64_t expected_config_revision,
        solaris_mode_t mode, solaris_control_callback_t callback, void *context, uint64_t *operation_id,
        solaris_error_t *error);
    solaris_status_t (*engine_select)(solaris_engine_t *engine, uint64_t expected_config_revision, uint64_t group_id,
        uint64_t member_id, solaris_control_callback_t callback, void *context, uint64_t *operation_id,
        solaris_error_t *error);
    solaris_status_t (*engine_check_now)(solaris_engine_t *engine, uint64_t expected_config_revision,
        uint64_t target_id, solaris_health_check_callback_t callback, void *context, uint64_t *operation_id,
        solaris_error_t *error);

    /* observe.h */
    solaris_status_t (*engine_get_connections)(solaris_engine_t *engine, int include_closed,
        solaris_connection_snapshot_t **out, solaris_error_t *error);
    void (*connection_snapshot_retain)(solaris_connection_snapshot_t *snapshot);
    void (*connection_snapshot_release)(solaris_connection_snapshot_t *snapshot);
    size_t (*connection_snapshot_count)(const solaris_connection_snapshot_t *snapshot);
    solaris_status_t (*connection_snapshot_get_connection)(const solaris_connection_snapshot_t *snapshot,
        size_t index, solaris_connection_info_t *out);
    solaris_status_t (*engine_get_connection)(solaris_engine_t *engine, const solaris_connection_id_t *id,
        solaris_connection_info_t *out, solaris_error_t *error);
    solaris_status_t (*engine_get_traffic)(solaris_engine_t *engine, solaris_traffic_info_t *out,
        solaris_error_t *error);
    solaris_status_t (*engine_close_connection)(solaris_engine_t *engine, const solaris_connection_id_t *id,
        solaris_connection_close_callback_t callback, void *context, uint64_t *operation_id, solaris_error_t *error);
    solaris_status_t (*engine_close_connections)(solaris_engine_t *engine,
        solaris_connection_close_callback_t callback, void *context, uint64_t *operation_id, solaris_error_t *error);

    /* probe.h */
    void (*probe_options_init)(solaris_probe_options_t *options);
    solaris_status_t (*engine_probe)(solaris_engine_t *engine, const solaris_probe_options_t *options,
        solaris_probe_callback_t callback, void *context, uint64_t *operation_id, solaris_error_t *error);

    /* log.h */
    solaris_status_t (*engine_get_logs)(solaris_engine_t *engine, uint64_t after_sequence, size_t max_records,
        solaris_log_snapshot_t **out, solaris_error_t *error);
    void (*log_snapshot_retain)(solaris_log_snapshot_t *snapshot);
    void (*log_snapshot_release)(solaris_log_snapshot_t *snapshot);
    solaris_status_t (*log_snapshot_get_info)(const solaris_log_snapshot_t *snapshot, solaris_log_info_t *out);
    solaris_status_t (*log_snapshot_get_record)(const solaris_log_snapshot_t *snapshot, size_t index,
        solaris_log_record_t *out);
    const char *(*log_level_string)(uint32_t level);
    const char *(*log_event_string)(uint32_t event);

    /* platform.h */
    solaris_status_t (*socket_policy_complete)(solaris_socket_token_t *token, solaris_status_t status);
    void (*network_options_init)(solaris_network_options_t *options);
    solaris_status_t (*network_snapshot_create)(const solaris_network_options_t *options,
        solaris_network_snapshot_t **out, solaris_error_t *error);
    void (*network_snapshot_retain)(solaris_network_snapshot_t *snapshot);
    void (*network_snapshot_release)(solaris_network_snapshot_t *snapshot);
    solaris_status_t (*network_snapshot_get_info)(const solaris_network_snapshot_t *snapshot,
        solaris_network_snapshot_info_t *out);
    solaris_status_t (*network_snapshot_get_dns_server)(const solaris_network_snapshot_t *snapshot, size_t index,
        solaris_network_endpoint_info_t *out);
    solaris_status_t (*network_snapshot_get_host)(const solaris_network_snapshot_t *snapshot, size_t index,
        solaris_network_host_info_t *out);
    solaris_status_t (*network_snapshot_get_host_address)(const solaris_network_snapshot_t *snapshot,
        size_t host_index, size_t address_index, solaris_network_endpoint_info_t *out);
    solaris_status_t (*platform_get_info)(solaris_platform_info_t *out);
    solaris_status_t (*platform_find_utun)(solaris_utun_info_t *out);
} solaris_api_t;

/* Returns the process-lifetime table when abi_version equals this library's
 * SOLARIS_ABI_VERSION, otherwise NULL. Pass the SOLARIS_ABI_VERSION the host
 * was compiled with. The one symbol a dynamically loading host resolves. */
SOLARIS_API const solaris_api_t *solaris_get_api(uint32_t abi_version);

/* Signature of solaris_get_api, for the pointer dlsym/GetProcAddress returns. */
typedef const solaris_api_t *(*solaris_get_api_fn)(uint32_t abi_version);

#ifdef __cplusplus
}
#endif

#endif
