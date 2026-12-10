#include <solaris/config.h>
#include <assert.h>
#include <stdint.h>
#include <string.h>

static const uint8_t *find_sep(const uint8_t *data, size_t size)
{
    static const char sep[] = "\n---\n";
    if (size < 5u) return NULL;
    for (size_t i = 0; i + 5u <= size; ++i)
        if (!memcmp(data + i, sep, 5u)) return data + i;
    return NULL;
}

/* Offline compile only: no filesystem, DNS, sockets, engines or callbacks.
 * Exercise public snapshot ownership after releasing diagnostics and retaining
 * the image independently. Input may split on "\n---\n" into .conf plus up to
 * two named RULE-SET resources ("r1", "r2"). */
int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    const uint8_t *conf_data = data;
    size_t conf_size = size;
    solaris_config_resource_t resources[2];
    size_t resource_count = 0;
    const uint8_t *sep1 = find_sep(data, size);
    if (sep1) {
        conf_size = (size_t)(sep1 - data);
        const uint8_t *p1 = sep1 + 5u;
        size_t rem1 = size - conf_size - 5u;
        const uint8_t *sep2 = find_sep(p1, rem1);
        if (sep2) {
            size_t len1 = (size_t)(sep2 - p1);
            resources[0] = (solaris_config_resource_t){.name = "r1", .data = p1, .length = len1};
            resources[1] = (solaris_config_resource_t){.name = "r2", .data = sep2 + 5u, .length = rem1 - len1 - 5u};
            resource_count = 2u;
        } else {
            resources[0] = (solaris_config_resource_t){.name = "r1", .data = p1, .length = rem1};
            resource_count = 1u;
        }
    } else {
        resources[0] = (solaris_config_resource_t){.name = "r1", .data = data, .length = size};
        resource_count = 1u;
    }

    solaris_config_options_t options;
    solaris_config_options_init(&options);
    options.input_limit_bytes = 65536;
    options.memory_limit_bytes = 1024 * 1024;
    options.string_limit_bytes = 65536;
    options.line_limit_bytes = 65536;
    options.node_limit = 2048;
    options.entry_limit = 128;
    options.diagnostic_limit = 8;
    options.resources = resources;
    options.resource_count = resource_count;
    options.resource_limit_bytes = 65536;
    solaris_config_t *config = NULL;
    solaris_diagnostics_t *diagnostics = NULL;
    solaris_error_t error;
    solaris_status_t status = solaris_config_compile_bytes(conf_data, conf_size, &options,
        &config, &diagnostics, &error);
    assert((status == SOLARIS_OK) == (config != NULL));
    size_t count = solaris_diagnostics_count(diagnostics);
    assert(count <= options.diagnostic_limit);
    for (size_t i = 0; i < count; ++i) {
        solaris_config_diagnostic_t item;
        assert(solaris_diagnostics_get(diagnostics, i, &item) == SOLARIS_OK);
        assert(memchr(item.message, 0, sizeof(item.message)));
        assert(memchr(item.path, 0, sizeof(item.path)));
    }
    solaris_diagnostics_release(diagnostics);
    if (config) {
        solaris_config_snapshot_t before, after;
        assert(solaris_config_get_snapshot(config, &before) == SOLARIS_OK);
        solaris_config_retain(config);
        solaris_config_release(config);
        assert(solaris_config_get_snapshot(config, &after) == SOLARIS_OK);
        assert(before.fingerprint == after.fingerprint && before.node_count == after.node_count);
        for (size_t i = 0; i < after.node_count; ++i) {
            solaris_config_node_info_t node;
            assert(solaris_config_get_node(config, i, &node) == SOLARIS_OK);
            assert(node.id && memchr(node.name, 0, sizeof(node.name)) && memchr(node.type, 0, sizeof(node.type)));
        }
        solaris_config_release(config);
    }
    return 0;
}
