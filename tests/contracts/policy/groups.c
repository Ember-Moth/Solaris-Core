#include "contracts/config/image.h"
#include "solaris_builtin_modules.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define CHECK(x) do { if (!(x)) { fprintf(stderr, "%s:%d: %s\n", __FILE__, __LINE__, #x); abort(); } } while (0)
#define HEADER "[General]\nconfig-version=1\nmode=direct\n[Proxy Group]\n"
#define URL ",url=http://127.0.0.1/ping"

static solaris_config_t *compile(const char *conf, solaris_status_t expected)
{
    solaris_config_t *image = NULL;
    solaris_error_t error;
    solaris_status_t status = solaris_config_compile_bytes(conf, strlen(conf), NULL, &image, NULL, &error);
    if (status != expected)
        fprintf(stderr, "group compile expected %d, got %d: %s\n", expected, status, error.message);
    CHECK(status == expected);
    CHECK((image != NULL) == (status == SOLARIS_OK));
    return image;
}
static void check_registry(void)
{
    const char *const names[] = {"select", "url-test", "fallback", "load-balance"};
    const char *const records[] = {"P=select,DIRECT\n", "P=url-test,DIRECT" URL "\n",
                                  "P=fallback,DIRECT" URL "\n", "P=load-balance,DIRECT" URL "\n"};
    const int enabled[] = {SOLARIS_HAS_GROUP_SELECT, SOLARIS_HAS_GROUP_URL_TEST,
                           SOLARIS_HAS_GROUP_FALLBACK, SOLARIS_HAS_GROUP_LOAD_BALANCE};
    for (size_t i = 0; i < sizeof(names) / sizeof(*names); ++i) {
        const solaris_group_module_t *module = solaris_group_module_find(names[i]);
        CHECK((module != NULL) == enabled[i]);
        char conf[256];
        (void)snprintf(conf, sizeof(conf), "%s%s", HEADER, records[i]);
        solaris_config_t *image = compile(conf, module ? SOLARIS_OK : SOLARIS_ENOTSUP);
        if (image) {
            const solaris_config_group_t *group = solaris_config_groups(image, NULL);
            CHECK(group && group->module == module && group->member_count == 1);
            CHECK((group->selected_id != 0) == !(module->needs & SOLARIS_GROUP_FLOW));
        }
        solaris_config_release(image);
    }
    if (SOLARIS_HAS_GROUP_SELECT) {
        solaris_config_t *image = compile(HEADER "Top=select,Bottom\nBottom=select,DIRECT\n", SOLARIS_OK);
        const solaris_config_group_t *groups = solaris_config_groups(image, NULL);
        const size_t *order = solaris_config_group_order(image);
        CHECK(order[0] == 1 && order[1] == 0 && groups[0].member_groups[0] == 1);
        solaris_config_release(image);
        compile(HEADER "Top=select,Bottom\nBottom=select,Top\n", SOLARIS_EINVAL);
        compile(HEADER "P=select,DIRECT,url=http://127.0.0.1\n", SOLARIS_ENOTSUP);
    } else {
        compile("[General]\nconfig-version=1\nmode=global\n", SOLARIS_ENOTSUP);
        compile("[General]\nconfig-version=1\n[Rule]\nFINAL,GLOBAL\n", SOLARIS_EINVAL);
    }
    if (SOLARIS_HAS_GROUP_URL_TEST) {
        compile(HEADER "P=url-test,DIRECT\n", SOLARIS_EINVAL);
        compile(HEADER "P=url-test,DIRECT" URL ",interval=0,tolerance=-1\n", SOLARIS_EINVAL);
        solaris_config_t *image = compile(HEADER "P=url-test,DIRECT,url=https://127.0.0.1/ping\n",
                                          SOLARIS_HAS_TLS ? SOLARIS_OK : SOLARIS_ENOTSUP);
        solaris_config_release(image);
    }
    if (SOLARIS_HAS_GROUP_LOAD_BALANCE)
        compile(HEADER "P=load-balance,DIRECT" URL ",strategy=bad\n", SOLARIS_EINVAL);
}
static void check_health_choices(void)
{
    const uint64_t members[] = {11, 22, 33};
    solaris_group_health_t health[3] = {0};
    solaris_group_input_t input = {.members = members, .count = 3, .current = 0, .health = health};
    if (SOLARIS_HAS_GROUP_URL_TEST) {
        solaris_config_t *image = compile(HEADER "P=url-test,DIRECT" URL ",tolerance=50\n", SOLARIS_OK);
        const solaris_config_group_t *group = solaris_config_groups(image, NULL);
        CHECK(group->module->choose(group->config, &input) == 0);
        health[0].state = SOLARIS_HEALTH_FAIL;
        CHECK(group->module->choose(group->config, &input) == 1);
        health[2] = (solaris_group_health_t){.state = SOLARIS_HEALTH_PASS, .latency_ns = 50000000};
        CHECK(group->module->choose(group->config, &input) == 2);
        health[0] = (solaris_group_health_t){.state = SOLARIS_HEALTH_PASS, .latency_ns = 100000000};
        CHECK(group->module->choose(group->config, &input) == 0); /* exactly tolerance */
        ++health[0].latency_ns;
        CHECK(group->module->choose(group->config, &input) == 2);
        for (size_t i = 0; i < 3; ++i)
            health[i].state = SOLARIS_HEALTH_FAIL;
        input.current = 2;
        CHECK(group->module->choose(group->config, &input) == 2);
        solaris_config_release(image);
    }
    if (SOLARIS_HAS_GROUP_FALLBACK) {
        solaris_config_t *image = compile(HEADER "P=fallback,DIRECT" URL "\n", SOLARIS_OK);
        const solaris_config_group_t *group = solaris_config_groups(image, NULL);
        for (size_t i = 0; i < 3; ++i)
            health[i].state = SOLARIS_HEALTH_FAIL;
        CHECK(group->module->choose(group->config, &input) == 0);
        health[1].state = SOLARIS_HEALTH_UNKNOWN;
        health[2].state = SOLARIS_HEALTH_PASS;
        CHECK(group->module->choose(group->config, &input) == 1);
        health[0].state = SOLARIS_HEALTH_PASS;
        CHECK(group->module->choose(group->config, &input) == 0);
        solaris_config_release(image);
    }
}
static void check_balancing(void)
{
    if (!SOLARIS_HAS_GROUP_LOAD_BALANCE)
        return;
    solaris_config_t *image = compile(HEADER "Hash=load-balance,DIRECT" URL "\n"
                                     "Sticky=load-balance,DIRECT" URL ",strategy=sticky-sessions\n"
                                     "Rotate=load-balance,DIRECT" URL ",strategy=round-robin\n", SOLARIS_OK);
    const solaris_config_group_t *groups = solaris_config_groups(image, NULL);
    uint64_t members[] = {11, 22, 33};
    uint8_t alive[] = {1, 0, 1}, dead[] = {0, 0, 0};
    solaris_address_t source, dest;
    CHECK(solaris_address_parse("127.0.0.1", 4242, &source) == SOLARIS_OK);
    CHECK(solaris_address_parse("site.example", 1, &dest) == SOLARIS_OK);
    solaris_group_input_t input = {.members = members, .count = 3, .source = &source, .destination = &dest};
    size_t hits[3] = {0};
    for (uint16_t port = 1; port <= 4096; ++port) {
        dest.port = port;
        input.alive = NULL;
        size_t chosen = groups[0].module->choose(groups[0].config, &input);
        CHECK(chosen < 3);
        ++hits[chosen];
        input.alive = alive;
        size_t after = groups[0].module->choose(groups[0].config, &input);
        CHECK(after != 1 && (chosen == 1 || after == chosen));
        const uint64_t surviving[] = {33, 11};
        solaris_group_input_t removed = input;
        removed.members = surviving;
        removed.count = 2;
        removed.alive = NULL;
        CHECK(surviving[groups[0].module->choose(groups[0].config, &removed)] == members[after]);
        input.alive = dead;
        CHECK(groups[0].module->choose(groups[0].config, &input) == chosen);
    }
    for (size_t i = 0; i < 3; ++i)
        CHECK(hits[i] > 1100 && hits[i] < 1600);
    input.alive = NULL;
    size_t changed_source = 0;
    for (uint16_t port = 1; port <= 256; ++port) {
        dest.port = port;
        source.ip[3] = 1;
        size_t sticky = groups[1].module->choose(groups[1].config, &input);
        ++source.port;
        ++input.sequence;
        CHECK(groups[1].module->choose(groups[1].config, &input) == sticky);
        source.ip[3] = 2;
        changed_source += groups[1].module->choose(groups[1].config, &input) != sticky;
    }
    CHECK(changed_source > 100);
    for (uint64_t i = 0; i < 100; ++i) {
        input.sequence = i;
        input.alive = alive;
        CHECK(groups[2].module->choose(groups[2].config, &input) == (i % 2 ? 2u : 0u));
        input.alive = dead;
        CHECK(groups[2].module->choose(groups[2].config, &input) == (size_t)(i % 3));
    }
    solaris_config_release(image);
}
/* GLOBAL lists the configured groups, then the configured proxies, then the
 * built-in DIRECT and REJECT, and starts on its first member. */
static void check_global(void)
{
    if (!SOLARIS_HAS_GROUP_SELECT || !SOLARIS_HAS_DIRECT)
        return;
    solaris_config_t *image = compile("[General]\nconfig-version=1\nmode=global\n[Proxy]\nB=direct\nA=direct\n"
                                      "[Proxy Group]\nOuter=select,Inner,A\nInner=select,B\n", SOLARIS_OK);
    size_t count, node_count;
    const solaris_config_group_t *groups = solaris_config_groups(image, &count);
    const solaris_config_node_t *nodes = solaris_config_nodes(image, &node_count);
    const size_t builtin = node_count - 2, *order = solaris_config_group_order(image);
    CHECK(count == 3 && builtin >= 1 && !strcmp(nodes[builtin].name, "B") && !strcmp(nodes[builtin + 1].name, "A"));
    const solaris_config_group_t *global = &groups[2];
    CHECK(!strcmp(global->name, "GLOBAL") && global->id == solaris_config_global_target(image));
    CHECK(global->member_count == 2 + node_count && global->selected_id == groups[0].id);
    for (size_t i = 0; i < 2; ++i)
        CHECK(global->members[i] == groups[i].id && global->member_groups[i] == i);
    for (size_t i = 0; i < node_count; ++i) {
        size_t node = i < 2 ? builtin + i : i - 2;
        CHECK(global->members[2 + i] == nodes[node].id && global->member_groups[2 + i] == SIZE_MAX);
    }
    CHECK(order[0] == 1 && order[1] == 0 && order[2] == 2);
    CHECK(solaris_config_global_bypass(image));
    solaris_config_release(image);
    /* The bypass switch, and no group may contain GLOBAL (it contains them). */
    image = compile("[General]\nconfig-version=1\nmode=direct\nglobal-bypass-private=false\n", SOLARIS_OK);
    CHECK(!solaris_config_global_bypass(image));
    solaris_config_release(image);
    image = compile("[General]\nconfig-version=1\nmode=direct\nglobal-bypass-private=true\n", SOLARIS_OK);
    CHECK(solaris_config_global_bypass(image));
    solaris_config_release(image);
    compile("[General]\nconfig-version=1\nmode=direct\nglobal-bypass-private=1\n", SOLARIS_EINVAL);
    compile(HEADER "P=select,DIRECT,GLOBAL\n", SOLARIS_EINVAL);
}
int main(void)
{
    check_registry();
    check_health_choices();
    check_balancing();
    check_global();
    puts("group modules: configuration, DAG, health choices, flow strategies and GLOBAL membership passed");
    return 0;
}
