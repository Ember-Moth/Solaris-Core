#include "config/image/internal.h"
#include "contracts/config/chain.h"
#include <stdlib.h>
#include <string.h>

/* Offline half of the proxy_chain module: resolves `underlying-proxy`,
 * rejects cycles through nodes and groups, checks what every hop must carry,
 * and lays out one outbound instance per path. */
typedef struct chain_ref {
    struct chain_ref *next;
    size_t node, record;
    cfg_node_t *value;
    uint16_t port;
} chain_ref_t;
typedef struct chain_scratch {
    chain_ref_t *head, **tail;
} chain_scratch_t;
typedef struct vertex_key {
    uint64_t id;
    size_t vertex;
} vertex_key_t;
/* Explicit DFS frames keep stack use independent of chain and group depth. */
typedef struct frame {
    size_t vertex, next;
} frame_t;
typedef struct chain_state {
    cfg_context_t *c;
    solaris_config_t *image;
    size_t nodes, vertices;
    chain_ref_t **refs;   /* per node, NULL when unchained */
    size_t *target;       /* per node: vertex of its underlying proxy */
    vertex_key_t *keys;   /* sorted by id */
    size_t *order;        /* finished vertices, hops first */
    size_t finished;
} chain_state_t;

static void path_of(const chain_ref_t *ref, char out[256])
{
    (void)snprintf(out, 256, "Proxy[%zu].underlying-proxy", ref->record);
}
static void fail(chain_state_t *s, const chain_ref_t *ref, solaris_status_t status, const char *message)
{
    char path[256];
    path_of(ref, path);
    cfg_fail(s->c, ref->value, path, status, message);
}
static void reference(cfg_context_t *c, size_t node, size_t record, cfg_node_t *value, cfg_node_t *port)
{
    chain_scratch_t *scratch = c->chain;
    if (!scratch) {
        scratch = cfg_alloc(&c->ast, sizeof(*scratch));
        if (!scratch) {
            cfg_fail(c, value, "Proxy", SOLARIS_ENOMEM, "configuration memory budget exhausted");
            return;
        }
        scratch->tail = &scratch->head;
        c->chain = scratch;
    }
    chain_ref_t *ref = cfg_alloc(&c->ast, sizeof(*ref));
    if (!ref) {
        cfg_fail(c, value, "Proxy", SOLARIS_ENOMEM, "configuration memory budget exhausted");
        return;
    }
    /* The module already accepted the port: plain decimal 1-65535. */
    unsigned long number = port && port->scalar ? strtoul(port->scalar, NULL, 10) : 0u;
    *ref = (chain_ref_t){.node = node, .record = record, .value = value, .port = (uint16_t)number};
    *scratch->tail = ref;
    scratch->tail = &ref->next;
}

static int compare_keys(const void *a, const void *b)
{
    uint64_t x = ((const vertex_key_t *)a)->id, y = ((const vertex_key_t *)b)->id;
    return x < y ? -1 : x > y;
}
static size_t vertex_of(const chain_state_t *s, uint64_t id)
{
    vertex_key_t key = {.id = id};
    const vertex_key_t *found = bsearch(&key, s->keys, s->vertices, sizeof(*s->keys), compare_keys);
    return found ? found->vertex : SIZE_MAX;
}
/* Successor `index` of a vertex: a chained node has its underlying proxy, a
 * group its members. SIZE_MAX past the end. */
static size_t successor(const chain_state_t *s, size_t vertex, size_t index)
{
    if (vertex < s->nodes)
        return s->refs[vertex] && index == 0 ? s->target[vertex] : SIZE_MAX;
    const solaris_config_group_t *group = &s->image->groups[vertex - s->nodes];
    if (index >= group->member_count)
        return SIZE_MAX;
    size_t child = group->member_groups[index];
    return child != SIZE_MAX ? s->nodes + child : vertex_of(s, group->members[index]);
}
static const solaris_outbound_module_t *module_of(const chain_state_t *s, size_t node)
{
    return solaris_registry_find(s->c->registry, s->image->nodes[node].type);
}
/* A local outbound (DIRECT) as a hop means the node dials its server itself. */
static int local_hop(const chain_state_t *s, size_t node)
{
    const solaris_outbound_module_t *module = module_of(s, node);
    return module && (module->capabilities & SOLARIS_OUTBOUND_LOCAL_RESOLUTION);
}

static int resolve(chain_state_t *s, chain_scratch_t *scratch)
{
    for (chain_ref_t *ref = scratch->head; ref; ref = ref->next) {
        const char *name = ref->value->scalar;
        uint64_t id = cfg_target(s->c, name);
        size_t vertex = id ? vertex_of(s, id) : SIZE_MAX;
        if (vertex == SIZE_MAX) {
            const char *trimmed = cfg_trimmed_outbound(name);
            fail(s, ref, trimmed ? SOLARIS_ENOTSUP : SOLARIS_EINVAL, trimmed ? trimmed : "unknown underlying proxy");
            continue;
        }
        if (vertex < s->nodes && !s->image->nodes[vertex].server) {
            fail(s, ref, SOLARIS_EINVAL, "underlying proxy must be a remote proxy node or a policy group");
            continue;
        }
        s->refs[ref->node] = ref;
        s->target[ref->node] = vertex;
        s->image->nodes[ref->node].underlying_id = id;
    }
    return !s->c->errors;
}

/* Rejects every cycle through underlying proxies and group members (groups
 * alone are already acyclic), then derives each vertex's server lookup need
 * and longest hop count in hops-first order. */
static int walk(chain_state_t *s)
{
    frame_t *stack = cfg_alloc(&s->c->ast, s->vertices * sizeof(*stack));
    uint8_t *state = cfg_alloc(&s->c->ast, s->vertices);
    size_t *hops = cfg_alloc(&s->c->ast, s->vertices * sizeof(*hops));
    int *lookup = cfg_alloc(&s->c->ast, s->vertices * sizeof(*lookup));
    s->order = cfg_alloc(&s->c->ast, s->vertices * sizeof(*s->order));
    if (!stack || !state || !hops || !lookup || !s->order) {
        cfg_fail(s->c, NULL, "Proxy", SOLARIS_ENOMEM, "configuration memory budget exhausted");
        return 0;
    }
    for (size_t root = 0; root < s->vertices; ++root) {
        if (state[root])
            continue;
        size_t depth = 1;
        stack[0] = (frame_t){root, 0};
        state[root] = 1;
        while (depth) {
            frame_t *top = &stack[depth - 1];
            size_t next = successor(s, top->vertex, top->next);
            if (next == SIZE_MAX && top->vertex >= s->nodes &&
                top->next < s->image->groups[top->vertex - s->nodes].member_count) {
                ++top->next; /* a member that resolves to nothing was already reported */
                continue;
            }
            if (next == SIZE_MAX) {
                size_t v = top->vertex;
                if (v < s->nodes) {
                    lookup[v] = s->image->nodes[v].server_lookup;
                    if (s->refs[v]) {
                        size_t t = s->target[v];
                        lookup[v] = lookup[t];
                        hops[v] = (t < s->nodes) + hops[t];
                        if (hops[v] > SOLARIS_CHAIN_HOP_LIMIT)
                            fail(s, s->refs[v], SOLARIS_EINVAL, "proxy chain is longer than 8 nodes");
                    }
                } else {
                    const solaris_config_group_t *group = &s->image->groups[v - s->nodes];
                    for (size_t i = 0; i < group->member_count; ++i) {
                        size_t m = successor(s, v, i);
                        if (m == SIZE_MAX)
                            continue;
                        lookup[v] |= lookup[m];
                        size_t through = (m < s->nodes) + hops[m];
                        hops[v] = through > hops[v] ? through : hops[v];
                    }
                }
                state[v] = 2;
                s->order[s->finished++] = v;
                --depth;
                continue;
            }
            ++top->next;
            if (state[next] == 1) {
                /* Every cycle crosses an underlying edge: report the first
                 * chained node on it. */
                size_t from = depth;
                while (from && stack[from - 1].vertex != next)
                    --from;
                for (size_t i = from ? from - 1 : 0; i < depth; ++i)
                    if (stack[i].vertex < s->nodes && s->refs[stack[i].vertex]) {
                        fail(s, s->refs[stack[i].vertex], SOLARIS_EINVAL,
                             "cyclic proxy chain: the underlying proxy reaches this node again");
                        return 0;
                    }
                cfg_fail(s->c, NULL, "Proxy", SOLARIS_EINVAL, "cyclic proxy chain");
                return 0;
            }
            if (!state[next]) {
                state[next] = 1;
                stack[depth++] = (frame_t){next, 0};
            }
        }
    }
    if (s->c->errors)
        return 0;
    for (size_t v = 0; v < s->vertices; ++v) {
        if (v < s->nodes)
            s->image->nodes[v].server_lookup = lookup[v];
        else
            s->image->groups[v - s->nodes].server_lookup = lookup[v];
    }
    return 1;
}

/* Distinct leaf nodes of a node's underlying proxy, first reached first. */
static size_t leaves(chain_state_t *s, size_t node, size_t *out, size_t *mark, frame_t *stack)
{
    size_t stamp = node + 1, count = 0, target = s->target[node];
    if (target < s->nodes) {
        out[0] = target;
        return 1;
    }
    size_t depth = 1;
    stack[0] = (frame_t){target, 0};
    mark[target] = stamp;
    while (depth) {
        frame_t *top = &stack[depth - 1];
        size_t next = successor(s, top->vertex, top->next);
        if (top->next >= s->image->groups[top->vertex - s->nodes].member_count) {
            --depth;
            continue;
        }
        ++top->next;
        if (next == SIZE_MAX || mark[next] == stamp)
            continue;
        mark[next] = stamp;
        if (next < s->nodes)
            out[count++] = next;
        else
            stack[depth++] = (frame_t){next, 0};
    }
    return count;
}
/* What every hop must carry for this node: its TCP stream, a domain server
 * name, and with native UDP enabled real datagrams to it. */
static void check_hops(chain_state_t *s, size_t node, const size_t *leaf, size_t count)
{
    const solaris_config_node_t *n = &s->image->nodes[node];
    int native = n->udp_enabled && (n->requirements & SOLARIS_MODULE_REQUIRES_DATAGRAM);
    solaris_address_t server;
    int domain = solaris_address_parse(n->server, 1, &server) != SOLARIS_OK || server.family == SOLARIS_ADDRESS_DOMAIN;
    for (size_t i = 0; i < count; ++i) {
        const solaris_outbound_module_t *module = module_of(s, leaf[i]);
        if (!module || local_hop(s, leaf[i]) || !module->address)
            continue; /* DIRECT dials physically; REJECT refuses every open */
        uint32_t caps = module->capabilities;
        if (!(caps & SOLARIS_OUTBOUND_STREAM) || (domain && !(caps & SOLARIS_OUTBOUND_STREAM_DOMAIN))) {
            fail(s, s->refs[node], SOLARIS_ENOTSUP, "an underlying node cannot open a stream to this server");
            return;
        }
        if (native && (!s->image->nodes[leaf[i]].udp_enabled || !(caps & SOLARIS_OUTBOUND_DATAGRAM) ||
                       (domain && !(caps & SOLARIS_OUTBOUND_DATAGRAM_DOMAIN)))) {
            fail(s, s->refs[node], SOLARIS_EINVAL,
                 "native UDP needs every underlying node to relay UDP (udp-relay=true)");
            return;
        }
    }
}
static void layout(chain_state_t *s)
{
    cfg_context_t *c = s->c;
    size_t *mark = cfg_alloc(&c->ast, s->vertices * sizeof(*mark));
    frame_t *stack = cfg_alloc(&c->ast, s->vertices * sizeof(*stack));
    size_t **lists = cfg_alloc(&c->ast, s->nodes * sizeof(*lists));
    size_t *list_count = cfg_alloc(&c->ast, s->nodes * sizeof(*list_count));
    size_t *scratch = cfg_alloc(&c->ast, s->nodes * sizeof(*scratch));
    solaris_config_chain_node_t *nodes = cfg_alloc(&s->image->arena, s->nodes * sizeof(*nodes));
    if (!mark || !stack || !lists || !list_count || !scratch || !nodes) {
        cfg_fail(c, NULL, "Proxy", SOLARIS_ENOMEM, "configuration memory budget exhausted");
        return;
    }
    /* Count first: a node has one slot per slot of each hop leaf. */
    size_t total = 0, chained = 0;
    for (size_t i = 0; i < s->finished; ++i) {
        size_t v = s->order[i];
        if (v >= s->nodes)
            continue;
        nodes[v].count = 1;
        if (!s->refs[v]) {
            total++;
            continue;
        }
        list_count[v] = leaves(s, v, scratch, mark, stack);
        lists[v] = cfg_alloc(&c->ast, (list_count[v] ? list_count[v] : 1) * sizeof(**lists));
        if (!lists[v]) {
            cfg_fail(c, NULL, "Proxy", SOLARIS_ENOMEM, "configuration memory budget exhausted");
            return;
        }
        memcpy(lists[v], scratch, list_count[v] * sizeof(**lists));
        check_hops(s, v, lists[v], list_count[v]);
        size_t count = 0;
        for (size_t k = 0; k < list_count[v]; ++k)
            count += nodes[lists[v][k]].count;
        if (!list_count[v] || count > SOLARIS_CHAIN_INSTANCE_LIMIT - chained) {
            fail(s, s->refs[v], list_count[v] ? SOLARIS_EOVERFLOW : SOLARIS_EINVAL,
                 list_count[v] ? "proxy chains need more than 1024 outbound instances" : "underlying group has no node");
            return;
        }
        chained += count;
        nodes[v].count = count;
        total += count;
    }
    if (c->errors)
        return;
    solaris_config_chain_slot_t *slots = cfg_alloc(&s->image->arena, total * sizeof(*slots));
    solaris_config_chain_t *chain = cfg_alloc(&s->image->arena, sizeof(*chain));
    if (!slots || !chain) {
        cfg_fail(c, NULL, "Proxy", SOLARIS_ENOMEM, "configuration memory budget exhausted");
        return;
    }
    /* Hops-first order makes every slot's via precede it. */
    size_t used = 0;
    for (size_t i = 0; i < s->finished; ++i) {
        size_t v = s->order[i];
        if (v >= s->nodes)
            continue;
        nodes[v].first = used;
        if (!s->refs[v]) {
            slots[used++] = (solaris_config_chain_slot_t){.node = v, .via = SIZE_MAX};
            continue;
        }
        const solaris_config_node_t *n = &s->image->nodes[v];
        if (solaris_address_parse(n->server, s->refs[v]->port, &nodes[v].server) != SOLARIS_OK)
            nodes[v].server = (solaris_address_t){0};
        for (size_t k = 0; k < list_count[v]; ++k) {
            size_t leaf = lists[v][k];
            for (size_t j = 0; j < nodes[leaf].count; ++j) {
                const solaris_config_chain_slot_t *via = &slots[nodes[leaf].first + j];
                solaris_config_chain_slot_t *slot = &slots[used++];
                *slot = (solaris_config_chain_slot_t){.node = v, .via = nodes[leaf].first + j,
                                                      .physical = local_hop(s, leaf), .hop_count = via->hop_count + 1};
                memcpy(slot->hop_ids, via->hop_ids, via->hop_count * sizeof(*slot->hop_ids));
                slot->hop_ids[via->hop_count] = s->image->nodes[leaf].id;
            }
        }
    }
    *chain = (solaris_config_chain_t){.slot_count = total, .slots = slots, .nodes = nodes};
    s->image->chain = chain;
}
static void compile(cfg_context_t *c)
{
    chain_scratch_t *scratch = c->chain;
    if (!scratch || !scratch->head)
        return;
    solaris_config_t *image = c->image;
    chain_state_t s = {.c = c, .image = image, .nodes = image->snapshot.node_count};
    s.vertices = s.nodes + image->snapshot.group_count;
    s.refs = cfg_alloc(&c->ast, s.nodes * sizeof(*s.refs));
    s.target = cfg_alloc(&c->ast, s.nodes * sizeof(*s.target));
    s.keys = cfg_alloc(&c->ast, s.vertices * sizeof(*s.keys));
    if (!s.refs || !s.target || !s.keys) {
        cfg_fail(c, NULL, "Proxy", SOLARIS_ENOMEM, "configuration memory budget exhausted");
        return;
    }
    for (size_t i = 0; i < s.nodes; ++i)
        s.keys[i] = (vertex_key_t){image->nodes[i].id, i};
    for (size_t i = 0; i < image->snapshot.group_count; ++i)
        s.keys[s.nodes + i] = (vertex_key_t){image->groups[i].id, s.nodes + i};
    qsort(s.keys, s.vertices, sizeof(*s.keys), compare_keys);
    if (resolve(&s, scratch) && walk(&s))
        layout(&s);
}

const solaris_chain_config_t solaris_builtin_chain_config = {.reference = reference, .compile = compile};
