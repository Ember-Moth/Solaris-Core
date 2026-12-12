#include "policy/route/internal.h"
#include "contracts/dns/lookup.h"
#include <assert.h>
#include <string.h>

struct solaris_route_job {
    solaris_scope_t scope;
    solaris_route_options_t options;
    solaris_route_result_t result;
    solaris_deferred_t deferred;
    solaris_deadline_t *deadline;
    void *resolver, *restorer;
    uint64_t due_ns;
    uint32_t floor, dns_min_rule;
    solaris_address_t source_ip;
    char domain[256];
    solaris_status_t status;
    int accepted, retained, settled, attempted, resolving, restoring, restored, delivering;
};
static void run(void *context);
static void settle(solaris_route_job_t *job, solaris_status_t status)
{
    if (job->settled) return;
    if (!solaris_dns_lookup_terminal(status) && solaris_executor_now_ns(job->scope.owner) >= job->due_ns)
        status = SOLARIS_ETIMEDOUT;
    job->status = status; job->settled = 1;
    solaris_scope_cancel(&job->scope);
}
static void cancel_scope(void *context)
{
    solaris_route_job_t *job = context;
    if (!job->settled) { job->settled = 1; job->status = SOLARIS_ECANCELLED; }
    if (job->deadline) solaris_deadline_cancel(job->deadline);
    if (job->resolver) job->options.cancel_resolve(job->options.context, job->resolver);
    if (job->restorer) job->options.cancel_restore(job->options.context, job->restorer);
}
static void release_plan(solaris_dial_plan_t *plan)
{
    solaris_status_t rc = solaris_dial_plan_release(plan); assert(rc == SOLARIS_OK); (void)rc;
}
static void destroy(void *context)
{
    solaris_route_job_t *job = context;
    assert(!job->deadline && !job->resolving && !job->resolver && !job->restoring && !job->restorer &&
           !job->deferred.queued);
    /* A successful selection is not handed to its caller until this barrier.
     * Explicit cancel or stop can revoke it after the matcher settled. */
    if (job->status == SOLARIS_OK && (!solaris_executor_accepting(job->scope.owner) ||
        solaris_executor_generation(job->scope.owner) != job->scope.generation)) job->status = SOLARIS_ECANCELLED;
    if (job->status != SOLARIS_OK) release_plan(&job->result.plan);
    job->delivering = 1;
    if (job->accepted) job->options.done(job->options.user, job->status, &job->result);
    release_plan(&job->result.plan);
    solaris_route_lease_release(&job->result.lease);
    if (job->retained) job->options.release(job->options.context);
    solaris_memory_free(job);
}
static void schedule(solaris_route_job_t *job)
{
    if (job->deferred.queued || job->settled) return;
    solaris_scope_retain(&job->scope);
    solaris_status_t rc = solaris_executor_defer(job->scope.owner, &job->deferred);
    assert(rc == SOLARIS_OK); (void)rc;
}
static void deadline(void *context, solaris_status_t status)
{
    solaris_route_job_t *job = context; job->deadline = NULL;
    if (status == SOLARIS_OK) settle(job, SOLARIS_ETIMEDOUT);
    solaris_scope_release(&job->scope);
}
static solaris_status_t system_resolve(void *context, solaris_executor_t *owner, const solaris_address_t *target,
    uint64_t timeout_ms, solaris_resolve_fn callback, void *user, void **request)
{
    (void)context;
    solaris_resolve_t *resolver = NULL;
    solaris_status_t rc = solaris_resolve_start(owner, target, timeout_ms, callback, user, &resolver);
    *request = resolver; return rc;
}
static void system_cancel(void *context, void *request) { (void)context; solaris_resolve_cancel(request); }
static int numeric(const solaris_address_t *address)
{ return address->family == SOLARIS_ADDRESS_IPV4 || address->family == SOLARIS_ADDRESS_IPV6; }
static solaris_address_t unmap(const solaris_address_t *address)
{
    solaris_address_t result = *address;
    static const uint8_t prefix[12] = {0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 255, 255};
    if (result.family == SOLARIS_ADDRESS_IPV6 && !memcmp(result.ip, prefix, sizeof(prefix))) {
        uint8_t ip[4]; memcpy(ip, result.ip + 12, sizeof(ip));
        memset(result.ip, 0, sizeof(result.ip)); memcpy(result.ip, ip, sizeof(ip));
        result.family = SOLARIS_ADDRESS_IPV4; result.scope_id = 0;
    }
    return result;
}
static void resolved(void *context, solaris_status_t status, const solaris_address_t *addresses, size_t count)
{
    solaris_route_job_t *job = context; job->resolver = NULL; job->resolving = 0;
    if (!job->settled) {
        if (solaris_dns_lookup_terminal(status)) settle(job, status);
        else if (solaris_executor_now_ns(job->scope.owner) >= job->due_ns) settle(job, SOLARIS_ETIMEDOUT);
        else {
            /* The resolver's ordered first usable address is the route address,
             * not an any-address match whose chosen dial target could differ. */
            if (status == SOLARIS_OK && addresses && count <= SOLARIS_RESOLVER_MAX_ADDRESSES) {
                for (size_t i = 0; i < count; ++i) if (numeric(&addresses[i])) {
                    job->result.metadata.resolved = unmap(&addresses[i]);
                    job->result.metadata.resolved.port = job->result.metadata.destination.port;
                    job->result.metadata.resolved_valid = 1; break;
                }
            }
            schedule(job);
        }
    }
    solaris_scope_release(&job->scope);
}
/* Fake-IP restore: a synthetic numeric destination is replaced by its name
 * before any rule runs, so domain rules and later lazy DNS see the name. */
static void restored(void *user, solaris_status_t status, const char *name, solaris_route_lease_t lease)
{
    solaris_route_job_t *job = user; job->restorer = NULL; job->restoring = 0; job->restored = 1;
    if (!job->settled && status == SOLARIS_OK) {
        solaris_address_t original = job->result.metadata.destination, target;
        size_t length = name ? strlen(name) : 0;
        if (!length || solaris_address_parse(name, original.port, &target) != SOLARIS_OK ||
            target.family != SOLARIS_ADDRESS_DOMAIN ||
            solaris_domain_normalize(SOLARIS_DOMAIN_EXACT, name, length, job->domain) != SOLARIS_OK) status = SOLARIS_EINVAL;
        else {
            job->result.synthetic = original; job->result.synthetic_valid = 1; job->result.lease = lease;
            memset(&lease, 0, sizeof(lease));
            job->result.metadata.destination = target; job->result.dial_target = target;
            job->result.metadata.domain_source = SOLARIS_DOMAIN_FAKEIP;
            memset(&job->result.metadata.sniffed, 0, sizeof(job->result.metadata.sniffed));
            job->attempted = job->result.metadata.resolved_valid = 0; job->dns_min_rule = 0;
        }
    }
    solaris_route_lease_release(&lease);
    if (!job->settled) {
        if (status == SOLARIS_OK) schedule(job);
        else settle(job, status);
    }
    solaris_scope_release(&job->scope);
}
static void restore_target(solaris_route_job_t *job)
{
    job->restoring = 1;
    solaris_scope_retain(&job->scope);
    solaris_status_t rc = job->options.restore(job->options.context, job->scope.owner,
        &job->result.metadata.destination, restored, job, &job->restorer);
    if (rc != SOLARIS_OK) {
        job->restoring = 0; job->restorer = NULL; job->restored = 1; solaris_scope_release(&job->scope);
        if (!job->settled) settle(job, rc);
    } else if (job->settled && job->restorer) job->options.cancel_restore(job->options.context, job->restorer);
}
static void resolve_target(solaris_route_job_t *job)
{
    job->attempted = 1; job->resolving = 1;
    uint64_t now = solaris_executor_now_ns(job->scope.owner);
    if (now >= job->due_ns) { job->resolving = 0; settle(job, SOLARIS_ETIMEDOUT); return; }
    uint64_t remaining = (job->due_ns - now - 1) / UINT64_C(1000000) + 1;
    solaris_scope_retain(&job->scope);
    solaris_status_t rc = job->options.resolve(job->options.context, job->scope.owner,
        &job->result.metadata.destination, remaining, resolved, job, &job->resolver);
    if (rc != SOLARIS_OK) {
        job->resolving = 0; job->resolver = NULL; solaris_scope_release(&job->scope);
        /* A rejected resolver call is still the one permitted resolution
         * attempt; later non-IP rules can make a valid routing decision. */
        if (!job->settled) {
            if (solaris_dns_lookup_terminal(rc)) settle(job, rc);
            else schedule(job);
        }
    } else if (job->settled && job->resolver) job->options.cancel_resolve(job->options.context, job->resolver);
}
static int route_only_domain(const solaris_route_job_t *job)
{
    return job->result.metadata.domain_source == SOLARIS_DOMAIN_SNIFF && !job->options.sniff_override_destination;
}
static solaris_status_t acquire(solaris_route_job_t *job, uint64_t target, uint64_t rule_index, int *skip_udp)
{
    solaris_dial_plan_t plan = {0}; uint32_t capabilities = 0;
    solaris_status_t rc = job->options.acquire(job->options.context, job->scope.owner, target, &job->result.metadata,
                                                &plan, &capabilities);
    if (rc != SOLARIS_OK || job->settled) { release_plan(&plan); return rc; }
    if (!plan.outbound || !plan.release || !plan.node_id || plan.outbound->owner != job->scope.owner) {
        release_plan(&plan); return SOLARIS_EINVAL;
    }
    uint32_t required = job->result.metadata.network == SOLARIS_NETWORK_TCP ? SOLARIS_OUTBOUND_STREAM : SOLARIS_OUTBOUND_DATAGRAM;
    if (!(capabilities & required)) {
        release_plan(&plan);
        if (skip_udp && required == SOLARIS_OUTBOUND_DATAGRAM) *skip_udp = 1;
        return SOLARIS_ENOTSUP;
    }
    job->result.plan = plan; job->result.rule_index = rule_index; job->result.effective_capabilities = capabilities;
    job->result.dial_target = job->result.metadata.destination;
    if (route_only_domain(job)) job->result.dial_target = job->result.metadata.original_destination;
    else if ((capabilities & SOLARIS_OUTBOUND_LOCAL_RESOLUTION) && job->result.metadata.resolved_valid &&
        job->result.metadata.destination.family == SOLARIS_ADDRESS_DOMAIN)
        job->result.dial_target = job->result.metadata.resolved;
    settle(job, SOLARIS_OK); return SOLARIS_OK;
}
/* Global mode bypass: the destination actually dialled decides. A sniffed
 * name that only routes keeps its numeric endpoint; a restored Fake-IP
 * destination is its name by now, so the synthetic address never counts. */
static int private_address(const solaris_address_t *address)
{
    const uint8_t *ip = address->ip;
    if (address->family == SOLARIS_ADDRESS_IPV4)
        return ip[0] == 127 || ip[0] == 10 || (ip[0] == 172 && (ip[1] & 0xf0) == 16) ||
               (ip[0] == 192 && ip[1] == 168) || (ip[0] == 169 && ip[1] == 254) ||
               (ip[0] == 100 && (ip[1] & 0xc0) == 64) || (ip[0] & 0xf0) == 224 ||
               (ip[0] == 255 && ip[1] == 255 && ip[2] == 255 && ip[3] == 255);
    static const uint8_t loopback[16] = {0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1};
    return !memcmp(ip, loopback, sizeof(loopback)) || (ip[0] & 0xfe) == 0xfc || ip[0] == 0xff ||
           (ip[0] == 0xfe && (ip[1] & 0xc0) == 0x80);
}
static int local_destination(const solaris_route_job_t *job)
{
    const solaris_address_t *target = route_only_domain(job) ? &job->result.metadata.original_destination :
        &job->result.metadata.destination;
    if (numeric(target)) {
        solaris_address_t address = unmap(target);
        return private_address(&address);
    }
    size_t length = strlen(job->domain);
    return !strcmp(job->domain, "localhost") || (length > 6 && !strcmp(job->domain + length - 6, ".local"));
}
/* Generic multi-dimension evaluation: domain table -> pruned residuals ->
 * source trie -> destination trie (when numeric/resolved); returns 1 when
 * lazy DNS must run before deciding. No per-kind branches. */
static int evaluate(solaris_route_job_t *job, uint32_t *out_rule)
{
    const solaris_route_table_t *table = job->options.table;
    if (!table || !table->rule_count) { *out_rule = 0; return 0; }
    uint32_t floor = job->floor;
    uint32_t best = (table->final_index >= floor && table->final_index < table->rule_count)
                        ? table->final_index : (uint32_t)table->rule_count;
    solaris_rule_flow_t flow = {.domain = job->domain, .source = job->source_ip,
                                .destination = job->result.metadata.destination,
                                .network = job->result.metadata.network};
    int have_dst_ip = 0;
    uint32_t dst_min = floor;
    const solaris_address_t *ip_target = route_only_domain(job) ? &job->result.metadata.original_destination :
        &job->result.metadata.destination;
    if (numeric(ip_target)) {
        flow.destination_ip = unmap(ip_target);
        have_dst_ip = 1;
    } else if (job->result.metadata.resolved_valid) {
        flow.destination_ip = job->result.metadata.resolved;
        have_dst_ip = 1;
        if (job->dns_min_rule > dst_min) dst_min = job->dns_min_rule;
    }
    flow.destination_ip_valid = (uint32_t)have_dst_ip;
    if (job->domain[0] && best > floor)
        best = solaris_route_domain_lookup(table, job->domain, floor, best);
    if (best > floor)
        best = solaris_route_residual_lookup(table, &flow, floor, best, have_dst_ip, dst_min);
    if (best > floor && numeric(&flow.source))
        best = solaris_route_cidr_lookup(&table->src_cidr, &flow.source, floor, best);
    if (best > floor && have_dst_ip && dst_min < best)
        best = solaris_route_cidr_lookup(&table->dst_cidr, &flow.destination_ip, dst_min, best);
    if (!have_dst_ip && !job->attempted && job->result.metadata.destination.family == SOLARIS_ADDRESS_DOMAIN) {
        uint32_t next_resolve = solaris_route_next_resolve(table, floor, best);
        if (next_resolve < best) { job->dns_min_rule = next_resolve; return 1; }
    }
    *out_rule = best;
    return 0;
}
static void run(void *context)
{
    solaris_route_job_t *job = context;
    if (job->settled) goto done;
    if (solaris_executor_now_ns(job->scope.owner) >= job->due_ns) { settle(job, SOLARIS_ETIMEDOUT); goto done; }
    if (job->restoring) goto done;
    if (!job->restored && job->options.restore && numeric(&job->result.metadata.destination) &&
        job->options.synthetic(job->options.context, &job->result.metadata.destination)) {
        restore_target(job); goto done;
    }
    job->restored = 1;
    solaris_flow_metadata_t *metadata = &job->result.metadata;
    if (metadata->domain_source == SOLARIS_DOMAIN_NONE && metadata->sniffed.family == SOLARIS_ADDRESS_DOMAIN) {
        const char *end = memchr(metadata->sniffed.host, 0, sizeof(metadata->sniffed.host));
        if (!end || solaris_domain_normalize(SOLARIS_DOMAIN_EXACT, metadata->sniffed.host,
                (size_t)(end - metadata->sniffed.host), job->domain) != SOLARIS_OK) {
            settle(job, SOLARIS_EINVAL); goto done;
        }
        metadata->sniffed.port = metadata->original_destination.port;
        metadata->destination = metadata->sniffed;
        metadata->domain_source = SOLARIS_DOMAIN_SNIFF;
        metadata->resolved_valid = 0;
        job->attempted = 0;
    }
    if (job->options.mode != SOLARIS_MODE_RULE) {
        uint64_t target = job->options.mode == SOLARIS_MODE_DIRECT ? job->options.direct_target : job->options.global_target;
        if (job->options.mode == SOLARIS_MODE_GLOBAL && job->options.global_bypass && job->options.direct_target &&
            local_destination(job)) target = job->options.direct_target;
        solaris_status_t rc = acquire(job, target, UINT64_MAX, NULL);
        if (rc != SOLARIS_OK && !job->settled) settle(job, rc);
        goto done;
    }
    for (unsigned work = 0; work < 64 && !job->settled && !job->resolving; ++work) {
        uint32_t matched = 0;
        if (evaluate(job, &matched)) { resolve_target(job); break; }
        const solaris_route_table_t *table = job->options.table;
        if (!table || matched >= table->rule_count) {
            solaris_status_t rc = acquire(job, job->options.direct_target, UINT64_MAX, NULL);
            if (rc != SOLARIS_OK && !job->settled) settle(job, rc);
            break;
        }
        int skip = 0;
        const solaris_route_rule_slot_t *slot = &table->rules[matched];
        solaris_status_t rc = acquire(job, slot->target_id, matched, &skip);
        if (rc == SOLARIS_OK) break;
        if (skip && !(slot->flags & SOLARIS_RULE_SLOT_FINAL)) { job->floor = matched + 1u; continue; }
        if (!job->settled) settle(job, rc);
        break;
    }
    if (!job->settled && !job->resolving) schedule(job);
done:
    solaris_scope_release(&job->scope);
}
solaris_status_t solaris_route_start(const solaris_route_options_t *options, solaris_route_job_t **out)
{
    if (!out) return SOLARIS_EINVAL;
    *out = NULL;
    if (!options || !options->owner || !options->acquire || !options->done ||
        options->mode < SOLARIS_MODE_RULE || options->mode > SOLARIS_MODE_DIRECT ||
        (!options->direct_target && (options->mode == SOLARIS_MODE_DIRECT ||
            (options->mode == SOLARIS_MODE_RULE &&
             (!options->table || options->table->final_index >= options->table->rule_count)))) ||
        (options->mode == SOLARIS_MODE_GLOBAL && !options->global_target) || !options->timeout_ms ||
        options->timeout_ms > UINT64_MAX / UINT64_C(1000000) ||
        ((options->retain == NULL) != (options->release == NULL)) ||
        ((options->resolve == NULL) != (options->cancel_resolve == NULL)) ||
        ((options->restore == NULL) != (options->cancel_restore == NULL)) ||
        ((options->restore == NULL) != (options->synthetic == NULL)) ||
        (options->metadata.network != SOLARIS_NETWORK_TCP && options->metadata.network != SOLARIS_NETWORK_UDP) ||
        !options->metadata.destination.port || options->metadata.resolved_valid > 1 ||
        (options->metadata.resolved_valid && !numeric(&options->metadata.resolved)) ||
        (!numeric(&options->metadata.source) && options->metadata.source.family != 0)) return SOLARIS_EINVAL;
    if (!solaris_executor_is_owner(options->owner)) return SOLARIS_ETHREAD;
    char domain[256] = {0};
    const solaris_address_t *target = &options->metadata.destination;
    if (target->family == SOLARIS_ADDRESS_DOMAIN) {
        const char *end = memchr(target->host, 0, sizeof(target->host));
        if (!end || solaris_domain_normalize(SOLARIS_DOMAIN_EXACT, target->host, (size_t)(end - target->host), domain) != SOLARIS_OK)
            return SOLARIS_EINVAL;
    } else if (!numeric(target)) return SOLARIS_EINVAL;
    uint64_t now = solaris_executor_now_ns(options->owner), duration = options->timeout_ms * UINT64_C(1000000);
    if (now > UINT64_MAX - duration) return SOLARIS_EOVERFLOW;
    solaris_route_job_t *job = solaris_memory_allocate(solaris_executor_budget(options->owner), sizeof(*job));
    if (!job) return SOLARIS_ENOMEM;
    memset(job, 0, sizeof(*job)); job->options = *options; job->result.metadata = options->metadata;
    job->result.metadata.original_destination = *target;
    job->result.metadata.domain_source = numeric(target) ? SOLARIS_DOMAIN_NONE : SOLARIS_DOMAIN_EXPLICIT;
    if (!numeric(target)) memset(&job->result.metadata.sniffed, 0, sizeof(job->result.metadata.sniffed));
    job->result.dial_target = options->metadata.destination; job->result.rule_index = UINT64_MAX;
    job->source_ip = numeric(&options->metadata.source) ? unmap(&options->metadata.source) : options->metadata.source;
    if (job->result.metadata.resolved_valid) {
        job->result.metadata.resolved = unmap(&job->result.metadata.resolved);
        job->result.metadata.resolved.port = target->port;
    }
    memcpy(job->domain, domain, sizeof(domain)); job->attempted = options->metadata.resolved_valid || numeric(target);
    job->due_ns = now + duration; job->status = SOLARIS_ECANCELLED;
    job->deferred = (solaris_deferred_t){.run = run, .context = job};
    if (!job->options.resolve) { job->options.resolve = system_resolve; job->options.cancel_resolve = system_cancel; }
    solaris_status_t rc = solaris_scope_init(&job->scope, options->owner, cancel_scope, destroy, job);
    if (rc != SOLARIS_OK) { solaris_memory_free(job); return rc; }
    solaris_scope_retain(&job->scope);
    rc = solaris_deadline_start(options->owner, options->timeout_ms, deadline, job, &job->deadline);
    if (rc != SOLARIS_OK) { solaris_scope_release(&job->scope); settle(job, rc); return rc; }
    if (job->options.retain) { job->options.retain(job->options.context); job->retained = 1; }
    job->accepted = 1; *out = job; schedule(job); return SOLARIS_OK;
}
void solaris_route_cancel(solaris_route_job_t *job)
{
    if (!job || !solaris_executor_is_owner(job->scope.owner) || job->delivering) return;
    if (job->settled && job->status == SOLARIS_OK) job->status = SOLARIS_ECANCELLED;
    else settle(job, SOLARIS_ECANCELLED);
}
void solaris_route_lease_release(solaris_route_lease_t *lease)
{
    if (!lease) return;
    solaris_route_lease_t taken = *lease; memset(lease, 0, sizeof(*lease));
    if (taken.release) taken.release(taken.context);
}
void solaris_route_result_take_lease(solaris_route_result_t *result, solaris_route_lease_t *out)
{
    if (!out) return;
    memset(out, 0, sizeof(*out));
    if (result) { *out = result->lease; memset(&result->lease, 0, sizeof(result->lease)); }
}
solaris_status_t solaris_route_result_take_plan(solaris_route_result_t *result, solaris_dial_plan_t *out)
{
    if (!out || !result || out == &result->plan) return SOLARIS_EINVAL;
    memset(out, 0, sizeof(*out));
    if (!result->plan.outbound) return SOLARIS_EINVAL;
    if (!solaris_executor_is_owner(result->plan.outbound->owner)) return SOLARIS_ETHREAD;
    *out = result->plan; memset(&result->plan, 0, sizeof(result->plan)); return SOLARIS_OK;
}
