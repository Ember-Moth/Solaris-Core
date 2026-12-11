#if defined(__linux__) && !defined(_GNU_SOURCE)
#define _GNU_SOURCE 1
#endif
#include "adapters/inbound/tproxy/internal.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <uv.h>

#define CHECK(x) do { if (!(x)) { fprintf(stderr, "%s:%d: %s\n", __FILE__, __LINE__, #x); abort(); } } while (0)

static int next_fd, last_closed;
static int live, max_live, refuse;
static solaris_status_t open_reply(const solaris_address_t *local, int *fd)
{
    CHECK(local->port);
    if (refuse) return SOLARIS_EACCESS;
    *fd = ++next_fd;
    ++live;
    if (live > max_live) max_live = live;
    return SOLARIS_OK;
}
static void close_reply(int fd)
{
    CHECK(fd > 0 && live > 0);
    last_closed = fd;
    --live;
}

static void cache(void)
{
    solaris_budget_t *budget = NULL;
    CHECK(solaris_budget_create(1024u * 1024u, NULL, &budget) == SOLARIS_OK);
    solaris_address_t client, other, a, b, c;
    CHECK(solaris_address_parse("10.0.0.2", 2000, &client) == SOLARIS_OK);
    other = client;
    other.port++;
    CHECK(solaris_address_parse("198.18.0.1", 53, &a) == SOLARIS_OK);
    b = a;
    b.port++;
    CHECK(solaris_address_parse("198.18.0.2", 53, &c) == SOLARIS_OK);
    solaris_tproxy_cache_t sockets = {.budget = budget, .limit = 2, .open = open_reply, .close = close_reply};
    int first = -1, second = -1, third = -1, hit = -1;
    CHECK(solaris_tproxy_cache_get(&sockets, &client, &a, &first) == SOLARIS_OK);
    CHECK(solaris_tproxy_cache_get(&sockets, &client, &b, &second) == SOLARIS_OK);
    CHECK(solaris_tproxy_cache_get(&sockets, &client, &a, &hit) == SOLARIS_OK && hit == first);
    CHECK(solaris_tproxy_cache_get(&sockets, &other, &a, &third) == SOLARIS_OK && third != first);
    CHECK(last_closed == second && max_live == 2 && sockets.count == 2);
    solaris_tproxy_cache_remove(&sockets, &other);
    CHECK(sockets.count == 1 && last_closed == third);
    refuse = 1;
    CHECK(solaris_tproxy_cache_get(&sockets, &client, &c, &hit) == SOLARIS_EACCESS && sockets.count == 1);
    solaris_tproxy_cache_remove(&sockets, &client);
    CHECK(!sockets.count && !live && last_closed == first && !solaris_budget_used(budget));
    solaris_budget_release(budget);
}

static void decode(void)
{
    solaris_address_t v4, v6, out;
    struct sockaddr_storage raw;
    CHECK(solaris_address_parse("198.18.0.3", 12345, &v4) == SOLARIS_OK);
    CHECK(solaris_address_to_sockaddr(&v4, &raw) == SOLARIS_OK);
    unsigned char deliberately_unaligned[1 + sizeof(raw)];
    memcpy(deliberately_unaligned + 1, &raw, sizeof(raw));
    CHECK(solaris_tproxy_decode_endpoint(deliberately_unaligned + 1, sizeof(struct sockaddr_in), v4.family, &out)
          == SOLARIS_OK && solaris_address_equal(&out, &v4));
    CHECK(solaris_tproxy_decode_endpoint(&raw, sizeof(struct sockaddr_in) - 1u, v4.family, &out) == SOLARIS_EINVAL);
    CHECK(solaris_tproxy_decode_endpoint(&raw, sizeof(struct sockaddr_in6), SOLARIS_ADDRESS_IPV6, &out) == SOLARIS_EINVAL);
    CHECK(solaris_address_parse("fe80::abcd", 54321, &v6) == SOLARIS_OK);
    v6.scope_id = 7;
    CHECK(solaris_address_to_sockaddr(&v6, &raw) == SOLARIS_OK);
    CHECK(solaris_tproxy_decode_endpoint(&raw, sizeof(struct sockaddr_in6), v6.family, &out) == SOLARIS_OK &&
          solaris_address_equal(&out, &v6));
    v6.port = 0;
    CHECK(solaris_address_to_sockaddr(&v6, &raw) == SOLARIS_OK);
    CHECK(solaris_tproxy_decode_endpoint(&raw, sizeof(struct sockaddr_in6), v6.family, &out) == SOLARIS_EINVAL);
}

#ifdef SOLARIS_TPROXY_SUPPORTED
static void ancillary(int ipv6)
{
    union { struct cmsghdr alignment; unsigned char data[2 * CMSG_SPACE(sizeof(struct sockaddr_in6))]; } control = {0};
    size_t addrlen = ipv6 ? sizeof(struct sockaddr_in6) : sizeof(struct sockaddr_in);
    struct msghdr message = {.msg_control = control.data, .msg_controllen = CMSG_SPACE(addrlen)};
    struct cmsghdr *cmsg = CMSG_FIRSTHDR(&message);
    solaris_address_t expected, out;
    struct sockaddr_storage raw;
    CHECK(solaris_address_parse(ipv6 ? "fd00::4" : "198.18.0.4", 5432, &expected) == SOLARIS_OK);
    CHECK(solaris_address_to_sockaddr(&expected, &raw) == SOLARIS_OK);
    cmsg->cmsg_level = ipv6 ? IPPROTO_IPV6 : IPPROTO_IP;
    cmsg->cmsg_type = ipv6 ? IPV6_ORIGDSTADDR : IP_ORIGDSTADDR;
    cmsg->cmsg_len = CMSG_LEN(addrlen);
    memcpy(CMSG_DATA(cmsg), &raw, addrlen);
    CHECK(solaris_tproxy_original_dst(&message, expected.family, &out) == SOLARIS_OK &&
          solaris_address_equal(&out, &expected));
    memcpy(control.data + CMSG_SPACE(addrlen), control.data, CMSG_SPACE(addrlen));
    message.msg_controllen *= 2;
    CHECK(solaris_tproxy_original_dst(&message, expected.family, &out) == SOLARIS_EINVAL); /* duplicate */
    cmsg->cmsg_type = 0;
    CHECK(solaris_tproxy_original_dst(&message, expected.family, &out) == SOLARIS_OK); /* unrelated cmsg */
    message.msg_flags = MSG_CTRUNC;
    CHECK(solaris_tproxy_original_dst(&message, expected.family, &out) == SOLARIS_EMSGSIZE);
    message.msg_flags = MSG_TRUNC;
    CHECK(solaris_tproxy_original_dst(&message, expected.family, &out) == SOLARIS_EMSGSIZE);
    message.msg_flags = 0;
    message.msg_controllen = CMSG_LEN(addrlen);
    CHECK(solaris_tproxy_original_dst(&message, expected.family, &out) == SOLARIS_EINVAL); /* missing */
    cmsg->cmsg_len = CMSG_LEN(addrlen) + 1;
    CHECK(solaris_tproxy_original_dst(&message, expected.family, &out) == SOLARIS_EINVAL); /* malformed length */
}
#endif

int main(void)
{
    cache();
    decode();
#ifdef SOLARIS_TPROXY_SUPPORTED
    ancillary(0);
    ancillary(1);
#endif
    puts("TPROXY reply cache and original-destination decoder passed");
    return 0;
}
