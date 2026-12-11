#if defined(__linux__) && !defined(_GNU_SOURCE)
#define _GNU_SOURCE 1
#endif
#include "adapters/inbound/tproxy/internal.h"
#include <string.h>
#include <uv.h>

solaris_status_t solaris_tproxy_decode_endpoint(const void *data, size_t size, uint32_t family, solaris_address_t *out)
{
    struct sockaddr_storage address = {0};
    size_t expected;
    int native_family;
    if (family == SOLARIS_ADDRESS_IPV4) {
        expected = sizeof(struct sockaddr_in);
        native_family = AF_INET;
    } else if (family == SOLARIS_ADDRESS_IPV6) {
        expected = sizeof(struct sockaddr_in6);
        native_family = AF_INET6;
    } else return SOLARIS_EINVAL;
    if (size != expected) return SOLARIS_EINVAL;
    memcpy(&address, data, size); /* Ancillary payload need not align as a sockaddr. */
    if (address.ss_family != native_family) return SOLARIS_EINVAL;
    solaris_status_t rc = solaris_address_from_sockaddr((const struct sockaddr *)&address, out);
    return rc == SOLARIS_OK && out->port ? SOLARIS_OK : SOLARIS_EINVAL;
}

#ifdef SOLARIS_TPROXY_SUPPORTED
#include "transport/socket/internal.h"
#include <errno.h>
#include <sys/socket.h>
#include <unistd.h>

solaris_status_t solaris_tproxy_original_dst(const struct msghdr *message, uint32_t family, solaris_address_t *out)
{
    if (message->msg_flags & (MSG_TRUNC | MSG_CTRUNC)) return SOLARIS_EMSGSIZE;
    int level = family == SOLARIS_ADDRESS_IPV6 ? IPPROTO_IPV6 : IPPROTO_IP;
    int type = family == SOLARIS_ADDRESS_IPV6 ? IPV6_ORIGDSTADDR : IP_ORIGDSTADDR;
    const unsigned char *control = message->msg_control;
    size_t remaining = message->msg_controllen;
    int found = 0;
    while (remaining >= CMSG_LEN(0)) {
        struct cmsghdr header;
        memcpy(&header, control, sizeof(header));
        if (header.cmsg_len < CMSG_LEN(0) || header.cmsg_len > remaining) return SOLARIS_EINVAL;
        if (header.cmsg_level == level && header.cmsg_type == type) {
            if (found || solaris_tproxy_decode_endpoint(control + CMSG_LEN(0), header.cmsg_len - CMSG_LEN(0),
                                                        family, out) != SOLARIS_OK) return SOLARIS_EINVAL;
            found = 1;
        }
        size_t stride = CMSG_ALIGN(header.cmsg_len);
        if (stride >= remaining) break; /* The last message need not include padding. */
        control += stride;
        remaining -= stride;
    }
    return found ? SOLARIS_OK : SOLARIS_EINVAL;
}

static solaris_status_t option(int fd, int level, int name)
{
    const int on = 1;
    if (setsockopt(fd, level, name, &on, sizeof(on)) == 0) return SOLARIS_OK;
    return solaris_socket_status(uv_translate_sys_error(errno));
}

static solaris_status_t transparent(int fd, uint32_t family)
{
    return family == SOLARIS_ADDRESS_IPV6 ? option(fd, IPPROTO_IPV6, IPV6_TRANSPARENT) :
        option(fd, IPPROTO_IP, IP_TRANSPARENT);
}

static solaris_status_t prepare_tcp(void *context, uintptr_t handle, uint32_t family, uint32_t kind)
{
    (void)context;
    (void)kind;
    return transparent((int)handle, family);
}

static solaris_status_t udp_bind(const solaris_address_t *local, int receive, int *out)
{
    struct sockaddr_storage address;
    solaris_status_t rc = solaris_address_to_sockaddr(local, &address);
    if (rc != SOLARIS_OK) return rc;
    int v6 = local->family == SOLARIS_ADDRESS_IPV6;
    int fd = socket(v6 ? AF_INET6 : AF_INET, SOCK_DGRAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
    if (fd < 0) return solaris_socket_status(uv_translate_sys_error(errno));
    rc = transparent(fd, local->family);
    if (rc == SOLARIS_OK && v6) rc = option(fd, IPPROTO_IPV6, IPV6_V6ONLY);
    if (rc == SOLARIS_OK && receive)
        rc = v6 ? option(fd, IPPROTO_IPV6, IPV6_RECVORIGDSTADDR) : option(fd, IPPROTO_IP, IP_RECVORIGDSTADDR);
    if (rc == SOLARIS_OK && !receive) rc = option(fd, SOL_SOCKET, SO_REUSEADDR);
    socklen_t length = v6 ? sizeof(struct sockaddr_in6) : sizeof(struct sockaddr_in);
    if (rc == SOLARIS_OK && bind(fd, (const struct sockaddr *)&address, length) < 0)
        rc = solaris_socket_status(uv_translate_sys_error(errno));
    if (rc != SOLARIS_OK) close(fd);
    else *out = fd;
    return rc;
}

solaris_status_t solaris_tproxy_open_reply(const solaris_address_t *local, int *fd)
{
    /* Leave the socket unconnected so TPROXY doesn't find it as an
     * established flow and divert later requests away from the listener. */
    return udp_bind(local, 0, fd);
}

void solaris_tproxy_close_reply(int fd) { (void)close(fd); }

solaris_status_t solaris_tproxy_send_reply(int fd, const solaris_address_t *peer, const solaris_buffer_t *buffer)
{
    struct sockaddr_storage address;
    solaris_status_t rc = solaris_address_to_sockaddr(peer, &address);
    if (rc != SOLARIS_OK) return rc;
    socklen_t length = peer->family == SOLARIS_ADDRESS_IPV6 ? sizeof(struct sockaddr_in6) : sizeof(struct sockaddr_in);
    size_t size = solaris_buffer_length(buffer);
    ssize_t sent = sendto(fd, solaris_buffer_data(buffer), size, MSG_DONTWAIT, (const struct sockaddr *)&address, length);
    return sent < 0 ? solaris_socket_status(uv_translate_sys_error(errno)) :
        (size_t)sent == size ? SOLARIS_OK : SOLARIS_EIO;
}

typedef struct packet_socket {
    uv_poll_t poll;
    solaris_scope_t *parent;
    solaris_inbound_packet_fn packet;
    void (*closed)(void *context);
    void *context;
    uint32_t family;
    int fd;
    uint8_t bytes[UINT16_MAX];
} packet_socket_t;

static void native_closed(uv_handle_t *handle)
{
    packet_socket_t *socket = handle->data;
    solaris_scope_t *parent = socket->parent;
    close(socket->fd);
    if (socket->closed) socket->closed(socket->context);
    solaris_memory_free(socket);
    solaris_scope_release(parent);
}

static void close_packet(void *context)
{
    packet_socket_t *socket = context;
    if (!uv_is_closing((uv_handle_t *)&socket->poll)) uv_close((uv_handle_t *)&socket->poll, native_closed);
}

static void readable(uv_poll_t *poll, int status, int events)
{
    packet_socket_t *socket = poll->data;
    if (status < 0) { close_packet(socket); return; }
    if (!(events & UV_READABLE) || socket->parent->cancelled) return;
    solaris_budget_t *budget = solaris_executor_budget(socket->parent->owner);
    /* Bound work per turn. Under budget pressure consume/drop a datagram so
     * the level-triggered poll still makes progress. */
    for (unsigned i = 0; i < 16u && !socket->parent->cancelled; ++i) {
        struct iovec data = {.iov_base = socket->bytes, .iov_len = sizeof(socket->bytes)};
        struct sockaddr_storage address;
        union { struct cmsghdr alignment; unsigned char bytes[CMSG_SPACE(sizeof(struct sockaddr_in6))]; } control;
        struct msghdr message = {.msg_name = &address, .msg_namelen = sizeof(address),
            .msg_control = control.bytes, .msg_controllen = sizeof(control.bytes), .msg_iov = &data, .msg_iovlen = 1};
        ssize_t count = recvmsg(socket->fd, &message, MSG_DONTWAIT);
        if (count < 0) {
            if (errno == EINTR) continue;
            if (errno != EAGAIN && errno != EWOULDBLOCK) close_packet(socket);
            break;
        }
        solaris_address_t local, peer;
        solaris_buffer_t *buffer;
        if (solaris_tproxy_original_dst(&message, socket->family, &local) == SOLARIS_OK &&
            solaris_tproxy_decode_endpoint(&address, message.msg_namelen, socket->family, &peer) == SOLARIS_OK &&
            solaris_buffer_copy(budget, socket->bytes, (size_t)count, &buffer) == SOLARIS_OK) {
            socket->packet(socket->context, &peer, &local, buffer);
            solaris_buffer_release(buffer);
        }
    }
}

static solaris_status_t open_packet(solaris_scope_t *parent, const solaris_address_t *local,
    solaris_inbound_packet_fn packet, void (*closed)(void *context), void *context,
    solaris_inbound_packet_listener_t *out, solaris_address_t *bound)
{
    packet_socket_t *socket = solaris_memory_allocate(solaris_executor_budget(parent->owner), sizeof(*socket));
    if (!socket) return SOLARIS_ENOMEM;
    memset(socket, 0, sizeof(*socket));
    socket->family = local->family;
    solaris_status_t rc = udp_bind(local, 1, &socket->fd);
    if (rc != SOLARIS_OK) { solaris_memory_free(socket); return rc; }
    struct sockaddr_storage address;
    socklen_t length = sizeof(address);
    if (getsockname(socket->fd, (struct sockaddr *)&address, &length) < 0)
        rc = solaris_socket_status(uv_translate_sys_error(errno));
    else rc = solaris_tproxy_decode_endpoint(&address, length, socket->family, bound);
    if (rc == SOLARIS_OK) rc = solaris_socket_status(uv_poll_init_socket(solaris_executor_loop(parent->owner),
                                                                       &socket->poll, socket->fd));
    if (rc != SOLARIS_OK) { close(socket->fd); solaris_memory_free(socket); return rc; }
    socket->parent = parent;
    socket->context = context;
    socket->packet = packet;
    socket->poll.data = socket;
    solaris_scope_retain(parent);
    rc = solaris_socket_status(uv_poll_start(&socket->poll, UV_READABLE, readable));
    if (rc != SOLARIS_OK) { close_packet(socket); return rc; }
    socket->closed = closed;
    *out = (solaris_inbound_packet_listener_t){.state = socket, .close = close_packet};
    return SOLARIS_OK;
}

const solaris_inbound_socket_profile_t solaris_tproxy_socket_profile = {
    .prepare_tcp = prepare_tcp, .open_packet = open_packet
};
#endif
