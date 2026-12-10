#if defined(__APPLE__) && !defined(_DARWIN_C_SOURCE)
#define _DARWIN_C_SOURCE 1
#endif
#include <solaris/platform.h>
#include <string.h>

#ifdef __APPLE__
#include "platform/tun/darwin.h"
#include <limits.h>
#include <net/if.h>
#include <unistd.h>

static int utun_name(const char *name, size_t length)
{
    if (length < 5 || memcmp(name, "utun", 4))
        return 0;
    for (size_t i = 4; i < length; ++i)
        if (name[i] < '0' || name[i] > '9')
            return 0;
    return 1;
}
#endif

solaris_status_t solaris_platform_find_utun(solaris_utun_info_t *out)
{
    if (!out)
        return SOLARIS_EINVAL;
    memset(out, 0, sizeof(*out));
    out->fd = -1;
#ifdef __APPLE__
    long limit = sysconf(_SC_OPEN_MAX);
    if (limit < 0)
        return SOLARIS_EIO;
    if (limit > INT_MAX)
        limit = INT_MAX;
    struct ctl_info info = {0};
    memcpy(info.ctl_name, SOLARIS_UTUN_CONTROL_NAME, sizeof(SOLARIS_UTUN_CONTROL_NAME));
    for (int fd = 0; fd < limit; ++fd) {
        struct sockaddr_ctl peer = {0};
        socklen_t length = sizeof(peer);
        if (getpeername(fd, (struct sockaddr *)&peer, &length) != 0 || length != sizeof(peer) ||
            peer.sc_family != AF_SYSTEM || peer.ss_sysaddr != AF_SYS_CONTROL)
            continue;
        if (!info.ctl_id && ioctl(fd, CTLIOCGINFO, &info) != 0)
            continue;
        if (peer.sc_id != info.ctl_id)
            continue;
        char name[IF_NAMESIZE] = {0};
        length = sizeof(name);
        if (getsockopt(fd, SYSPROTO_CONTROL, UTUN_OPT_IFNAME, name, &length) != 0)
            continue;
        const char *end = memchr(name, '\0', sizeof(name));
        if (!end || !utun_name(name, (size_t)(end - name)))
            continue;
        unsigned int index = if_nametoindex(name);
        if (!index)
            continue;
        out->fd = fd;
        out->interface_index = index;
        memcpy(out->name, name, (size_t)(end - name) + 1);
        return SOLARIS_OK;
    }
    return SOLARIS_ECLOSED;
#else
    return SOLARIS_ENOTSUP;
#endif
}
