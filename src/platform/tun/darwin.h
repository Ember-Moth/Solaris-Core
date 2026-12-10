#ifndef SOLARIS_TUN_DARWIN_H
#define SOLARIS_TUN_DARWIN_H

#include <stdint.h>
#include <sys/ioctl.h>
#include <sys/socket.h>

#if __has_include(<sys/kern_control.h>)
#include <sys/kern_control.h>
#endif
#if __has_include(<sys/sys_domain.h>)
#include <sys/sys_domain.h>
#endif

/* The iOS SDK does not expose the kernel control ABI. */
#ifndef CTLIOCGINFO
struct sockaddr_ctl {
    uint8_t sc_len;
    uint8_t sc_family;
    uint16_t ss_sysaddr;
    uint32_t sc_id;
    uint32_t sc_unit;
    uint32_t sc_reserved[5];
};
struct ctl_info {
    uint32_t ctl_id;
    char ctl_name[96];
};
#define CTLIOCGINFO _IOWR('N', 3, struct ctl_info)
#endif
#ifndef AF_SYS_CONTROL
#define AF_SYS_CONTROL 2
#endif
#ifndef SYSPROTO_CONTROL
#define SYSPROTO_CONTROL 2
#endif
#ifndef UTUN_OPT_IFNAME
#define UTUN_OPT_IFNAME 2
#endif
#define SOLARIS_UTUN_CONTROL_NAME "com.apple.net.utun_control"

#endif
